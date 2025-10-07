"""
Enhanced rate limiting utilities for VectorHunt AI API protection.
Provides intelligent rate limiting with adaptive algorithms and threat detection.
"""

import time
import asyncio
import re
from typing import Dict, Optional, List, Tuple, Any
from collections import defaultdict, deque
from dataclasses import dataclass
from threading import Lock
try:
    import redis
    REDIS_AVAILABLE = True
except ImportError:
    redis = None
    REDIS_AVAILABLE = False
import json

from .logging import get_logger

logger = get_logger("rate_limiter")


@dataclass
class RateLimit:
    """Rate limit configuration with enhanced options"""
    requests: int
    window: int  # seconds
    burst: Optional[int] = None
    adaptive: bool = False
    threat_detection: bool = True


@dataclass
class RateLimitViolation:
    """Rate limit violation information"""
    client_id: str
    timestamp: float
    requests_made: int
    limit_exceeded: int
    violation_type: str
    threat_score: float = 0.0


class TokenBucket:
    """Enhanced token bucket algorithm with burst support"""
    
    def __init__(self, capacity: int, refill_rate: float, burst_capacity: int = None):
        self.capacity = capacity
        self.tokens = capacity
        self.refill_rate = refill_rate
        self.burst_capacity = burst_capacity or capacity
        self.last_refill = time.time()
        self.lock = Lock()
        
        # Burst tracking
        self.burst_tokens = 0
        self.burst_used = 0
    
    def consume(self, tokens: int = 1, allow_burst: bool = True) -> Dict[str, Any]:
        """Attempt to consume tokens from bucket with burst support"""
        with self.lock:
            now = time.time()
            
            # Refill tokens based on time elapsed
            elapsed = now - self.last_refill
            tokens_to_add = elapsed * self.refill_rate
            
            self.tokens = min(self.capacity, self.tokens + tokens_to_add)
            self.last_refill = now
            
            # Reset burst tokens periodically
            if elapsed > 60:  # Reset burst every minute
                self.burst_tokens = self.burst_capacity
                self.burst_used = 0
            
            # Try to consume from regular tokens first
            if self.tokens >= tokens:
                self.tokens -= tokens
                return {
                    "allowed": True,
                    "tokens_remaining": self.tokens,
                    "burst_used": False,
                    "wait_time": 0
                }
            
            # Try burst tokens if allowed
            if allow_burst and self.burst_tokens >= tokens:
                self.burst_tokens -= tokens
                self.burst_used += tokens
                return {
                    "allowed": True,
                    "tokens_remaining": self.tokens,
                    "burst_used": True,
                    "burst_remaining": self.burst_tokens,
                    "wait_time": 0
                }
            
            # Calculate wait time
            tokens_needed = tokens - self.tokens
            wait_time = tokens_needed / self.refill_rate
            
            return {
                "allowed": False,
                "tokens_remaining": self.tokens,
                "burst_remaining": self.burst_tokens,
                "wait_time": wait_time,
                "tokens_needed": tokens_needed
            }


class AdaptiveRateLimiter:
    """Adaptive rate limiter that adjusts based on system load and threat detection"""
    
    def __init__(self, redis_client = None):
        self.buckets: Dict[str, TokenBucket] = {}
        self.sliding_windows: Dict[str, deque] = defaultdict(deque)
        self.lock = Lock()
        self.redis_client = redis_client
        
        # Threat detection
        self.threat_scores: Dict[str, float] = defaultdict(float)
        self.violation_history: List[RateLimitViolation] = []
        
        # Adaptive parameters
        self.system_load_factor = 1.0
        self.threat_adjustment_factor = 1.0
        
        # Configuration
        self.max_violations_per_hour = 10
        self.threat_score_threshold = 50.0
        self.adaptive_adjustment_interval = 300  # 5 minutes
        
        logger.info("Adaptive rate limiter initialized")
    
    def create_bucket(self, key: str, capacity: int, refill_rate: float, 
                     burst_capacity: int = None) -> None:
        """Create a new token bucket for a key"""
        with self.lock:
            self.buckets[key] = TokenBucket(capacity, refill_rate, burst_capacity)
            logger.debug(f"Created token bucket for {key}")
    
    def check_rate_limit(self, key: str, limit: RateLimit, 
                        client_info: Dict[str, Any] = None) -> Dict[str, Any]:
        """Check rate limit with adaptive and threat detection features"""
        now = time.time()
        window_start = now - limit.window
        
        with self.lock:
            # Clean old entries from sliding window
            window = self.sliding_windows[key]
            while window and window[0] < window_start:
                window.popleft()
            
            # Get current request count
            current_count = len(window)
            
            # Apply adaptive adjustments
            adjusted_limit = self._apply_adaptive_adjustments(limit, key, client_info)
            
            # Check if limit exceeded
            if current_count >= adjusted_limit.requests:
                # Record violation
                violation = RateLimitViolation(
                    client_id=key,
                    timestamp=now,
                    requests_made=current_count,
                    limit_exceeded=current_count - adjusted_limit.requests,
                    violation_type="rate_limit_exceeded"
                )
                
                # Calculate threat score
                if limit.threat_detection:
                    violation.threat_score = self._calculate_threat_score(key, violation, client_info)
                    self.threat_scores[key] += violation.threat_score
                
                self.violation_history.append(violation)
                
                # Calculate wait time
                if window:
                    oldest_request = window[0]
                    wait_time = (oldest_request + limit.window) - now
                else:
                    wait_time = limit.window
                
                logger.warning(f"Rate limit exceeded for {key}: {current_count}/{adjusted_limit.requests}")
                
                return {
                    "allowed": False,
                    "current_count": current_count,
                    "limit": adjusted_limit.requests,
                    "window": limit.window,
                    "wait_time": max(0, wait_time),
                    "violation": violation,
                    "threat_score": self.threat_scores[key]
                }
            
            # Add current request to window
            window.append(now)
            
            # Store in Redis if available
            if self.redis_client:
                try:
                    self._store_in_redis(key, now, limit.window)
                except Exception as e:
                    logger.warning(f"Redis storage failed: {e}")
            
            return {
                "allowed": True,
                "current_count": current_count + 1,
                "limit": adjusted_limit.requests,
                "window": limit.window,
                "remaining": adjusted_limit.requests - current_count - 1,
                "reset_time": window_start + limit.window if window else now + limit.window
            }
    
    def _apply_adaptive_adjustments(self, limit: RateLimit, key: str, 
                                   client_info: Dict[str, Any] = None) -> RateLimit:
        """Apply adaptive adjustments to rate limit"""
        if not limit.adaptive:
            return limit
        
        adjusted_limit = RateLimit(
            requests=limit.requests,
            window=limit.window,
            burst=limit.burst,
            adaptive=limit.adaptive,
            threat_detection=limit.threat_detection
        )
        
        # Adjust based on system load
        adjusted_limit.requests = int(adjusted_limit.requests * self.system_load_factor)
        
        # Adjust based on threat score
        threat_score = self.threat_scores.get(key, 0)
        if threat_score > self.threat_score_threshold:
            # Reduce limit for high-threat clients
            threat_factor = max(0.1, 1.0 - (threat_score / 100.0))
            adjusted_limit.requests = int(adjusted_limit.requests * threat_factor)
            logger.info(f"Applied threat adjustment for {key}: factor={threat_factor:.2f}")
        
        # Adjust based on client reputation
        if client_info:
            reputation_score = client_info.get('reputation_score', 50)
            if reputation_score > 80:
                # Increase limit for high-reputation clients
                adjusted_limit.requests = int(adjusted_limit.requests * 1.2)
            elif reputation_score < 20:
                # Decrease limit for low-reputation clients
                adjusted_limit.requests = int(adjusted_limit.requests * 0.5)
        
        return adjusted_limit
    
    def _calculate_threat_score(self, key: str, violation: RateLimitViolation,
                               client_info: Dict[str, Any] = None) -> float:
        """Calculate threat score for rate limit violation"""
        threat_score = 0.0
        
        # Base score for violation
        threat_score += 10.0
        
        # Severity based on how much limit was exceeded
        excess_factor = violation.limit_exceeded / violation.requests_made
        threat_score += excess_factor * 20.0
        
        # Recent violation history
        recent_violations = [
            v for v in self.violation_history[-100:]  # Last 100 violations
            if v.client_id == key and (violation.timestamp - v.timestamp) < 3600  # Last hour
        ]
        
        if len(recent_violations) > 5:
            threat_score += len(recent_violations) * 5.0
        
        # Client information factors
        if client_info:
            # Suspicious user agent
            user_agent = client_info.get('user_agent', '').lower()
            if any(suspicious in user_agent for suspicious in ['bot', 'crawler', 'scanner', 'hack']):
                threat_score += 15.0
            
            # Suspicious IP patterns
            ip_address = client_info.get('ip_address', '')
            if self._is_suspicious_ip(ip_address):
                threat_score += 25.0
            
            # Request patterns
            if client_info.get('request_pattern_suspicious', False):
                threat_score += 20.0
        
        return min(threat_score, 100.0)  # Cap at 100
    
    def _is_suspicious_ip(self, ip_address: str) -> bool:
        """Check if IP address is suspicious"""
        if not ip_address:
            return False
        
        # Check against known suspicious patterns
        suspicious_patterns = [
            r'^10\.0\.0\.',      # Common scanner ranges
            r'^192\.168\.1\.',   # Common internal ranges used by attackers
            r'^172\.16\.',       # Docker default ranges
        ]
        
        for pattern in suspicious_patterns:
            if re.match(pattern, ip_address):
                return True
        
        # Check if IP is from known cloud providers (potential automation)
        cloud_ranges = [
            '54.', '52.', '34.', '35.',  # AWS, GCP common prefixes
        ]
        
        for cloud_prefix in cloud_ranges:
            if ip_address.startswith(cloud_prefix):
                return True
        
        return False
    
    def _store_in_redis(self, key: str, timestamp: float, window: int):
        """Store rate limit data in Redis for distributed rate limiting"""
        try:
            redis_key = f"rate_limit:{key}"
            
            # Add timestamp to sorted set
            self.redis_client.zadd(redis_key, {str(timestamp): timestamp})
            
            # Remove old entries
            cutoff = timestamp - window
            self.redis_client.zremrangebyscore(redis_key, 0, cutoff)
            
            # Set expiration
            self.redis_client.expire(redis_key, window + 60)
            
        except Exception as e:
            logger.error(f"Redis storage failed for {key}: {e}")
    
    def check_token_bucket(self, key: str, tokens: int = 1, 
                          allow_burst: bool = True) -> Dict[str, Any]:
        """Check token bucket rate limit"""
        if key not in self.buckets:
            logger.warning(f"Token bucket not found for key: {key}")
            return {
                "allowed": False,
                "error": "Token bucket not configured"
            }
        
        result = self.buckets[key].consume(tokens, allow_burst)
        
        if not result["allowed"]:
            logger.warning(f"Token bucket limit exceeded for {key}")
        
        return result
    
    def get_remaining_tokens(self, key: str) -> int:
        """Get remaining tokens in bucket"""
        if key not in self.buckets:
            return 0
        
        bucket = self.buckets[key]
        with bucket.lock:
            now = time.time()
            elapsed = now - bucket.last_refill
            current_tokens = min(
                bucket.capacity,
                bucket.tokens + elapsed * bucket.refill_rate
            )
            return int(current_tokens)
    
    def reset_limits(self, key: str) -> None:
        """Reset rate limits for a key"""
        with self.lock:
            if key in self.buckets:
                self.buckets[key].tokens = self.buckets[key].capacity
                self.buckets[key].burst_tokens = self.buckets[key].burst_capacity
            
            if key in self.sliding_windows:
                self.sliding_windows[key].clear()
            
            # Reset threat score
            if key in self.threat_scores:
                self.threat_scores[key] = 0.0
            
            logger.info(f"Rate limits reset for {key}")
    
    def get_client_statistics(self, key: str) -> Dict[str, Any]:
        """Get comprehensive statistics for a client"""
        with self.lock:
            current_requests = len(self.sliding_windows.get(key, []))
            threat_score = self.threat_scores.get(key, 0.0)
            
            # Get recent violations
            recent_violations = [
                v for v in self.violation_history[-50:]  # Last 50 violations
                if v.client_id == key and (time.time() - v.timestamp) < 3600  # Last hour
            ]
            
            # Token bucket info
            bucket_info = {}
            if key in self.buckets:
                bucket = self.buckets[key]
                bucket_info = {
                    "tokens_remaining": self.get_remaining_tokens(key),
                    "capacity": bucket.capacity,
                    "refill_rate": bucket.refill_rate,
                    "burst_remaining": bucket.burst_tokens,
                    "burst_used": bucket.burst_used
                }
            
            return {
                "client_id": key,
                "current_requests": current_requests,
                "threat_score": threat_score,
                "recent_violations": len(recent_violations),
                "violation_details": [
                    {
                        "timestamp": v.timestamp,
                        "type": v.violation_type,
                        "threat_score": v.threat_score
                    }
                    for v in recent_violations[-5:]  # Last 5 violations
                ],
                "token_bucket": bucket_info,
                "status": self._get_client_status(threat_score, len(recent_violations))
            }
    
    def _get_client_status(self, threat_score: float, recent_violations: int) -> str:
        """Determine client status based on metrics"""
        if threat_score > 80 or recent_violations > 10:
            return "high_risk"
        elif threat_score > 50 or recent_violations > 5:
            return "medium_risk"
        elif threat_score > 20 or recent_violations > 2:
            return "low_risk"
        else:
            return "normal"
    
    def update_system_load(self, cpu_percent: float, memory_percent: float):
        """Update system load factor for adaptive rate limiting"""
        # Calculate load factor based on system resources
        cpu_factor = max(0.5, 1.0 - (cpu_percent - 70) / 30) if cpu_percent > 70 else 1.0
        memory_factor = max(0.5, 1.0 - (memory_percent - 80) / 20) if memory_percent > 80 else 1.0
        
        self.system_load_factor = min(cpu_factor, memory_factor)
        
        if self.system_load_factor < 1.0:
            logger.info(f"System load adjustment applied: factor={self.system_load_factor:.2f}")
    
    def get_global_statistics(self) -> Dict[str, Any]:
        """Get global rate limiting statistics"""
        with self.lock:
            total_clients = len(self.sliding_windows)
            active_clients = sum(1 for window in self.sliding_windows.values() if window)
            
            # Threat statistics
            high_threat_clients = sum(1 for score in self.threat_scores.values() if score > 50)
            avg_threat_score = sum(self.threat_scores.values()) / len(self.threat_scores) if self.threat_scores else 0
            
            # Violation statistics
            recent_violations = [
                v for v in self.violation_history
                if (time.time() - v.timestamp) < 3600  # Last hour
            ]
            
            return {
                "total_clients": total_clients,
                "active_clients": active_clients,
                "high_threat_clients": high_threat_clients,
                "average_threat_score": avg_threat_score,
                "recent_violations": len(recent_violations),
                "total_violations": len(self.violation_history),
                "system_load_factor": self.system_load_factor,
                "threat_adjustment_factor": self.threat_adjustment_factor,
                "buckets_configured": len(self.buckets)
            }
    
    def cleanup_old_data(self, max_age_hours: int = 24):
        """Clean up old rate limiting data"""
        cutoff_time = time.time() - (max_age_hours * 3600)
        cleaned_count = 0
        
        with self.lock:
            # Clean violation history
            original_count = len(self.violation_history)
            self.violation_history = [
                v for v in self.violation_history
                if v.timestamp > cutoff_time
            ]
            cleaned_count += original_count - len(self.violation_history)
            
            # Clean sliding windows
            for key, window in list(self.sliding_windows.items()):
                original_size = len(window)
                while window and window[0] < cutoff_time:
                    window.popleft()
                
                # Remove empty windows
                if not window:
                    del self.sliding_windows[key]
                
                cleaned_count += original_size - len(window)
            
            # Decay threat scores
            for key in list(self.threat_scores.keys()):
                self.threat_scores[key] *= 0.9  # 10% decay
                if self.threat_scores[key] < 1.0:
                    del self.threat_scores[key]
        
        if cleaned_count > 0:
            logger.info(f"Cleaned up {cleaned_count} old rate limiting entries")
        
        return cleaned_count


class AsyncRateLimiter:
    """Async version of rate limiter for high-performance scenarios"""
    
    def __init__(self, redis_client = None):
        self.semaphores: Dict[str, asyncio.Semaphore] = {}
        self.windows: Dict[str, deque] = defaultdict(deque)
        self.lock = asyncio.Lock()
        self.redis_client = redis_client
        
        # Distributed rate limiting support
        self.distributed_mode = redis_client is not None
        
        logger.info(f"Async rate limiter initialized (distributed: {self.distributed_mode})")
    
    async def acquire(self, key: str, limit: RateLimit, 
                     client_info: Dict[str, Any] = None) -> Dict[str, Any]:
        """Acquire rate limit permission asynchronously"""
        async with self.lock:
            now = time.time()
            window_start = now - limit.window
            
            if self.distributed_mode:
                # Use Redis for distributed rate limiting
                return await self._acquire_distributed(key, limit, client_info)
            else:
                # Use local rate limiting
                return await self._acquire_local(key, limit, now, window_start)
    
    async def _acquire_local(self, key: str, limit: RateLimit, now: float, 
                            window_start: float) -> Dict[str, Any]:
        """Local rate limiting implementation"""
        # Clean old entries
        window = self.windows[key]
        while window and window[0] < window_start:
            window.popleft()
        
        # Check current count
        current_count = len(window)
        
        if current_count >= limit.requests:
            # Calculate wait time
            if window:
                oldest_request = window[0]
                wait_time = (oldest_request + limit.window) - now
            else:
                wait_time = limit.window
            
            return {
                "allowed": False,
                "current_count": current_count,
                "limit": limit.requests,
                "wait_time": max(0, wait_time),
                "distributed": False
            }
        
        # Add current request
        window.append(now)
        
        return {
            "allowed": True,
            "current_count": current_count + 1,
            "limit": limit.requests,
            "remaining": limit.requests - current_count - 1,
            "distributed": False
        }
    
    async def _acquire_distributed(self, key: str, limit: RateLimit,
                                  client_info: Dict[str, Any] = None) -> Dict[str, Any]:
        """Distributed rate limiting using Redis"""
        try:
            redis_key = f"async_rate_limit:{key}"
            now = time.time()
            window_start = now - limit.window
            
            # Use Redis pipeline for atomic operations
            pipe = self.redis_client.pipeline()
            
            # Remove old entries
            pipe.zremrangebyscore(redis_key, 0, window_start)
            
            # Count current entries
            pipe.zcard(redis_key)
            
            # Execute pipeline
            results = pipe.execute()
            current_count = results[1]
            
            if current_count >= limit.requests:
                # Get oldest entry for wait time calculation
                oldest_entries = self.redis_client.zrange(redis_key, 0, 0, withscores=True)
                if oldest_entries:
                    oldest_timestamp = oldest_entries[0][1]
                    wait_time = (oldest_timestamp + limit.window) - now
                else:
                    wait_time = limit.window
                
                return {
                    "allowed": False,
                    "current_count": current_count,
                    "limit": limit.requests,
                    "wait_time": max(0, wait_time),
                    "distributed": True
                }
            
            # Add current request
            self.redis_client.zadd(redis_key, {str(now): now})
            self.redis_client.expire(redis_key, limit.window + 60)
            
            return {
                "allowed": True,
                "current_count": current_count + 1,
                "limit": limit.requests,
                "remaining": limit.requests - current_count - 1,
                "distributed": True
            }
            
        except Exception as e:
            logger.error(f"Distributed rate limiting failed for {key}: {e}")
            # Fallback to local rate limiting
            return await self._acquire_local(key, limit, time.time(), time.time() - limit.window)
    
    async def create_semaphore(self, key: str, max_concurrent: int) -> None:
        """Create semaphore for concurrent request limiting"""
        async with self.lock:
            self.semaphores[key] = asyncio.Semaphore(max_concurrent)
            logger.debug(f"Created semaphore for {key} with limit {max_concurrent}")
    
    async def acquire_semaphore(self, key: str) -> Optional[asyncio.Semaphore]:
        """Acquire semaphore for concurrent limiting"""
        if key in self.semaphores:
            return self.semaphores[key]
        return None
    
    async def bulk_check(self, requests: List[Tuple[str, RateLimit]]) -> List[Dict[str, Any]]:
        """Check rate limits for multiple requests efficiently"""
        results = []
        
        for key, limit in requests:
            result = await self.acquire(key, limit)
            results.append({
                "key": key,
                "result": result
            })
        
        return results


class RateLimitMiddleware:
    """Flask middleware for automatic rate limiting"""
    
    def __init__(self, app, rate_limiter: AdaptiveRateLimiter, 
                 default_limits: Dict[str, RateLimit] = None):
        self.app = app
        self.rate_limiter = rate_limiter
        self.default_limits = default_limits or {}
        
        # Setup default limits
        self._setup_default_limits()
        
        # Wrap Flask app
        self.wsgi_app = app.wsgi_app
        app.wsgi_app = self
        
        logger.info("Rate limiting middleware initialized")
    
    def _setup_default_limits(self):
        """Setup default rate limits for different endpoints"""
        default_configs = {
            "api_general": RateLimit(requests=100, window=60, adaptive=True),
            "api_scan": RateLimit(requests=10, window=60, adaptive=True, threat_detection=True),
            "api_exploit": RateLimit(requests=5, window=300, adaptive=True, threat_detection=True),
            "api_auth": RateLimit(requests=5, window=300, threat_detection=True),
            "api_admin": RateLimit(requests=20, window=60, adaptive=True)
        }
        
        self.default_limits.update(default_configs)
    
    def __call__(self, environ, start_response):
        """WSGI middleware implementation"""
        def new_start_response(status, response_headers, exc_info=None):
            # Add rate limiting headers
            response_headers.extend([
                ('X-RateLimit-Middleware', 'VectorHunt-AI'),
                ('X-RateLimit-Version', '1.0')
            ])
            return start_response(status, response_headers, exc_info)
        
        # Get client information
        client_ip = environ.get('REMOTE_ADDR', 'unknown')
        user_agent = environ.get('HTTP_USER_AGENT', '')
        request_path = environ.get('PATH_INFO', '')
        
        # Determine rate limit key and configuration
        limit_key, rate_limit = self._get_rate_limit_config(client_ip, request_path)
        
        # Check rate limit
        client_info = {
            'ip_address': client_ip,
            'user_agent': user_agent,
            'request_path': request_path
        }
        
        rate_check = self.rate_limiter.check_rate_limit(limit_key, rate_limit, client_info)
        
        if not rate_check["allowed"]:
            # Rate limit exceeded
            logger.warning(f"Rate limit exceeded for {client_ip} on {request_path}")
            
            # Return 429 Too Many Requests
            response_body = json.dumps({
                "error": "Rate limit exceeded",
                "retry_after": int(rate_check.get("wait_time", 60)),
                "limit": rate_check["limit"],
                "window": rate_limit.window
            }).encode()
            
            start_response('429 Too Many Requests', [
                ('Content-Type', 'application/json'),
                ('Content-Length', str(len(response_body))),
                ('Retry-After', str(int(rate_check.get("wait_time", 60)))),
                ('X-RateLimit-Limit', str(rate_check["limit"])),
                ('X-RateLimit-Remaining', '0'),
                ('X-RateLimit-Reset', str(int(time.time() + rate_check.get("wait_time", 60))))
            ])
            
            return [response_body]
        
        # Add rate limiting headers to successful requests
        def add_rate_limit_headers(status, response_headers, exc_info=None):
            response_headers.extend([
                ('X-RateLimit-Limit', str(rate_check["limit"])),
                ('X-RateLimit-Remaining', str(rate_check.get("remaining", 0))),
                ('X-RateLimit-Reset', str(int(rate_check.get("reset_time", time.time() + rate_limit.window))))
            ])
            return new_start_response(status, response_headers, exc_info)
        
        # Continue with normal request processing
        return self.wsgi_app(environ, add_rate_limit_headers)
    
    def _get_rate_limit_config(self, client_ip: str, request_path: str) -> Tuple[str, RateLimit]:
        """Get rate limit configuration for request"""
        # Determine endpoint category
        if request_path.startswith('/api/scans/'):
            category = "api_scan"
        elif request_path.startswith('/api/agents/exploit/'):
            category = "api_exploit"
        elif request_path.startswith('/api/auth/'):
            category = "api_auth"
        elif request_path.startswith('/api/admin/'):
            category = "api_admin"
        else:
            category = "api_general"
        
        # Create composite key
        limit_key = f"{client_ip}:{category}"
        
        # Get rate limit configuration
        rate_limit = self.default_limits.get(category, self.default_limits["api_general"])
        
        return limit_key, rate_limit


# Global rate limiter instances
rate_limiter = AdaptiveRateLimiter()
async_rate_limiter = AsyncRateLimiter()

# Redis connection (optional)
if REDIS_AVAILABLE:
    try:
        redis_client = redis.Redis(host='localhost', port=6379, db=0, decode_responses=True)
        redis_client.ping()  # Test connection
        
        # Use Redis for distributed rate limiting
        rate_limiter.redis_client = redis_client
        async_rate_limiter.redis_client = redis_client
        
        logger.info("Redis connection established for distributed rate limiting")
    except Exception as e:
        logger.info("Redis not available, using local rate limiting only")
        redis_client = None
else:
    logger.info("Redis not installed, using local rate limiting only")
    redis_client = None