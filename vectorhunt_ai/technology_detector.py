"""
Technology Detector and Rate Limit Detector for VectorHunt AI - Advanced technology detection and rate limiting.
Provides context-aware parameter selection and automatic timing adjustment.
"""

import re
import time
import requests
from typing import Dict, List, Any, Optional, Tuple
from dataclasses import dataclass
from urllib.parse import urlparse

from .utils.logging import get_logger


@dataclass
class TechnologySignature:
    """Technology detection signature"""
    name: str
    category: str
    signatures: Dict[str, List[str]]
    ports: List[int]
    confidence: float


class TechnologyDetector:
    """Advanced technology detection system for context-aware parameter selection"""

    def __init__(self):
        self.logger = get_logger("technology_detector")
        self.technology_signatures = self._initialize_technology_signatures()
        self.detection_cache: Dict[str, Dict[str, Any]] = {}

    def _initialize_technology_signatures(self) -> Dict[str, List[TechnologySignature]]:
        """Initialize technology detection signatures"""
        return {
            "web_servers": [
                TechnologySignature(
                    name="Apache",
                    category="web_server",
                    signatures={
                        "headers": ["Apache", "apache"],
                        "content": ["Apache/2", "Apache Server"],
                        "server_tokens": ["Apache"]
                    },
                    ports=[80, 443, 8080, 8443],
                    confidence=0.9
                ),
                TechnologySignature(
                    name="Nginx",
                    category="web_server",
                    signatures={
                        "headers": ["nginx", "Nginx"],
                        "content": ["nginx/1", "nginx/0"],
                        "server_tokens": ["nginx"]
                    },
                    ports=[80, 443, 8080],
                    confidence=0.9
                ),
                TechnologySignature(
                    name="IIS",
                    category="web_server",
                    signatures={
                        "headers": ["Microsoft-IIS", "IIS"],
                        "content": ["Microsoft IIS"],
                        "server_tokens": ["Microsoft-IIS"]
                    },
                    ports=[80, 443, 8080],
                    confidence=0.9
                )
            ],
            "programming_languages": [
                TechnologySignature(
                    name="PHP",
                    category="language",
                    signatures={
                        "headers": ["X-Powered-By: PHP", "PHP/"],
                        "content": ["<?php", "phpinfo()", ".php"],
                        "cookies": ["PHPSESSID"]
                    },
                    ports=[80, 443],
                    confidence=0.8
                ),
                TechnologySignature(
                    name="ASP.NET",
                    category="language",
                    signatures={
                        "headers": ["X-AspNet-Version", "ASP.NET"],
                        "content": ["__VIEWSTATE", ".aspx"],
                        "cookies": ["ASP.NET_SessionId"]
                    },
                    ports=[80, 443],
                    confidence=0.8
                ),
                TechnologySignature(
                    name="Node.js",
                    category="language",
                    signatures={
                        "headers": ["X-Powered-By: Express", "Node.js"],
                        "content": ["express", "node_modules"],
                        "server_tokens": ["Node.js"]
                    },
                    ports=[3000, 8000, 8080, 9000],
                    confidence=0.8
                )
            ],
            "cms": [
                TechnologySignature(
                    name="WordPress",
                    category="cms",
                    signatures={
                        "content": ["wp-content", "wp-includes", "wp-admin", "WordPress"],
                        "headers": ["X-Pingback"],
                        "cookies": ["wordpress_", "wp-settings"]
                    },
                    ports=[80, 443],
                    confidence=0.95
                ),
                TechnologySignature(
                    name="Drupal",
                    category="cms",
                    signatures={
                        "content": ["drupal", "/sites/default", "Drupal"],
                        "headers": ["X-Drupal-Cache"],
                        "cookies": ["Drupal"]
                    },
                    ports=[80, 443],
                    confidence=0.9
                ),
                TechnologySignature(
                    name="Joomla",
                    category="cms",
                    signatures={
                        "content": ["joomla", "/administrator", "Joomla"],
                        "headers": ["X-Joomla"],
                        "cookies": ["joomla_"]
                    },
                    ports=[80, 443],
                    confidence=0.9
                )
            ],
            "frameworks": [
                TechnologySignature(
                    name="React",
                    category="frontend_framework",
                    signatures={
                        "content": ["__REACT_DEVTOOLS", "react", "React"],
                        "headers": ["X-React"],
                        "scripts": ["react.js", "react.min.js"]
                    },
                    ports=[80, 443],
                    confidence=0.8
                ),
                TechnologySignature(
                    name="Angular",
                    category="frontend_framework",
                    signatures={
                        "content": ["ng-version", "angular", "Angular"],
                        "scripts": ["angular.js", "angular.min.js"]
                    },
                    ports=[80, 443],
                    confidence=0.8
                ),
                TechnologySignature(
                    name="Vue.js",
                    category="frontend_framework",
                    signatures={
                        "content": ["__VUE__", "vue", "Vue"],
                        "scripts": ["vue.js", "vue.min.js"]
                    },
                    ports=[80, 443],
                    confidence=0.8
                )
            ],
            "databases": [
                TechnologySignature(
                    name="MySQL",
                    category="database",
                    signatures={
                        "errors": ["You have an error in your SQL syntax", "mysql_", "MySQL"],
                        "headers": ["X-Powered-By: MySQL"]
                    },
                    ports=[3306],
                    confidence=0.7
                ),
                TechnologySignature(
                    name="PostgreSQL",
                    category="database",
                    signatures={
                        "errors": ["PostgreSQL query failed", "pg_", "PostgreSQL"],
                        "headers": ["X-Powered-By: PostgreSQL"]
                    },
                    ports=[5432],
                    confidence=0.7
                ),
                TechnologySignature(
                    name="MongoDB",
                    category="database",
                    signatures={
                        "errors": ["MongoError", "mongodb", "MongoDB"],
                        "headers": ["X-Powered-By: MongoDB"]
                    },
                    ports=[27017],
                    confidence=0.7
                )
            ]
        }

    def detect_technologies(self, target: str, headers: Dict[str, str] = None,
                           content: str = "", ports: List[int] = None) -> Dict[str, List[str]]:
        """Detect technologies and create technology-specific testing recommendations"""
        try:
            self.logger.info(f"Detecting technologies for {target}")

            # Check cache first
            cache_key = f"{target}_{hash(str(headers) + content + str(ports))}"
            if cache_key in self.detection_cache:
                return self.detection_cache[cache_key]

            detected_technologies = {
                "web_servers": [],
                "programming_languages": [],
                "cms": [],
                "frameworks": [],
                "databases": [],
                "other": []
            }

            # Analyze headers
            if headers:
                for category, signatures in self.technology_signatures.items():
                    for signature in signatures:
                        if self._matches_signature(headers, signature.signatures.get("headers", [])):
                            detected_technologies[category].append(signature.name)

            # Analyze content
            if content:
                for category, signatures in self.technology_signatures.items():
                    for signature in signatures:
                        if self._matches_signature_content(content, signature.signatures):
                            if signature.name not in detected_technologies[category]:
                                detected_technologies[category].append(signature.name)

            # Analyze ports
            if ports:
                for category, signatures in self.technology_signatures.items():
                    for signature in signatures:
                        if any(port in ports for port in signature.ports):
                            if signature.name not in detected_technologies[category]:
                                detected_technologies[category].append(signature.name)

            # Remove duplicates and empty lists
            result = {k: list(set(v)) for k, v in detected_technologies.items() if v}

            # Cache result
            self.detection_cache[cache_key] = result

            self.logger.info(f"Detected technologies: {result}")
            return result

        except Exception as e:
            self.logger.error(f"Technology detection failed: {e}")
            return {}

    def _matches_signature(self, headers: Dict[str, str], patterns: List[str]) -> bool:
        """Check if headers match any signature patterns"""
        header_values = ' '.join(str(v) for v in headers.values()).lower()
        return any(pattern.lower() in header_values for pattern in patterns)

    def _matches_signature_content(self, content: str, signatures: Dict[str, List[str]]) -> bool:
        """Check if content matches any signature patterns"""
        content_lower = content.lower()

        for sig_type, patterns in signatures.items():
            if sig_type in ["content", "scripts", "errors"]:
                if any(pattern.lower() in content_lower for pattern in patterns):
                    return True

        return False

    def get_technology_recommendations(self, detected_tech: Dict[str, List[str]]) -> Dict[str, Any]:
        """Get testing recommendations based on detected technologies"""
        recommendations = {
            "tools": [],
            "parameters": {},
            "vulnerabilities": [],
            "priority_areas": []
        }

        # Tool recommendations based on technologies
        if "WordPress" in detected_tech.get("cms", []):
            recommendations["tools"].extend(["wpscan", "nuclei"])
            recommendations["parameters"]["wpscan"] = {"enumerate": "u", "api-token": "your_token"}
            recommendations["vulnerabilities"].extend(["plugin_vulnerabilities", "theme_exploits"])
            recommendations["priority_areas"].append("WordPress-specific vulnerabilities")

        if "PHP" in detected_tech.get("programming_languages", []):
            recommendations["tools"].extend(["nikto", "sqlmap"])
            recommendations["parameters"]["sqlmap"] = {"dbms": "mysql"}
            recommendations["vulnerabilities"].extend(["php_injection", "file_inclusion"])

        if "ASP.NET" in detected_tech.get("programming_languages", []):
            recommendations["tools"].extend(["nuclei", "sqlmap"])
            recommendations["parameters"]["sqlmap"] = {"dbms": "mssql"}
            recommendations["vulnerabilities"].extend(["deserialization", "viewstate_exploits"])

        if "Apache" in detected_tech.get("web_servers", []):
            recommendations["tools"].append("nikto")
            recommendations["vulnerabilities"].extend(["misconfiguration", "mod_security_bypass"])

        if "Nginx" in detected_tech.get("web_servers", []):
            recommendations["tools"].append("nuclei")
            recommendations["vulnerabilities"].extend(["misconfiguration", "lua_exploits"])

        # Remove duplicates
        recommendations["tools"] = list(set(recommendations["tools"]))
        recommendations["vulnerabilities"] = list(set(recommendations["vulnerabilities"]))

        return recommendations

    def analyze_target_comprehensive(self, target: str) -> Dict[str, Any]:
        """Perform comprehensive technology analysis"""
        try:
            # Parse target
            parsed = urlparse(target)
            hostname = parsed.hostname or target

            # Get basic information
            headers = {}
            content = ""
            ports = []

            try:
                # Make a request to get headers and content
                response = requests.get(target, timeout=10, verify=False, allow_redirects=True)
                headers = dict(response.headers)
                content = response.text[:5000]  # First 5KB for analysis

                # Basic port check
                ports = self._check_common_ports(hostname)

            except Exception as e:
                self.logger.debug(f"Request failed for {target}: {e}")

            # Detect technologies
            detected_tech = self.detect_technologies(target, headers, content, ports)

            # Get recommendations
            recommendations = self.get_technology_recommendations(detected_tech)

            return {
                "target": target,
                "detected_technologies": detected_tech,
                "recommendations": recommendations,
                "confidence_score": self._calculate_detection_confidence(detected_tech),
                "analysis_timestamp": time.time()
            }

        except Exception as e:
            self.logger.error(f"Comprehensive analysis failed: {e}")
            return {"error": str(e)}

    def _check_common_ports(self, hostname: str) -> List[int]:
        """Check common ports for service detection"""
        common_ports = [21, 22, 25, 53, 80, 110, 135, 139, 143, 443, 445, 993, 995, 3389]
        open_ports = []

        try:
            import socket
            socket.setdefaulttimeout(2)

            for port in common_ports:
                try:
                    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    result = sock.connect_ex((hostname, port))
                    if result == 0:
                        open_ports.append(port)
                    sock.close()
                except:
                    continue

        except Exception as e:
            self.logger.debug(f"Port check failed: {e}")

        return open_ports

    def _calculate_detection_confidence(self, detected_tech: Dict[str, List[str]]) -> float:
        """Calculate confidence score for technology detection"""
        if not detected_tech:
            return 0.0

        total_technologies = sum(len(techs) for techs in detected_tech.values())
        if total_technologies == 0:
            return 0.0

        # Base confidence per technology
        confidence_per_tech = 0.8

        # Bonus for multiple detection methods
        if len(detected_tech) > 1:
            confidence_per_tech += 0.1

        # Bonus for high-confidence technologies
        high_confidence_techs = ["WordPress", "Apache", "Nginx", "IIS"]
        high_conf_count = sum(1 for techs in detected_tech.values()
                            for tech in techs if tech in high_confidence_techs)

        confidence = min(confidence_per_tech * total_technologies + high_conf_count * 0.1, 1.0)
        return confidence


class RateLimitDetector:
    """Intelligent rate limiting detection and automatic timing adjustment"""

    def __init__(self):
        self.logger = get_logger("rate_limit_detector")
        self.rate_limit_patterns = self._initialize_rate_limit_patterns()

    def _initialize_rate_limit_patterns(self) -> Dict[str, Dict[str, Any]]:
        """Initialize rate limiting detection patterns"""
        return {
            "http_429": {
                "status_code": 429,
                "headers": ["Retry-After", "X-RateLimit"],
                "content_patterns": ["rate limit", "too many requests", "throttled"],
                "confidence": 0.95
            },
            "cloudflare": {
                "status_code": 429,
                "headers": ["CF-RAY", "Server: cloudflare"],
                "content_patterns": ["Please wait while we are checking your browser", "rate limit"],
                "confidence": 0.9
            },
            "akamai": {
                "status_code": 429,
                "headers": ["Server: AkamaiGHost"],
                "content_patterns": ["rate limit", "too many requests"],
                "confidence": 0.85
            },
            "aws_waf": {
                "status_code": 429,
                "headers": ["x-amzn-RequestId", "X-Amz-Cf-Id"],
                "content_patterns": ["Request blocked", "rate limit"],
                "confidence": 0.8
            },
            "generic": {
                "status_codes": [429, 503, 502],
                "content_patterns": [
                    "rate limit", "too many requests", "throttled", "blocked",
                    "please wait", "temporary block", "request limit exceeded"
                ],
                "confidence": 0.7
            }
        }

    def detect_rate_limiting(self, response_text: str, status_code: int,
                           headers: Dict[str, str] = None) -> Dict[str, Any]:
        """Detect rate limiting from HTTP response"""
        try:
            headers = headers or {}
            response_lower = response_text.lower()

            detection_result = {
                "rate_limited": False,
                "confidence": 0.0,
                "detected_by": "",
                "recommended_action": "",
                "wait_time": 0
            }

            # Check each pattern
            for pattern_name, pattern in self.rate_limit_patterns.items():
                confidence = 0.0
                matches = []

                # Check status code
                if "status_code" in pattern and status_code == pattern["status_code"]:
                    confidence += 0.3
                    matches.append("status_code")
                elif "status_codes" in pattern and status_code in pattern["status_codes"]:
                    confidence += 0.3
                    matches.append("status_code")

                # Check headers
                if "headers" in pattern:
                    for header_pattern in pattern["headers"]:
                        if any(header_pattern.lower() in h.lower() for h in headers.keys()):
                            confidence += 0.4
                            matches.append("header")
                            break

                # Check content patterns
                if "content_patterns" in pattern:
                    for content_pattern in pattern["content_patterns"]:
                        if content_pattern.lower() in response_lower:
                            confidence += 0.3
                            matches.append("content")
                            break

                # Apply pattern confidence multiplier
                confidence *= pattern.get("confidence", 0.7)

                if confidence > detection_result["confidence"]:
                    detection_result.update({
                        "rate_limited": confidence > 0.6,
                        "confidence": confidence,
                        "detected_by": pattern_name,
                        "matches": matches
                    })

            # Determine recommended action and wait time
            if detection_result["rate_limited"]:
                detection_result["recommended_action"], detection_result["wait_time"] = \
                    self._get_recommended_action(headers, response_text)

            return detection_result

        except Exception as e:
            self.logger.error(f"Rate limit detection failed: {e}")
            return {"rate_limited": False, "error": str(e)}

    def _get_recommended_action(self, headers: Dict[str, str], response_text: str) -> Tuple[str, int]:
        """Get recommended action and wait time for rate limiting"""
        # Check Retry-After header
        retry_after = headers.get("Retry-After")
        if retry_after:
            try:
                wait_time = int(retry_after)
                return "wait_retry_after", wait_time
            except:
                pass

        # Check X-RateLimit headers
        reset_time = headers.get("X-RateLimit-Reset")
        if reset_time:
            try:
                # Handle both timestamp and seconds formats
                if len(reset_time) > 10:  # Likely a timestamp
                    wait_time = max(int(reset_time) - int(time.time()), 0)
                else:  # Likely seconds
                    wait_time = int(reset_time)
                return "wait_rate_limit_reset", wait_time
            except:
                pass

        # Default recommendations based on response content
        response_lower = response_text.lower()

        if "cloudflare" in response_lower or "cf-ray" in headers.get("CF-RAY", "").lower():
            return "wait_cloudflare", 300  # 5 minutes
        elif "please wait" in response_lower:
            return "wait_generic", 60  # 1 minute
        elif "temporary" in response_lower:
            return "wait_temporary", 120  # 2 minutes
        else:
            return "wait_exponential_backoff", 30  # 30 seconds

    def adjust_timing(self, current_params: Dict[str, Any], profile: str) -> Dict[str, Any]:
        """Adjust timing parameters based on rate limiting detection"""
        adjusted_params = current_params.copy()

        timing_profiles = {
            "aggressive": {
                "delay": 0,
                "max_requests_per_minute": 120,
                "threads": 10,
                "timeout": 5
            },
            "normal": {
                "delay": 1,
                "max_requests_per_minute": 60,
                "threads": 5,
                "timeout": 10
            },
            "conservative": {
                "delay": 5,
                "max_requests_per_minute": 12,
                "threads": 1,
                "timeout": 30
            },
            "stealth": {
                "delay": 10,
                "max_requests_per_minute": 6,
                "threads": 1,
                "timeout": 60
            }
        }

        if profile in timing_profiles:
            profile_settings = timing_profiles[profile]
            adjusted_params.update(profile_settings)

            # Adjust tool-specific parameters
            if "gobuster" in current_params.get("tool", "").lower():
                adjusted_params["threads"] = min(profile_settings["threads"], 10)
            elif "nuclei" in current_params.get("tool", "").lower():
                adjusted_params["rate-limit"] = profile_settings["max_requests_per_minute"]
            elif "ffuf" in current_params.get("tool", "").lower():
                adjusted_params["rate"] = profile_settings["max_requests_per_minute"]

        return adjusted_params

    def get_adaptive_timing(self, recent_responses: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Get adaptive timing based on recent response analysis"""
        if not recent_responses:
            return self.adjust_timing({}, "normal")

        # Analyze recent responses for rate limiting patterns
        rate_limited_count = sum(1 for resp in recent_responses
                               if resp.get("status_code") == 429 or
                               "rate limit" in resp.get("content", "").lower())

        rate_limit_ratio = rate_limited_count / len(recent_responses)

        # Adjust timing based on rate limiting frequency
        if rate_limit_ratio > 0.5:
            return self.adjust_timing({}, "stealth")
        elif rate_limit_ratio > 0.2:
            return self.adjust_timing({}, "conservative")
        elif rate_limit_ratio > 0.1:
            return self.adjust_timing({}, "normal")
        else:
            return self.adjust_timing({}, "aggressive")

    def monitor_and_adapt(self, target: str, current_params: Dict[str, Any],
                         response_history: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Monitor responses and adapt timing parameters dynamically"""
        try:
            # Analyze recent responses
            recent_responses = response_history[-10:]  # Last 10 responses

            adaptive_timing = self.get_adaptive_timing(recent_responses)

            # Check for recent rate limiting
            recent_rate_limits = [r for r in recent_responses[-3:]  # Last 3 responses
                                if r.get("status_code") == 429]

            if recent_rate_limits:
                # Increase delay if recently rate limited
                adaptive_timing["delay"] = min(adaptive_timing.get("delay", 1) * 2, 300)
                adaptive_timing["threads"] = max(adaptive_timing.get("threads", 5) // 2, 1)

            # Apply adjustments
            adjusted_params = current_params.copy()
            adjusted_params.update(adaptive_timing)

            self.logger.debug(f"Adapted timing for {target}: {adaptive_timing}")
            return adjusted_params

        except Exception as e:
            self.logger.error(f"Adaptive timing failed: {e}")
            return current_params


# Global instances
technology_detector = TechnologyDetector()
rate_limit_detector = RateLimitDetector()