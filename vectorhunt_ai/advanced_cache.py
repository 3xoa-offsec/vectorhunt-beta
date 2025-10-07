"""
Advanced Cache System for VectorHunt AI - Intelligent caching with TTL and LRU eviction.
Provides high-performance caching for command results and analysis data.
"""

import time
import hashlib
import threading
from typing import Dict, List, Any, Optional, Tuple
from dataclasses import dataclass, field
from datetime import datetime
from collections import OrderedDict

from .utils.logging import get_logger


@dataclass
class CacheEntry:
    """Represents a cache entry with metadata"""
    key: str
    value: Any
    ttl: int  # Time to live in seconds
    created_at: float = field(default_factory=time.time)
    last_accessed: float = field(default_factory=time.time)
    access_count: int = 0
    size_bytes: int = 0

    def is_expired(self) -> bool:
        """Check if the entry has expired"""
        return time.time() - self.created_at > self.ttl

    def touch(self) -> None:
        """Update last accessed time and increment access count"""
        self.last_accessed = time.time()
        self.access_count += 1

    def calculate_size(self) -> int:
        """Calculate approximate memory size of the entry"""
        # Rough estimation
        size = len(self.key.encode('utf-8')) + self.ttl  # key + ttl
        if isinstance(self.value, (str, bytes)):
            size += len(self.value) if isinstance(self.value, (str, bytes)) else 0
        elif isinstance(self.value, dict):
            size += sum(len(str(k)) + len(str(v)) for k, v in self.value.items())
        elif isinstance(self.value, list):
            size += sum(len(str(item)) for item in self.value)
        return size


class AdvancedCache:
    """Advanced caching system with intelligent TTL and LRU eviction"""

    def __init__(self, max_size: int = 1000, default_ttl: int = 3600, cleanup_interval: int = 300):
        self.logger = get_logger("advanced_cache")

        self.max_size = max_size
        self.default_ttl = default_ttl
        self.cleanup_interval = cleanup_interval

        # Core storage
        self.cache: OrderedDict[str, CacheEntry] = OrderedDict()
        self.cache_lock = threading.Lock()

        # Statistics
        self.hits = 0
        self.misses = 0
        self.evictions = 0
        self.total_entries = 0

        # Background cleanup
        self.cleanup_thread: Optional[threading.Thread] = None
        self.cleanup_active = True

        # Start cleanup thread
        self._start_cleanup_thread()

    def _start_cleanup_thread(self) -> None:
        """Start background cleanup thread"""
        self.cleanup_thread = threading.Thread(target=self._cleanup_worker, daemon=True)
        self.cleanup_thread.start()

    def _cleanup_worker(self) -> None:
        """Background worker for cache cleanup"""
        while self.cleanup_active:
            try:
                time.sleep(self.cleanup_interval)
                self._cleanup_expired()
                self._enforce_size_limit()
            except Exception as e:
                self.logger.error(f"Cache cleanup error: {e}")

    def get(self, key: str) -> Any:
        """Get value from cache"""
        with self.cache_lock:
            if key in self.cache:
                entry = self.cache[key]

                if entry.is_expired():
                    # Remove expired entry
                    del self.cache[key]
                    self.misses += 1
                    return None

                # Move to end (most recently used)
                self.cache.move_to_end(key)
                entry.touch()

                self.hits += 1
                return entry.value
            else:
                self.misses += 1
                return None

    def set(self, key: str, value: Any, ttl: int = None) -> None:
        """Set value in cache with optional TTL"""
        if ttl is None:
            ttl = self.default_ttl

        entry = CacheEntry(
            key=key,
            value=value,
            ttl=ttl
        )
        entry.size_bytes = entry.calculate_size()

        with self.cache_lock:
            # Check if key already exists
            if key in self.cache:
                # Update existing entry
                old_entry = self.cache[key]
                self.cache[key] = entry
                self.cache.move_to_end(key)
            else:
                # Add new entry
                self.cache[key] = entry
                self.cache.move_to_end(key)
                self.total_entries += 1

                # Check size limit
                if len(self.cache) > self.max_size:
                    self._evict_lru()

    def delete(self, key: str) -> bool:
        """Delete key from cache"""
        with self.cache_lock:
            if key in self.cache:
                del self.cache[key]
                self.total_entries -= 1
                return True
            return False

    def clear(self) -> None:
        """Clear all cache entries"""
        with self.cache_lock:
            self.cache.clear()
            self.total_entries = 0
            self.hits = 0
            self.misses = 0
            self.evictions = 0
        self.logger.info("Cache cleared")

    def _evict_lru(self) -> None:
        """Evict least recently used entry"""
        if self.cache:
            lru_key, lru_entry = self.cache.popitem(last=False)  # Remove first (LRU)
            self.evictions += 1
            self.total_entries -= 1
            self.logger.debug(f"Evicted LRU entry: {lru_key}")

    def _cleanup_expired(self) -> None:
        """Remove expired entries"""
        with self.cache_lock:
            expired_keys = [key for key, entry in self.cache.items() if entry.is_expired()]

            for key in expired_keys:
                del self.cache[key]
                self.total_entries -= 1

            if expired_keys:
                self.logger.debug(f"Cleaned up {len(expired_keys)} expired entries")

    def _enforce_size_limit(self) -> None:
        """Enforce maximum cache size"""
        with self.cache_lock:
            while len(self.cache) > self.max_size:
                self._evict_lru()

    def get_stats(self) -> Dict[str, Any]:
        """Get cache statistics"""
        with self.cache_lock:
            total_size = sum(entry.size_bytes for entry in self.cache.values())

            return {
                "entries": len(self.cache),
                "max_size": self.max_size,
                "total_size_bytes": total_size,
                "hits": self.hits,
                "misses": self.misses,
                "hit_rate": self.hits / (self.hits + self.misses) if (self.hits + self.misses) > 0 else 0,
                "evictions": self.evictions,
                "total_entries_ever": self.total_entries,
                "oldest_entry_age": self._get_oldest_entry_age(),
                "newest_entry_age": self._get_newest_entry_age()
            }

    def _get_oldest_entry_age(self) -> float:
        """Get age of oldest entry in seconds"""
        if not self.cache:
            return 0

        oldest_time = min(entry.created_at for entry in self.cache.values())
        return time.time() - oldest_time

    def _get_newest_entry_age(self) -> float:
        """Get age of newest entry in seconds"""
        if not self.cache:
            return 0

        newest_time = max(entry.created_at for entry in self.cache.values())
        return time.time() - newest_time

    def get_advanced_stats(self) -> Dict[str, Any]:
        """Get advanced cache statistics and analytics"""
        basic_stats = self.get_stats()

        with self.cache_lock:
            # Access pattern analysis
            access_counts = [entry.access_count for entry in self.cache.values()]
            avg_access_count = sum(access_counts) / len(access_counts) if access_counts else 0

            # TTL distribution
            ttl_values = [entry.ttl for entry in self.cache.values()]
            avg_ttl = sum(ttl_values) / len(ttl_values) if ttl_values else 0

            # Size distribution
            sizes = [entry.size_bytes for entry in self.cache.values()]
            avg_size = sum(sizes) / len(sizes) if sizes else 0

            # Most accessed entries
            most_accessed = sorted(
                [(key, entry.access_count) for key, entry in self.cache.items()],
                key=lambda x: x[1],
                reverse=True
            )[:10]

            # Largest entries
            largest_entries = sorted(
                [(key, entry.size_bytes) for key, entry in self.cache.items()],
                key=lambda x: x[1],
                reverse=True
            )[:10]

            return {
                **basic_stats,
                "avg_access_count": avg_access_count,
                "avg_ttl_seconds": avg_ttl,
                "avg_entry_size_bytes": avg_size,
                "most_accessed_entries": most_accessed,
                "largest_entries": largest_entries,
                "cache_utilization_percent": (len(self.cache) / self.max_size) * 100,
                "memory_efficiency": basic_stats["hit_rate"] / (basic_stats["total_size_bytes"] / 1024 / 1024) if basic_stats["total_size_bytes"] > 0 else 0
            }

    def preload_cache(self, data: Dict[str, Any], ttl: int = None) -> None:
        """Preload cache with multiple entries"""
        for key, value in data.items():
            self.set(key, value, ttl)

        self.logger.info(f"Preloaded cache with {len(data)} entries")

    def export_cache(self) -> Dict[str, Any]:
        """Export cache contents for backup/serialization"""
        with self.cache_lock:
            export_data = {}
            for key, entry in self.cache.items():
                if not entry.is_expired():
                    export_data[key] = {
                        "value": entry.value,
                        "ttl": entry.ttl,
                        "created_at": entry.created_at,
                        "last_accessed": entry.last_accessed,
                        "access_count": entry.access_count
                    }

            return {
                "metadata": {
                    "export_time": time.time(),
                    "total_entries": len(export_data),
                    "cache_config": {
                        "max_size": self.max_size,
                        "default_ttl": self.default_ttl
                    }
                },
                "entries": export_data
            }

    def import_cache(self, import_data: Dict[str, Any]) -> None:
        """Import cache contents from backup"""
        entries = import_data.get("entries", {})

        for key, entry_data in entries.items():
            # Recreate entry
            entry = CacheEntry(
                key=key,
                value=entry_data["value"],
                ttl=entry_data["ttl"],
                created_at=entry_data.get("created_at", time.time()),
                last_accessed=entry_data.get("last_accessed", time.time()),
                access_count=entry_data.get("access_count", 0)
            )
            entry.size_bytes = entry.calculate_size()

            with self.cache_lock:
                self.cache[key] = entry
                self.cache.move_to_end(key)

        self.logger.info(f"Imported {len(entries)} cache entries")

    def shutdown(self) -> None:
        """Shutdown the cache system"""
        self.logger.info("Shutting down advanced cache...")
        self.cleanup_active = False

        if self.cleanup_thread and self.cleanup_thread.is_alive():
            self.cleanup_thread.join(timeout=5)

        self.clear()
        self.logger.info("Cache shutdown complete")

    def __len__(self) -> int:
        """Get number of entries in cache"""
        with self.cache_lock:
            return len(self.cache)

    def __contains__(self, key: str) -> bool:
        """Check if key exists in cache"""
        with self.cache_lock:
            return key in self.cache and not self.cache[key].is_expired()

    def keys(self) -> List[str]:
        """Get all valid (non-expired) keys"""
        with self.cache_lock:
            return [key for key, entry in self.cache.items() if not entry.is_expired()]


# Global advanced cache instance
advanced_cache = AdvancedCache()