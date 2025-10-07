"""
Performance Monitor and Parameter Optimizer for VectorHunt AI - Advanced performance monitoring and optimization.
Provides automatic resource allocation and intelligent parameter optimization.
"""

import time
import psutil
import threading
from typing import Dict, List, Any, Optional, Callable
from dataclasses import dataclass, field
from datetime import datetime
from collections import deque

from .utils.logging import get_logger


@dataclass
class PerformanceMetrics:
    """Performance metrics data structure"""
    timestamp: datetime
    cpu_percent: float
    memory_percent: float
    disk_percent: float
    network_connections: int
    active_processes: int
    system_load: Optional[List[float]] = None

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary"""
        return {
            "timestamp": self.timestamp,
            "cpu_percent": self.cpu_percent,
            "memory_percent": self.memory_percent,
            "disk_percent": self.disk_percent,
            "network_connections": self.network_connections,
            "active_processes": self.active_processes,
            "system_load": self.system_load
        }


@dataclass
class OptimizationRule:
    """Parameter optimization rule"""
    condition: Callable[[Dict[str, Any]], bool]
    action: Callable[[Dict[str, Any]], Dict[str, Any]]
    priority: int
    description: str


class PerformanceMonitor:
    """Advanced performance monitoring with automatic resource allocation"""

    def __init__(self, history_size: int = 100):
        self.logger = get_logger("performance_monitor")
        self.history_size = history_size
        self.metrics_history: deque = deque(maxlen=history_size)
        self.monitoring_active = False
        self.monitor_thread: Optional[threading.Thread] = None
        self.lock = threading.Lock()

    def start_monitoring(self) -> None:
        """Start performance monitoring"""
        if self.monitoring_active:
            return

        self.monitoring_active = True
        self.monitor_thread = threading.Thread(target=self._monitor_loop, daemon=True)
        self.monitor_thread.start()
        self.logger.info("Performance monitoring started")

    def stop_monitoring(self) -> None:
        """Stop performance monitoring"""
        self.monitoring_active = False
        if self.monitor_thread:
            self.monitor_thread.join(timeout=5)
        self.logger.info("Performance monitoring stopped")

    def _monitor_loop(self) -> None:
        """Main monitoring loop"""
        while self.monitoring_active:
            try:
                metrics = self._collect_metrics()
                with self.lock:
                    self.metrics_history.append(metrics)
                time.sleep(10)  # Monitor every 10 seconds
            except Exception as e:
                self.logger.error(f"Monitoring error: {e}")
                time.sleep(30)  # Wait longer on error

    def _collect_metrics(self) -> PerformanceMetrics:
        """Collect current system performance metrics"""
        try:
            cpu_percent = psutil.cpu_percent(interval=1)
            memory = psutil.virtual_memory()
            disk = psutil.disk_usage('/')
            network_connections = len(psutil.net_connections())
            active_processes = len(psutil.pids())

            # Get system load if available
            try:
                system_load = list(psutil.getloadavg())
            except AttributeError:
                system_load = None

            return PerformanceMetrics(
                timestamp=datetime.now(),
                cpu_percent=cpu_percent,
                memory_percent=memory.percent,
                disk_percent=disk.percent,
                network_connections=network_connections,
                active_processes=active_processes,
                system_load=system_load
            )

        except Exception as e:
            self.logger.error(f"Failed to collect metrics: {e}")
            return PerformanceMetrics(
                timestamp=datetime.now(),
                cpu_percent=0.0,
                memory_percent=0.0,
                disk_percent=0.0,
                network_connections=0,
                active_processes=0
            )

    def get_current_usage(self) -> Dict[str, float]:
        """Get current system resource usage"""
        if not self.metrics_history:
            return self._collect_metrics().to_dict()

        with self.lock:
            latest = self.metrics_history[-1]

        return {
            "cpu_percent": latest.cpu_percent,
            "memory_percent": latest.memory_percent,
            "disk_percent": latest.disk_percent,
            "network_connections": latest.network_connections,
            "active_processes": latest.active_processes
        }

    def get_usage_trends(self) -> Dict[str, Any]:
        """Get resource usage trends over time"""
        if len(self.metrics_history) < 2:
            return {"error": "Insufficient data for trend analysis"}

        with self.lock:
            metrics = list(self.metrics_history)

        # Calculate trends
        cpu_trend = self._calculate_trend([m.cpu_percent for m in metrics])
        memory_trend = self._calculate_trend([m.memory_percent for m in metrics])
        network_trend = self._calculate_trend([m.network_connections for m in metrics])

        return {
            "cpu_trend": cpu_trend,
            "memory_trend": memory_trend,
            "network_trend": network_trend,
            "data_points": len(metrics),
            "time_span_minutes": (metrics[-1].timestamp - metrics[0].timestamp).total_seconds() / 60
        }

    def _calculate_trend(self, values: List[float]) -> Dict[str, Any]:
        """Calculate trend for a list of values"""
        if len(values) < 2:
            return {"direction": "stable", "magnitude": 0.0}

        # Simple linear trend
        n = len(values)
        x = list(range(n))
        y = values

        # Calculate slope
        sum_x = sum(x)
        sum_y = sum(y)
        sum_xy = sum(xi * yi for xi, yi in zip(x, y))
        sum_xx = sum(xi * xi for xi in x)

        slope = (n * sum_xy - sum_x * sum_y) / (n * sum_xx - sum_x * sum_x) if (n * sum_xx - sum_x * sum_x) != 0 else 0

        # Determine direction
        if slope > 0.1:
            direction = "increasing"
        elif slope < -0.1:
            direction = "decreasing"
        else:
            direction = "stable"

        return {
            "direction": direction,
            "magnitude": abs(slope),
            "current_value": values[-1],
            "average_value": sum(values) / len(values)
        }

    def get_performance_summary(self) -> Dict[str, Any]:
        """Get comprehensive performance summary"""
        current = self.get_current_usage()
        trends = self.get_usage_trends()

        # Determine system health
        health_score = self._calculate_health_score(current)

        # Generate recommendations
        recommendations = self._generate_recommendations(current, trends, health_score)

        return {
            "current_usage": current,
            "trends": trends,
            "health_score": health_score,
            "health_status": self._get_health_status(health_score),
            "recommendations": recommendations,
            "timestamp": datetime.now()
        }

    def _calculate_health_score(self, current_usage: Dict[str, float]) -> float:
        """Calculate system health score (0-100)"""
        score = 100.0

        # CPU usage penalty
        if current_usage["cpu_percent"] > 90:
            score -= 30
        elif current_usage["cpu_percent"] > 75:
            score -= 15
        elif current_usage["cpu_percent"] > 50:
            score -= 5

        # Memory usage penalty
        if current_usage["memory_percent"] > 90:
            score -= 30
        elif current_usage["memory_percent"] > 80:
            score -= 15
        elif current_usage["memory_percent"] > 60:
            score -= 5

        # Disk usage penalty
        if current_usage["disk_percent"] > 95:
            score -= 20
        elif current_usage["disk_percent"] > 85:
            score -= 10

        return max(0, score)

    def _get_health_status(self, health_score: float) -> str:
        """Get health status based on score"""
        if health_score >= 80:
            return "excellent"
        elif health_score >= 60:
            return "good"
        elif health_score >= 40:
            return "fair"
        elif health_score >= 20:
            return "poor"
        else:
            return "critical"

    def _generate_recommendations(self, current: Dict[str, float], trends: Dict[str, Any],
                                health_score: float) -> List[str]:
        """Generate performance recommendations"""
        recommendations = []

        # CPU recommendations
        if current["cpu_percent"] > 80:
            recommendations.append("High CPU usage detected - consider reducing thread count or adding delays")
        elif trends.get("cpu_trend", {}).get("direction") == "increasing":
            recommendations.append("CPU usage trending upward - monitor closely")

        # Memory recommendations
        if current["memory_percent"] > 85:
            recommendations.append("High memory usage - consider reducing concurrent operations")
        elif current["memory_percent"] > 70:
            recommendations.append("Moderate memory usage - monitor for potential issues")

        # Network recommendations
        if current["network_connections"] > 100:
            recommendations.append("High network connection count - consider rate limiting")

        # General recommendations based on health
        if health_score < 50:
            recommendations.append("System health is poor - consider pausing intensive operations")
        elif health_score < 70:
            recommendations.append("System health is fair - optimize resource usage")

        if not recommendations:
            recommendations.append("System performance is good - no immediate action required")

        return recommendations


class ParameterOptimizer:
    """Advanced parameter optimization system with intelligent context-aware selection"""

    def __init__(self):
        self.logger = get_logger("parameter_optimizer")
        self.optimization_rules: List[OptimizationRule] = []
        self.performance_history: Dict[str, List[Dict[str, Any]]] = {}
        self._initialize_rules()

    def _initialize_rules(self) -> None:
        """Initialize optimization rules"""
        # CPU usage rules
        self.optimization_rules.append(OptimizationRule(
            condition=lambda params: params.get("cpu_percent", 0) > 80,
            action=self._reduce_cpu_intensity,
            priority=10,
            description="Reduce CPU-intensive operations when CPU usage is high"
        ))

        # Memory usage rules
        self.optimization_rules.append(OptimizationRule(
            condition=lambda params: params.get("memory_percent", 0) > 85,
            action=self._reduce_memory_usage,
            priority=9,
            description="Reduce memory usage when memory is critically high"
        ))

        # Network rate limiting rules
        self.optimization_rules.append(OptimizationRule(
            condition=lambda params: params.get("rate_limited", False),
            action=self._apply_rate_limiting,
            priority=8,
            description="Apply rate limiting when rate limited"
        ))

        # Technology-specific optimizations
        self.optimization_rules.append(OptimizationRule(
            condition=lambda params: "wordpress" in params.get("technologies", []),
            action=self._optimize_wordpress_params,
            priority=5,
            description="Apply WordPress-specific optimizations"
        ))

        self.optimization_rules.append(OptimizationRule(
            condition=lambda params: "php" in params.get("technologies", []),
            action=self._optimize_php_params,
            priority=5,
            description="Apply PHP-specific optimizations"
        ))

        # Tool-specific optimizations
        self.optimization_rules.append(OptimizationRule(
            condition=lambda params: params.get("tool") == "nuclei",
            action=self._optimize_nuclei_params,
            priority=3,
            description="Optimize Nuclei parameters"
        ))

        self.optimization_rules.append(OptimizationRule(
            condition=lambda params: params.get("tool") == "sqlmap",
            action=self._optimize_sqlmap_params,
            priority=3,
            description="Optimize SQLMap parameters"
        ))

    def optimize_parameters_advanced(self, tool: str, target_profile: Dict[str, Any],
                                   context: Dict[str, Any] = None) -> Dict[str, Any]:
        """Optimize tool parameters based on target profile and system context"""
        context = context or {}
        base_params = {"target": target_profile.get("target", "")}

        # Get base parameters for tool
        base_params.update(self._get_base_parameters(tool, target_profile))

        # Apply technology optimizations
        detected_tech = target_profile.get("technologies", {})
        base_params = self._apply_technology_optimizations(tool, base_params, detected_tech)

        # Apply profile-based optimizations
        profile = context.get("profile", "balanced")
        base_params = self._apply_profile_optimizations(tool, base_params, profile)

        # Apply system resource optimizations
        system_resources = context.get("system_resources", {})
        base_params = self._apply_resource_optimizations(base_params, system_resources)

        # Apply context-specific optimizations
        base_params = self._apply_context_optimizations(base_params, context)

        self.logger.debug(f"Optimized parameters for {tool}: {base_params}")
        return base_params

    def _get_base_parameters(self, tool: str, target_profile: Dict[str, Any]) -> Dict[str, Any]:
        """Get base parameters for a tool"""
        base_params = {}

        if tool == "nmap":
            base_params = {
                "scan_type": "-sV -sC",
                "ports": "80,443,8080,8443",
                "timing": "T3"
            }
        elif tool == "nuclei":
            base_params = {
                "severity": "critical,high,medium",
                "rate-limit": 150,
                "timeout": 10
            }
        elif tool == "gobuster":
            base_params = {
                "mode": "dir",
                "wordlist": "/usr/share/wordlists/dirb/common.txt",
                "threads": 10
            }
        elif tool == "sqlmap":
            base_params = {
                "batch": True,
                "level": 3,
                "risk": 2
            }
        elif tool == "ffuf":
            base_params = {
                "match-codes": "200,204,301,302,307,401,403",
                "rate": 100
            }

        return base_params

    def _apply_technology_optimizations(self, tool: str, params: Dict[str, Any],
                                      detected_tech: Dict[str, List[str]]) -> Dict[str, Any]:
        """Apply technology-specific optimizations"""
        optimized = params.copy()

        # WordPress optimizations
        if "WordPress" in detected_tech.get("cms", []):
            if tool == "nuclei":
                optimized["tags"] = "wordpress"
            elif tool == "wpscan":
                optimized["enumerate"] = "u,p,t,tt"

        # PHP optimizations
        if "PHP" in detected_tech.get("programming_languages", []):
            if tool == "sqlmap":
                optimized["dbms"] = "mysql"
            elif tool == "nikto":
                optimized["tuning"] = "3"  # PHP-specific tests

        # ASP.NET optimizations
        if "ASP.NET" in detected_tech.get("programming_languages", []):
            if tool == "sqlmap":
                optimized["dbms"] = "mssql"

        # Apache optimizations
        if "Apache" in detected_tech.get("web_servers", []):
            if tool == "nikto":
                optimized["tuning"] = "1"  # Apache-specific tests

        # Nginx optimizations
        if "Nginx" in detected_tech.get("web_servers", []):
            if tool == "nuclei":
                optimized["tags"] = "nginx"

        return optimized

    def _apply_profile_optimizations(self, tool: str, params: Dict[str, Any], profile: str) -> Dict[str, Any]:
        """Apply profile-based optimizations"""
        optimized = params.copy()

        if profile == "aggressive":
            if "threads" in optimized:
                optimized["threads"] = min(optimized["threads"] * 2, 50)
            if "rate" in optimized:
                optimized["rate"] = min(optimized["rate"] * 2, 500)
            if "rate-limit" in optimized:
                optimized["rate-limit"] = min(optimized["rate-limit"] * 2, 300)

        elif profile == "conservative":
            if "threads" in optimized:
                optimized["threads"] = max(optimized["threads"] // 2, 1)
            if "rate" in optimized:
                optimized["rate"] = max(optimized["rate"] // 2, 10)
            if "rate-limit" in optimized:
                optimized["rate-limit"] = max(optimized["rate-limit"] // 2, 10)

        elif profile == "stealth":
            if "threads" in optimized:
                optimized["threads"] = 1
            if "rate" in optimized:
                optimized["rate"] = 5
            if "rate-limit" in optimized:
                optimized["rate-limit"] = 10
            if "delay" not in optimized:
                optimized["delay"] = 5

        return optimized

    def _apply_resource_optimizations(self, params: Dict[str, Any],
                                    system_resources: Dict[str, float]) -> Dict[str, Any]:
        """Apply system resource-based optimizations"""
        optimized = params.copy()

        # High CPU usage - reduce threads
        if system_resources.get("cpu_percent", 0) > 80:
            if "threads" in optimized:
                optimized["threads"] = max(optimized["threads"] // 2, 1)
            if "rate-limit" in optimized:
                optimized["rate-limit"] = max(optimized["rate-limit"] // 2, 10)

        # High memory usage - reduce concurrent operations
        if system_resources.get("memory_percent", 0) > 85:
            if "threads" in optimized:
                optimized["threads"] = 1
            if "bulk-size" in optimized:
                optimized["bulk-size"] = max(optimized["bulk-size"] // 4, 1)

        # High network connections - add delays
        if system_resources.get("network_connections", 0) > 50:
            if "delay" not in optimized:
                optimized["delay"] = 2
            else:
                optimized["delay"] = min(optimized["delay"] * 1.5, 10)

        return optimized

    def _apply_context_optimizations(self, params: Dict[str, Any], context: Dict[str, Any]) -> Dict[str, Any]:
        """Apply context-specific optimizations"""
        optimized = params.copy()

        # Time constraints
        if context.get("time_limit"):
            time_limit = context["time_limit"]
            if time_limit < 300:  # Less than 5 minutes
                optimized["quick"] = True
                if "threads" in optimized:
                    optimized["threads"] = min(optimized["threads"], 5)

        # Stealth requirements
        if context.get("stealth", False):
            optimized["stealth"] = True
            optimized["delay"] = optimized.get("delay", 1) * 2
            if "threads" in optimized:
                optimized["threads"] = 1

        # Previous failures
        if context.get("previous_failures"):
            failure_count = len(context["previous_failures"])
            if failure_count > 2:
                # Be more conservative after multiple failures
                if "threads" in optimized:
                    optimized["threads"] = max(optimized["threads"] // 2, 1)
                if "timeout" in optimized:
                    optimized["timeout"] = optimized.get("timeout", 10) * 2

        return optimized

    def handle_tool_failure(self, tool: str, error_output: str, exit_code: int,
                          current_params: Dict[str, Any]) -> Dict[str, Any]:
        """Handle tool failure and suggest parameter adjustments"""
        self.logger.info(f"Handling failure for {tool}: exit_code={exit_code}")

        # Record failure in history
        if tool not in self.performance_history:
            self.performance_history[tool] = []

        self.performance_history[tool].append({
            "timestamp": datetime.now(),
            "error_output": error_output,
            "exit_code": exit_code,
            "params": current_params.copy(),
            "failure": True
        })

        # Analyze failure and suggest adjustments
        adjusted_params = current_params.copy()

        # Common failure patterns and fixes
        error_lower = error_output.lower()

        if "timeout" in error_lower or "timed out" in error_lower:
            adjusted_params["timeout"] = current_params.get("timeout", 10) * 2
            adjusted_params["retry_count"] = current_params.get("retry_count", 0) + 1

        elif "rate limit" in error_lower or "too many requests" in error_lower:
            adjusted_params["delay"] = current_params.get("delay", 1) * 2
            adjusted_params["rate_limit"] = current_params.get("rate_limit", 100) // 2

        elif "connection refused" in error_lower or "connection reset" in error_lower:
            adjusted_params["retry_count"] = current_params.get("retry_count", 0) + 1
            adjusted_params["delay"] = current_params.get("delay", 1) + 1

        elif "permission denied" in error_lower or "access denied" in error_lower:
            adjusted_params["sudo"] = True

        elif "out of memory" in error_lower or "memory" in error_lower:
            if "threads" in adjusted_params:
                adjusted_params["threads"] = max(adjusted_params["threads"] // 2, 1)
            adjusted_params["memory_limit"] = "512m"

        # Tool-specific failure handling
        if tool == "nuclei" and exit_code == 1:
            adjusted_params["rate-limit"] = current_params.get("rate-limit", 150) // 2

        elif tool == "sqlmap" and "connection" in error_lower:
            adjusted_params["proxy"] = None  # Remove proxy if causing issues

        return adjusted_params

    def _reduce_cpu_intensity(self, params: Dict[str, Any]) -> Dict[str, Any]:
        """Reduce CPU-intensive operations"""
        optimized = params.copy()

        if "threads" in optimized:
            optimized["threads"] = max(optimized["threads"] // 2, 1)

        if "rate" in optimized:
            optimized["rate"] = max(optimized["rate"] // 2, 10)

        if "concurrent" in optimized:
            optimized["concurrent"] = max(optimized["concurrent"] // 2, 1)

        return optimized

    def _reduce_memory_usage(self, params: Dict[str, Any]) -> Dict[str, Any]:
        """Reduce memory usage"""
        optimized = params.copy()

        if "threads" in optimized:
            optimized["threads"] = 1

        if "bulk-size" in optimized:
            optimized["bulk-size"] = max(optimized["bulk-size"] // 4, 1)

        if "memory-limit" not in optimized:
            optimized["memory-limit"] = "256m"

        return optimized

    def _apply_rate_limiting(self, params: Dict[str, Any]) -> Dict[str, Any]:
        """Apply rate limiting parameters"""
        optimized = params.copy()

        optimized["delay"] = optimized.get("delay", 1) * 2
        optimized["rate-limit"] = optimized.get("rate-limit", 100) // 2
        optimized["threads"] = max(optimized.get("threads", 5) // 2, 1)

        return optimized

    def _optimize_wordpress_params(self, params: Dict[str, Any]) -> Dict[str, Any]:
        """Optimize parameters for WordPress targets"""
        optimized = params.copy()

        if params.get("tool") == "nuclei":
            optimized["tags"] = "wordpress"
        elif params.get("tool") == "wpscan":
            optimized["enumerate"] = "u,p,t"

        return optimized

    def _optimize_php_params(self, params: Dict[str, Any]) -> Dict[str, Any]:
        """Optimize parameters for PHP applications"""
        optimized = params.copy()

        if params.get("tool") == "sqlmap":
            optimized["dbms"] = "mysql"
        elif params.get("tool") == "nikto":
            optimized["tuning"] = "3"

        return optimized

    def _optimize_nuclei_params(self, params: Dict[str, Any]) -> Dict[str, Any]:
        """Optimize Nuclei-specific parameters"""
        optimized = params.copy()

        # Adjust based on system resources
        system_resources = params.get("system_resources", {})

        if system_resources.get("cpu_percent", 0) > 70:
            optimized["threads"] = max(optimized.get("threads", 25) // 2, 1)

        if system_resources.get("memory_percent", 0) > 80:
            optimized["bulk-size"] = max(optimized.get("bulk-size", 25) // 2, 1)

        return optimized

    def _optimize_sqlmap_params(self, params: Dict[str, Any]) -> Dict[str, Any]:
        """Optimize SQLMap-specific parameters"""
        optimized = params.copy()

        # Be more conservative by default
        if "level" not in optimized:
            optimized["level"] = 3
        if "risk" not in optimized:
            optimized["risk"] = 2

        # Adjust based on context
        if params.get("quick", False):
            optimized["level"] = 1
            optimized["risk"] = 1

        return optimized

    def get_optimization_stats(self) -> Dict[str, Any]:
        """Get optimization statistics"""
        total_optimizations = sum(len(history) for history in self.performance_history.values())

        tool_stats = {}
        for tool, history in self.performance_history.items():
            failures = len([h for h in history if h.get("failure")])
            tool_stats[tool] = {
                "total_runs": len(history),
                "failures": failures,
                "success_rate": (len(history) - failures) / len(history) if history else 0
            }

        return {
            "total_optimizations": total_optimizations,
            "tools_optimized": tool_stats,
            "active_rules": len(self.optimization_rules)
        }


# Global instances
performance_monitor = PerformanceMonitor()
parameter_optimizer = ParameterOptimizer()
