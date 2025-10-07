"""
Intelligent Error Handler for VectorHunt AI - Advanced error handling with automatic recovery strategies.
Provides AI-powered error classification, recovery suggestions, and graceful degradation.
"""

import time
import psutil
from typing import Dict, List, Any, Optional, Set
from enum import Enum
from dataclasses import dataclass, field
from datetime import datetime

from .utils.logging import get_logger


class ErrorType(Enum):
    """Enumeration of different error types for intelligent classification"""
    NETWORK_ERROR = "network_error"
    TIMEOUT_ERROR = "timeout_error"
    PERMISSION_ERROR = "permission_error"
    RESOURCE_ERROR = "resource_error"
    CONFIGURATION_ERROR = "configuration_error"
    DEPENDENCY_ERROR = "dependency_error"
    RATE_LIMIT_ERROR = "rate_limit_error"
    AUTHENTICATION_ERROR = "authentication_error"
    PARSING_ERROR = "parsing_error"
    VALIDATION_ERROR = "validation_error"
    UNKNOWN_ERROR = "unknown_error"


class RecoveryAction(Enum):
    """Enumeration of possible recovery actions"""
    RETRY = "retry"
    PARAMETER_ADJUSTMENT = "parameter_adjustment"
    ALTERNATIVE_TOOL = "alternative_tool"
    RESOURCE_ALLOCATION = "resource_allocation"
    CONFIGURATION_FIX = "configuration_fix"
    MANUAL_INTERVENTION = "manual_intervention"
    SKIP_OPERATION = "skip_operation"


@dataclass
class ErrorContext:
    """Context information about an error occurrence"""
    tool_name: str
    error_message: str
    error_type: ErrorType
    timestamp: datetime = field(default_factory=datetime.now)
    attempt_count: int = 1
    system_resources: Dict[str, Any] = field(default_factory=dict)
    tool_parameters: Dict[str, Any] = field(default_factory=dict)
    target_info: Dict[str, Any] = field(default_factory=dict)


@dataclass
class RecoveryStrategy:
    """Recovery strategy with success probability and requirements"""
    action: RecoveryAction
    description: str
    success_probability: float
    estimated_time: int  # seconds
    required_resources: Dict[str, Any] = field(default_factory=dict)
    parameter_adjustments: Dict[str, Any] = field(default_factory=dict)
    alternative_tools: List[str] = field(default_factory=list)


class IntelligentErrorHandler:
    """Advanced error handling with automatic recovery strategies"""

    def __init__(self):
        self.logger = get_logger("error_handler")
        self.error_history: List[ErrorContext] = []
        self.recovery_history: List[Dict[str, Any]] = []

        # Initialize error patterns and recovery strategies
        self.error_patterns = self._initialize_error_patterns()
        self.recovery_strategies = self._initialize_recovery_strategies()
        self.tool_alternatives = self._initialize_tool_alternatives()
        self.parameter_adjustments = self._initialize_parameter_adjustments()

    def _initialize_error_patterns(self) -> Dict[str, ErrorType]:
        """Initialize error pattern matching for classification"""
        return {
            # Network errors
            "connection refused": ErrorType.NETWORK_ERROR,
            "connection timeout": ErrorType.TIMEOUT_ERROR,
            "connection reset": ErrorType.NETWORK_ERROR,
            "network unreachable": ErrorType.NETWORK_ERROR,
            "dns resolution": ErrorType.NETWORK_ERROR,

            # Timeout errors
            "timeout": ErrorType.TIMEOUT_ERROR,
            "timed out": ErrorType.TIMEOUT_ERROR,
            "operation timed out": ErrorType.TIMEOUT_ERROR,

            # Permission errors
            "permission denied": ErrorType.PERMISSION_ERROR,
            "access denied": ErrorType.PERMISSION_ERROR,
            "insufficient privileges": ErrorType.PERMISSION_ERROR,
            "authentication failed": ErrorType.AUTHENTICATION_ERROR,

            # Resource errors
            "out of memory": ErrorType.RESOURCE_ERROR,
            "disk full": ErrorType.RESOURCE_ERROR,
            "no space left": ErrorType.RESOURCE_ERROR,
            "cpu limit exceeded": ErrorType.RESOURCE_ERROR,

            # Configuration errors
            "invalid configuration": ErrorType.CONFIGURATION_ERROR,
            "missing parameter": ErrorType.CONFIGURATION_ERROR,
            "invalid syntax": ErrorType.CONFIGURATION_ERROR,

            # Rate limiting
            "rate limit": ErrorType.RATE_LIMIT_ERROR,
            "too many requests": ErrorType.RATE_LIMIT_ERROR,
            "throttled": ErrorType.RATE_LIMIT_ERROR,

            # Parsing errors
            "parse error": ErrorType.PARSING_ERROR,
            "invalid json": ErrorType.PARSING_ERROR,
            "malformed": ErrorType.PARSING_ERROR,
        }

    def _initialize_recovery_strategies(self) -> Dict[ErrorType, List[RecoveryStrategy]]:
        """Initialize recovery strategies for different error types"""
        return {
            ErrorType.NETWORK_ERROR: [
                RecoveryStrategy(
                    action=RecoveryAction.RETRY,
                    description="Retry with exponential backoff",
                    success_probability=0.7,
                    estimated_time=30,
                    parameter_adjustments={"retry_count": 3, "backoff_factor": 2}
                ),
                RecoveryStrategy(
                    action=RecoveryAction.ALTERNATIVE_TOOL,
                    description="Switch to alternative network tool",
                    success_probability=0.8,
                    estimated_time=10,
                    alternative_tools=["curl", "wget", "httpx"]
                )
            ],

            ErrorType.TIMEOUT_ERROR: [
                RecoveryStrategy(
                    action=RecoveryAction.PARAMETER_ADJUSTMENT,
                    description="Increase timeout values",
                    success_probability=0.6,
                    estimated_time=5,
                    parameter_adjustments={"timeout": 60, "retry_count": 2}
                ),
                RecoveryStrategy(
                    action=RecoveryAction.RESOURCE_ALLOCATION,
                    description="Allocate more resources for timeout operations",
                    success_probability=0.5,
                    estimated_time=15,
                    required_resources={"cpu_cores": 2, "memory_mb": 512}
                )
            ],

            ErrorType.PERMISSION_ERROR: [
                RecoveryStrategy(
                    action=RecoveryAction.CONFIGURATION_FIX,
                    description="Check and fix permissions",
                    success_probability=0.9,
                    estimated_time=20,
                    parameter_adjustments={"sudo": True}
                ),
                RecoveryStrategy(
                    action=RecoveryAction.MANUAL_INTERVENTION,
                    description="Requires manual permission setup",
                    success_probability=0.0,
                    estimated_time=300
                )
            ],

            ErrorType.RATE_LIMIT_ERROR: [
                RecoveryStrategy(
                    action=RecoveryAction.PARAMETER_ADJUSTMENT,
                    description="Implement rate limiting and delays",
                    success_probability=0.8,
                    estimated_time=10,
                    parameter_adjustments={"delay": 5, "max_requests_per_minute": 30}
                ),
                RecoveryStrategy(
                    action=RecoveryAction.RETRY,
                    description="Retry with progressive delays",
                    success_probability=0.6,
                    estimated_time=60,
                    parameter_adjustments={"retry_count": 5, "backoff_factor": 1.5}
                )
            ],

            ErrorType.RESOURCE_ERROR: [
                RecoveryStrategy(
                    action=RecoveryAction.RESOURCE_ALLOCATION,
                    description="Reduce resource-intensive operations",
                    success_probability=0.7,
                    estimated_time=10,
                    parameter_adjustments={"threads": 1, "memory_limit": "256m"}
                ),
                RecoveryStrategy(
                    action=RecoveryAction.SKIP_OPERATION,
                    description="Skip resource-intensive operations",
                    success_probability=1.0,
                    estimated_time=0
                )
            ]
        }

    def _initialize_tool_alternatives(self) -> Dict[str, List[str]]:
        """Initialize alternative tools for failed operations"""
        return {
            "nmap": ["masscan", "rustscan", "unicornscan"],
            "gobuster": ["dirsearch", "feroxbuster", "dirb"],
            "nuclei": ["nikto", "nessus", "openvas"],
            "sqlmap": ["nosqlmap", "mongoaudit"],
            "hydra": ["medusa", "patator", "crowbar"],
            "metasploit": ["cobaltstrike", "empire"],
            "burpsuite": ["zap", "postman"],
            "wireshark": ["tcpdump", "tshark"]
        }

    def _initialize_parameter_adjustments(self) -> Dict[str, Dict[ErrorType, Dict[str, Any]]]:
        """Initialize parameter adjustments for different error types"""
        return {
            "nmap": {
                ErrorType.TIMEOUT_ERROR: {"timeout": 300, "min-rate": 100},
                ErrorType.RATE_LIMIT_ERROR: {"timing": "T2", "max-retries": 1},
                ErrorType.RESOURCE_ERROR: {"threads": 1, "max-hostgroup": 1}
            },
            "nuclei": {
                ErrorType.TIMEOUT_ERROR: {"timeout": 10, "rate-limit": 50},
                ErrorType.RATE_LIMIT_ERROR: {"bulk-size": 10, "rate-limit": 20},
                ErrorType.RESOURCE_ERROR: {"threads": 4, "memory-limit": "128m"}
            },
            "sqlmap": {
                ErrorType.TIMEOUT_ERROR: {"timeout": 30, "retries": 2},
                ErrorType.RATE_LIMIT_ERROR: {"delay": 2, "safe-freq": 10},
                ErrorType.RESOURCE_ERROR: {"threads": 1, "memory-limit": "256m"}
            }
        }

    def classify_error(self, error_message: str, exception: Exception = None) -> ErrorType:
        """Classify an error message into an error type"""
        error_lower = error_message.lower()

        # Check for known error patterns
        for pattern, error_type in self.error_patterns.items():
            if pattern in error_lower:
                return error_type

        # Check exception type for additional classification
        if exception:
            exception_type = type(exception).__name__.lower()
            if "timeout" in exception_type:
                return ErrorType.TIMEOUT_ERROR
            elif "permission" in exception_type or "access" in exception_type:
                return ErrorType.PERMISSION_ERROR
            elif "connection" in exception_type:
                return ErrorType.NETWORK_ERROR

        return ErrorType.UNKNOWN_ERROR

    def handle_tool_failure(self, tool: str, error: Exception, context: Dict[str, Any]) -> RecoveryStrategy:
        """Handle tool failure and suggest recovery strategy"""
        error_message = str(error)
        error_type = self.classify_error(error_message, error)

        # Create error context
        error_context = ErrorContext(
            tool_name=tool,
            error_message=error_message,
            error_type=error_type,
            system_resources=self._get_system_resources(),
            tool_parameters=context.get("parameters", {}),
            target_info=context.get("target", {})
        )

        # Add to history
        self.error_history.append(error_context)

        # Select best recovery strategy
        strategy = self._select_best_strategy(error_type, context)

        self.logger.info(f"Error classified as {error_type.value} for {tool}, suggesting {strategy.action.value}")
        return strategy

    def _select_best_strategy(self, error_type: ErrorType, context: Dict[str, Any]) -> RecoveryStrategy:
        """Select the best recovery strategy based on error type and context"""
        strategies = self.recovery_strategies.get(error_type, [])

        if not strategies:
            # Default fallback strategy
            return RecoveryStrategy(
                action=RecoveryAction.MANUAL_INTERVENTION,
                description="Manual intervention required",
                success_probability=0.0,
                estimated_time=300
            )

        # Select strategy based on context
        best_strategy = strategies[0]
        max_score = 0

        for strategy in strategies:
            score = strategy.success_probability

            # Adjust score based on system resources
            system_resources = self._get_system_resources()
            if strategy.required_resources:
                resource_score = self._check_resource_compatibility(strategy.required_resources, system_resources)
                score *= resource_score

            # Adjust score based on attempt history
            attempt_count = context.get("attempt_count", 1)
            if attempt_count > 1:
                score *= (0.8 ** (attempt_count - 1))  # Exponential decay

            if score > max_score:
                max_score = score
                best_strategy = strategy

        return best_strategy

    def auto_adjust_parameters(self, tool: str, error_type: ErrorType, original_params: Dict[str, Any]) -> Dict[str, Any]:
        """Automatically adjust parameters based on error type"""
        adjustments = self.parameter_adjustments.get(tool, {}).get(error_type, {})

        if not adjustments:
            return original_params

        adjusted_params = original_params.copy()
        adjusted_params.update(adjustments)

        self.logger.debug(f"Adjusted parameters for {tool}: {adjustments}")
        return adjusted_params

    def get_alternative_tool(self, failed_tool: str, context: Dict[str, Any]) -> Optional[str]:
        """Get alternative tool for failed operation"""
        alternatives = self.tool_alternatives.get(failed_tool, [])

        if not alternatives:
            return None

        # Select alternative based on context
        target_type = context.get("target_type", "")
        objective = context.get("objective", "")

        # Simple selection logic - can be enhanced with AI
        for alt_tool in alternatives:
            if target_type in ["web", "api"] and alt_tool in ["httpx", "curl", "burpsuite"]:
                return alt_tool
            elif target_type in ["network", "host"] and alt_tool in ["masscan", "rustscan"]:
                return alt_tool

        return alternatives[0] if alternatives else None

    def escalate_to_human(self, context: ErrorContext, urgency: str = "medium") -> Dict[str, Any]:
        """Escalate error to human intervention with suggestions"""
        suggestions = self._get_human_suggestions(context)

        escalation_data = {
            "error_context": context,
            "urgency": urgency,
            "suggestions": suggestions,
            "system_info": self._get_system_resources(),
            "error_history": self._get_recent_errors(5),
            "timestamp": datetime.now()
        }

        self.logger.warning(f"Escalating error to human intervention: {context.error_message}")
        return escalation_data

    def _get_human_suggestions(self, context: ErrorContext) -> List[str]:
        """Generate human-readable suggestions for error resolution"""
        suggestions = []

        if context.error_type == ErrorType.PERMISSION_ERROR:
            suggestions.extend([
                "Check file permissions and ownership",
                "Verify user has sudo privileges if required",
                "Review SELinux/AppArmor policies",
                "Check if target requires authentication"
            ])

        elif context.error_type == ErrorType.NETWORK_ERROR:
            suggestions.extend([
                "Verify network connectivity to target",
                "Check firewall rules and port accessibility",
                "Try alternative network interfaces",
                "Consider VPN or proxy configuration"
            ])

        elif context.error_type == ErrorType.TIMEOUT_ERROR:
            suggestions.extend([
                "Increase timeout values in configuration",
                "Check network latency and bandwidth",
                "Reduce concurrent operations",
                "Consider asynchronous processing"
            ])

        elif context.error_type == ErrorType.RATE_LIMIT_ERROR:
            suggestions.extend([
                "Implement request throttling",
                "Add delays between requests",
                "Use API keys if available",
                "Consider premium service tiers"
            ])

        else:
            suggestions.append("Review error logs and system configuration")
            suggestions.append("Check tool documentation for known issues")
            suggestions.append("Consider alternative tools or approaches")

        return suggestions

    def _get_system_resources(self) -> Dict[str, Any]:
        """Get current system resource information"""
        try:
            return {
                "cpu_percent": psutil.cpu_percent(interval=1),
                "memory_percent": psutil.virtual_memory().percent,
                "disk_percent": psutil.disk_usage('/').percent,
                "network_connections": len(psutil.net_connections()),
                "load_average": psutil.getloadavg() if hasattr(psutil, 'getloadavg') else None
            }
        except Exception as e:
            self.logger.debug(f"Failed to get system resources: {e}")
            return {}

    def _check_resource_compatibility(self, required: Dict[str, Any], available: Dict[str, Any]) -> float:
        """Check if required resources are compatible with available resources"""
        compatibility_score = 1.0

        # Check CPU requirements
        if "cpu_cores" in required:
            # Simplified check - in real implementation, check actual core count
            compatibility_score *= 0.8

        # Check memory requirements
        if "memory_mb" in required:
            available_memory = psutil.virtual_memory().available / (1024 * 1024)  # MB
            if available_memory < required["memory_mb"]:
                compatibility_score *= 0.5

        return compatibility_score

    def _get_recent_errors(self, limit: int = 10) -> List[ErrorContext]:
        """Get recent error history"""
        return self.error_history[-limit:] if self.error_history else []

    def get_error_statistics(self) -> Dict[str, Any]:
        """Get comprehensive error statistics"""
        if not self.error_history:
            return {"total_errors": 0, "error_types": {}, "recovery_success_rate": 0.0}

        total_errors = len(self.error_history)
        error_types = {}

        for error in self.error_history:
            error_type = error.error_type.value
            error_types[error_type] = error_types.get(error_type, 0) + 1

        # Calculate recovery success rate
        successful_recoveries = len([r for r in self.recovery_history if r.get("success", False)])
        recovery_success_rate = successful_recoveries / len(self.recovery_history) if self.recovery_history else 0.0

        return {
            "total_errors": total_errors,
            "error_types": error_types,
            "recovery_success_rate": recovery_success_rate,
            "most_common_error": max(error_types.items(), key=lambda x: x[1]) if error_types else None,
            "error_trends": self._analyze_error_trends()
        }

    def _analyze_error_trends(self) -> Dict[str, Any]:
        """Analyze error trends over time"""
        if len(self.error_history) < 2:
            return {"trend": "insufficient_data"}

        # Simple trend analysis - can be enhanced
        recent_errors = self.error_history[-10:]
        error_counts = {}

        for error in recent_errors:
            hour = error.timestamp.hour
            error_counts[hour] = error_counts.get(hour, 0) + 1

        peak_hour = max(error_counts.items(), key=lambda x: x[1])[0] if error_counts else None

        return {
            "peak_error_hour": peak_hour,
            "error_frequency": len(recent_errors) / max(1, (recent_errors[-1].timestamp - recent_errors[0].timestamp).total_seconds() / 3600)
        }


# Global error handler instance
error_handler = IntelligentErrorHandler()