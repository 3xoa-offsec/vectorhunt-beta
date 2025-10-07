"""
Enhanced logging system with audit capabilities for VectorHunt AI.
Provides structured logging, audit trails, and security event tracking.
"""

import logging
import json
import os
import sys
from datetime import datetime
from typing import Dict, Any, Optional
from pathlib import Path
from logging.handlers import RotatingFileHandler, TimedRotatingFileHandler
from dataclasses import dataclass, asdict


@dataclass
class AuditEvent:
    """Audit event data structure."""
    timestamp: str
    user_id: Optional[str]
    action: str
    resource: str
    result: str
    ip_address: Optional[str] = None
    user_agent: Optional[str] = None
    session_id: Optional[str] = None
    risk_level: str = "LOW"
    details: Optional[Dict[str, Any]] = None


class SecurityFormatter(logging.Formatter):
    """Custom formatter for security-focused logging."""
    
    def format(self, record):
        # Add security context
        if not hasattr(record, 'security_context'):
            record.security_context = {}
        
        # Format timestamp
        record.timestamp = datetime.utcnow().isoformat()
        
        # Create structured log entry
        log_entry = {
            'timestamp': record.timestamp,
            'level': record.levelname,
            'logger': record.name,
            'message': record.getMessage(),
            'module': record.module,
            'function': record.funcName,
            'line': record.lineno,
            'security_context': record.security_context
        }
        
        # Add exception info if present
        if record.exc_info:
            log_entry['exception'] = self.formatException(record.exc_info)
        
        return json.dumps(log_entry, default=str)


class AuditLogger:
    """Specialized logger for audit events and security monitoring."""
    
    def __init__(self, log_dir: str = "logs"):
        self.log_dir = Path(log_dir)
        self.log_dir.mkdir(exist_ok=True)
        
        # Setup audit logger
        self.audit_logger = logging.getLogger("vectorhunt.audit")
        self.audit_logger.setLevel(logging.INFO)
        
        # Audit file handler
        audit_file = self.log_dir / "audit.log"
        audit_handler = TimedRotatingFileHandler(
            audit_file,
            when="midnight",
            interval=1,
            backupCount=90,
            encoding="utf-8"
        )
        audit_handler.setFormatter(SecurityFormatter())
        self.audit_logger.addHandler(audit_handler)
        
        # Security events logger
        self.security_logger = logging.getLogger("vectorhunt.security")
        self.security_logger.setLevel(logging.WARNING)
        
        security_file = self.log_dir / "security.log"
        security_handler = RotatingFileHandler(
            security_file,
            maxBytes=10*1024*1024,  # 10MB
            backupCount=10,
            encoding="utf-8"
        )
        security_handler.setFormatter(SecurityFormatter())
        self.security_logger.addHandler(security_handler)
    
    def log_audit_event(self, event: AuditEvent) -> None:
        """Log an audit event."""
        self.audit_logger.info(
            f"AUDIT: {event.action} on {event.resource}",
            extra={
                'security_context': asdict(event)
            }
        )
    
    def log_security_event(self, event_type: str, details: Dict[str, Any], 
                          risk_level: str = "MEDIUM") -> None:
        """Log a security event."""
        self.security_logger.warning(
            f"SECURITY: {event_type}",
            extra={
                'security_context': {
                    'event_type': event_type,
                    'risk_level': risk_level,
                    'details': details,
                    'timestamp': datetime.utcnow().isoformat()
                }
            }
        )
    
    def log_vulnerability_found(self, vuln_data: Dict[str, Any]) -> None:
        """Log vulnerability discovery."""
        event = AuditEvent(
            timestamp=datetime.utcnow().isoformat(),
            user_id=vuln_data.get('scanner_id'),
            action="VULNERABILITY_DISCOVERED",
            resource=vuln_data.get('target', 'unknown'),
            result="SUCCESS",
            risk_level=vuln_data.get('severity', 'MEDIUM').upper(),
            details=vuln_data
        )
        self.log_audit_event(event)
    
    def log_exploit_attempt(self, exploit_data: Dict[str, Any]) -> None:
        """Log exploitation attempt."""
        event = AuditEvent(
            timestamp=datetime.utcnow().isoformat(),
            user_id=exploit_data.get('agent_id'),
            action="EXPLOIT_ATTEMPT",
            resource=exploit_data.get('target', 'unknown'),
            result=exploit_data.get('result', 'UNKNOWN'),
            risk_level="HIGH",
            details=exploit_data
        )
        self.log_audit_event(event)


def setup_logging(config=None) -> None:
    """Setup comprehensive logging system."""
    log_dir = Path("logs")
    log_dir.mkdir(exist_ok=True)
    
    # Root logger configuration
    root_logger = logging.getLogger()
    
    # Get log level from config or environment
    if config and hasattr(config, 'log_level'):
        log_level = config.log_level.upper()
    else:
        log_level = os.getenv('LOG_LEVEL', 'INFO').upper()
    
    root_logger.setLevel(getattr(logging, log_level))
    
    # Console handler
    console_handler = logging.StreamHandler(sys.stdout)
    console_formatter = logging.Formatter(
        '%(asctime)s - %(name)s - %(levelname)s - %(message)s'
    )
    console_handler.setFormatter(console_formatter)
    
    # File handler
    file_handler = RotatingFileHandler(
        log_dir / "vectorhunt.log",
        maxBytes=50*1024*1024,  # 50MB
        backupCount=5,
        encoding="utf-8"
    )
    file_handler.setFormatter(SecurityFormatter())
    
    # Add handlers
    root_logger.addHandler(console_handler)
    root_logger.addHandler(file_handler)
    
    # Configure specific loggers
    logging.getLogger("urllib3").setLevel(logging.WARNING)
    logging.getLogger("requests").setLevel(logging.WARNING)
    
    # Performance logger
    perf_logger = logging.getLogger("vectorhunt.performance")
    perf_handler = TimedRotatingFileHandler(
        log_dir / "performance.log",
        when="midnight",
        interval=1,
        backupCount=30
    )
    perf_handler.setFormatter(SecurityFormatter())
    perf_logger.addHandler(perf_handler)


def get_logger(name: str) -> logging.Logger:
    """Get a configured logger instance."""
    return logging.getLogger(f"vectorhunt.{name}")


class PerformanceMonitor:
    """Performance monitoring and metrics collection."""
    
    def __init__(self):
        self.logger = get_logger("performance")
        self.metrics = {}
    
    def start_timer(self, operation: str) -> str:
        """Start timing an operation."""
        timer_id = f"{operation}_{datetime.utcnow().timestamp()}"
        self.metrics[timer_id] = {
            'operation': operation,
            'start_time': datetime.utcnow(),
            'status': 'running'
        }
        return timer_id
    
    def end_timer(self, timer_id: str, status: str = "completed") -> None:
        """End timing an operation."""
        if timer_id in self.metrics:
            metric = self.metrics[timer_id]
            metric['end_time'] = datetime.utcnow()
            metric['duration'] = (metric['end_time'] - metric['start_time']).total_seconds()
            metric['status'] = status
            
            self.logger.info(
                f"Performance: {metric['operation']} completed in {metric['duration']:.2f}s",
                extra={'security_context': metric}
            )
            
            del self.metrics[timer_id]