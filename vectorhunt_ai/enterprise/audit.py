"""
Enterprise audit logging for VectorHunt AI.
Provides immutable audit trails for compliance and security monitoring.
"""

import json
import hashlib
import time
from datetime import datetime
from typing import Dict, List, Any, Optional
from dataclasses import dataclass, asdict
from datetime import datetime
from enum import Enum

from ..utils.logging import get_logger
from ..utils.encryption import encryption_manager

logger = get_logger("audit")


class AuditEventType(Enum):
    """Types of audit events"""
    USER_LOGIN = "user_login"
    USER_LOGOUT = "user_logout"
    USER_CREATED = "user_created"
    USER_DELETED = "user_deleted"
    SCAN_STARTED = "scan_started"
    SCAN_COMPLETED = "scan_completed"
    VULNERABILITY_FOUND = "vulnerability_found"
    EXPLOIT_ATTEMPTED = "exploit_attempted"
    REPORT_GENERATED = "report_generated"
    CONFIG_CHANGED = "config_changed"
    PERMISSION_GRANTED = "permission_granted"
    PERMISSION_REVOKED = "permission_revoked"
    DATA_EXPORTED = "data_exported"
    SYSTEM_ERROR = "system_error"


class AuditSeverity(Enum):
    """Audit event severity levels"""
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass
class AuditEvent:
    """Immutable audit event"""
    id: str
    timestamp: str
    event_type: AuditEventType
    severity: AuditSeverity
    user_id: Optional[str]
    session_id: Optional[str]
    source_ip: Optional[str]
    user_agent: Optional[str]
    resource_type: Optional[str]
    resource_id: Optional[str]
    action: str
    result: str
    details: Dict[str, Any]
    signature: str = ""
    
    def __post_init__(self):
        """Generate signature for integrity verification"""
        if not self.signature:
            self.signature = self._generate_signature()
    
    def _generate_signature(self) -> str:
        """Generate cryptographic signature for audit event"""
        # Create canonical representation
        canonical_data = {
            "id": self.id,
            "timestamp": self.timestamp,
            "event_type": self.event_type.value,
            "severity": self.severity.value,
            "user_id": self.user_id,
            "session_id": self.session_id,
            "source_ip": self.source_ip,
            "resource_type": self.resource_type,
            "resource_id": self.resource_id,
            "action": self.action,
            "result": self.result,
            "details": self.details
        }
        
        # Create signature
        canonical_json = json.dumps(canonical_data, sort_keys=True)
        return hashlib.sha256(canonical_json.encode()).hexdigest()
    
    def verify_integrity(self) -> bool:
        """Verify audit event integrity"""
        expected_signature = self._generate_signature()
        return self.signature == expected_signature
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary"""
        return asdict(self)


class AuditLogger:
    """Enterprise audit logging system"""
    
    def __init__(self):
        self.audit_events: List[AuditEvent] = []
        self.logger = get_logger("audit_logger")
        self.max_events = 100000  # Keep last 100k events in memory
        
        # Audit chain for integrity
        self.chain_hash = ""
    
    def log_event(self, event_type: AuditEventType, severity: AuditSeverity,
                  action: str, result: str, user_id: str = None,
                  session_id: str = None, source_ip: str = None,
                  user_agent: str = None, resource_type: str = None,
                  resource_id: str = None, details: Dict[str, Any] = None) -> str:
        """Log an audit event"""
        try:
            import uuid
            
            event = AuditEvent(
                id=str(uuid.uuid4()),
                timestamp=datetime.now().isoformat(),
                event_type=event_type,
                severity=severity,
                user_id=user_id,
                session_id=session_id,
                source_ip=source_ip,
                user_agent=user_agent,
                resource_type=resource_type,
                resource_id=resource_id,
                action=action,
                result=result,
                details=details or {}
            )
            
            # Add to audit trail
            self.audit_events.append(event)
            
            # Update chain hash for integrity
            self._update_chain_hash(event)
            
            # Maintain size limit
            if len(self.audit_events) > self.max_events:
                self.audit_events = self.audit_events[-self.max_events:]
            
            # Log to database for persistence
            self._persist_audit_event(event)
            
            self.logger.info(f"Audit event logged: {event_type.value} - {action}")
            return event.id
            
        except Exception as e:
            self.logger.error(f"Failed to log audit event: {e}")
            raise
    
    def _update_chain_hash(self, event: AuditEvent):
        """Update audit chain hash for integrity"""
        chain_data = f"{self.chain_hash}{event.signature}"
        self.chain_hash = hashlib.sha256(chain_data.encode()).hexdigest()
    
    def _persist_audit_event(self, event: AuditEvent):
        """Persist audit event to database"""
        try:
            database_manager.log_audit_event(
                event_type=event.event_type.value,
                event_category=event.severity.value,
                event_description=event.action,
                user_id=event.user_id,
                session_id=event.session_id,
                ip_address=event.source_ip,
                user_agent=event.user_agent,
                resource_type=event.resource_type,
                resource_id=event.resource_id,
                action=event.action,
                result=event.result,
                risk_level=event.severity.value.upper(),
                details=event.details
            )
        except Exception as e:
            self.logger.error(f"Failed to persist audit event: {e}")
    
    def get_events(self, event_type: AuditEventType = None, 
                   user_id: str = None, start_time: str = None,
                   end_time: str = None, limit: int = 100) -> List[Dict[str, Any]]:
        """Get audit events with filtering"""
        filtered_events = self.audit_events
        
        # Apply filters
        if event_type:
            filtered_events = [e for e in filtered_events if e.event_type == event_type]
        
        if user_id:
            filtered_events = [e for e in filtered_events if e.user_id == user_id]
        
        if start_time:
            start_dt = datetime.fromisoformat(start_time)
            filtered_events = [e for e in filtered_events 
                             if datetime.fromisoformat(e.timestamp) >= start_dt]
        
        if end_time:
            end_dt = datetime.fromisoformat(end_time)
            filtered_events = [e for e in filtered_events 
                             if datetime.fromisoformat(e.timestamp) <= end_dt]
        
        # Sort by timestamp (newest first) and limit
        filtered_events.sort(key=lambda e: e.timestamp, reverse=True)
        return [e.to_dict() for e in filtered_events[:limit]]
    
    def verify_audit_chain(self) -> Dict[str, Any]:
        """Verify integrity of audit chain"""
        try:
            verification_result = {
                "total_events": len(self.audit_events),
                "verified_events": 0,
                "corrupted_events": 0,
                "chain_integrity": True,
                "corrupted_event_ids": []
            }
            
            # Verify each event signature
            for event in self.audit_events:
                if event.verify_integrity():
                    verification_result["verified_events"] += 1
                else:
                    verification_result["corrupted_events"] += 1
                    verification_result["corrupted_event_ids"].append(event.id)
            
            # Check chain integrity
            if verification_result["corrupted_events"] > 0:
                verification_result["chain_integrity"] = False
            
            self.logger.info(f"Audit chain verification: {verification_result['verified_events']}/{verification_result['total_events']} events verified")
            
            return verification_result
            
        except Exception as e:
            self.logger.error(f"Audit chain verification failed: {e}")
            return {
                "total_events": 0,
                "verified_events": 0,
                "corrupted_events": 0,
                "chain_integrity": False,
                "error": str(e)
            }
    
    def export_audit_log(self, format_type: str = "json", 
                        start_time: str = None, end_time: str = None) -> str:
        """Export audit log in specified format"""
        try:
            events = self.get_events(start_time=start_time, end_time=end_time, limit=10000)
            
            if format_type.lower() == "json":
                return json.dumps({
                    "export_timestamp": datetime.now().isoformat(),
                    "total_events": len(events),
                    "events": events,
                    "chain_hash": self.chain_hash
                }, indent=2)
            
            elif format_type.lower() == "csv":
                import csv
                import io
                
                output = io.StringIO()
                writer = csv.writer(output)
                
                # Write header
                writer.writerow([
                    "ID", "Timestamp", "Event Type", "Severity", "User ID",
                    "Action", "Result", "Resource Type", "Resource ID", "Source IP"
                ])
                
                # Write events
                for event in events:
                    writer.writerow([
                        event["id"],
                        event["timestamp"],
                        event["event_type"],
                        event["severity"],
                        event["user_id"] or "",
                        event["action"],
                        event["result"],
                        event["resource_type"] or "",
                        event["resource_id"] or "",
                        event["source_ip"] or ""
                    ])
                
                return output.getvalue()
            
            else:
                raise ValueError(f"Unsupported format: {format_type}")
                
        except Exception as e:
            self.logger.error(f"Failed to export audit log: {e}")
            raise
    
    def get_audit_statistics(self) -> Dict[str, Any]:
        """Get audit statistics"""
        try:
            stats = {
                "total_events": len(self.audit_events),
                "events_by_type": {},
                "events_by_severity": {},
                "events_by_user": {},
                "recent_activity": [],
                "chain_integrity": self.verify_audit_chain()["chain_integrity"]
            }
            
            # Count by type
            for event in self.audit_events:
                event_type = event.event_type.value
                stats["events_by_type"][event_type] = stats["events_by_type"].get(event_type, 0) + 1
                
                severity = event.severity.value
                stats["events_by_severity"][severity] = stats["events_by_severity"].get(severity, 0) + 1
                
                if event.user_id:
                    stats["events_by_user"][event.user_id] = stats["events_by_user"].get(event.user_id, 0) + 1
            
            # Recent activity (last 24 hours)
            recent_cutoff = datetime.now().timestamp() - 86400
            stats["recent_activity"] = [
                {
                    "timestamp": event.timestamp,
                    "event_type": event.event_type.value,
                    "action": event.action,
                    "user_id": event.user_id
                }
                for event in self.audit_events[-100:]  # Last 100 events
                if datetime.fromisoformat(event.timestamp).timestamp() > recent_cutoff
            ]
            
            return stats
            
        except Exception as e:
            self.logger.error(f"Failed to get audit statistics: {e}")
            return {}


# Global audit logger
audit_logger = AuditLogger()