"""
Database management for VectorHunt AI platform.
Handles scan results, reports, and operational data using SQLAlchemy.
"""

import json
import uuid
from datetime import datetime, timedelta
from typing import Dict, List, Any, Optional
from sqlalchemy import create_engine, Column, String, Integer, Float, DateTime, Text, Boolean
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker, Session

from sqlalchemy.types import TypeDecorator, CHAR
from sqlalchemy.dialects.postgresql import UUID as PG_UUID

# --- Custom GUID type for cross-database compatibility ---
class GUID(TypeDecorator):
    """Platform-independent GUID type."""
    impl = CHAR
    cache_ok = True

    def load_dialect_impl(self, dialect):
        if dialect.name == 'postgresql':
            return dialect.type_descriptor(PG_UUID(as_uuid=True))
        else:
            return dialect.type_descriptor(CHAR(32))

    def process_bind_param(self, value, dialect):
        if value is None:
            return value
        elif dialect.name == 'postgresql':
            return str(value)
        else:
            if not isinstance(value, uuid.UUID):
                return "%.32x" % uuid.UUID(value).int
            else:
                # hexstring
                return "%.32x" % value.int

    def process_result_value(self, value, dialect):
        if value is None:
            return value
        else:
            if not isinstance(value, uuid.UUID):
                value = uuid.UUID(value)
            return value

try:
    from sqlalchemy import JSON
    POSTGRESQL_AVAILABLE = True
except ImportError:
    # Fallback for SQLite
    JSON = Text
    POSTGRESQL_AVAILABLE = False

from .utils.logging import get_logger
from .config import config

logger = get_logger("database")

Base = declarative_base()


class ScanResult(Base):
    """Scan result model"""
    __tablename__ = "scan_results"
    
    id = Column(GUID, primary_key=True, default=uuid.uuid4)
        
    target = Column(String(255), nullable=False, index=True)
    scan_type = Column(String(100), nullable=False)
    tool_name = Column(String(100), nullable=False)
    status = Column(String(50), nullable=False, default="pending")
    started_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    completed_at = Column(DateTime, nullable=True)
    execution_time = Column(Float, nullable=True)
    
    # Results and metadata
    stdout = Column(Text, nullable=True)
    stderr = Column(Text, nullable=True)
    return_code = Column(Integer, nullable=True)
    vulnerabilities_found = Column(Integer, default=0)
    
    # JSON fields for flexible data storage
    parameters = Column(JSON, nullable=True)
    results = Column(JSON, nullable=True)
    scan_metadata = Column(JSON, nullable=True)
    
    # Audit fields
    created_by = Column(String(100), nullable=True)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    updated_at = Column(DateTime, nullable=False, default=datetime.utcnow, onupdate=datetime.utcnow)


class Vulnerability(Base):
    """Vulnerability model"""
    __tablename__ = "vulnerabilities"
    
    id = Column(GUID, primary_key=True, default=uuid.uuid4)
        
    name = Column(String(255), nullable=False)
    description = Column(Text, nullable=True)
    severity = Column(String(20), nullable=False, index=True)
    category = Column(String(100), nullable=False, index=True)
    
    # Vulnerability details
    cve_id = Column(String(20), nullable=True, index=True)
    cvss_score = Column(Float, nullable=True)
    cvss_vector = Column(String(255), nullable=True)
    
    # Target information
    target = Column(String(255), nullable=False, index=True)
    target_type = Column(String(50), nullable=False)
    affected_component = Column(String(255), nullable=True)
    
    # Discovery information
    discovered_by_tool = Column(String(100), nullable=False)
    scan_result_id = Column(GUID, nullable=True)
    
    # Exploitation information
    exploitable = Column(Boolean, default=False)
    exploit_available = Column(Boolean, default=False)
    exploit_complexity = Column(String(20), nullable=True)
    
    # Remediation
    remediation = Column(Text, nullable=True)
    remediation_priority = Column(String(20), nullable=True)
    
    # JSON fields
    technical_details = Column(JSON, nullable=True)
    references = Column(JSON, nullable=True)
    tags = Column(JSON, nullable=True)
    vuln_metadata = Column(JSON, nullable=True)
    
    # Audit fields
    discovered_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    verified_at = Column(DateTime, nullable=True)
    resolved_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    updated_at = Column(DateTime, nullable=False, default=datetime.utcnow, onupdate=datetime.utcnow)


class Report(Base):
    """Report model"""
    __tablename__ = "reports"
    
    id = Column(GUID, primary_key=True, default=uuid.uuid4)
        
    name = Column(String(255), nullable=False)
    description = Column(Text, nullable=True)
    report_type = Column(String(50), nullable=False)
    
    # Report metadata
    target = Column(String(255), nullable=False, index=True)
    scan_ids = Column(JSON, nullable=True)  # List of scan result IDs
    vulnerability_ids = Column(JSON, nullable=True)  # List of vulnerability IDs
    
    # Report content
    executive_summary = Column(Text, nullable=True)
    technical_findings = Column(JSON, nullable=True)
    recommendations = Column(JSON, nullable=True)
    
    # Statistics
    total_vulnerabilities = Column(Integer, default=0)
    critical_count = Column(Integer, default=0)
    high_count = Column(Integer, default=0)
    medium_count = Column(Integer, default=0)
    low_count = Column(Integer, default=0)
    info_count = Column(Integer, default=0)
    
    # Report generation
    template_used = Column(String(100), nullable=True)
    format_type = Column(String(20), nullable=False, default="html")
    file_path = Column(String(500), nullable=True)
    
    # Audit fields
    generated_by = Column(String(100), nullable=True)
    generated_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    updated_at = Column(DateTime, nullable=False, default=datetime.utcnow, onupdate=datetime.utcnow)


class Target(Base):
    """Target model for tracking scanned targets"""
    __tablename__ = "targets"
    
    id = Column(GUID, primary_key=True, default=uuid.uuid4)
        
    name = Column(String(255), nullable=False, unique=True, index=True)
    description = Column(Text, nullable=True)
    target_type = Column(String(50), nullable=False)
    
    # Target details
    ip_addresses = Column(JSON, nullable=True)
    domains = Column(JSON, nullable=True)
    ports = Column(JSON, nullable=True)
    technologies = Column(JSON, nullable=True)
    
    # Risk assessment
    risk_level = Column(String(20), nullable=True, index=True)
    attack_surface_score = Column(Float, nullable=True)
    last_scan_date = Column(DateTime, nullable=True)
    
    # Status
    active = Column(Boolean, default=True)
    
    # Audit fields
    created_by = Column(String(100), nullable=True)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    updated_at = Column(DateTime, nullable=False, default=datetime.utcnow, onupdate=datetime.utcnow)


class AuditLog(Base):
    """Audit log model for tracking all system activities"""
    __tablename__ = "audit_logs"
    
    id = Column(GUID, primary_key=True, default=uuid.uuid4)
        
    timestamp = Column(DateTime, nullable=False, default=datetime.utcnow, index=True)
    
    # Event details
    event_type = Column(String(100), nullable=False, index=True)
    event_category = Column(String(50), nullable=False, index=True)
    event_description = Column(Text, nullable=False)
    
    # User and session
    user_id = Column(String(100), nullable=True, index=True)
    session_id = Column(String(100), nullable=True)
    ip_address = Column(String(45), nullable=True)
    user_agent = Column(String(500), nullable=True)
    
    # Resource and action
    resource_type = Column(String(100), nullable=True)
    resource_id = Column(String(100), nullable=True)
    action = Column(String(100), nullable=False)
    result = Column(String(50), nullable=False)
    
    # Risk and security
    risk_level = Column(String(20), nullable=False, default="LOW")
    security_impact = Column(String(20), nullable=True)
    
    # Additional data
    details = Column(JSON, nullable=True)
    
    # Audit trail
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)


class DatabaseManager:
    """Database manager for VectorHunt AI platform"""
    
    def __init__(self):
        self.logger = get_logger("database_manager")
        self.engine = None
        self.SessionLocal = None
        self._initialize_database()
    
    def _initialize_database(self):
        """Initialize database connection and create tables"""
        try:
            # Create database engine
            if config.database.db_type == "sqlite":
                self.engine = create_engine(
                    config.database_url,
                    echo=config.debug
                )
            else:
                self.engine = create_engine(
                    config.database_url,
                    pool_size=config.database.pool_size,
                    max_overflow=config.database.max_overflow,
                    echo=config.debug
                )
            
            # Create session factory
            self.SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=self.engine)
            
            # Create all tables
            Base.metadata.create_all(bind=self.engine)
            
            self.logger.info("Database initialized successfully")
            
        except Exception as e:
            self.logger.error(f"Failed to initialize database: {e}")
            raise
    
    def get_session(self) -> Session:
        """Get database session"""
        return self.SessionLocal()
    
    def create_scan_result(self, target: str, scan_type: str, tool_name: str, 
                          parameters: Dict[str, Any] = None, created_by: str = None) -> str:
        """Create a new scan result record"""
        try:
            with self.get_session() as session:
                scan_result = ScanResult(
                    target=target,
                    scan_type=scan_type,
                    tool_name=tool_name,
                    parameters=parameters or {},
                    created_by=created_by
                )
                
                session.add(scan_result)
                session.commit()
                
                self.logger.info(f"Created scan result: {scan_result.id} for {target}")
                return str(scan_result.id)
                
        except Exception as e:
            self.logger.error(f"Failed to create scan result: {e}")
            raise
    
    def update_scan_result(self, scan_id: str, status: str = None, stdout: str = None, 
                          stderr: str = None, return_code: int = None, 
                          vulnerabilities_found: int = None, results: Dict[str, Any] = None) -> bool:
        """Update scan result with execution data"""
        try:
            with self.get_session() as session:
                scan_result = session.query(ScanResult).filter(ScanResult.id == scan_id).first()
                
                if not scan_result:
                    self.logger.error(f"Scan result not found: {scan_id}")
                    return False
                
                # Update fields
                if status is not None:
                    scan_result.status = status
                if stdout is not None:
                    scan_result.stdout = stdout
                if stderr is not None:
                    scan_result.stderr = stderr
                if return_code is not None:
                    scan_result.return_code = return_code
                if vulnerabilities_found is not None:
                    scan_result.vulnerabilities_found = vulnerabilities_found
                if results is not None:
                    scan_result.results = results
                
                # Set completion time if status is completed or failed
                if status in ["completed", "failed"]:
                    scan_result.completed_at = datetime.utcnow()
                    if scan_result.started_at:
                        scan_result.execution_time = (scan_result.completed_at - scan_result.started_at).total_seconds()
                
                session.commit()
                
                self.logger.debug(f"Updated scan result: {scan_id}")
                return True
                
        except Exception as e:
            self.logger.error(f"Failed to update scan result {scan_id}: {e}")
            return False
    
    def create_vulnerability(self, name: str, description: str, severity: str, 
                           category: str, target: str, discovered_by_tool: str,
                           scan_result_id: str = None, vuln_metadata: Dict[str, Any] = None, **kwargs) -> str:
        """Create a new vulnerability record"""
        try:
            with self.get_session() as session:
                vulnerability = Vulnerability(
                    name=name,
                    description=description,
                    severity=severity,
                    category=category,
                    target=target,
                    discovered_by_tool=discovered_by_tool,
                    scan_result_id=scan_result_id,
                    vuln_metadata=vuln_metadata,
                    **kwargs
                )
                
                session.add(vulnerability)
                session.commit()
                
                self.logger.info(f"Created vulnerability: {vulnerability.id} - {name}")
                return str(vulnerability.id)
                
        except Exception as e:
            self.logger.error(f"Failed to create vulnerability: {e}")
            raise
    
    def get_vulnerabilities_by_target(self, target: str, severity: str = None) -> List[Dict[str, Any]]:
        """Get vulnerabilities for a specific target"""
        try:
            with self.get_session() as session:
                query = session.query(Vulnerability).filter(Vulnerability.target == target)
                
                if severity:
                    query = query.filter(Vulnerability.severity == severity)
                
                vulnerabilities = query.order_by(Vulnerability.discovered_at.desc()).all()
                
                return [self._vulnerability_to_dict(vuln) for vuln in vulnerabilities]
                
        except Exception as e:
            self.logger.error(f"Failed to get vulnerabilities for {target}: {e}")
            return []
    
    def get_scan_results(self, target: str = None, tool_name: str = None, 
                        status: str = None, limit: int = 100) -> List[Dict[str, Any]]:
        """Get scan results with optional filtering"""
        try:
            with self.get_session() as session:
                query = session.query(ScanResult)
                
                if target:
                    query = query.filter(ScanResult.target == target)
                if tool_name:
                    query = query.filter(ScanResult.tool_name == tool_name)
                if status:
                    query = query.filter(ScanResult.status == status)
                
                scan_results = query.order_by(ScanResult.started_at.desc()).limit(limit).all()
                
                return [self._scan_result_to_dict(scan) for scan in scan_results]
                
        except Exception as e:
            self.logger.error(f"Failed to get scan results: {e}")
            return []
    
    def create_report(self, name: str, description: str, report_type: str, 
                     target: str, scan_ids: List[str] = None, 
                     vulnerability_ids: List[str] = None, **kwargs) -> str:
        """Create a new report"""
        try:
            with self.get_session() as session:
                report = Report(
                    name=name,
                    description=description,
                    report_type=report_type,
                    target=target,
                    scan_ids=scan_ids or [],
                    vulnerability_ids=vulnerability_ids or [],
                    **kwargs
                )
                
                session.add(report)
                session.commit()
                
                self.logger.info(f"Created report: {report.id} - {name}")
                return str(report.id)
                
        except Exception as e:
            self.logger.error(f"Failed to create report: {e}")
            raise
    
    def create_target(self, name: str, description: str, target_type: str, **kwargs) -> str:
        """Create a new target record"""
        try:
            with self.get_session() as session:
                target = Target(
                    name=name,
                    description=description,
                    target_type=target_type,
                    **kwargs
                )
                
                session.add(target)
                session.commit()
                
                self.logger.info(f"Created target: {target.id} - {name}")
                return str(target.id)
                
        except Exception as e:
            self.logger.error(f"Failed to create target: {e}")
            raise
    
    def log_audit_event(self, event_type: str, event_category: str, event_description: str,
                       user_id: str = None, resource_type: str = None, resource_id: str = None,
                       action: str = None, result: str = "SUCCESS", risk_level: str = "LOW",
                       **kwargs) -> str:
        """Log an audit event"""
        try:
            with self.get_session() as session:
                audit_log = AuditLog(
                    event_type=event_type,
                    event_category=event_category,
                    event_description=event_description,
                    user_id=user_id,
                    resource_type=resource_type,
                    resource_id=resource_id,
                    action=action,
                    result=result,
                    risk_level=risk_level,
                    details=kwargs
                )
                
                session.add(audit_log)
                session.commit()
                
                return str(audit_log.id)
                
        except Exception as e:
            self.logger.error(f"Failed to log audit event: {e}")
            return ""
    
    def get_vulnerability_statistics(self, target: str = None, 
                                   timeframe_days: int = 30) -> Dict[str, Any]:
        """Get vulnerability statistics"""
        try:
            with self.get_session() as session:
                query = session.query(Vulnerability)
                
                if target:
                    query = query.filter(Vulnerability.target == target)
                
                # Filter by timeframe
                cutoff_date = datetime.utcnow() - timedelta(days=timeframe_days)
                query = query.filter(Vulnerability.discovered_at >= cutoff_date)
                
                vulnerabilities = query.all()
                
                # Calculate statistics
                stats = {
                    "total": len(vulnerabilities),
                    "by_severity": {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0},
                    "by_category": {},
                    "by_tool": {},
                    "exploitable": 0,
                    "with_exploits": 0,
                    "resolved": 0
                }
                
                for vuln in vulnerabilities:
                    # Severity breakdown
                    severity = vuln.severity.lower()
                    if severity in stats["by_severity"]:
                        stats["by_severity"][severity] += 1
                    
                    # Category breakdown
                    category = vuln.category
                    stats["by_category"][category] = stats["by_category"].get(category, 0) + 1
                    
                    # Tool breakdown
                    tool = vuln.discovered_by_tool
                    stats["by_tool"][tool] = stats["by_tool"].get(tool, 0) + 1
                    
                    # Exploitation statistics
                    if vuln.exploitable:
                        stats["exploitable"] += 1
                    if vuln.exploit_available:
                        stats["with_exploits"] += 1
                    if vuln.resolved_at:
                        stats["resolved"] += 1
                
                return stats
                
        except Exception as e:
            self.logger.error(f"Failed to get vulnerability statistics: {e}")
            return {}
    
    def get_scan_statistics(self, target: str = None, 
                           timeframe_days: int = 30) -> Dict[str, Any]:
        """Get scan execution statistics"""
        try:
            with self.get_session() as session:
                query = session.query(ScanResult)
                
                if target:
                    query = query.filter(ScanResult.target == target)
                
                # Filter by timeframe
                cutoff_date = datetime.utcnow() - timedelta(days=timeframe_days)
                query = query.filter(ScanResult.started_at >= cutoff_date)
                
                scan_results = query.all()
                
                # Calculate statistics
                stats = {
                    "total_scans": len(scan_results),
                    "by_status": {"completed": 0, "failed": 0, "running": 0, "pending": 0},
                    "by_tool": {},
                    "by_scan_type": {},
                    "average_execution_time": 0.0,
                    "total_vulnerabilities_found": 0
                }
                
                total_execution_time = 0.0
                execution_count = 0
                
                for scan in scan_results:
                    # Status breakdown
                    status = scan.status
                    if status in stats["by_status"]:
                        stats["by_status"][status] += 1
                    
                    # Tool breakdown
                    tool = scan.tool_name
                    stats["by_tool"][tool] = stats["by_tool"].get(tool, 0) + 1
                    
                    # Scan type breakdown
                    scan_type = scan.scan_type
                    stats["by_scan_type"][scan_type] = stats["by_scan_type"].get(scan_type, 0) + 1
                    
                    # Execution time
                    if scan.execution_time:
                        total_execution_time += scan.execution_time
                        execution_count += 1
                    
                    # Vulnerabilities found
                    stats["total_vulnerabilities_found"] += scan.vulnerabilities_found or 0
                
                # Calculate average execution time
                if execution_count > 0:
                    stats["average_execution_time"] = total_execution_time / execution_count
                
                return stats
                
        except Exception as e:
            self.logger.error(f"Failed to get scan statistics: {e}")
            return {}
    
    def cleanup_old_records(self, days: int = 90) -> Dict[str, int]:
        """Clean up old records"""
        try:
            cutoff_date = datetime.utcnow() - timedelta(days=days)
            cleanup_stats = {"scan_results": 0, "audit_logs": 0}
            
            with self.get_session() as session:
                # Clean up old scan results
                old_scans = session.query(ScanResult).filter(
                    ScanResult.created_at < cutoff_date,
                    ScanResult.status.in_(["completed", "failed"])
                ).count()
                
                session.query(ScanResult).filter(
                    ScanResult.created_at < cutoff_date,
                    ScanResult.status.in_(["completed", "failed"])
                ).delete()
                
                cleanup_stats["scan_results"] = old_scans
                
                # Clean up old audit logs (keep longer retention)
                audit_cutoff = datetime.utcnow() - timedelta(days=days * 2)
                old_audits = session.query(AuditLog).filter(
                    AuditLog.created_at < audit_cutoff
                ).count()
                
                session.query(AuditLog).filter(
                    AuditLog.created_at < audit_cutoff
                ).delete()
                
                cleanup_stats["audit_logs"] = old_audits
                
                session.commit()
                
                self.logger.info(f"Cleanup completed: {cleanup_stats}")
                return cleanup_stats
                
        except Exception as e:
            self.logger.error(f"Failed to cleanup old records: {e}")
            return {"scan_results": 0, "audit_logs": 0}
    
    def _scan_result_to_dict(self, scan_result: ScanResult) -> Dict[str, Any]:
        """Convert ScanResult to dictionary"""
        return {
            "id": str(scan_result.id),
            "target": scan_result.target,
            "scan_type": scan_result.scan_type,
            "tool_name": scan_result.tool_name,
            "status": scan_result.status,
            "started_at": scan_result.started_at.isoformat() if scan_result.started_at else None,
            "completed_at": scan_result.completed_at.isoformat() if scan_result.completed_at else None,
            "execution_time": scan_result.execution_time,
            "stdout": scan_result.stdout,
            "stderr": scan_result.stderr,
            "return_code": scan_result.return_code,
            "vulnerabilities_found": scan_result.vulnerabilities_found,
            "parameters": scan_result.parameters,
            "results": scan_result.results,
            "metadata": scan_result.scan_metadata,
            "created_by": scan_result.created_by,
            "created_at": scan_result.created_at.isoformat() if scan_result.created_at else None,
            "updated_at": scan_result.updated_at.isoformat() if scan_result.updated_at else None
        }
    
    def _vulnerability_to_dict(self, vulnerability: Vulnerability) -> Dict[str, Any]:
        """Convert Vulnerability to dictionary"""
        return {
            "id": str(vulnerability.id),
            "name": vulnerability.name,
            "description": vulnerability.description,
            "severity": vulnerability.severity,
            "category": vulnerability.category,
            "cve_id": vulnerability.cve_id,
            "cvss_score": vulnerability.cvss_score,
            "cvss_vector": vulnerability.cvss_vector,
            "target": vulnerability.target,
            "target_type": vulnerability.target_type,
            "affected_component": vulnerability.affected_component,
            "discovered_by_tool": vulnerability.discovered_by_tool,
            "scan_result_id": str(vulnerability.scan_result_id) if vulnerability.scan_result_id else None,
            "exploitable": vulnerability.exploitable,
            "exploit_available": vulnerability.exploit_available,
            "exploit_complexity": vulnerability.exploit_complexity,
            "remediation": vulnerability.remediation,
            "remediation_priority": vulnerability.remediation_priority,
            "technical_details": vulnerability.technical_details,
            "references": vulnerability.references,
            "tags": vulnerability.tags,
            "metadata": vulnerability.vuln_metadata,
            "discovered_at": vulnerability.discovered_at.isoformat() if vulnerability.discovered_at else None,
            "verified_at": vulnerability.verified_at.isoformat() if vulnerability.verified_at else None,
            "resolved_at": vulnerability.resolved_at.isoformat() if vulnerability.resolved_at else None,
            "created_at": vulnerability.created_at.isoformat() if vulnerability.created_at else None,
            "updated_at": vulnerability.updated_at.isoformat() if vulnerability.updated_at else None
        }


# Global database manager instance
database_manager = DatabaseManager()