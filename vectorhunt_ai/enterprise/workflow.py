"""
Enterprise workflow engine for VectorHunt AI.
Orchestrates complex security testing workflows with approval processes.
"""

import uuid
import asyncio
from typing import Dict, List, Any, Optional, Callable
from dataclasses import dataclass, field
from enum import Enum
from datetime import datetime, timedelta

from ..utils.logging import get_logger
from .rbac import rbac_manager, Permission
from .audit import audit_logger, AuditEventType, AuditSeverity

logger = get_logger("workflow")


class WorkflowStatus(Enum):
    """Workflow execution status"""
    PENDING = "pending"
    APPROVED = "approved"
    RUNNING = "running"
    PAUSED = "paused"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"
    REJECTED = "rejected"


class TaskStatus(Enum):
    """Individual task status"""
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    SKIPPED = "skipped"


@dataclass
class WorkflowTask:
    """Individual task in a workflow"""
    id: str
    name: str
    description: str
    tool_name: str
    parameters: Dict[str, Any]
    dependencies: List[str] = field(default_factory=list)
    required_permissions: List[Permission] = field(default_factory=list)
    timeout: int = 3600
    retry_count: int = 0
    max_retries: int = 3
    status: TaskStatus = TaskStatus.PENDING
    result: Optional[Dict[str, Any]] = None
    error: Optional[str] = None
    started_at: Optional[str] = None
    completed_at: Optional[str] = None


@dataclass
class WorkflowApproval:
    """Workflow approval request"""
    id: str
    workflow_id: str
    requested_by: str
    requested_at: str
    approved_by: Optional[str] = None
    approved_at: Optional[str] = None
    rejected_by: Optional[str] = None
    rejected_at: Optional[str] = None
    reason: str = ""
    status: str = "pending"


@dataclass
class SecurityWorkflow:
    """Security testing workflow"""
    id: str
    name: str
    description: str
    created_by: str
    target: str
    tasks: List[WorkflowTask] = field(default_factory=list)
    status: WorkflowStatus = WorkflowStatus.PENDING
    requires_approval: bool = True
    approval: Optional[WorkflowApproval] = None
    created_at: str = field(default_factory=lambda: datetime.now().isoformat())
    started_at: Optional[str] = None
    completed_at: Optional[str] = None
    estimated_duration: int = 0
    actual_duration: int = 0
    progress: float = 0.0
    
    def calculate_progress(self) -> float:
        """Calculate workflow progress"""
        if not self.tasks:
            return 0.0
        
        completed_tasks = sum(1 for task in self.tasks if task.status == TaskStatus.COMPLETED)
        return (completed_tasks / len(self.tasks)) * 100


class WorkflowEngine:
    """Enterprise workflow orchestration engine"""
    
    def __init__(self):
        self.workflows: Dict[str, SecurityWorkflow] = {}
        self.approvals: Dict[str, WorkflowApproval] = {}
        self.task_executors: Dict[str, Callable] = {}
        self.logger = get_logger("workflow_engine")
        
        # Workflow templates
        self.templates = self._initialize_workflow_templates()
    
    def _initialize_workflow_templates(self) -> Dict[str, Dict[str, Any]]:
        """Initialize workflow templates"""
        return {
            "web_application_assessment": {
                "name": "Web Application Security Assessment",
                "description": "Comprehensive web application security testing",
                "requires_approval": True,
                "tasks": [
                    {
                        "name": "reconnaissance",
                        "tool_name": "nmap",
                        "parameters": {"scan_type": "-sV -sC", "ports": "80,443,8080,8443"},
                        "required_permissions": [Permission.SCAN_EXECUTE]
                    },
                    {
                        "name": "directory_discovery",
                        "tool_name": "gobuster",
                        "parameters": {"mode": "dir"},
                        "dependencies": ["reconnaissance"],
                        "required_permissions": [Permission.SCAN_EXECUTE]
                    },
                    {
                        "name": "vulnerability_scanning",
                        "tool_name": "nuclei",
                        "parameters": {"severity": "critical,high,medium"},
                        "dependencies": ["directory_discovery"],
                        "required_permissions": [Permission.SCAN_EXECUTE]
                    },
                    {
                        "name": "sql_injection_testing",
                        "tool_name": "sqlmap",
                        "parameters": {"additional_args": "--batch --level=2"},
                        "dependencies": ["vulnerability_scanning"],
                        "required_permissions": [Permission.VULN_EXPLOIT]
                    }
                ]
            },
            "network_penetration_test": {
                "name": "Network Penetration Testing",
                "description": "Comprehensive network security assessment",
                "requires_approval": True,
                "tasks": [
                    {
                        "name": "network_discovery",
                        "tool_name": "nmap",
                        "parameters": {"scan_type": "-sS", "additional_args": "--top-ports 1000"},
                        "required_permissions": [Permission.SCAN_EXECUTE]
                    },
                    {
                        "name": "service_enumeration",
                        "tool_name": "nmap",
                        "parameters": {"scan_type": "-sV -sC"},
                        "dependencies": ["network_discovery"],
                        "required_permissions": [Permission.SCAN_EXECUTE]
                    },
                    {
                        "name": "smb_enumeration",
                        "tool_name": "enum4linux",
                        "parameters": {"additional_args": "-a"},
                        "dependencies": ["service_enumeration"],
                        "required_permissions": [Permission.SCAN_EXECUTE]
                    },
                    {
                        "name": "credential_testing",
                        "tool_name": "hydra",
                        "parameters": {"service": "ssh", "additional_args": "-t 4"},
                        "dependencies": ["smb_enumeration"],
                        "required_permissions": [Permission.VULN_EXPLOIT]
                    }
                ]
            },
            "cloud_security_assessment": {
                "name": "Cloud Security Assessment",
                "description": "Comprehensive cloud infrastructure security testing",
                "requires_approval": True,
                "tasks": [
                    {
                        "name": "aws_security_scan",
                        "tool_name": "prowler",
                        "parameters": {"provider": "aws", "output_format": "json"},
                        "required_permissions": [Permission.SCAN_EXECUTE]
                    },
                    {
                        "name": "container_scanning",
                        "tool_name": "trivy",
                        "parameters": {"scan_type": "image", "severity": "HIGH,CRITICAL"},
                        "dependencies": ["aws_security_scan"],
                        "required_permissions": [Permission.SCAN_EXECUTE]
                    },
                    {
                        "name": "kubernetes_assessment",
                        "tool_name": "kube-hunter",
                        "parameters": {"report": "json"},
                        "dependencies": ["container_scanning"],
                        "required_permissions": [Permission.SCAN_EXECUTE]
                    }
                ]
            }
        }
    
    def create_workflow_from_template(self, template_name: str, target: str, 
                                    created_by: str, custom_params: Dict[str, Any] = None) -> str:
        """Create workflow from template"""
        try:
            if template_name not in self.templates:
                raise ValueError(f"Template not found: {template_name}")
            
            template = self.templates[template_name]
            workflow_id = str(uuid.uuid4())
            
            # Create tasks from template
            tasks = []
            for task_template in template["tasks"]:
                task_id = str(uuid.uuid4())
                
                # Merge custom parameters
                parameters = task_template["parameters"].copy()
                if custom_params:
                    parameters.update(custom_params.get(task_template["name"], {}))
                
                # Add target to parameters
                parameters["target"] = target
                
                task = WorkflowTask(
                    id=task_id,
                    name=task_template["name"],
                    description=task_template.get("description", ""),
                    tool_name=task_template["tool_name"],
                    parameters=parameters,
                    dependencies=task_template.get("dependencies", []),
                    required_permissions=[Permission(p) for p in task_template.get("required_permissions", [])]
                )
                tasks.append(task)
            
            # Create workflow
            workflow = SecurityWorkflow(
                id=workflow_id,
                name=template["name"],
                description=template["description"],
                created_by=created_by,
                target=target,
                tasks=tasks,
                requires_approval=template.get("requires_approval", True)
            )
            
            self.workflows[workflow_id] = workflow
            
            # Create approval request if required
            if workflow.requires_approval:
                approval_id = str(uuid.uuid4())
                approval = WorkflowApproval(
                    id=approval_id,
                    workflow_id=workflow_id,
                    requested_by=created_by,
                    requested_at=datetime.now().isoformat(),
                    reason=f"Approval required for {template['name']} against {target}"
                )
                
                workflow.approval = approval
                self.approvals[approval_id] = approval
            
            # Log audit event
            audit_logger.log_event(
                AuditEventType.SCAN_STARTED,
                AuditSeverity.MEDIUM,
                f"Workflow created from template: {template_name}",
                "SUCCESS",
                user_id=created_by,
                resource_type="workflow",
                resource_id=workflow_id,
                details={"template": template_name, "target": target}
            )
            
            self.logger.info(f"Workflow created: {workflow_id} from template {template_name}")
            return workflow_id
            
        except Exception as e:
            self.logger.error(f"Failed to create workflow: {e}")
            raise
    
    def approve_workflow(self, approval_id: str, approved_by: str, 
                        session_token: str) -> bool:
        """Approve workflow execution"""
        try:
            # Check permissions
            if not rbac_manager.check_permission(session_token, Permission.SCAN_EXECUTE):
                self.logger.warning(f"Insufficient permissions for approval: {approved_by}")
                return False
            
            approval = self.approvals.get(approval_id)
            if not approval:
                self.logger.error(f"Approval not found: {approval_id}")
                return False
            
            workflow = self.workflows.get(approval.workflow_id)
            if not workflow:
                self.logger.error(f"Workflow not found: {approval.workflow_id}")
                return False
            
            # Update approval
            approval.approved_by = approved_by
            approval.approved_at = datetime.now().isoformat()
            approval.status = "approved"
            
            # Update workflow status
            workflow.status = WorkflowStatus.APPROVED
            
            # Log audit event
            audit_logger.log_event(
                AuditEventType.PERMISSION_GRANTED,
                AuditSeverity.HIGH,
                f"Workflow approved: {workflow.name}",
                "SUCCESS",
                user_id=approved_by,
                resource_type="workflow",
                resource_id=workflow.id,
                details={"approval_id": approval_id, "target": workflow.target}
            )
            
            self.logger.info(f"Workflow approved: {workflow.id} by {approved_by}")
            return True
            
        except Exception as e:
            self.logger.error(f"Workflow approval error: {e}")
            return False
    
    def reject_workflow(self, approval_id: str, rejected_by: str, 
                       reason: str, session_token: str) -> bool:
        """Reject workflow execution"""
        try:
            # Check permissions
            if not rbac_manager.check_permission(session_token, Permission.SCAN_EXECUTE):
                return False
            
            approval = self.approvals.get(approval_id)
            if not approval:
                return False
            
            workflow = self.workflows.get(approval.workflow_id)
            if not workflow:
                return False
            
            # Update approval
            approval.rejected_by = rejected_by
            approval.rejected_at = datetime.now().isoformat()
            approval.reason = reason
            approval.status = "rejected"
            
            # Update workflow status
            workflow.status = WorkflowStatus.REJECTED
            
            # Log audit event
            audit_logger.log_event(
                AuditEventType.PERMISSION_REVOKED,
                AuditSeverity.MEDIUM,
                f"Workflow rejected: {workflow.name}",
                "SUCCESS",
                user_id=rejected_by,
                resource_type="workflow",
                resource_id=workflow.id,
                details={"approval_id": approval_id, "reason": reason}
            )
            
            self.logger.info(f"Workflow rejected: {workflow.id} by {rejected_by}")
            return True
            
        except Exception as e:
            self.logger.error(f"Workflow rejection error: {e}")
            return False
    
    async def execute_workflow(self, workflow_id: str, session_token: str) -> bool:
        """Execute approved workflow"""
        try:
            workflow = self.workflows.get(workflow_id)
            if not workflow:
                return False
            
            # Check if workflow is approved
            if workflow.requires_approval and workflow.status != WorkflowStatus.APPROVED:
                self.logger.error(f"Workflow not approved: {workflow_id}")
                return False
            
            # Check permissions for each task
            session = rbac_manager.validate_session(session_token)
            if not session:
                return False
            
            user_permissions = session.get("permissions", set())
            
            for task in workflow.tasks:
                for required_perm in task.required_permissions:
                    if required_perm not in user_permissions:
                        self.logger.error(f"Insufficient permissions for task: {task.name}")
                        return False
            
            # Start workflow execution
            workflow.status = WorkflowStatus.RUNNING
            workflow.started_at = datetime.now().isoformat()
            
            # Execute tasks
            await self._execute_workflow_tasks(workflow)
            
            return True
            
        except Exception as e:
            self.logger.error(f"Workflow execution error: {e}")
            return False
    
    async def _execute_workflow_tasks(self, workflow: SecurityWorkflow):
        """Execute workflow tasks with dependency management"""
        try:
            completed_tasks = set()
            
            while len(completed_tasks) < len(workflow.tasks):
                # Find tasks ready to execute
                ready_tasks = []
                
                for task in workflow.tasks:
                    if (task.status == TaskStatus.PENDING and 
                        all(dep in completed_tasks for dep in task.dependencies)):
                        ready_tasks.append(task)
                
                if not ready_tasks:
                    # Check for failed dependencies
                    failed_tasks = [t for t in workflow.tasks if t.status == TaskStatus.FAILED]
                    if failed_tasks:
                        workflow.status = WorkflowStatus.FAILED
                        break
                    
                    # Wait for running tasks
                    await asyncio.sleep(1)
                    continue
                
                # Execute ready tasks in parallel
                task_futures = []
                for task in ready_tasks:
                    task_futures.append(self._execute_task(task, workflow))
                
                # Wait for tasks to complete
                await asyncio.gather(*task_futures, return_exceptions=True)
                
                # Update completed tasks
                for task in ready_tasks:
                    if task.status in [TaskStatus.COMPLETED, TaskStatus.FAILED, TaskStatus.SKIPPED]:
                        completed_tasks.add(task.name)
                
                # Update workflow progress
                workflow.progress = workflow.calculate_progress()
            
            # Complete workflow
            workflow.completed_at = datetime.now().isoformat()
            workflow.status = WorkflowStatus.COMPLETED
            
            # Calculate actual duration
            if workflow.started_at:
                start_time = datetime.fromisoformat(workflow.started_at)
                end_time = datetime.fromisoformat(workflow.completed_at)
                workflow.actual_duration = int((end_time - start_time).total_seconds())
            
            self.logger.info(f"Workflow completed: {workflow.id}")
            
        except Exception as e:
            workflow.status = WorkflowStatus.FAILED
            self.logger.error(f"Workflow execution failed: {e}")
    
    async def _execute_task(self, task: WorkflowTask, workflow: SecurityWorkflow):
        """Execute individual workflow task"""
        try:
            task.status = TaskStatus.RUNNING
            task.started_at = datetime.now().isoformat()
            
            # Import and execute tool
            from ..tools.core_tools import NmapScanner, NucleiScanner, GobusterScanner
            from ..tools.http_tools import HTTPAnalyzer
            from ..tools.cloud_tools import ProwlerScanner, TrivyScanner
            
            # Map tool names to implementations
            tool_map = {
                "nmap": NmapScanner(),
                "nuclei": NucleiScanner(),
                "gobuster": GobusterScanner(),
                "prowler": ProwlerScanner(),
                "trivy": TrivyScanner(),
                "http_analyzer": HTTPAnalyzer()
            }
            
            tool = tool_map.get(task.tool_name)
            if not tool:
                raise ValueError(f"Tool not found: {task.tool_name}")
            
            # Execute tool based on type
            if task.tool_name == "nmap":
                result = await tool.scan_target(
                    target=task.parameters["target"],
                    ports=task.parameters.get("ports"),
                    arguments=task.parameters.get("scan_type"),
                    timeout=task.timeout
                )
            elif task.tool_name == "nuclei":
                result = await tool.scan_target(
                    target=task.parameters["target"],
                    severity=task.parameters.get("severity"),
                    tags=task.parameters.get("tags"),
                    timeout=task.timeout
                )
            elif task.tool_name == "gobuster":
                result = await tool.scan_directories(
                    url=task.parameters["target"],
                    timeout=task.timeout
                )
            else:
                # Generic execution
                result = {"success": True, "message": f"Executed {task.tool_name}"}
            
            # Update task status
            task.result = result
            task.status = TaskStatus.COMPLETED if result.get("success") else TaskStatus.FAILED
            task.completed_at = datetime.now().isoformat()
            
            if task.status == TaskStatus.FAILED:
                task.error = result.get("error", "Unknown error")
            
            self.logger.info(f"Task completed: {task.name} - {task.status.value}")
            
        except Exception as e:
            task.status = TaskStatus.FAILED
            task.error = str(e)
            task.completed_at = datetime.now().isoformat()
            self.logger.error(f"Task failed: {task.name} - {str(e)}")
    
    def get_workflow(self, workflow_id: str) -> Optional[SecurityWorkflow]:
        """Get workflow by ID"""
        return self.workflows.get(workflow_id)
    
    def list_workflows(self, created_by: str = None, 
                      status: WorkflowStatus = None) -> List[Dict[str, Any]]:
        """List workflows with optional filtering"""
        workflows = list(self.workflows.values())
        
        if created_by:
            workflows = [w for w in workflows if w.created_by == created_by]
        
        if status:
            workflows = [w for w in workflows if w.status == status]
        
        return [
            {
                "id": w.id,
                "name": w.name,
                "description": w.description,
                "target": w.target,
                "status": w.status.value,
                "progress": w.progress,
                "created_by": w.created_by,
                "created_at": w.created_at,
                "requires_approval": w.requires_approval,
                "approval_status": w.approval.status if w.approval else None
            }
            for w in workflows
        ]
    
    def get_pending_approvals(self) -> List[Dict[str, Any]]:
        """Get pending approval requests"""
        pending = [a for a in self.approvals.values() if a.status == "pending"]
        
        return [
            {
                "id": a.id,
                "workflow_id": a.workflow_id,
                "workflow_name": self.workflows[a.workflow_id].name if a.workflow_id in self.workflows else "Unknown",
                "target": self.workflows[a.workflow_id].target if a.workflow_id in self.workflows else "Unknown",
                "requested_by": a.requested_by,
                "requested_at": a.requested_at,
                "reason": a.reason
            }
            for a in pending
        ]
    
    def pause_workflow(self, workflow_id: str, session_token: str) -> bool:
        """Pause running workflow"""
        try:
            if not rbac_manager.check_permission(session_token, Permission.SCAN_EXECUTE):
                return False
            
            workflow = self.workflows.get(workflow_id)
            if not workflow or workflow.status != WorkflowStatus.RUNNING:
                return False
            
            workflow.status = WorkflowStatus.PAUSED
            
            self.logger.info(f"Workflow paused: {workflow_id}")
            return True
            
        except Exception as e:
            self.logger.error(f"Workflow pause error: {e}")
            return False
    
    def resume_workflow(self, workflow_id: str, session_token: str) -> bool:
        """Resume paused workflow"""
        try:
            if not rbac_manager.check_permission(session_token, Permission.SCAN_EXECUTE):
                return False
            
            workflow = self.workflows.get(workflow_id)
            if not workflow or workflow.status != WorkflowStatus.PAUSED:
                return False
            
            workflow.status = WorkflowStatus.RUNNING
            
            # Continue execution
            asyncio.create_task(self._execute_workflow_tasks(workflow))
            
            self.logger.info(f"Workflow resumed: {workflow_id}")
            return True
            
        except Exception as e:
            self.logger.error(f"Workflow resume error: {e}")
            return False
    
    def cancel_workflow(self, workflow_id: str, session_token: str) -> bool:
        """Cancel workflow execution"""
        try:
            if not rbac_manager.check_permission(session_token, Permission.SCAN_EXECUTE):
                return False
            
            workflow = self.workflows.get(workflow_id)
            if not workflow:
                return False
            
            workflow.status = WorkflowStatus.CANCELLED
            workflow.completed_at = datetime.now().isoformat()
            
            # Cancel running tasks
            for task in workflow.tasks:
                if task.status == TaskStatus.RUNNING:
                    task.status = TaskStatus.SKIPPED
                    task.completed_at = datetime.now().isoformat()
            
            self.logger.info(f"Workflow cancelled: {workflow_id}")
            return True
            
        except Exception as e:
            self.logger.error(f"Workflow cancellation error: {e}")
            return False
    
    def get_workflow_templates(self) -> List[Dict[str, Any]]:
        """Get available workflow templates"""
        return [
            {
                "name": name,
                "description": template["description"],
                "requires_approval": template["requires_approval"],
                "task_count": len(template["tasks"]),
                "estimated_duration": sum(
                    task.get("timeout", 300) for task in template["tasks"]
                )
            }
            for name, template in self.templates.items()
        ]


# Global workflow engine
workflow_engine = WorkflowEngine()