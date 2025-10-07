"""
Base Agent class for VectorHunt AI platform.
Provides common functionality and interface for all specialized agents.
"""

import asyncio
import uuid
from dataclasses import asdict
from datetime import datetime, timedelta
from abc import ABC, abstractmethod
from typing import Dict, List, Any, Optional, Callable
from dataclasses import dataclass, field
from enum import Enum

from ..utils.logging import get_logger, AuditLogger
from ..config import config


class AgentStatus(Enum):
    """Agent execution status."""
    IDLE = "idle"
    RUNNING = "running"
    PAUSED = "paused"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class AgentCapability(Enum):
    """Agent capabilities."""
    RECONNAISSANCE = "reconnaissance"
    VULNERABILITY_SCANNING = "vulnerability_scanning"
    EXPLOITATION = "exploitation"
    REPORTING = "reporting"
    ANALYSIS = "analysis"
    COORDINATION = "coordination"
    CLOUD_SECURITY = "cloud_security"
    FORENSICS = "forensics"
    OSINT = "osint"
    CRYPTOGRAPHY = "cryptography"
    BINARY_ANALYSIS = "binary_analysis"
    SOCIAL_ENGINEERING = "social_engineering"
    WIRELESS_SECURITY = "wireless_security"
    MOBILE_SECURITY = "mobile_security"
    HARDWARE_SECURITY = "hardware_security"
    DEFENSIVE = "defensive"
    THREAT_INTELLIGENCE = "threat_intelligence"
    BUG_BOUNTY = "bug_bounty"
    CTF = "ctf"
    RESEARCH = "research"
    API_SECURITY = "api_security"
    IOT_SECURITY = "iot_security"
    DEVSECOPS = "devsecops"
    RED_TEAM = "red_team"
    BLUE_TEAM = "blue_team"
    PURPLE_TEAM = "purple_team"
    COMPLIANCE = "compliance"


@dataclass
class AgentTask:
    """Task structure for agent execution."""
    id: str
    name: str
    description: str
    priority: int = 1
    parameters: Dict[str, Any] = field(default_factory=dict)
    dependencies: List[str] = field(default_factory=list)
    timeout: int = 3600  # 1 hour default
    retry_count: int = 0
    max_retries: int = 3
    created_at: str = field(default_factory=lambda: datetime.utcnow().isoformat())
    started_at: Optional[str] = None
    completed_at: Optional[str] = None
    status: AgentStatus = AgentStatus.IDLE
    result: Optional[Dict[str, Any]] = None
    error: Optional[str] = None


@dataclass
class AgentMetrics:
    """Agent performance metrics."""
    tasks_completed: int = 0
    tasks_failed: int = 0
    total_execution_time: float = 0.0
    average_execution_time: float = 0.0
    success_rate: float = 0.0
    last_activity: Optional[str] = None


class BaseAgent(ABC):
    """Base class for all VectorHunt AI agents."""
    
    def __init__(self, agent_id: str = None, name: str = None):
        self.id = agent_id or str(uuid.uuid4())
        self.name = name or self.__class__.__name__
        self.status = AgentStatus.IDLE
        self.capabilities: List[AgentCapability] = []
        
        # Logging and auditing
        self.logger = get_logger(f"agent.{self.name.lower()}")
        self.audit_logger = AuditLogger()
        
        # Task management
        self.current_task: Optional[AgentTask] = None
        self.task_queue: List[AgentTask] = []
        self.completed_tasks: List[AgentTask] = []
        
        # Performance metrics
        self.metrics = AgentMetrics()
        
        # Event callbacks
        self.callbacks: Dict[str, List[Callable]] = {
            'task_started': [],
            'task_completed': [],
            'task_failed': [],
            'agent_error': []
        }
        
        # Configuration
        self.config = config
        
        self.logger.info(f"Agent {self.name} ({self.id}) initialized")
    
    @abstractmethod
    async def execute_task(self, task: AgentTask) -> Dict[str, Any]:
        """Execute a specific task. Must be implemented by subclasses."""
        pass
    
    @abstractmethod
    def get_capabilities(self) -> List[AgentCapability]:
        """Return list of agent capabilities."""
        pass
    
    async def add_task(self, task: AgentTask) -> bool:
        """Add task to agent queue."""
        try:
            # Validate task
            if not self._validate_task(task):
                self.logger.error(f"Invalid task: {task.name}")
                return False
            
            # Check dependencies
            if not await self._check_dependencies(task):
                self.logger.error(f"Task dependencies not met: {task.name}")
                return False
            
            self.task_queue.append(task)
            self.logger.info(f"Task added to queue: {task.name} ({task.id})")
            
            # Trigger task processing if agent is idle
            if self.status == AgentStatus.IDLE:
                asyncio.create_task(self._process_queue())
            
            return True
            
        except Exception as e:
            self.logger.error(f"Failed to add task: {e}")
            return False
    
    async def _process_queue(self) -> None:
        """Process tasks in the queue."""
        while self.task_queue and self.status != AgentStatus.CANCELLED:
            # Get next task (priority-based)
            self.task_queue.sort(key=lambda t: t.priority, reverse=True)
            task = self.task_queue.pop(0)
            
            await self._execute_task_with_monitoring(task)
    
    async def _execute_task_with_monitoring(self, task: AgentTask) -> None:
        """Execute task with comprehensive monitoring."""
        self.current_task = task
        task.status = AgentStatus.RUNNING
        task.started_at = datetime.utcnow().isoformat()
        self.status = AgentStatus.RUNNING
        
        # Trigger callbacks
        await self._trigger_callbacks('task_started', task)
        
        # Audit log
        self.audit_logger.log_audit_event({
            'timestamp': datetime.utcnow().isoformat(),
            'user_id': self.id,
            'action': 'TASK_STARTED',
            'resource': task.name,
            'result': 'SUCCESS',
            'details': {'task_id': task.id, 'agent_id': self.id}
        })
        
        try:
            # Execute with timeout
            result = await asyncio.wait_for(
                self.execute_task(task),
                timeout=task.timeout
            )
            
            # Task completed successfully
            task.result = result
            task.status = AgentStatus.COMPLETED
            task.completed_at = datetime.utcnow().isoformat()
            
            # Update metrics
            execution_time = (datetime.fromisoformat(task.completed_at) - 
                            datetime.fromisoformat(task.started_at)).total_seconds()
            self._update_metrics(execution_time, success=True)
            
            # Move to completed tasks
            self.completed_tasks.append(task)
            
            # Trigger callbacks
            await self._trigger_callbacks('task_completed', task)
            
            self.logger.info(f"Task completed: {task.name} ({task.id})")
            
        except asyncio.TimeoutError:
            task.status = AgentStatus.FAILED
            task.error = "Task timeout"
            await self._handle_task_failure(task, "timeout")
            
        except Exception as e:
            task.status = AgentStatus.FAILED
            task.error = str(e)
            await self._handle_task_failure(task, str(e))
        
        finally:
            self.current_task = None
            self.status = AgentStatus.IDLE if self.task_queue else AgentStatus.IDLE
    
    async def _handle_task_failure(self, task: AgentTask, error: str) -> None:
        """Handle task failure with retry logic."""
        task.retry_count += 1
        
        if task.retry_count <= task.max_retries:
            self.logger.warning(f"Task failed, retrying ({task.retry_count}/{task.max_retries}): {task.name}")
            # Add back to queue for retry
            task.status = AgentStatus.IDLE
            self.task_queue.insert(0, task)  # High priority for retry
        else:
            self.logger.error(f"Task failed permanently: {task.name} - {error}")
            task.completed_at = datetime.utcnow().isoformat()
            self.completed_tasks.append(task)
            
            # Update metrics
            execution_time = (datetime.fromisoformat(task.completed_at) - 
                            datetime.fromisoformat(task.started_at)).total_seconds()
            self._update_metrics(execution_time, success=False)
            
            # Trigger callbacks
            await self._trigger_callbacks('task_failed', task)
    
    def _validate_task(self, task: AgentTask) -> bool:
        """Validate task before execution."""
        # Check if agent has required capabilities
        required_capabilities = task.parameters.get('required_capabilities', [])
        agent_capabilities = [cap.value for cap in self.get_capabilities()]
        
        for req_cap in required_capabilities:
            if req_cap not in agent_capabilities:
                return False
        
        # Validate task parameters
        if not task.name or not task.description:
            return False
        
        return True
    
    async def _check_dependencies(self, task: AgentTask) -> bool:
        """Check if task dependencies are satisfied."""
        for dep_id in task.dependencies:
            # Check if dependency task is completed
            dep_completed = any(
                t.id == dep_id and t.status == AgentStatus.COMPLETED 
                for t in self.completed_tasks
            )
            if not dep_completed:
                return False
        
        return True
    
    def _update_metrics(self, execution_time: float, success: bool) -> None:
        """Update agent performance metrics."""
        if success:
            self.metrics.tasks_completed += 1
        else:
            self.metrics.tasks_failed += 1
        
        self.metrics.total_execution_time += execution_time
        total_tasks = self.metrics.tasks_completed + self.metrics.tasks_failed
        
        if total_tasks > 0:
            self.metrics.average_execution_time = self.metrics.total_execution_time / total_tasks
            self.metrics.success_rate = self.metrics.tasks_completed / total_tasks
        
        self.metrics.last_activity = datetime.utcnow().isoformat()
    
    async def _trigger_callbacks(self, event: str, task: AgentTask) -> None:
        """Trigger registered callbacks for events."""
        for callback in self.callbacks.get(event, []):
            try:
                if asyncio.iscoroutinefunction(callback):
                    await callback(self, task)
                else:
                    callback(self, task)
            except Exception as e:
                self.logger.error(f"Callback error for {event}: {e}")
    
    def register_callback(self, event: str, callback: Callable) -> None:
        """Register callback for agent events."""
        if event in self.callbacks:
            self.callbacks[event].append(callback)
    
    def get_status(self) -> Dict[str, Any]:
        """Get current agent status and metrics."""
        return {
            "id": self.id,
            "name": self.name,
            "status": self.status.value,
            "capabilities": [cap.value for cap in self.get_capabilities()],
            "current_task": asdict(self.current_task) if self.current_task else None,
            "queue_size": len(self.task_queue),
            "metrics": asdict(self.metrics),
            "last_updated": datetime.utcnow().isoformat()
        }
    
    async def pause(self) -> bool:
        """Pause agent execution."""
        if self.status == AgentStatus.RUNNING:
            self.status = AgentStatus.PAUSED
            self.logger.info(f"Agent {self.name} paused")
            return True
        return False
    
    async def resume(self) -> bool:
        """Resume agent execution."""
        if self.status == AgentStatus.PAUSED:
            self.status = AgentStatus.RUNNING
            self.logger.info(f"Agent {self.name} resumed")
            # Continue processing queue
            asyncio.create_task(self._process_queue())
            return True
        return False
    
    async def cancel(self) -> bool:
        """Cancel agent execution."""
        self.status = AgentStatus.CANCELLED
        self.task_queue.clear()
        
        if self.current_task:
            self.current_task.status = AgentStatus.CANCELLED
            self.current_task.completed_at = datetime.utcnow().isoformat()
        
        self.logger.info(f"Agent {self.name} cancelled")
        return True
    
    def clear_completed_tasks(self, older_than_hours: int = 24) -> int:
        """Clear completed tasks older than specified hours."""
        cutoff_time = datetime.utcnow() - timedelta(hours=older_than_hours)
        
        initial_count = len(self.completed_tasks)
        self.completed_tasks = [
            task for task in self.completed_tasks
            if datetime.fromisoformat(task.completed_at) > cutoff_time
        ]
        
        cleared_count = initial_count - len(self.completed_tasks)
        if cleared_count > 0:
            self.logger.info(f"Cleared {cleared_count} completed tasks")
        
        return cleared_count
    
    def export_metrics(self) -> Dict[str, Any]:
        """Export detailed metrics for analysis."""
        return {
            "agent_id": self.id,
            "agent_name": self.name,
            "capabilities": [cap.value for cap in self.get_capabilities()],
            "metrics": asdict(self.metrics),
            "task_history": [
                {
                    "id": task.id,
                    "name": task.name,
                    "status": task.status.value,
                    "execution_time": (
                        (datetime.fromisoformat(task.completed_at) - 
                         datetime.fromisoformat(task.started_at)).total_seconds()
                        if task.started_at and task.completed_at else None
                    ),
                    "retry_count": task.retry_count
                }
                for task in self.completed_tasks[-100:]  # Last 100 tasks
            ],
            "export_timestamp": datetime.utcnow().isoformat()
        }


class AgentManager:
    """Manages multiple agents and their coordination."""
    
    def __init__(self):
        self.agents: Dict[str, BaseAgent] = {}
        self.logger = get_logger("agent_manager")
        self.audit_logger = AuditLogger()
    
    def register_agent(self, agent: BaseAgent) -> bool:
        """Register an agent with the manager."""
        try:
            self.agents[agent.id] = agent
            self.logger.info(f"Registered agent: {agent.name} ({agent.id})")
            return True
        except Exception as e:
            self.logger.error(f"Failed to register agent: {e}")
            return False
    
    def unregister_agent(self, agent_id: str) -> bool:
        """Unregister an agent."""
        if agent_id in self.agents:
            agent = self.agents[agent_id]
            del self.agents[agent_id]
            self.logger.info(f"Unregistered agent: {agent.name} ({agent_id})")
            return True
        return False
    
    def get_agent(self, agent_id: str) -> Optional[BaseAgent]:
        """Get agent by ID."""
        return self.agents.get(agent_id)
    
    def get_agents_by_capability(self, capability: AgentCapability) -> List[BaseAgent]:
        """Get agents with specific capability."""
        return [
            agent for agent in self.agents.values()
            if capability in agent.get_capabilities()
        ]
    
    async def distribute_task(self, task: AgentTask, 
                            required_capability: AgentCapability) -> Optional[str]:
        """Distribute task to appropriate agent."""
        suitable_agents = self.get_agents_by_capability(required_capability)
        
        if not suitable_agents:
            self.logger.error(f"No agents available for capability: {required_capability.value}")
            return None
        
        # Select agent with lowest queue size
        selected_agent = min(suitable_agents, key=lambda a: len(a.task_queue))
        
        success = await selected_agent.add_task(task)
        if success:
            self.logger.info(f"Task {task.name} assigned to agent {selected_agent.name}")
            return selected_agent.id
        
        return None
    
    def get_system_status(self) -> Dict[str, Any]:
        """Get overall system status."""
        total_agents = len(self.agents)
        active_agents = sum(1 for agent in self.agents.values() 
                          if agent.status == AgentStatus.RUNNING)
        
        total_tasks = sum(len(agent.task_queue) for agent in self.agents.values())
        
        return {
            "total_agents": total_agents,
            "active_agents": active_agents,
            "idle_agents": total_agents - active_agents,
            "total_queued_tasks": total_tasks,
            "agent_details": [
                {
                    "id": agent.id,
                    "name": agent.name,
                    "status": agent.status.value,
                    "queue_size": len(agent.task_queue),
                    "success_rate": agent.metrics.success_rate
                }
                for agent in self.agents.values()
            ],
            "timestamp": datetime.utcnow().isoformat()
        }
    
    async def shutdown_all_agents(self) -> None:
        """Gracefully shutdown all agents."""
        self.logger.info("Shutting down all agents...")
        
        shutdown_tasks = []
        for agent in self.agents.values():
            shutdown_tasks.append(agent.cancel())
        
        await asyncio.gather(*shutdown_tasks, return_exceptions=True)
        
        self.logger.info("All agents shut down")


# Global agent manager instance
agent_manager = AgentManager()