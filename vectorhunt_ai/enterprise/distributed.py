"""
Distributed architecture components for VectorHunt AI.
Enables horizontal scaling with Celery, RabbitMQ, and Kubernetes.
"""

import asyncio
import json
import time
from typing import Dict, List, Any, Optional
from dataclasses import dataclass
from datetime import datetime

try:
    from celery import Celery
    from celery.result import AsyncResult
    CELERY_AVAILABLE = True
except ImportError:
    CELERY_AVAILABLE = False

from ..utils.logging import get_logger
from ..config import config

logger = get_logger("distributed")


@dataclass
class TaskResult:
    """Distributed task result"""
    task_id: str
    status: str
    result: Any
    error: Optional[str] = None
    started_at: Optional[str] = None
    completed_at: Optional[str] = None


class CeleryTaskManager:
    """Celery-based distributed task management"""
    
    def __init__(self):
        self.logger = get_logger("celery_manager")
        
        if not CELERY_AVAILABLE:
            self.logger.warning("Celery not available - distributed features disabled")
            self.celery_app = None
            return
        
        # Initialize Celery app
        broker_url = config.distributed.broker_url if hasattr(config, 'distributed') else 'redis://localhost:6379/0'
        result_backend = config.distributed.result_backend if hasattr(config, 'distributed') else 'redis://localhost:6379/0'
        
        self.celery_app = Celery(
            'vectorhunt_ai',
            broker=broker_url,
            backend=result_backend
        )
        
        # Configure Celery
        self.celery_app.conf.update(
            task_serializer='json',
            accept_content=['json'],
            result_serializer='json',
            timezone='UTC',
            enable_utc=True,
            task_routes={
                'vectorhunt_ai.tasks.scan_task': {'queue': 'scanning'},
                'vectorhunt_ai.tasks.exploit_task': {'queue': 'exploitation'},
                'vectorhunt_ai.tasks.report_task': {'queue': 'reporting'}
            }
        )
        
        # Register tasks
        self._register_tasks()
        
        self.logger.info("Celery task manager initialized")
    
    def _register_tasks(self):
        """Register Celery tasks"""
        if not self.celery_app:
            return
        
        @self.celery_app.task(bind=True)
        def scan_task(self, tool_name: str, target: str, parameters: Dict[str, Any]):
            """Distributed scanning task"""
            try:
                # Import tools dynamically to avoid circular imports
                from ..tools.core_tools import NmapScanner, NucleiScanner, GobusterScanner
                
                tool_map = {
                    "nmap": NmapScanner(),
                    "nuclei": NucleiScanner(),
                    "gobuster": GobusterScanner()
                }
                
                tool = tool_map.get(tool_name)
                if not tool:
                    raise ValueError(f"Unknown tool: {tool_name}")
                
                # Execute tool
                if tool_name == "nmap":
                    result = asyncio.run(tool.scan_target(
                        target=target,
                        ports=parameters.get("ports"),
                        arguments=parameters.get("scan_type", "-sV"),
                        timeout=parameters.get("timeout", 1800)
                    ))
                elif tool_name == "nuclei":
                    result = asyncio.run(tool.scan_target(
                        target=target,
                        severity=parameters.get("severity", "critical,high"),
                        tags=parameters.get("tags"),
                        timeout=parameters.get("timeout", 1800)
                    ))
                elif tool_name == "gobuster":
                    result = asyncio.run(tool.scan_directories(
                        url=target,
                        timeout=parameters.get("timeout", 1800)
                    ))
                
                return {
                    "success": True,
                    "tool_name": tool_name,
                    "target": target,
                    "result": result,
                    "completed_at": datetime.now().isoformat()
                }
                
            except Exception as e:
                return {
                    "success": False,
                    "tool_name": tool_name,
                    "target": target,
                    "error": str(e),
                    "completed_at": datetime.now().isoformat()
                }
        
        @self.celery_app.task(bind=True)
        def exploit_task(self, vulnerability_id: str, target: str, exploit_config: Dict[str, Any]):
            """Distributed exploitation task"""
            try:
                from ..agents.exploit_agent import ExploitAgent
                
                agent = ExploitAgent()
                
                # Create task for agent
                import uuid
                from ..agents.base_agent import AgentTask
                task = AgentTask(
                    id=str(uuid.uuid4()),
                    name=f"exploit_{vulnerability_id}",
                    description=f"Exploit vulnerability {vulnerability_id}",
                    parameters={
                        "type": "exploit_vulnerability",
                        "vulnerability_id": vulnerability_id,
                        "target": target,
                        **exploit_config
                    }
                )
                
                # Execute exploitation
                result = asyncio.run(agent.execute_task(task))
                
                return {
                    "success": True,
                    "vulnerability_id": vulnerability_id,
                    "target": target,
                    "result": result,
                    "completed_at": datetime.now().isoformat()
                }
                
            except Exception as e:
                return {
                    "success": False,
                    "vulnerability_id": vulnerability_id,
                    "target": target,
                    "error": str(e),
                    "completed_at": datetime.now().isoformat()
                }
        
        @self.celery_app.task(bind=True)
        def report_task(self, target: str, scan_results: List[Dict[str, Any]], 
                       report_type: str = "comprehensive"):
            """Distributed report generation task"""
            try:
                from ..agents.report_agent import ReportAgent
                
                agent = ReportAgent()
                
                # Create task for agent
                import uuid
                from ..agents.base_agent import AgentTask
                task = AgentTask(
                    id=str(uuid.uuid4()),
                    name=f"report_{target}",
                    description=f"Generate report for {target}",
                    parameters={
                        "type": "generate_report",
                        "target": target,
                        "scan_results": scan_results,
                        "report_type": report_type
                    }
                )
                
                # Execute report generation
                result = asyncio.run(agent.execute_task(task))
                
                return {
                    "success": True,
                    "target": target,
                    "report_type": report_type,
                    "result": result,
                    "completed_at": datetime.now().isoformat()
                }
                
            except Exception as e:
                return {
                    "success": False,
                    "target": target,
                    "error": str(e),
                    "completed_at": datetime.now().isoformat()
                }
    
    def submit_scan_task(self, tool_name: str, target: str, 
                        parameters: Dict[str, Any]) -> str:
        """Submit scanning task to distributed queue"""
        if not self.celery_app:
            raise RuntimeError("Celery not available")
        
        task = self.celery_app.send_task(
            'vectorhunt_ai.tasks.scan_task',
            args=[tool_name, target, parameters],
            queue='scanning'
        )
        
        self.logger.info(f"Submitted scan task: {task.id} - {tool_name} -> {target}")
        return task.id
    
    def submit_exploit_task(self, vulnerability_id: str, target: str, 
                           exploit_config: Dict[str, Any]) -> str:
        """Submit exploitation task to distributed queue"""
        if not self.celery_app:
            raise RuntimeError("Celery not available")
        
        task = self.celery_app.send_task(
            'vectorhunt_ai.tasks.exploit_task',
            args=[vulnerability_id, target, exploit_config],
            queue='exploitation'
        )
        
        self.logger.info(f"Submitted exploit task: {task.id}")
        return task.id
    
    def submit_report_task(self, target: str, scan_results: List[Dict[str, Any]], 
                          report_type: str = "comprehensive") -> str:
        """Submit report generation task to distributed queue"""
        if not self.celery_app:
            raise RuntimeError("Celery not available")
        
        task = self.celery_app.send_task(
            'vectorhunt_ai.tasks.report_task',
            args=[target, scan_results, report_type],
            queue='reporting'
        )
        
        self.logger.info(f"Submitted report task: {task.id}")
        return task.id
    
    def get_task_result(self, task_id: str) -> TaskResult:
        """Get result of distributed task"""
        if not self.celery_app:
            raise RuntimeError("Celery not available")
        
        try:
            async_result = AsyncResult(task_id, app=self.celery_app)
            
            return TaskResult(
                task_id=task_id,
                status=async_result.status,
                result=async_result.result,
                error=str(async_result.info) if async_result.failed() else None
            )
            
        except Exception as e:
            return TaskResult(
                task_id=task_id,
                status="FAILURE",
                result=None,
                error=str(e)
            )
    
    def get_queue_status(self) -> Dict[str, Any]:
        """Get status of task queues"""
        if not self.celery_app:
            return {"error": "Celery not available"}
        
        try:
            inspect = self.celery_app.control.inspect()
            
            return {
                "active_tasks": inspect.active(),
                "scheduled_tasks": inspect.scheduled(),
                "reserved_tasks": inspect.reserved(),
                "stats": inspect.stats()
            }
            
        except Exception as e:
            self.logger.error(f"Error getting queue status: {e}")
            return {"error": str(e)}


class KubernetesManager:
    """Kubernetes deployment and scaling management"""
    
    def __init__(self):
        self.logger = get_logger("kubernetes_manager")
        
        try:
            from kubernetes import client, config as k8s_config
            k8s_config.load_incluster_config()  # For in-cluster deployment
            self.k8s_client = client.ApiClient()
            self.apps_v1 = client.AppsV1Api()
            self.core_v1 = client.CoreV1Api()
            self.available = True
            self.logger.info("Kubernetes client initialized")
        except Exception as e:
            self.logger.warning(f"Kubernetes not available: {e}")
            self.available = False
    
    def scale_deployment(self, deployment_name: str, namespace: str, 
                        replicas: int) -> bool:
        """Scale Kubernetes deployment"""
        if not self.available:
            return False
        
        try:
            # Update deployment replicas
            body = {"spec": {"replicas": replicas}}
            
            self.apps_v1.patch_namespaced_deployment_scale(
                name=deployment_name,
                namespace=namespace,
                body=body
            )
            
            self.logger.info(f"Scaled deployment {deployment_name} to {replicas} replicas")
            return True
            
        except Exception as e:
            self.logger.error(f"Failed to scale deployment: {e}")
            return False
    
    def get_deployment_status(self, deployment_name: str, 
                             namespace: str) -> Dict[str, Any]:
        """Get deployment status"""
        if not self.available:
            return {"error": "Kubernetes not available"}
        
        try:
            deployment = self.apps_v1.read_namespaced_deployment(
                name=deployment_name,
                namespace=namespace
            )
            
            return {
                "name": deployment.metadata.name,
                "namespace": deployment.metadata.namespace,
                "replicas": deployment.spec.replicas,
                "ready_replicas": deployment.status.ready_replicas or 0,
                "available_replicas": deployment.status.available_replicas or 0,
                "conditions": [
                    {
                        "type": condition.type,
                        "status": condition.status,
                        "reason": condition.reason
                    }
                    for condition in (deployment.status.conditions or [])
                ]
            }
            
        except Exception as e:
            self.logger.error(f"Failed to get deployment status: {e}")
            return {"error": str(e)}
    
    def create_scan_job(self, job_name: str, tool_name: str, target: str, 
                       parameters: Dict[str, Any]) -> bool:
        """Create Kubernetes job for scanning"""
        if not self.available:
            return False
        
        try:
            from kubernetes import client
            
            # Create job manifest
            job_manifest = {
                "apiVersion": "batch/v1",
                "kind": "Job",
                "metadata": {
                    "name": job_name,
                    "labels": {
                        "app": "vectorhunt-ai",
                        "component": "scanner",
                        "tool": tool_name
                    }
                },
                "spec": {
                    "template": {
                        "spec": {
                            "containers": [
                                {
                                    "name": "scanner",
                                    "image": "vectorhunt-ai:latest",
                                    "command": ["python", "-m", "vectorhunt_ai.tools.runner"],
                                    "args": [
                                        "--tool", tool_name,
                                        "--target", target,
                                        "--parameters", json.dumps(parameters)
                                    ],
                                    "env": [
                                        {
                                            "name": "VECTORHUNT_MODE",
                                            "value": "distributed"
                                        }
                                    ]
                                }
                            ],
                            "restartPolicy": "Never"
                        }
                    },
                    "backoffLimit": 3
                }
            }
            
            # Create job
            batch_v1 = client.BatchV1Api()
            batch_v1.create_namespaced_job(
                namespace="default",
                body=job_manifest
            )
            
            self.logger.info(f"Created Kubernetes job: {job_name}")
            return True
            
        except Exception as e:
            self.logger.error(f"Failed to create Kubernetes job: {e}")
            return False


class LoadBalancer:
    """Load balancer for distributing scan requests"""
    
    def __init__(self):
        self.worker_nodes: List[Dict[str, Any]] = []
        self.current_node = 0
        self.logger = get_logger("load_balancer")
    
    def register_worker(self, node_id: str, endpoint: str, 
                       capabilities: List[str]) -> bool:
        """Register worker node"""
        try:
            worker = {
                "id": node_id,
                "endpoint": endpoint,
                "capabilities": capabilities,
                "active_tasks": 0,
                "total_tasks": 0,
                "last_seen": datetime.now().isoformat(),
                "status": "active"
            }
            
            self.worker_nodes.append(worker)
            self.logger.info(f"Registered worker node: {node_id}")
            return True
            
        except Exception as e:
            self.logger.error(f"Failed to register worker: {e}")
            return False
    
    def get_optimal_worker(self, tool_name: str) -> Optional[Dict[str, Any]]:
        """Get optimal worker for tool execution"""
        try:
            # Filter workers by capability
            capable_workers = [
                worker for worker in self.worker_nodes
                if tool_name in worker["capabilities"] and worker["status"] == "active"
            ]
            
            if not capable_workers:
                return None
            
            # Select worker with least active tasks
            optimal_worker = min(capable_workers, key=lambda w: w["active_tasks"])
            return optimal_worker
            
        except Exception as e:
            self.logger.error(f"Error selecting optimal worker: {e}")
            return None
    
    def update_worker_status(self, node_id: str, active_tasks: int):
        """Update worker status"""
        for worker in self.worker_nodes:
            if worker["id"] == node_id:
                worker["active_tasks"] = active_tasks
                worker["last_seen"] = datetime.now().isoformat()
                break


class DistributedOrchestrator:
    """Orchestrates distributed security testing operations"""
    
    def __init__(self):
        self.task_manager = CeleryTaskManager() if CELERY_AVAILABLE else None
        self.k8s_manager = KubernetesManager()
        self.load_balancer = LoadBalancer()
        self.logger = get_logger("distributed_orchestrator")
        
        # Task tracking
        self.active_tasks: Dict[str, Dict[str, Any]] = {}
    
    async def execute_distributed_scan(self, targets: List[str], tool_name: str, 
                                      parameters: Dict[str, Any]) -> List[str]:
        """Execute scan across multiple targets using distributed workers"""
        try:
            task_ids = []
            
            if self.task_manager and self.task_manager.celery_app:
                # Use Celery for distribution
                for target in targets:
                    task_id = self.task_manager.submit_scan_task(
                        tool_name, target, parameters
                    )
                    task_ids.append(task_id)
                    
                    self.active_tasks[task_id] = {
                        "tool_name": tool_name,
                        "target": target,
                        "started_at": datetime.now().isoformat(),
                        "status": "submitted"
                    }
            
            elif self.k8s_manager.available:
                # Use Kubernetes jobs
                for i, target in enumerate(targets):
                    job_name = f"scan-{tool_name}-{i}-{int(time.time())}"
                    success = self.k8s_manager.create_scan_job(
                        job_name, tool_name, target, parameters
                    )
                    
                    if success:
                        task_ids.append(job_name)
                        self.active_tasks[job_name] = {
                            "tool_name": tool_name,
                            "target": target,
                            "started_at": datetime.now().isoformat(),
                            "status": "submitted"
                        }
            
            else:
                # Fallback to local execution
                self.logger.warning("No distributed backend available, falling back to local execution")
                for target in targets:
                    # This would execute locally
                    task_id = f"local_{tool_name}_{target}_{int(time.time())}"
                    task_ids.append(task_id)
            
            self.logger.info(f"Submitted {len(task_ids)} distributed scan tasks")
            return task_ids
            
        except Exception as e:
            self.logger.error(f"Distributed scan execution error: {e}")
            return []
    
    def get_task_status(self, task_id: str) -> Dict[str, Any]:
        """Get status of distributed task"""
        try:
            if self.task_manager and self.task_manager.celery_app:
                result = self.task_manager.get_task_result(task_id)
                return {
                    "task_id": task_id,
                    "status": result.status,
                    "result": result.result,
                    "error": result.error
                }
            
            # Fallback to local tracking
            return self.active_tasks.get(task_id, {"status": "not_found"})
            
        except Exception as e:
            self.logger.error(f"Error getting task status: {e}")
            return {"status": "error", "error": str(e)}
    
    def get_cluster_status(self) -> Dict[str, Any]:
        """Get overall cluster status"""
        try:
            status = {
                "timestamp": datetime.now().isoformat(),
                "distributed_enabled": self.task_manager is not None,
                "kubernetes_enabled": self.k8s_manager.available,
                "active_tasks": len(self.active_tasks),
                "worker_nodes": len(self.load_balancer.worker_nodes)
            }
            
            if self.task_manager:
                queue_status = self.task_manager.get_queue_status()
                status["queue_status"] = queue_status
            
            if self.k8s_manager.available:
                # Get deployment status for main components
                deployments = ["vectorhunt-api", "vectorhunt-agents", "vectorhunt-workers"]
                status["deployments"] = {}
                
                for deployment in deployments:
                    try:
                        deploy_status = self.k8s_manager.get_deployment_status(deployment, "default")
                        status["deployments"][deployment] = deploy_status
                    except:
                        status["deployments"][deployment] = {"status": "not_found"}
            
            return status
            
        except Exception as e:
            self.logger.error(f"Error getting cluster status: {e}")
            return {"error": str(e)}


# Global distributed orchestrator
distributed_orchestrator = DistributedOrchestrator()