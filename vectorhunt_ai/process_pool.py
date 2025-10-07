"""
Process Pool with Auto-Scaling for VectorHunt AI - Intelligent process pool with auto-scaling capabilities.
Provides advanced process management with dynamic worker scaling based on system resources.
"""

import asyncio
import threading
import time
import uuid
from typing import Dict, List, Any, Optional, Callable, Tuple
from dataclasses import dataclass, field
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor
from queue import Queue, Full, Empty

from .utils.logging import get_logger
from .performance_monitor import performance_monitor


@dataclass
class Task:
    """Represents a task in the process pool"""
    id: str
    func: Callable
    args: Tuple = field(default_factory=tuple)
    kwargs: Dict[str, Any] = field(default_factory=dict)
    submitted_at: datetime = field(default_factory=datetime.now)
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    result: Any = None
    error: Optional[str] = None
    status: str = "pending"  # pending, running, completed, failed
    priority: int = 1  # 1=low, 5=high
    timeout: Optional[int] = None  # seconds


@dataclass
class Worker:
    """Represents a worker thread in the pool"""
    id: int
    thread: Optional[threading.Thread] = None
    active: bool = True
    current_task: Optional[Task] = None
    tasks_completed: int = 0
    start_time: datetime = field(default_factory=datetime.now)


class ProcessPool:
    """Intelligent process pool with auto-scaling capabilities"""

    def __init__(self, min_workers: int = 2, max_workers: int = 20, scale_threshold: float = 0.8):
        self.logger = get_logger("process_pool")

        self.min_workers = min_workers
        self.max_workers = max_workers
        self.scale_threshold = scale_threshold

        # Core components
        self.pool_lock = threading.Lock()
        self.task_queue: Queue = Queue(maxsize=1000)
        self.result_store: Dict[str, Task] = {}
        self.workers: Dict[int, Worker] = {}
        self.worker_id_counter = 0

        # Auto-scaling
        self.scaling_active = True
        self.monitor_thread: Optional[threading.Thread] = None

        # Statistics
        self.total_tasks_submitted = 0
        self.total_tasks_completed = 0
        self.total_tasks_failed = 0

        # Initialize pool
        self._initialize_pool()

    def _initialize_pool(self) -> None:
        """Initialize the process pool with minimum workers"""
        self.logger.info(f"Initializing process pool with {self.min_workers} workers")

        for _ in range(self.min_workers):
            self._create_worker()

        # Start monitoring thread
        self.monitor_thread = threading.Thread(target=self._monitor_performance, daemon=True)
        self.monitor_thread.start()

    def _create_worker(self) -> int:
        """Create a new worker thread"""
        with self.pool_lock:
            worker_id = self.worker_id_counter
            self.worker_id_counter += 1

            worker = Worker(id=worker_id)
            self.workers[worker_id] = worker

            worker.thread = threading.Thread(target=self._worker_thread, args=(worker_id,), daemon=True)
            worker.thread.start()

            self.logger.debug(f"Created worker {worker_id}")
            return worker_id

    def submit_task(self, task_id: str, func: Callable, *args, priority: int = 1,
                   timeout: Optional[int] = None, **kwargs) -> str:
        """Submit a task to the process pool"""
        task = Task(
            id=task_id,
            func=func,
            args=args,
            kwargs=kwargs,
            priority=priority,
            timeout=timeout
        )

        try:
            self.task_queue.put(task, timeout=5)  # 5 second timeout
            with self.pool_lock:
                self.result_store[task_id] = task
                self.total_tasks_submitted += 1

            self.logger.debug(f"Submitted task {task_id} with priority {priority}")
            return task_id

        except Full:
            self.logger.warning(f"Task queue full, failed to submit task {task_id}")
            raise Exception("Task queue is full")

    def get_task_result(self, task_id: str) -> Dict[str, Any]:
        """Get result of a submitted task"""
        with self.pool_lock:
            task = self.result_store.get(task_id)

        if not task:
            return {"error": "Task not found"}

        if task.status in ["pending", "running"]:
            return {"status": task.status, "message": "Task still in progress"}

        result = {
            "status": task.status,
            "result": task.result,
            "error": task.error,
            "submitted_at": task.submitted_at.isoformat(),
            "completed_at": task.completed_at.isoformat() if task.completed_at else None,
            "execution_time": (task.completed_at - task.started_at).total_seconds() if task.completed_at and task.started_at else None
        }

        return result

    def _worker_thread(self, worker_id: int) -> None:
        """Worker thread function"""
        self.logger.debug(f"Worker {worker_id} started")

        while True:
            try:
                # Get task from queue
                task = self.task_queue.get(timeout=30)  # 30 second timeout

                if not task:
                    continue

                # Update worker status
                with self.pool_lock:
                    if worker_id in self.workers:
                        self.workers[worker_id].current_task = task
                        task.started_at = datetime.now()
                        task.status = "running"

                self.logger.debug(f"Worker {worker_id} executing task {task.id}")

                try:
                    # Execute task with timeout
                    if task.timeout:
                        result = self._execute_with_timeout(task.func, task.args, task.kwargs, task.timeout)
                    else:
                        result = task.func(*task.args, **task.kwargs)

                    # Update task status
                    with self.pool_lock:
                        task.status = "completed"
                        task.result = result
                        task.completed_at = datetime.now()
                        self.total_tasks_completed += 1

                        if worker_id in self.workers:
                            self.workers[worker_id].current_task = None
                            self.workers[worker_id].tasks_completed += 1

                    self.logger.debug(f"Worker {worker_id} completed task {task.id}")

                except Exception as e:
                    # Update task status on failure
                    with self.pool_lock:
                        task.status = "failed"
                        task.error = str(e)
                        task.completed_at = datetime.now()
                        self.total_tasks_failed += 1

                        if worker_id in self.workers:
                            self.workers[worker_id].current_task = None

                    self.logger.error(f"Worker {worker_id} failed task {task.id}: {e}")

                finally:
                    self.task_queue.task_done()

            except Empty:
                # No tasks available, check if we should scale down
                with self.pool_lock:
                    active_workers = len([w for w in self.workers.values() if w.active])
                    if active_workers > self.min_workers:
                        # Check if this worker has been idle
                        if worker_id in self.workers and not self.workers[worker_id].current_task:
                            self._scale_down_worker(worker_id)
                            break
                continue

            except Exception as e:
                self.logger.error(f"Worker {worker_id} encountered error: {e}")
                time.sleep(5)  # Brief pause before continuing

    def _execute_with_timeout(self, func: Callable, args: Tuple, kwargs: Dict[str, Any], timeout: int) -> Any:
        """Execute function with timeout using ThreadPoolExecutor"""
        with ThreadPoolExecutor(max_workers=1) as executor:
            future = executor.submit(func, *args, **kwargs)
            return future.result(timeout=timeout)

    def _monitor_performance(self) -> None:
        """Monitor performance and scale pool accordingly"""
        while self.scaling_active:
            try:
                time.sleep(10)  # Monitor every 10 seconds

                # Get current system usage
                system_usage = performance_monitor.get_current_usage()

                with self.pool_lock:
                    # Calculate pool utilization
                    active_workers = len([w for w in self.workers.values() if w.active])
                    busy_workers = len([w for w in self.workers.values() if w.current_task is not None])
                    utilization = busy_workers / active_workers if active_workers > 0 else 0

                    queue_size = self.task_queue.qsize()

                    # Auto-scaling logic
                    if utilization > self.scale_threshold and active_workers < self.max_workers:
                        # Scale up
                        workers_to_add = min(2, self.max_workers - active_workers)
                        for _ in range(workers_to_add):
                            self._scale_up(1)
                        self.logger.info(f"Scaled up pool: {active_workers} -> {active_workers + workers_to_add} workers")

                    elif utilization < 0.3 and active_workers > self.min_workers and queue_size == 0:
                        # Scale down
                        workers_to_remove = min(1, active_workers - self.min_workers)
                        for _ in range(workers_to_remove):
                            self._scale_down(1)
                        self.logger.info(f"Scaled down pool: {active_workers} -> {active_workers - workers_to_remove} workers")

                    # Emergency scaling based on system resources
                    cpu_usage = system_usage.get("cpu_percent", 0)
                    memory_usage = system_usage.get("memory_percent", 0)

                    if cpu_usage > 95 or memory_usage > 95:
                        # System under extreme load, scale down aggressively
                        target_workers = max(self.min_workers, active_workers // 2)
                        workers_to_remove = active_workers - target_workers
                        for _ in range(workers_to_remove):
                            self._scale_down(1)
                        self.logger.warning(f"Emergency scale down due to high resource usage: {active_workers} -> {target_workers}")

            except Exception as e:
                self.logger.error(f"Performance monitoring error: {e}")
                time.sleep(30)

    def _scale_up(self, count: int) -> None:
        """Add workers to the pool"""
        for _ in range(count):
            self._create_worker()

    def _scale_down(self, count: int) -> None:
        """Remove workers from the pool"""
        with self.pool_lock:
            active_workers = [wid for wid, w in self.workers.items() if w.active and not w.current_task]

            for worker_id in active_workers[:count]:
                self._scale_down_worker(worker_id)

    def _scale_down_worker(self, worker_id: int) -> None:
        """Scale down a specific worker"""
        if worker_id in self.workers:
            self.workers[worker_id].active = False
            self.logger.debug(f"Marked worker {worker_id} for shutdown")

    def get_pool_stats(self) -> Dict[str, Any]:
        """Get current pool statistics"""
        with self.pool_lock:
            active_workers = len([w for w in self.workers.values() if w.active])
            busy_workers = len([w for w in self.workers.values() if w.current_task is not None])
            total_workers = len(self.workers)

            worker_stats = []
            for worker in self.workers.values():
                worker_stats.append({
                    "id": worker.id,
                    "active": worker.active,
                    "busy": worker.current_task is not None,
                    "tasks_completed": worker.tasks_completed,
                    "uptime": (datetime.now() - worker.start_time).total_seconds()
                })

            return {
                "active_workers": active_workers,
                "busy_workers": busy_workers,
                "total_workers": total_workers,
                "utilization": busy_workers / active_workers if active_workers > 0 else 0,
                "queue_size": self.task_queue.qsize(),
                "total_tasks_submitted": self.total_tasks_submitted,
                "total_tasks_completed": self.total_tasks_completed,
                "total_tasks_failed": self.total_tasks_failed,
                "completion_rate": self.total_tasks_completed / self.total_tasks_submitted if self.total_tasks_submitted > 0 else 0,
                "workers": worker_stats
            }

    def shutdown(self, timeout: int = 30) -> None:
        """Shutdown the process pool"""
        self.logger.info("Shutting down process pool...")

        # Stop scaling
        self.scaling_active = False

        # Mark all workers as inactive
        with self.pool_lock:
            for worker in self.workers.values():
                worker.active = False

        # Wait for threads to finish
        if self.monitor_thread:
            self.monitor_thread.join(timeout=5)

        # Wait for task queue to empty
        try:
            self.task_queue.join()  # Wait for all tasks to complete
        except:
            pass

        # Join worker threads
        for worker in self.workers.values():
            if worker.thread and worker.thread.is_alive():
                worker.thread.join(timeout=2)

        self.logger.info("Process pool shutdown complete")

    def submit_async_task(self, func: Callable, *args, **kwargs) -> str:
        """Submit an async task and return task ID"""
        task_id = str(uuid.uuid4())
        return self.submit_task(task_id, func, *args, **kwargs)

    def wait_for_task(self, task_id: str, timeout: int = 300) -> Dict[str, Any]:
        """Wait for a task to complete"""
        start_time = time.time()

        while time.time() - start_time < timeout:
            result = self.get_task_result(task_id)

            if result.get("status") in ["completed", "failed"]:
                return result

            time.sleep(0.5)

        return {"status": "timeout", "error": f"Task {task_id} timed out after {timeout} seconds"}

    def get_pending_tasks(self) -> List[str]:
        """Get list of pending task IDs"""
        with self.pool_lock:
            return [task_id for task_id, task in self.result_store.items()
                   if task.status == "pending"]

    def get_running_tasks(self) -> List[str]:
        """Get list of running task IDs"""
        with self.pool_lock:
            return [task_id for task_id, task in self.result_store.items()
                   if task.status == "running"]

    def cancel_task(self, task_id: str) -> bool:
        """Cancel a pending task"""
        with self.pool_lock:
            if task_id in self.result_store:
                task = self.result_store[task_id]
                if task.status == "pending":
                    task.status = "cancelled"
                    task.error = "Task was cancelled"
                    task.completed_at = datetime.now()
                    return True
        return False

    def get_worker_performance(self) -> Dict[str, Any]:
        """Get performance statistics for all workers"""
        with self.pool_lock:
            performance = {}

            for worker_id, worker in self.workers.items():
                uptime = (datetime.now() - worker.start_time).total_seconds()
                performance_rate = worker.tasks_completed / uptime if uptime > 0 else 0

                performance[worker_id] = {
                    "tasks_completed": worker.tasks_completed,
                    "uptime_seconds": uptime,
                    "performance_rate": performance_rate,  # tasks per second
                    "current_task": worker.current_task.id if worker.current_task else None,
                    "active": worker.active
                }

            return performance

    def optimize_pool_size(self) -> None:
        """Optimize pool size based on current workload and system resources"""
        system_usage = performance_monitor.get_current_usage()

        with self.pool_lock:
            active_workers = len([w for w in self.workers.values() if w.active])
            queue_size = self.task_queue.qsize()

            # Calculate optimal size based on system resources
            cpu_usage = system_usage.get("cpu_percent", 0)
            memory_usage = system_usage.get("memory_percent", 0)

            # Base optimal size on CPU cores available
            try:
                import os
                cpu_count = os.cpu_count() or 4
                optimal_size = min(cpu_count, self.max_workers)
            except:
                optimal_size = 4

            # Adjust based on resource usage
            if cpu_usage > 80 or memory_usage > 80:
                optimal_size = max(self.min_workers, optimal_size // 2)
            elif cpu_usage < 30 and memory_usage < 50:
                optimal_size = min(self.max_workers, optimal_size + 2)

            # Adjust based on queue size
            if queue_size > 10:
                optimal_size = min(self.max_workers, optimal_size + 1)
            elif queue_size == 0 and active_workers > self.min_workers:
                optimal_size = max(self.min_workers, optimal_size - 1)

            # Scale to optimal size
            if optimal_size > active_workers:
                workers_to_add = optimal_size - active_workers
                self._scale_up(workers_to_add)
                self.logger.info(f"Optimized pool size: scaled up to {optimal_size} workers")
            elif optimal_size < active_workers:
                workers_to_remove = active_workers - optimal_size
                self._scale_down(workers_to_remove)
                self.logger.info(f"Optimized pool size: scaled down to {optimal_size} workers")


# Global process pool instance
process_pool = ProcessPool()