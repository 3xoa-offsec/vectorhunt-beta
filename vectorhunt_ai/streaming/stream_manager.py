"""
Stream Manager for real-time tool output streaming.
Enables live progress updates to MCP clients and AI platforms.
"""

import asyncio
import json
import time
from typing import Dict, List, Any, Optional, AsyncGenerator, Callable
from dataclasses import dataclass, asdict
from datetime import datetime
from enum import Enum

from ..utils.logging import get_logger

logger = get_logger("stream_manager")


class StreamType(Enum):
    """Types of streams"""
    TOOL_OUTPUT = "tool_output"
    PROGRESS = "progress"
    VULNERABILITY = "vulnerability"
    ERROR = "error"
    STATUS = "status"
    COMPLETION = "completion"


@dataclass
class StreamMessage:
    """Stream message structure"""
    stream_id: str
    stream_type: StreamType
    timestamp: str
    tool_name: str
    target: str
    message: str
    data: Dict[str, Any] = None
    progress: float = 0.0
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary"""
        return {
            "stream_id": self.stream_id,
            "stream_type": self.stream_type.value,
            "timestamp": self.timestamp,
            "tool_name": self.tool_name,
            "target": self.target,
            "message": self.message,
            "data": self.data or {},
            "progress": self.progress
        }


class ToolOutputStream:
    """Manages output stream for a specific tool execution"""
    
    def __init__(self, stream_id: str, tool_name: str, target: str):
        self.stream_id = stream_id
        self.tool_name = tool_name
        self.target = target
        self.start_time = time.time()
        self.subscribers: List[Callable] = []
        self.buffer: List[StreamMessage] = []
        self.completed = False
        self.progress = 0.0
        
    async def emit(self, stream_type: StreamType, message: str, 
                   data: Dict[str, Any] = None, progress: float = None):
        """Emit a stream message"""
        if progress is not None:
            self.progress = progress
        
        stream_msg = StreamMessage(
            stream_id=self.stream_id,
            stream_type=stream_type,
            timestamp=datetime.now().isoformat(),
            tool_name=self.tool_name,
            target=self.target,
            message=message,
            data=data,
            progress=self.progress
        )
        
        # Add to buffer
        self.buffer.append(stream_msg)
        
        # Notify subscribers
        for subscriber in self.subscribers:
            try:
                if asyncio.iscoroutinefunction(subscriber):
                    await subscriber(stream_msg)
                else:
                    subscriber(stream_msg)
            except Exception as e:
                logger.error(f"Error notifying subscriber: {e}")
    
    def subscribe(self, callback: Callable):
        """Subscribe to stream updates"""
        self.subscribers.append(callback)
    
    def unsubscribe(self, callback: Callable):
        """Unsubscribe from stream updates"""
        if callback in self.subscribers:
            self.subscribers.remove(callback)
    
    async def complete(self, success: bool = True, final_message: str = ""):
        """Mark stream as completed"""
        self.completed = True
        self.progress = 1.0
        
        await self.emit(
            StreamType.COMPLETION,
            final_message or f"Tool {self.tool_name} completed",
            {"success": success, "duration": time.time() - self.start_time}
        )
    
    def get_history(self) -> List[Dict[str, Any]]:
        """Get stream history"""
        return [msg.to_dict() for msg in self.buffer]


class StreamManager:
    """Manages all active streams and real-time updates"""
    
    def __init__(self):
        self.active_streams: Dict[str, ToolOutputStream] = {}
        self.global_subscribers: List[Callable] = []
        self.logger = get_logger("stream_manager")
        
        # Stream statistics
        self.stats = {
            "total_streams": 0,
            "active_streams": 0,
            "completed_streams": 0,
            "messages_sent": 0
        }
    
    def create_stream(self, tool_name: str, target: str) -> str:
        """Create a new tool output stream"""
        stream_id = f"{tool_name}_{target}_{int(time.time() * 1000)}"
        
        stream = ToolOutputStream(stream_id, tool_name, target)
        self.active_streams[stream_id] = stream
        
        # Subscribe to stream for global notifications
        stream.subscribe(self._global_stream_handler)
        
        self.stats["total_streams"] += 1
        self.stats["active_streams"] += 1
        
        self.logger.info(f"Created stream: {stream_id} for {tool_name} -> {target}")
        return stream_id
    
    def get_stream(self, stream_id: str) -> Optional[ToolOutputStream]:
        """Get stream by ID"""
        return self.active_streams.get(stream_id)
    
    async def emit_to_stream(self, stream_id: str, stream_type: StreamType, 
                            message: str, data: Dict[str, Any] = None, 
                            progress: float = None):
        """Emit message to specific stream"""
        stream = self.get_stream(stream_id)
        if stream:
            await stream.emit(stream_type, message, data, progress)
            self.stats["messages_sent"] += 1
    
    async def complete_stream(self, stream_id: str, success: bool = True, 
                             final_message: str = ""):
        """Complete a stream"""
        stream = self.get_stream(stream_id)
        if stream:
            await stream.complete(success, final_message)
            self.stats["active_streams"] -= 1
            self.stats["completed_streams"] += 1
            
            # Remove from active streams after a delay
            asyncio.create_task(self._cleanup_stream(stream_id, delay=300))
    
    async def _cleanup_stream(self, stream_id: str, delay: int = 300):
        """Cleanup completed stream after delay"""
        await asyncio.sleep(delay)
        if stream_id in self.active_streams:
            stream = self.active_streams[stream_id]
            if stream.completed:
                del self.active_streams[stream_id]
                self.logger.debug(f"Cleaned up stream: {stream_id}")
    
    def subscribe_global(self, callback: Callable):
        """Subscribe to all stream updates"""
        self.global_subscribers.append(callback)
    
    def unsubscribe_global(self, callback: Callable):
        """Unsubscribe from global updates"""
        if callback in self.global_subscribers:
            self.global_subscribers.remove(callback)
    
    async def _global_stream_handler(self, stream_msg: StreamMessage):
        """Handle global stream notifications"""
        # Notify all global subscribers
        for subscriber in self.global_subscribers:
            try:
                if asyncio.iscoroutinefunction(subscriber):
                    await subscriber(stream_msg)
                else:
                    subscriber(stream_msg)
            except Exception as e:
                self.logger.error(f"Error in global stream handler: {e}")
    
    def get_active_streams(self) -> Dict[str, Dict[str, Any]]:
        """Get all active streams"""
        return {
            stream_id: {
                "tool_name": stream.tool_name,
                "target": stream.target,
                "progress": stream.progress,
                "start_time": stream.start_time,
                "completed": stream.completed,
                "message_count": len(stream.buffer)
            }
            for stream_id, stream in self.active_streams.items()
        }
    
    def get_stream_history(self, stream_id: str) -> List[Dict[str, Any]]:
        """Get stream message history"""
        stream = self.get_stream(stream_id)
        return stream.get_history() if stream else []
    
    def get_statistics(self) -> Dict[str, Any]:
        """Get stream statistics"""
        return {
            **self.stats,
            "active_stream_details": self.get_active_streams()
        }


# Global stream manager
stream_manager = StreamManager()