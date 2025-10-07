"""
Progress tracking for long-running security tools.
Provides real-time progress updates and ETA calculations.
"""

import time
import re
from typing import Dict, Any, Optional, Callable
from dataclasses import dataclass

from ..utils.logging import get_logger
from .stream_manager import stream_manager, StreamType

logger = get_logger("progress_tracker")


@dataclass
class ProgressInfo:
    """Progress information for a tool"""
    current: int = 0
    total: int = 0
    percentage: float = 0.0
    eta_seconds: float = 0.0
    speed: str = ""
    status: str = "running"
    
    def update(self, current: int = None, total: int = None):
        """Update progress information"""
        if current is not None:
            self.current = current
        if total is not None:
            self.total = total
        
        if self.total > 0:
            self.percentage = (self.current / self.total) * 100
        else:
            self.percentage = 0.0


class ProgressTracker:
    """Tracks progress for security tools with pattern recognition"""
    
    def __init__(self):
        self.progress_patterns = self._initialize_progress_patterns()
        self.active_trackers: Dict[str, ProgressInfo] = {}
        self.logger = get_logger("progress_tracker")
    
    def _initialize_progress_patterns(self) -> Dict[str, Dict[str, str]]:
        """Initialize progress patterns for different tools"""
        return {
            "nmap": {
                "progress": r"(\d+)% done",
                "eta": r"ETA: (\d+):(\d+):(\d+)",
                "current": r"Scanning (\d+) hosts",
                "total": r"(\d+) hosts up"
            },
            "nuclei": {
                "progress": r"\[(\d+)/(\d+)\]",
                "current": r"(\d+) templates loaded",
                "speed": r"(\d+) req/sec"
            },
            "gobuster": {
                "progress": r"Progress: (\d+), Found: (\d+)",
                "current": r"(\d+)/(\d+)",
                "speed": r"(\d+\.\d+) req/sec"
            },
            "ffuf": {
                "progress": r":: Progress: \[(\d+)/(\d+)\]",
                "speed": r"(\d+) req/sec"
            },
            "sqlmap": {
                "progress": r"(\d+)% \((\d+)/(\d+)\)",
                "current": r"testing (\w+) parameter",
                "status": r"(vulnerable|not vulnerable)"
            },
            "hydra": {
                "progress": r"\[(\d+)\]\[(\w+)\]",
                "current": r"attempt (\d+)",
                "status": r"(login|password found)"
            },
            "hashcat": {
                "progress": r"(\d+\.\d+)% \((\d+)/(\d+)\)",
                "speed": r"(\d+\.\d+) [kMG]H/s",
                "eta": r"ETA: (\d+):(\d+):(\d+)"
            },
            "amass": {
                "progress": r"(\d+) names discovered",
                "current": r"(\d+) active enumerations"
            },
            "feroxbuster": {
                "progress": r"(\d+)c (\d+)s (\d+)f",
                "speed": r"(\d+) req/sec"
            }
        }
    
    def start_tracking(self, stream_id: str, tool_name: str) -> bool:
        """Start tracking progress for a tool"""
        try:
            self.active_trackers[stream_id] = ProgressInfo()
            self.logger.info(f"Started progress tracking for {tool_name} (stream: {stream_id})")
            return True
        except Exception as e:
            self.logger.error(f"Failed to start tracking: {e}")
            return False
    
    def parse_output_line(self, stream_id: str, tool_name: str, line: str) -> bool:
        """Parse a line of tool output for progress information"""
        if stream_id not in self.active_trackers:
            return False
        
        tracker = self.active_trackers[stream_id]
        patterns = self.progress_patterns.get(tool_name.lower(), {})
        
        updated = False
        
        try:
            # Check for progress patterns
            if "progress" in patterns:
                match = re.search(patterns["progress"], line)
                if match:
                    if len(match.groups()) == 1:
                        # Percentage format
                        percentage = float(match.group(1))
                        tracker.percentage = min(percentage, 100.0)
                        updated = True
                    elif len(match.groups()) == 2:
                        # Current/Total format
                        current = int(match.group(1))
                        total = int(match.group(2))
                        tracker.update(current, total)
                        updated = True
            
            # Check for speed patterns
            if "speed" in patterns:
                match = re.search(patterns["speed"], line)
                if match:
                    tracker.speed = match.group(1)
                    updated = True
            
            # Check for ETA patterns
            if "eta" in patterns:
                match = re.search(patterns["eta"], line)
                if match:
                    if len(match.groups()) == 3:
                        hours = int(match.group(1))
                        minutes = int(match.group(2))
                        seconds = int(match.group(3))
                        tracker.eta_seconds = hours * 3600 + minutes * 60 + seconds
                        updated = True
            
            # Check for status patterns
            if "status" in patterns:
                match = re.search(patterns["status"], line)
                if match:
                    tracker.status = match.group(1)
                    updated = True
            
            # Generic vulnerability detection
            if any(keyword in line.lower() for keyword in 
                   ['vulnerability', 'exploit', 'critical', 'high', 'found']):
                # Emit vulnerability notification
                asyncio.create_task(stream_manager.emit_to_stream(
                    stream_id,
                    StreamType.VULNERABILITY,
                    f"Potential finding: {line.strip()[:100]}",
                    {"raw_line": line.strip()}
                ))
            
            # Update stream if progress changed
            if updated:
                asyncio.create_task(stream_manager.emit_to_stream(
                    stream_id,
                    StreamType.PROGRESS,
                    f"Progress: {tracker.percentage:.1f}%",
                    {
                        "progress": tracker.percentage / 100.0,
                        "current": tracker.current,
                        "total": tracker.total,
                        "eta_seconds": tracker.eta_seconds,
                        "speed": tracker.speed,
                        "status": tracker.status
                    },
                    tracker.percentage / 100.0
                ))
            
            return updated
            
        except Exception as e:
            self.logger.error(f"Error parsing progress line: {e}")
            return False
    
    def stop_tracking(self, stream_id: str):
        """Stop tracking progress for a stream"""
        if stream_id in self.active_trackers:
            del self.active_trackers[stream_id]
            self.logger.info(f"Stopped progress tracking for stream: {stream_id}")
    
    def get_progress(self, stream_id: str) -> Optional[ProgressInfo]:
        """Get current progress for a stream"""
        return self.active_trackers.get(stream_id)
    
    def estimate_completion_time(self, stream_id: str) -> float:
        """Estimate completion time based on current progress"""
        tracker = self.active_trackers.get(stream_id)
        if not tracker or tracker.percentage <= 0:
            return 0.0
        
        # Simple linear estimation
        if tracker.eta_seconds > 0:
            return tracker.eta_seconds
        
        # Fallback estimation based on percentage
        elapsed_time = time.time() - getattr(tracker, 'start_time', time.time())
        if tracker.percentage > 5:  # Only estimate after 5% progress
            total_estimated_time = (elapsed_time / tracker.percentage) * 100
            remaining_time = total_estimated_time - elapsed_time
            return max(0, remaining_time)
        
        return 0.0


# Global progress tracker
progress_tracker = ProgressTracker()