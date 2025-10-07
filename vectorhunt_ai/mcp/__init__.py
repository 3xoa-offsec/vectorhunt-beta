"""
MCP (Model Context Protocol) integration for VectorHunt AI platform.
Provides AI agent communication and tool orchestration capabilities.
"""

from .client import VectorHuntMCPClient
from .mcp_main import setup_mcp_server

__all__ = [
    "VectorHuntMCPClient",
    "setup_mcp_server"
]