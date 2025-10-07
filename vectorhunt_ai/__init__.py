"""
VectorHunt AI - Enterprise Vulnerability Assessment Platform

A comprehensive, AI-driven security testing framework designed for
identifying and exploiting vulnerabilities in enterprise environments.
"""

__version__ = "1.0.0"
__author__ = "VectorHunt AI Team"
__license__ = "MIT"

# Import main components with error handling
try:
    from .config import config
    from .server import VectorHuntServer
    
    __all__ = [
        "config",
        "VectorHuntServer",
        "__version__",
        "__author__",
        "__license__"
    ]
except ImportError as e:
    # Fallback for development
    __all__ = [
        "__version__",
        "__author__",
        "__license__"
    ]
