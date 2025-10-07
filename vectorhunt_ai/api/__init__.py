"""
API module for VectorHunt AI platform.
Provides REST API endpoints for all platform functionality.
"""

try:
    from .endpoints import create_app, api_bp
    
    __all__ = [
        "create_app",
        "api_bp"
    ]
except ImportError:
    __all__ = []
