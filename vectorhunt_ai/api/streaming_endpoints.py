"""
Streaming API endpoints for VectorHunt AI.
Provides real-time streaming capabilities for tool output and progress updates.
"""

from flask import Blueprint, request, jsonify
from datetime import datetime

from ..utils.logging import get_logger

logger = get_logger("streaming_api")

# Create Blueprint without SocketIO
streaming_bp = Blueprint('streaming', __name__, url_prefix='/api/streaming')

# Disable SocketIO for now
SOCKETIO_AVAILABLE = False
socketio = None


@streaming_bp.route('/status', methods=['GET'])
def streaming_status():
    """Get streaming service status"""
    try:
        return jsonify({
            "success": True,
            "streaming_enabled": False,
            "websocket_available": False,
            "message": "Streaming service running in basic mode",
            "timestamp": datetime.now().isoformat()
        })
        
    except Exception as e:
        logger.error(f"Streaming status error: {e}")
        return jsonify({"error": str(e)}), 500


@streaming_bp.route('/streams', methods=['GET'])
def list_active_streams():
    """List active streams"""
    try:
        return jsonify({
            "success": True,
            "active_streams": [],
            "total": 0,
            "message": "No active streams in basic mode",
            "timestamp": datetime.now().isoformat()
        })
        
    except Exception as e:
        logger.error(f"List streams error: {e}")
        return jsonify({"error": str(e)}), 500


@streaming_bp.route('/streams/<stream_id>', methods=['GET'])
def get_stream_status(stream_id):
    """Get specific stream status"""
    try:
        return jsonify({
            "success": False,
            "stream_id": stream_id,
            "message": "Stream not found - streaming disabled",
            "timestamp": datetime.now().isoformat()
        })
        
    except Exception as e:
        logger.error(f"Stream status error: {e}")
        return jsonify({"error": str(e)}), 500