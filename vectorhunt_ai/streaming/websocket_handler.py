"""
WebSocket Handler for VectorHunt AI Streaming.
Provides real-time WebSocket connections for streaming tool output to web clients.
"""

import asyncio
import json
import logging
from typing import Dict, List, Any, Optional, Set
from datetime import datetime

try:
    import websockets
    from websockets.exceptions import ConnectionClosedError, WebSocketException
    WEBSOCKETS_AVAILABLE = True
except ImportError:
    WEBSOCKETS_AVAILABLE = False
    websockets = None

from .stream_manager import stream_manager, StreamType
from ..utils.logging import get_logger

logger = get_logger("websocket_handler")


class WebSocketHandler:
    """WebSocket handler for real-time streaming to web clients"""

    def __init__(self, host: str = "0.0.0.0", port: int = 8081):
        self.host = host
        self.port = port
        self.server: Optional[websockets.WebSocketServer] = None
        self.connected_clients: Set[websockets.WebSocketServerProtocol] = set()
        self.client_subscriptions: Dict[websockets.WebSocketServerProtocol, Set[str]] = {}
        self.running = False

        if not WEBSOCKETS_AVAILABLE:
            logger.warning("websockets library not available. WebSocket functionality disabled.")
            return

    async def start_server(self) -> None:
        """Start the WebSocket server"""
        if not WEBSOCKETS_AVAILABLE:
            logger.error("Cannot start WebSocket server: websockets library not installed")
            return

        try:
            self.running = True
            self.server = await websockets.serve(
                self._handle_connection,
                self.host,
                self.port,
                ping_interval=30,
                ping_timeout=10,
                close_timeout=5
            )

            logger.info(f"WebSocket server started on ws://{self.host}:{self.port}")

            # Subscribe to stream manager for global updates
            stream_manager.subscribe_global(self._on_stream_update)

            # Keep server running
            await self.server.wait_closed()

        except Exception as e:
            logger.error(f"Failed to start WebSocket server: {e}")
            self.running = False
            raise

    async def stop_server(self) -> None:
        """Stop the WebSocket server"""
        if self.server:
            self.running = False
            self.server.close()
            await self.server.wait_closed()
            logger.info("WebSocket server stopped")

    async def _handle_connection(self, websocket: websockets.WebSocketServerProtocol,
                                path: str) -> None:
        """Handle individual WebSocket connections"""
        try:
            # Add client to connected set
            self.connected_clients.add(websocket)
            self.client_subscriptions[websocket] = set()

            client_info = f"{websocket.remote_address[0]}:{websocket.remote_address[1]}"
            logger.info(f"WebSocket client connected: {client_info}")

            # Send welcome message
            welcome_msg = {
                "type": "welcome",
                "message": "Connected to VectorHunt AI Streaming Server",
                "timestamp": datetime.now().isoformat(),
                "server_info": {
                    "version": "2.0.0",
                    "active_streams": len(stream_manager.active_streams),
                    "total_clients": len(self.connected_clients)
                }
            }
            await websocket.send(json.dumps(welcome_msg))

            # Handle client messages
            async for message in websocket:
                try:
                    await self._handle_client_message(websocket, message)
                except json.JSONDecodeError:
                    logger.warning(f"Invalid JSON received from {client_info}")
                    await websocket.send(json.dumps({
                        "type": "error",
                        "message": "Invalid JSON format",
                        "timestamp": datetime.now().isoformat()
                    }))

        except ConnectionClosedError:
            logger.info(f"WebSocket client disconnected: {client_info}")
        except WebSocketException as e:
            logger.error(f"WebSocket error for {client_info}: {e}")
        except Exception as e:
            logger.error(f"Unexpected error handling WebSocket connection: {e}")
        finally:
            # Clean up client
            if websocket in self.connected_clients:
                self.connected_clients.remove(websocket)
            if websocket in self.client_subscriptions:
                del self.client_subscriptions[websocket]

            logger.debug(f"Cleaned up WebSocket client: {client_info}")

    async def _handle_client_message(self, websocket: websockets.WebSocketServerProtocol,
                                    message: str) -> None:
        """Handle messages from WebSocket clients"""
        try:
            data = json.loads(message)
            msg_type = data.get("type", "unknown")

            if msg_type == "subscribe":
                await self._handle_subscribe(websocket, data)
            elif msg_type == "unsubscribe":
                await self._handle_unsubscribe(websocket, data)
            elif msg_type == "get_active_streams":
                await self._handle_get_active_streams(websocket)
            elif msg_type == "get_stream_history":
                await self._handle_get_stream_history(websocket, data)
            elif msg_type == "ping":
                await websocket.send(json.dumps({
                    "type": "pong",
                    "timestamp": datetime.now().isoformat()
                }))
            else:
                logger.warning(f"Unknown message type: {msg_type}")
                await websocket.send(json.dumps({
                    "type": "error",
                    "message": f"Unknown message type: {msg_type}",
                    "timestamp": datetime.now().isoformat()
                }))

        except json.JSONDecodeError:
            await websocket.send(json.dumps({
                "type": "error",
                "message": "Invalid JSON format",
                "timestamp": datetime.now().isoformat()
            }))

    async def _handle_subscribe(self, websocket: websockets.WebSocketServerProtocol,
                               data: Dict[str, Any]) -> None:
        """Handle stream subscription requests"""
        stream_ids = data.get("stream_ids", [])
        if isinstance(stream_ids, str):
            stream_ids = [stream_ids]

        subscriptions = self.client_subscriptions.get(websocket, set())

        for stream_id in stream_ids:
            if stream_manager.get_stream(stream_id):
                subscriptions.add(stream_id)
                logger.debug(f"Client subscribed to stream: {stream_id}")
            else:
                logger.warning(f"Client attempted to subscribe to non-existent stream: {stream_id}")

        self.client_subscriptions[websocket] = subscriptions

        await websocket.send(json.dumps({
            "type": "subscription_updated",
            "subscribed_streams": list(subscriptions),
            "timestamp": datetime.now().isoformat()
        }))

    async def _handle_unsubscribe(self, websocket: websockets.WebSocketServerProtocol,
                                 data: Dict[str, Any]) -> None:
        """Handle stream unsubscription requests"""
        stream_ids = data.get("stream_ids", [])
        if isinstance(stream_ids, str):
            stream_ids = [stream_ids]

        subscriptions = self.client_subscriptions.get(websocket, set())

        for stream_id in stream_ids:
            subscriptions.discard(stream_id)
            logger.debug(f"Client unsubscribed from stream: {stream_id}")

        self.client_subscriptions[websocket] = subscriptions

        await websocket.send(json.dumps({
            "type": "subscription_updated",
            "subscribed_streams": list(subscriptions),
            "timestamp": datetime.now().isoformat()
        }))

    async def _handle_get_active_streams(self, websocket: websockets.WebSocketServerProtocol) -> None:
        """Send list of active streams to client"""
        active_streams = stream_manager.get_active_streams()

        await websocket.send(json.dumps({
            "type": "active_streams",
            "streams": active_streams,
            "total_count": len(active_streams),
            "timestamp": datetime.now().isoformat()
        }))

    async def _handle_get_stream_history(self, websocket: websockets.WebSocketServerProtocol,
                                        data: Dict[str, Any]) -> None:
        """Send stream history to client"""
        stream_id = data.get("stream_id")
        if not stream_id:
            await websocket.send(json.dumps({
                "type": "error",
                "message": "stream_id required for history request",
                "timestamp": datetime.now().isoformat()
            }))
            return

        history = stream_manager.get_stream_history(stream_id)

        await websocket.send(json.dumps({
            "type": "stream_history",
            "stream_id": stream_id,
            "history": history,
            "message_count": len(history),
            "timestamp": datetime.now().isoformat()
        }))

    async def _on_stream_update(self, stream_msg: Any) -> None:
        """Handle stream updates from stream manager"""
        try:
            # Convert stream message to WebSocket format
            ws_message = {
                "type": "stream_update",
                "stream_data": stream_msg.to_dict(),
                "timestamp": datetime.now().isoformat()
            }

            message_json = json.dumps(ws_message)

            # Send to all subscribed clients
            disconnected_clients = set()

            for client in self.connected_clients:
                try:
                    subscriptions = self.client_subscriptions.get(client, set())

                    # Send to clients subscribed to this stream or all streams (*)
                    if "*" in subscriptions or stream_msg.stream_id in subscriptions:
                        await client.send(message_json)

                except ConnectionClosedError:
                    disconnected_clients.add(client)
                except Exception as e:
                    logger.error(f"Error sending message to client: {e}")
                    disconnected_clients.add(client)

            # Clean up disconnected clients
            for client in disconnected_clients:
                if client in self.connected_clients:
                    self.connected_clients.remove(client)
                if client in self.client_subscriptions:
                    del self.client_subscriptions[client]

        except Exception as e:
            logger.error(f"Error handling stream update: {e}")

    async def broadcast_system_status(self) -> None:
        """Broadcast system status to all connected clients"""
        if not self.running:
            return

        try:
            status_msg = {
                "type": "system_status",
                "data": {
                    "active_streams": len(stream_manager.active_streams),
                    "connected_clients": len(self.connected_clients),
                    "system_stats": stream_manager.get_statistics()
                },
                "timestamp": datetime.now().isoformat()
            }

            message_json = json.dumps(status_msg)
            disconnected_clients = set()

            for client in self.connected_clients:
                try:
                    await client.send(message_json)
                except ConnectionClosedError:
                    disconnected_clients.add(client)
                except Exception as e:
                    logger.error(f"Error broadcasting status to client: {e}")
                    disconnected_clients.add(client)

            # Clean up disconnected clients
            for client in disconnected_clients:
                if client in self.connected_clients:
                    self.connected_clients.remove(client)
                if client in self.client_subscriptions:
                    del self.client_subscriptions[client]

        except Exception as e:
            logger.error(f"Error broadcasting system status: {e}")

    def get_connection_stats(self) -> Dict[str, Any]:
        """Get WebSocket connection statistics"""
        return {
            "running": self.running,
            "connected_clients": len(self.connected_clients),
            "total_subscriptions": sum(len(subs) for subs in self.client_subscriptions.values()),
            "host": self.host,
            "port": self.port
        }


# Global WebSocket handler instance
websocket_handler = WebSocketHandler()