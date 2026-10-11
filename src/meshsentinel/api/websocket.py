"""WebSocket Hub for real-time telemetry and alert broadcasting."""

import asyncio
from typing import Any

from fastapi import WebSocket, WebSocketDisconnect

from meshsentinel.core.logging import get_logger

logger = get_logger(__name__)


class WebSocketHub:
    """Manages active WebSocket connections and broadcasts JSON messages."""

    def __init__(self, max_connections: int = 100):
        self.active_connections: list[WebSocket] = []
        self.max_connections = max_connections
        self._lock = asyncio.Lock()

    async def connect(self, websocket: WebSocket) -> bool:
        """Accept and register a WebSocket connection."""
        if len(self.active_connections) >= self.max_connections:
            await websocket.close(code=1013, reason="Max connections reached")
            return False

        await websocket.accept()
        async with self._lock:
            self.active_connections.append(websocket)
        logger.info(
            "WebSocket client connected",
            total=len(self.active_connections),
        )
        return True

    async def disconnect(self, websocket: WebSocket) -> None:
        """Remove a WebSocket connection."""
        async with self._lock:
            if websocket in self.active_connections:
                self.active_connections.remove(websocket)
        logger.info(
            "WebSocket client disconnected",
            total=len(self.active_connections),
        )

    async def broadcast(self, message: dict[str, Any]) -> int:
        """Broadcast a JSON message to all connected clients.

        Returns the number of successfully delivered messages.
        """
        delivered = 0
        dead_connections = []

        for connection in list(self.active_connections):
            try:
                await connection.send_json(message)
                delivered += 1
            except Exception:
                dead_connections.append(connection)

        # Clean up dead connections
        for conn in dead_connections:
            await self.disconnect(conn)

        return delivered

    @property
    def connection_count(self) -> int:
        """Number of currently active WebSocket connections."""
        return len(self.active_connections)
