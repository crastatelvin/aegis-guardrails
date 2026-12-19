"""In-process event hub for live dashboard WebSocket updates."""

from __future__ import annotations

import asyncio
from typing import Any

from fastapi import WebSocket


class EventHub:
    def __init__(self) -> None:
        self._connections: list[tuple[WebSocket, str]] = []
        self._lock = asyncio.Lock()

    async def connect(self, websocket: WebSocket, tenant_id: str) -> None:
        await websocket.accept()
        async with self._lock:
            self._connections.append((websocket, tenant_id))

    async def disconnect(self, websocket: WebSocket) -> None:
        async with self._lock:
            self._connections = [(ws, tenant) for ws, tenant in self._connections if ws is not websocket]

    async def broadcast(self, tenant_id: str, payload: dict[str, Any]) -> None:
        stale: list[WebSocket] = []
        async with self._lock:
            targets = [ws for ws, tenant in self._connections if tenant == tenant_id]
        for ws in targets:
            try:
                await ws.send_json(payload)
            except Exception:  # noqa: BLE001
                stale.append(ws)
        for ws in stale:
            await self.disconnect(ws)

    async def close_all(self) -> None:
        async with self._lock:
            for ws, _ in self._connections:
                try:
                    await ws.close()
                except Exception:  # noqa: BLE001
                    pass
            self._connections.clear()


hub = EventHub()


async def broadcast_event(tenant_id: str, payload: dict[str, Any]) -> None:
    await hub.broadcast(tenant_id, payload)
