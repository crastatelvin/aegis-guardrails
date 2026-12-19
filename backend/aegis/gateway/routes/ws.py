"""Live WebSocket stream for dashboard events."""

from __future__ import annotations

from fastapi import APIRouter, Query, WebSocket, WebSocketDisconnect
from fastapi.exceptions import HTTPException

from ...db import get_session_factory
from ..events import hub
from ..services import authenticate_raw

router = APIRouter()


@router.websocket("/v1/stream/events")
async def stream_events(websocket: WebSocket, key: str | None = Query(default=None)) -> None:
    token = key
    if not token:
        header = websocket.headers.get("authorization")
        if header and header.lower().startswith("bearer "):
            token = header[7:].strip()
    factory = get_session_factory()
    async with factory() as session:
        try:
            auth = await authenticate_raw(session, token)
        except HTTPException:
            await websocket.close(code=4401)
            return
        except Exception:
            await websocket.close(code=4401)
            return
        await session.commit()
    await hub.connect(websocket, auth.tenant_id)
    try:
        await websocket.send_json({"event": "connected", "data": {"tenant_id": auth.tenant_id, "ts": None}})
        while True:
            message = await websocket.receive_text()
            if message.strip().lower() in {"ping", "heartbeat"}:
                await websocket.send_json({"event": "pong", "data": {}})
    except WebSocketDisconnect:
        pass
    except Exception:
        pass
    finally:
        await hub.disconnect(websocket)
