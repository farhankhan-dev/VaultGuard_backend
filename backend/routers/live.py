import asyncio
import logging
from collections import defaultdict
from uuid import UUID

from fastapi import APIRouter, Depends, WebSocket, WebSocketDisconnect
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from database import get_db
from models import User
from security import decode_access_token

logger = logging.getLogger("vaultguard.live")

router = APIRouter(tags=["live"])


class ConnectionManager:
    """Manages per-user isolated WebSocket connections."""

    def __init__(self) -> None:
        self._connections: dict[UUID, set[WebSocket]] = defaultdict(set)
        self._lock = asyncio.Lock()

    async def connect(self, user_id: UUID, websocket: WebSocket) -> None:
        await websocket.accept()
        async with self._lock:
            self._connections[user_id].add(websocket)

    async def disconnect(self, user_id: UUID, websocket: WebSocket) -> None:
        async with self._lock:
            sockets = self._connections.get(user_id)
            if sockets is not None:
                sockets.discard(websocket)
                if not sockets:
                    self._connections.pop(user_id, None)

    async def broadcast_to_user(self, user_id: UUID, payload: dict) -> None:
        async with self._lock:
            sockets = list(self._connections.get(user_id, ()))

        if not sockets:
            return

        stale: list[WebSocket] = []
        for ws in sockets:
            try:
                await ws.send_json(payload)
            except Exception:
                stale.append(ws)

        if stale:
            async with self._lock:
                user_sockets = self._connections.get(user_id)
                if user_sockets is not None:
                    for ws in stale:
                        user_sockets.discard(ws)
                    if not user_sockets:
                        self._connections.pop(user_id, None)


ws_manager = ConnectionManager()


@router.websocket("/ws/live")
async def websocket_live(
    websocket: WebSocket,
    db: AsyncSession = Depends(get_db),
) -> None:
    """Authenticated per-user WebSocket stream for live masked logs and alerts."""
    token = websocket.query_params.get("token")
    user_id = decode_access_token(token) if token else None

    if user_id is None:
        await websocket.accept()
        await websocket.close(code=1008, reason="Invalid or missing token")
        return

    result = await db.execute(select(User.id).where(User.id == user_id))
    if result.scalar_one_or_none() is None:
        await websocket.accept()
        await websocket.close(code=1008, reason="User not found")
        return

    await ws_manager.connect(user_id, websocket)
    try:
        while True:
            # Keep connection alive and detect client disconnects
            await websocket.receive_text()
    except WebSocketDisconnect:
        pass
    finally:
        await ws_manager.disconnect(user_id, websocket)
