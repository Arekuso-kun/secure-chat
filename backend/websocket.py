"""Conexiuni WSS autentificate și livrarea mesajelor între utilizatori."""

import asyncio
from contextlib import suppress
from dataclasses import dataclass
from datetime import UTC, datetime
from time import time
from uuid import uuid4

from fastapi import APIRouter, HTTPException, Request, WebSocket, WebSocketDisconnect
from pydantic import ValidationError
from starlette.concurrency import run_in_threadpool

from .auth import AuthService
from .auth_routes import current_session
from .schemas import MAX_MESSAGE_BYTES, ChatMessage
from .security import SESSION_COOKIE, canonical_origin, require_https_host

router = APIRouter()
SESSION_CLOSED = 1008
WRITE_TIMEOUT = 3.0
INVALID_MESSAGE = {"type": "error", "code": "invalid_message", "message": "Mesajul este invalid."}
RECIPIENT_OFFLINE = {
    "type": "error", "code": "recipient_unavailable", "message": "Destinatarul nu este disponibil.",
}


@dataclass(eq=False, frozen=True)
class ChatConnection:
    socket: WebSocket
    session_id: str
    username: str
    expires_at: int


class ChatHub:
    def __init__(self, auth: AuthService):
        self.auth = auth
        # Aceeași blocare stabilește ordinea revocărilor și a trimiterilor.
        self.lock = asyncio.Lock()
        self.connections: set[ChatConnection] = set()

    async def close(self, connection: ChatConnection, code: int) -> None:
        self.connections.discard(connection)
        with suppress(OSError, RuntimeError, WebSocketDisconnect):
            async with asyncio.timeout(WRITE_TIMEOUT):
                await connection.socket.close(code=code)

    async def close_session(self, session_id: str) -> None:
        for connection in tuple(self.connections):
            if connection.session_id == session_id:
                await self.close(connection, SESSION_CLOSED)

    async def verify(self, connection: ChatConnection) -> bool:
        if connection not in self.connections:
            return False
        if await run_in_threadpool(self.auth.get_session_by_id, connection.session_id) is None:
            await self.close(connection, SESSION_CLOSED)
            return False
        return True

    async def send(self, connection: ChatConnection, payload: dict[str, str]) -> bool:
        if connection.expires_at <= time():
            await self.close(connection, SESSION_CLOSED)
            return False
        try:
            async with asyncio.timeout(WRITE_TIMEOUT):
                await connection.socket.send_json(payload)
        except (OSError, RuntimeError, WebSocketDisconnect):
            await self.close(connection, 1011)
            return False
        return True

    async def deliver(self, sender: ChatConnection, request: ChatMessage) -> bool:
        delivered = False
        message = {
            "type": "message",
            "id": str(uuid4()),
            "sender": sender.username,
            "recipient": request.recipient,
            "text": request.text,
            "sent_at": datetime.now(UTC).isoformat(),
        }
        for recipient in tuple(self.connections):
            if recipient.username == sender.username or recipient.username != request.recipient:
                continue
            if await self.verify(recipient):
                if sender.expires_at <= time():
                    await self.close(sender, SESSION_CLOSED)
                    return False
                if await self.send(recipient, message):
                    delivered = True

        return await self.send(sender, {**message, "type": "ack"} if delivered else RECIPIENT_OFFLINE)


@router.get("/api/users")
async def available_users(request: Request) -> dict[str, list[str]]:
    require_https_host(request)
    hub = request.app.state.chat
    async with hub.lock:
        session = await run_in_threadpool(current_session, request)
        online = set()
        for connection in tuple(hub.connections):
            if connection.username != session.username and await hub.verify(connection):
                online.add(connection.username)
    return {"users": sorted(online)}


@router.websocket("/ws/chat")
async def chat(socket: WebSocket) -> None:
    try:
        expected_origin = canonical_origin(socket, "wss")
        if socket.headers.getlist("origin") != [expected_origin]:
            raise HTTPException(403)
    except HTTPException:
        await socket.close(code=SESSION_CLOSED)
        return

    hub = socket.app.state.chat
    connection = None
    try:
        async with hub.lock:
            session = await run_in_threadpool(hub.auth.get_session, socket.cookies.get(SESSION_COOKIE))
            if session is None:
                await socket.close(code=SESSION_CLOSED)
                return
            await socket.accept()
            connection = ChatConnection(socket, session.id_hash, session.username, session.expires_at)
            hub.connections.add(connection)
        await receive_messages(hub, connection)
    except (OSError, WebSocketDisconnect):
        pass
    finally:
        if connection is not None:
            async with hub.lock:
                hub.connections.discard(connection)


async def receive_messages(hub: ChatHub, connection: ChatConnection) -> None:
    while True:
        try:
            async with asyncio.timeout(max(0, connection.expires_at - time())):
                frame = await connection.socket.receive()
        except TimeoutError:
            async with hub.lock:
                if connection in hub.connections:
                    await hub.close(connection, SESSION_CLOSED)
            return
        if frame["type"] == "websocket.disconnect":
            return

        async with hub.lock:
            if not await hub.verify(connection):
                return
            text = frame.get("text")
            if text is None:
                await hub.close(connection, 1003)
                return
            try:
                payload = text.encode("utf-8")
                if len(payload) > MAX_MESSAGE_BYTES:
                    await hub.close(connection, 1009)
                    return
                message = ChatMessage.model_validate_json(payload)
            except (UnicodeEncodeError, ValidationError):
                if not await hub.send(connection, INVALID_MESSAGE):
                    return
                continue
            if not await hub.deliver(connection, message):
                return
