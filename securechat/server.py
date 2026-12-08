"""Server TLS cu autentificare și mesagerie între sesiuni."""

import argparse
import asyncio
import logging
import sqlite3
import ssl
import sys
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from unicodedata import category

from argon2.exceptions import HashingError, InvalidHashError, VerificationError

from .auth import AuthService, normalize_username
from .protocol import MAX_CHAT_LENGTH, ProtocolError, receive_message_async, send_message_async
from .tls_config import DEFAULT_PORT, SOCKET_TIMEOUT, close_stream, create_server_context


class ChatServer:
    def __init__(self, auth: AuthService):
        self.auth = auth
        self.auth_lock = asyncio.Lock()
        self.sessions: dict[str, asyncio.StreamWriter] = {}

    async def handle_connection(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        username = None
        peer_ip = writer.get_extra_info("peername")[0]
        try:
            while True:
                # O conversație poate rămâne inactivă, dar trebuie să termine orice cadru început.
                async with asyncio.timeout(SOCKET_TIMEOUT if username is None else None):
                    message = await receive_message_async(reader, SOCKET_TIMEOUT)
                if message is None:
                    return
                if message == {"type": "ping"}:
                    await send_message_async(writer, {"type": "pong"}, SOCKET_TIMEOUT)
                    return

                action = message.get("type")
                if action in ("register", "login"):
                    if username is None:
                        status, username = await self._authenticate(action, message, peer_ip)
                        if username is not None:
                            self.sessions[username] = writer
                    else:
                        status = "already_authenticated"
                    await send_message_async(writer, {"type": "auth_result", "status": status}, SOCKET_TIMEOUT)
                elif action == "chat" and username is not None:
                    status = await self._forward_message(username, message)
                    await send_message_async(writer, {"type": "chat_result", "status": status}, SOCKET_TIMEOUT)
                else:
                    status = "authentication_required" if username is None else "unsupported_request"
                    await send_message_async(writer, {"type": "error", "status": status}, SOCKET_TIMEOUT)
                    return
        except (OSError, ProtocolError) as error:
            logging.warning("Conexiune întreruptă (%s).", type(error).__name__)
        finally:
            if username is not None:
                del self.sessions[username]
            await close_stream(writer)

    async def _authenticate(self, action: str, message: dict, peer_ip: str) -> tuple[str, str | None]:
        username = message.get("username")
        password = message.get("password")
        try:
            # Argon2id și SQLite rulează în afara buclei de rețea, pe rând.
            async with self.auth_lock:
                if action == "register":
                    return await asyncio.to_thread(self.auth.register, username, password), None
                status, account = await asyncio.to_thread(self.auth.login, username, password, peer_ip)
        except (sqlite3.Error, HashingError, InvalidHashError, VerificationError) as error:
            logging.error("Eroare la procesarea contului (%s).", type(error).__name__)
            return "service_unavailable", None

        if account in self.sessions:
            return "already_connected", None
        return status, account

    async def _forward_message(self, sender: str, message: dict) -> str:
        recipient = normalize_username(message.get("recipient"))
        text = message.get("text")
        if (
            recipient is None
            or not isinstance(text, str)
            or not 1 <= len(text) <= MAX_CHAT_LENGTH
            or not text.strip()
            or any(category(character) in ("Cc", "Cs") for character in text)
        ):
            return "invalid_message"

        destination = self.sessions.get(recipient)
        if destination is None:
            return "recipient_unavailable"
        try:
            await send_message_async(destination, {"type": "chat", "sender": sender, "text": text}, SOCKET_TIMEOUT)
        except OSError:
            destination.close()
            return "recipient_unavailable"
        return "sent"


@asynccontextmanager
async def open_server(
    host: str, port: int, context: ssl.SSLContext, auth: AuthService,
) -> AsyncIterator[asyncio.Server]:
    server = await asyncio.start_server(
        ChatServer(auth).handle_connection,
        host, port,
        ssl=context,
        ssl_handshake_timeout=SOCKET_TIMEOUT,
        ssl_shutdown_timeout=SOCKET_TIMEOUT,
    )
    try:
        yield server
    finally:
        server.close()
        server.abort_clients()
        await server.wait_closed()


async def run_server(host: str, port: int, context: ssl.SSLContext, auth: AuthService) -> None:
    async with open_server(host, port, context, auth) as server:
        address = server.sockets[0].getsockname()
        print(f"Server TLS activ la {address[0]}:{address[1]}", flush=True)
        await asyncio.Event().wait()


def main() -> None:
    parser = argparse.ArgumentParser(description="Pornește serverul de mesagerie SecureChat prin TLS.")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    parser.add_argument("--cert", type=Path, default=Path("certs/server.pem"))
    parser.add_argument("--key", type=Path, default=Path("certs/server.key"))
    parser.add_argument("--db", type=Path, default=Path("accounts.sqlite3"))
    args = parser.parse_args()

    try:
        context = create_server_context(args.cert, args.key)
        asyncio.run(run_server(args.host, args.port, context, AuthService(args.db)))
    except KeyboardInterrupt:
        print("\nServer oprit.")
    except (OSError, OverflowError, sqlite3.Error, HashingError) as error:
        parser.exit(1, f"Serverul s-a oprit. {error}\n")


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")
    main()
