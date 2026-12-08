"""Server TLS cu înregistrare și autentificare locală."""

import argparse
import logging
import socket
import sqlite3
import ssl
import sys
from pathlib import Path

from argon2.exceptions import HashingError, InvalidHashError, VerificationError

from .auth import AuthService
from .protocol import ProtocolError, receive_message, send_message
from .tls_config import DEFAULT_PORT, SOCKET_TIMEOUT, create_server_context


def handle_connection(connection: socket.socket, context: ssl.SSLContext, auth: AuthService) -> None:
    try:
        with connection:
            peer_ip = connection.getpeername()[0]
            connection.settimeout(SOCKET_TIMEOUT)
            with context.wrap_socket(connection, server_side=True) as tls_connection:
                _handle_session(tls_connection, auth, peer_ip)
    except (OSError, ProtocolError) as error:
        logging.warning("Conexiune întreruptă (%s).", type(error).__name__)


def _handle_session(connection: ssl.SSLSocket, auth: AuthService, peer_ip: str) -> None:
    authenticated_user = None
    while (message := receive_message(connection)) is not None:
        if message == {"type": "ping"}:
            send_message(connection, {"type": "pong"})
            return

        action = message.get("type")
        if action not in ("register", "login"):
            status = "authentication_required" if authenticated_user is None else "unsupported_request"
            send_message(connection, {"type": "error", "status": status})
            return

        username = message.get("username")
        password = message.get("password")
        try:
            if authenticated_user is not None:
                status = "already_authenticated"
            elif action == "register":
                status = auth.register(username, password)
            else:
                status, authenticated_user = auth.login(username, password, peer_ip)
        except (sqlite3.Error, HashingError, InvalidHashError, VerificationError) as error:
            logging.error("Eroare la procesarea contului (%s).", type(error).__name__)
            status = "service_unavailable"

        send_message(connection, {"type": "auth_result", "status": status})


def main() -> None:
    parser = argparse.ArgumentParser(description="Pornește serverul SecureChat cu autentificare TLS.")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    parser.add_argument("--cert", type=Path, default=Path("certs/server.pem"))
    parser.add_argument("--key", type=Path, default=Path("certs/server.key"))
    parser.add_argument("--db", type=Path, default=Path("accounts.sqlite3"))
    args = parser.parse_args()

    try:
        context = create_server_context(args.cert, args.key)
        with socket.create_server((args.host, args.port)) as listener:
            auth = AuthService(args.db)
            listener.settimeout(1.0)
            host, port = listener.getsockname()
            print(f"Server TLS activ la {host}:{port}", flush=True)
            while True:
                try:
                    connection, _ = listener.accept()
                except TimeoutError:
                    continue
                handle_connection(connection, context, auth)
    except KeyboardInterrupt:
        print("\nServer oprit.")
    except (OSError, OverflowError, sqlite3.Error, HashingError) as error:
        parser.exit(1, f"Serverul s-a oprit. {error}\n")


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")
    main()
