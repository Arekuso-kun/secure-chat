"""Server TLS pentru proba locală de conectare."""

import argparse
import logging
import socket
import ssl
from pathlib import Path

from .protocol import ProtocolError, receive_message, send_message
from .tls_config import DEFAULT_PORT, SOCKET_TIMEOUT, create_server_context


def handle_connection(connection: socket.socket, context: ssl.SSLContext) -> None:
    try:
        with connection:
            connection.settimeout(SOCKET_TIMEOUT)
            with context.wrap_socket(connection, server_side=True) as tls_connection:
                message = receive_message(tls_connection)
                if message is None:
                    return
                if message != {"type": "ping"}:
                    raise ProtocolError("Tip de mesaj neașteptat.")
                send_message(tls_connection, {"type": "pong"})
    except (OSError, ProtocolError) as error:
        logging.warning("Conexiune întreruptă (%s).", type(error).__name__)


def main() -> None:
    parser = argparse.ArgumentParser(description="Pornește serverul TLS pentru proba de conectare.")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    parser.add_argument("--cert", type=Path, default=Path("certs/server.pem"))
    parser.add_argument("--key", type=Path, default=Path("certs/server.key"))
    args = parser.parse_args()

    try:
        context = create_server_context(args.cert, args.key)
        with socket.create_server((args.host, args.port)) as listener:
            listener.settimeout(1.0)
            host, port = listener.getsockname()
            print(f"Server TLS activ la {host}:{port}", flush=True)
            while True:
                try:
                    connection, _ = listener.accept()
                except TimeoutError:
                    continue
                handle_connection(connection, context)
    except KeyboardInterrupt:
        print("\nServer oprit.")
    except (OSError, OverflowError) as error:
        parser.exit(1, f"Serverul s-a oprit. {error}\n")


if __name__ == "__main__":
    main()
