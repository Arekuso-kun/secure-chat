"""Client în terminal pentru proba locală de conectare prin TLS."""

import argparse
import socket
from pathlib import Path

from .protocol import ProtocolError, receive_message, send_message
from .tls_config import DEFAULT_PORT, SOCKET_TIMEOUT, create_client_context


def run_probe(host: str, port: int, ca_file: Path, server_name: str) -> tuple[str | None, str]:
    context = create_client_context(ca_file)
    with socket.create_connection((host, port), timeout=SOCKET_TIMEOUT) as connection:
        with context.wrap_socket(connection, server_hostname=server_name) as tls_connection:
            send_message(tls_connection, {"type": "ping"})
            if receive_message(tls_connection) != {"type": "pong"}:
                raise ProtocolError("Serverul nu a răspuns cu un mesaj de tip pong.")
            cipher, _, _ = tls_connection.cipher()
            return tls_connection.version(), cipher


def main() -> None:
    parser = argparse.ArgumentParser(description="Verifică schimbul unui mesaj prin TLS.")
    parser.add_argument("--host", default="localhost")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    parser.add_argument("--ca", type=Path, default=Path("certs/ca.pem"))
    parser.add_argument("--server-name", help="Numele verificat în certificat (implicit, valoarea --host).")
    args = parser.parse_args()

    try:
        version, cipher = run_probe(args.host, args.port, args.ca, args.server_name or args.host)
    except (OSError, OverflowError, ProtocolError, ValueError) as error:
        parser.exit(1, f"Proba TLS a eșuat. {error}\n")

    print(f"Răspuns primit prin {version}, suita {cipher}.")


if __name__ == "__main__":
    main()
