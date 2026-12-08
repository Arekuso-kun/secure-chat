"""Client în terminal pentru proba TLS, înregistrare și autentificare."""

import argparse
import socket
import ssl
import sys
import warnings
from collections.abc import Iterator
from contextlib import contextmanager
from getpass import GetPassWarning, getpass
from pathlib import Path

from .protocol import ProtocolError, receive_message, send_message
from .tls_config import DEFAULT_PORT, SOCKET_TIMEOUT, create_client_context

AUTH_MESSAGES = {
    "registered": "Cont înregistrat.",
    "authenticated": "Autentificare reușită.",
    "already_authenticated": "Conexiunea este deja autentificată.",
    "invalid_registration": (
        "Numele trebuie să aibă 3–32 de caractere (litere ASCII, cifre sau _), "
        "iar parola 12–128 de caractere."
    ),
    "username_taken": "Numele de utilizator este deja folosit.",
    "invalid_credentials": "Nume de utilizator sau parolă incorectă.",
    "try_later": "Prea multe autentificări eșuate. Încearcă din nou peste un minut.",
    "service_unavailable": "Serviciul de conturi este momentan indisponibil.",
}


@contextmanager
def connect_tls(host: str, port: int, ca_file: Path, server_name: str) -> Iterator[ssl.SSLSocket]:
    context = create_client_context(ca_file)
    with socket.create_connection((host, port), timeout=SOCKET_TIMEOUT) as connection:
        with context.wrap_socket(connection, server_hostname=server_name) as tls_connection:
            yield tls_connection


def run_probe(host: str, port: int, ca_file: Path, server_name: str) -> tuple[str | None, str]:
    with connect_tls(host, port, ca_file, server_name) as connection:
        send_message(connection, {"type": "ping"})
        if receive_message(connection) != {"type": "pong"}:
            raise ProtocolError("Serverul nu a răspuns cu un mesaj de tip pong.")
        cipher, _, _ = connection.cipher()
        return connection.version(), cipher


def request_auth(connection: ssl.SSLSocket, action: str, username: str, password: str) -> str:
    send_message(connection, {"type": action, "username": username, "password": password})
    response = receive_message(connection)
    if response is not None and response.get("type") == "auth_result":
        status = response.get("status")
        if isinstance(status, str) and status in AUTH_MESSAGES:
            return status
    raise ProtocolError("Serverul a trimis un răspuns de autentificare neașteptat.")


def main() -> None:
    parser = argparse.ArgumentParser(description="Client SecureChat pentru proba TLS și conturi.")
    parser.add_argument("action", nargs="?", choices=("probe", "register", "login"), default="probe")
    parser.add_argument("--username", help="Numele contului pentru register sau login.")
    parser.add_argument("--host", default="localhost")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    parser.add_argument("--ca", type=Path, default=Path("certs/ca.pem"))
    parser.add_argument("--server-name", help="Numele verificat în certificat (implicit, valoarea --host).")
    args = parser.parse_args()
    if args.action != "probe" and args.username is None:
        parser.error("--username este obligatoriu pentru register și login.")

    endpoint = (args.host, args.port, args.ca, args.server_name or args.host)

    try:
        if args.action == "probe":
            version, cipher = run_probe(*endpoint)
            print(f"Răspuns primit prin {version}, suita {cipher}.")
            return

        with warnings.catch_warnings():
            warnings.simplefilter("error", GetPassWarning)
            password = getpass("Parolă: ")
        with connect_tls(*endpoint) as connection:
            status = request_auth(connection, args.action, args.username, password)
    except (EOFError, GetPassWarning):
        parser.exit(1, "Parola trebuie introdusă într-un terminal care poate ascunde caracterele.\n")
    except KeyboardInterrupt:
        parser.exit(130, "\nOperație anulată.\n")
    except (OSError, OverflowError, ProtocolError, ValueError) as error:
        parser.exit(1, f"Operația TLS a eșuat. {error}\n")

    if status in ("registered", "authenticated"):
        print(AUTH_MESSAGES[status])
        return
    parser.exit(1, f"{AUTH_MESSAGES[status]}\n")


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")
    main()
