"""Client în terminal pentru conturi și mesagerie prin TLS."""

import argparse
import asyncio
import socket
import ssl
import sys
import warnings
from collections.abc import Iterator
from contextlib import contextmanager
from getpass import GetPassWarning, getpass
from pathlib import Path
from threading import Thread

from .protocol import (
    MAX_CHAT_LENGTH,
    ProtocolError,
    receive_message,
    receive_message_async,
    send_message,
    send_message_async,
)
from .tls_config import DEFAULT_PORT, SOCKET_TIMEOUT, close_stream, create_client_context

AUTH_MESSAGES = {
    "registered": "Cont înregistrat.",
    "authenticated": "Autentificare reușită.",
    "already_authenticated": "Conexiunea este deja autentificată.",
    "already_connected": "Contul are deja o sesiune activă.",
    "invalid_registration": (
        "Numele trebuie să aibă 3–32 de caractere (litere ASCII, cifre sau _), "
        "iar parola 12–128 de caractere."
    ),
    "username_taken": "Numele de utilizator este deja folosit.",
    "invalid_credentials": "Nume de utilizator sau parolă incorectă.",
    "try_later": "Prea multe autentificări eșuate. Încearcă din nou peste un minut.",
    "service_unavailable": "Serviciul de conturi este momentan indisponibil.",
}
CHAT_MESSAGES = {
    "sent": "Mesaj transmis.",
    "recipient_unavailable": "Destinatarul nu este conectat.",
    "invalid_message": "Mesajul sau numele destinatarului este invalid.",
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
    return _auth_status(receive_message(connection))


def _auth_status(response: dict | None) -> str:
    if response is not None and response.get("type") == "auth_result":
        status = response.get("status")
        if isinstance(status, str) and status in AUTH_MESSAGES:
            return status
    raise ProtocolError("Serverul a trimis un răspuns de autentificare neașteptat.")


def _read_terminal(loop: asyncio.AbstractEventLoop, lines: asyncio.Queue[str]) -> None:
    while True:
        try:
            text = input()
        except (EOFError, OSError):
            text = "/quit"
        try:
            loop.call_soon_threadsafe(lines.put_nowait, text)
        except RuntimeError:
            return
        if text == "/quit":
            return


async def _send_chat_input(writer: asyncio.StreamWriter, lines: asyncio.Queue[str], recipient: str) -> None:
    while (text := await lines.get()) != "/quit":
        if not text.strip() or len(text) > MAX_CHAT_LENGTH:
            print(f"Introdu un mesaj de cel mult {MAX_CHAT_LENGTH} de caractere.", flush=True)
            continue
        await send_message_async(writer, {"type": "chat", "recipient": recipient, "text": text}, SOCKET_TIMEOUT)


async def _show_chat_messages(reader: asyncio.StreamReader) -> None:
    while (message := await receive_message_async(reader, SOCKET_TIMEOUT)) is not None:
        if message.get("type") == "chat":
            sender, text = message.get("sender"), message.get("text")
            if isinstance(sender, str) and isinstance(text, str):
                print(f"[{sender}] {text}", flush=True)
                continue
        if message.get("type") == "chat_result":
            status = message.get("status")
            if isinstance(status, str) and status in CHAT_MESSAGES:
                print(CHAT_MESSAGES[status], flush=True)
                continue
        raise ProtocolError("Serverul a trimis un răspuns de chat neașteptat.")
    print("Conexiunea la server s-a închis.", flush=True)


async def run_chat(
    host: str, port: int, ca_file: Path, server_name: str,
    username: str, password: str, recipient: str,
) -> str:
    context = create_client_context(ca_file)
    async with asyncio.timeout(SOCKET_TIMEOUT):
        reader, writer = await asyncio.open_connection(
            host, port, ssl=context, server_hostname=server_name, ssl_shutdown_timeout=SOCKET_TIMEOUT,
        )
    try:
        async with asyncio.timeout(SOCKET_TIMEOUT):
            await send_message_async(
                writer, {"type": "login", "username": username, "password": password}, SOCKET_TIMEOUT,
            )
            status = _auth_status(await receive_message_async(reader, SOCKET_TIMEOUT))
        if status != "authenticated":
            return status

        print(f"Conectat ca {username}. Mesajele tale merg la {recipient}. Scrie /quit pentru a ieși.", flush=True)
        lines: asyncio.Queue[str] = asyncio.Queue()
        Thread(target=_read_terminal, args=(asyncio.get_running_loop(), lines), daemon=True).start()
        tasks = (
            asyncio.create_task(_send_chat_input(writer, lines, recipient)),
            asyncio.create_task(_show_chat_messages(reader)),
        )
        try:
            done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
            for task in done:
                task.result()
        finally:
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
        return status
    finally:
        await close_stream(writer)


def main() -> None:
    parser = argparse.ArgumentParser(description="Client SecureChat pentru proba TLS, conturi și mesagerie.")
    parser.add_argument("action", nargs="?", choices=("probe", "register", "login", "chat"), default="probe")
    parser.add_argument("--username", help="Numele contului pentru register, login sau chat.")
    parser.add_argument("--to", dest="recipient", help="Destinatarul mesajelor trimise cu chat.")
    parser.add_argument("--host", default="localhost")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    parser.add_argument("--ca", type=Path, default=Path("certs/ca.pem"))
    parser.add_argument("--server-name", help="Numele verificat în certificat (implicit, valoarea --host).")
    args = parser.parse_args()
    if args.action != "probe" and args.username is None:
        parser.error("--username este obligatoriu pentru register, login și chat.")
    if args.action == "chat" and args.recipient is None:
        parser.error("--to este obligatoriu pentru chat.")

    endpoint = (args.host, args.port, args.ca, args.server_name or args.host)

    try:
        if args.action == "probe":
            version, cipher = run_probe(*endpoint)
            print(f"Răspuns primit prin {version}, suita {cipher}.")
            return

        with warnings.catch_warnings():
            warnings.simplefilter("error", GetPassWarning)
            password = getpass("Parolă: ")
        if args.action == "chat":
            status = asyncio.run(run_chat(*endpoint, args.username, password, args.recipient))
            if status == "authenticated":
                return
        else:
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
