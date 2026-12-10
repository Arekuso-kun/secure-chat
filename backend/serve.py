"""Pornește serverul Uvicorn local, cu minimum TLS 1.3."""

import argparse
import logging
import ssl
import sys
from collections.abc import Callable
from pathlib import Path

import uvicorn

from .config import Settings
from .main import create_app
from .schemas import MAX_MESSAGE_BYTES, normalize_username


class HideWebSocketAccessLogs(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        # Uvicorn include query string-ul în logul de handshake.
        return not (record.levelno == logging.INFO and "WebSocket " in str(record.msg))


def require_tls_1_3(_config: uvicorn.Config, default_context: Callable[[], ssl.SSLContext]) -> ssl.SSLContext:
    if not ssl.HAS_TLSv1_3:
        raise RuntimeError("Python trebuie să folosească o bibliotecă OpenSSL cu suport TLS 1.3.")
    context = default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    return context


def positive_int(value: str) -> int:
    number = int(value)
    if number <= 0:
        raise argparse.ArgumentTypeError("Valoarea trebuie să fie pozitivă.")
    return number


def create_server(settings: Settings, certificate: Path, key: Path) -> uvicorn.Server:
    config = uvicorn.Config(
        create_app(settings),
        host="127.0.0.1",
        port=settings.https_port,
        workers=1,
        ssl_certfile=certificate,
        ssl_keyfile=key,
        ssl_context_factory=require_tls_1_3,
        ws="websockets-sansio",
        ws_max_size=MAX_MESSAGE_BYTES,
        ws_per_message_deflate=False,
        timeout_graceful_shutdown=5,
        proxy_headers=False,
        access_log=False,
        server_header=False,
    )
    return uvicorn.Server(config)


def run_server(server: uvicorn.Server) -> None:
    logger = logging.getLogger("uvicorn.error")
    access_filter = HideWebSocketAccessLogs()
    logger.addFilter(access_filter)
    try:
        server.run()
    finally:
        logger.removeFilter(access_filter)


def main() -> None:
    parser = argparse.ArgumentParser(description="Pornește aplicația de mesagerie prin HTTPS pe loopback.")
    defaults = Settings()
    parser.add_argument("--port", type=int, default=defaults.https_port, help="Portul HTTPS (implicit 8443).")
    parser.add_argument("--cert", type=Path, default=Path("certs/server.pem"), help="Certificatul serverului.")
    parser.add_argument("--key", type=Path, default=Path("certs/server.key"), help="Cheia privată a serverului.")
    parser.add_argument("--db", type=Path, default=defaults.database, help="Fișierul SQLite.")
    parser.add_argument("--lab-user", help="Contul existent autorizat să acceseze pagina Experimente.")
    parser.add_argument("--session-seconds", type=positive_int, default=defaults.session_seconds)
    parser.add_argument("--rate-window", type=positive_int, default=defaults.rate_window)
    parser.add_argument("--login-ip-limit", type=positive_int, default=defaults.login_ip_limit)
    parser.add_argument("--login-account-limit", type=positive_int, default=defaults.login_account_limit)
    parser.add_argument("--register-ip-limit", type=positive_int, default=defaults.register_ip_limit)
    args = parser.parse_args()
    if not 0 <= args.port <= 65535:
        parser.error("--port trebuie să fie între 0 și 65535.")
    try:
        lab_user = normalize_username(args.lab_user) if args.lab_user is not None else None
    except ValueError as error:
        parser.error(f"--lab-user: {error}")

    settings = Settings(
        database=args.db,
        https_port=args.port,
        session_seconds=args.session_seconds,
        rate_window=args.rate_window,
        login_ip_limit=args.login_ip_limit,
        login_account_limit=args.login_account_limit,
        register_ip_limit=args.register_ip_limit,
        lab_user=lab_user,
    )
    try:
        run_server(create_server(settings, args.cert, args.key))
    except (OSError, RuntimeError) as error:
        parser.exit(1, f"Pornirea HTTPS a eșuat. {error}\n")


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")
    main()
