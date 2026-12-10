"""Serviciu WebSocket echo pe loopback pentru experimentele de transport SASI."""

import argparse
import asyncio
import ssl
import sys
from contextlib import suppress
from dataclasses import dataclass
from http import HTTPStatus
from pathlib import Path

from websockets.asyncio.client import ClientConnection, connect
from websockets.asyncio.server import ServerConnection, serve
from websockets.exceptions import ConnectionClosed, WebSocketException
from websockets.http11 import Request, Response

HOST = "127.0.0.1"
ECHO_PATH = "/echo"
MAX_PAYLOAD_BYTES = 16_384
TIMEOUT_SECONDS = 5
PROBE_MESSAGE = "SASI_TEST_ECHO_01"


@dataclass(frozen=True)
class Scenario:
    port: int
    tls_version: ssl.TLSVersion | None

    @property
    def tls_name(self) -> str | None:
        return self.tls_version.name.replace("_", ".") if self.tls_version is not None else None

    def uri(self, port: int) -> str:
        scheme = "ws" if self.tls_version is None else "wss"
        return f"{scheme}://{HOST}:{port}{ECHO_PATH}"


SCENARIOS = {
    "ws": Scenario(8765, None),
    "tls12": Scenario(8766, ssl.TLSVersion.TLSv1_2),
    "tls13": Scenario(8767, ssl.TLSVersion.TLSv1_3),
}


def check_request(connection: ServerConnection, request: Request) -> Response | None:
    if request.path != ECHO_PATH:
        return connection.respond(HTTPStatus.NOT_FOUND, "Endpoint inexistent.\n")
    if "Cookie" in request.headers or "Authorization" in request.headers:
        return connection.respond(HTTPStatus.BAD_REQUEST, "Endpoint-ul nu acceptă credențiale.\n")
    return None


async def echo(connection: ServerConnection) -> None:
    with suppress(ConnectionClosed):
        async for message in connection:
            await connection.send(message)


def echo_server(scenario: Scenario, port: int, certificate: Path, key: Path) -> serve:
    context = None
    if scenario.tls_version is not None:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = scenario.tls_version
        context.maximum_version = scenario.tls_version
        context.load_cert_chain(certificate, key)

    return serve(
        echo,
        HOST,
        port,
        ssl=context,
        process_request=check_request,
        compression=None,
        max_size=MAX_PAYLOAD_BYTES,
        open_timeout=TIMEOUT_SECONDS,
    )


def connect_echo(scenario: Scenario, port: int, ca: Path, *, server_hostname: str | None = None) -> connect:
    context = ssl.create_default_context(cafile=ca) if scenario.tls_version is not None else None
    return connect(
        scenario.uri(port),
        ssl=context,
        server_hostname=server_hostname,
        compression=None,
        max_size=MAX_PAYLOAD_BYTES,
        open_timeout=TIMEOUT_SECONDS,
        close_timeout=TIMEOUT_SECONDS,
        proxy=None,
    )


def verified_transport(connection: ClientConnection, scenario: Scenario) -> tuple[str | None, str | None]:
    tls = connection.transport.get_extra_info("ssl_object")
    version = tls.version() if tls is not None else None
    expected = scenario.tls_name
    if version != expected:
        raise RuntimeError(f"Versiune TLS neașteptată: {version!r}. Așteptat: {expected!r}.")

    cipher = tls.cipher() if tls is not None else None
    return version, cipher[0] if cipher is not None else None


async def probe(scenario: Scenario, port: int, ca: Path, *, server_hostname: str | None = None) -> tuple[str | None, str | None]:
    async with connect_echo(scenario, port, ca, server_hostname=server_hostname) as connection:
        transport = verified_transport(connection, scenario)
        async with asyncio.timeout(TIMEOUT_SECONDS):
            await connection.send(PROBE_MESSAGE)
            if await connection.recv() != PROBE_MESSAGE:
                raise RuntimeError("Răspunsul diferă de mesajul sintetic trimis.")
        return transport


async def run_server(scenario: Scenario, port: int, certificate: Path, key: Path) -> None:
    async with echo_server(scenario, port, certificate, key) as server:
        print(f"Echo experimental disponibil la {scenario.uri(port)}. Oprire cu Ctrl+C.", flush=True)
        await server.serve_forever()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    server = commands.add_parser("serve", help="Pornește un scenariu local.")
    client = commands.add_parser("probe", help="Verifică negocierea și răspunsul echo.")
    for command in (server, client):
        command.add_argument("scenario", choices=SCENARIOS)
        command.add_argument("--port", type=int, help="Port local alternativ.")
    server.add_argument("--cert", type=Path, default=Path("certs/server.pem"))
    server.add_argument("--key", type=Path, default=Path("certs/server.key"))
    client.add_argument("--ca", type=Path, default=Path("certs/ca.pem"))

    args = parser.parse_args()
    scenario = SCENARIOS[args.scenario]
    port = scenario.port if args.port is None else args.port
    if not 1 <= port <= 65535:
        parser.error("--port trebuie să fie între 1 și 65535.")

    try:
        if args.command == "serve":
            asyncio.run(run_server(scenario, port, args.cert, args.key))
        else:
            version, cipher = asyncio.run(probe(scenario, port, args.ca))
            transport = f"WSS, {version}, {cipher}, certificat validat" if version else "WS fără TLS"
            print(f"Echo identic prin {transport}.")
    except KeyboardInterrupt:
        return
    except (OSError, ValueError, RuntimeError, WebSocketException) as error:
        parser.exit(1, f"Scenariul {args.scenario} a eșuat. {error}\n")


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")
    main()
