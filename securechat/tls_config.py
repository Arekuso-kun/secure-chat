"""Configurarea TLS pentru conexiunile SecureChat."""

import asyncio
import ssl
from contextlib import suppress
from pathlib import Path

DEFAULT_PORT = 8443
SOCKET_TIMEOUT = 5.0
MIN_TLS_VERSION = ssl.TLSVersion.TLSv1_3 if ssl.HAS_TLSv1_3 else ssl.TLSVersion.TLSv1_2


def create_server_context(cert_file: Path, key_file: Path) -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = MIN_TLS_VERSION
    context.load_cert_chain(certfile=cert_file, keyfile=key_file)
    return context


def create_client_context(ca_file: Path) -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = MIN_TLS_VERSION
    context.hostname_checks_common_name = False
    context.load_verify_locations(cafile=ca_file)
    return context


async def close_stream(writer: asyncio.StreamWriter) -> None:
    writer.close()
    with suppress(OSError):
        await writer.wait_closed()
