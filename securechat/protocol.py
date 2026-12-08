"""Cadre JSON UTF-8 cu un prefix de lungime pe 4 octeți."""

import asyncio
import json
import socket
import struct

HEADER = struct.Struct("!I")
MAX_FRAME_SIZE = 64 * 1024
MAX_CHAT_LENGTH = 2_000


class ProtocolError(Exception):
    """Datele nu respectă formatul protocolului."""


def _read_exact(connection: socket.socket, size: int, *, allow_eof: bool = False) -> bytes:
    data = bytearray()
    while len(data) < size:
        chunk = connection.recv(size - len(data))
        if not chunk:
            if allow_eof and not data:
                return b""
            raise ProtocolError("Conexiunea s-a închis înainte de terminarea cadrului.")
        data.extend(chunk)
    return bytes(data)


def _reject_json_constant(_: str) -> None:
    raise ValueError("Constantele numerice nefinite nu sunt permise în JSON.")


def _encode_frame(message: dict) -> bytes:
    if not isinstance(message, dict):
        raise ProtocolError("Mesajul trebuie să fie un obiect JSON.")
    try:
        payload = json.dumps(message, ensure_ascii=False, allow_nan=False).encode("utf-8")
    except (TypeError, ValueError, RecursionError) as error:
        raise ProtocolError("Mesajul nu poate fi codificat ca JSON UTF-8.") from error
    if len(payload) > MAX_FRAME_SIZE:
        raise ProtocolError("Mesajul depășește limita de 64 KiB.")
    return HEADER.pack(len(payload)) + payload


def _frame_size(header: bytes) -> int:
    (size,) = HEADER.unpack(header)
    if not 0 < size <= MAX_FRAME_SIZE:
        raise ProtocolError("Lungimea cadrului este invalidă.")
    return size


def _decode_payload(payload: bytes) -> dict:
    try:
        message = json.loads(payload.decode("utf-8"), parse_constant=_reject_json_constant)
    except (ValueError, RecursionError) as error:
        raise ProtocolError("Cadrul nu conține JSON UTF-8 valid.") from error
    if not isinstance(message, dict):
        raise ProtocolError("Mesajul trebuie să fie un obiect JSON.")
    return message


def send_message(connection: socket.socket, message: dict) -> None:
    connection.sendall(_encode_frame(message))


def receive_message(connection: socket.socket) -> dict | None:
    header = _read_exact(connection, HEADER.size, allow_eof=True)
    if not header:
        return None
    return _decode_payload(_read_exact(connection, _frame_size(header)))


async def send_message_async(writer: asyncio.StreamWriter, message: dict, timeout: float) -> None:
    if writer.is_closing():
        raise ConnectionError("Conexiunea se închide.")
    writer.write(_encode_frame(message))
    async with asyncio.timeout(timeout):
        await writer.drain()


async def receive_message_async(reader: asyncio.StreamReader, frame_timeout: float) -> dict | None:
    first_byte = await reader.read(1)
    if not first_byte:
        return None
    try:
        async with asyncio.timeout(frame_timeout):
            header = first_byte + await reader.readexactly(HEADER.size - 1)
            payload = await reader.readexactly(_frame_size(header))
    except asyncio.IncompleteReadError as error:
        raise ProtocolError("Conexiunea s-a închis înainte de terminarea cadrului.") from error
    return _decode_payload(payload)
