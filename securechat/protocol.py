"""Cadre JSON UTF-8 cu un prefix de lungime pe 4 octeți."""

import json
import socket
import struct

HEADER = struct.Struct("!I")
MAX_FRAME_SIZE = 64 * 1024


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


def send_message(connection: socket.socket, message: dict) -> None:
    if not isinstance(message, dict):
        raise ProtocolError("Mesajul trebuie să fie un obiect JSON.")
    try:
        payload = json.dumps(message, ensure_ascii=False, allow_nan=False).encode("utf-8")
    except (TypeError, ValueError, RecursionError) as error:
        raise ProtocolError("Mesajul nu poate fi codificat ca JSON UTF-8.") from error
    if len(payload) > MAX_FRAME_SIZE:
        raise ProtocolError("Mesajul depășește limita de 64 KiB.")
    connection.sendall(HEADER.pack(len(payload)) + payload)


def receive_message(connection: socket.socket) -> dict | None:
    header = _read_exact(connection, HEADER.size, allow_eof=True)
    if not header:
        return None
    (size,) = HEADER.unpack(header)
    if not 0 < size <= MAX_FRAME_SIZE:
        raise ProtocolError("Lungimea cadrului este invalidă.")
    payload = _read_exact(connection, size)
    try:
        message = json.loads(payload.decode("utf-8"), parse_constant=_reject_json_constant)
    except (ValueError, RecursionError) as error:
        raise ProtocolError("Cadrul nu conține JSON UTF-8 valid.") from error
    if not isinstance(message, dict):
        raise ProtocolError("Mesajul trebuie să fie un obiect JSON.")
    return message
