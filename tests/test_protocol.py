import io
import json
import unittest

from securechat.protocol import HEADER, MAX_FRAME_SIZE, ProtocolError, receive_message, send_message


class FragmentedReader:
    def __init__(self, data: bytes):
        self.stream = io.BytesIO(data)

    def recv(self, size: int) -> bytes:
        return self.stream.read(min(size, 2))


class FrameWriter:
    def __init__(self):
        self.data = bytearray()

    def sendall(self, data: bytes) -> None:
        self.data.extend(data)


class ProtocolTests(unittest.TestCase):
    def test_fragmented_header_and_unicode_payload(self):
        message = {"text": "Bună, Ștefan! 🌐"}
        payload = json.dumps(message, ensure_ascii=False).encode("utf-8")
        reader = FragmentedReader(HEADER.pack(len(payload)) + payload)

        self.assertEqual(receive_message(reader), message)

    def test_consecutive_frames(self):
        sender = FrameWriter()
        send_message(sender, {"type": "ping"})
        send_message(sender, {"type": "pong"})
        receiver = FragmentedReader(bytes(sender.data))
        self.assertEqual(receive_message(receiver), {"type": "ping"})
        self.assertEqual(receive_message(receiver), {"type": "pong"})

    def test_disconnect_before_header(self):
        self.assertIsNone(receive_message(FragmentedReader(b"")))

    def test_truncated_frame(self):
        for data in (b"\x00\x00", HEADER.pack(3) + b"{}"):
            with self.subTest(data=data), self.assertRaises(ProtocolError):
                receive_message(FragmentedReader(data))

    def test_invalid_length(self):
        for size in (0, MAX_FRAME_SIZE + 1):
            with self.subTest(size=size), self.assertRaises(ProtocolError):
                receive_message(FragmentedReader(HEADER.pack(size)))

    def test_invalid_payload(self):
        for payload in (b"\xff", b"{", b"[]", b'{"value": NaN}'):
            with self.subTest(payload=payload), self.assertRaises(ProtocolError):
                receive_message(FragmentedReader(HEADER.pack(len(payload)) + payload))

    def test_oversized_message_cannot_be_sent(self):
        sender = FrameWriter()
        with self.assertRaises(ProtocolError):
            send_message(sender, {"text": "x" * MAX_FRAME_SIZE})
        self.assertEqual(sender.data, b"")
