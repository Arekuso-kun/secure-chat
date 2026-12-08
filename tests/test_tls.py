import asyncio
import io
import shutil
import ssl
import subprocess
import sys
import tempfile
import unittest
from concurrent.futures import Future, ThreadPoolExecutor
from contextlib import contextmanager, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from securechat.auth import MAX_FAILED_LOGINS, AuthService
from securechat.client import connect_tls, main as client_main, request_auth, run_probe
from securechat.protocol import HEADER, MAX_CHAT_LENGTH, MAX_FRAME_SIZE, receive_message, send_message
from securechat.server import open_server
from securechat.tls_config import create_server_context

PROJECT_ROOT = Path(__file__).resolve().parents[1]
GENERATOR = PROJECT_ROOT / "scripts" / "generate_lab_certs.py"
PASSWORD = "Parolă test TLS pentru Alice"
WRONG_PASSWORD = "Altă parolă de laborator"


@unittest.skipUnless(shutil.which("openssl"), "Generarea certificatelor necesită OpenSSL.")
class TLSTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory(dir=PROJECT_ROOT, prefix=".securechat-test-")
        cls.addClassCleanup(temp.cleanup)
        lab = Path(temp.name) / "lab"
        other_lab = Path(temp.name) / "other_lab"
        for directory in (lab, other_lab):
            result = subprocess.run(
                [sys.executable, str(GENERATOR), "--output", str(directory)],
                capture_output=True,
                encoding="utf-8",
                errors="replace",
                timeout=30,
            )
            if result.returncode:
                raise RuntimeError(result.stderr)
        cls.trusted_ca = lab / "ca.pem"
        cls.untrusted_ca = other_lab / "ca.pem"
        cls.context = create_server_context(lab / "server.pem", lab / "server.key")
        cls.lab = lab

    def setUp(self):
        self.auth = AuthService(self.lab / f"{self.id().rsplit('.', 1)[-1]}.sqlite3")

    @contextmanager
    def server(self):
        ready = Future()

        async def serve():
            try:
                async with open_server("127.0.0.1", 0, self.context, self.auth) as server:
                    stop = asyncio.Event()
                    ready.set_result((server.sockets[0].getsockname()[1], asyncio.get_running_loop(), stop))
                    await stop.wait()
            except Exception as error:
                if not ready.done():
                    ready.set_exception(error)
                raise

        with ThreadPoolExecutor(max_workers=1) as pool:
            worker = pool.submit(asyncio.run, serve())
            port, loop, stop = ready.result(timeout=5)
            try:
                yield port
            finally:
                loop.call_soon_threadsafe(stop.set)
                worker.result(timeout=10)

    @contextmanager
    def logged_in_as(self, port, username):
        with connect_tls("127.0.0.1", port, self.trusted_ca, "localhost") as connection:
            self.assertEqual(request_auth(connection, "login", username, PASSWORD), "authenticated")
            yield connection

    def register_pair(self):
        for username in ("alice", "bob"):
            self.assertEqual(self.auth.register(username, PASSWORD), "registered")

    def test_loopback_probe_with_valid_dns_name_and_ip(self):
        version_expected = "TLSv1.3" if ssl.HAS_TLSv1_3 else "TLSv1.2"
        for name in ("localhost", "127.0.0.1"):
            with self.subTest(name=name), self.server() as port:
                version, cipher = run_probe("127.0.0.1", port, self.trusted_ca, name)
                self.assertEqual(version, version_expected)
                self.assertTrue(cipher)

    def test_rejects_untrusted_issuer(self):
        with self.server() as port, self.assertRaises(ssl.SSLCertVerificationError):
            run_probe("127.0.0.1", port, self.untrusted_ca, "localhost")

    def test_rejects_wrong_server_name(self):
        with self.server() as port, self.assertRaises(ssl.SSLCertVerificationError):
            run_probe("127.0.0.1", port, self.trusted_ca, "wrong.invalid")

    def test_cli_register_and_login_over_tls(self):
        with self.server() as port:
            for action, expected in (("register", "Cont înregistrat."), ("login", "Autentificare reușită.")):
                argv = ["client", action, "--username", "Alice", "--host", "127.0.0.1",
                        "--port", str(port), "--ca", str(self.trusted_ca)]
                with patch.object(sys, "argv", argv), patch("securechat.client.getpass", return_value=PASSWORD):
                    output = io.StringIO()
                    with redirect_stdout(output):
                        client_main()
                self.assertEqual(output.getvalue().strip(), expected)

    def test_duplicate_account_and_bad_credentials_over_tls(self):
        with self.server() as port, connect_tls("127.0.0.1", port, self.trusted_ca, "localhost") as connection:
            self.assertEqual(request_auth(connection, "register", "Alice", PASSWORD), "registered")
            self.assertEqual(request_auth(connection, "register", "ALICE", WRONG_PASSWORD), "username_taken")
            self.assertEqual(request_auth(connection, "login", "alice", WRONG_PASSWORD), "invalid_credentials")
            self.assertEqual(request_auth(connection, "login", "missing", PASSWORD), "invalid_credentials")
            self.assertEqual(request_auth(connection, "login", "alice", PASSWORD), "authenticated")

    def test_identity_is_limited_to_the_authenticated_connection(self):
        self.assertEqual(self.auth.register("alice", PASSWORD), "registered")
        with self.server() as port:
            with connect_tls("127.0.0.1", port, self.trusted_ca, "localhost") as connection:
                self.assertEqual(request_auth(connection, "login", "alice", PASSWORD), "authenticated")
                self.assertEqual(request_auth(connection, "login", "bob", PASSWORD), "already_authenticated")

            with connect_tls("127.0.0.1", port, self.trusted_ca, "localhost") as connection:
                send_message(connection, {"type": "chat", "sender": "alice", "recipient": "bob", "text": "Mesaj fictiv"})
                self.assertEqual(receive_message(connection), {"type": "error", "status": "authentication_required"})

    def test_failed_attempts_are_counted_across_tls_reconnections(self):
        self.assertEqual(self.auth.register("alice", PASSWORD), "registered")
        with self.server() as port:
            for _ in range(MAX_FAILED_LOGINS):
                with connect_tls("127.0.0.1", port, self.trusted_ca, "localhost") as connection:
                    self.assertEqual(request_auth(connection, "login", "alice", WRONG_PASSWORD), "invalid_credentials")
            with connect_tls("127.0.0.1", port, self.trusted_ca, "localhost") as connection:
                self.assertEqual(request_auth(connection, "login", "alice", PASSWORD), "try_later")

    def test_chat_both_directions_uses_authenticated_sender(self):
        self.register_pair()
        with self.server() as port, self.logged_in_as(port, "Alice") as alice, self.logged_in_as(port, "bob") as bob:
            with connect_tls("127.0.0.1", port, self.trusted_ca, "localhost") as anonymous:
                send_message(anonymous, {"type": "chat", "recipient": "bob", "text": "Mesaj neautorizat"})
                self.assertEqual(receive_message(anonymous), {"type": "error", "status": "authentication_required"})

            hello, reply = "Salut, Bob! 👩‍💻", "Bună, Alice!"
            send_message(alice, {"type": "chat", "recipient": "BOB", "text": hello, "sender": "bob"})
            send_message(bob, {"type": "chat", "recipient": "alice", "text": reply})

            sent = {"type": "chat_result", "status": "sent"}
            self.assertCountEqual([receive_message(alice), receive_message(alice)],
                                  [sent, {"type": "chat", "sender": "bob", "text": reply}])
            self.assertCountEqual([receive_message(bob), receive_message(bob)],
                                  [sent, {"type": "chat", "sender": "alice", "text": hello}])

    def test_chat_disconnect_allows_reconnect_without_disrupting_other_user(self):
        self.register_pair()
        with self.server() as port, self.logged_in_as(port, "alice") as alice:
            with self.logged_in_as(port, "bob") as bob:
                with connect_tls("127.0.0.1", port, self.trusted_ca, "localhost") as duplicate:
                    self.assertEqual(request_auth(duplicate, "login", "bob", PASSWORD), "already_connected")
                bob.unwrap().close()

            message = {"type": "chat", "recipient": "bob", "text": "Mesaj după deconectare"}
            send_message(alice, message)
            self.assertEqual(receive_message(alice), {"type": "chat_result", "status": "recipient_unavailable"})

            with self.logged_in_as(port, "bob") as bob:
                message["text"] = "Bine ai revenit!"
                send_message(alice, message)
                self.assertEqual(receive_message(alice), {"type": "chat_result", "status": "sent"})
                self.assertEqual(receive_message(bob), {"type": "chat", "sender": "alice", "text": message["text"]})

    def test_invalid_chat_is_rejected_without_disconnect(self):
        self.register_pair()
        with self.server() as port, self.logged_in_as(port, "alice") as alice, self.logged_in_as(port, "bob") as bob:
            for text in ("   ", "x" * (MAX_CHAT_LENGTH + 1), "Text cu control\x1b"):
                with self.subTest(text=text[:30]):
                    send_message(alice, {"type": "chat", "recipient": "bob", "text": text})
                    self.assertEqual(receive_message(alice), {"type": "chat_result", "status": "invalid_message"})

            send_message(alice, {"type": "chat", "recipient": "bob", "text": "Text valid"})
            self.assertEqual(receive_message(alice), {"type": "chat_result", "status": "sent"})
            self.assertEqual(receive_message(bob), {"type": "chat", "sender": "alice", "text": "Text valid"})

    def test_oversized_frame_closes_only_its_connection(self):
        with self.server() as port:
            with connect_tls("127.0.0.1", port, self.trusted_ca, "localhost") as connection:
                connection.sendall(HEADER.pack(MAX_FRAME_SIZE + 1))
                self.assertIsNone(receive_message(connection))
            self.assertTrue(run_probe("127.0.0.1", port, self.trusted_ca, "localhost")[0])
