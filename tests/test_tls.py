import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path

from securechat.client import run_probe
from securechat.server import handle_connection
from securechat.tls_config import create_server_context

PROJECT_ROOT = Path(__file__).resolve().parents[1]
GENERATOR = PROJECT_ROOT / "scripts" / "generate_lab_certs.py"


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
                text=True,
                timeout=30,
            )
            if result.returncode:
                raise RuntimeError(result.stderr)
        cls.trusted_ca = lab / "ca.pem"
        cls.untrusted_ca = other_lab / "ca.pem"
        cls.context = create_server_context(lab / "server.pem", lab / "server.key")

    @contextmanager
    def server(self):
        with socket.create_server(("127.0.0.1", 0)) as listener, ThreadPoolExecutor(max_workers=1) as pool:
            listener.settimeout(5)

            def serve_once():
                connection, _ = listener.accept()
                handle_connection(connection, self.context)

            worker = pool.submit(serve_once)
            yield listener.getsockname()[1]
            worker.result(timeout=10)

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
