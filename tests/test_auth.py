import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from argon2 import PasswordHasher

from securechat.auth import LOGIN_WINDOW_SECONDS, MAX_FAILED_LOGINS, AuthService

PROJECT_ROOT = Path(__file__).resolve().parents[1]
PASSWORD = "Parolă sintetică 28"
WRONG_PASSWORD = "Altă parolă sintetică"


class AuthTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(dir=PROJECT_ROOT, prefix=".securechat-test-")
        self.addCleanup(temp.cleanup)
        self.database = Path(temp.name) / "test.sqlite3"
        self.auth = AuthService(self.database)

    def test_password_hashes_use_argon2id_with_individual_salts(self):
        for username in ("alice", "bob"):
            self.assertEqual(self.auth.register(username, PASSWORD), "registered")

        with closing(sqlite3.connect(self.database)) as db:
            hashes = [row[0] for row in db.execute("SELECT password_hash FROM users")]
        self.assertEqual(len(hashes), 2)
        for password_hash in hashes:
            self.assertTrue(password_hash.startswith("$argon2id$"))
            self.assertNotIn(PASSWORD, password_hash)
            self.assertTrue(PasswordHasher().verify(password_hash, PASSWORD))
        self.assertNotEqual(hashes[0].split("$")[4], hashes[1].split("$")[4])

        reopened = AuthService(self.database)
        self.assertEqual(reopened.login("ALICE", PASSWORD, "127.0.0.1"), ("authenticated", "alice"))

    def test_invalid_registration_is_rejected(self):
        for username, password in (
            ("a", PASSWORD), ("user space", PASSWORD), (None, PASSWORD),
            ("alice", "short"), ("alice", "x" * 129), ("alice", "\ud800" * 12), ("alice", 123),
        ):
            with self.subTest(username=username, password=password):
                self.assertEqual(self.auth.register(username, password), "invalid_registration")
        with closing(sqlite3.connect(self.database)) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM users").fetchone()[0], 0)

    def test_login_limit_expires_and_is_separate_per_source(self):
        self.assertEqual(self.auth.register("alice", PASSWORD), "registered")
        source, other_source = "127.0.0.1", "127.0.0.2"
        with patch("securechat.auth.monotonic", return_value=100.0) as clock:
            for _ in range(MAX_FAILED_LOGINS):
                self.assertEqual(self.auth.login("alice", WRONG_PASSWORD, source), ("invalid_credentials", None))
            clock.return_value += LOGIN_WINDOW_SECONDS - 1
            self.assertEqual(self.auth.login("alice", PASSWORD, source), ("try_later", None))
            self.assertEqual(self.auth.login("alice", PASSWORD, other_source), ("authenticated", "alice"))
            clock.return_value += 1
            self.assertEqual(self.auth.login("alice", PASSWORD, source), ("authenticated", "alice"))
