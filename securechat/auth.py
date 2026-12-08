"""Conturi SQLite, parole Argon2id și limitarea autentificărilor eșuate."""

import re
import secrets
import sqlite3
from contextlib import closing
from pathlib import Path
from time import monotonic

from argon2 import PasswordHasher, Type
from argon2.exceptions import VerifyMismatchError

USERNAME = re.compile(r"[A-Za-z0-9_]{3,32}")
MAX_FAILED_LOGINS = 5
LOGIN_WINDOW_SECONDS = 60.0


def normalize_username(username: object) -> str | None:
    if isinstance(username, str) and USERNAME.fullmatch(username):
        return username.lower()
    return None


def _validate_credentials(username: object, password: object) -> tuple[str, str] | None:
    account_name = normalize_username(username)
    if account_name is None:
        return None
    if not isinstance(password, str) or not 12 <= len(password) <= 128:
        return None
    try:
        password.encode("utf-8")
    except UnicodeEncodeError:
        return None
    return account_name, password


class AuthService:
    def __init__(self, database: Path):
        self.database = database
        self.hasher = PasswordHasher(type=Type.ID)
        self.dummy_hash = self.hasher.hash(secrets.token_bytes(32))
        self.failed_logins: dict[str, tuple[int, float]] = {}
        with closing(sqlite3.connect(self.database)) as db, db:
            db.execute("""
                CREATE TABLE IF NOT EXISTS users (
                    username TEXT PRIMARY KEY NOT NULL,
                    password_hash TEXT NOT NULL
                )
            """)

    def register(self, username: object, password: object) -> str:
        credentials = _validate_credentials(username, password)
        if credentials is None:
            return "invalid_registration"
        account_name, secret = credentials
        password_hash = self.hasher.hash(secret)
        with closing(sqlite3.connect(self.database)) as db, db:
            result = db.execute(
                "INSERT INTO users (username, password_hash) VALUES (?, ?) "
                "ON CONFLICT (username) DO NOTHING",
                (account_name, password_hash),
            )
            return "registered" if result.rowcount == 1 else "username_taken"

    def login(self, username: object, password: object, peer_ip: str) -> tuple[str, str | None]:
        now = monotonic()
        self.failed_logins = {
            ip: attempts for ip, attempts in self.failed_logins.items() if attempts[1] > now
        }
        count, expires_at = self.failed_logins.get(peer_ip, (0, now + LOGIN_WINDOW_SECONDS))
        if count >= MAX_FAILED_LOGINS:
            return "try_later", None

        credentials = _validate_credentials(username, password)
        if credentials is not None:
            account_name, secret = credentials
            if self._verify_password(account_name, secret):
                return "authenticated", account_name

        self.failed_logins[peer_ip] = (count + 1, expires_at)
        return "invalid_credentials", None

    def _verify_password(self, username: str, password: str) -> bool:
        with closing(sqlite3.connect(self.database)) as db:
            row = db.execute(
                "SELECT password_hash FROM users WHERE username = ?", (username,)
            ).fetchone()

        # Folosim același algoritm și pentru un nume care nu există.
        try:
            self.hasher.verify(row[0] if row is not None else self.dummy_hash, password)
        except VerifyMismatchError:
            return False
        return row is not None
