"""Conturi, parole Argon2id și sesiuni opace persistate în SQLite."""

import secrets
from time import time

from argon2 import PasswordHasher, Type
from argon2.exceptions import VerifyMismatchError
from sqlalchemy import delete
from sqlalchemy.dialects.sqlite import insert
from sqlalchemy.engine import Engine
from sqlalchemy.orm import sessionmaker

from .database import User, WebSession
from .schemas import Credentials
from .security import token_digest, token_matches_format


class AuthService:
    def __init__(self, engine: Engine, session_seconds: int):
        self.database = sessionmaker(engine, expire_on_commit=False)
        self.session_seconds = session_seconds
        self.hasher = PasswordHasher(type=Type.ID)
        self.dummy_hash = self.hasher.hash(secrets.token_bytes(32))

    def register(self, credentials: Credentials) -> bool:
        password_hash = self.hasher.hash(credentials.password.get_secret_value())
        insert_user = insert(User).values(username=credentials.username, password_hash=password_hash)
        with self.database.begin() as db:
            result = db.execute(insert_user.on_conflict_do_nothing(index_elements=[User.username]))
            return result.rowcount == 1

    def user_exists(self, username: str) -> bool:
        with self.database() as db:
            return db.get(User, username) is not None

    def verify_credentials(self, credentials: Credentials) -> str | None:
        with self.database() as db:
            user = db.get(User, credentials.username)

        # Verifică o parolă cu același algoritm și când numele lipsește.
        try:
            self.hasher.verify(
                user.password_hash if user is not None else self.dummy_hash,
                credentials.password.get_secret_value(),
            )
        except VerifyMismatchError:
            return None
        return user.username if user is not None else None

    def create_session(self, username: str, previous_id: str | None) -> tuple[str, WebSession]:
        now = int(time())
        token = secrets.token_urlsafe(32)
        session = WebSession(
            id_hash=token_digest(token),
            username=username,
            csrf_token=secrets.token_urlsafe(32),
            expires_at=now + self.session_seconds,
        )
        with self.database.begin() as db:
            db.execute(delete(WebSession).where(WebSession.expires_at <= now))
            if previous_id is not None:
                db.execute(delete(WebSession).where(WebSession.id_hash == previous_id))
            db.add(session)
        return token, session

    def get_session(self, token: str | None) -> WebSession | None:
        if not token_matches_format(token):
            return None
        return self.get_session_by_id(token_digest(token))

    def get_session_by_id(self, session_id: str) -> WebSession | None:
        with self.database() as db:
            session = db.get(WebSession, session_id)
            if session is not None and session.expires_at > time():
                return session
        return None

    def revoke(self, session: WebSession) -> None:
        with self.database.begin() as db:
            db.execute(delete(WebSession).where(WebSession.id_hash == session.id_hash))
