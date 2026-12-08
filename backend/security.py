"""Validarea originii, tokenurile și limitele de cereri."""

import re
from hashlib import sha256
from math import ceil
from time import monotonic
from typing import TypeGuard

from fastapi import HTTPException, Request
from starlette.requests import HTTPConnection

SESSION_COOKIE = "__Host-securechat_session"
CSRF_HEADER = "X-CSRF-Token"
TOKEN = re.compile(r"[A-Za-z0-9_-]{43}")


def token_matches_format(value: str | None) -> TypeGuard[str]:
    return value is not None and TOKEN.fullmatch(value) is not None


def token_digest(value: str) -> str:
    return sha256(value.encode("ascii")).hexdigest()


def configured_https_host(connection: HTTPConnection) -> str:
    # Portul 0 folosește portul real al socketului Uvicorn, furnizat în ASGI.
    port = connection.app.state.settings.https_port or connection.scope["server"][1]
    return "localhost" if port == 443 else f"localhost:{port}"


def canonical_origin(connection: HTTPConnection, scheme: str) -> str:
    host = configured_https_host(connection)
    if connection.scope["scheme"] != scheme or connection.headers.getlist("host") != [host]:
        raise HTTPException(403, "Autentificarea este disponibilă pe originea HTTPS locală configurată.")
    return f"https://{host}"


def require_https_host(request: Request) -> str:
    return canonical_origin(request, "https")


def require_same_origin(request: Request) -> None:
    if request.headers.getlist("origin") != [require_https_host(request)]:
        raise HTTPException(403, "Originea cererii nu este permisă.")


class RateLimiter:
    """Ferestre fixe în memoria buclei de evenimente Uvicorn."""

    def __init__(self, window: int):
        self.window = window
        self.attempts: dict[tuple[str, str], tuple[int, float]] = {}

    def check(self, group: str, identifier: str, limit: int) -> None:
        now = monotonic()
        self.attempts = {key: entry for key, entry in self.attempts.items() if entry[1] > now}
        key = (group, identifier)
        count, deadline = self.attempts.get(key, (0, now + self.window))
        if count >= limit:
            raise HTTPException(
                429, "Prea multe încercări. Încearcă din nou mai târziu.",
                headers={"Retry-After": str(ceil(deadline - now))},
            )
        self.attempts[key] = count + 1, deadline
