"""Rutele HTTPS pentru înregistrare și sesiuni."""

import secrets
from datetime import UTC, datetime

from fastapi import APIRouter, HTTPException, Request, Response
from pydantic import ValidationError
from starlette.concurrency import run_in_threadpool

from .database import WebSession
from .schemas import Credentials
from .security import CSRF_HEADER, SESSION_COOKIE, require_https_host, require_same_origin, token_digest, token_matches_format

router = APIRouter(prefix="/api/auth")
MAX_CREDENTIALS_BYTES = 4096
INVALID_LOGIN = "Nume de utilizator sau parolă incorectă."
INVALID_REGISTRATION = (
    "Numele trebuie să aibă 3–32 de litere ASCII, cifre sau caractere _, iar parola 12–128 de caractere."
)


async def read_credentials(request: Request, invalid_status: int, invalid_message: str) -> Credentials:
    media_type = request.headers.get("content-type", "").partition(";")[0].strip().lower()
    if media_type != "application/json":
        raise HTTPException(415, "Trimite datele în format JSON.")
    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > MAX_CREDENTIALS_BYTES:
            raise HTTPException(413, "Cererea este prea mare.")
        body.extend(chunk)
    try:
        return Credentials.model_validate_json(body)
    except ValidationError:
        raise HTTPException(invalid_status, invalid_message) from None


def current_session(request: Request) -> WebSession:
    session = request.app.state.auth.get_session(request.cookies.get(SESSION_COOKIE))
    if session is None:
        raise HTTPException(401, "Autentificare necesară.")
    return session


def session_payload(request: Request, session: WebSession) -> dict[str, str | bool]:
    return {"username": session.username, "csrf_token": session.csrf_token,
            "research_access": request.app.state.settings.can_view_research(session.username)}


@router.post("/register", status_code=201)
async def register(request: Request) -> dict[str, str]:
    require_same_origin(request)
    state = request.app.state
    state.limiter.check("register-ip", request.client.host, state.settings.register_ip_limit)
    credentials = await read_credentials(request, 422, INVALID_REGISTRATION)
    async with state.password_slots:
        created = await run_in_threadpool(state.auth.register, credentials)
    if not created:
        raise HTTPException(409, "Numele de utilizator este deja folosit.")
    return {"username": credentials.username}


@router.post("/login")
async def login(request: Request, response: Response) -> dict[str, str | bool]:
    require_same_origin(request)
    state = request.app.state
    state.limiter.check("login-ip", request.client.host, state.settings.login_ip_limit)
    credentials = await read_credentials(request, 401, INVALID_LOGIN)
    state.limiter.check("login-account", credentials.username, state.settings.login_account_limit)
    async with state.password_slots:
        username = await run_in_threadpool(state.auth.verify_credentials, credentials)
    if username is None:
        raise HTTPException(401, INVALID_LOGIN)

    previous_token = request.cookies.get(SESSION_COOKIE)
    previous_id = token_digest(previous_token) if token_matches_format(previous_token) else None
    async with state.chat.lock:
        token, session = await run_in_threadpool(state.auth.create_session, username, previous_id)
        if previous_id is not None:
            await state.chat.close_session(previous_id)

    response.set_cookie(
        SESSION_COOKIE, token, max_age=state.settings.session_seconds,
        expires=datetime.fromtimestamp(session.expires_at, UTC),
        httponly=True, secure=True, samesite="strict", path="/",
    )
    return session_payload(request, session)


@router.get("/me")
def me(request: Request) -> dict[str, str | bool]:
    require_https_host(request)
    return session_payload(request, current_session(request))


@router.post("/logout", status_code=204)
async def logout(request: Request) -> Response:
    require_same_origin(request)
    state = request.app.state
    csrf_token = request.headers.get(CSRF_HEADER)
    async with state.chat.lock:
        session = await run_in_threadpool(current_session, request)
        if not token_matches_format(csrf_token) or not secrets.compare_digest(csrf_token, session.csrf_token):
            raise HTTPException(403, "Tokenul CSRF este invalid.")
        await run_in_threadpool(state.auth.revoke, session)
        await state.chat.close_session(session.id_hash)

    response = Response(status_code=204)
    response.delete_cookie(SESSION_COOKIE, httponly=True, secure=True, samesite="strict", path="/")
    return response
