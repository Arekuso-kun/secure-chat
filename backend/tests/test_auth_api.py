import sqlite3
from contextlib import closing
from hashlib import sha256
from http.cookies import SimpleCookie
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import pytest
from argon2 import PasswordHasher
from starlette.testclient import TestClient

from backend.config import Settings
from backend.main import create_app

ROOT = Path(__file__).resolve().parents[2]
ORIGIN = "https://localhost:8443"
ORIGIN_HEADER = {"Origin": ORIGIN}
PASSWORD = "Parolă sintetică pentru test"
WRONG_PASSWORD = "Altă parolă sintetică"
COOKIE_NAME = "__Host-securechat_session"
AUTH = "/api/auth"


@pytest.fixture
def database():
    with TemporaryDirectory(dir=ROOT, prefix=".securechat-test-") as temporary:
        yield Path(temporary) / "test.sqlite3"


@pytest.fixture
def client(database):
    with TestClient(create_app(Settings(database=database)), base_url=ORIGIN) as client:
        yield client


def post_credentials(client, endpoint, username="alice", password=PASSWORD, headers=ORIGIN_HEADER):
    return client.post(f"{AUTH}/{endpoint}", json={"username": username, "password": password}, headers=headers)


def login_alice(client):
    assert post_credentials(client, "register").status_code == 201
    response = post_credentials(client, "login")
    assert response.status_code == 200
    return response


def test_login_sets_secure_cookie_and_me_returns_session_payload(client):
    assert client.get(f"{AUTH}/me").status_code == 401
    login = login_alice(client)
    cookie = SimpleCookie(login.headers["Set-Cookie"])[COOKIE_NAME]
    assert cookie["httponly"] and cookie["secure"]
    assert cookie["samesite"].lower() == "strict"
    assert cookie["path"] == "/" and not cookie["domain"]
    assert cookie["max-age"] == str(8 * 60 * 60) and cookie["expires"]
    assert cookie.value not in login.text

    me = client.get(f"{AUTH}/me")
    assert me.status_code == 200
    assert me.json() == login.json()
    assert me.json()["username"] == "alice"
    assert me.headers["cache-control"] == "no-store"
    assert me.headers["x-content-type-options"] == "nosniff"
    assert "frame-ancestors 'none'" in me.headers["content-security-policy"]


def test_database_contains_salted_argon2id_and_session_hash(client, database):
    login = login_alice(client)
    assert post_credentials(client, "register", "bob").status_code == 201
    raw_token = SimpleCookie(login.headers["Set-Cookie"])[COOKIE_NAME].value
    with closing(sqlite3.connect(database)) as connection:
        rows = connection.execute("SELECT password_hash FROM users").fetchall()
        saved_session = connection.execute("SELECT id_hash, username FROM sessions").fetchone()
    hashes = [row[0] for row in rows]
    assert len(hashes) == 2
    assert all(value.startswith("$argon2id$") and PasswordHasher().verify(value, PASSWORD) for value in hashes)
    assert hashes[0].split("$")[4] != hashes[1].split("$")[4]
    assert saved_session == (sha256(raw_token.encode("ascii")).hexdigest(), "alice")
    database_bytes = database.read_bytes()
    assert raw_token.encode("ascii") not in database_bytes
    assert PASSWORD.encode("utf-8") not in database_bytes


def test_registration_uniqueness_does_not_replace_password(client):
    assert post_credentials(client, "register", "Alice").status_code == 201
    assert post_credentials(client, "register", "ALICE", WRONG_PASSWORD).status_code == 409
    assert post_credentials(client, "login", "alice", WRONG_PASSWORD).status_code == 401
    assert post_credentials(client, "login", "alice").status_code == 200


def test_login_failures_are_generic_and_do_not_issue_cookie(client):
    assert post_credentials(client, "register").status_code == 201
    attempts = (("alice", WRONG_PASSWORD), ("absent", PASSWORD), ("alice", "scurt"))
    failures = [post_credentials(client, "login", username, password) for username, password in attempts]
    assert all(response.status_code == 401 and "set-cookie" not in response.headers for response in failures)
    assert all(response.json() == failures[0].json() for response in failures)


def test_invalid_registration_does_not_echo_input(client):
    response = post_credentials(client, "register", "a b", PASSWORD)
    assert response.status_code == 422 and PASSWORD not in response.text
    invalid_json = client.post(
        f"{AUTH}/register", content=b'{"password":"test',
        headers={**ORIGIN_HEADER, "Content-Type": "application/json"},
    )
    assert invalid_json.status_code == 422


def test_register_and_login_require_exact_origin(client):
    for endpoint in ("register", "login"):
        for headers in ({}, {"Origin": "null"}, {"Origin": "https://cross.invalid"},
                        {"Origin": "https://localhost:8444"}, {"Origin": "http://localhost:8443"}):
            assert post_credentials(client, endpoint, headers=headers).status_code == 403
    assert post_credentials(client, "register").status_code == 201
    assert post_credentials(client, "login").status_code == 200


def test_auth_requires_canonical_https_host(client):
    assert post_credentials(client, "register", headers={**ORIGIN_HEADER, "Host": "localhost:8444"}).status_code == 403
    assert post_credentials(client, "register", headers={**ORIGIN_HEADER, "Host": "127.0.0.1:8443"}).status_code == 403
    insecure = client.post(
        "http://localhost:8443/api/auth/register", json={"username": "alice", "password": PASSWORD}, headers=ORIGIN_HEADER,
    )
    assert insecure.status_code == 403


def test_credentials_require_bounded_json_payload(client):
    wrong_type = client.post(f"{AUTH}/login", data={"username": "alice", "password": PASSWORD}, headers=ORIGIN_HEADER)
    assert wrong_type.status_code == 415
    assert post_credentials(client, "register", password="x" * 5000).status_code == 413


def test_logout_checks_origin_and_csrf_before_revoking_session(client):
    login = login_alice(client)
    csrf_token = login.json()["csrf_token"]
    raw_cookie = f"{COOKIE_NAME}={client.cookies[COOKIE_NAME]}"
    for headers in (ORIGIN_HEADER, {**ORIGIN_HEADER, "X-CSRF-Token": "a" * 43},
                    {"Origin": "https://cross.invalid", "X-CSRF-Token": csrf_token}):
        assert client.post(f"{AUTH}/logout", headers=headers).status_code == 403
        assert client.get(f"{AUTH}/me").status_code == 200

    logout = client.post(f"{AUTH}/logout", headers={**ORIGIN_HEADER, "X-CSRF-Token": csrf_token})
    assert logout.status_code == 204
    cookie = SimpleCookie(logout.headers["Set-Cookie"])[COOKIE_NAME]
    assert cookie["max-age"] == "0" and cookie["secure"] and cookie["httponly"] and cookie["path"] == "/"
    assert client.get(f"{AUTH}/me", headers={"Cookie": raw_cookie}).status_code == 401


def test_login_rotates_the_current_session(client):
    initial = login_alice(client)
    old_token = client.cookies[COOKIE_NAME]
    second = post_credentials(client, "login", "ALICE")
    assert second.status_code == 200
    assert client.cookies[COOKIE_NAME] != old_token
    assert second.json()["csrf_token"] != initial.json()["csrf_token"]
    assert client.get(f"{AUTH}/me", headers={"Cookie": f"{COOKIE_NAME}={old_token}"}).status_code == 401
    assert client.get(f"{AUTH}/me").status_code == 200


def test_expired_session_is_rejected(client, database):
    login = login_alice(client)
    with closing(sqlite3.connect(database)) as connection, connection:
        connection.execute("UPDATE sessions SET expires_at = 0")
    assert client.get(f"{AUTH}/me").status_code == 401
    assert client.post(f"{AUTH}/logout", headers={**ORIGIN_HEADER, "X-CSRF-Token": login.json()["csrf_token"]}).status_code == 401


def test_login_limits_are_independent_and_expire(database):
    settings = Settings(database=database, login_ip_limit=2, login_account_limit=1, rate_window=30)
    with TestClient(create_app(settings), base_url=ORIGIN) as client:
        assert post_credentials(client, "register").status_code == 201
        with patch("backend.security.monotonic", return_value=100.0) as clock:
            assert post_credentials(client, "login", "alice", WRONG_PASSWORD).status_code == 401
            account_limited = post_credentials(client, "login", "ALICE")
            assert account_limited.status_code == 429 and account_limited.headers["retry-after"] == "30"
            assert post_credentials(client, "login", "other").status_code == 429
            clock.return_value += settings.rate_window
            assert post_credentials(client, "login", "alice").status_code == 200


def test_registration_has_its_own_ip_limit(database):
    settings = Settings(database=database, register_ip_limit=1)
    with TestClient(create_app(settings), base_url=ORIGIN) as client:
        assert post_credentials(client, "register").status_code == 201
        assert post_credentials(client, "register", "bob").status_code == 429
        assert post_credentials(client, "login").status_code == 200
