import json
import ssl
from contextlib import contextmanager
from datetime import datetime
from time import monotonic, sleep
from uuid import UUID

import pytest
from httpx2 import Client
from websockets.exceptions import ConnectionClosedError, InvalidStatus
from websockets.sync.client import connect

COOKIE = "__Host-securechat_session"
PASSWORD = "Parolă sintetică pentru WSS"


def browser_origin(server):
    return f"https://localhost:{server.port}"


def https_client(server):
    origin = browser_origin(server)
    context = ssl.create_default_context(cafile=str(server.lab / "ca.pem"))
    return Client(base_url=origin, headers={"Origin": origin}, verify=context, trust_env=False)


@contextmanager
def logged_in(server, username):
    with https_client(server) as client:
        account = {"username": username, "password": PASSWORD}
        assert client.post("/api/auth/register", json=account).status_code == 201
        assert client.post("/api/auth/login", json=account).status_code == 200
        yield client


def connect_chat(server, token=None, suffix="", **options):
    options.setdefault("ssl", ssl.create_default_context(cafile=str(server.lab / "ca.pem")))
    options.setdefault("origin", browser_origin(server))
    headers = {"Cookie": f"{COOKIE}={token}"} if token else {}
    return connect(
        f"wss://localhost:{server.port}/ws/chat{suffix}", additional_headers=headers,
        proxy=None, open_timeout=5, close_timeout=2, **options,
    )


def next_message(connection):
    return json.loads(connection.recv(timeout=5))


def send_message(connection, recipient, text):
    connection.send(json.dumps({"type": "message", "recipient": recipient, "text": text}, ensure_ascii=False))


def assert_closed(connection, code, timeout=5):
    with pytest.raises(ConnectionClosedError):
        connection.recv(timeout=timeout)
    assert connection.close_code == code


def test_wss_requires_valid_session_origin_and_certificate(wss_server):
    with https_client(wss_server) as client:
        assert client.get("/api/users").status_code == 401
    with pytest.raises(InvalidStatus) as rejection:
        with connect_chat(wss_server, suffix="?probe=synthetic-query-marker"):
            pytest.fail("Serverul a acceptat o conexiune fără sesiune.")
    assert rejection.value.response.status_code == 403
    assert "synthetic-query-marker" not in wss_server.log.read_text(encoding="utf-8")

    with logged_in(wss_server, "alice") as client:
        token = client.cookies[COOKIE]
        for origin in (None, "null", "https://cross.invalid", f"http://localhost:{wss_server.port}"):
            with pytest.raises(InvalidStatus) as rejection:
                with connect_chat(wss_server, token, origin=origin):
                    pytest.fail("Serverul a acceptat o origine nepermisă.")
            assert rejection.value.response.status_code == 403
        alternate_ca = ssl.create_default_context(cafile=str(wss_server.untrusted_ca))
        with pytest.raises(ssl.SSLCertVerificationError), connect_chat(wss_server, token, ssl=alternate_ca):
            pytest.fail("Clientul WSS a acceptat certificatul unei CA neîncrezute.")


def test_wss_private_bidirectional_messages_and_online_users(wss_server):
    with logged_in(wss_server, "alice") as alice, logged_in(wss_server, "bob") as bob, logged_in(wss_server, "carol") as carol:
        assert alice.get("/api/users").json() == {"users": []}
        with (
            connect_chat(wss_server, alice.cookies[COOKIE]) as left,
            connect_chat(wss_server, bob.cookies[COOKIE]) as right,
            connect_chat(wss_server, carol.cookies[COOKIE]) as unrelated,
        ):
            assert left.socket.version() == "TLSv1.3"
            assert left.socket.cipher()
            assert alice.get("/api/users").json() == {"users": ["bob", "carol"]}
            assert bob.get("/api/users").json() == {"users": ["alice", "carol"]}

            for sender, recipient, source, target, text in (
                ("alice", "bob", left, right, "Bună! 👩‍💻"),
                ("bob", "alice", right, left, "Salut, Alice!"),
            ):
                send_message(source, recipient.upper(), text)
                message = next_message(target)
                ack = next_message(source)
                assert message["type"] == "message"
                assert (message["sender"], message["recipient"], message["text"]) == (sender, recipient, text)
                assert UUID(message["id"]).version == 4
                assert datetime.fromisoformat(message["sent_at"]).utcoffset().total_seconds() == 0
                assert ack == {**message, "type": "ack"}
            with pytest.raises(TimeoutError):
                unrelated.recv(timeout=0.15)

        deadline = monotonic() + 2
        while alice.get("/api/users").json() != {"users": []}:
            assert monotonic() < deadline
            sleep(0.05)
    assert "Salut, Alice!" not in wss_server.log.read_text(encoding="utf-8")
    assert b"Salut, Alice!" not in wss_server.database.read_bytes()


def test_invalid_or_spoofed_messages_are_not_delivered(wss_server):
    with logged_in(wss_server, "alice") as alice, logged_in(wss_server, "bob") as bob:
        with connect_chat(wss_server, alice.cookies[COOKIE]) as sender, connect_chat(wss_server, bob.cookies[COOKIE]) as receiver:
            invalid = (
                'not json',
                json.dumps({"type": "message", "recipient": "bob", "text": "Fals", "sender": "bob"}),
                json.dumps({"type": "message", "recipient": "bob", "text": "   "}),
                json.dumps({"type": "message", "recipient": "bob", "text": "x" * 2001}),
            )
            for payload in invalid:
                sender.send(payload)
                assert next_message(sender)["code"] == "invalid_message"
            with pytest.raises(TimeoutError):
                receiver.recv(timeout=0.15)

            send_message(sender, "bob", "<b>Text simplu</b>")
            assert next_message(receiver)["text"] == "<b>Text simplu</b>"
            assert next_message(sender)["type"] == "ack"
            sender.send(b"text binar")
            assert_closed(sender, 1003)


def test_logout_closes_every_socket_for_session(wss_server):
    with logged_in(wss_server, "alice") as alice, logged_in(wss_server, "bob") as bob:
        old_token = alice.cookies[COOKIE]
        with (
            connect_chat(wss_server, old_token) as first_tab,
            connect_chat(wss_server, old_token) as second_tab,
            connect_chat(wss_server, bob.cookies[COOKIE]) as recipient,
        ):
            assert alice.post("/api/auth/logout").status_code == 403
            send_message(recipient, "alice", "Ambele file sunt încă active")
            assert next_message(first_tab)["type"] == next_message(second_tab)["type"] == "message"
            assert next_message(recipient)["type"] == "ack"

            csrf = alice.get("/api/auth/me").json()["csrf_token"]
            assert alice.post("/api/auth/logout", headers={"X-CSRF-Token": csrf}).status_code == 204
            assert_closed(first_tab, 1008)
            assert_closed(second_tab, 1008)
            send_message(recipient, "alice", "Mesaj după logout")
            assert next_message(recipient)["code"] == "recipient_unavailable"
            assert bob.get("/api/users").json() == {"users": []}
            assert alice.get("/api/auth/me").status_code == 401
            with pytest.raises(InvalidStatus), connect_chat(wss_server, old_token):
                pytest.fail("Serverul a acceptat o sesiune revocată.")


def test_login_rotation_closes_the_socket_of_the_previous_session(wss_server):
    with logged_in(wss_server, "alice") as alice:
        with connect_chat(wss_server, alice.cookies[COOKIE]) as previous:
            credentials = {"username": "alice", "password": PASSWORD}
            assert alice.post("/api/auth/login", json=credentials).status_code == 200
            assert_closed(previous, 1008)
            with connect_chat(wss_server, alice.cookies[COOKIE]) as new:
                send_message(new, "absent", "Destinatar indisponibil")
                assert next_message(new)["code"] == "recipient_unavailable"


def test_expired_session_closes_idle_socket_and_rejects_reconnect(short_session_server):
    with logged_in(short_session_server, "alice") as alice:
        token = alice.cookies[COOKIE]
        with connect_chat(short_session_server, token) as connection:
            assert_closed(connection, 1008, timeout=6)
        with pytest.raises(InvalidStatus), connect_chat(short_session_server, token):
            pytest.fail("Serverul a acceptat o sesiune expirată.")


def test_frame_over_16_kib_closes_only_its_connection(wss_server):
    with logged_in(wss_server, "alice") as alice:
        token = alice.cookies[COOKIE]
        with connect_chat(wss_server, token) as connection:
            connection.send("x" * (16 * 1024 + 1))
            assert_closed(connection, 1009)
        assert alice.get("/api/health").status_code == 200
        with connect_chat(wss_server, token) as connection:
            send_message(connection, "absent", "Conexiune nouă")
            assert next_message(connection)["code"] == "recipient_unavailable"
