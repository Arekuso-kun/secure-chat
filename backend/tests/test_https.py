import json
import socket
import ssl
from contextlib import contextmanager
from http.client import HTTPResponse

import pytest
from httpx2 import Client

@contextmanager
def connect_tls(port: int, context: ssl.SSLContext, name: str = "localhost"):
    with socket.create_connection(("127.0.0.1", port), timeout=5) as connection:
        with context.wrap_socket(connection, server_hostname=name) as secured:
            yield secured


def request_health(connection: socket.socket, host: str) -> tuple[int, bytes]:
    request = f"GET /api/health HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
    connection.sendall(request.encode("ascii"))
    with HTTPResponse(connection) as response:
        response.begin()
        return response.status, response.read()


@pytest.mark.parametrize("name", ["localhost", "127.0.0.1"])
def test_health_over_verified_tls_1_3(https_server, name):
    port, ca_file, _ = https_server
    context = ssl.create_default_context(cafile=str(ca_file))
    with connect_tls(port, context, name) as connection:
        assert connection.version() == "TLSv1.3"
        assert connection.cipher()
        status, body = request_health(connection, name)

    assert status == 200
    assert json.loads(body) == {"status": "ok"}


def test_untrusted_certificate_is_rejected(https_server):
    port, _, unrelated_ca = https_server
    context = ssl.create_default_context(cafile=str(unrelated_ca))
    with pytest.raises(ssl.SSLCertVerificationError), connect_tls(port, context):
        pytest.fail("Clientul a acceptat certificatul emis de o CA neîncrezută.")


def test_mismatched_certificate_name_is_rejected(https_server):
    port, ca_file, _ = https_server
    context = ssl.create_default_context(cafile=str(ca_file))
    with pytest.raises(ssl.SSLCertVerificationError), connect_tls(port, context, "wrong.invalid"):
        pytest.fail("Clientul a acceptat un nume care nu apare în SAN.")


def test_tls_1_2_only_client_is_rejected(https_server):
    port, ca_file, _ = https_server
    context = ssl.create_default_context(cafile=str(ca_file))
    context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_2
    with pytest.raises(ssl.SSLError) as error, connect_tls(port, context):
        pytest.fail("Serverul a acceptat TLS 1.2.")
    # În funcție de transport, clientul primește alerta TLS sau vede conexiunea închisă.
    assert error.value.reason in {"TLSV1_ALERT_PROTOCOL_VERSION", "UNEXPECTED_EOF_WHILE_READING"}


def test_unexpected_host_is_rejected_after_the_tls_handshake(https_server):
    port, ca_file, _ = https_server
    context = ssl.create_default_context(cafile=str(ca_file))
    with connect_tls(port, context) as connection:
        status, _ = request_health(connection, "example.invalid")
    assert status == 400


def test_plain_http_does_not_get_a_response_on_the_https_port(https_server):
    port, _, _ = https_server
    with socket.create_connection(("127.0.0.1", port), timeout=5) as connection:
        connection.sendall(b"GET /api/health HTTP/1.1\r\nHost: localhost\r\n\r\n")
        try:
            assert connection.recv(1024) == b""
        except (ConnectionAbortedError, ConnectionResetError):
            pass


def test_real_https_registration_login_and_logout(https_server):
    port, ca_file, _ = https_server
    origin = f"https://localhost:{port}"
    context = ssl.create_default_context(cafile=str(ca_file))
    credentials = {"username": "alice", "password": "Parolă sintetică pentru HTTPS"}
    with Client(base_url=origin, verify=context, trust_env=False, headers={"Origin": origin}) as client:
        assert client.get("/api/auth/me").status_code == 401
        assert client.post("/api/auth/register", json=credentials).status_code == 201
        login = client.post("/api/auth/login", json=credentials)
        assert login.status_code == 200
        assert login.json()["username"] == "alice"
        assert "HttpOnly" in login.headers["Set-Cookie"]
        assert client.get("/api/auth/me").json() == login.json()
        assert client.post("/api/auth/logout", headers={"X-CSRF-Token": login.json()["csrf_token"]}).status_code == 204
        assert client.get("/api/auth/me").status_code == 401
