import asyncio
import ssl
from http import HTTPStatus

import pytest
from websockets.asyncio.client import connect
from websockets.exceptions import InvalidStatus

from research.echo import MAX_PAYLOAD_BYTES, SCENARIOS, echo_server, probe


@pytest.mark.parametrize("name, expected_version", [("ws", None), ("tls12", "TLSv1.2"), ("tls13", "TLSv1.3")])
def test_experimental_echo(tls_files, name, expected_version):
    lab, _ = tls_files
    scenario = SCENARIOS[name]

    async def verify():
        async with echo_server(scenario, 0, lab / "server.pem", lab / "server.key") as server:
            address, port = server.sockets[0].getsockname()
            assert address == "127.0.0.1"
            version, cipher = await probe(scenario, port, lab / "ca.pem")
            assert version == expected_version
            assert bool(cipher) == (expected_version is not None)

            options = {} if version is None else {"ssl": ssl.create_default_context(cafile=lab / "ca.pem")}
            async with connect(scenario.uri(port), proxy=None, **options) as connection:
                assert "Sec-WebSocket-Extensions" not in connection.response.headers
                payload = b"A" * MAX_PAYLOAD_BYTES
                await connection.send(payload)
                assert await asyncio.wait_for(connection.recv(), timeout=5) == payload

    asyncio.run(verify())


@pytest.mark.parametrize("name, wrong_version", [("tls12", ssl.TLSVersion.TLSv1_3), ("tls13", ssl.TLSVersion.TLSv1_2)])
def test_experimental_server_accepts_only_its_tls_version(tls_files, name, wrong_version):
    lab, _ = tls_files
    scenario = SCENARIOS[name]
    context = ssl.create_default_context(cafile=lab / "ca.pem")
    context.minimum_version = context.maximum_version = wrong_version

    async def verify():
        async with echo_server(scenario, 0, lab / "server.pem", lab / "server.key") as server:
            port = server.sockets[0].getsockname()[1]
            with pytest.raises((ssl.SSLError, ConnectionError)):
                async with connect(scenario.uri(port), proxy=None, ssl=context, open_timeout=5):
                    pytest.fail("Serverul a acceptat cealaltă versiune TLS.")

    asyncio.run(verify())


def test_experimental_probe_rejects_untrusted_certificate(tls_files):
    lab, unrelated_ca = tls_files
    scenario = SCENARIOS["tls13"]

    async def verify():
        async with echo_server(scenario, 0, lab / "server.pem", lab / "server.key") as server:
            with pytest.raises(ssl.SSLCertVerificationError):
                await probe(scenario, server.sockets[0].getsockname()[1], unrelated_ca)

    asyncio.run(verify())


def test_experimental_server_rejects_chat_routes_and_credentials(tls_files):
    lab, _ = tls_files
    scenario = SCENARIOS["ws"]

    async def verify():
        async with echo_server(scenario, 0, lab / "server.pem", lab / "server.key") as server:
            port = server.sockets[0].getsockname()[1]
            chat_url = scenario.uri(port).removesuffix("/echo") + "/ws/chat"
            with pytest.raises(InvalidStatus) as error:
                async with connect(chat_url, proxy=None):
                    pytest.fail("Ruta de chat a fost acceptată de serviciul experimental.")
            assert error.value.response.status_code == HTTPStatus.NOT_FOUND

            with pytest.raises(InvalidStatus) as error:
                async with connect(scenario.uri(port), proxy=None, additional_headers={"Cookie": "synthetic=test"}):
                    pytest.fail("Un cookie a fost acceptat de serviciul experimental.")
            assert error.value.response.status_code == HTTPStatus.BAD_REQUEST

    asyncio.run(verify())
