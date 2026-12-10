import asyncio
import ssl
from dataclasses import replace

import pytest

from research.echo import echo_server
from research.handshake import TLS_SCENARIOS, measure_connection, trial_order


def test_handshake_order_is_reproducible_and_paired():
    order = trial_order(30, 42)
    assert len(order) == 60
    assert order == trial_order(30, 42)
    assert order != trial_order(30, 43)
    for block_id in range(1, 31):
        assert {trial.scenario for trial in order if trial.block_id == block_id} == {"tls12", "tls13"}


@pytest.mark.parametrize("name, expected_version", [("tls12", "TLSv1.2"), ("tls13", "TLSv1.3")])
def test_full_handshake_measures_tcp_and_tls_separately(tls_files, name, expected_version):
    lab, _ = tls_files
    scenario = TLS_SCENARIOS[name]

    async def verify():
        async with echo_server(scenario, 0, lab / "server.pem", lab / "server.key") as server:
            target = replace(scenario, port=server.sockets[0].getsockname()[1])
            result = {}
            await asyncio.to_thread(measure_connection, target, lab / "ca.pem", result)
            assert result["tcp_connect_ms"] > 0
            assert result["handshake_ms"] > 0
            assert result["tls_version"] == expected_version
            assert result["cipher"]
            assert result["session_reused"] is False

    asyncio.run(verify())


def test_untrusted_certificate_fails_during_the_tls_handshake(tls_files):
    lab, unrelated_ca = tls_files
    scenario = TLS_SCENARIOS["tls13"]

    async def verify():
        async with echo_server(scenario, 0, lab / "server.pem", lab / "server.key") as server:
            target = replace(scenario, port=server.sockets[0].getsockname()[1])
            result = {}
            with pytest.raises(ssl.SSLCertVerificationError):
                await asyncio.to_thread(measure_connection, target, unrelated_ca, result)
            assert result["phase"] == "tls_handshake"
            assert result["tcp_connect_ms"] > 0
            assert "handshake_ms" not in result

    asyncio.run(verify())
