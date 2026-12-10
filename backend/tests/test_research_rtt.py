import asyncio
import csv
import json
from contextlib import asynccontextmanager

from research import rtt


def test_trial_order_is_reproducible_and_covers_each_block():
    profile = rtt.PROFILES["pilot"]
    order = rtt.trial_order(profile, 42)
    expected = {(name, size) for name in rtt.SCENARIOS for size in rtt.PAYLOAD_SIZES}

    assert order == rtt.trial_order(profile, 42)
    assert order != rtt.trial_order(profile, 43)
    assert len({trial.session_id for trial in order}) == len(order) == 45
    for block in range(1, profile.blocks + 1):
        assert {(trial.scenario, trial.payload_bytes) for trial in order if trial.block_id == block} == expected


def test_main_rtt_profile_has_ten_sessions_per_combination():
    profile = rtt.PROFILES["main"]
    order = rtt.trial_order(profile, 42)
    assert profile.blocks == profile.warmup == 10
    assert len({trial.session_id for trial in order}) == 150
    assert len(order) * profile.messages == 15000
    assert len(order) * profile.warmup == 1500


def test_runner_exports_connection_error(tmp_path, monkeypatch):
    @asynccontextmanager
    async def dummy_server(*_args, **_kwargs):
        yield

    def timed_out_connection(*_args):
        raise TimeoutError("Conexiunea experimentală a expirat.")

    monkeypatch.setattr(rtt, "local_server", dummy_server)
    monkeypatch.setattr(rtt, "connect_echo", timed_out_connection)
    certificates = rtt.Certificates(tmp_path / "server.pem", tmp_path / "server.key", tmp_path / "ca.pem")
    order = [rtt.Trial(1, "tls13", 64)]

    asyncio.run(rtt.run_experiment(tmp_path, {"run_id": "test"}, order, rtt.Profile(1, 1), certificates))

    manifest = json.loads((tmp_path / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["status"] == "completed_with_errors"
    assert manifest["counts"] == {"sessions_recorded": 1, "warmup_valid": 0, "rtt_valid": 0, "errors": 1}
    sample, = json.loads((tmp_path / "samples.json").read_text(encoding="utf-8"))
    assert sample["success"] is False
    assert sample["phase"] == "connect"
    assert sample["error_type"] == "TimeoutError"
    assert sample["sample_id"] is sample["rtt_ms"] is None
    with (tmp_path / "samples.csv").open(encoding="utf-8", newline="") as csv_file:
        row, = csv.DictReader(csv_file)
    assert row["error_type"] == "TimeoutError"
    assert row["rtt_ms"] == ""
