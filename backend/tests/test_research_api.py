import asyncio
import json
from dataclasses import replace
from threading import Event
from time import monotonic, sleep

import pytest
from starlette.testclient import TestClient

from backend import research_jobs
from backend.config import Settings
from backend.main import create_app

ORIGIN = "https://localhost:8443"
API = "/api/research/runs"
JOBS = "/api/research/jobs"
RTT = "20261208T111000Z-001122334455"
HANDSHAKE = "20261208T112000Z-aabbccddee11"
INCOMPATIBLE = "20261208T113000Z-00112233aaaa"
PASSWORD = "Parolă sintetică pentru laborator"


def authenticate(client, username, action="login"):
    response = client.post(f"/api/auth/{action}", headers={"Origin": ORIGIN},
                           json={"username": username, "password": PASSWORD})
    assert response.status_code == (201 if action == "register" else 200)
    return response.json()


def make_run(root, run_id, experiment, profile, samples, sessions):
    raw = root / "raw" / profile / run_id
    analyzed = root / "processed" / profile / run_id
    figures = root / "figures" / profile / run_id
    for path in (raw, analyzed, figures):
        path.mkdir(parents=True)
    is_rtt = experiment == "E2"
    counts = {"sessions_recorded": sessions, "errors": 0, "rtt_valid" if is_rtt else "handshake_valid": samples}
    identity = {"run_id": run_id, "experiment_id": experiment, "profile": profile}
    manifest = {**identity, "started_utc": "2026-12-08T11:10:00Z", "status": "completed", "counts": counts,
                "planned_sessions": sessions, "planned_rtt_samples" if is_rtt else "planned_handshakes": samples, "seed": 42}
    (raw / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    (raw / "samples.csv").write_text("probe\n1\n", encoding="utf-8")
    (raw / "samples.json").write_text('[{"probe":1}]', encoding="utf-8")
    metadata = {**identity, "source_counts": counts, "source_status": "completed"}
    (analyzed / "analysis.json").write_text(json.dumps(metadata), encoding="utf-8")
    row = {"scenario": "tls12", "valid_samples": 1, "error_count": 0}
    if is_rtt:
        row.update(payload_bytes=64, complete_sessions=1, median_rtt_ms=0.2)
        filename = "rtt_median_by_payload.png"
    else:
        row.update(metric="handshake_ms", median_ms=3.0)
        filename = "handshake_and_tcp.png"
    (analyzed / "summary.json").write_text(json.dumps([row]), encoding="utf-8")
    (figures / filename).write_bytes(b"\x89PNG\r\n\x1a\n")


@pytest.fixture
def research_settings(tmp_path):
    settings = Settings(database=tmp_path / "lab.sqlite3", research_results=tmp_path / "results")
    with TestClient(create_app(settings), base_url=ORIGIN) as client:
        for username in ("laborator", "viewer"):
            authenticate(client, username, "register")
    return replace(settings, lab_user="laborator")


def test_research_access_is_checked_before_reading_any_result(research_settings):
    make_run(research_settings.research_results, RTT, "E2", "main", 15000, 150)
    with TestClient(create_app(research_settings), base_url=ORIGIN) as client:
        targets = (f"{JOBS}/current", f"{API}/{RTT}", f"{API}/{RTT}/export?format=csv",
                   f"{API}/{RTT}/figures/rtt_median_by_payload.png")
        for route in targets:
            assert client.get(route).status_code == 401
        assert authenticate(client, "viewer")["research_access"] is False
        for route in targets:
            assert client.get(route).status_code == 403
        session = authenticate(client, "laborator")
        assert session["research_access"] is True
        assert client.get(targets[0], headers={"Origin": "https://other.invalid"}).status_code == 403
        assert client.get(targets[0], headers={"Sec-Fetch-Site": "same-site"}).status_code == 403
        assert client.post("/api/auth/logout", headers={"Origin": ORIGIN, "X-CSRF-Token": session["csrf_token"]}).status_code == 204
        for route in targets:
            assert client.get(route).status_code == 401


def test_research_restores_only_latest_compatible_result_and_its_artifacts(research_settings):
    root = research_settings.research_results
    make_run(root, RTT, "E2", "main", 15000, 150)
    make_run(root, HANDSHAKE, "E3", "main", 60, 60)
    make_run(root, INCOMPATIBLE, "E2", "main", 45000, 450)
    with TestClient(create_app(research_settings), base_url=ORIGIN) as client:
        authenticate(client, "laborator")
        job = client.get(f"{JOBS}/current").json()
        assert job["run_id"] == HANDSHAKE and job["profile"] == "main"
        assert client.get(API).status_code == 404
        for unavailable in (RTT, INCOMPATIBLE):
            assert client.get(f"{API}/{unavailable}").status_code == 404
            assert client.get(f"{API}/{unavailable}/export?format=csv").status_code == 404
        detail = client.get(f"{API}/{HANDSHAKE}").json()
        assert detail["run"]["valid_samples"] == detail["run"]["planned_samples"] == 60
        assert set(detail["summary"][0]) == {"scenario", "metric", "valid_samples", "error_count", "median_ms"}
        assert detail["exports"] == ["csv", "json"]
        for file_format, content_type in (("csv", "text/csv"), ("json", "application/json")):
            export = client.get(f"{API}/{HANDSHAKE}/export?format={file_format}")
            assert export.status_code == 200 and export.headers["cache-control"] == "no-store"
            assert export.headers["content-type"].startswith(content_type)
            assert f'attachment; filename="comparatie-handshake-tls-{HANDSHAKE}.{file_format}"' == export.headers["content-disposition"]
        figure = client.get(f"{API}/{HANDSHAKE}/figures/{detail['figures'][0]}")
        assert figure.status_code == 200 and figure.headers["content-type"] == "image/png"
        assert client.get(f"{API}/{HANDSHAKE}/export?format=sqlite3").status_code == 422
        assert client.get(f"{API}/{HANDSHAKE}/figures/rtt_median_by_payload.png").status_code == 404


def test_research_skips_inconsistent_analysis_and_requires_an_existing_account(research_settings):
    invalid = replace(research_settings, lab_user="absent")
    with pytest.raises(RuntimeError, match="trebuie înregistrat"), TestClient(create_app(invalid), base_url=ORIGIN):
        pass
    root = research_settings.research_results
    make_run(root, RTT, "E2", "main", 15000, 150)
    make_run(root, HANDSHAKE, "E3", "pilot", 6, 6)
    path = root / "processed" / "pilot" / HANDSHAKE / "analysis.json"
    path.write_text("{}", encoding="utf-8")
    with TestClient(create_app(research_settings), base_url=ORIGIN) as client:
        authenticate(client, "laborator")
        assert client.get(f"{JOBS}/current").json()["run_id"] == RTT
        detail = client.get(f"{API}/{RTT}").json()
        assert set(detail["summary"][0]) == {
            "scenario", "payload_bytes", "valid_samples", "error_count", "complete_sessions", "median_rtt_ms",
        }
        assert detail["figures"] == ["rtt_median_by_payload.png"]
        assert client.get(f"{API}/{RTT}/figures/rtt_median_by_payload.png").status_code == 200
        assert client.get(f"{API}/{HANDSHAKE}").status_code == 404


def poll_job(client, expected):
    deadline = monotonic() + 5
    while monotonic() < deadline:
        response = client.get(f"{JOBS}/current")
        assert response.status_code == 200 and response.headers["cache-control"] == "no-store"
        job = response.json()
        if job["status"] == expected:
            return job
        sleep(0.02)
    pytest.fail(f"Stare așteptată {expected}, stare observată {job}.")


@pytest.mark.parametrize(("experiment", "profile", "module", "sessions", "samples"), [
    ("E2", "pilot", "research.rtt", 45, 900),
    ("E2", "main", "research.rtt", 150, 15000),
    ("E3", "pilot", "research.handshake", 6, 6),
    ("E3", "main", "research.handshake", 60, 60),
])
def test_research_jobs_require_origin_and_csrf_and_allow_one_active_job(
    research_settings, monkeypatch, experiment, profile, module, sessions, samples,
):
    children = []
    release = Event()

    async def worker(args, _timeout):
        children.append(args)
        if args[1] == module:
            await asyncio.to_thread(release.wait, 5)
            return
        run_id = children[0][children[0].index("--managed-run-id") + 1]
        make_run(research_settings.research_results, run_id, experiment, profile, samples, sessions)

    monkeypatch.setattr(research_jobs, "run_worker", worker)
    with TestClient(create_app(research_settings), base_url=ORIGIN) as client:
        start = f"{JOBS}/{experiment.lower()}-{profile}"
        assert client.get(f"{JOBS}/current").status_code == 401
        assert client.post(start, headers={"Origin": ORIGIN}).status_code == 401
        viewer = authenticate(client, "viewer")
        assert client.post(start, headers={"Origin": ORIGIN, "X-CSRF-Token": viewer["csrf_token"]}).status_code == 403
        session = authenticate(client, "laborator")
        headers = {"Origin": ORIGIN, "X-CSRF-Token": session["csrf_token"]}
        assert client.get(f"{JOBS}/current").json() is None
        assert client.post(start, headers={"X-CSRF-Token": session["csrf_token"]}).status_code == 403
        assert client.post(start, headers={"Origin": ORIGIN}).status_code == 403
        assert client.post(f"{JOBS}/e1-pilot", headers=headers).status_code == 404
        try:
            queued = client.post(start, headers=headers)
            assert queued.status_code == 202 and queued.headers["location"] == f"{JOBS}/current"
            job = poll_job(client, "running")
            assert job == queued.json() and job["phase"] == "measurement"
            assert job["experiment_id"] == experiment and job["profile"] == profile
            assert client.get(f"{API}/{job['run_id']}").status_code == 404
            for other in ("e2-pilot", "e2-main", "e3-pilot", "e3-main"):
                assert client.post(f"{JOBS}/{other}", headers=headers).status_code == 409
        finally:
            release.set()
        job = poll_job(client, "completed")
        assert job["run_id"] == queued.json()["run_id"]
        run = client.get(f"{API}/{job['run_id']}").json()["run"]
        assert run["valid_samples"] == samples and run["sessions_recorded"] == sessions
        assert [call[1] for call in children] == [module, "research.analysis"]
        assert children[0][2:6] == ("--profile", profile, "--seed", "42")


def test_research_reports_failed_analysis_phase(research_settings, monkeypatch):
    async def worker(args, _timeout):
        if args[1] == "research.analysis":
            raise TimeoutError

    monkeypatch.setattr(research_jobs, "run_worker", worker)
    with TestClient(create_app(research_settings), base_url=ORIGIN) as client:
        session = authenticate(client, "laborator")
        headers = {"Origin": ORIGIN, "X-CSRF-Token": session["csrf_token"]}
        assert client.post(f"{JOBS}/e3-pilot", headers=headers).status_code == 202
        job = poll_job(client, "failed")
        assert job["phase"] == "analysis" and "timpul alocat" in job["error"]
        assert client.get(f"{API}/{job['run_id']}").status_code == 404
