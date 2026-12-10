"""Pornirea serviciului echo și exporturile comune experimentelor de laborator."""

import asyncio
import csv
import hashlib
import json
import os
import platform
import re
import ssl
import subprocess
import sys
from collections.abc import AsyncIterable
from contextlib import asynccontextmanager, suppress
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

import websockets

from .echo import HOST, MAX_PAYLOAD_BYTES, SCENARIOS, TIMEOUT_SECONDS, echo_server

STARTUP_TIMEOUT_SECONDS = 10
RESULTS = Path("research/results")
RUN_ID = re.compile(r"[0-9]{8}T[0-9]{6}Z-[a-f0-9]{12}")
FIELDS = (
    "run_id", "experiment_id", "scenario", "block_id", "session_id", "sample_id",
    "payload_bytes", "tls_version", "cipher", "warmup", "rtt_ms", "tcp_connect_ms",
    "handshake_ms", "success", "error_type", "error_detail", "phase", "timestamp_utc",
)


@dataclass(frozen=True)
class Certificates:
    server: Path
    key: Path
    ca: Path


def now_utc() -> str:
    return datetime.now(UTC).isoformat()


def new_run_id(timestamp: datetime) -> str:
    return f"{timestamp:%Y%m%dT%H%M%SZ}-{uuid4().hex[:12]}"


@asynccontextmanager
async def local_server(scenario: str, certificates: Certificates, *, managed: bool = False):
    if managed:
        transport = SCENARIOS[scenario]
        async with echo_server(transport, transport.port, certificates.server, certificates.key):
            yield
        return

    process = await asyncio.create_subprocess_exec(
        sys.executable, "-m", "research.echo", "serve", scenario,
        "--cert", str(certificates.server), "--key", str(certificates.key),
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        async with asyncio.timeout(STARTUP_TIMEOUT_SECONDS):
            if not await process.stdout.readline():
                _, error = await process.communicate()
                raise RuntimeError(error.decode("utf-8", errors="replace").strip() or "Serverul s-a oprit la pornire.")
        yield
    finally:
        if process.returncode is None:
            with suppress(ProcessLookupError):
                process.terminate()
        await process.communicate()


def git_value(*arguments: str) -> str | None:
    try:
        return subprocess.check_output(
            ["git", *arguments], stderr=subprocess.DEVNULL, text=True, encoding="utf-8", timeout=3,
        ).strip()
    except (OSError, subprocess.SubprocessError):
        return None


def certificate_fingerprint(path: Path) -> str:
    return hashlib.sha256(ssl.PEM_cert_to_DER_cert(path.read_text(encoding="ascii"))).hexdigest()


def create_manifest(experiment_id: str, profile: str, seed: int | None, certificates: Certificates,
                    source: Path, *, results_dir: Path = RESULTS, run_id: str | None = None) -> tuple[Path, dict]:
    timestamp = datetime.now(UTC)
    run_id = new_run_id(timestamp) if run_id is None else run_id
    if not RUN_ID.fullmatch(run_id):
        raise ValueError("Identificator de rulare invalid.")
    directory = results_dir / "raw" / profile / run_id
    dirty = git_value("status", "--porcelain")
    return directory, {
        "schema_version": 1,
        "run_id": run_id,
        "experiment_id": experiment_id,
        "profile": profile,
        "started_utc": timestamp.isoformat(),
        "git_commit": git_value("rev-parse", "HEAD"),
        "git_worktree_dirty": bool(dirty) if dirty is not None else None,
        "code_sha256": {
            path.name: hashlib.sha256(path.read_bytes()).hexdigest()
            for path in (source, Path(__file__), Path(__file__).with_name("echo.py"))
        },
        "os": f"{platform.system()} {platform.release()} {platform.version()}",
        "hardware": {"machine": platform.machine(), "processor": platform.processor(), "logical_cpus": os.cpu_count()},
        "versions": {"python": platform.python_version(), "openssl": ssl.OPENSSL_VERSION, "websockets": websockets.__version__},
        "interface": "IPv4 loopback",
        "host": HOST,
        "websocket_compression": False,
        "max_payload_bytes": MAX_PAYLOAD_BYTES,
        "timeout_seconds": TIMEOUT_SECONDS,
        "startup_timeout_seconds": STARTUP_TIMEOUT_SECONDS,
        "certificate_sha256": certificate_fingerprint(certificates.server),
        "ca_sha256": certificate_fingerprint(certificates.ca),
        "seed": seed,
    }


def write_manifest(directory: Path, manifest: dict) -> None:
    temporary = directory / "manifest.tmp"
    temporary.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    temporary.replace(directory / "manifest.json")


async def write_run(directory: Path, manifest: dict, sessions: AsyncIterable[list[dict]], *,
                    valid_key: str, track_warmup: bool = False, fields: tuple[str, ...] = FIELDS) -> None:
    counts = {"sessions_recorded": 0, valid_key: 0, "errors": 0}
    if track_warmup:
        counts["warmup_valid"] = 0
    manifest.update(status="running", counts=counts)
    write_manifest(directory, manifest)
    try:
        with (
            (directory / "samples.csv").open("x", encoding="utf-8", newline="") as csv_file,
            (directory / "samples.json").open("x", encoding="utf-8") as json_file,
        ):
            writer = csv.DictWriter(csv_file, fieldnames=fields)
            writer.writeheader()
            json_file.write("[")
            separator = "\n"
            try:
                async for records in sessions:
                    for record in records:
                        writer.writerow(record)
                        json_file.write(separator + json.dumps(record, ensure_ascii=False))
                        separator = ",\n"
                        if not record["success"]:
                            counts["errors"] += 1
                        elif track_warmup and record["warmup"]:
                            counts["warmup_valid"] += 1
                        else:
                            counts[valid_key] += 1
                    counts["sessions_recorded"] += 1
                    csv_file.flush()
                    json_file.flush()
            finally:
                json_file.write("\n]\n")
        manifest["status"] = "completed_with_errors" if counts["errors"] else "completed"
    except asyncio.CancelledError:
        manifest["status"] = "interrupted"
        raise
    except Exception as error:
        manifest["status"] = "failed"
        manifest["run_error"] = {"type": type(error).__name__, "detail": str(error)}
        raise
    finally:
        manifest["finished_utc"] = now_utc()
        write_manifest(directory, manifest)
