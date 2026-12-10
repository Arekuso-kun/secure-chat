"""Pornește măsurătorile și analiza în procese separate de serverul web."""

import asyncio
import os
import sys
from contextlib import suppress
from dataclasses import dataclass
from datetime import UTC, datetime
from hmac import compare_digest
from pathlib import Path
from typing import Literal

from fastapi import APIRouter, HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict
from research import handshake, rtt
from research.experiment import new_run_id

from .research_routes import Experiment, ListedRun, Profile, ResearchSession, read_run
from .security import CSRF_HEADER, require_same_origin, token_matches_format

ROOT = Path(__file__).resolve().parents[1]
ANALYSIS_TIMEOUT_SECONDS = 45
Phase = Literal["measurement", "analysis"]
router = APIRouter(prefix="/api/research/jobs")


@dataclass(frozen=True)
class Preset:
    experiment: Experiment
    profile: Profile
    module: str
    timeout: int
    sessions: int
    samples: int
    ports: str


PROFILES: tuple[Profile, ...] = ("pilot", "main")
RTT_COMBINATIONS = len(rtt.SCENARIOS) * len(rtt.PAYLOAD_SIZES)
PRESETS = {}
for profile in PROFILES:
    rtt_sessions = rtt.PROFILES[profile].blocks * RTT_COMBINATIONS
    handshakes = handshake.PROFILES[profile] * len(handshake.TLS_SCENARIOS)
    PRESETS[f"e2-{profile}"] = Preset("E2", profile, "research.rtt", rtt.MANAGED_TIMEOUT_SECONDS[profile] + 15,
                                      rtt_sessions, rtt_sessions * rtt.PROFILES[profile].messages, "8765–8767")
    PRESETS[f"e3-{profile}"] = Preset("E3", profile, "research.handshake", handshake.MANAGED_TIMEOUT_SECONDS[profile] + 20,
                                      handshakes, handshakes, "8766–8767")


class ResearchJob(BaseModel):
    model_config = ConfigDict(frozen=True)

    run_id: str
    experiment_id: Experiment
    profile: Profile
    status: Literal["running", "completed", "failed"] = "running"
    phase: Phase = "measurement"
    error: str | None = None


class JobFailure(Exception):
    """O eroare a etapei care poate fi afișată în interfață."""


def matches_protocol(run: ListedRun, preset: Preset) -> bool:
    return (
        run.experiment_id == preset.experiment and run.profile == preset.profile and run.status == "completed"
        and run.planned_samples == run.valid_samples == preset.samples
        and run.planned_sessions == run.sessions_recorded == preset.sessions and run.errors == 0
    )


async def run_worker(arguments: tuple[str, ...], timeout: int) -> None:
    # Procesul de măsurare pornește serviciul echo în propriul proces.
    environment = os.environ.copy()
    environment.pop("SSLKEYLOGFILE", None)
    process = await asyncio.create_subprocess_exec(
        sys.executable, *arguments, cwd=ROOT, env=environment,
        stdin=asyncio.subprocess.DEVNULL, stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL,
    )
    try:
        async with asyncio.timeout(timeout):
            code = await process.wait()
        if code:
            raise JobFailure(f"Procesul s-a încheiat cu codul {code}.")
    finally:
        if process.returncode is None:
            with suppress(ProcessLookupError):
                process.kill()
            await process.wait()


class ResearchJobs:
    def __init__(self, results: Path):
        self.results = results.resolve()
        self.current: ResearchJob | None = None
        self.task: asyncio.Task[None] | None = None

    def restore(self) -> None:
        candidates = sorted(((metadata.parent.name, profile) for profile in PROFILES
                             for metadata in (self.results / "processed" / profile).glob("*/analysis.json")), reverse=True)
        for run_id, profile in candidates:
            run = read_run(self.results, profile, run_id)
            if run is not None and matches_protocol(run, PRESETS[f"{run.experiment_id.lower()}-{profile}"]):
                self.current = ResearchJob(run_id=run_id, experiment_id=run.experiment_id, profile=profile,
                                           status="completed", phase="analysis")
                return

    def start(self, preset: Preset) -> ResearchJob:
        if self.task is not None and not self.task.done():
            raise HTTPException(409, "Un experiment este deja în curs.")
        job = ResearchJob(run_id=new_run_id(datetime.now(UTC)), experiment_id=preset.experiment, profile=preset.profile)
        self.current = job
        self.task = asyncio.create_task(self.run(job, preset))
        return job

    async def run(self, job: ResearchJob, preset: Preset) -> None:
        phase: Phase = "measurement"
        try:
            await run_worker(("-m", preset.module, "--profile", job.profile, "--seed", "42",
                              "--managed-run-id", job.run_id, "--results-dir", str(self.results)), preset.timeout)
            phase = "analysis"
            self.current = job.model_copy(update={"phase": phase})
            raw = self.results / "raw" / job.profile / job.run_id
            await run_worker(("-m", "research.analysis", str(raw), "--results-dir", str(self.results)), ANALYSIS_TIMEOUT_SECONDS)
            run = await asyncio.to_thread(read_run, self.results, job.profile, job.run_id)
            if run is None or not matches_protocol(run, preset):
                raise JobFailure("Rezultatul măsurătorilor este incomplet.")
        except TimeoutError:
            self.current = job.model_copy(update={"status": "failed", "phase": phase, "error": "Etapa a depășit timpul alocat."})
        except (JobFailure, OSError, RuntimeError) as error:
            hint = (f"Verifică certificatele și disponibilitatea porturilor {preset.ports}." if phase == "measurement"
                    else "Verifică dependențele de analiză și fișierele rezultate.")
            detail = str(error) if isinstance(error, JobFailure) else "Procesul nu a putut fi pornit."
            self.current = job.model_copy(update={"status": "failed", "phase": phase, "error": f"{detail} {hint}"})
        else:
            self.current = job.model_copy(update={"status": "completed", "phase": phase})

    async def close(self) -> None:
        if self.task is not None:
            self.task.cancel()
            with suppress(asyncio.CancelledError):
                await self.task


@router.get("/current")
async def current_job(request: Request, _session: ResearchSession) -> ResearchJob | None:
    return request.app.state.research_jobs.current


@router.post("/{preset}", status_code=202)
async def start_experiment(preset: str, request: Request, response: Response, session: ResearchSession) -> ResearchJob:
    require_same_origin(request)
    csrf_token = request.headers.get(CSRF_HEADER)
    if not token_matches_format(csrf_token) or not compare_digest(csrf_token, session.csrf_token):
        raise HTTPException(403, "Tokenul CSRF este invalid.")
    configuration = PRESETS.get(preset)
    if configuration is None:
        raise HTTPException(404, "Configurația selectată nu este disponibilă.")
    response.headers["Location"] = "/api/research/jobs/current"
    return request.app.state.research_jobs.start(configuration)
