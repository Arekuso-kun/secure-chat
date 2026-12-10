"""Rezultatele rulării curente de latență sau handshake, accesibile contului de laborator."""

from pathlib import Path
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import FileResponse
from pydantic import AwareDatetime, BaseModel, Field, FiniteFloat, NonNegativeInt, PositiveInt, TypeAdapter
from research.experiment import RUN_ID

from .auth_routes import current_session
from .database import WebSession
from .security import require_https_host

FIGURES = {"E2": ("rtt_by_payload.png", "rtt_session_medians.png"), "E3": ("handshake_and_tcp.png",)}
Experiment = Literal["E2", "E3"]
Profile = Literal["main", "pilot"]
Status = Literal["completed", "completed_with_errors", "interrupted", "failed"]
router = APIRouter(prefix="/api/research/runs")


def research_session(request: Request) -> WebSession:
    origin = require_https_host(request)
    if request.headers.getlist("origin") not in ([], [origin]) or request.headers.get("sec-fetch-site") in {"same-site", "cross-site"}:
        raise HTTPException(403, "Originea cererii nu este permisă.")
    session = current_session(request)
    if not request.app.state.settings.can_view_research(session.username):
        raise HTTPException(403, "Accesul la pagina Experimente este rezervat contului de laborator.")
    return session


ResearchSession = Annotated[WebSession, Depends(research_session)]


def research_root(request: Request, _session: ResearchSession) -> Path:
    return request.app.state.settings.research_results.resolve()


Root = Annotated[Path, Depends(research_root)]


class Run(BaseModel):
    run_id: str
    experiment_id: Experiment
    profile: Profile
    started_utc: AwareDatetime
    status: Status


class Manifest(Run):
    counts: dict[str, NonNegativeInt]
    seed: int
    planned_sessions: PositiveInt
    planned_handshakes: PositiveInt | None = None
    planned_rtt_samples: PositiveInt | None = None


class AnalysisMetadata(BaseModel):
    run_id: str
    experiment_id: Experiment
    profile: Profile
    source_status: Status
    source_counts: dict[str, NonNegativeInt]


class ListedRun(Run):
    seed: int
    planned_sessions: PositiveInt
    planned_samples: PositiveInt
    sessions_recorded: NonNegativeInt
    valid_samples: NonNegativeInt
    errors: NonNegativeInt


class Statistics(BaseModel):
    valid_samples: NonNegativeInt
    error_count: NonNegativeInt


class RttStatistics(Statistics):
    scenario: Literal["ws", "tls12", "tls13"]
    payload_bytes: Literal[64, 256, 1024, 4096, 16384]
    complete_sessions: NonNegativeInt
    median_rtt_ms: FiniteFloat | None
    p95_rtt_ms: FiniteFloat | None


class HandshakeStatistics(Statistics):
    scenario: Literal["tls12", "tls13"]
    metric: Literal["handshake_ms", "tcp_connect_ms"]
    median_ms: FiniteFloat | None
    p95_ms: FiniteFloat | None


class RunDetail(BaseModel):
    run: ListedRun
    summary: list[RttStatistics | HandshakeStatistics]
    figures: list[str]
    exports: list[Literal["csv", "json"]]


RTT_SUMMARY = TypeAdapter(Annotated[list[RttStatistics], Field(min_length=1, max_length=15)])
HANDSHAKE_SUMMARY = TypeAdapter(Annotated[list[HandshakeStatistics], Field(min_length=1, max_length=4)])


def local_file(root: Path, *parts: str) -> Path:
    path = root.joinpath(*parts)
    if path.resolve() != path or not path.is_file():
        raise FileNotFoundError
    return path


def read_metadata(path: Path, limit: int) -> bytes:
    with path.open("rb") as file:
        data = file.read(limit + 1)
    if len(data) > limit:
        raise ValueError("Metadatele depășesc limita acceptată.")
    return data


def read_run(root: Path, profile: Profile, run_id: str) -> ListedRun | None:
    if not RUN_ID.fullmatch(run_id):
        return None
    try:
        raw = local_file(root, "raw", profile, run_id, "manifest.json")
        processed = local_file(root, "processed", profile, run_id, "analysis.json")
        local_file(root, "processed", profile, run_id, "summary.json")
        manifest = Manifest.model_validate_json(read_metadata(raw, 262_144))
        analysis = AnalysisMetadata.model_validate_json(read_metadata(processed, 8192))
        if (manifest.run_id, manifest.profile) != (run_id, profile):
            return None
        if (analysis.run_id, analysis.profile, analysis.experiment_id, analysis.source_status, analysis.source_counts) != (
            run_id, profile, manifest.experiment_id, manifest.status, manifest.counts,
        ):
            return None
        is_rtt = manifest.experiment_id == "E2"
        valid_key = "rtt_valid" if is_rtt else "handshake_valid"
        planned_samples = manifest.planned_rtt_samples if is_rtt else manifest.planned_handshakes
        if planned_samples is None:
            return None
        return ListedRun(**manifest.model_dump(include=set(Run.model_fields)), seed=manifest.seed,
                         planned_samples=planned_samples, planned_sessions=manifest.planned_sessions,
                         sessions_recorded=manifest.counts["sessions_recorded"],
                         valid_samples=manifest.counts[valid_key], errors=manifest.counts["errors"])
    except (OSError, ValueError, RuntimeError, KeyError):
        return None


def current_result(run_id: str, request: Request, root: Root) -> ListedRun:
    job = request.app.state.research_jobs.current
    if job is not None and job.run_id == run_id and job.status == "completed":
        run = read_run(root, job.profile, run_id)
        if run is not None:
            return run
    raise HTTPException(404, "Rezultatul rulării curente nu este disponibil.")


CurrentResult = Annotated[ListedRun, Depends(current_result)]


def is_available(root: Path, *parts: str) -> bool:
    try:
        local_file(root, *parts)
    except (OSError, RuntimeError):
        return False
    return True


@router.get("/{run_id}")
def run_detail(run: CurrentResult, root: Root) -> RunDetail:
    try:
        path = local_file(root, "processed", run.profile, run.run_id, "summary.json")
        adapter = RTT_SUMMARY if run.experiment_id == "E2" else HANDSHAKE_SUMMARY
        summary = adapter.validate_json(read_metadata(path, 65_536))
    except (OSError, RuntimeError, ValueError):
        raise HTTPException(422, "Tabelul de rezultate nu poate fi citit. Verifică fișierele rulării.") from None

    figures = [name for name in FIGURES[run.experiment_id] if is_available(root, "figures", run.profile, run.run_id, name)]
    exports = [file_format for file_format in ("csv", "json")
               if is_available(root, "raw", run.profile, run.run_id, f"samples.{file_format}")]
    return RunDetail(run=run, summary=summary, figures=figures, exports=exports)


@router.get("/{run_id}/export")
def export_samples(run: CurrentResult, root: Root,
                   file_format: Annotated[Literal["csv", "json"], Query(alias="format")]) -> FileResponse:
    try:
        path = local_file(root, "raw", run.profile, run.run_id, f"samples.{file_format}")
    except (OSError, RuntimeError):
        raise HTTPException(404, "Exportul nu este disponibil.") from None
    media_type = "text/csv" if file_format == "csv" else "application/json"
    name = "latenta-mesajelor" if run.experiment_id == "E2" else "comparatie-handshake-tls"
    return FileResponse(path, filename=f"{name}-{run.run_id}.{file_format}", media_type=media_type)


@router.get("/{run_id}/figures/{figure}")
def view_figure(figure: str, run: CurrentResult, root: Root) -> FileResponse:
    if figure not in FIGURES[run.experiment_id]:
        raise HTTPException(404, "Graficul nu este disponibil.")
    try:
        path = local_file(root, "figures", run.profile, run.run_id, figure)
    except (OSError, RuntimeError):
        raise HTTPException(404, "Graficul nu este disponibil.") from None
    return FileResponse(path, media_type="image/png")
