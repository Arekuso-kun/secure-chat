"""Măsoară latența mesajelor WebSocket pe loopback și exportă probele brute."""

import argparse
import asyncio
import random
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from time import perf_counter_ns

from websockets.exceptions import WebSocketException

from .echo import SCENARIOS, TIMEOUT_SECONDS, connect_echo, verified_transport
from .experiment import RESULTS, Certificates, create_manifest, local_server, now_utc, write_run

PAYLOAD_SIZES = (64, 256, 1024, 4096, 16_384)
MANAGED_TIMEOUT_SECONDS = {"pilot": 85, "main": 180}


@dataclass(frozen=True)
class Profile:
    blocks: int
    messages: int
    warmup: int = 10


PROFILES = {"pilot": Profile(3, 20), "main": Profile(10, 100)}


@dataclass(frozen=True)
class Trial:
    block_id: int
    scenario: str
    payload_bytes: int

    @property
    def session_id(self) -> str:
        return f"{self.block_id:02d}-{self.scenario}-{self.payload_bytes}"


def trial_order(profile: Profile, seed: int) -> list[Trial]:
    rng = random.Random(seed)
    order = []
    for block_id in range(1, profile.blocks + 1):
        block = [Trial(block_id, scenario, size) for scenario in SCENARIOS for size in PAYLOAD_SIZES]
        rng.shuffle(block)
        order.extend(block)
    return order


async def measure_trial(run_id: str, trial: Trial, profile: Profile, certificates: Certificates) -> list[dict]:
    scenario = SCENARIOS[trial.scenario]
    common = {
        "run_id": run_id,
        "experiment_id": "E2",
        **asdict(trial),
        "session_id": trial.session_id,
        "tls_version": None,
        "cipher": None,
        "tcp_connect_ms": None,
        "handshake_ms": None,
    }
    records = []
    sample_id = warmup = None
    phase = "startup"
    padding = b"A" * (trial.payload_bytes - 4)
    try:
        async with local_server(trial.scenario, certificates, managed=True):
            phase = "connect"
            async with connect_echo(scenario, scenario.port, certificates.ca) as connection:
                common["tls_version"], common["cipher"] = verified_transport(connection, scenario)
                for sample_id in range(1, profile.warmup + profile.messages + 1):
                    warmup = sample_id <= profile.warmup
                    phase = "warmup" if warmup else "measurement"
                    payload = sample_id.to_bytes(4, "big") + padding
                    async with asyncio.timeout(TIMEOUT_SECONDS):
                        start = perf_counter_ns()
                        await connection.send(payload)
                        response = await connection.recv()
                        elapsed_ms = (perf_counter_ns() - start) / 1e6
                    if response != payload:
                        raise RuntimeError("Răspunsul diferă de mesajul probei.")
                    records.append({**common, "sample_id": sample_id, "warmup": warmup, "rtt_ms": elapsed_ms,
                                    "success": True, "error_type": None, "error_detail": None,
                                    "phase": phase, "timestamp_utc": now_utc()})
                phase = "close"
                sample_id = warmup = None
    except (OSError, RuntimeError, ValueError, WebSocketException) as error:
        detail = str(error) or f"Etapa a eșuat: {phase}."
        records.append({**common, "sample_id": sample_id, "warmup": warmup, "rtt_ms": None,
                        "success": False, "error_type": type(error).__name__, "error_detail": detail,
                        "phase": phase, "timestamp_utc": now_utc()})
    return records


async def run_experiment(directory: Path, manifest: dict, order: list[Trial], profile: Profile,
                         certificates: Certificates, *, timeout_seconds: int | None = None) -> None:
    sessions = (await measure_trial(manifest["run_id"], trial, profile, certificates) for trial in order)
    async with asyncio.timeout(timeout_seconds):
        await write_run(directory, manifest, sessions, valid_key="rtt_valid", track_warmup=True)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", choices=PROFILES, default="pilot", help="Profilul de măsurare (implicit pilot).")
    parser.add_argument("--seed", type=int, default=42, help="Seed pentru ordinea combinațiilor în fiecare bloc.")
    parser.add_argument("--cert", type=Path, default=Path("certs/server.pem"))
    parser.add_argument("--key", type=Path, default=Path("certs/server.key"))
    parser.add_argument("--ca", type=Path, default=Path("certs/ca.pem"))
    parser.add_argument("--results-dir", type=Path, default=RESULTS, help="Directorul rezultatelor de laborator.")
    parser.add_argument("--managed-run-id", help="Identificatorul rulării pornite din pagina Experimente.")
    args = parser.parse_args()

    profile = PROFILES[args.profile]
    order = trial_order(profile, args.seed)
    certificates = Certificates(args.cert, args.key, args.ca)
    try:
        directory, manifest = create_manifest("E2", args.profile, args.seed, certificates, Path(__file__),
                                              results_dir=args.results_dir, run_id=args.managed_run_id)
        manifest.update({
            "settings": {**asdict(profile), "server_process": "runner"},
            "payload_sizes_bytes": PAYLOAD_SIZES,
            "planned_sessions": len(order),
            "planned_rtt_samples": len(order) * profile.messages,
            "scenarios": {name: scenario.uri(scenario.port) for name, scenario in SCENARIOS.items()},
            "trial_order": [{**asdict(trial), "session_id": trial.session_id} for trial in order],
        })
        directory.mkdir(parents=True, exist_ok=False)
        print(f"Latența mesajelor ({args.profile}): {directory}", flush=True)
        timeout = MANAGED_TIMEOUT_SECONDS[args.profile] if args.managed_run_id else None
        asyncio.run(run_experiment(directory, manifest, order, profile, certificates, timeout_seconds=timeout))
    except KeyboardInterrupt:
        parser.exit(130, "Măsurarea latenței a fost întreruptă.\n")
    except (OSError, ValueError) as error:
        parser.exit(1, f"Măsurarea latenței a eșuat. {error}\n")

    counts = manifest["counts"]
    print(f"Sesiuni: {counts['sessions_recorded']}/{len(order)}. Probe RTT valide: {counts['rtt_valid']}. Erori: {counts['errors']}.")
    if counts["errors"]:
        parser.exit(1, "Consultă câmpurile de eroare din fișierele cu probe.\n")


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")
    main()
