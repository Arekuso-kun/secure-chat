"""Compară handshake-ul TLS 1.2 și TLS 1.3, cu măsurarea separată a conectării TCP."""

import argparse
import asyncio
import random
import socket
import ssl
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from time import perf_counter_ns

from .echo import HOST, SCENARIOS, TIMEOUT_SECONDS, Scenario
from .experiment import FIELDS, RESULTS, Certificates, create_manifest, local_server, now_utc, write_run

TLS_SCENARIOS = {name: scenario for name, scenario in SCENARIOS.items() if scenario.tls_version is not None}
PROFILES = {"pilot": 3, "main": 30}
MANAGED_TIMEOUT_SECONDS = {"pilot": 50, "main": 150}


@dataclass(frozen=True)
class Trial:
    block_id: int
    scenario: str

    @property
    def session_id(self) -> str:
        return f"{self.block_id:02d}-{self.scenario}"


def trial_order(blocks: int, seed: int) -> list[Trial]:
    rng = random.Random(seed)
    order = []
    for block_id in range(1, blocks + 1):
        block = [Trial(block_id, scenario) for scenario in TLS_SCENARIOS]
        rng.shuffle(block)
        order.extend(block)
    return order


def measure_connection(scenario: Scenario, ca: Path, sample: dict) -> None:
    sample["phase"] = "context"
    context = ssl.create_default_context(cafile=ca)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as tcp:
        tcp.settimeout(TIMEOUT_SECONDS)
        tcp.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)

        sample["phase"] = "tcp_connect"
        start = perf_counter_ns()
        tcp.connect((HOST, scenario.port))
        sample["tcp_connect_ms"] = (perf_counter_ns() - start) / 1e6

        sample["phase"] = "tls_setup"
        with context.wrap_socket(tcp, server_hostname=HOST, do_handshake_on_connect=False) as tls:
            sample["phase"] = "tls_handshake"
            start = perf_counter_ns()
            tls.do_handshake()
            sample["handshake_ms"] = (perf_counter_ns() - start) / 1e6

            sample["phase"] = "tls_validate"
            sample["tls_version"] = tls.version()
            cipher = tls.cipher()
            sample["cipher"] = cipher[0] if cipher is not None else None
            sample["session_reused"] = tls.session_reused
            if sample["tls_version"] != scenario.tls_name:
                raise RuntimeError(f"Versiune TLS neașteptată: {sample['tls_version']!r}. Așteptat: {scenario.tls_name!r}.")
            if sample["session_reused"]:
                raise RuntimeError("Sesiunea TLS a fost reluată.")

            sample["phase"] = "close"
            tls.unwrap().close()


async def measure_trial(run_id: str, trial: Trial, certificates: Certificates) -> dict:
    sample = dict.fromkeys((*FIELDS, "session_reused"))
    sample.update(run_id=run_id, experiment_id="E3", **asdict(trial), session_id=trial.session_id,
                  sample_id=1, phase="startup", success=False)
    try:
        async with local_server(trial.scenario, certificates, managed=True):
            await asyncio.to_thread(measure_connection, TLS_SCENARIOS[trial.scenario], certificates.ca, sample)
        sample.update(success=True, phase="measurement")
    except (OSError, RuntimeError, ValueError) as error:
        sample.update(error_type=type(error).__name__, error_detail=str(error) or f"Etapa a eșuat: {sample['phase']}.")
    sample["timestamp_utc"] = now_utc()
    return sample


async def run_experiment(directory: Path, manifest: dict, order: list[Trial], certificates: Certificates,
                         *, timeout_seconds: int | None = None) -> None:
    sessions = ([await measure_trial(manifest["run_id"], trial, certificates)] for trial in order)
    async with asyncio.timeout(timeout_seconds):
        await write_run(directory, manifest, sessions, valid_key="handshake_valid", fields=(*FIELDS, "session_reused"))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", choices=PROFILES, default="pilot", help="Profilul de măsurare (implicit pilot).")
    parser.add_argument("--seed", type=int, default=42, help="Seed pentru ordinea versiunilor TLS în fiecare bloc.")
    parser.add_argument("--cert", type=Path, default=Path("certs/server.pem"))
    parser.add_argument("--key", type=Path, default=Path("certs/server.key"))
    parser.add_argument("--ca", type=Path, default=Path("certs/ca.pem"))
    parser.add_argument("--results-dir", type=Path, default=RESULTS, help="Directorul rezultatelor de laborator.")
    parser.add_argument("--managed-run-id", help="Identificatorul rulării pornite din pagina Experimente.")
    args = parser.parse_args()

    blocks = PROFILES[args.profile]
    order = trial_order(blocks, args.seed)
    certificates = Certificates(args.cert, args.key, args.ca)
    try:
        directory, manifest = create_manifest("E3", args.profile, args.seed, certificates, Path(__file__),
                                              results_dir=args.results_dir, run_id=args.managed_run_id)
        manifest.update({
            "settings": {"blocks": blocks, "connections_per_version": blocks, "tcp_nodelay": True,
                         "tls_session_reuse": False, "websocket_upgrade": False,
                         "server_process": "runner"},
            "planned_sessions": len(order),
            "planned_handshakes": len(order),
            "scenarios": {name: {"host": HOST, "port": scenario.port, "tls_version": scenario.tls_name}
                          for name, scenario in TLS_SCENARIOS.items()},
            "trial_order": [{**asdict(trial), "session_id": trial.session_id} for trial in order],
        })
        directory.mkdir(parents=True, exist_ok=False)
        print(f"Comparația handshake-ului TLS 1.2 și TLS 1.3 ({args.profile}): {directory}", flush=True)
        timeout = MANAGED_TIMEOUT_SECONDS[args.profile] if args.managed_run_id else None
        asyncio.run(run_experiment(directory, manifest, order, certificates, timeout_seconds=timeout))
    except KeyboardInterrupt:
        parser.exit(130, "Măsurarea handshake-ului a fost întreruptă.\n")
    except (OSError, ValueError) as error:
        parser.exit(1, f"Măsurarea handshake-ului a eșuat. {error}\n")

    counts = manifest["counts"]
    print(f"Conexiuni: {counts['sessions_recorded']}/{len(order)}. Handshake-uri valide: {counts['handshake_valid']}. Erori: {counts['errors']}.")
    if counts["errors"]:
        parser.exit(1, "Consultă câmpurile de eroare din fișierele cu probe.\n")


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")
    main()
