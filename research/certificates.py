"""Verifică certificatele WSS locale în TLS 1.2 și TLS 1.3."""

import argparse
import asyncio
import os
import re
import shutil
import ssl
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from tempfile import TemporaryDirectory

from websockets.exceptions import WebSocketException

from scripts.generate_lab_certs import CONFIG

from .echo import SCENARIOS, echo_server, probe
from .experiment import FIELDS, Certificates, certificate_fingerprint, create_manifest, now_utc, write_run

CASES = {
    "valid": frozenset(),
    "expired": frozenset({10}),
    "unknown_ca": frozenset({20, 21}),
    "wrong_host": frozenset({62}),
}
SERVER_NAME = "localhost"
TLS_SCENARIOS = {name: scenario for name, scenario in SCENARIOS.items() if scenario.tls_version is not None}
CERT_FIELDS = (*FIELDS, "target_tls_version", "evidence", "expected_result", "observed_result",
               "verification_code", "verification_message")


def openssl_command(openssl: str, *arguments: str) -> str:
    result = subprocess.run([openssl, *arguments], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=20)
    if result.returncode:
        raise RuntimeError(f"OpenSSL {arguments[0]} a eșuat. {result.stderr.strip()}")
    return result.stdout.strip()


def make_certificates(openssl: str, temporary: Path) -> Certificates:
    now = datetime.now(UTC)
    ca_start = (now - timedelta(days=7)).strftime("%Y%m%d%H%M%SZ")
    leaf_start = (now - timedelta(days=2)).strftime("%Y%m%d%H%M%SZ")
    expiry = (now - timedelta(days=1)).strftime("%Y%m%d%H%M%SZ")
    for ca, label in (("trusted-ca", "SASI Lab CA"), ("other-ca", "SASI Other CA")):
        openssl_command(
            openssl, "req", "-x509", "-newkey", "rsa:2048", "-noenc", "-sha256", "-days", "90",
            "-not_before", ca_start, "-subj", f"/CN={label}", "-config", str(CONFIG),
            "-extensions", "lab_ca", "-keyout", str(temporary / f"{ca}.key"), "-out", str(temporary / f"{ca}.pem"),
        )

    key, csr = temporary / "server.key", temporary / "server.csr"
    openssl_command(openssl, "req", "-new", "-newkey", "rsa:2048", "-noenc", "-sha256", "-subj", "/CN=localhost",
                    "-config", str(CONFIG), "-keyout", str(key), "-out", str(csr))
    wrong_san = temporary / "wrong-san.cnf"
    wrong_config, replacements = re.subn(r"(?m)^subjectAltName\s*=.*$", "subjectAltName = DNS:wrong.invalid,IP:127.0.0.1",
                                       CONFIG.read_text(encoding="utf-8"))
    if replacements != 1:
        raise RuntimeError("Configurația certificatelor trebuie să conțină o singură directivă subjectAltName.")
    wrong_san.write_text(wrong_config, encoding="utf-8")

    for serial, case in enumerate(CASES, 1):
        issuer = "other-ca" if case == "unknown_ca" else "trusted-ca"
        extensions = wrong_san if case == "wrong_host" else CONFIG
        validity = ("-not_after", expiry) if case == "expired" else ("-days", "30")
        openssl_command(
            openssl, "x509", "-req", "-in", str(csr), "-CA", str(temporary / f"{issuer}.pem"),
            "-CAkey", str(temporary / f"{issuer}.key"), "-set_serial", str(serial),
            "-not_before", leaf_start, *validity, "-sha256", "-extfile", str(extensions), "-extensions", "lab_server",
            "-out", str(temporary / f"{case}.pem"),
        )
    return Certificates(temporary / "valid.pem", key, temporary / "trusted-ca.pem")


async def run_cases(directory: Path, manifest: dict, certificates: Certificates) -> None:
    async def sessions():
        cases = [(name, case) for name in TLS_SCENARIOS for case in CASES]
        for sample_id, (name, case) in enumerate(cases, 1):
            scenario = TLS_SCENARIOS[name]
            expected_codes = CASES[case]
            sample = dict.fromkeys(CERT_FIELDS)
            certificate = certificates.server.with_name(f"{case}.pem")
            sample.update(run_id=manifest["run_id"], experiment_id="VS", scenario=case, session_id=f"{name}-{case}",
                          target_tls_version=scenario.tls_name,
                          sample_id=sample_id, phase="startup", success=False, evidence=f"public/{certificate.name}",
                          expected_result="rejected" if expected_codes else "accepted")
            try:
                async with echo_server(scenario, 0, certificate, certificates.key) as server:
                    port = server.sockets[0].getsockname()[1]
                    sample["phase"] = "verification"
                    sample["tls_version"], sample["cipher"] = await probe(scenario, port, certificates.ca, server_hostname=SERVER_NAME)
                sample.update(observed_result="accepted", success=not expected_codes)
            except ssl.SSLCertVerificationError as error:
                sample.update(observed_result="rejected", success=error.verify_code in expected_codes,
                              verification_code=error.verify_code, verification_message=error.verify_message,
                              error_type=type(error).__name__, error_detail=str(error))
            except (OSError, RuntimeError, ValueError, WebSocketException) as error:
                sample.update(observed_result="connection_error", error_type=type(error).__name__,
                              error_detail=str(error) or f"Etapa a eșuat: {sample['phase']}.")
            sample["timestamp_utc"] = now_utc()
            yield [sample]

    await write_run(directory, manifest, sessions(), valid_key="matched_expectations", fields=CERT_FIELDS)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.parse_args()
    openssl = shutil.which("openssl")
    if openssl is None:
        parser.exit(1, "OpenSSL trebuie să fie disponibil în PATH.\n")

    os.environ.pop("SSLKEYLOGFILE", None)
    try:
        with TemporaryDirectory(prefix="securechat-vs-") as temporary:
            certificates = make_certificates(openssl, Path(temporary))
            directory, manifest = create_manifest("VS", "main", None, certificates, Path(__file__))
            manifest["versions"]["openssl_cli"] = openssl_command(openssl, "version")
            manifest.update(expected_server_name=SERVER_NAME, port_mode="ephemeral",
                            scenarios={name: scenario.tls_name for name, scenario in TLS_SCENARIOS.items()},
                            trial_order=[{"scenario": case, "target_tls_version": scenario.tls_name}
                                         for scenario in TLS_SCENARIOS.values() for case in CASES],
                            trusted_ca="public/trusted-ca.pem",
                            expected_verify_codes={case: sorted(codes) for case, codes in CASES.items()})
            public = directory / "public"
            public.mkdir(parents=True, exist_ok=False)
            manifest["public_certificates"] = {}
            for name in (*CASES, "trusted-ca", "other-ca"):
                file = Path(temporary) / f"{name}.pem"
                shutil.copyfile(file, public / file.name)
                manifest["public_certificates"][name] = {
                    "sha256": certificate_fingerprint(file),
                    "details": openssl_command(openssl, "x509", "-in", str(file), "-noout", "-subject", "-issuer", "-dates"),
                }
            print(f"Verificări de securitate: {directory}", flush=True)
            asyncio.run(run_cases(directory, manifest, certificates))
    except KeyboardInterrupt:
        parser.exit(130, "Verificările de securitate au fost întrerupte.\n")
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as error:
        parser.exit(1, f"Verificările de securitate au eșuat. {error}\n")

    counts = manifest["counts"]
    planned_cases = len(CASES) * len(TLS_SCENARIOS)
    print(f"Rezultate conforme: {counts['matched_expectations']}/{planned_cases}. Erori: {counts['errors']}.")
    if counts["matched_expectations"] != planned_cases or counts["errors"]:
        parser.exit(1, "Consultă observațiile din directorul rulării.\n")


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")
    main()
