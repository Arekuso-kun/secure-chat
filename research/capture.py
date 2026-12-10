"""Capturează traficul sintetic pe loopback și verifică lizibilitatea mesajului."""

import argparse
import asyncio
import os
import re
import shutil
import sys
from contextlib import suppress
from pathlib import Path

from websockets.exceptions import WebSocketException

from .echo import HOST, PROBE_MESSAGE, SCENARIOS, probe
from .experiment import FIELDS, Certificates, create_manifest, local_server, now_utc, write_run

CAPTURE_SECONDS = 5
TLS_HANDSHAKE = "tls.handshake.type == 1 || tls.handshake.type == 2"
TLS_PROTECTED = "tls.record.content_type == 23 || tls.record.opaque_type == 23"
WS_MARKER = f'websocket.payload.text == "{PROBE_MESSAGE}"'
RAW_MARKER = 'tcp contains ' + ':'.join(f'{octet:02x}' for octet in PROBE_MESSAGE.encode("ascii"))
CAPTURE_FIELDS = (*FIELDS, "evidence", "probe_echo_ok", "marker_in_ws_payload", "marker_in_tcp_bytes",
                  "tls_hello_frames", "tls_protected_frames")


async def run_tool(executable: Path, *arguments: str) -> str:
    process = await asyncio.create_subprocess_exec(
        str(executable), *arguments, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
    )
    try:
        async with asyncio.timeout(15):
            stdout, stderr = await process.communicate()
        if process.returncode:
            raise RuntimeError(stderr.decode("utf-8", errors="replace").strip())
        return stdout.decode("utf-8", errors="replace")
    finally:
        if process.returncode is None:
            with suppress(ProcessLookupError):
                process.kill()
            await process.communicate()


async def capture_packet_trace(dumpcap: Path, interface: str, name: str, target: Path,
                               certificates: Certificates) -> tuple[str | None, str | None]:
    scenario = SCENARIOS[name]
    capture_filter = f"ip and host {HOST} and tcp port {scenario.port}"
    async with local_server(name, certificates):
        process = await asyncio.create_subprocess_exec(
            str(dumpcap), "-i", interface, "-f", capture_filter, "-a", f"duration:{CAPTURE_SECONDS}",
            "-q", "-w", str(target), stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.PIPE,
        )
        try:
            async with asyncio.timeout(3):
                while True:
                    line = await process.stderr.readline()
                    if not line:
                        raise RuntimeError("Dumpcap s-a oprit înainte de a porni captura.")
                    if line.lstrip().startswith(b"File:"):
                        break
                    with target.with_suffix(".capture.log").open("ab") as log:
                        log.write(line)
            transport = await probe(scenario, scenario.port, certificates.ca)
            async with asyncio.timeout(CAPTURE_SECONDS + 3):
                _, log_output = await process.communicate()
            with target.with_suffix(".capture.log").open("ab") as log:
                log.write(log_output)
            if process.returncode or not target.exists():
                raise RuntimeError("Dumpcap nu a putut salva fișierul capturii.")
            return transport
        finally:
            if process.returncode is None:
                with suppress(ProcessLookupError):
                    process.kill()
            await process.communicate()


async def inspect_capture(tshark: Path, capture: Path, name: str, sample: dict) -> None:
    port = SCENARIOS[name].port
    protocol = "http" if name == "ws" else "tls"
    arguments = ("-n", "-r", str(capture), "-o", "tls.keylog_file:", "-d", f"tcp.port=={port},{protocol}")
    tcp = await run_tool(tshark, *arguments, "-T", "fields", "-e", "tcp.srcport", "-e", "tcp.dstport")
    pairs = [line.split("\t") for line in tcp.splitlines()]
    if not pairs or not all(str(port) in pair for pair in pairs):
        raise RuntimeError("Captura nu conține exclusiv conexiunea TCP a scenariului.")

    checks = {
        "marker_in_ws_payload": WS_MARKER,
        "marker_in_tcp_bytes": RAW_MARKER,
        "tls_hello_frames": TLS_HANDSHAKE,
        "tls_protected_frames": TLS_PROTECTED,
    }
    evidence = {}
    for field, display_filter in checks.items():
        frames = await run_tool(tshark, *arguments, "-Y", display_filter, "-T", "fields", "-e", "frame.number")
        frame_ids = frames.split()
        evidence[field] = ", ".join(frame_ids) or "niciun cadru"
        sample[field] = bool(frame_ids) if field.startswith("marker_") else len(frame_ids)

    capture.with_suffix(".frames.txt").write_text(
        f"TShark · {PROBE_MESSAGE}\n" + "\n".join(f"{checks[name]}: {ids}" for name, ids in evidence.items()) + "\n",
        encoding="utf-8",
    )
    if protocol == "http":
        observed = sample["marker_in_ws_payload"] and not sample["tls_hello_frames"]
    else:
        observed = (not sample["marker_in_ws_payload"] and not sample["marker_in_tcp_bytes"]
                    and sample["tls_hello_frames"] >= 2 and sample["tls_protected_frames"] > 0)
    if not observed:
        raise RuntimeError("Cadrele observate diferă de criteriul scenariului. Consultă fișierul .frames.txt.")


async def run_capture(directory: Path, manifest: dict, dumpcap: Path, tshark: Path, interface: str,
                      certificates: Certificates) -> None:
    async def sessions():
        for sample_id, name in enumerate(SCENARIOS, 1):
            sample = dict.fromkeys(CAPTURE_FIELDS)
            target = directory / f"{name}.pcapng"
            sample.update(run_id=manifest["run_id"], experiment_id="E1", scenario=name, session_id=name,
                          sample_id=sample_id, payload_bytes=len(PROBE_MESSAGE.encode("utf-8")),
                          phase="capture", success=False)
            try:
                sample["tls_version"], sample["cipher"] = await capture_packet_trace(dumpcap, interface, name, target, certificates)
                sample.update(probe_echo_ok=True, phase="inspect")
                await inspect_capture(tshark, target, name, sample)
                sample.update(success=True, phase="observation")
            except (OSError, RuntimeError, ValueError, WebSocketException) as error:
                sample.update(error_type=type(error).__name__, error_detail=str(error) or f"Etapa a eșuat: {sample['phase']}.")
            if target.is_file():
                sample["evidence"] = target.name
            sample["timestamp_utc"] = now_utc()
            yield [sample]

    await write_run(directory, manifest, sessions(), valid_key="verified_captures", fields=CAPTURE_FIELDS)


async def find_loopback(dumpcap: Path) -> str:
    interfaces = await run_tool(dumpcap, "-D")
    for line in interfaces.splitlines():
        match = re.match(r"^\d+\. (\\Device\\NPF_Loopback|lo)(?:\s|$)", line)
        if match:
            return match[1]
    raise RuntimeError("Dumpcap nu listează adaptorul loopback (Npcap pe Windows, lo pe Linux).")


def wireshark_tool(tool: str, directory: Path | None) -> Path:
    executable = f"{tool}.exe" if os.name == "nt" else tool
    if directory is not None:
        return directory / executable
    on_path = shutil.which(executable)
    if on_path is not None:
        return Path(on_path)
    if os.name == "nt":
        return Path(os.environ.get("ProgramFiles", "C:/Program Files")) / "Wireshark" / executable
    raise FileNotFoundError(f"Executabilul {executable} trebuie să fie disponibil în PATH.")


async def main_capture(args: argparse.Namespace) -> dict:
    dumpcap, tshark = (wireshark_tool(name, args.wireshark_dir) for name in ("dumpcap", "tshark"))
    interface = await find_loopback(dumpcap)
    version = (await run_tool(tshark, "-v")).splitlines()[0]
    certificates = Certificates(args.cert, args.key, args.ca)
    directory, manifest = create_manifest("E1", "main", None, certificates, Path(__file__))
    manifest["versions"]["tshark"] = version
    manifest.update(capture_interface=interface, capture_duration_seconds=CAPTURE_SECONDS, tls_keylog=False,
                    synthetic_message=PROBE_MESSAGE,
                    trial_order=list(SCENARIOS),
                    scenarios={name: {"url": scenario.uri(scenario.port),
                                      "capture_filter": f"ip and host {HOST} and tcp port {scenario.port}"}
                               for name, scenario in SCENARIOS.items()})
    directory.mkdir(parents=True, exist_ok=False)
    print(f"Confidențialitatea traficului WebSocket: {directory}", flush=True)
    await run_capture(directory, manifest, dumpcap, tshark, interface, certificates)
    return manifest["counts"]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--wireshark-dir", type=Path, help="Directorul care conține dumpcap și tshark.")
    parser.add_argument("--cert", type=Path, default=Path("certs/server.pem"))
    parser.add_argument("--key", type=Path, default=Path("certs/server.key"))
    parser.add_argument("--ca", type=Path, default=Path("certs/ca.pem"))
    args = parser.parse_args()
    os.environ.pop("SSLKEYLOGFILE", None)
    try:
        counts = asyncio.run(main_capture(args))
    except KeyboardInterrupt:
        parser.exit(130, "Captura traficului a fost întreruptă.\n")
    except (OSError, RuntimeError, ValueError) as error:
        parser.exit(1, f"Captura traficului a eșuat. {error}\n")
    print(f"Capturi verificate: {counts['verified_captures']}/{len(SCENARIOS)}. Erori: {counts['errors']}.")
    if counts["errors"]:
        parser.exit(1, "Consultă observațiile și logurile din directorul rulării.\n")


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")
    main()
