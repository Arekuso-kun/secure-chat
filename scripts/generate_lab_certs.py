"""Generează certificate de laborator cu executabilul OpenSSL."""

import argparse
import shutil
import subprocess
from pathlib import Path

CONFIG = Path(__file__).with_name("lab_certificates.cnf").resolve()
GENERATED_FILES = ("ca.key", "ca.pem", "ca.srl", "server.key", "server.csr", "server.pem")


def generate_certificates(directory: Path) -> None:
    openssl = shutil.which("openssl")
    if openssl is None:
        raise FileNotFoundError("Executabilul OpenSSL trebuie să fie disponibil în PATH.")

    directory.mkdir()
    try:
        subprocess.run(
            [openssl, "req", "-x509", "-newkey", "rsa:2048", "-noenc", "-sha256",
             "-days", "365", "-subj", "/CN=SecureChat Lab CA", "-config", str(CONFIG),
             "-extensions", "lab_ca", "-keyout", "ca.key", "-out", "ca.pem"],
            cwd=directory,
            check=True,
        )
        subprocess.run(
            [openssl, "req", "-new", "-newkey", "rsa:2048", "-noenc", "-sha256",
             "-subj", "/CN=localhost", "-config", str(CONFIG),
             "-keyout", "server.key", "-out", "server.csr"],
            cwd=directory,
            check=True,
        )
        subprocess.run(
            [openssl, "x509", "-req", "-in", "server.csr", "-CA", "ca.pem",
             "-CAkey", "ca.key", "-CAcreateserial", "-days", "30", "-sha256",
             "-extfile", str(CONFIG), "-extensions", "lab_server", "-out", "server.pem"],
            cwd=directory,
            check=True,
        )
        (directory / "server.csr").unlink()
        (directory / "ca.srl").unlink()
    except (OSError, subprocess.SubprocessError, KeyboardInterrupt):
        for name in GENERATED_FILES:
            (directory / name).unlink(missing_ok=True)
        directory.rmdir()
        raise


def main() -> None:
    parser = argparse.ArgumentParser(description="Generează o CA și un certificat TLS de laborator.")
    parser.add_argument("--output", type=Path, default=Path("certs"), help="Un director nou pentru certificate.")
    args = parser.parse_args()

    try:
        generate_certificates(args.output)
    except FileExistsError:
        parser.exit(1, f"Directorul {args.output} există deja. Alege un director nou cu --output.\n")
    except (OSError, subprocess.SubprocessError) as error:
        parser.exit(1, f"Generarea certificatelor a eșuat. {error}\n")

    print(f"Certificatele de laborator au fost generate în {args.output}.")


if __name__ == "__main__":
    main()
