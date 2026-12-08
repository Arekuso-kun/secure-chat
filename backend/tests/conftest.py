import logging
import shutil
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic, sleep

import pytest

from backend.config import Settings
from backend.serve import create_server, run_server
from scripts.generate_lab_certs import generate_certificates

ROOT = Path(__file__).resolve().parents[2]


@dataclass(frozen=True)
class LiveServer:
    port: int
    lab: Path
    untrusted_ca: Path
    database: Path
    log: Path


@pytest.fixture(scope="session")
def tls_files():
    if shutil.which("openssl") is None:
        pytest.skip("Testele necesită OpenSSL în PATH.")
    with TemporaryDirectory(dir=ROOT, prefix=".securechat-test-") as temporary:
        root = Path(temporary)
        lab, unrelated = root / "lab", root / "unrelated"
        generate_certificates(lab)
        generate_certificates(unrelated)
        yield lab, unrelated / "ca.pem"


@contextmanager
def launch_server(tls_files, **options):
    lab, untrusted_ca = tls_files
    with TemporaryDirectory(dir=ROOT, prefix=".securechat-test-") as temporary:
        database = Path(temporary) / "test.sqlite3"
        log_path = Path(temporary) / "uvicorn.log"
        settings = Settings(database=database, https_port=0, **options)
        server = create_server(settings, lab / "server.pem", lab / "server.key")
        logger = logging.getLogger("uvicorn.error")
        handler = logging.FileHandler(log_path, encoding="utf-8")
        logger.addHandler(handler)
        with ThreadPoolExecutor(max_workers=1) as pool:
            worker = pool.submit(run_server, server)
            try:
                deadline = monotonic() + 10
                while not server.started:
                    if worker.done():
                        worker.result()
                        pytest.fail("Serverul HTTPS s-a oprit în timpul pornirii.")
                    if monotonic() >= deadline:
                        pytest.fail("Serverul HTTPS nu a pornit la timp.")
                    sleep(0.05)
                port = server.servers[0].sockets[0].getsockname()[1]
                yield LiveServer(port, lab, untrusted_ca, database, log_path)
            finally:
                server.should_exit = True
                try:
                    worker.result(timeout=10)
                finally:
                    logger.removeHandler(handler)
                    handler.close()


@pytest.fixture(scope="module")
def https_server(tls_files):
    with launch_server(tls_files) as server:
        yield server.port, server.lab / "ca.pem", server.untrusted_ca


@pytest.fixture
def wss_server(tls_files):
    with launch_server(tls_files) as server:
        yield server


@pytest.fixture
def short_session_server(tls_files):
    with launch_server(tls_files, session_seconds=3) as server:
        yield server
