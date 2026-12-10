import asyncio
import json
import shutil
import subprocess

import pytest

from research.certificates import make_certificates, run_cases


def test_verification_runs_all_certificate_cases_in_both_tls_versions(tmp_path):
    openssl = shutil.which("openssl")
    if not openssl:
        pytest.skip("Verificarea VS necesită OpenSSL.")
    help_output = subprocess.run([openssl, "x509", "-help"], capture_output=True, timeout=10).stderr
    if b"-not_before" not in help_output:
        pytest.skip("Verificarea VS necesită suport OpenSSL pentru date explicite la emitere.")

    temporary = tmp_path / "certificates"
    temporary.mkdir()
    result = tmp_path / "result"
    result.mkdir()
    certificates = make_certificates(openssl, temporary)
    manifest = {"run_id": "test-vs", "experiment_id": "VS"}
    asyncio.run(run_cases(result, manifest, certificates))

    rows = json.loads((result / "samples.json").read_text(encoding="utf-8"))
    assert manifest["counts"] == {"sessions_recorded": 8, "matched_expectations": 8, "errors": 0}
    assert len({row["session_id"] for row in rows}) == 8
    for version in ("TLSv1.2", "TLSv1.3"):
        cases = {row["scenario"]: row for row in rows if row["target_tls_version"] == version}
        assert cases["valid"]["observed_result"] == "accepted" and cases["valid"]["tls_version"] == version
        for case, codes in (("expired", {10}), ("unknown_ca", {20, 21}), ("wrong_host", {62})):
            assert cases[case]["observed_result"] == "rejected"
            assert cases[case]["verification_code"] in codes
            assert cases[case]["tls_version"] is None
