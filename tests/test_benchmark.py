from __future__ import annotations

import json
import os
from subprocess import run
from sys import executable, version


ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
SCRIPT = os.path.join(ROOT, "benchmarks", "benchmark_stream.py")


def test_benchmark_emits_machine_readable_verified_result(tmp_path) -> None:
    report_path = tmp_path / "benchmark.json"
    result = run(
        [
            executable,
            SCRIPT,
            "--size-mib",
            "1",
            "--chunk-kib",
            "64",
            "--repeats",
            "1",
            "--json-output",
            str(report_path),
        ],
        cwd=ROOT,
        check=True,
        capture_output=True,
        text=True,
    )
    with report_path.open(encoding="utf-8") as report_file:
        report = json.load(report_file)

    assert report["schema_version"] == 1
    assert report["parameters"]["plaintext_bytes"] == 1024 * 1024
    assert report["parameters"]["chunk_bytes"] == 64 * 1024
    assert report["parameters"]["repeats"] == 1
    assert report["environment"]["python"] == version.split()[0]
    assert report["environment"]["cryptography"]
    assert report["result"]["digest_verification"] == "PASS"
    assert len(report["result"]["plaintext_sha256"]) == 64
    assert len(report["result"]["encryption_seconds"]) == 1
    assert len(report["result"]["decryption_seconds"]) == 1
    assert "Digest verification:    PASS" in result.stdout


def test_benchmark_rejects_file_above_container_limit(tmp_path) -> None:
    report_path = tmp_path / "must-not-exist.json"
    result = subprocess.run(
        [
            sys.executable,
            str(SCRIPT),
            "--size-mib",
            str(32 * 1024 + 1),
            "--json-output",
            str(report_path),
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
    )

    assert result.returncode == 2
    assert "32-GiB container limit" in result.stderr
    assert not report_path.exists()
