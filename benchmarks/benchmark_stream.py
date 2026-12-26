#!/usr/bin/env python3
"""Reproducible end-to-end benchmark for SIRM Stream Container files."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import statistics
import tempfile
import time
from datetime import datetime, timezone
from importlib.metadata import version
from pathlib import Path

from sirm_security import (
    KEMPrivateKey,
    SigningKey,
    decrypt_file,
    encrypt_file,
)


def _positive_int(value: str) -> int:
    parsed = int(value)
    if parsed < 1:
        raise argparse.ArgumentTypeError("value must be positive")
    return parsed


def _write_source(path: Path, size_bytes: int) -> str:
    block = hashlib.shake_256(b"SIRM-Security reproducible stream benchmark").digest(
        1024 * 1024
    )
    digest = hashlib.sha256()
    remaining = size_bytes
    with path.open("wb") as destination:
        while remaining:
            part = block[: min(remaining, len(block))]
            destination.write(part)
            digest.update(part)
            remaining -= len(part)
    return digest.hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--size-mib", type=_positive_int, default=256)
    parser.add_argument("--chunk-kib", type=_positive_int, default=256)
    parser.add_argument("--repeats", type=_positive_int, default=3)
    parser.add_argument(
        "--json-output",
        type=Path,
        help="Optional path for a machine-readable JSON result.",
    )
    args = parser.parse_args()

    chunk_size = args.chunk_kib * 1024
    if not 4 * 1024 <= chunk_size <= 1024 * 1024:
        parser.error("--chunk-kib must be between 4 and 1024")
    if args.size_mib > 32 * 1024:
        parser.error("--size-mib cannot exceed the 32-GiB container limit")
    size_bytes = args.size_mib * 1024 * 1024
    associated_data = b"benchmark=sirm-stream-v1"

    with tempfile.TemporaryDirectory(prefix="sirm-stream-bench-") as temp_dir:
        root = Path(temp_dir)
        source = root / "source.bin"
        encrypted = root / "source.sirm"
        restored = root / "restored.bin"
        expected_digest = _write_source(source, size_bytes)

        start = time.perf_counter()
        recipient = KEMPrivateKey.generate()
        sender = SigningKey.generate()
        key_setup_seconds = time.perf_counter() - start

        encryption_times: list[float] = []
        decryption_times: list[float] = []
        encrypted_bytes = 0

        for _ in range(args.repeats):
            encrypted.unlink(missing_ok=True)
            restored.unlink(missing_ok=True)

            start = time.perf_counter()
            encrypt_file(
                source,
                encrypted,
                recipient.public_key,
                sender,
                associated_data=associated_data,
                chunk_size=chunk_size,
            )
            encryption_times.append(time.perf_counter() - start)
            encrypted_bytes = encrypted.stat().st_size

            start = time.perf_counter()
            summary = decrypt_file(
                encrypted,
                restored,
                recipient,
                sender.public_key,
                associated_data=associated_data,
            )
            decryption_times.append(time.perf_counter() - start)

            if summary.plaintext_sha256 != expected_digest:
                raise RuntimeError("decrypted stream digest differs from source")
            if restored.stat().st_size != size_bytes:
                raise RuntimeError("decrypted stream size differs from source")

        mib = size_bytes / (1024 * 1024)
        enc_median = statistics.median(encryption_times)
        dec_median = statistics.median(decryption_times)
        report = {
            "schema_version": 1,
            "measured_at_utc": datetime.now(timezone.utc).isoformat(),
            "environment": {
                "platform": platform.platform(),
                "system": platform.system(),
                "machine": platform.machine(),
                "processor": platform.processor() or None,
                "cpu_count": os.cpu_count(),
                "python": platform.python_version(),
                "cryptography": version("cryptography"),
            },
            "parameters": {
                "plaintext_bytes": size_bytes,
                "plaintext_mib": args.size_mib,
                "chunk_bytes": chunk_size,
                "chunk_kib": args.chunk_kib,
                "repeats": args.repeats,
                "associated_data_sha256": hashlib.sha256(associated_data).hexdigest(),
            },
            "result": {
                "plaintext_sha256": expected_digest,
                "encrypted_bytes": encrypted_bytes,
                "key_setup_seconds": key_setup_seconds,
                "encryption_seconds": encryption_times,
                "decryption_seconds": decryption_times,
                "encryption_median_seconds": enc_median,
                "decryption_median_seconds": dec_median,
                "encryption_median_mib_per_second": mib / enc_median,
                "decryption_median_mib_per_second": mib / dec_median,
                "digest_verification": "PASS",
            },
        }

        print(f"KEM/ML-DSA key setup:    {key_setup_seconds:.3f} s")
        print(f"Plaintext size:         {args.size_mib} MiB")
        print(f"Chunk size:             {args.chunk_kib} KiB")
        print(f"Encrypted size:         {encrypted_bytes / (1024 * 1024):.2f} MiB")
        print(f"Encryption median:      {enc_median:.3f} s ({mib / enc_median:.2f} MiB/s)")
        print(f"Decryption median:      {dec_median:.3f} s ({mib / dec_median:.2f} MiB/s)")
        print(f"Repeats:                {args.repeats}")
        print("Digest verification:    PASS")

        if args.json_output is not None:
            args.json_output.parent.mkdir(parents=True, exist_ok=True)
            args.json_output.write_text(
                json.dumps(report, indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
            )
            print(f"JSON report:            {args.json_output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
