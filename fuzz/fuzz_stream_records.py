#!/usr/bin/env python3
"""Coverage-guided fuzz target for the SIRM Stream Container record parser."""

from __future__ import annotations

import io
import sys
import tempfile
from pathlib import Path

import atheris

with atheris.instrument_imports():
    from sirm_security import (
        KEMPrivateKey,
        SigningKey,
        StreamError,
        decrypt_stream,
        encrypt_stream,
    )
    from sirm_security.stream import _FIXED_HEADER


def main() -> None:
    recipient = KEMPrivateKey.generate()
    sender = SigningKey.generate()

    seed_output = io.BytesIO()
    encrypt_stream(
        io.BytesIO(b"SIRM stream parser fuzz seed " * 1024),
        seed_output,
        recipient.public_key,
        sender,
        associated_data=b"fuzz-profile=sirm-stream-v1",
        chunk_size=4096,
    )
    seed_wire = seed_output.getvalue()
    signature_length = int.from_bytes(
        seed_wire[_FIXED_HEADER.size : _FIXED_HEADER.size + 2],
        "big",
    )
    header_end = _FIXED_HEADER.size + 2 + signature_length
    signed_header = seed_wire[:header_end]
    seed_body = seed_wire[header_end:]

    corpus_dir = next(
        (Path(argument) for argument in sys.argv[1:] if not argument.startswith("-")),
        None,
    )
    if corpus_dir is None:
        corpus_dir = Path(tempfile.mkdtemp(prefix="sirm-stream-fuzz-"))
        sys.argv.append(str(corpus_dir))
    corpus_dir.mkdir(parents=True, exist_ok=True)
    (corpus_dir / "valid-record-sequence").write_bytes(seed_body)

    @atheris.instrument_func
    def test_one_input(data: bytes) -> None:
        try:
            decrypt_stream(
                io.BytesIO(signed_header + data),
                io.BytesIO(),
                recipient,
                sender.public_key,
                associated_data=b"fuzz-profile=sirm-stream-v1",
            )
        except (OSError, TypeError, StreamError):
            # Malformed framing and failed authentication are expected outcomes.
            # Unexpected exceptions deliberately escape and become fuzz findings.
            return

    atheris.Setup(sys.argv, test_one_input)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
