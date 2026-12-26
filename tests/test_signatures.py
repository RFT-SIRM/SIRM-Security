from __future__ import annotations

import base64
import json
from dataclasses import replace

import pytest

from sirm_security.signatures import (
    MAX_SIGNATURE_CONTEXT_BYTES,
    SIGNATURE_ALGORITHM,
    SignatureEnvelope,
    SignatureError,
    SigningKey,
    VerificationKey,
)


def test_mldsa87_uses_category_five_parameter_sizes() -> None:
    signer = SigningKey.generate()
    payload = b"category-five signature profile"
    envelope = signer.sign(payload)

    assert len(signer.public_key.public_bytes()) == 2592
    assert len(signer.export_seed_bytes()) == 32
    assert len(base64.b64decode(envelope.signature)) == 4627
    assert signer.public_key.verify(payload, envelope)


def test_signature_round_trip_and_canonical_envelope() -> None:
    signer = SigningKey.generate()
    payload = b"immutable audit evidence"
    envelope = signer.sign(payload)

    assert envelope.algorithm == SIGNATURE_ALGORITHM
    assert signer.public_key.verify(payload, envelope)
    assert signer.public_key.verify(payload, envelope.to_bytes())
    assert SignatureEnvelope.from_bytes(envelope.to_bytes()) == envelope


def test_signature_rejects_payload_context_and_key_substitution() -> None:
    signer = SigningKey.generate()
    other_signer = SigningKey.generate()
    payload = b"record A"
    envelope = signer.sign(payload, context="audit-entry-v1")

    assert signer.public_key.verify(payload, envelope, context="audit-entry-v1")
    assert not signer.public_key.verify(b"record B", envelope, context="audit-entry-v1")
    assert not signer.public_key.verify(payload, envelope, context="proof-object-v2")
    assert not other_signer.public_key.verify(payload, envelope, context="audit-entry-v1")


def test_signature_rejects_altered_signature_bytes() -> None:
    signer = SigningKey.generate()
    envelope = signer.sign(b"payload")
    signature = bytearray(base64.b64decode(envelope.signature))
    signature[0] ^= 1
    altered = replace(
        envelope,
        signature=base64.b64encode(signature).decode("ascii"),
    )

    assert not signer.public_key.verify(b"payload", altered)


def test_signature_key_seed_round_trip() -> None:
    signer = SigningKey.generate()
    restored = SigningKey.from_seed_bytes(signer.export_seed_bytes())

    assert restored.public_key.public_bytes() == signer.public_key.public_bytes()
    envelope = restored.sign(b"seed restoration")
    assert signer.public_key.verify(b"seed restoration", envelope)


def test_signature_rejects_invalid_key_size_and_context() -> None:
    with pytest.raises(SignatureError):
        VerificationKey.from_bytes(b"short")
    with pytest.raises(SignatureError):
        SigningKey.from_seed_bytes(b"short")
    with pytest.raises(SignatureError):
        SigningKey.generate().sign(b"payload", context="x" * (MAX_SIGNATURE_CONTEXT_BYTES + 1))


def test_signature_envelope_rejects_duplicate_json_members() -> None:
    malformed = (
        b'{"algorithm":"ML-DSA-87","algorithm":"ML-DSA-87",'
        b'"context":"x","key_id":"' + b"0" * 64 +
        b'","payload_sha256":"' + b"0" * 64 +
        b'","signature":"AA==","version":1}'
    )
    with pytest.raises(SignatureError):
        SignatureEnvelope.from_bytes(malformed)


def test_signature_envelope_rejects_noncanonical_json() -> None:
    envelope = SigningKey.generate().sign(b"payload")
    reordered = json.dumps(envelope.to_dict(), indent=2).encode()
    with pytest.raises(SignatureError):
        SignatureEnvelope.from_bytes(reordered)
