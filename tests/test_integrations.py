from __future__ import annotations

import hashlib
import json

import pytest

from sirm_security import (
    SigningKey,
    sign_arithion_proof_object,
    sign_sirm_audit_entry,
    verify_arithion_proof_object,
    verify_sirm_audit_entry,
)
from sirm_security.integrations import IntegrationError
from sirm_security._encoding import canonical_json_bytes


def _digest(value: object) -> str:
    return hashlib.sha256(canonical_json_bytes(value)).hexdigest()


def _valid_audit_entry() -> dict[str, object]:
    body: dict[str, object] = {
        "schema_version": 1,
        "sequence": 7,
        "created_at_utc": "2026-12-26T00:00:00+00:00",
        "run_id": "run-7",
        "operation": "verify",
        "outcome": "KERNEL_CHECKED",
        "evidence_label": "KERNEL_CHECKED",
        "request_sha256": "1" * 64,
        "response_sha256": _digest({"status": "PASS"}),
        "engine": {"name": "test"},
        "trace": [{"stage": "proof", "status": "PASS"}],
        "response": {"status": "PASS"},
        "request": None,
        "previous_hash": "0" * 64,
    }
    body["entry_hash"] = _digest(body)
    return body


def _valid_arithion_v2_proof_object() -> bytes:
    expression = {
        "tag": "q-const",
        "value": {"tag": "q", "numerator": "1", "denominator": "1"},
    }
    body = {
        "format": "arithion-proof-object",
        "version": 2,
        "kernel": "arithion-q-equality/0.2",
        "context": {"variables": [], "assumptions": []},
        "statement": {
            "tag": "q-equality",
            "left": expression,
            "right": expression,
        },
        "proof": {"tag": "refl", "expression": expression},
    }
    encoded = canonical_json_bytes(body)
    document = {**body, "sha256": hashlib.sha256(encoded).hexdigest()}
    return canonical_json_bytes(document)


def test_sirm_core_audit_entry_signature_uses_the_real_schema() -> None:
    signer = SigningKey.generate()
    entry = _valid_audit_entry()
    signature = sign_sirm_audit_entry(signer, entry)

    assert verify_sirm_audit_entry(signer.public_key, entry, signature)
    altered = {**entry, "outcome": "REJECTED"}
    with pytest.raises(IntegrationError, match="entry_hash"):
        verify_sirm_audit_entry(signer.public_key, altered, signature)


def test_sirm_audit_adapter_rejects_a_false_entry_hash() -> None:
    signer = SigningKey.generate()
    entry = _valid_audit_entry()
    entry["entry_hash"] = "a" * 64

    with pytest.raises(IntegrationError, match="entry_hash"):
        sign_sirm_audit_entry(signer, entry)


def test_sirm_audit_adapter_rejects_invalid_sequence_type() -> None:
    signer = SigningKey.generate()
    entry = _valid_audit_entry()
    entry["sequence"] = True

    with pytest.raises(IntegrationError, match="sequence"):
        sign_sirm_audit_entry(signer, entry)


def test_sirm_audit_adapter_checks_response_digest() -> None:
    signer = SigningKey.generate()
    entry = _valid_audit_entry()
    entry["response_sha256"] = "a" * 64
    entry["entry_hash"] = _digest(
        {key: value for key, value in entry.items() if key != "entry_hash"}
    )

    with pytest.raises(IntegrationError, match="response_sha256"):
        sign_sirm_audit_entry(signer, entry)


def test_arithion_proof_object_signature_is_byte_preserving() -> None:
    signer = SigningKey.generate()
    proof_object = _valid_arithion_v2_proof_object()
    signature = sign_arithion_proof_object(signer, proof_object)

    assert verify_arithion_proof_object(signer.public_key, proof_object, signature)
    assert not verify_arithion_proof_object(
        signer.public_key,
        proof_object + b" ",
        signature,
    )
