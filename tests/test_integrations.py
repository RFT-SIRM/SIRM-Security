from __future__ import annotations

from sirm_security import (
    SigningKey,
    sign_arithion_proof_object,
    sign_sirm_audit_entry,
    verify_arithion_proof_object,
    verify_sirm_audit_entry,
)
from sirm_security.integrations import IntegrationError


def test_sirm_core_audit_entry_signature() -> None:
    signer = SigningKey.generate()
    entry = {
        "schema_version": 1,
        "sequence": 7,
        "run_id": "run-7",
        "operation": "verify",
        "outcome": "accepted",
        "request_sha256": "1" * 64,
        "response_sha256": "2" * 64,
        "previous_hash": "3" * 64,
        "entry_hash": "4" * 64,
    }
    signature = sign_sirm_audit_entry(signer, entry)

    assert verify_sirm_audit_entry(signer.public_key, entry, signature)
    altered = {**entry, "outcome": "rejected"}
    assert not verify_sirm_audit_entry(signer.public_key, altered, signature)


def test_sirm_audit_adapter_rejects_invalid_chain_metadata() -> None:
    signer = SigningKey.generate()
    bad_entry = {"sequence": True, "entry_hash": "a" * 64}
    try:
        sign_sirm_audit_entry(signer, bad_entry)
    except IntegrationError:
        pass
    else:
        raise AssertionError("Boolean sequence must be rejected")


def test_arithion_proof_object_signature_is_byte_preserving() -> None:
    signer = SigningKey.generate()
    proof_object = b'{"format":"arithion-proof-object","version":2}'
    signature = sign_arithion_proof_object(signer, proof_object)

    assert verify_arithion_proof_object(signer.public_key, proof_object, signature)
    assert not verify_arithion_proof_object(
        signer.public_key,
        proof_object + b" ",
        signature,
    )
