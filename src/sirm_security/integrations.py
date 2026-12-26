"""Byte-preserving signatures for SIRM-Core ledger rows and ARITHION proof objects."""

from __future__ import annotations

import hashlib
import hmac
import re
from collections.abc import Mapping
from typing import Any

from ._encoding import EncodingError, canonical_json_bytes
from .signatures import (
    MAX_SIGNED_PAYLOAD_BYTES,
    SignatureEnvelope,
    SigningKey,
    VerificationKey,
)

SIRM_AUDIT_CONTEXT = "sirm-core-audit-entry-v1"
ARITHION_PROOF_CONTEXT = "arithion-proof-object-v2"
_SHA256_PATTERN = re.compile(r"[0-9a-f]{64}\\Z")

_SIRM_AUDIT_FIELDS = {
    "schema_version",
    "sequence",
    "created_at_utc",
    "run_id",
    "operation",
    "outcome",
    "evidence_label",
    "request_sha256",
    "response_sha256",
    "engine",
    "trace",
    "response",
    "request",
    "previous_hash",
    "entry_hash",
}


class IntegrationError(ValueError):
    """An audit record or proof artifact is not in the expected input form."""


def _require_digest(value: Any, label: str) -> str:
    if not isinstance(value, str) or _SHA256_PATTERN.fullmatch(value) is None:
        raise IntegrationError(f"{label} must be a lowercase SHA-256 digest")
    return value


def _audit_entry_bytes(entry: Mapping[str, Any]) -> bytes:
    """Validate the exact SIRM-Core schema and its self-hash before signing."""
    if not isinstance(entry, Mapping):
        raise TypeError("audit entry must be a mapping")
    value = dict(entry)
    if set(value) != _SIRM_AUDIT_FIELDS:
        raise IntegrationError("audit entry fields do not match SIRM-Core schema v1")
    if type(value["schema_version"]) is not int or value["schema_version"] != 1:
        raise IntegrationError("audit entry schema_version must be integer 1")
    if type(value["sequence"]) is not int or value["sequence"] < 1:
        raise IntegrationError("audit entry sequence must be a positive integer")
    for field in ("created_at_utc", "run_id", "operation", "outcome"):
        if not isinstance(value[field], str) or not value[field]:
            raise IntegrationError(f"audit entry {field} must be a non-empty string")
    if value["evidence_label"] is not None and not isinstance(
        value["evidence_label"],
        str,
    ):
        raise IntegrationError("audit entry evidence_label must be text or null")
    if not isinstance(value["engine"], dict):
        raise IntegrationError("audit entry engine must be an object")
    if not isinstance(value["trace"], list):
        raise IntegrationError("audit entry trace must be an array")
    if not isinstance(value["response"], dict):
        raise IntegrationError("audit entry response must be an object")
    if value["request"] is not None and not isinstance(
        value["request"],
        (dict, list, str, int, float, bool),
    ):
        raise IntegrationError("audit entry request must be JSON data or null")

    request_hash = _require_digest(value["request_sha256"], "request_sha256")
    response_hash = _require_digest(value["response_sha256"], "response_sha256")
    _require_digest(value["previous_hash"], "previous_hash")
    entry_hash = _require_digest(value["entry_hash"], "entry_hash")

    try:
        response_bytes = canonical_json_bytes(
            value["response"],
            max_bytes=MAX_SIGNED_PAYLOAD_BYTES,
        )
        if not hmac.compare_digest(
            hashlib.sha256(response_bytes).hexdigest(),
            response_hash,
        ):
            raise IntegrationError("audit response_sha256 does not match response")
        if value["request"] is not None:
            request_bytes = canonical_json_bytes(
                value["request"],
                max_bytes=MAX_SIGNED_PAYLOAD_BYTES,
            )
            if not hmac.compare_digest(
                hashlib.sha256(request_bytes).hexdigest(),
                request_hash,
            ):
                raise IntegrationError("audit request_sha256 does not match stored request")
        hash_body = {key: item for key, item in value.items() if key != "entry_hash"}
        expected_entry_hash = hashlib.sha256(
            canonical_json_bytes(hash_body, max_bytes=MAX_SIGNED_PAYLOAD_BYTES)
        ).hexdigest()
        if not hmac.compare_digest(expected_entry_hash, entry_hash):
            raise IntegrationError("audit entry_hash does not match SIRM-Core record")
        return canonical_json_bytes(value, max_bytes=MAX_SIGNED_PAYLOAD_BYTES)
    except EncodingError as exc:
        raise IntegrationError("audit entry is not canonical JSON data") from exc


def sign_sirm_audit_entry(
    signing_key: SigningKey,
    entry: Mapping[str, Any],
) -> SignatureEnvelope:
    """Sign a validated SIRM-Core v1 ledger row, including its entry hash."""
    if not isinstance(signing_key, SigningKey):
        raise TypeError("signing_key must be SigningKey")
    return signing_key.sign(_audit_entry_bytes(entry), context=SIRM_AUDIT_CONTEXT)


def verify_sirm_audit_entry(
    verification_key: VerificationKey,
    entry: Mapping[str, Any],
    envelope: SignatureEnvelope | bytes,
) -> bool:
    """Verify a detached signature over a validated SIRM-Core v1 ledger row."""
    if not isinstance(verification_key, VerificationKey):
        raise TypeError("verification_key must be VerificationKey")
    return verification_key.verify(
        _audit_entry_bytes(entry),
        envelope,
        context=SIRM_AUDIT_CONTEXT,
    )


def sign_arithion_proof_object(
    signing_key: SigningKey,
    proof_object: bytes,
) -> SignatureEnvelope:
    """Sign original ARITHION proof-object v2 bytes without parsing or reserializing.

    This function authenticates bytes only. ARITHION's v0.2 kernel and independent
    verifier remain responsible for checking the proof object and its assumptions.
    """
    if not isinstance(signing_key, SigningKey):
        raise TypeError("signing_key must be SigningKey")
    if not isinstance(proof_object, bytes):
        raise TypeError("proof_object must be bytes")
    return signing_key.sign(proof_object, context=ARITHION_PROOF_CONTEXT)


def verify_arithion_proof_object(
    verification_key: VerificationKey,
    proof_object: bytes,
    envelope: SignatureEnvelope | bytes,
) -> bool:
    """Verify a signature over the original ARITHION proof-object v2 bytes."""
    if not isinstance(verification_key, VerificationKey):
        raise TypeError("verification_key must be VerificationKey")
    if not isinstance(proof_object, bytes):
        raise TypeError("proof_object must be bytes")
    return verification_key.verify(
        proof_object,
        envelope,
        context=ARITHION_PROOF_CONTEXT,
    )
