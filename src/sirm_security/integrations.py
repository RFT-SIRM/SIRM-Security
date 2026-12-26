"""Byte-preserving signature adapters for existing RFT-SIRM evidence formats."""

from __future__ import annotations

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
_SHA256_PATTERN = re.compile(r"[0-9a-f]{64}\Z")


class IntegrationError(ValueError):
    """An audit record or proof artifact is not in the expected input form."""


def _audit_entry_bytes(entry: Mapping[str, Any]) -> bytes:
    if not isinstance(entry, Mapping):
        raise TypeError("audit entry must be a mapping")
    value = dict(entry)
    if type(value.get("sequence")) is not int or value["sequence"] < 1:
        raise IntegrationError("audit entry sequence must be a positive integer")
    entry_hash = value.get("entry_hash")
    if not isinstance(entry_hash, str) or _SHA256_PATTERN.fullmatch(entry_hash) is None:
        raise IntegrationError("audit entry must contain a lowercase SHA-256 entry_hash")
    try:
        return canonical_json_bytes(value, max_bytes=MAX_SIGNED_PAYLOAD_BYTES)
    except EncodingError as exc:
        raise IntegrationError("audit entry is not canonical JSON data") from exc


def sign_sirm_audit_entry(
    signing_key: SigningKey,
    entry: Mapping[str, Any],
) -> SignatureEnvelope:
    """Sign the exact canonical JSON representation of one SIRM-Core ledger entry."""
    if not isinstance(signing_key, SigningKey):
        raise TypeError("signing_key must be SigningKey")
    return signing_key.sign(_audit_entry_bytes(entry), context=SIRM_AUDIT_CONTEXT)


def verify_sirm_audit_entry(
    verification_key: VerificationKey,
    entry: Mapping[str, Any],
    envelope: SignatureEnvelope | bytes,
) -> bool:
    """Verify a detached signature over a canonical SIRM-Core ledger entry."""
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
    """Sign the original proof-object v2 bytes without parsing or reserializing them."""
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
    """Verify a signature over the original proof-object v2 bytes."""
    if not isinstance(verification_key, VerificationKey):
        raise TypeError("verification_key must be VerificationKey")
    if not isinstance(proof_object, bytes):
        raise TypeError("proof_object must be bytes")
    return verification_key.verify(
        proof_object,
        envelope,
        context=ARITHION_PROOF_CONTEXT,
    )
