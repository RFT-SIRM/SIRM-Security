"""Signed-then-encrypted message composition for confidential, sender-authenticated data."""

from __future__ import annotations

import base64
import binascii
from typing import Any

from ._encoding import EncodingError, canonical_json_bytes, parse_canonical_json
from .kem import AuthenticationError, KEMPrivateKey, KEMPublicKey, SealedMessage
from .signatures import (
    DEFAULT_SIGNATURE_CONTEXT,
    SignatureEnvelope,
    SigningKey,
    VerificationKey,
)

SIGNED_ENVELOPE_CONTEXT = "sirm-security-signed-envelope-v1"
SIGNED_ENVELOPE_FORMAT = "sirm-security-signed-payload"
SIGNED_ENVELOPE_VERSION = 1
MAX_SIGNED_PAYLOAD_BYTES = 8 * 1024 * 1024
MAX_SIGNED_ENVELOPE_BYTES = 12 * 1024 * 1024


def _b64encode(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


def _b64decode_payload(value: Any) -> bytes:
    if not isinstance(value, str) or len(value) > (MAX_SIGNED_PAYLOAD_BYTES * 4 // 3 + 8):
        raise AuthenticationError("signed message authentication failed")
    try:
        decoded = base64.b64decode(value.encode("ascii"), validate=True)
    except (UnicodeEncodeError, binascii.Error, ValueError) as exc:
        raise AuthenticationError("signed message authentication failed") from exc
    if _b64encode(decoded) != value or len(decoded) > MAX_SIGNED_PAYLOAD_BYTES:
        raise AuthenticationError("signed message authentication failed")
    return decoded


def sign_and_seal(
    signing_key: SigningKey,
    recipient_key: KEMPublicKey,
    payload: bytes,
    *,
    associated_data: bytes = b"",
    context: str = SIGNED_ENVELOPE_CONTEXT,
) -> SealedMessage:
    """Sign the payload, then seal payload and detached signature to a KEM recipient."""
    if not isinstance(signing_key, SigningKey):
        raise TypeError("signing_key must be SigningKey")
    if not isinstance(recipient_key, KEMPublicKey):
        raise TypeError("recipient_key must be KEMPublicKey")
    if not isinstance(payload, bytes):
        raise TypeError("payload must be bytes")
    if len(payload) > MAX_SIGNED_PAYLOAD_BYTES:
        raise ValueError(f"payload exceeds the {MAX_SIGNED_PAYLOAD_BYTES}-byte limit")
    signature = signing_key.sign(payload, context=context)
    inner = {
        "format": SIGNED_ENVELOPE_FORMAT,
        "version": SIGNED_ENVELOPE_VERSION,
        "payload": _b64encode(payload),
        "signature": signature.to_dict(),
    }
    try:
        plaintext = canonical_json_bytes(inner, max_bytes=MAX_SIGNED_ENVELOPE_BYTES)
    except EncodingError as exc:
        raise ValueError("signed message exceeds the envelope size limit") from exc
    return recipient_key.seal(plaintext, associated_data=associated_data)


def open_and_verify(
    recipient_key: KEMPrivateKey,
    envelope: SealedMessage | bytes,
    verification_key: VerificationKey,
    *,
    associated_data: bytes = b"",
    context: str = SIGNED_ENVELOPE_CONTEXT,
) -> bytes:
    """Open a sealed message and release its payload only after sender verification.

    The caller must authenticate the supplied verification key through its own
    trust mechanism. This function does not establish a real-world identity.
    """
    if not isinstance(recipient_key, KEMPrivateKey):
        raise TypeError("recipient_key must be KEMPrivateKey")
    if not isinstance(verification_key, VerificationKey):
        raise TypeError("verification_key must be VerificationKey")
    plaintext = recipient_key.open(envelope, associated_data=associated_data)
    try:
        value = parse_canonical_json(
            plaintext,
            max_bytes=MAX_SIGNED_ENVELOPE_BYTES,
        )
    except EncodingError as exc:
        raise AuthenticationError("signed message authentication failed") from exc
    required = {"format", "version", "payload", "signature"}
    if (
        not isinstance(value, dict)
        or set(value) != required
        or value["format"] != SIGNED_ENVELOPE_FORMAT
        or type(value["version"]) is not int
        or value["version"] != SIGNED_ENVELOPE_VERSION
        or not isinstance(value["signature"], dict)
    ):
        raise AuthenticationError("signed message authentication failed")
    payload = _b64decode_payload(value["payload"])
    try:
        signature_bytes = canonical_json_bytes(
            value["signature"],
            max_bytes=16 * 1024,
        )
        signature = SignatureEnvelope.from_bytes(signature_bytes)
    except (EncodingError, ValueError, TypeError) as exc:
        raise AuthenticationError("signed message authentication failed") from exc
    if not verification_key.verify(payload, signature, context=context):
        raise AuthenticationError("signed message authentication failed")
    return payload
