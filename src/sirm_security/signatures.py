"""ML-DSA-65 detached signatures with protocol and payload binding."""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import re
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.mldsa import (
    MLDSA65PrivateKey,
    MLDSA65PublicKey,
)

from ._encoding import EncodingError, canonical_json_bytes, parse_canonical_json

SIGNATURE_ALGORITHM = "ML-DSA-65"
SIGNATURE_VERSION = 1
DEFAULT_SIGNATURE_CONTEXT = "sirm-security-signature-v1"
MAX_SIGNATURE_CONTEXT_BYTES = 255
MAX_SIGNED_PAYLOAD_BYTES = 16 * 1024 * 1024
MAX_SIGNATURE_ENVELOPE_BYTES = 16 * 1024
_PUBLIC_KEY_BYTES = 1952
_PRIVATE_SEED_BYTES = 32
_SIGNATURE_BYTES = 3309
_KEY_ID_PATTERN = re.compile(r"[0-9a-f]{64}\Z")
_DOMAIN = b"SIRM-Security\x00ML-DSA-65\x00v1\x00"


class SignatureError(ValueError):
    """A signing key, signature envelope, or signing input is invalid."""


def _require_bytes(value: bytes, name: str, *, max_bytes: int) -> bytes:
    if not isinstance(value, bytes):
        raise TypeError(f"{name} must be bytes")
    if len(value) > max_bytes:
        raise SignatureError(f"{name} exceeds the {max_bytes}-byte limit")
    return value


def _context_bytes(context: str) -> bytes:
    if not isinstance(context, str):
        raise TypeError("signature context must be str")
    try:
        encoded = context.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise SignatureError("signature context is not valid UTF-8 text") from exc
    if not encoded or len(encoded) > MAX_SIGNATURE_CONTEXT_BYTES:
        raise SignatureError(
            f"signature context must contain 1..{MAX_SIGNATURE_CONTEXT_BYTES} UTF-8 bytes"
        )
    return encoded


def _signing_input(payload: bytes, context: bytes) -> bytes:
    return _DOMAIN + len(context).to_bytes(2, "big") + context + payload


def _key_id(public_key_bytes: bytes) -> str:
    return hashlib.sha256(public_key_bytes).hexdigest()


def _encode_signature(signature: bytes) -> str:
    return base64.b64encode(signature).decode("ascii")


def _decode_signature(value: str) -> bytes:
    if not isinstance(value, str) or len(value) > 8192:
        raise SignatureError("signature encoding is invalid")
    try:
        decoded = base64.b64decode(value.encode("ascii"), validate=True)
    except (UnicodeEncodeError, binascii.Error, ValueError) as exc:
        raise SignatureError("signature is not valid canonical base64") from exc
    if _encode_signature(decoded) != value or len(decoded) != _SIGNATURE_BYTES:
        raise SignatureError("signature has an invalid encoding or length")
    return decoded


@dataclass(frozen=True)
class SignatureEnvelope:
    """Versioned detached signature metadata; the signed payload remains external."""

    algorithm: str
    key_id: str
    context: str
    payload_sha256: str
    signature: str
    version: int = SIGNATURE_VERSION

    def __post_init__(self) -> None:
        if type(self.version) is not int or self.version != SIGNATURE_VERSION:
            raise SignatureError("unsupported signature-envelope version")
        if self.algorithm != SIGNATURE_ALGORITHM:
            raise SignatureError("unsupported signature algorithm")
        if not isinstance(self.key_id, str) or _KEY_ID_PATTERN.fullmatch(self.key_id) is None:
            raise SignatureError("key_id must be a lowercase SHA-256 digest")
        _context_bytes(self.context)
        if (
            not isinstance(self.payload_sha256, str)
            or _KEY_ID_PATTERN.fullmatch(self.payload_sha256) is None
        ):
            raise SignatureError("payload_sha256 must be a lowercase SHA-256 digest")
        _decode_signature(self.signature)

    def to_dict(self) -> dict[str, str | int]:
        return {
            "algorithm": self.algorithm,
            "context": self.context,
            "key_id": self.key_id,
            "payload_sha256": self.payload_sha256,
            "signature": self.signature,
            "version": self.version,
        }

    def to_bytes(self) -> bytes:
        return canonical_json_bytes(
            self.to_dict(),
            max_bytes=MAX_SIGNATURE_ENVELOPE_BYTES,
        )

    @classmethod
    def from_bytes(cls, data: bytes) -> SignatureEnvelope:
        try:
            value = parse_canonical_json(data, max_bytes=MAX_SIGNATURE_ENVELOPE_BYTES)
        except EncodingError as exc:
            raise SignatureError(str(exc)) from exc
        required = {
            "algorithm",
            "context",
            "key_id",
            "payload_sha256",
            "signature",
            "version",
        }
        if not isinstance(value, dict) or set(value) != required:
            raise SignatureError("signature envelope has an unexpected structure")
        if type(value["version"]) is not int:
            raise SignatureError("signature envelope version must be an integer")
        if any(
            not isinstance(value[field], str)
            for field in required - {"version"}
        ):
            raise SignatureError("signature envelope text fields must be strings")
        return cls(
            algorithm=value["algorithm"],
            context=value["context"],
            key_id=value["key_id"],
            payload_sha256=value["payload_sha256"],
            signature=value["signature"],
            version=value["version"],
        )


class VerificationKey:
    """Public ML-DSA-65 key used to verify detached signatures."""

    def __init__(self, key: MLDSA65PublicKey) -> None:
        self._key = key
        self._public_bytes = key.public_bytes(
            serialization.Encoding.Raw,
            serialization.PublicFormat.Raw,
        )
        if len(self._public_bytes) != _PUBLIC_KEY_BYTES:
            raise SignatureError("ML-DSA-65 public key has an invalid length")
        self.key_id = _key_id(self._public_bytes)

    @classmethod
    def from_bytes(cls, data: bytes) -> VerificationKey:
        if not isinstance(data, bytes) or len(data) != _PUBLIC_KEY_BYTES:
            raise SignatureError("ML-DSA-65 public key must be exactly 1952 bytes")
        try:
            return cls(MLDSA65PublicKey.from_public_bytes(data))
        except (ValueError, UnsupportedAlgorithm) as exc:
            raise SignatureError("ML-DSA-65 public key could not be loaded") from exc

    def public_bytes(self) -> bytes:
        return self._public_bytes

    def verify(
        self,
        payload: bytes,
        envelope: SignatureEnvelope | bytes,
        *,
        context: str = DEFAULT_SIGNATURE_CONTEXT,
    ) -> bool:
        payload = _require_bytes(
            payload,
            "payload",
            max_bytes=MAX_SIGNED_PAYLOAD_BYTES,
        )
        context_bytes = _context_bytes(context)
        if isinstance(envelope, bytes):
            envelope = SignatureEnvelope.from_bytes(envelope)
        if not isinstance(envelope, SignatureEnvelope):
            raise TypeError("envelope must be SignatureEnvelope or canonical bytes")
        if envelope.context != context:
            return False
        if not hmac.compare_digest(envelope.key_id, self.key_id):
            return False
        digest = hashlib.sha256(payload).hexdigest()
        if not hmac.compare_digest(envelope.payload_sha256, digest):
            return False
        signature = _decode_signature(envelope.signature)
        try:
            self._key.verify(
                signature,
                _signing_input(payload, context_bytes),
                context_bytes,
            )
        except (InvalidSignature, ValueError):
            return False
        return True


class SigningKey:
    """In-memory ML-DSA-65 private key.

    The object does not persist private material. Exported seed bytes are private-key
    material and must be protected as carefully as the key itself.
    """

    def __init__(self, key: MLDSA65PrivateKey) -> None:
        self._key = key
        self._public_key = VerificationKey(key.public_key())

    @classmethod
    def generate(cls) -> SigningKey:
        try:
            return cls(MLDSA65PrivateKey.generate())
        except UnsupportedAlgorithm as exc:
            raise SignatureError("ML-DSA-65 is unavailable in the cryptographic backend") from exc

    @classmethod
    def from_seed_bytes(cls, seed: bytes) -> SigningKey:
        if not isinstance(seed, bytes) or len(seed) != _PRIVATE_SEED_BYTES:
            raise SignatureError("ML-DSA-65 private seed must be exactly 32 bytes")
        try:
            return cls(MLDSA65PrivateKey.from_seed_bytes(seed))
        except (ValueError, UnsupportedAlgorithm) as exc:
            raise SignatureError("ML-DSA-65 private seed could not be loaded") from exc

    @property
    def public_key(self) -> VerificationKey:
        return self._public_key

    def export_seed_bytes(self) -> bytes:
        """Export the raw 32-byte private seed. Protect the returned bytes as a secret."""
        return self._key.private_bytes_raw()

    def sign(
        self,
        payload: bytes,
        *,
        context: str = DEFAULT_SIGNATURE_CONTEXT,
    ) -> SignatureEnvelope:
        payload = _require_bytes(
            payload,
            "payload",
            max_bytes=MAX_SIGNED_PAYLOAD_BYTES,
        )
        context_bytes = _context_bytes(context)
        try:
            signature = self._key.sign(
                _signing_input(payload, context_bytes),
                context_bytes,
            )
        except (ValueError, UnsupportedAlgorithm) as exc:
            raise SignatureError("ML-DSA-65 signing failed") from exc
        if len(signature) != _SIGNATURE_BYTES:
            raise SignatureError("cryptographic backend returned an invalid signature length")
        return SignatureEnvelope(
            algorithm=SIGNATURE_ALGORITHM,
            key_id=self._public_key.key_id,
            context=context,
            payload_sha256=hashlib.sha256(payload).hexdigest(),
            signature=_encode_signature(signature),
        )
