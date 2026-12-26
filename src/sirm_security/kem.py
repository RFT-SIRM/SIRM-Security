"""ML-KEM-1024 encapsulation and authenticated payload envelopes."""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import os
import re
from dataclasses import dataclass, field

from cryptography.exceptions import InvalidTag, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.mlkem import (
    MLKEM1024PrivateKey,
    MLKEM1024PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from ._encoding import EncodingError, canonical_json_bytes, parse_canonical_json

KEM_ALGORITHM = "ML-KEM-1024"
ENVELOPE_ALGORITHM = "ML-KEM-1024+HKDF-SHA-256+AES-256-GCM"
ENVELOPE_VERSION = 1
MAX_PLAINTEXT_BYTES = 16 * 1024 * 1024
MAX_ASSOCIATED_DATA_BYTES = 64 * 1024
MAX_ENVELOPE_BYTES = 24 * 1024 * 1024
_PUBLIC_KEY_BYTES = 1568
_PRIVATE_SEED_BYTES = 64
_KEM_CIPHERTEXT_BYTES = 1568
_SHARED_SECRET_BYTES = 32
_SALT_BYTES = 32
_NONCE_BYTES = 12
_TAG_BYTES = 16
_KEY_ID_PATTERN = re.compile(r"[0-9a-f]{64}\Z")
_KDF_INFO = b"SIRM-Security/ML-KEM-1024/HKDF-SHA-256/v1\x00"
_ENVELOPE_DOMAIN = b"SIRM-Security\x00KEM-ENVELOPE\x00v1\x00"


class KEMError(ValueError):
    """A KEM key, ciphertext, or envelope is invalid."""


class AuthenticationError(KEMError):
    """An encrypted message failed recipient or authentication checks."""


def _require_bytes(value: bytes, name: str, *, max_bytes: int) -> bytes:
    if not isinstance(value, bytes):
        raise TypeError(f"{name} must be bytes")
    if len(value) > max_bytes:
        raise KEMError(f"{name} exceeds the {max_bytes}-byte limit")
    return value


def _b64encode(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


def _b64decode(value: str, *, expected_length: int, name: str) -> bytes:
    if not isinstance(value, str) or len(value) > MAX_ENVELOPE_BYTES:
        raise KEMError(f"{name} encoding is invalid")
    try:
        decoded = base64.b64decode(value.encode("ascii"), validate=True)
    except (UnicodeEncodeError, binascii.Error, ValueError) as exc:
        raise KEMError(f"{name} is not valid canonical base64") from exc
    if _b64encode(decoded) != value or len(decoded) != expected_length:
        raise KEMError(f"{name} has an invalid encoding or length")
    return decoded


def _key_id(public_key_bytes: bytes) -> str:
    return hashlib.sha256(public_key_bytes).hexdigest()


def derive_key(
    shared_secret: bytes,
    *,
    salt: bytes,
    info: bytes,
    length: int = 32,
) -> bytes:
    """Derive a purpose-specific key from a KEM shared secret using HKDF-SHA-256."""
    if not isinstance(shared_secret, bytes) or len(shared_secret) != _SHARED_SECRET_BYTES:
        raise KEMError("ML-KEM-1024 shared secret must be exactly 32 bytes")
    if not isinstance(salt, bytes) or len(salt) < 16 or len(salt) > 64:
        raise KEMError("HKDF salt must contain 16..64 bytes")
    if not isinstance(info, bytes) or not info or len(info) > 1024:
        raise KEMError("HKDF info must contain 1..1024 bytes")
    if isinstance(length, bool) or not isinstance(length, int) or not 16 <= length <= 64:
        raise KEMError("derived key length must be an integer from 16 to 64")
    return HKDF(
        algorithm=hashes.SHA256(),
        length=length,
        salt=salt,
        info=info,
    ).derive(shared_secret)


@dataclass(frozen=True, repr=False)
class KEMEncapsulation:
    """An encapsulated KEM secret with explicit, domain-separated key derivation."""

    ciphertext: bytes
    _shared_secret: bytes = field(repr=False)

    def derive_key(
        self,
        *,
        salt: bytes,
        info: bytes,
        length: int = 32,
    ) -> bytes:
        return derive_key(self._shared_secret, salt=salt, info=info, length=length)


@dataclass(frozen=True)
class SealedMessage:
    """Canonical recipient-bound encrypted message; plaintext and keys are external."""

    recipient_key_id: str
    kem_ciphertext: str
    salt: str
    nonce: str
    associated_data_sha256: str
    ciphertext: str
    algorithm: str = ENVELOPE_ALGORITHM
    version: int = ENVELOPE_VERSION

    def __post_init__(self) -> None:
        if type(self.version) is not int or self.version != ENVELOPE_VERSION:
            raise KEMError("unsupported envelope version")
        if self.algorithm != ENVELOPE_ALGORITHM:
            raise KEMError("unsupported envelope algorithm")
        if (
            not isinstance(self.recipient_key_id, str)
            or _KEY_ID_PATTERN.fullmatch(self.recipient_key_id) is None
        ):
            raise KEMError("recipient_key_id must be a lowercase SHA-256 digest")
        if (
            not isinstance(self.associated_data_sha256, str)
            or _KEY_ID_PATTERN.fullmatch(self.associated_data_sha256) is None
        ):
            raise KEMError("associated_data_sha256 must be a lowercase SHA-256 digest")
        _b64decode(
            self.kem_ciphertext,
            expected_length=_KEM_CIPHERTEXT_BYTES,
            name="KEM ciphertext",
        )
        _b64decode(self.salt, expected_length=_SALT_BYTES, name="salt")
        _b64decode(self.nonce, expected_length=_NONCE_BYTES, name="nonce")
        if not isinstance(self.ciphertext, str) or len(self.ciphertext) > MAX_ENVELOPE_BYTES:
            raise KEMError("encrypted payload encoding is invalid")
        try:
            decoded = base64.b64decode(self.ciphertext.encode("ascii"), validate=True)
        except (UnicodeEncodeError, binascii.Error, ValueError) as exc:
            raise KEMError("encrypted payload is not valid canonical base64") from exc
        if (
            _b64encode(decoded) != self.ciphertext
            or not _TAG_BYTES <= len(decoded) <= MAX_PLAINTEXT_BYTES + _TAG_BYTES
        ):
            raise KEMError("encrypted payload has an invalid encoding or length")

    def to_dict(self) -> dict[str, str | int]:
        return {
            "algorithm": self.algorithm,
            "associated_data_sha256": self.associated_data_sha256,
            "ciphertext": self.ciphertext,
            "kem_ciphertext": self.kem_ciphertext,
            "nonce": self.nonce,
            "recipient_key_id": self.recipient_key_id,
            "salt": self.salt,
            "version": self.version,
        }

    def to_bytes(self) -> bytes:
        return canonical_json_bytes(self.to_dict(), max_bytes=MAX_ENVELOPE_BYTES)

    @classmethod
    def from_bytes(cls, data: bytes) -> SealedMessage:
        try:
            value = parse_canonical_json(data, max_bytes=MAX_ENVELOPE_BYTES)
        except EncodingError as exc:
            raise KEMError(str(exc)) from exc
        required = {
            "algorithm",
            "associated_data_sha256",
            "ciphertext",
            "kem_ciphertext",
            "nonce",
            "recipient_key_id",
            "salt",
            "version",
        }
        if not isinstance(value, dict) or set(value) != required:
            raise KEMError("encrypted envelope has an unexpected structure")
        if type(value["version"]) is not int:
            raise KEMError("envelope version must be an integer")
        if any(
            not isinstance(value[field], str)
            for field in required - {"version"}
        ):
            raise KEMError("encrypted envelope text fields must be strings")
        return cls(
            algorithm=value["algorithm"],
            associated_data_sha256=value["associated_data_sha256"],
            ciphertext=value["ciphertext"],
            kem_ciphertext=value["kem_ciphertext"],
            nonce=value["nonce"],
            recipient_key_id=value["recipient_key_id"],
            salt=value["salt"],
            version=value["version"],
        )


def _envelope_aad(
    *,
    recipient_key_id: str,
    kem_ciphertext: bytes,
    salt: bytes,
    nonce: bytes,
    associated_data: bytes,
) -> bytes:
    header = {
        "algorithm": ENVELOPE_ALGORITHM,
        "associated_data_sha256": hashlib.sha256(associated_data).hexdigest(),
        "kem_ciphertext_sha256": hashlib.sha256(kem_ciphertext).hexdigest(),
        "nonce": _b64encode(nonce),
        "recipient_key_id": recipient_key_id,
        "salt": _b64encode(salt),
        "version": ENVELOPE_VERSION,
    }
    return _ENVELOPE_DOMAIN + canonical_json_bytes(header) + associated_data


class KEMPublicKey:
    """Public ML-KEM-1024 key used to encapsulate secrets and seal messages."""

    def __init__(self, key: MLKEM1024PublicKey) -> None:
        self._key = key
        self._public_bytes = key.public_bytes(
            serialization.Encoding.Raw,
            serialization.PublicFormat.Raw,
        )
        if len(self._public_bytes) != _PUBLIC_KEY_BYTES:
            raise KEMError("ML-KEM-1024 public key has an invalid length")
        self.key_id = _key_id(self._public_bytes)

    @classmethod
    def from_bytes(cls, data: bytes) -> KEMPublicKey:
        if not isinstance(data, bytes) or len(data) != _PUBLIC_KEY_BYTES:
            raise KEMError("ML-KEM-1024 public key must be exactly 1568 bytes")
        try:
            return cls(MLKEM1024PublicKey.from_public_bytes(data))
        except (ValueError, UnsupportedAlgorithm) as exc:
            raise KEMError("ML-KEM-1024 public key could not be loaded") from exc

    def public_bytes(self) -> bytes:
        return self._public_bytes

    def encapsulate(self) -> KEMEncapsulation:
        try:
            shared_secret, ciphertext = self._key.encapsulate()
        except (ValueError, UnsupportedAlgorithm) as exc:
            raise KEMError("ML-KEM-1024 encapsulation failed") from exc
        if len(shared_secret) != _SHARED_SECRET_BYTES or len(ciphertext) != _KEM_CIPHERTEXT_BYTES:
            raise KEMError("cryptographic backend returned invalid ML-KEM-1024 output")
        return KEMEncapsulation(ciphertext=ciphertext, _shared_secret=shared_secret)

    def seal(
        self,
        plaintext: bytes,
        *,
        associated_data: bytes = b"",
    ) -> SealedMessage:
        plaintext = _require_bytes(
            plaintext,
            "plaintext",
            max_bytes=MAX_PLAINTEXT_BYTES,
        )
        associated_data = _require_bytes(
            associated_data,
            "associated_data",
            max_bytes=MAX_ASSOCIATED_DATA_BYTES,
        )
        encapsulation = self.encapsulate()
        salt = os.urandom(_SALT_BYTES)
        nonce = os.urandom(_NONCE_BYTES)
        key = encapsulation.derive_key(
            salt=salt,
            info=_KDF_INFO + bytes.fromhex(self.key_id),
        )
        aad = _envelope_aad(
            recipient_key_id=self.key_id,
            kem_ciphertext=encapsulation.ciphertext,
            salt=salt,
            nonce=nonce,
            associated_data=associated_data,
        )
        ciphertext = AESGCM(key).encrypt(nonce, plaintext, aad)
        return SealedMessage(
            recipient_key_id=self.key_id,
            kem_ciphertext=_b64encode(encapsulation.ciphertext),
            salt=_b64encode(salt),
            nonce=_b64encode(nonce),
            associated_data_sha256=hashlib.sha256(associated_data).hexdigest(),
            ciphertext=_b64encode(ciphertext),
        )


class KEMPrivateKey:
    """In-memory ML-KEM-1024 private key for decapsulation and envelope opening."""

    def __init__(self, key: MLKEM1024PrivateKey) -> None:
        self._key = key
        self._public_key = KEMPublicKey(key.public_key())

    @classmethod
    def generate(cls) -> KEMPrivateKey:
        try:
            return cls(MLKEM1024PrivateKey.generate())
        except UnsupportedAlgorithm as exc:
            raise KEMError("ML-KEM-1024 is unavailable in the cryptographic backend") from exc

    @classmethod
    def from_seed_bytes(cls, seed: bytes) -> KEMPrivateKey:
        if not isinstance(seed, bytes) or len(seed) != _PRIVATE_SEED_BYTES:
            raise KEMError("ML-KEM-1024 private seed must be exactly 64 bytes")
        try:
            return cls(MLKEM1024PrivateKey.from_seed_bytes(seed))
        except (ValueError, UnsupportedAlgorithm) as exc:
            raise KEMError("ML-KEM-1024 private seed could not be loaded") from exc

    @property
    def public_key(self) -> KEMPublicKey:
        return self._public_key

    def export_seed_bytes(self) -> bytes:
        """Export the raw 64-byte private seed. Protect the returned bytes as a secret."""
        return self._key.private_bytes_raw()

    def decapsulate(self, ciphertext: bytes) -> bytes:
        if not isinstance(ciphertext, bytes) or len(ciphertext) != _KEM_CIPHERTEXT_BYTES:
            raise KEMError("ML-KEM-1024 ciphertext must be exactly 1568 bytes")
        try:
            shared_secret = self._key.decapsulate(ciphertext)
        except (ValueError, UnsupportedAlgorithm) as exc:
            raise KEMError("ML-KEM-1024 decapsulation failed") from exc
        if len(shared_secret) != _SHARED_SECRET_BYTES:
            raise KEMError("cryptographic backend returned an invalid shared secret")
        return shared_secret

    def open(
        self,
        envelope: SealedMessage | bytes,
        *,
        associated_data: bytes = b"",
    ) -> bytes:
        associated_data = _require_bytes(
            associated_data,
            "associated_data",
            max_bytes=MAX_ASSOCIATED_DATA_BYTES,
        )
        if isinstance(envelope, bytes):
            envelope = SealedMessage.from_bytes(envelope)
        if not isinstance(envelope, SealedMessage):
            raise TypeError("envelope must be SealedMessage or canonical bytes")
        if not hmac.compare_digest(envelope.recipient_key_id, self._public_key.key_id):
            raise AuthenticationError("encrypted message authentication failed")
        actual_aad_hash = hashlib.sha256(associated_data).hexdigest()
        if not hmac.compare_digest(envelope.associated_data_sha256, actual_aad_hash):
            raise AuthenticationError("encrypted message authentication failed")
        kem_ciphertext = _b64decode(
            envelope.kem_ciphertext,
            expected_length=_KEM_CIPHERTEXT_BYTES,
            name="KEM ciphertext",
        )
        salt = _b64decode(envelope.salt, expected_length=_SALT_BYTES, name="salt")
        nonce = _b64decode(envelope.nonce, expected_length=_NONCE_BYTES, name="nonce")
        ciphertext = base64.b64decode(envelope.ciphertext.encode("ascii"), validate=True)
        try:
            shared_secret = self.decapsulate(kem_ciphertext)
            key = derive_key(
                shared_secret,
                salt=salt,
                info=_KDF_INFO + bytes.fromhex(self._public_key.key_id),
            )
            aad = _envelope_aad(
                recipient_key_id=self._public_key.key_id,
                kem_ciphertext=kem_ciphertext,
                salt=salt,
                nonce=nonce,
                associated_data=associated_data,
            )
            return AESGCM(key).decrypt(nonce, ciphertext, aad)
        except (InvalidTag, KEMError, ValueError, UnsupportedAlgorithm) as exc:
            raise AuthenticationError("encrypted message authentication failed") from exc
