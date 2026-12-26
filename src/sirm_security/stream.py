"""Bounded-memory, signed and recipient-encrypted SIRM stream containers.

This ordered container is intended for large files and archival streams. It is
not a live-media transport, a packet protocol, or a replacement for SFrame,
SRTP, TLS, or MLS.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import struct
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from ._encoding import canonical_json_bytes
from .kem import (
    MAX_ASSOCIATED_DATA_BYTES,
    KEMError,
    KEMPrivateKey,
    KEMPublicKey,
    derive_key,
)
from .signatures import (
    MAX_SIGNATURE_ENVELOPE_BYTES,
    SignatureEnvelope,
    SignatureError,
    SigningKey,
    VerificationKey,
)

STREAM_VERSION = 1
STREAM_MANIFEST_FORMAT = "sirm-security-stream-manifest"
STREAM_INIT_CONTEXT = "sirm-security-stream-init-v1"
STREAM_MANIFEST_CONTEXT = "sirm-security-stream-manifest-v1"

MIN_CHUNK_SIZE = 4 * 1024
DEFAULT_CHUNK_SIZE = 256 * 1024
MAX_CHUNK_SIZE = 1024 * 1024
MAX_STREAM_BYTES = 1 << 35  # 32 GiB per KEM-derived AES-GCM key.
MAX_STREAM_RECORDS = 1 << 23
MAX_TRAILER_BYTES = 16 * 1024

_MAGIC = b"SIRMSTRM"
_FLAGS = 0
_DATA_RECORD = 1
_FINAL_RECORD = 255
_TAG_BYTES = 16
_KEM_CIPHERTEXT_BYTES = 1568
_STREAM_KDF_INFO = b"SIRM-Security/STREAM/ML-KEM-1024/HKDF-SHA-256/v1\x00"
_RECORD_DOMAIN = b"SIRM-Security\x00STREAM-RECORD\x00v1\x00"
_FIXED_HEADER = struct.Struct(f"!8sBBI32s32s4s16s32s{_KEM_CIPHERTEXT_BYTES}s")
_SIGNATURE_LENGTH = struct.Struct("!H")
_RECORD_HEADER = struct.Struct("!BQI")
_FINAL_META = struct.Struct("!QQ32sH")


class StreamError(ValueError):
    """Base class for stream container errors."""


class StreamFormatError(StreamError):
    """The input is truncated or violates the stream container format."""


class StreamAuthenticationError(StreamError):
    """The recipient, associated data, sender signature, or AEAD tag is invalid."""


@dataclass(frozen=True)
class StreamSummary:
    """Authenticated final metadata returned only after the complete stream verifies."""

    stream_id: str
    recipient_key_id: str
    sender_key_id: str
    chunk_size: int
    chunk_count: int
    plaintext_bytes: int
    plaintext_sha256: str


def _validate_associated_data(value: bytes) -> bytes:
    if not isinstance(value, bytes):
        raise TypeError("associated_data must be bytes")
    if len(value) > MAX_ASSOCIATED_DATA_BYTES:
        raise StreamError(
            f"associated_data exceeds the {MAX_ASSOCIATED_DATA_BYTES}-byte limit"
        )
    return value


def _validate_chunk_size(value: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError("chunk_size must be an integer")
    if not MIN_CHUNK_SIZE <= value <= MAX_CHUNK_SIZE:
        raise StreamError(
            f"chunk_size must be between {MIN_CHUNK_SIZE} and {MAX_CHUNK_SIZE} bytes"
        )
    return value


def _read_exact(source: BinaryIO, length: int) -> bytes:
    parts = bytearray()
    while len(parts) < length:
        part = source.read(length - len(parts))
        if part is None:
            raise OSError("source.read() returned None")
        if not isinstance(part, bytes):
            raise TypeError("source.read() must return bytes")
        if len(part) > length - len(parts):
            raise OSError("source.read() returned more bytes than requested")
        if not part:
            raise StreamFormatError("stream ended before the authenticated final record")
        parts.extend(part)
    return bytes(parts)


def _read_chunk(source: BinaryIO, length: int) -> bytes:
    """Read up to length bytes, correctly handling short reads from blocking streams."""
    parts = bytearray()
    while len(parts) < length:
        part = source.read(length - len(parts))
        if part is None:
            raise OSError("source.read() returned None")
        if not isinstance(part, bytes):
            raise TypeError("source.read() must return bytes")
        if len(part) > length - len(parts):
            raise OSError("source.read() returned more bytes than requested")
        if not part:
            break
        parts.extend(part)
    return bytes(parts)


def _write_all(destination: BinaryIO, data: bytes) -> None:
    view = memoryview(data)
    offset = 0
    while offset < len(view):
        written = destination.write(view[offset:])
        if written is None:
            raise OSError("destination.write() returned None")
        if isinstance(written, bool) or not isinstance(written, int):
            raise OSError("destination.write() returned an invalid byte count")
        if written <= 0 or written > len(view) - offset:
            raise OSError("destination.write() made no progress or returned an invalid count")
        offset += written


def _nonce(prefix: bytes, sequence: int) -> bytes:
    return prefix + sequence.to_bytes(8, "big")


def _record_aad(header_digest: bytes, record_header: bytes) -> bytes:
    return _RECORD_DOMAIN + header_digest + record_header


def _manifest_bytes(
    *,
    stream_id: bytes,
    recipient_key_id: str,
    sender_key_id: str,
    associated_data_sha256: bytes,
    chunk_size: int,
    chunk_count: int,
    plaintext_bytes: int,
    plaintext_sha256: bytes,
) -> bytes:
    manifest = {
        "format": STREAM_MANIFEST_FORMAT,
        "version": STREAM_VERSION,
        "stream_id": stream_id.hex(),
        "recipient_key_id": recipient_key_id,
        "sender_key_id": sender_key_id,
        "associated_data_sha256": associated_data_sha256.hex(),
        "chunk_size": chunk_size,
        "chunk_count": chunk_count,
        "plaintext_bytes": plaintext_bytes,
        "plaintext_sha256": plaintext_sha256.hex(),
    }
    return canonical_json_bytes(manifest, max_bytes=4096)


def encrypt_stream(
    source: BinaryIO,
    destination: BinaryIO,
    recipient_key: KEMPublicKey,
    signing_key: SigningKey,
    *,
    associated_data: bytes = b"",
    chunk_size: int = DEFAULT_CHUNK_SIZE,
) -> StreamSummary:
    """Encrypt and sign a large blocking binary stream with bounded memory.

    A fresh ML-KEM encapsulation derives one AES-256-GCM key for this container.
    Each record uses a unique nonce formed from a random 32-bit prefix and a
    monotonically increasing 64-bit sequence number. A signed session header
    authenticates the sender before payload processing; a signed final manifest
    authenticates the completed stream digest and record counters.

    The caller must supply a trusted recipient public key and signing key.
    The matching sender verification key is required by decrypt_stream().
    """
    if not hasattr(source, "read"):
        raise TypeError("source must be a binary readable stream")
    if not hasattr(destination, "write"):
        raise TypeError("destination must be a binary writable stream")
    if not isinstance(recipient_key, KEMPublicKey):
        raise TypeError("recipient_key must be KEMPublicKey")
    if not isinstance(signing_key, SigningKey):
        raise TypeError("signing_key must be SigningKey")

    associated_data = _validate_associated_data(associated_data)
    chunk_size = _validate_chunk_size(chunk_size)
    associated_data_digest = hashlib.sha256(associated_data).digest()
    stream_id = os.urandom(16)
    salt = os.urandom(32)
    nonce_prefix = os.urandom(4)
    recipient_id = bytes.fromhex(recipient_key.key_id)

    encapsulation = recipient_key.encapsulate()
    kem_digest = hashlib.sha256(encapsulation.ciphertext).digest()
    fixed_header = _FIXED_HEADER.pack(
        _MAGIC,
        STREAM_VERSION,
        _FLAGS,
        chunk_size,
        recipient_id,
        salt,
        nonce_prefix,
        stream_id,
        associated_data_digest,
        encapsulation.ciphertext,
    )
    init_signature = signing_key.sign(fixed_header, context=STREAM_INIT_CONTEXT)
    init_signature_bytes = init_signature.to_bytes()
    if not 1 <= len(init_signature_bytes) <= MAX_SIGNATURE_ENVELOPE_BYTES:
        raise StreamError("session signature has an invalid encoded length")
    signature_length = _SIGNATURE_LENGTH.pack(len(init_signature_bytes))
    header = fixed_header + signature_length + init_signature_bytes
    header_digest = hashlib.sha256(header).digest()

    key_info = _STREAM_KDF_INFO + recipient_id + stream_id + kem_digest
    encryption_key = encapsulation.derive_key(salt=salt, info=key_info)
    aead = AESGCM(encryption_key)

    _write_all(destination, header)

    plaintext_digest = hashlib.sha256()
    total_bytes = 0
    chunk_count = 0

    while True:
        chunk = _read_chunk(source, chunk_size)
        if not chunk:
            break
        if chunk_count >= MAX_STREAM_RECORDS:
            raise StreamError("stream exceeds the maximum number of authenticated records")
        if total_bytes + len(chunk) > MAX_STREAM_BYTES:
            raise StreamError("stream exceeds the 32-GiB per-key limit")

        record_header = _RECORD_HEADER.pack(_DATA_RECORD, chunk_count, len(chunk))
        ciphertext = aead.encrypt(
            _nonce(nonce_prefix, chunk_count),
            chunk,
            _record_aad(header_digest, record_header),
        )
        _write_all(destination, record_header)
        _write_all(destination, ciphertext)
        plaintext_digest.update(chunk)
        total_bytes += len(chunk)
        chunk_count += 1

    final_digest = plaintext_digest.digest()
    manifest = _manifest_bytes(
        stream_id=stream_id,
        recipient_key_id=recipient_key.key_id,
        sender_key_id=signing_key.public_key.key_id,
        associated_data_sha256=associated_data_digest,
        chunk_size=chunk_size,
        chunk_count=chunk_count,
        plaintext_bytes=total_bytes,
        plaintext_sha256=final_digest,
    )
    final_signature = signing_key.sign(manifest, context=STREAM_MANIFEST_CONTEXT)
    final_signature_bytes = final_signature.to_bytes()
    trailer = _FINAL_META.pack(
        chunk_count,
        total_bytes,
        final_digest,
        len(final_signature_bytes),
    ) + final_signature_bytes
    if len(trailer) > MAX_TRAILER_BYTES:
        raise StreamError("final manifest exceeds the trailer size limit")

    final_header = _RECORD_HEADER.pack(_FINAL_RECORD, chunk_count, len(trailer))
    final_ciphertext = aead.encrypt(
        _nonce(nonce_prefix, chunk_count),
        trailer,
        _record_aad(header_digest, final_header),
    )
    _write_all(destination, final_header)
    _write_all(destination, final_ciphertext)

    return StreamSummary(
        stream_id=stream_id.hex(),
        recipient_key_id=recipient_key.key_id,
        sender_key_id=signing_key.public_key.key_id,
        chunk_size=chunk_size,
        chunk_count=chunk_count,
        plaintext_bytes=total_bytes,
        plaintext_sha256=final_digest.hex(),
    )


def decrypt_stream(
    source: BinaryIO,
    destination: BinaryIO,
    recipient_key: KEMPrivateKey,
    verification_key: VerificationKey,
    *,
    associated_data: bytes = b"",
) -> StreamSummary:
    """Decrypt a complete stream and verify its sender-signed final manifest.

    Plaintext records are written only after their individual AEAD tags verify.
    The output must remain quarantined (for example, in a temporary file) until
    this function returns successfully, because truncation or a bad final
    signature is detected only at the end of the stream.
    """
    if not hasattr(source, "read"):
        raise TypeError("source must be a binary readable stream")
    if not hasattr(destination, "write"):
        raise TypeError("destination must be a binary writable stream")
    if not isinstance(recipient_key, KEMPrivateKey):
        raise TypeError("recipient_key must be KEMPrivateKey")
    if not isinstance(verification_key, VerificationKey):
        raise TypeError("verification_key must be VerificationKey")
    associated_data = _validate_associated_data(associated_data)

    fixed_header = _read_exact(source, _FIXED_HEADER.size)
    (
        magic,
        version,
        flags,
        chunk_size,
        recipient_id,
        salt,
        nonce_prefix,
        stream_id,
        associated_data_digest,
        kem_ciphertext,
    ) = _FIXED_HEADER.unpack(fixed_header)

    if magic != _MAGIC or version != STREAM_VERSION or flags != _FLAGS:
        raise StreamFormatError("unsupported stream container header")
    try:
        _validate_chunk_size(chunk_size)
    except StreamError as exc:
        raise StreamFormatError("stream chunk size is outside the permitted range") from exc
    if not hmac.compare_digest(recipient_id.hex(), recipient_key.public_key.key_id):
        raise StreamAuthenticationError("stream authentication failed")
    actual_aad_digest = hashlib.sha256(associated_data).digest()
    if not hmac.compare_digest(associated_data_digest, actual_aad_digest):
        raise StreamAuthenticationError("stream authentication failed")

    encoded_signature_length = _read_exact(source, _SIGNATURE_LENGTH.size)
    signature_length = _SIGNATURE_LENGTH.unpack(encoded_signature_length)[0]
    if not 1 <= signature_length <= MAX_SIGNATURE_ENVELOPE_BYTES:
        raise StreamFormatError("session signature length is invalid")
    init_signature_bytes = _read_exact(source, signature_length)
    try:
        init_signature = SignatureEnvelope.from_bytes(init_signature_bytes)
    except (SignatureError, TypeError) as exc:
        raise StreamAuthenticationError("stream authentication failed") from exc
    if not verification_key.verify(
        fixed_header,
        init_signature,
        context=STREAM_INIT_CONTEXT,
    ):
        raise StreamAuthenticationError("stream authentication failed")

    header = fixed_header + encoded_signature_length + init_signature_bytes
    header_digest = hashlib.sha256(header).digest()
    kem_digest = hashlib.sha256(kem_ciphertext).digest()
    key_info = _STREAM_KDF_INFO + recipient_id + stream_id + kem_digest
    try:
        shared_secret = recipient_key.decapsulate(kem_ciphertext)
        encryption_key = derive_key(
            shared_secret,
            salt=salt,
            info=key_info,
        )
    except KEMError as exc:
        raise StreamAuthenticationError("stream authentication failed") from exc
    aead = AESGCM(encryption_key)

    plaintext_digest = hashlib.sha256()
    total_bytes = 0
    expected_sequence = 0
    sender_key_id = init_signature.key_id

    while True:
        record_header = _read_exact(source, _RECORD_HEADER.size)
        record_type, sequence, plaintext_length = _RECORD_HEADER.unpack(record_header)
        if sequence != expected_sequence:
            raise StreamFormatError("stream record sequence is not strictly increasing")

        if record_type == _DATA_RECORD:
            if not 1 <= plaintext_length <= chunk_size:
                raise StreamFormatError("data record length is outside the permitted range")
            if expected_sequence >= MAX_STREAM_RECORDS:
                raise StreamFormatError("stream exceeds the maximum record count")
            if total_bytes + plaintext_length > MAX_STREAM_BYTES:
                raise StreamFormatError("stream exceeds the 32-GiB per-key limit")
            ciphertext = _read_exact(source, plaintext_length + _TAG_BYTES)
            try:
                plaintext = aead.decrypt(
                    _nonce(nonce_prefix, sequence),
                    ciphertext,
                    _record_aad(header_digest, record_header),
                )
            except InvalidTag as exc:
                raise StreamAuthenticationError("stream authentication failed") from exc
            if len(plaintext) != plaintext_length:
                raise StreamAuthenticationError("stream authentication failed")
            _write_all(destination, plaintext)
            plaintext_digest.update(plaintext)
            total_bytes += len(plaintext)
            expected_sequence += 1
            continue

        if record_type != _FINAL_RECORD:
            raise StreamFormatError("unknown stream record type")
        if plaintext_length > MAX_TRAILER_BYTES or plaintext_length < _FINAL_META.size:
            raise StreamFormatError("final manifest length is outside the permitted range")
        final_ciphertext = _read_exact(source, plaintext_length + _TAG_BYTES)
        try:
            trailer = aead.decrypt(
                _nonce(nonce_prefix, sequence),
                final_ciphertext,
                _record_aad(header_digest, record_header),
            )
        except InvalidTag as exc:
            raise StreamAuthenticationError("stream authentication failed") from exc
        if len(trailer) != plaintext_length:
            raise StreamAuthenticationError("stream authentication failed")

        chunk_count, declared_total, declared_digest, final_signature_length = (
            _FINAL_META.unpack(trailer[: _FINAL_META.size])
        )
        if (
            not 1 <= final_signature_length <= MAX_SIGNATURE_ENVELOPE_BYTES
            or len(trailer) != _FINAL_META.size + final_signature_length
        ):
            raise StreamFormatError("final signature length is invalid")
        if chunk_count != expected_sequence or declared_total != total_bytes:
            raise StreamAuthenticationError("stream authentication failed")
        actual_digest = plaintext_digest.digest()
        if not hmac.compare_digest(declared_digest, actual_digest):
            raise StreamAuthenticationError("stream authentication failed")

        try:
            final_signature = SignatureEnvelope.from_bytes(trailer[_FINAL_META.size :])
        except (SignatureError, TypeError) as exc:
            raise StreamAuthenticationError("stream authentication failed") from exc
        manifest = _manifest_bytes(
            stream_id=stream_id,
            recipient_key_id=recipient_key.public_key.key_id,
            sender_key_id=sender_key_id,
            associated_data_sha256=associated_data_digest,
            chunk_size=chunk_size,
            chunk_count=chunk_count,
            plaintext_bytes=declared_total,
            plaintext_sha256=declared_digest,
        )
        if final_signature.key_id != sender_key_id or not verification_key.verify(
            manifest,
            final_signature,
            context=STREAM_MANIFEST_CONTEXT,
        ):
            raise StreamAuthenticationError("stream authentication failed")

        trailing = source.read(1)
        if trailing is None:
            raise OSError("source.read() returned None")
        if not isinstance(trailing, bytes):
            raise TypeError("source.read() must return bytes")
        if trailing:
            raise StreamFormatError("unexpected bytes follow the authenticated final record")

        return StreamSummary(
            stream_id=stream_id.hex(),
            recipient_key_id=recipient_key.public_key.key_id,
            sender_key_id=sender_key_id,
            chunk_size=chunk_size,
            chunk_count=chunk_count,
            plaintext_bytes=total_bytes,
            plaintext_sha256=actual_digest.hex(),
        )


def _prepare_file_paths(
    source_path: str | os.PathLike[str],
    destination_path: str | os.PathLike[str],
    *,
    overwrite: bool,
) -> tuple[Path, Path]:
    """Resolve file paths and reject same-file input/output aliases."""
    if type(overwrite) is not bool:
        raise TypeError("overwrite must be bool")
    try:
        source = Path(source_path).resolve(strict=True)
        destination_input = Path(destination_path)
        if not destination_input.name:
            raise StreamError("destination_path must name a file")
        parent = destination_input.parent.resolve(strict=True)
    except (OSError, TypeError, ValueError) as exc:
        raise StreamError("source or destination path is invalid") from exc
    if not source.is_file():
        raise StreamError("source_path must refer to a regular file")
    if not parent.is_dir():
        raise StreamError("destination parent must be an existing directory")
    destination = parent / destination_input.name
    if destination.is_dir():
        raise StreamError("destination_path must name a file, not a directory")
    try:
        if os.path.samefile(source, destination):
            raise StreamError("source and destination must not refer to the same file")
    except FileNotFoundError:
        pass
    if not overwrite and os.path.lexists(destination):
        raise FileExistsError(f"destination already exists: {destination}")
    return source, destination


def _atomic_file_transform(
    source: Path,
    destination: Path,
    transform: Callable[[BinaryIO, BinaryIO], StreamSummary],
    *,
    overwrite: bool,
) -> StreamSummary:
    """Write to a same-directory 0600 temporary file and publish atomically."""
    import tempfile
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{destination.name}.",
        suffix=".partial",
        dir=destination.parent,
    )
    temporary_path = temporary_name
    try:
        with os.fdopen(descriptor, "wb") as output:
            with source.open("rb") as input_stream:
                summary = transform(input_stream, output)
            output.flush()
            os.fsync(output.fileno())

        if overwrite:
            os.replace(temporary_path, destination)
        else:
            # A same-directory hard link provides an atomic no-clobber publish.
            # If the destination already exists, os.link raises FileExistsError.
            os.link(temporary_path, destination)
            os.unlink(temporary_path)
        return summary
    finally:
        try:
            os.unlink(temporary_path)
        except FileNotFoundError:
            pass


def encrypt_file(
    source_path: str | os.PathLike[str],
    destination_path: str | os.PathLike[str],
    recipient_key: KEMPublicKey,
    signing_key: SigningKey,
    *,
    associated_data: bytes = b"",
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    overwrite: bool = False,
) -> StreamSummary:
    """Encrypt a file to a temporary sibling and atomically publish the container.

    The destination is not created or replaced unless encryption and all writes
    complete successfully. Existing destinations are preserved by default.
    The source file must not be modified while it is being encrypted. The
    destination filesystem must support same-directory hard links when
    overwrite=False.
    """
    source, destination = _prepare_file_paths(
        source_path,
        destination_path,
        overwrite=overwrite,
    )
    if source.stat().st_size > MAX_STREAM_BYTES:
        raise StreamError("source file exceeds the 32-GiB per-key limit")

    def transform(input_stream: BinaryIO, output_stream: BinaryIO) -> StreamSummary:
        return encrypt_stream(
            input_stream,
            output_stream,
            recipient_key,
            signing_key,
            associated_data=associated_data,
            chunk_size=chunk_size,
        )

    return _atomic_file_transform(
        source,
        destination,
        transform,
        overwrite=overwrite,
    )


def decrypt_file(
    source_path: str | os.PathLike[str],
    destination_path: str | os.PathLike[str],
    recipient_key: KEMPrivateKey,
    verification_key: VerificationKey,
    *,
    associated_data: bytes = b"",
    overwrite: bool = False,
) -> StreamSummary:
    """Verify and decrypt a container before atomically publishing plaintext.

    The complete plaintext is written to a private temporary file in the
    destination directory (mode 0600 on POSIX). The final path is published only
    after all record tags, the final whole-stream digest, the sender signature,
    and EOF verify. Existing destinations are preserved unless overwrite=True
    is explicit. The destination filesystem must support same-directory hard
    links when overwrite=False.
    """
    def transform(input_stream: BinaryIO, output_stream: BinaryIO) -> StreamSummary:
        return decrypt_stream(
            input_stream,
            output_stream,
            recipient_key,
            verification_key,
            associated_data=associated_data,
        )

    source, destination = _prepare_file_paths(
        source_path,
        destination_path,
        overwrite=overwrite,
    )
    return _atomic_file_transform(
        source,
        destination,
        transform,
        overwrite=overwrite,
    )
