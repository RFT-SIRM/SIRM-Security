from __future__ import annotations

import io
import struct

import pytest

from sirm_security import (
    KEMPrivateKey,
    SigningKey,
    StreamAuthenticationError,
    StreamError,
    StreamFormatError,
    decrypt_stream,
    encrypt_stream,
)
from sirm_security.stream import _FIXED_HEADER, _RECORD_HEADER


class ShortReader:
    def __init__(self, data: bytes, maximum: int = 19) -> None:
        self._source = io.BytesIO(data)
        self.maximum = maximum

    def read(self, length: int = -1) -> bytes:
        if length < 0:
            raise AssertionError("stream implementation must not read the entire source")
        return self._source.read(min(length, self.maximum))


class ShortWriter:
    def __init__(self, maximum: int = 23) -> None:
        self._output = io.BytesIO()
        self.maximum = maximum

    def write(self, value: bytes) -> int:
        return self._output.write(bytes(value[: self.maximum]))

    def getvalue(self) -> bytes:
        return self._output.getvalue()


def _round_trip(data: bytes, *, chunk_size: int = 4096, aad: bytes = b""):
    recipient = KEMPrivateKey.generate()
    sender = SigningKey.generate()
    encrypted = io.BytesIO()
    summary_out = encrypt_stream(
        io.BytesIO(data),
        encrypted,
        recipient.public_key,
        sender,
        associated_data=aad,
        chunk_size=chunk_size,
    )
    decrypted = io.BytesIO()
    summary_in = decrypt_stream(
        io.BytesIO(encrypted.getvalue()),
        decrypted,
        recipient,
        sender.public_key,
        associated_data=aad,
    )
    assert decrypted.getvalue() == data
    assert summary_in == summary_out
    return encrypted.getvalue(), recipient, sender, summary_out


def test_stream_round_trip_small_payload_and_signed_manifest() -> None:
    data = (b"SIRM-Security stream payload\x00" * 1000) + b"end"
    _, _, _, summary = _round_trip(data, chunk_size=4096)

    assert summary.chunk_count == 8
    assert summary.plaintext_bytes == len(data)
    assert summary.plaintext_sha256


def test_stream_round_trip_empty_payload() -> None:
    _, _, _, summary = _round_trip(b"", chunk_size=4096)

    assert summary.chunk_count == 0
    assert summary.plaintext_bytes == 0


def test_stream_handles_short_reads_and_partial_writes() -> None:
    recipient = KEMPrivateKey.generate()
    sender = SigningKey.generate()
    data = b"partial-io" * 1200
    destination = ShortWriter(maximum=11)
    encrypt_stream(
        ShortReader(data, maximum=7),
        destination,
        recipient.public_key,
        sender,
        chunk_size=4096,
    )

    output = ShortWriter(maximum=5)
    decrypt_stream(
        ShortReader(destination.getvalue(), maximum=13),
        output,
        recipient,
        sender.public_key,
    )
    assert output.getvalue() == data


def test_stream_rejects_wrong_recipient_associated_data_and_sender() -> None:
    encrypted, recipient, sender, _ = _round_trip(b"secret stream", chunk_size=4096)
    wrong_recipient = KEMPrivateKey.generate()
    wrong_sender = SigningKey.generate()

    with pytest.raises(StreamAuthenticationError):
        decrypt_stream(
            io.BytesIO(encrypted), io.BytesIO(), wrong_recipient, sender.public_key
        )
    with pytest.raises(StreamAuthenticationError):
        decrypt_stream(
            io.BytesIO(encrypted),
            io.BytesIO(),
            recipient,
            sender.public_key,
            associated_data=b"wrong tenant",
        )
    with pytest.raises(StreamAuthenticationError):
        decrypt_stream(
            io.BytesIO(encrypted), io.BytesIO(), recipient, wrong_sender.public_key
        )


def test_stream_rejects_tampered_session_header_signature() -> None:
    encrypted, recipient, sender, _ = _round_trip(b"header authenticity", chunk_size=4096)
    tampered = bytearray(encrypted)
    sig_len = struct.unpack("!H", tampered[_FIXED_HEADER.size : _FIXED_HEADER.size + 2])[0]
    tampered[_FIXED_HEADER.size + 2 + sig_len // 2] ^= 1

    with pytest.raises(StreamAuthenticationError):
        decrypt_stream(
            io.BytesIO(tampered), io.BytesIO(), recipient, sender.public_key
        )


def test_stream_rejects_tampered_data_record() -> None:
    encrypted, recipient, sender, _ = _round_trip(b"A" * 4096, chunk_size=4096)
    tampered = bytearray(encrypted)
    first_record_offset = _FIXED_HEADER.size
    sig_len = struct.unpack("!H", tampered[first_record_offset : first_record_offset + 2])[0]
    first_record_offset += 2 + sig_len + _RECORD_HEADER.size
    tampered[first_record_offset + 3] ^= 1

    with pytest.raises(StreamAuthenticationError):
        decrypt_stream(
            io.BytesIO(tampered), io.BytesIO(), recipient, sender.public_key
        )


def test_stream_rejects_truncation_before_final_manifest() -> None:
    encrypted, recipient, sender, _ = _round_trip(b"complete stream", chunk_size=4096)

    with pytest.raises(StreamFormatError):
        decrypt_stream(
            io.BytesIO(encrypted[:-12]), io.BytesIO(), recipient, sender.public_key
        )


def test_stream_rejects_trailing_bytes_after_final_manifest() -> None:
    encrypted, recipient, sender, _ = _round_trip(b"complete stream", chunk_size=4096)

    with pytest.raises(StreamFormatError):
        decrypt_stream(
            io.BytesIO(encrypted + b"extra"), io.BytesIO(), recipient, sender.public_key
        )


def test_stream_rejects_tampered_final_manifest() -> None:
    encrypted, recipient, sender, _ = _round_trip(b"final manifest", chunk_size=4096)
    tampered = bytearray(encrypted)
    tampered[-1] ^= 1

    with pytest.raises(StreamAuthenticationError):
        decrypt_stream(
            io.BytesIO(tampered), io.BytesIO(), recipient, sender.public_key
        )


def test_stream_rejects_out_of_order_sequence_number() -> None:
    encrypted, recipient, sender, _ = _round_trip(b"x" * 9000, chunk_size=4096)
    tampered = bytearray(encrypted)
    offset = _FIXED_HEADER.size
    sig_len = struct.unpack("!H", tampered[offset : offset + 2])[0]
    offset += 2 + sig_len
    kind, sequence, _ = _RECORD_HEADER.unpack(
        tampered[offset : offset + _RECORD_HEADER.size]
    )
    assert kind == 1 and sequence == 0
    tampered[offset + 1 : offset + 9] = (3).to_bytes(8, "big")

    with pytest.raises(StreamFormatError):
        decrypt_stream(
            io.BytesIO(tampered), io.BytesIO(), recipient, sender.public_key
        )


def test_stream_does_not_publish_trustworthy_summary_before_complete_verification() -> None:
    encrypted, recipient, sender, _ = _round_trip(b"x" * 5000, chunk_size=4096)
    tampered = bytearray(encrypted)
    tampered[-1] ^= 0x80
    partial_output = io.BytesIO()

    with pytest.raises(StreamAuthenticationError):
        decrypt_stream(
            io.BytesIO(tampered), partial_output, recipient, sender.public_key
        )
    # The first record was individually authenticated, but callers must quarantine
    # output until the final signed manifest verifies.
    assert partial_output.getvalue().startswith(b"x" * 4096)


def test_stream_rejects_invalid_chunk_sizes_and_arguments() -> None:
    recipient = KEMPrivateKey.generate()
    sender = SigningKey.generate()
    for size in (0, 4095, 1024 * 1024 + 1, True, 1.5):
        with pytest.raises((StreamError, TypeError)):
            encrypt_stream(
                io.BytesIO(b"x"),
                io.BytesIO(),
                recipient.public_key,
                sender,
                chunk_size=size,  # type: ignore[arg-type]
            )
    with pytest.raises(StreamError):
        encrypt_stream(
            io.BytesIO(b"x"),
            io.BytesIO(),
            recipient.public_key,
            sender,
            associated_data=b"x" * (64 * 1024 + 1),
        )


def test_stream_does_not_depend_on_signed_envelope_payload_limit() -> None:
    # The stream container has no whole-payload buffering or 8-MiB envelope cap.
    data = bytes(range(256)) * 64 * 1024  # 16 MiB
    encrypted, _, _, summary = _round_trip(data, chunk_size=64 * 1024)
    assert summary.plaintext_bytes == len(data)
    assert len(encrypted) < len(data) + 32 * 1024
