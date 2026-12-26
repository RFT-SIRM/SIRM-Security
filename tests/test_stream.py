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


def test_file_api_round_trip_and_private_atomic_output(tmp_path) -> None:
    import os
    import stat

    from sirm_security import decrypt_file, encrypt_file

    source = tmp_path / "camera.bin"
    encrypted = tmp_path / "camera.sirm"
    restored = tmp_path / "camera.restored"
    payload = bytes(range(256)) * 257
    source.write_bytes(payload)
    recipient = KEMPrivateKey.generate()
    sender = SigningKey.generate()
    aad = b"camera=17;tenant=research"

    encrypted_summary = encrypt_file(
        source,
        encrypted,
        recipient.public_key,
        sender,
        associated_data=aad,
        chunk_size=4096,
    )
    restored_summary = decrypt_file(
        encrypted,
        restored,
        recipient,
        sender.public_key,
        associated_data=aad,
    )

    assert restored.read_bytes() == payload
    assert encrypted_summary == restored_summary
    assert source.read_bytes() == payload
    if os.name == "posix":
        assert stat.S_IMODE(restored.stat().st_mode) == 0o600
        assert stat.S_IMODE(encrypted.stat().st_mode) == 0o600


def test_decrypt_file_never_publishes_unverified_plaintext(tmp_path) -> None:
    from sirm_security import decrypt_file

    encrypted, recipient, sender, _ = _round_trip(b"quarantine me" * 1000, chunk_size=4096)
    damaged = bytearray(encrypted)
    damaged[-1] ^= 0x01
    source = tmp_path / "damaged.sirm"
    destination = tmp_path / "must-not-exist.bin"
    source.write_bytes(damaged)

    with pytest.raises(StreamAuthenticationError):
        decrypt_file(source, destination, recipient, sender.public_key)

    assert not destination.exists()
    assert list(tmp_path.glob(".must-not-exist.bin.*.partial")) == []


def test_file_api_preserves_existing_destination_by_default(tmp_path) -> None:
    from sirm_security import encrypt_file

    source = tmp_path / "source.bin"
    destination = tmp_path / "existing.sirm"
    source.write_bytes(b"new content")
    destination.write_bytes(b"preserve this")
    recipient = KEMPrivateKey.generate()
    sender = SigningKey.generate()

    with pytest.raises(FileExistsError):
        encrypt_file(source, destination, recipient.public_key, sender)

    assert destination.read_bytes() == b"preserve this"
    assert list(tmp_path.glob(".existing.sirm.*.partial")) == []


def test_file_api_requires_explicit_overwrite(tmp_path) -> None:
    from sirm_security import decrypt_file, encrypt_file

    source = tmp_path / "source.bin"
    encrypted = tmp_path / "file.sirm"
    restored = tmp_path / "restored.bin"
    source.write_bytes(b"replacement" * 100)
    recipient = KEMPrivateKey.generate()
    sender = SigningKey.generate()

    encrypt_file(source, encrypted, recipient.public_key, sender)
    restored.write_bytes(b"old file")
    with pytest.raises(FileExistsError):
        decrypt_file(encrypted, restored, recipient, sender.public_key)
    assert restored.read_bytes() == b"old file"

    decrypt_file(
        encrypted,
        restored,
        recipient,
        sender.public_key,
        overwrite=True,
    )
    assert restored.read_bytes() == source.read_bytes()


def test_file_api_rejects_same_input_and_output_path(tmp_path) -> None:
    from sirm_security import encrypt_file

    path = tmp_path / "same.bin"
    path.write_bytes(b"do not replace source")
    recipient = KEMPrivateKey.generate()
    sender = SigningKey.generate()

    with pytest.raises(StreamError, match="same file"):
        encrypt_file(path, path, recipient.public_key, sender)

    assert path.read_bytes() == b"do not replace source"


def test_stream_rejects_malformed_fixed_header_fields() -> None:
    encrypted, recipient, sender, _ = _round_trip(b"header bounds", chunk_size=4096)
    for offset, replacement in (
        (8, b"\x02"),
        (9, b"\x01"),
        (10, b"\x00\x00\x00\x00"),
    ):
        tampered = bytearray(encrypted)
        tampered[offset : offset + len(replacement)] = replacement
        with pytest.raises(StreamFormatError):
            decrypt_stream(
                io.BytesIO(tampered),
                io.BytesIO(),
                recipient,
                sender.public_key,
            )


def test_stream_rejects_data_records_with_oversized_length() -> None:
    encrypted, recipient, sender, _ = _round_trip(b"record length", chunk_size=4096)
    tampered = bytearray(encrypted)
    offset = _FIXED_HEADER.size
    signature_length = struct.unpack("!H", tampered[offset : offset + 2])[0]
    offset += 2 + signature_length
    tampered[offset + 9 : offset + 13] = (4097).to_bytes(4, "big")

    with pytest.raises(StreamFormatError):
        decrypt_stream(
            io.BytesIO(tampered),
            io.BytesIO(),
            recipient,
            sender.public_key,
        )


def test_stream_rejects_unknown_record_type_and_empty_signature_length() -> None:
    encrypted, recipient, sender, _ = _round_trip(b"bad record type", chunk_size=4096)

    unknown_type = bytearray(encrypted)
    offset = _FIXED_HEADER.size
    signature_length = struct.unpack("!H", unknown_type[offset : offset + 2])[0]
    offset += 2 + signature_length
    unknown_type[offset] = 2
    with pytest.raises(StreamFormatError):
        decrypt_stream(
            io.BytesIO(unknown_type),
            io.BytesIO(),
            recipient,
            sender.public_key,
        )

    empty_signature = bytearray(encrypted)
    empty_signature[_FIXED_HEADER.size : _FIXED_HEADER.size + 2] = b"\x00\x00"
    with pytest.raises(StreamFormatError):
        decrypt_stream(
            io.BytesIO(empty_signature),
            io.BytesIO(),
            recipient,
            sender.public_key,
        )


def test_encrypt_file_rejects_oversize_before_creating_output(tmp_path, monkeypatch) -> None:
    from sirm_security import encrypt_file
    from sirm_security import stream as stream_module

    source = tmp_path / "oversized.bin"
    destination = tmp_path / "must-not-exist.sirm"
    source.write_bytes(b"too large")
    monkeypatch.setattr(stream_module, "MAX_STREAM_BYTES", 4)

    with pytest.raises(StreamError, match="32-GiB"):
        encrypt_file(
            source,
            destination,
            KEMPrivateKey.generate().public_key,
            SigningKey.generate(),
        )

    assert not destination.exists()
    assert list(tmp_path.glob(".must-not-exist.sirm.*.partial")) == []


def test_file_api_rejects_hard_link_aliases(tmp_path) -> None:
    import os

    from sirm_security import encrypt_file

    source = tmp_path / "source.bin"
    alias = tmp_path / "alias.bin"
    source.write_bytes(b"same inode")
    os.link(source, alias)

    with pytest.raises(StreamError, match="same file"):
        encrypt_file(
            source,
            alias,
            KEMPrivateKey.generate().public_key,
            SigningKey.generate(),
        )


def test_encrypt_file_failure_never_publishes_partial_output(tmp_path, monkeypatch) -> None:
    from sirm_security import encrypt_file
    from sirm_security import stream as stream_module

    source = tmp_path / "source.bin"
    destination = tmp_path / "existing.sirm"
    source.write_bytes(b"new payload")
    destination.write_bytes(b"preserve existing")

    def fail_after_partial_write(source_stream, destination_stream, *args, **kwargs):
        destination_stream.write(b"partial container")
        raise OSError("simulated read failure")

    monkeypatch.setattr(stream_module, "encrypt_stream", fail_after_partial_write)

    with pytest.raises(OSError, match="simulated"):
        encrypt_file(
            source,
            destination,
            KEMPrivateKey.generate().public_key,
            SigningKey.generate(),
            overwrite=True,
        )

    assert destination.read_bytes() == b"preserve existing"
    assert list(tmp_path.glob(".existing.sirm.*.partial")) == []


def test_file_api_round_trip_64_mib_with_incremental_digest(tmp_path) -> None:
    import hashlib

    from sirm_security import decrypt_file, encrypt_file

    source = tmp_path / "large-source.bin"
    encrypted = tmp_path / "large-source.sirm"
    restored = tmp_path / "large-restored.bin"
    block = hashlib.shake_256(b"SIRM Stream Container 64-MiB soak fixture").digest(
        1024 * 1024
    )
    expected = hashlib.sha256()
    with source.open("wb") as output:
        for _ in range(64):
            output.write(block)
            expected.update(block)

    recipient = KEMPrivateKey.generate()
    sender = SigningKey.generate()
    encrypted_summary = encrypt_file(
        source,
        encrypted,
        recipient.public_key,
        sender,
        associated_data=b"soak-profile=64-mib",
        chunk_size=256 * 1024,
    )
    decrypted_summary = decrypt_file(
        encrypted,
        restored,
        recipient,
        sender.public_key,
        associated_data=b"soak-profile=64-mib",
    )

    actual = hashlib.sha256()
    with restored.open("rb") as input_stream:
        while chunk := input_stream.read(1024 * 1024):
            actual.update(chunk)

    assert source.stat().st_size == 64 * 1024 * 1024
    assert restored.stat().st_size == source.stat().st_size
    assert actual.digest() == expected.digest()
    assert encrypted_summary == decrypted_summary
    assert decrypted_summary.plaintext_sha256 == expected.hexdigest()


def test_stream_uses_unique_sequential_nonces_for_all_records(monkeypatch) -> None:
    from sirm_security import stream as stream_module

    real_aesgcm = stream_module.AESGCM
    observed: list[bytes] = []

    class RecordingAESGCM:
        def __init__(self, key: bytes) -> None:
            self._delegate = real_aesgcm(key)

        def encrypt(self, nonce: bytes, data: bytes, associated_data: bytes) -> bytes:
            observed.append(nonce)
            return self._delegate.encrypt(nonce, data, associated_data)

        def decrypt(self, nonce: bytes, data: bytes, associated_data: bytes) -> bytes:
            return self._delegate.decrypt(nonce, data, associated_data)

    monkeypatch.setattr(stream_module, "AESGCM", RecordingAESGCM)
    recipient = KEMPrivateKey.generate()
    sender = SigningKey.generate()
    output = io.BytesIO()

    encrypt_stream(
        io.BytesIO(b"N" * 9000),
        output,
        recipient.public_key,
        sender,
        chunk_size=4096,
    )

    assert len(observed) == 4
    assert len(set(observed)) == len(observed)
    assert all(len(nonce) == 12 for nonce in observed)
    assert len({nonce[:4] for nonce in observed}) == 1
    assert [int.from_bytes(nonce[4:], "big") for nonce in observed] == [0, 1, 2, 3]



def test_stream_gcm_usage_budget_matches_container_limits() -> None:
    from sirm_security.stream import (
        _RECORD_DOMAIN,
        _RECORD_HEADER,
        MAX_STREAM_BYTES,
        MAX_STREAM_RECORDS,
        MAX_TRAILER_BYTES,
    )

    aad_bytes = len(_RECORD_DOMAIN) + 32 + _RECORD_HEADER.size
    aad_blocks = (aad_bytes + 15) // 16
    invocations = MAX_STREAM_RECORDS + 1
    aggregate_blocks = (
        (MAX_STREAM_BYTES + 15) // 16
        + MAX_STREAM_RECORDS
        + aad_blocks * invocations
        + invocations
        + (MAX_TRAILER_BYTES + 15) // 16
    )

    assert _RECORD_HEADER.size == 13
    assert aad_bytes == 76
    assert aad_blocks == 5
    assert invocations < 1 << 64
    assert aggregate_blocks == 2_206_204_934
    assert aggregate_blocks < 1 << 32


def test_stream_enforces_plaintext_byte_limit_on_writer_and_reader(monkeypatch) -> None:
    from sirm_security import stream as stream_module

    recipient = KEMPrivateKey.generate()
    sender = SigningKey.generate()
    valid_wire = io.BytesIO()
    encrypt_stream(
        io.BytesIO(b"x" * 9),
        valid_wire,
        recipient.public_key,
        sender,
        chunk_size=4096,
    )

    monkeypatch.setattr(stream_module, "MAX_STREAM_BYTES", 8)

    with pytest.raises(StreamError, match="32-GiB per-key limit"):
        encrypt_stream(
            io.BytesIO(b"x" * 9),
            io.BytesIO(),
            recipient.public_key,
            sender,
            chunk_size=4096,
        )

    with pytest.raises(StreamFormatError, match="32-GiB per-key limit"):
        decrypt_stream(
            io.BytesIO(valid_wire.getvalue()),
            io.BytesIO(),
            recipient,
            sender.public_key,
        )


def test_stream_enforces_record_count_limit_on_writer_and_reader(monkeypatch) -> None:
    from sirm_security import stream as stream_module

    recipient = KEMPrivateKey.generate()
    sender = SigningKey.generate()
    two_records = io.BytesIO()
    encrypt_stream(
        io.BytesIO(b"x" * 8192),
        two_records,
        recipient.public_key,
        sender,
        chunk_size=4096,
    )

    monkeypatch.setattr(stream_module, "MAX_STREAM_RECORDS", 1)

    # The configured record-count limit is inclusive.
    accepted = io.BytesIO()
    encrypt_stream(
        io.BytesIO(b"x" * 4096),
        accepted,
        recipient.public_key,
        sender,
        chunk_size=4096,
    )
    restored = io.BytesIO()
    decrypt_stream(
        io.BytesIO(accepted.getvalue()),
        restored,
        recipient,
        sender.public_key,
    )
    assert restored.getvalue() == b"x" * 4096

    with pytest.raises(StreamError, match="maximum number"):
        encrypt_stream(
            io.BytesIO(b"x" * 8192),
            io.BytesIO(),
            recipient.public_key,
            sender,
            chunk_size=4096,
        )

    with pytest.raises(StreamFormatError, match="maximum record count"):
        decrypt_stream(
            io.BytesIO(two_records.getvalue()),
            io.BytesIO(),
            recipient,
            sender.public_key,
        )


def test_decrypt_file_does_not_publish_when_final_manifest_signature_fails(
    tmp_path, monkeypatch
) -> None:
    from sirm_security import decrypt_file

    encrypted, recipient, sender, _ = _round_trip(
        b"final signature quarantine" * 400,
        chunk_size=4096,
    )
    source = tmp_path / "valid-container.sirm"
    destination = tmp_path / "must-not-be-published.bin"
    source.write_bytes(encrypted)

    verification_key = sender.public_key
    original_verify = verification_key.verify
    verification_calls = 0

    def reject_final_manifest(payload, envelope, *, context):
        nonlocal verification_calls
        verification_calls += 1
        if verification_calls == 2:
            return False
        return original_verify(payload, envelope, context=context)

    monkeypatch.setattr(verification_key, "verify", reject_final_manifest)

    with pytest.raises(StreamAuthenticationError):
        decrypt_file(source, destination, recipient, verification_key)

    assert verification_calls == 2
    assert not destination.exists()
    assert list(tmp_path.glob(".must-not-be-published.bin.*.partial")) == []

