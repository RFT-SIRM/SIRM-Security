from __future__ import annotations

import io

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from sirm_security import (
    KEMPrivateKey,
    SigningKey,
    StreamError,
    decrypt_stream,
    encrypt_stream,
)


@given(
    payload=st.binary(max_size=96 * 1024),
    chunk_size=st.sampled_from([4096, 8192, 16384, 65536]),
)
@settings(max_examples=12, deadline=None)
def test_stream_round_trip_property(payload: bytes, chunk_size: int) -> None:
    recipient = KEMPrivateKey.generate()
    sender = SigningKey.generate()
    encrypted = io.BytesIO()
    summary = encrypt_stream(
        io.BytesIO(payload),
        encrypted,
        recipient.public_key,
        sender,
        associated_data=b"property-test=round-trip",
        chunk_size=chunk_size,
    )
    restored = io.BytesIO()
    checked = decrypt_stream(
        io.BytesIO(encrypted.getvalue()),
        restored,
        recipient,
        sender.public_key,
        associated_data=b"property-test=round-trip",
    )
    assert restored.getvalue() == payload
    assert checked == summary


@given(
    payload=st.binary(min_size=1, max_size=32 * 1024),
    data=st.data(),
)
@settings(max_examples=16, deadline=None)
def test_stream_rejects_arbitrary_single_bit_mutations(payload: bytes, data) -> None:
    recipient = KEMPrivateKey.generate()
    sender = SigningKey.generate()
    encrypted = io.BytesIO()
    encrypt_stream(
        io.BytesIO(payload),
        encrypted,
        recipient.public_key,
        sender,
        associated_data=b"property-test=mutation",
        chunk_size=4096,
    )
    wire = encrypted.getvalue()
    offset = data.draw(st.integers(min_value=0, max_value=len(wire) - 1))
    bit = data.draw(st.integers(min_value=0, max_value=7))
    altered = bytearray(wire)
    altered[offset] ^= 1 << bit

    with pytest.raises(StreamError):
        decrypt_stream(
            io.BytesIO(altered),
            io.BytesIO(),
            recipient,
            sender.public_key,
            associated_data=b"property-test=mutation",
        )
