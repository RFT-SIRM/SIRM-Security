from __future__ import annotations

import pytest

from sirm_security import (
    AuthenticationError,
    KEMPrivateKey,
    SigningKey,
    open_and_verify,
    sign_and_seal,
)


def test_sign_then_seal_and_open_then_verify() -> None:
    sender = SigningKey.generate()
    recipient = KEMPrivateKey.generate()
    payload = b"RFT-SIRM confidential signed evidence"
    associated_data = b"protocol=research;record=17"

    envelope = sign_and_seal(
        sender,
        recipient.public_key,
        payload,
        associated_data=associated_data,
    )
    assert open_and_verify(
        recipient,
        envelope.to_bytes(),
        sender.public_key,
        associated_data=associated_data,
    ) == payload


def test_signed_envelope_rejects_wrong_sender_key() -> None:
    sender = SigningKey.generate()
    wrong_sender = SigningKey.generate()
    recipient = KEMPrivateKey.generate()
    envelope = sign_and_seal(sender, recipient.public_key, b"payload")

    with pytest.raises(AuthenticationError):
        open_and_verify(recipient, envelope, wrong_sender.public_key)


def test_signed_envelope_rejects_wrong_associated_data() -> None:
    sender = SigningKey.generate()
    recipient = KEMPrivateKey.generate()
    envelope = sign_and_seal(
        sender,
        recipient.public_key,
        b"payload",
        associated_data=b"record-1",
    )

    with pytest.raises(AuthenticationError):
        open_and_verify(
            recipient,
            envelope,
            sender.public_key,
            associated_data=b"record-2",
        )
