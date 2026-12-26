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


def test_signature_binding_prevents_recipient_transplant() -> None:
    sender = SigningKey.generate()
    original_recipient = KEMPrivateKey.generate()
    other_recipient = KEMPrivateKey.generate()
    associated_data = b"record=bind-42"
    payload = b"recipient-bound evidence"

    outer = sign_and_seal(
        sender,
        original_recipient.public_key,
        payload,
        associated_data=associated_data,
    )
    # Model an intermediary who can read the original plaintext and re-encrypt it
    # to another recipient, but cannot create a new sender signature.
    inner_plaintext = original_recipient.open(
        outer,
        associated_data=associated_data,
    )
    transplanted = other_recipient.public_key.seal(
        inner_plaintext,
        associated_data=associated_data,
    )

    with pytest.raises(AuthenticationError):
        open_and_verify(
            other_recipient,
            transplanted,
            sender.public_key,
            associated_data=associated_data,
        )


def test_signature_binding_prevents_associated_data_transplant() -> None:
    sender = SigningKey.generate()
    recipient = KEMPrivateKey.generate()
    original_aad = b"tenant=alpha;record=11"
    replacement_aad = b"tenant=beta;record=12"

    outer = sign_and_seal(
        sender,
        recipient.public_key,
        b"tenant-scoped evidence",
        associated_data=original_aad,
    )
    inner_plaintext = recipient.open(outer, associated_data=original_aad)
    transplanted = recipient.public_key.seal(
        inner_plaintext,
        associated_data=replacement_aad,
    )

    with pytest.raises(AuthenticationError):
        open_and_verify(
            recipient,
            transplanted,
            sender.public_key,
            associated_data=replacement_aad,
        )
