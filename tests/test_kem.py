from __future__ import annotations

import base64
from dataclasses import replace

import pytest

from sirm_security.kem import (
    AuthenticationError,
    KEMError,
    KEMPrivateKey,
    KEMPublicKey,
    SealedMessage,
    derive_key,
)


def test_mlkem1024_uses_category_five_parameter_sizes() -> None:
    recipient = KEMPrivateKey.generate()
    encapsulation = recipient.public_key.encapsulate()

    assert len(recipient.public_key.public_bytes()) == 1568
    assert len(recipient.export_seed_bytes()) == 64
    assert len(encapsulation.ciphertext) == 1568
    assert len(recipient.decapsulate(encapsulation.ciphertext)) == 32


def test_mlkem_encapsulation_and_hkdf_agree() -> None:
    recipient = KEMPrivateKey.generate()
    encapsulation = recipient.public_key.encapsulate()
    recovered_secret = recipient.decapsulate(encapsulation.ciphertext)
    salt = b"0123456789abcdef0123456789abcdef"
    info = b"unit-test-key-derivation"

    assert encapsulation.derive_key(salt=salt, info=info) == derive_key(
        recovered_secret,
        salt=salt,
        info=info,
    )


def test_kem_seal_open_round_trip_and_canonical_envelope() -> None:
    recipient = KEMPrivateKey.generate()
    plaintext = b"confidential RFT-SIRM payload"
    associated_data = b"tenant=research;record=42"

    envelope = recipient.public_key.seal(
        plaintext,
        associated_data=associated_data,
    )
    encoded = envelope.to_bytes()

    assert SealedMessage.from_bytes(encoded) == envelope
    assert recipient.open(encoded, associated_data=associated_data) == plaintext


def test_kem_rejects_wrong_associated_data_and_wrong_recipient() -> None:
    recipient = KEMPrivateKey.generate()
    other_recipient = KEMPrivateKey.generate()
    envelope = recipient.public_key.seal(b"secret", associated_data=b"header")

    with pytest.raises(AuthenticationError):
        recipient.open(envelope, associated_data=b"altered header")
    with pytest.raises(AuthenticationError):
        other_recipient.open(envelope, associated_data=b"header")


def test_kem_rejects_tampered_ciphertext() -> None:
    recipient = KEMPrivateKey.generate()
    envelope = recipient.public_key.seal(b"secret")
    ciphertext = bytearray(base64.b64decode(envelope.ciphertext))
    ciphertext[-1] ^= 1
    altered = replace(
        envelope,
        ciphertext=base64.b64encode(ciphertext).decode("ascii"),
    )

    with pytest.raises(AuthenticationError):
        recipient.open(altered)


def test_kem_rejects_tampered_kem_ciphertext() -> None:
    recipient = KEMPrivateKey.generate()
    envelope = recipient.public_key.seal(b"secret")
    ciphertext = bytearray(base64.b64decode(envelope.kem_ciphertext))
    ciphertext[0] ^= 1
    altered = replace(
        envelope,
        kem_ciphertext=base64.b64encode(ciphertext).decode("ascii"),
    )

    with pytest.raises(AuthenticationError):
        recipient.open(altered)


def test_kem_public_key_and_seed_round_trip() -> None:
    recipient = KEMPrivateKey.generate()
    restored = KEMPrivateKey.from_seed_bytes(recipient.export_seed_bytes())
    public_copy = KEMPublicKey.from_bytes(recipient.public_key.public_bytes())

    assert restored.public_key.public_bytes() == public_copy.public_bytes()
    envelope = public_copy.seal(b"imported public key")
    assert restored.open(envelope) == b"imported public key"


def test_kem_envelope_rejects_non_integer_versions() -> None:
    recipient = KEMPrivateKey.generate()
    envelope = recipient.public_key.seal(b"version check")

    with pytest.raises(KEMError):
        replace(envelope, version=1.0)
    with pytest.raises(KEMError):
        replace(envelope, version=True)


def test_kem_rejects_invalid_key_sizes_and_ciphertext_size() -> None:
    with pytest.raises(KEMError):
        KEMPublicKey.from_bytes(b"short")
    with pytest.raises(KEMError):
        KEMPrivateKey.from_seed_bytes(b"short")
    with pytest.raises(KEMError):
        KEMPrivateKey.generate().decapsulate(b"short")


def test_kem_rejects_empty_or_invalid_hkdf_parameters() -> None:
    with pytest.raises(KEMError):
        derive_key(b"x" * 32, salt=b"short", info=b"info")
    with pytest.raises(KEMError):
        derive_key(b"x" * 32, salt=b"x" * 32, info=b"")
