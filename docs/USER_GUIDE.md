# User Guide

## 1. Check backend support

Install the package on Python 3.11 or newer:

```bash
python -m pip install "sirm-security==0.1.0rc2"
```

ML-KEM and ML-DSA support depends on the active `cryptography` backend. Use the maintained wheel or a supported backend with OpenSSL 3.5 or later, AWS-LC or BoringSSL. An unsupported backend is reported as `KEMError` or `SignatureError`; the package does not substitute a weaker algorithm.

## 2. Generate independent keys

```python
from sirm_security import KEMPrivateKey, SigningKey

recipient_kem = KEMPrivateKey.generate()
sender_signature = SigningKey.generate()

recipient_public_bytes = recipient_kem.public_key.public_bytes()
sender_public_bytes = sender_signature.public_key.public_bytes()
```

Do not reuse one key pair for both signing and key establishment. The returned public bytes may be registered with a separately trusted key-distribution mechanism. Keep the private keys in a protected key store; this library does not persist them.

## 3. Sign and encrypt a message

```python
from sirm_security import sign_and_seal

payload = b"original exact evidence bytes"
associated_data = b"application=research;record=42"

envelope = sign_and_seal(
    sender_signature,
    recipient_kem.public_key,
    payload,
    associated_data=associated_data,
)

wire_bytes = envelope.to_bytes()
```

Use associated data to bind ciphertext to the application, tenant, record identifier or protocol version. Associated data is authenticated but is not encrypted.

## 4. Decrypt and verify before releasing data

```python
from sirm_security import open_and_verify

received = open_and_verify(
    recipient_kem,
    wire_bytes,
    sender_signature.public_key,
    associated_data=associated_data,
)

assert received == payload
```

In production, the public verification key must come from an authenticated key registry, certificate or other trusted provisioning system. Passing an attacker-controlled public key would only verify a signature under that attacker's key.

The receiving application must also enforce replay protection. Include a unique record identifier in associated data and maintain a durable record of consumed message identifiers or sequence numbers. The current library does not maintain a replay database.

## 5. Sign a SIRM-Core audit row

```python
from sirm_security import sign_sirm_audit_entry, verify_sirm_audit_entry

signature = sign_sirm_audit_entry(signing_key, audit_row)
assert verify_sirm_audit_entry(verification_key, audit_row, signature)
```

The row must conform to SIRM-Core's schema version 1 and have correct request/response digests and row hash. When request capture is disabled, the adapter cannot recompute the digest of a request body that is not present. It signs the retained request digest.

This signs a single row. Verify the entire SQLite ledger separately with SIRM-Core's audit verification command before treating the history as valid.

## 6. Sign an ARITHION proof object

```python
from sirm_security import sign_arithion_proof_object, verify_arithion_proof_object

signature = sign_arithion_proof_object(signing_key, proof_object_v2_bytes)
assert verify_arithion_proof_object(
    verification_key,
    proof_object_v2_bytes,
    signature,
)
```

This confirms only that the exact bytes were signed by the corresponding private key. Run ARITHION's v0.2 kernel and independent verifier separately. Do not promote a signed but unchecked object to a proof.

## 7. Encrypt and verify a large file or ordered stream

The stream API is intended for large files and archival byte streams. It reads and writes bounded chunks and does not buffer the complete file in memory.

    import os
    from sirm_security import decrypt_stream, encrypt_stream

    associated_data = b'asset=camera-17;tenant=research'
    with open('camera.mp4', 'rb') as source, open('camera.sirm', 'wb') as target:
        encrypt_stream(
            source, target, recipient_kem_public_key, sender_signing_key,
            associated_data=associated_data, chunk_size=256 * 1024,
        )

    temporary_path = 'camera.mp4.partial'
    with open('camera.sirm', 'rb') as source, open(temporary_path, 'wb') as target:
        decrypt_stream(
            source, target, recipient_kem_private_key, trusted_sender_verification_key,
            associated_data=associated_data,
        )
    # Publish only after decrypt_stream has returned successfully.
    os.replace(temporary_path, 'camera-verified.mp4')

The sender verification key and recipient KEM public key must be authenticated and pinned independently. The mandatory final manifest authenticates the whole-stream digest and counters. Earlier records may already have been written when truncation or an invalid final record is detected, so never expose the temporary output before successful return.

The current format is limited to 32 GiB per independent container/key. Split larger objects into separately encapsulated containers and authenticate the catalog that binds them. This format is ordered: it rejects missing, duplicated and reordered records. It is not an RTP, SRTP, SFrame, WebRTC or UDP packet protocol and does not provide live-media retransmission, jitter buffering, congestion control, replay storage or forward secrecy.

See the [stream container specification](STREAM_CONTAINER_SPEC.md) and [real-time media integration profile](REALTIME_MEDIA.md).
## 8. Exported private seeds

`export_seed_bytes()` returns private-key material for backup/interoperability. Anyone obtaining an ML-KEM private seed may decapsulate ciphertexts addressed to that key; anyone obtaining an ML-DSA private seed may create signatures under that key. Do not print seeds, commit them, include them in CI artifacts, or store them beside public ciphertexts.

Python does not guarantee zeroization of immutable byte strings or all copies inside extension modules. Deleting a Python object is not secure erasure.
