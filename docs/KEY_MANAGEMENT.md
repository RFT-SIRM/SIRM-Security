# Key Management

## Key purposes

SIRM-Security uses separate key classes:

- ML-KEM-1024 decapsulation keys for receiving encrypted envelopes;
- ML-DSA-87 signing keys for signing messages and evidence records.

Never reuse one key pair across KEM and signature purposes.

## Key generation and identifiers

Keys are generated through the active cryptographic backend. Public-key identifiers are SHA-256 digests of the raw public key bytes. A key identifier is an index, not a real-world identity.

Use authenticated provisioning to distribute public keys. The caller must know which sender or recipient a key belongs to, which purpose it may serve, and whether it is currently trusted.

## Private-key custody

The library keeps key objects in process memory and does not implement persistent storage. In production, use an HSM, hardware-backed keystore or managed KMS appropriate to the platform. Restrict key access to the smallest process and operator set.

Never place private keys, seeds, KEM shared secrets or derived encryption keys in source control, logs, telemetry, command-line arguments, issue trackers, public CI artifacts or unprotected backups.

## Seed export and recovery

`export_seed_bytes()` is an explicit seed-export method:

- ML-KEM-1024 seed: 64 bytes;
- ML-DSA-87 seed: 32 bytes.

These seeds are private keys in reproducible seed form. Protect them as private key material. Maintain an access-controlled, encrypted and independently recoverable backup process before depending on a key operationally.

Python and extension modules do not guarantee complete memory zeroization. Object deletion is not secure erasure.

## Rotation and revocation

Maintain an external key registry containing at least key identifier, owner, purpose, creation time, activation time, expiry time, revocation state and replacement key identifier.

Define procedures for generation, distribution, activation, rotation, compromise response, revocation and destruction. For long-term confidentiality, old recipient private keys should not remain indefinitely available; however, destroying them also removes access to historical encrypted data.

Retain public signing keys long enough to verify historical signatures, while preserving the time interval during which each key was trusted.

## Application state

The package does not maintain a replay cache, nonce registry, message sequence state or sender identity database. The application must use unique record identifiers in associated data and reject repeated messages according to its own durable state policy.

## Stream-container key usage

Each SIRM Stream Container uses a fresh ML-KEM encapsulation, fresh HKDF salt, random stream identifier and nonce prefix, and one derived AES-256-GCM key scoped to that container. The record sequence and nonce construction are specified in STREAM_CONTAINER_SPEC.md. Do not copy a derived key or nonce state between containers, directions or processes.

The stream writer requires an ML-DSA-87 signing key. The receiver must pin the corresponding verification key independently and check it before trusting the archive. A fingerprint is not an identity or authorization decision.

The current container is capped at 32 GiB per derived key and does not provide forward secrecy. Compromise of the recipient's long-lived ML-KEM private key can expose previously recorded containers addressed to it. Applications must maintain stream-ID replay state and follow their key-registry policy. Containers larger than the limit must be split into separately encapsulated units and bound by a separately authenticated catalog.
