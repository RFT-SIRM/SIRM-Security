# Protocol Specification

## 1. Identifiers and versioning

The current outer envelope algorithm identifier is:

`ML-KEM-1024+HKDF-SHA-256+AES-256-GCM`

Outer envelope version is the JSON integer `1`. The signed-message inner format identifier is `sirm-security-signed-payload`, version `1`. Signature envelopes use `ML-DSA-87`, version `1`.

Unknown algorithms, versions, missing fields, unexpected fields, malformed base64, wrong fixed-length fields and non-canonical JSON are rejected. There is no automatic downgrade or algorithm guessing.

## 2. Canonical JSON

The implementation encodes JSON as UTF-8, with sorted object keys, compact separators, `ensure_ascii=False` and `allow_nan=False`. Decoders reject duplicate object members and reject input whose bytes differ from the encoder's canonical output.

This is the project's explicitly versioned Python serialization rule. It is not represented as RFC 8785/JCS, nor is cross-language canonical equivalence claimed until an interoperable canonicalization specification is adopted.

## 3. ML-KEM payload envelope

The serialized `SealedMessage` has exactly these fields:

| Field | Type | Meaning |
|---|---|---|
| `algorithm` | string | Exact outer algorithm identifier |
| `version` | integer | Envelope version 1 |
| `recipient_key_id` | lowercase SHA-256 hex | Digest of the recipient ML-KEM-1024 public key |
| `kem_ciphertext` | canonical base64 | 1,568-byte ML-KEM ciphertext |
| `salt` | canonical base64 | 32-byte HKDF salt |
| `nonce` | canonical base64 | 12-byte AES-GCM nonce |
| `associated_data_sha256` | lowercase SHA-256 hex | Digest of the caller-supplied associated data |
| `ciphertext` | canonical base64 | AES-GCM ciphertext followed by its 16-byte tag |

The AEAD authenticated header includes the algorithm, version, recipient key identifier, KEM-ciphertext digest, salt, nonce and associated-data digest. The exact external associated-data bytes are concatenated into the AEAD associated-data input.

The maximum plaintext size is 16 MiB. The maximum external associated-data size is 64 KiB. The encoded envelope parser has a 24 MiB cap.

## 4. Signature envelope

The detached signature object has exactly:

| Field | Type | Meaning |
|---|---|---|
| `algorithm` | string | `ML-DSA-87` |
| `version` | integer | Signature-envelope version 1 |
| `key_id` | lowercase SHA-256 hex | Digest of the public verification key |
| `context` | string | Explicit signature purpose |
| `payload_sha256` | lowercase SHA-256 hex | Digest of the exact signed payload |
| `signature` | canonical base64 | 4,627-byte ML-DSA-87 signature |

The signature input has an additional internal domain label and a two-byte big-endian context length before the context string and original payload. Maximum payload size is 16 MiB; maximum UTF-8 context length is 255 bytes.

## 5. Signed-message inner envelope

The plaintext inside the outer encrypted envelope is canonical JSON with exactly:

- `format`: `sirm-security-signed-payload`;
- `version`: integer `1`;
- `recipient_key_id`: SHA-256 identifier of the ML-KEM-1024 recipient key;
- `associated_data_sha256`: SHA-256 digest of the exact caller-supplied associated data;
- `payload`: canonical base64 of the original payload bytes;
- `signature`: the detached ML-DSA-87 signature object.

The ML-DSA signature covers a domain-separated canonical header containing the format, version, recipient key identifier and associated-data digest, followed by the original payload bytes. The receiver recomputes both bindings and rejects a transplanted inner object before returning the payload.

The default signature context is `sirm-security-signed-envelope-v1`. The maximum original payload is 8 MiB and the maximum inner document is 12 MiB.

The recipient decrypts and authenticates the outer envelope before parsing the inner object. It releases the payload only after the sender signature verifies under the supplied verification key.

## 6. SIRM-Core audit row

The SIRM-Core adapter accepts the row schema emitted by SIRM-Core audit schema version 1. It requires the exact fields:
`schema_version`, `sequence`, `created_at_utc`, `run_id`, `operation`, `outcome`, `evidence_label`, `request_sha256`, `response_sha256`, `engine`, `trace`, `response`, `request`, `previous_hash` and `entry_hash`.

It recomputes the response digest, recomputes a stored request digest when request capture is present, and recomputes the row hash over all fields other than `entry_hash`. It then signs the entire row including `entry_hash`.

If the request body was not stored, its request digest remains part of the signed row but cannot be recomputed from that row alone. The adapter validates one row, not the complete ledger. Full chain verification remains a SIRM-Core responsibility.

## 7. ARITHION proof objects

The adapter signs the exact bytes passed by the caller under context `arithion-proof-object-v2`. It does not parse or normalize the proof object. The caller must separately check the bytes with the ARITHION v0.2 named kernel and independent verifier; the signature does not strengthen proof semantics.

## 8. SIRM Stream Container v1

The SIRM Stream Container is a separate binary format for large ordered streams. It uses a fresh ML-KEM-1024 encapsulation per container, HKDF-SHA-256, AES-256-GCM records, a signed initialization header and a signed terminal manifest. It is not the JSON envelope format in sections 3–5 and does not extend its 8-MiB signed-payload limit.

The complete binary layout, authenticated record fields, sequencing rules, 32-GiB per-key limit, failure semantics and security limitations are specified in [STREAM_CONTAINER_SPEC.md](STREAM_CONTAINER_SPEC.md). Real-time media must use a standardized SFrame/SRTP profile and separately reviewed key management; this ordered container must not be used as a packet protocol.
## 9. Application requirements

- Authenticate and pin sender public keys out of band or through a separately specified trusted key-distribution system.
- Use unique application record identifiers in associated data.
- Enforce replay detection and idempotency at the receiving application.
- Maintain a key registry with owner, purpose, activation, expiry and revocation state.
- Do not treat a valid key identifier as a user identity.
- Do not treat a successful decrypt as sender authentication; use the signed-message composition or another authenticated protocol.
- Do not use this envelope as a replacement for TLS 1.3, a standardized hybrid TLS key exchange, or a full secure-channel protocol.
