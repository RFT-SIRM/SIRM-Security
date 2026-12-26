# SIRM Stream Container v1

## Status and intended use

SIRM Stream Container v1 is an ordered, bounded-memory container for large files and archival streams. It is a recipient-encrypted, sender-signed byte stream with an authenticated final manifest. It is not a live packet protocol, a codec, a congestion controller, a retransmission protocol, a group key schedule, a replacement for TLS, SRTP, SFrame, or MLS.

The current implementation is a release-candidate feature and requires independent cryptographic review before production use. Its binary format is versioned and must not be treated as a general-purpose protocol standard.

## Cryptographic profile

- Key encapsulation: ML-KEM-1024 (NIST FIPS 203).
- Sender authentication: ML-DSA-87 (NIST FIPS 204).
- Key derivation: HKDF-SHA-256 (RFC 5869), with a stream-specific domain label and recipient/stream/KEM-ciphertext binding.
- Record protection: AES-256-GCM with a full 128-bit tag.
- Record and whole-stream digest: SHA-256.

One fresh ML-KEM encapsulation and one fresh 32-byte HKDF salt create a key scoped to one container. The header contains a fresh 16-byte stream identifier and a fresh 4-byte nonce prefix. Record nonces are nonce_prefix concatenated with uint64_be(sequence_number). Data record sequence numbers begin at zero and increase by exactly one. The authenticated final record uses the next sequence number. No sequence number or key is reused within a container.

The writer uses a 32-GiB maximum plaintext size per derived key, 4-KiB to 1-MiB records, and a maximum of 2^23 records. Applications needing larger objects must split them into independently encapsulated containers and sign an external catalog. These are implementation bounds, not a general AES-GCM security theorem or a substitute for cryptographic review.

## Header

The fixed header is network byte order and contains:

| Field | Length | Requirement |
|---|---:|---|
| Magic | 8 bytes | ASCII SIRMSTRM |
| Version | 1 byte | 1 |
| Flags | 1 byte | 0; all other values rejected |
| Chunk size | 4 bytes | 4096 through 1048576 |
| Recipient key identifier | 32 bytes | SHA-256 of ML-KEM-1024 public-key bytes |
| HKDF salt | 32 bytes | Fresh random value |
| Nonce prefix | 4 bytes | Fresh random value |
| Stream identifier | 16 bytes | Fresh random value |
| Associated-data digest | 32 bytes | SHA-256 of exact caller-supplied associated data |
| ML-KEM ciphertext | 1568 bytes | ML-KEM-1024 encapsulation output |

The fixed header is followed by a two-byte unsigned signature length and a canonical SignatureEnvelope encoded with ML-DSA-87. The signature covers the exact fixed-header bytes under context sirm-security-stream-init-v1. The receiver verifies this signature with a pre-trusted sender verification key before decapsulation or processing payload records.

The external associated-data bytes are not transmitted. The sender and receiver must supply identical bytes. Their digest is in the signed header and therefore bound to every subsequent record through the header digest.

## Records

Every record begins with a 13-byte header:

| Field | Length | Meaning |
|---|---:|---|
| Record type | 1 byte | 0x01 data, 0xff final manifest |
| Sequence number | 8 bytes | Unsigned big-endian counter |
| Plaintext length | 4 bytes | Number of plaintext bytes encrypted in this record |

The record header is authenticated as AEAD associated data together with a domain label and SHA-256 digest of the complete signed stream header. The ciphertext follows the record header and includes a full 16-byte AES-GCM tag.

### Data record

- Type is 0x01.
- Sequence number equals the next expected sequence number.
- Plaintext length is 1 through the header's chunk-size value.
- Ciphertext length is plaintext length plus 16 bytes.
- Records are strictly ordered. This container rejects missing, duplicated, or reordered records; it does not implement UDP packet reordering or retransmission.

### Final manifest record

- Type is 0xff.
- Sequence number equals the number of data records.
- Encrypted plaintext contains total record count, total plaintext length, SHA-256 digest of the entire plaintext, signature length, and a canonical ML-DSA-87 SignatureEnvelope.
- The signature covers a canonical manifest containing stream ID, recipient key ID, sender key ID, associated-data digest, chunk size, record count, total plaintext length, and the whole-stream digest under context sirm-security-stream-manifest-v1.
- The final record is mandatory. The receiver rejects a missing final record and any bytes after it.

The signed initialization header authenticates the intended stream and sender before data processing. The final signature authenticates the completed byte sequence and final counters. Neither signature proves that an input camera captured a real-world event or that source timestamps were trustworthy.

## Processing and failure behavior

The implementation buffers at most one data chunk plus fixed-size header/trailer material. It handles short reads and partial writes on blocking binary streams. It does not read the entire input or output into memory.

Each plaintext record is emitted only after its AES-GCM tag verifies. However, a later truncation or an invalid final signature can still invalidate the complete stream after earlier records have been written. Decryption output must remain quarantined (for example, in a temporary file) until decrypt_stream() returns successfully. Only then should an application atomically publish or consume the completed object.

A public-key fingerprint is not an identity. The caller must authenticate and pin the recipient KEM key and sender verification key through a separate trusted mechanism. Anyone with the recipient public key can encrypt data, but only a holder of the trusted sender signing key can produce a stream accepted by the receiver.

## Security limitations

- No forward secrecy: the stream key is encapsulated to the recipient's ML-KEM public key. Later compromise of that long-lived recipient private key can expose recorded containers addressed to it.
- No replay database: callers must persist and enforce stream-ID and application-object replay policy.
- No identity, authorization, tenant isolation, revocation, key rotation, HSM/KMS, backup, or recovery service.
- No traffic-analysis protection: sizes, chunk timing, and the public header remain observable.
- No live-media packet recovery, congestion control, jitter buffer, loss concealment, or retransmission.
- Python/backend key material is not guaranteed to be zeroized from memory.
- No independent cryptographic audit, FIPS 140-3 validation, constant-time audit of the full application, or end-to-end formal proof is claimed.

For real-time media, use a standardized media framing and transport profile such as SFrame (RFC 9605) and SRTP (RFC 7714), with a separately reviewed key-management integration. For group membership, epoch transitions, forward secrecy, and post-compromise security, use a conforming MLS implementation (RFC 9420). SIRM Stream Container must not be repurposed as a packet protocol.
