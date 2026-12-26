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

One fresh ML-KEM encapsulation and one fresh 32-byte HKDF salt create a key scoped to one container. The header contains a fresh 16-byte stream identifier and a fresh 4-byte nonce prefix. The 96-bit AES-GCM nonce is the concatenation of that fixed 32-bit prefix and a monotonically increasing 64-bit big-endian invocation counter:

    nonce = nonce_prefix || uint64_be(sequence_number)

The IV construction is the 96-bit deterministic construction in NIST SP 800-38D, Sections 8.2.1 and 8.3. The fixed field is the 32-bit nonce prefix selected once for this container/key context; the invocation field is the 64-bit big-endian record counter. One derived key is scoped to exactly one container and one fixed-field context. The writer never resumes a partially written container. It never allows more than 2^23 data records, so the counter is used for at most 2^23 + 1 distinct invocations, including the final manifest. This is below the 2^64 distinct-invocation limit implied by the 64-bit invocation field. The separate 2^32 invocation requirement in SP 800-38D Section 8.3 applies to RBG-based IV constructions and deterministic IVs whose length is not 96 bits; it does not apply to an implementation that exclusively uses deterministic 96-bit IVs.

The container also caps total plaintext at 32 GiB (2^31 AES blocks). Each record's authenticated data is 76 bytes: the 31-byte record domain, 32-byte signed-header digest and 13-byte record header. A conservative aggregate bound is:

    2^31 + 2^23 + 5(2^23 + 1) + (2^23 + 1) + 2^10

The terms are, respectively, total plaintext/ciphertext blocks, worst-case per-record ciphertext padding, AAD blocks (five per invocation for the 76-byte AAD), one GCM length block per invocation, and the maximum 16-KiB final trailer. This is below 2^32 GHASH input blocks per derived key. The calculation deliberately overcounts some framing terms and is a project-specific budget, not a general security theorem. The limit is intentionally stricter than the 2^64 total plaintext-and-AAD block limit described as reasonable in Appendix B. The record plaintext limit is also far below GCM's per-invocation plaintext bound in Section 5.2.1.1.

NIST SP 800-38D remains the current final publication. NIST's second pre-draft call for comments on Revision 1 was published on 1 June 2026, with comments closing on 31 July 2026; NIST stated that an initial draft was not yet available at that stage. The implementation must be reassessed when the revised publication is issued.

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

The implementation has O(chunk_size) memory use. During a record operation, a plaintext chunk and its ciphertext may coexist, in addition to fixed-size framing material. It handles short reads and partial writes on blocking binary streams and does not read the entire input or output into memory.

Each plaintext record is emitted only after its AES-GCM tag verifies. However, a later truncation or an invalid final signature can still invalidate the complete stream after earlier records have been written. The recommended encrypt_file() and decrypt_file() helpers use a private temporary sibling, fsync the completed file, and atomically publish the destination only after success. By default they preserve existing destinations; the no-overwrite path uses a same-directory hard link and therefore requires that feature on the destination filesystem. Temporary files are mode 0600 on POSIX; native filesystem ACLs apply on other platforms. The lower-level decrypt_stream() API writes individually authenticated chunks directly to the provided output and must be used with a quarantined temporary destination until the function returns successfully.

A public-key fingerprint is not an identity. The caller must authenticate and pin the recipient KEM key and sender verification key through a separate trusted mechanism. Anyone with the recipient public key can encrypt data, but only a holder of the trusted sender signing key can produce a stream accepted by the receiver. encrypt_file() and decrypt_file() reject source/destination aliases. The source file must remain unchanged while encrypt_file() is reading it.

## Security limitations

- No forward secrecy: the stream key is encapsulated to the recipient's ML-KEM public key. Later compromise of that long-lived recipient private key can expose recorded containers addressed to it.
- No replay database: callers must persist and enforce stream-ID and application-object replay policy.
- No identity, authorization, tenant isolation, revocation, key rotation, HSM/KMS, backup, or recovery service.
- No traffic-analysis protection: sizes, chunk timing, and the public header remain observable.
- No live-media packet recovery, congestion control, jitter buffer, loss concealment, or retransmission.
- Python/backend key material is not guaranteed to be zeroized from memory.
- No independent cryptographic audit, FIPS 140-3 validation, constant-time audit of the full application, or end-to-end formal proof is claimed.

For real-time media, use a standardized media framing and transport profile such as SFrame (RFC 9605) and SRTP (RFC 7714), with a separately reviewed key-management integration. For group membership, epoch transitions, forward secrecy, and post-compromise security, use a conforming MLS implementation (RFC 9420). SIRM Stream Container must not be repurposed as a packet protocol.

Normative references:
- [NIST SP 800-38D, Sections 5.2, 8.2.1 and 8.3, and Appendix B](https://doi.org/10.6028/NIST.SP.800-38D) — GCM per-invocation bounds, deterministic IV construction, invocation limits and authentication assurance.
- [NIST FIPS 203](https://doi.org/10.6028/NIST.FIPS.203) — ML-KEM-1024.
- [NIST FIPS 204](https://doi.org/10.6028/NIST.FIPS.204) — ML-DSA-87.
