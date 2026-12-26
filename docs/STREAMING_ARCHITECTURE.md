# SIRM Secure Stream Architecture

## Product scope

The streaming roadmap separates three products that share SIRM-Security's cryptographic primitives but have different protocol requirements:

1. **SIRM Vault** — bounded-memory encryption and sender-authenticated archival of large byte streams. SIRM Stream Container v1 is the first implemented building block.
2. **SIRM Stream** — real-time audio/video protection using existing media standards, with post-quantum key establishment and authentication supplied by a separately specified key-management integration.
3. **SIRM Evidence** — signed manifests and independently verifiable integrity records for completed streams and archives.

A single custom protocol must not be used for all three. File/ordered-stream semantics, real-time media packet semantics, and group membership/epoch semantics differ materially.

## Layered design

    Application / identity / authorization
                    |
          SIRM key registry and policy
                    |
          +---------+----------+
          |                    |
       SIRM Vault           SIRM Stream
    ordered archive bytes   WebRTC / RTP media path
    stream container v1    SFrame / SRTP profiles
          |                    |
          +---------+----------+
                    |
           Cryptographic backend
       ML-KEM / ML-DSA / HKDF / AEAD
                    |
               Evidence layer
    signed session descriptors and final manifests
      Merkle catalog / independent archive verifier

The diagram is a product architecture, not a claim that all components have been implemented. The only new data-plane component in this candidate is the ordered SIRM Stream Container API.

## Implemented now

- A fresh ML-KEM-1024 encapsulation per container.
- HKDF-SHA-256 with a stream-specific context.
- AES-256-GCM with one unique nonce per record, derived from a fresh nonce prefix and monotonically increasing sequence number.
- A signed initialization header, verified before decapsulation and record processing.
- Strictly ordered, individually authenticated data records.
- A signed final manifest containing whole-stream SHA-256, byte count, and record count.
- Bounded memory: O(chunk_size); one plaintext chunk and its ciphertext may coexist, plus small framing data. Supports blocking binary sources/destinations with short reads and partial writes.
- `encrypt_file()` and `decrypt_file()` write to a private temporary sibling and atomically publish only after success; existing files are preserved by default.
- Mandatory terminal record and EOF check to detect truncation and appended data.

The current hard limit is 32 GiB per container/key, with record sizes from 4 KiB to 1 MiB. Larger datasets are split into independent containers with separate KEM encapsulations and an externally signed catalog.

## Real-time media profile

Do not packetize SIRM Stream Container records onto UDP or reinterpret its sequence counter as an RTP/SFrame sequence. The current container rejects reordering and cannot tolerate missing records without failing the entire archive.

For real-time media:

- Use SFrame (RFC 9605) to encrypt/authenticate media frames or packets end-to-end.
- Use SRTP (RFC 3711) with the AES-256-GCM profile in RFC 7714 when RTP packet protection is the selected transport layer.
- Use WebRTC/DTLS-SRTP where its deployment and interoperability requirements apply. PQ/T hybrid TLS 1.3 key establishment is standardized by RFC 10024, but TLS key agreement and SFrame media key distribution are separate concerns.
- Ensure each media sender has a distinct SFrame key as required by RFC 9605; never share one sender key across independent encryptors where nonce spaces could collide.
- Handle loss, reordering, retransmission, congestion control, jitter buffering, keyframe recovery, timestamps, and track lifecycle at the media/transport layer.
- Use a conforming MLS implementation (RFC 9420) for group membership and epoch evolution when the application is genuinely group-based. Do not build a parallel bespoke ratchet without independent protocol review.

A PQ MLS ciphersuite draft published 23 December 2026 proposes ML-KEM/ML-DSA profiles, including ML-KEM-1024 + AES-256-GCM + SHA-384 + ML-DSA-87. It remains an Internet-Draft and must be tracked as evolving work, not treated as an adopted RFC or assumed to be supported by existing MLS libraries.

## Key management and trust boundaries

- The recipient KEM key and sender signing key have separate purposes and separate lifecycles.
- Key IDs are fingerprints, not identity assertions.
- Provisioning, peer identity, authorization, trust anchors, key revocation, and device identity belong to an external, explicit trust service.
- The current stream container does not have forward secrecy. Do not describe periodic reuse of a long-lived ML-KEM public key as forward secrecy.
- For group key evolution, use MLS epochs and its update/commit semantics; the application decides membership and authorization policy.
- The KEM session header is signed. The final content manifest is separately signed. Neither makes a compromised endpoint trustworthy.

## Safe file operations

The public file helpers are the recommended application API for complete files. They reject source/destination aliases, use a private same-directory temporary file, flush and fsync the completed contents, and publish only after the full encryption or decryption operation succeeds. `decrypt_file()` therefore does not expose earlier plaintext chunks if the final signature, digest, or EOF check fails. By default, publication is no-clobber; `overwrite=True` is an explicit replacement decision. No-overwrite publication relies on same-directory hard-link support. On POSIX the temporary file is mode 0600; other platforms apply their native ACLs.

The source file must remain unchanged while `encrypt_file()` reads it. The library does not create an immutable snapshot of the source.

## Performance engineering

The first optimization target is measurement, not a language rewrite. Benchmark AES-GCM backend throughput, ML-KEM encapsulation/decapsulation, ML-DSA signing/verification, chunk assembly, I/O copying, and full end-to-end throughput independently.

Record:

- hardware, operating system, CPU feature flags, cryptographic backend and package versions;
- chunk sizes and input sizes;
- throughput in MiB/s or GiB/s;
- CPU utilization and peak resident memory;
- p50/p95/p99 per-record latency;
- concurrent stream count and backpressure behavior;
- behavior under interrupted reads/writes and process restart.

Only move a measured hot path to Rust/C. Keep algorithm selection and protocol semantics in reviewed specifications, not in ad hoc performance branches. Every optimized backend must pass the same vectors, mutation tests, fuzz corpus, and interoperability tests as the reference implementation.

## Security and release gates

Before a production release of the stream container:

1. Independent review of the KEM-to-HKDF binding, nonce construction, record AAD, signed header, trailer and parser state machine.
2. Fuzzing and property-based tests for framing, truncation, trailing bytes, integer boundaries, malformed signatures and partial I/O.
3. Cross-implementation test vectors and a second independent reader/writer implementation.
4. Large-object soak tests and resource-exhaustion tests.
5. Key lifecycle, replay policy, secure storage, and operational recovery design.
6. Independent cryptographic audit and platform/backend review.

Before a production real-time media profile:

1. Select and document exact SFrame/SRTP/WebRTC profiles and key distribution protocol.
2. Demonstrate interoperability with at least two independent implementations.
3. Test packet loss, duplication, reordering, MTU fragmentation, congestion, jitter and participant churn.
4. Define per-sender media key uniqueness and key-epoch transition behavior.
5. Test group membership changes and recovery with the selected MLS implementation if MLS is used.
6. Publish measured latency, throughput, concurrency and failure-recovery results.

No production, FIPS validation, impossible-to-break, or absolute quantum-proof claim is made by this architecture.
