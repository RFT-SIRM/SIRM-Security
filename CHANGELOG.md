# Changelog

All notable changes to SIRM-Security are recorded here.

## 0.1.0rc2 — Streaming release candidate

- Add SIRM Stream Container v1 for bounded-memory encryption and sender-authenticated archival of large ordered byte streams.
- Add a signed initialization header, ML-KEM-1024/HKDF-SHA-256 key derivation, per-record AES-256-GCM protection, strict sequence validation and a signed final manifest.
- Add stream round-trip, empty-stream, short-I/O, tampering, replay/order, truncation, trailing-data and large-payload tests.
- Document the distinction between ordered archival streams and real-time media protocols, with SFrame, SRTP, MLS and hybrid TLS integration boundaries.
- Define independent audit, fuzzing, interoperability, key-management and performance gates. The new container is not yet independently audited or approved for production use.
## 0.1.0rc1 — Release candidate

- Establish the category-five cryptographic profile using ML-KEM-1024 and ML-DSA-87.
- Add HKDF-SHA-256 and AES-256-GCM application envelope protection.
- Add signed-and-sealed payload composition with recipient and associated-data signature binding, verified before payload release.
- Validate SIRM-Core schema v1 audit rows and their request/response digests and row hash before signing.
- Add byte-preserving signatures for ARITHION proof-object v2.
- Document mathematical construction, protocol fields, user workflow, threat model, key lifecycle and release blockers.
- The release candidate is not a production cryptographic certification or an unconditional security guarantee.
