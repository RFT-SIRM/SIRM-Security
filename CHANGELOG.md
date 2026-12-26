# Changelog

All notable changes to SIRM-Security are recorded here.

## 0.1.0rc2 — Streaming release candidate ([GitHub Release](https://github.com/RFT-SIRM/SIRM-Security/releases/tag/v0.1.0-rc.2))

Published 2026-12-26 · [Zenodo version DOI](https://doi.org/10.5281/zenodo.25647327) · [Concept DOI](https://doi.org/10.5281/zenodo.25647326).

- Add SIRM Stream Container v1 for bounded-memory encryption and sender-authenticated archival of large ordered byte streams.
- Add a signed initialization header, ML-KEM-1024/HKDF-SHA-256 key derivation, per-record AES-256-GCM protection, strict sequence validation and a signed final manifest.
- Add stream round-trip, empty-stream, short-I/O, tampering, replay/order, truncation, trailing-data and large-payload tests.
- Add atomic file helpers that quarantine plaintext until full-stream verification succeeds and preserve existing destinations by default.
- Add Hypothesis property tests for arbitrary payload round trips and arbitrary single-bit corruption, plus release-metadata and README-link consistency tests.
- Add Atheris coverage-guided fuzzing for the stream record parser, with a dedicated scheduled/manual workflow and retained corpus/crash artifacts.
- Add Hypothesis checks for arbitrary short headers and truncation points, and a 64-MiB file round trip with incremental digest verification.
- Document the deterministic 96-bit GCM IV invocation limits and a conservative per-container GHASH block budget; constrain the benchmark size to the 32-GiB format limit.
- Emit machine-readable benchmark JSON with runner, Python/backend, parameters, per-run times, medians, throughput and digest-verification data.
- Add a GitHub Actions benchmark matrix comparing 64, 256 and 1024-KiB chunks on the same runner class, with retained result artifacts and benchmark-report smoke tests.
- Add a regression test that recomputes the per-container GCM invocation and aggregate GHASH block budget from the implementation constants.
- Test the minimum declared cryptography backend (50.0.2) separately from the current dependency resolution, including dependency consistency and vulnerability checks.
- Upgrade the fuzz artifact uploader to the Node 24-based, immutable-pinned upload-artifact v7.0.2 action.
- Expand CI to test the installed wheel, audit third-party dependencies without attempting to look up the unpublished local package, and test Python 3.13 on macOS and Windows.
- Pin checkout and Python setup actions to verified immutable commit SHAs; Dependabot continues to manage action updates.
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
