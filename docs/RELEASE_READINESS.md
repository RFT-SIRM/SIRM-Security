# Release Readiness

## Candidate

- Package version: `0.1.0rc2`
- License: BUSL-1.1, Additional Use Grant: None
- Algorithms: ML-KEM-1024 and ML-DSA-87
- Documentation: README, mathematical foundations, protocol, user guide, threat model and key-management policy

## Verified in the current development line

The repository CI and CodeQL workflows are required release gates. The CI matrix tests CPython 3.11 through 3.15 on Linux, and Python 3.13 on macOS and Windows. Quality checks include Ruff, source/wheel build, testing the installed wheel, strict pip-audit of third-party dependencies, and Hypothesis-based stream properties. The signed-message tests cover successful decrypt-and-verify, sender-key substitution and associated-data substitution. The audit adapter tests use the SIRM-Core v1 ledger row structure.

The result links and commit SHA for each final candidate must be recorded only after that exact commit completes every required workflow successfully.

## Additional stream-container gates

The 0.1.0rc2 candidate adds an ordered archival stream container with a signed session header, record-level AEAD, signed final manifest, bounded-memory stream API and atomic file helpers. The file helpers do not publish plaintext until the full stream verifies and preserve existing destinations unless replacement is explicit. Their behavior is tested on the Linux, macOS and Windows CI runners; CI success is necessary but not sufficient for release.

Before production use of the stream container, require an independent review of the KEM/HKDF context, the deterministic 96-bit GCM IV construction, invocation and data-volume bounds, AEAD associated data, signature binding, framing and parser state machine; continued fuzzing and property-based testing; an independent second implementation and cross-implementation test vectors; large-object soak and resource-exhaustion tests; and measured performance on documented hardware. The included benchmark script is a measurement tool, not a throughput certification.

A production real-time media profile remains a separate project gate. It requires selected SFrame/SRTP/WebRTC profiles, a reviewed key-management integration, two-implementation interoperability, packet-loss/reordering/MTU/congestion testing and group-key lifecycle validation if MLS is used. The stream container is not a live-media transport.
## Blockers before production use

1. Independent cryptographic design and implementation review by qualified reviewers, including nonce uniqueness, total AES-GCM key usage and multi-message authentication bounds.
2. Operational key custody, distribution, rotation, recovery and revocation.
3. A trust and identity model for sender public keys.
4. Durable anti-replay protection and an explicit forward-secrecy strategy.
5. Deployment gateway, TLS, authentication, authorization, tenant isolation and monitoring.
6. Platform/backend support checks for every supported operating environment.
7. FIPS 140-3/CAVP validation if a procurement, regulatory or customer requirement calls for it.
8. A license decision: BUSL-1.1 with Additional Use Grant `None` does not grant general production use. Obtain a separate commercial license or a different written grant before production deployment.

## Standards maintenance

NIST FIPS 203 and FIPS 204 pages currently include planning notes about errata or future revisions. The release process must monitor these notices and the NIST SP 800-38D revision, assess changes and update the dependency/profile only with reviewed compatibility changes.

## Release statement

A successful CI or CodeQL run is not a cryptographic audit. This project must not be described as unbreakable, formally verified end-to-end, FIPS-validated, a secure-channel replacement, or production-approved unless each relevant claim is independently established.
