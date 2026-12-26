# Release Readiness

## Candidate

- Package version: `0.1.0rc2`
- License: BUSL-1.1, Additional Use Grant: None
- Algorithms: ML-KEM-1024 and ML-DSA-87
- Documentation: README, mathematical foundations, protocol, user guide, threat model and key-management policy

## Verified in the current development line

The repository CI and CodeQL workflows are release-process gates, but GitHub branch protection does not currently enforce them. The CI matrix tests CPython 3.11 through 3.15 on Linux, and Python 3.13 on macOS and Windows. Quality checks include Ruff over the source, tests, benchmarks and fuzz harness; source/wheel build; testing the installed wheel; strict pip-audit of declared runtime dependencies; Hypothesis-based stream properties; and a separate Python 3.13 job that pins the minimum declared cryptography backend (50.0.2), runs pip-check/audit, and executes the complete test suite. The signed-message tests cover successful decrypt-and-verify, sender-key substitution and associated-data substitution. The audit adapter tests use the SIRM-Core v1 ledger row structure.

The result links and commit SHA for each final candidate must be recorded only after that exact commit completes every required workflow successfully. The quality job also retains the tested wheel, source distribution and `SHA256SUMS` as a commit-specific Actions artifact for 30 days. Use the artifact from the exact final candidate commit when attaching release assets. This is a CI artifact with checksums, not a signed provenance attestation.

## Additional stream-container gates

The 0.1.0rc2 candidate adds an ordered archival stream container with a signed session header, record-level AEAD, signed final manifest, bounded-memory stream API and atomic file helpers. The file helpers do not publish plaintext until the full stream verifies and preserve existing destinations unless replacement is explicit. Their behavior is tested on the Linux, macOS and Windows CI runners. The ordinary CI suite also verifies a 64-MiB file round trip with incremental digest checking, random truncation points and arbitrary short headers. A dedicated Atheris/libFuzzer workflow runs on relevant parser changes, weekly and manually. The initial completed fuzz run is recorded at [run 51892600177](https://github.com/RFT-SIRM/SIRM-Security/actions/runs/51892600177), on commit `9e0b8661b9ebc0e8a466e8f23eb61bff1af6c90a`: it completed 1,159,862 executions in 241 seconds without an unexpected exception, and the corpus artifact was retained. The stream parser, fuzz target and workflow have not changed since that tested commit in the current main history. This is a clean bounded run, not proof of parser safety or a substitute for continued fuzzing. The 64-MiB test is not a substitute for a full 32-GiB soak.

Before production use of the stream container, require an independent review of the KEM/HKDF context, the deterministic 96-bit GCM IV construction, invocation and data-volume bounds, AEAD associated data, signature binding, framing and parser state machine; continued fuzzing and property-based testing; an independent second implementation and cross-implementation test vectors; full 32-GiB boundary/soak and resource-exhaustion tests; and measured performance on documented hardware. The 64-MiB CI round trip is an interoperability and file-path smoke test, not a maximum-size soak. The new Atheris workflow is configured for a four-minute run on relevant parser changes, weekly and manually; its completed run evidence must be recorded before a stable release. The benchmark script and automated GitHub Actions matrix provide reproducible, runner-specific measurements and are not a throughput certification. Before selecting a production chunk size, repeat the comparison on the deployment hardware, storage and cryptographic backend.

A production real-time media profile remains a separate project gate. It requires selected SFrame/SRTP/WebRTC profiles, a reviewed key-management integration, two-implementation interoperability, packet-loss/reordering/MTU/congestion testing and group-key lifecycle validation if MLS is used. The stream container is not a live-media transport.
## Blockers before production use

1. Independent cryptographic design and implementation review by qualified reviewers, including nonce uniqueness, total AES-GCM key usage and multi-message authentication bounds. The aggregate GHASH block budget is also asserted in CI against the concrete format constants.
2. Operational key custody, distribution, rotation, recovery and revocation.
3. A trust and identity model for sender public keys.
4. Durable anti-replay protection and an explicit forward-secrecy strategy.
5. Deployment gateway, TLS, authentication, authorization, tenant isolation and monitoring.
6. Platform/backend support checks for every supported operating environment.
7. FIPS 140-3/CAVP validation if a procurement, regulatory or customer requirement calls for it.
8. A license decision: BUSL-1.1 with Additional Use Grant `None` does not grant general production use. Obtain a separate commercial license or a different written grant before production deployment.

## Repository governance

The `main` branch currently has no branch-protection rule and no required status checks. This permits direct pushes and does not enforce the CI/CodeQL gates at the GitHub ref level. Enabling required pull requests and checks is recommended for a collaborative production workflow, but changes the current direct-to-main process and has deliberately not been enabled here. Commits produced through the current integration are unsigned; configure and verify repository commit signing before treating provenance as a release control.

## Standards maintenance

Standards maintenance is an active release gate. NIST FIPS 203 has a planning note dated 17 November 2025 concerning an issue to be corrected in a future update; FIPS 204 has a planning note dated 31 July 2026 referring to minor issues. The errata spreadsheets must be reviewed for impact before a stable release; their exact impact on the selected ML-KEM-1024 and ML-DSA-87 operations has not been independently established here. NIST published a second pre-draft call for comments for SP 800-38D Revision 1 on 1 June 2026, with the comment period closing 31 July 2026. NIST stated that an initial draft was not yet available at that stage. The current final SP 800-38D (2007) therefore remains the basis for the documented GCM usage budget. Reassess the cryptographic profile when the revision draft and final errata are published.

## Release statement

A successful CI or CodeQL run is not a cryptographic audit. This project must not be described as unbreakable, formally verified end-to-end, FIPS-validated, a secure-channel replacement, or production-approved unless each relevant claim is independently established.
