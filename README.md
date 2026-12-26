# SIRM-Security

POST-QUANTUM CRYPTOGRAPHY / SIGNED EVIDENCE / SECURITY CONTROLS

SIRM-Security is the cryptographic security layer for the RFT-SIRM research and software ecosystem. Its first implementation provides standardized post-quantum primitives for signing evidence and protecting application payloads.

## Cryptographic baseline

The initial implementation is built on standardized algorithms rather than a new, unreviewed construction:

- **ML-DSA-65** (NIST FIPS 204) for post-quantum digital signatures.
- **ML-KEM-768** (NIST FIPS 203) for post-quantum key establishment.
- **HKDF-SHA-256** for domain-separated key derivation.
- **AES-256-GCM** for authenticated payload encryption.

The implementation uses the maintained `cryptography` library for the standardized primitives. SIRM-Security does not implement lattice arithmetic, signature schemes, or a KEM from scratch.

## Integration targets

- **SIRM-Core:** detached signatures for canonical audit-ledger entries.
- **ARITHION:** detached signatures for exact proof-object and certificate bytes.
- **RFT-SIRM services:** reusable KEM-based payload protection and explicit verification policy.

These adapters do not alter the source projects' verification semantics. A valid signature authenticates bytes and a signing key; it does not independently prove the mathematical truth of a signed claim.

## Security boundary

SIRM-Security is under active development. Its initial release is a cryptographic library, not a network gateway, TLS termination service, identity provider, HSM, or production key-management system. It does not claim that an experimental SU(2) or Sierpiński construction is quantum-resistant.

The threat model, key-handling constraints, supported algorithms, and integration limitations are documented in this repository. Production deployment requires independent cryptographic review, operational key management, and a separately assessed integration design.

## Project status

The project is being built in staged, testable increments. The first milestone establishes the standardized post-quantum signature and KEM primitives, strict message formats, adversarial tests, and automated security checks. Broader zero-trust and ecosystem-wide rollout are subsequent milestones.
