# Threat Model

## 1. Security objectives

SIRM-Security aims to provide:

- post-quantum key establishment using ML-KEM-1024;
- post-quantum origin authentication and integrity using ML-DSA-87;
- confidentiality and integrity for encrypted application payloads using HKDF-SHA-256 and AES-256-GCM;
- strict, versioned envelope parsing with no implicit algorithm downgrade;
- byte-exact signing for SIRM-Core audit rows and ARITHION proof objects.

## 2. Adversary capabilities

The design assumes an attacker may capture, replay, reorder, truncate, replace or inject messages; submit malformed serialized data, keys, KEM ciphertexts, signatures and associated data; substitute public keys; operate a large-scale quantum computer; and cause repeated verification or decapsulation attempts.

## 3. Security assumptions

The security profile depends on all of the following:

- the ML-KEM-1024 and ML-DSA-87 implementations correctly implement their FIPS algorithms;
- the underlying cryptographic backend and its build are trustworthy and supported;
- the cryptanalytic assumptions underlying the standardized lattice algorithms remain valid;
- the operating system and process holding private keys are not compromised;
- private keys are generated with an adequate platform random source and securely provisioned;
- callers authenticate public keys before trusting them;
- applications bind messages to unique records and enforce replay policy;
- applications use this library only for the versioned protocol it specifies.

NIST's published FIPS descriptions characterize ML-KEM and ML-DSA as believed secure against large-scale quantum adversaries. This is a risk assessment, not an unconditional guarantee or a proof about this package.

## 4. Covered protocol attacks

The implementation rejects invalid versions and algorithms, duplicate JSON members, non-canonical envelope encodings, wrong key identifiers, invalid fixed-size fields, payload changes, context substitution, recipient substitution, associated-data substitution, and altered AES-GCM ciphertexts or tags. The signed-and-sealed composition additionally binds the sender signature to the intended recipient key identifier and associated-data digest, preventing an otherwise valid signed inner message from being transplanted into a different recipient or application context.

The SIRM-Core adapter also rejects a row whose schema, request/response digest or self-hash does not match the SIRM-Core schema and canonical serialization.

## 5. Stream-container-specific properties

The ordered SIRM Stream Container adds the following objectives and parser checks:

- sender authentication of the fixed session header before KEM decapsulation;
- recipient and external associated-data binding;
- per-record AES-GCM confidentiality and integrity with sequence-bound associated data;
- strict contiguous ordering of record sequence numbers;
- a mandatory authenticated terminal record with total byte/record counters;
- a signed final manifest binding the whole-stream SHA-256 digest to the sender and session;
- rejection of truncated streams, invalid tags, wrong sender/recipient context, sequence gaps and trailing bytes;
- bounded input buffering with configured record-size limits.

Plaintext chunks are written only after their individual AEAD tags verify. A final signature or truncation failure can occur after prior authenticated chunks have been written. Applications must keep output quarantined until the complete decrypt operation succeeds.
## 6. Out of scope

The following are not provided by this release candidate:

- a complete authenticated network channel or TLS replacement;
- sender identity establishment, certificate issuance, trust-anchor management or authorization;
- replay-cache persistence, sequence coordination or idempotency;
- forward secrecy for a long-lived recipient decapsulation key;
- HSM, secure enclave, managed KMS, secure backup, recovery or revocation;
- multi-tenant isolation, transport ingress, API gateway, TLS termination or rate limiting;
- encrypted storage at rest or operating-system hardening;
- protection against memory disclosure or a compromised endpoint;
- secure erasure of temporary plaintext after uncatchable process termination or storage failure;
- formal verification of the Python implementation or its refinement to a Lean model;
- FIPS 140-3 validation, CAVP certificate or independent third-party cryptographic evaluation.

## 7. Harvest-now-decrypt-later and key compromise

ML-KEM-1024 is selected to provide a standardized post-quantum key-establishment option for data that may be collected today and attacked in the future. If a recipient's long-lived private key is later compromised, previously recorded ciphertexts addressed to that key may become decryptable. This envelope does not provide forward secrecy.

For data whose confidentiality must survive future endpoint compromise, a deployment needs a separately designed ephemeral or ratcheted key-management protocol, strict key rotation and destruction, plus independent review.

## 8. RFT-SIRM experimental research

No security claim is derived from the experimental SU(2), Sierpiński or QPU research projects. Their structures are not used as cryptographic primitives in this profile. They do not provide a post-quantum KEM or signature unless a separate standardized construction and independent cryptanalysis establish that result.

## 9. Evidence boundary

Tests and CI demonstrate only the properties they exercise. CodeQL is static analysis. pip-audit checks published dependency vulnerability data. Neither is a cryptographic proof. Neither constitutes a penetration test, side-channel analysis, source-to-model refinement proof, independent cryptographic audit, or FIPS validation.
