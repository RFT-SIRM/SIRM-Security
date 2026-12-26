# Threat Model

## Assets

- Integrity and origin authentication of signed audit records and proof artifacts.
- Confidentiality and integrity of application payloads protected with the KEM-based envelope.
- ML-DSA private signing seeds and ML-KEM private decapsulation seeds.
- Protocol context, algorithm identifiers, key identifiers, and envelope metadata.
- Reproducibility of verification decisions.

## Adversaries

The implementation assumes an attacker may:

- read, replace, truncate, reorder, replay, or inject serialized messages;
- submit malformed JSON, base64, keys, signatures, KEM ciphertexts, and associated data;
- substitute a public key or attempt to reuse a signature in another protocol context;
- observe ciphertexts, KEM ciphertexts, public keys, signatures, and message metadata;
- trigger repeated verification, encapsulation, and decryption operations.

The implementation does not assume that a remote peer is trustworthy merely because it can reach an API.

## Security objectives

- A signature is accepted only for the exact payload bytes, expected public key, algorithm, and protocol context.
- An encrypted envelope is accepted only when the KEM-derived key and AES-GCM authentication tag validate for the expected recipient and associated data.
- Serialized formats have one canonical representation and explicit version and algorithm identifiers.
- Invalid or substituted data is rejected without returning plaintext.
- Private-key material is not written to disk by the library.

## Cryptographic construction

The initial profile uses ML-DSA-65 (FIPS 204) for signatures and ML-KEM-768 (FIPS 203) for key establishment. The KEM shared secret is expanded with HKDF-SHA-256 and used with AES-256-GCM. The project delegates primitive operations to the maintained `cryptography` package.

The KEM envelope is an application-level construction. Its protocol format and implementation require independent review before production use. It is not a replacement for TLS 1.3, an authenticated key-exchange protocol, or a complete secure-channel design.

## Assumptions

- The underlying cryptographic implementation and supported platform backend correctly implement the standardized algorithms.
- The operating system and process that hold a private key are not already compromised.
- The caller validates the identity and provenance of public keys before trusting them.
- Applications choose unique, meaningful contexts and correctly supply associated data.
- Entropy supplied by the platform is suitable for cryptographic key generation and nonces.

## Out of scope

- HSM integration, secure enclaves, key backup, revocation, rotation services, certificate authorities, and remote attestation.
- Authentication of peer identities, authorization, tenancy, rate limiting, API gateway behavior, and network ingress.
- TLS termination and deployment-specific transport security.
- Side-channel resistance of the full host application.
- Availability under denial-of-service attacks.
- A claim that SU(2), Sierpiński, or other RFT invariants constitute a standardized or independently reviewed post-quantum primitive.

## Evidence boundary

Passing tests demonstrates that the implementation satisfies the tested software properties. It does not constitute a cryptographic proof, formal verification of the implementation, certification, or an independent security audit.
