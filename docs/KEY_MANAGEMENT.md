# Key Management

## Key classes

- ML-DSA-65 signing keys authenticate records and artifacts.
- ML-KEM-768 decapsulation keys recover shared secrets for encrypted envelopes.
- Derived AES-256-GCM keys are short-lived data-encryption keys and must not be reused outside their intended context.

Do not reuse one key pair across signing and key establishment.

## Library behavior

Key generation occurs through the cryptographic backend. Private-key objects remain in memory. The library does not create key files, choose storage locations, or manage a key registry.

Seed-export methods are explicit interoperability and backup operations. Exported seeds are equivalent to private keys. Anyone who obtains a seed can impersonate its owner or decapsulate traffic addressed to that key.

## Operational requirements

- Prefer an HSM, managed key service, or operating-system key store for production custody.
- Restrict private-key access to the smallest possible process and operator set.
- Never commit private keys, seeds, shared secrets, plaintext, or production credentials.
- Do not place key material in logs, telemetry, crash reports, command-line arguments, or public CI artifacts.
- Maintain protected backups and a documented recovery procedure before relying on a key.
- Track key identifiers, owners, purpose, creation time, activation status, and retirement status outside the cryptographic envelope.
- Rotate keys under a documented procedure. Revoke compromised signing keys and stop using compromised KEM keys for new messages.
- Retain old public keys as required to verify historical signatures, while separately tracking whether they remain trusted.

Python does not guarantee zeroization of immutable byte strings or all copies held by an extension module. Deleting a Python reference is not a secure memory-erasure operation.

## Identity and trust

A key identifier is a hash-derived lookup value, not an identity assertion. A valid signature proves possession of the corresponding private key over the signed bytes; it does not prove who controls that key. Applications must authenticate and authorize public keys through a separate trusted process.
