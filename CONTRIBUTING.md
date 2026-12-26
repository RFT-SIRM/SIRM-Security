# Contributing

## Development requirements

- Python 3.11 or later.
- A `cryptography` backend that supports ML-KEM-1024 and ML-DSA-87.
- Install with `python -m pip install -e ".[test]"`.
- Run `ruff check src tests` and `python -m pytest -q`.

## Engineering rules

1. Use standardized cryptographic primitives from maintained libraries. Do not implement a signature scheme, KEM, block cipher, hash function or random-number generator in project code.
2. Treat parsers and serialized envelopes as hostile-input boundaries. Enforce explicit size, type, version and canonical-encoding rules.
3. Keep algorithm identifiers, protocol contexts and serialization versions explicit. Never silently downgrade or guess an algorithm.
4. Do not log private keys, seeds, shared secrets, plaintext payloads or credential material.
5. Add negative tests for malformed inputs, altered messages, substituted keys and authentication failures.
6. Keep SIRM-Core and ARITHION integrations byte-preserving. Signature verification must not be represented as proof-kernel verification.
7. Document assumptions and non-goals. Do not describe a standardized algorithm as impossible to break or an experimental construction as post-quantum secure without independent cryptanalysis.
8. Do not change licensing or production-use grants without an explicit decision from the licensor.

## Changes

Keep changes focused. Update the protocol specification, threat model, changelog and tests when a security boundary or behavior changes. Public APIs must have tests for accepted and rejected operations.
