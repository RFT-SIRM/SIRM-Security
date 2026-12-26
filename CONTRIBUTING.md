# Contributing

## Development requirements

- Python 3.11 or later.
- Install the project and test dependencies with `python -m pip install -e ".[test]"`.
- Run `ruff check src tests` and `pytest -q` before submitting a change.

## Engineering rules

1. Use standardized cryptographic primitives from maintained libraries. Do not implement a signature scheme, KEM, block cipher, hash function, or random-number generator in project code.
2. Treat parsers and serialized envelopes as hostile-input boundaries. Enforce explicit size, type, and canonical-encoding rules.
3. Keep algorithm identifiers, protocol contexts, and serialization versions explicit. Do not silently downgrade or guess an algorithm.
4. Do not log private keys, KEM shared secrets, plaintext payloads, or credential material.
5. Add negative tests for malformed inputs, altered messages, substituted keys, and authentication failures.
6. Keep integrations with ARITHION and SIRM-Core byte-preserving. Cryptographic verification must not be presented as proof-kernel verification.
7. Document assumptions and non-goals. Do not describe an experimental construction as post-quantum secure without independent cryptanalysis and a standardization basis.

## Changes

Keep changes focused. Update the relevant documentation and changelog when behavior or a security boundary changes. Public APIs must have tests for both successful and rejected operations.
