<h1 align="center">SIRM-Security</h1>

<p align="center"><strong>POST-QUANTUM KEY ESTABLISHMENT / DIGITAL SIGNATURES / EVIDENCE PROTECTION</strong></p>

<table width="100%" border="0" cellspacing="0" cellpadding="0">
  <tbody>
    <tr>
      <td width="20%" align="center" valign="middle"><a href="docs/THREAT_MODEL.md"><img src="docs/badges/pqc.svg" alt="Post-quantum security layer" width="151" height="31"></a></td>
      <td width="20%" align="center" valign="middle"><a href="https://doi.org/10.6028/NIST.FIPS.203"><img src="docs/badges/ml-kem-1024.svg" alt="ML-KEM-1024 category five" width="151" height="31"></a></td>
      <td width="20%" align="center" valign="middle"><a href="https://doi.org/10.6028/NIST.FIPS.204"><img src="docs/badges/ml-dsa-87.svg" alt="ML-DSA-87 category five" width="151" height="31"></a></td>
      <td width="20%" align="center" valign="middle"><a href="docs/MATHEMATICAL_FOUNDATIONS.md"><img src="docs/badges/hkdf-sha256.svg" alt="HKDF SHA-256" width="151" height="31"></a></td>
      <td width="20%" align="center" valign="middle"><a href="docs/PROTOCOL_SPEC.md"><img src="docs/badges/aes-256-gcm.svg" alt="AES-256-GCM" width="151" height="31"></a></td>
    </tr>
    <tr>
      <td width="20%" align="center" valign="middle"><a href="docs/USER_GUIDE.md"><img src="docs/badges/signed-envelope.svg" alt="Signed and sealed message" width="151" height="31"></a></td>
      <td width="20%" align="center" valign="middle"><a href="docs/PROTOCOL_SPEC.md#6-sirm-core-audit-row"><img src="docs/badges/audit-signing.svg" alt="SIRM-Core audit signing" width="151" height="31"></a></td>
      <td width="20%" align="center" valign="middle"><a href="docs/PROTOCOL_SPEC.md#7-arithion-proof-objects"><img src="docs/badges/arithion-signing.svg" alt="ARITHION proof signing" width="151" height="31"></a></td>
      <td width="20%" align="center" valign="middle"><a href="https://github.com/RFT-SIRM/SIRM-Security/actions"><img src="docs/badges/ci-codeql.svg" alt="CI and CodeQL" width="151" height="31"></a></td>
      <td width="20%" align="center" valign="middle"><a href="LICENSE"><img src="docs/badges/license.svg" alt="BUSL-1.1 source available" width="151" height="31"></a></td>
    </tr>
  </tbody>
</table>

<p align="center">
  <strong>Release candidate:</strong> 0.1.0rc2<br>
  <strong>Cryptographic profile:</strong> NIST security category 5 parameter sets
</p>

SIRM-Security is the cryptographic protection layer for the RFT-SIRM software and mathematical-evidence ecosystem. It combines standardized post-quantum primitives with strict, versioned application envelopes and byte-preserving signatures for audit records and mathematical proof artifacts.

The project does not claim that any implementation is impossible to break. NIST describes ML-KEM and ML-DSA as believed secure against adversaries with large-scale quantum computers; that is a standards-based security assessment, not an unconditional guarantee. The implementation, key lifecycle, platform, deployment and application protocol remain part of the security boundary.

## Cryptographic profile

| Purpose | Algorithm | Standard / profile |
|---|---|---|
| Post-quantum key establishment | **ML-KEM-1024** | NIST FIPS 203, security category 5 |
| Post-quantum digital signatures | **ML-DSA-87** | NIST FIPS 204, security category 5 |
| Key derivation | HKDF-SHA-256 | RFC 5869 |
| Authenticated encryption | AES-256-GCM | 256-bit key, 96-bit nonce, 128-bit authentication tag |
| Key identifiers and content digests | SHA-256 | Domain-specific identifiers and integrity digests |

ML-KEM is a key-encapsulation mechanism, not an encryption algorithm by itself. SIRM-Security derives a purpose-specific symmetric key from its shared secret and uses AES-256-GCM for payload encryption. ML-DSA signs the original payload bytes and binds the signature to a protocol context.

The category-five designation refers to the NIST parameter-set security category. It is not a proof of absolute security and should not be restated as an exact number of bits of quantum attack cost.

## What the package provides

- **Recipient-bound payload protection:** ML-KEM-1024, HKDF-SHA-256 and AES-256-GCM with authenticated envelope metadata.
- **Detached digital signatures:** ML-DSA-87 signatures with protocol-domain separation, payload digest and public-key identifier.
- **Signed-and-sealed messages:** the sender signature binds the payload to the recipient key identifier and application associated data; the recipient decrypts and verifies before the API releases the payload.
- **SIRM-Core audit signing:** validates the actual SIRM-Core ledger row schema, response digest and row hash before signing the complete row.
- **ARITHION proof-object signing:** signs the original proof-object v2 bytes without parsing or reserializing them. Proof validity remains the responsibility of ARITHION's named proof kernel and independent verifier.
- **Signed streaming containers:** bounded-memory encryption of large ordered streams, with a signed session header, per-record AES-256-GCM authentication and a signed final manifest. This is an archival container, not a live-media transport.

A public-key fingerprint is a lookup identifier, not proof of a real-world identity. The application must obtain and authenticate the sender's public key through a separate trust mechanism.

## Installation

Python 3.11 or later is required. For the current release candidate, install from the repository checkout:

```bash
git clone https://github.com/RFT-SIRM/SIRM-Security.git
cd SIRM-Security
python -m pip install .
```

For a reproducible installation, check out the exact commit associated with the release candidate before installing.

The package depends on `cryptography` 50.0.2 through 51.x. ML-KEM and ML-DSA API availability depends on the active cryptographic backend. The `cryptography` project documents support with OpenSSL 3.5 or later and with AWS-LC/BoringSSL backends. SIRM-Security wraps unsupported-backend failures as `KEMError` or `SignatureError`; it does not substitute a weaker algorithm. Installing the Python package alone does not certify the backend or its deployment.

For tests and development:

```bash
python -m pip install -e ".[test]"
python -m pytest -q
ruff check src tests
```

## Minimal signed-and-sealed example

```python
from sirm_security import KEMPrivateKey, SigningKey, open_and_verify, sign_and_seal

sender_signing_key = SigningKey.generate()
recipient_private_key = KEMPrivateKey.generate()

record = b"exact evidence bytes"
associated_data = b"application=research;record=42"

envelope = sign_and_seal(
    sender_signing_key,
    recipient_private_key.public_key,
    record,
    associated_data=associated_data,
)

received = open_and_verify(
    recipient_private_key,
    envelope.to_bytes(),
    sender_signing_key.public_key,
    associated_data=associated_data,
)

assert received == record
```

In a real deployment, do not trust a sender public key merely because it was passed to this function. Authenticate the key through an approved identity, certificate, provisioning or key-transparency process. Add a unique message identifier and enforce replay policy at the application layer.

See the [user guide](docs/USER_GUIDE.md) for key handling and the audit/proof adapters.

## Mathematical and protocol specification

- [Mathematical foundations](docs/MATHEMATICAL_FOUNDATIONS.md) — KEM correctness, HKDF, authenticated encryption, signature input and parameter sizes.
- [Protocol specification](docs/PROTOCOL_SPEC.md) — canonical envelope fields, associated-data binding, versioning and integration formats.
- [Threat model](docs/THREAT_MODEL.md) — covered attacks, assumptions and excluded guarantees.
- [Key management](docs/KEY_MANAGEMENT.md) — keys, seeds, rotation and operational requirements.
- [Release readiness](docs/RELEASE_READINESS.md) — tested properties and remaining production gates.
- [Stream Container v1](docs/STREAM_CONTAINER_SPEC.md) — binary format, signatures, record sequencing and security limits.
- [Streaming architecture](docs/STREAMING_ARCHITECTURE.md) — separation of archival streams and real-time media.
- [Real-time media profile](docs/REALTIME_MEDIA.md) — SFrame, SRTP, TLS and MLS integration boundaries.
- [Stream benchmarking](docs/STREAM_BENCHMARKING.md) — reproducible performance test plan.

## Large-file streaming

SIRM-Security includes an ordered stream-container API for large files and archival byte streams. It uses a fresh ML-KEM-1024 encapsulation per container, HKDF-SHA-256, AES-256-GCM records, an ML-DSA-87 signed header and a signed final manifest. The implementation buffers one chunk at a time rather than loading the complete object into memory.

Example:

    from sirm_security import decrypt_stream, encrypt_stream

    with open('camera.mp4', 'rb') as source, open('camera.sirm', 'wb') as target:
        encrypt_stream(source, target, recipient_kem_public_key, sender_signing_key,
                       associated_data=b'asset=camera-17;tenant=research')

    with open('camera.sirm', 'rb') as source, open('camera.mp4.partial', 'wb') as target:
        summary = decrypt_stream(source, target, recipient_kem_private_key, trusted_sender_verification_key,
                                 associated_data=b'asset=camera-17;tenant=research')
    # Publish the temporary output only after decrypt_stream returns successfully.

The current container limit is 32 GiB per independently encapsulated stream. Decryption writes individually authenticated chunks before it can verify the mandatory final manifest; therefore the output must remain quarantined until the function returns successfully. This profile does not provide forward secrecy, replay storage, key management, media packet loss recovery, jitter buffering, or real-time congestion control.

For live media, the intended integration is SFrame (RFC 9605) and/or SRTP (RFC 7714), with a separately reviewed key-management layer. For group key evolution, use a conforming MLS implementation (RFC 9420). SIRM-Security does not yet implement WebRTC, SFrame, SRTP or MLS.

See [Stream Container v1](docs/STREAM_CONTAINER_SPEC.md), [Streaming architecture](docs/STREAMING_ARCHITECTURE.md), [Real-time media profile](docs/REALTIME_MEDIA.md), [Fuzzing guide](docs/FUZZING.md), and [Benchmarking plan](docs/STREAM_BENCHMARKING.md). The reproducible benchmark is available at `benchmarks/benchmark_stream.py`.

## Security boundaries

SIRM-Security is a cryptographic library and application-envelope implementation. It is **not** a complete secure-channel protocol, TLS replacement, identity provider, certificate authority, HSM, key-management service, VPN or network gateway.

The current release candidate does not provide:

- hardware-backed custody, secure enclaves, key recovery, revocation or managed rotation;
- sender identity discovery, authorization, tenant isolation or peer authentication;
- built-in replay detection or forward secrecy for a long-lived recipient decapsulation key;
- live WebRTC/SFrame/SRTP transport, MLS group management, media retransmission or congestion control;
- protection after compromise of the endpoint holding a private key;
- constant-time or side-channel certification of the full Python application;
- FIPS 140-3 module validation or an independent cryptographic audit.

The signed-and-sealed API authenticates message bytes only after the caller supplies a trusted verification key. The SIRM-Core adapter validates a single entry's self-hash; it does not replace verification of the complete SQLite hash chain. The ARITHION adapter signs bytes; it does not prove that the proof object's premises are true or run its proof kernel.

The threat model and mathematical specification explicitly preserve these limits. A successful test suite demonstrates tested implementation behavior, not a proof of cryptographic security.

## Standards watch

NIST's FIPS 203 publication has a planning note about an issue to be corrected in a future revision. FIPS 204 also has a planning note about minor issues for a future revision. NIST SP 800-38D is also under revision. SIRM-Security tracks the standards and errata rather than treating a published FIPS or mode-of-operation document as frozen forever.

Standards:
- [NIST FIPS 203 — ML-KEM](https://doi.org/10.6028/NIST.FIPS.203)
- [NIST FIPS 204 — ML-DSA](https://doi.org/10.6028/NIST.FIPS.204)
- [NIST SP 800-227 — Recommendations for Key-Encapsulation Mechanisms](https://doi.org/10.6028/NIST.SP.800-227)
- [RFC 5869 — HKDF](https://www.rfc-editor.org/rfc/rfc5869)
- [NIST SP 800-38D — GCM and GMAC](https://doi.org/10.6028/NIST.SP.800-38D) — the stream container uses the deterministic 96-bit IV construction in Section 8.2.1.

## Licensing

SIRM-Security is distributed under **Business Source License 1.1 (BUSL-1.1)**. It is source-available, not an Open Source license. The current license has `Additional Use Grant: None`; it permits non-production use and does not grant general production-use rights. Production use requires a separate commercial license or other written grant from the licensor. On the stated Change Date, or the fourth anniversary of the first public distribution of a specific version, whichever comes first, the license converts to GPL-2.0-or-later.

See [LICENSE](LICENSE). Do not infer production permission from public visibility or from the ability to install the package.

## Author

**Evgeny Zaprudnov**  
ORCID: [0009-0007-8052-390X](https://orcid.org/0009-0007-8052-390X)  
Research programme: [RFT-SIRM](https://github.com/RFT-SIRM)
