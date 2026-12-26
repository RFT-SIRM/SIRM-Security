# Mathematical Foundations

## 1. Security profile and scope

The release-candidate profile combines the category-five parameter sets standardized in NIST FIPS 203 and FIPS 204:

- ML-KEM-1024 for recipient key establishment;
- ML-DSA-87 for digital signatures.

These are standardized lattice-based post-quantum algorithms. NIST describes ML-KEM and ML-DSA as believed secure against adversaries equipped with large-scale quantum computers. The standards do not establish an unconditional guarantee, and they do not prove this Python package or an application deployment secure.

NIST security category 5 is a parameter-set classification. It is not a theorem that the whole product has an exact fixed number of bits of quantum security.

## 2. ML-KEM-1024

A key-encapsulation mechanism has three algorithms:

[
(ek,dk) leftarrow operatorname{KeyGen}()
]

[
(K,c) leftarrow operatorname{Encaps}(ek)
]

[
K' leftarrow operatorname{Decaps}(dk,c)
]

For a correctly generated encapsulation, the correctness condition is:

[
K'=K.
]

Here, (ek) is the public encapsulation key, (dk) is the private decapsulation key, (c) is the transmitted KEM ciphertext and (K) is the shared secret. ML-KEM security is based on the assumed computational hardness of Module Learning with Errors (MLWE), as specified by FIPS 203.

ML-KEM-1024 parameter sizes used by this implementation:

| Object | Size |
|---|---:|
| Public encapsulation key | 1,568 bytes |
| KEM ciphertext | 1,568 bytes |
| Shared secret | 32 bytes |
| Raw private seed exposed by the cryptographic API | 64 bytes |

The 64-byte exported seed is a reproducible private-key seed, not the expanded internal decapsulation-key encoding. Treat it as a private key.

## 3. Domain-separated key derivation

The ML-KEM shared secret is used as input keying material to HKDF-SHA-256 (RFC 5869). For a fresh 32-byte salt:

[
operatorname{PRK} =
operatorname{HKDF!-!Extract}_{mathrm{SHA256}}(salt,K)
]

[
K_{mathrm{enc}} =
operatorname{HKDF!-!Expand}_{mathrm{SHA256}}
(operatorname{PRK},info,32).
]

The implementation uses the fixed application label:

[
info =
	exttt{"SIRM-Security/ML-KEM-1024/HKDF-SHA-256/v1\0"}
parallel
operatorname{SHA256}(ek).
]

This binds derived-key use to this protocol and the recipient public-key identifier. It does not turn the KEM into an identity-authenticated key exchange.

## 4. Authenticated payload encryption

The derived 32-byte key is used with AES-256-GCM. The implementation samples a 96-bit nonce and uses the AEAD authentication tag (128 bits).

[
(C,T)=operatorname{AES!-!256!-!GCM.Enc}
(K_{mathrm{enc}},N,P,A)
]

where (P) is the plaintext, (A) is associated data and (N) is the nonce. Decryption returns plaintext only when the authentication tag and associated data verify:

[
P=operatorname{AES!-!256!-!GCM.Dec}
(K_{mathrm{enc}},N,Cparallel T,A).
]

The authenticated header binds the algorithm identifier, envelope version, recipient key identifier, KEM-ciphertext digest, salt, nonce and digest of the external associated data. The external associated-data bytes are also included in the AEAD authentication input.

Each envelope uses a fresh ML-KEM encapsulation, a fresh HKDF salt and a fresh nonce from the operating-system CSPRNG. The application must still avoid reusing a key/nonce pair and must enforce replay policy at the message layer.

## 5. ML-DSA-87 signatures

ML-DSA-87 is the category-five parameter set specified by FIPS 204. Public parameters:

| Object | Size |
|---|---:|
| Public verification key | 2,592 bytes |
| Raw private seed exposed by the cryptographic API | 32 bytes |
| Signature | 4,627 bytes |

SIRM-Security constructs a protocol-separated message:

[
M_s =
D parallel operatorname{I2OSP}(|ctx|,2)
parallel ctx parallel payload,
]

where (D) is the fixed byte-domain label, and (ctx) is a UTF-8 context string limited to 255 bytes. It then calls the ML-DSA-87 signing operation with that context. Verification checks the same payload, context, public-key fingerprint and signature.

The context prevents signatures created for one application purpose from being silently reused as signatures for another purpose. The key identifier is the SHA-256 digest of the raw public key; it is not a statement about who owns the key.

## 6. Signed-and-sealed composition

The signed envelope applies the following composition:

1. Construct a canonical signing input that binds the payload bytes to the recipient public-key identifier and the SHA-256 digest of the associated data.
2. Sign that bound input with ML-DSA-87 and the selected protocol context.
3. Encode the payload, recipient binding, associated-data digest and detached signature in a strict, versioned inner document.
4. Encrypt and authenticate that document for the recipient with ML-KEM-1024, HKDF-SHA-256 and AES-256-GCM.
5. On receipt, decapsulate and authenticate the outer envelope.
6. Parse the canonical inner document, check its recipient and associated-data bindings, and verify the sender signature.
7. Return the application payload only after signature verification succeeds.

This is a signed-then-encrypted application envelope, not a standardized TLS or HPKE ciphersuite. It relies on the caller to authenticate the sender's public key. It does not supply forward secrecy for a long-lived recipient key or anti-replay storage.

## 7. Evidence adapters

### SIRM-Core

The audit adapter checks the v1 ledger-row field set, sequence type, request/response digest formats, response digest, optional stored-request digest and the row's own SHA-256 hash before signing its canonical row representation. A signature authenticates the row and its signing key.

The adapter does not walk the entire SQLite ledger or verify all previous-hash links. Run SIRM-Core's own full-ledger verification separately. A hash chain and a digital signature answer different questions: chain verification checks internal sequence integrity; the signature authenticates a row under a trusted public key.

### ARITHION

The ARITHION adapter signs the exact supplied proof-object v2 bytes without parsing or reserializing them. Signature verification confirms those bytes were signed by the private key corresponding to the supplied public key. It does not execute the ARITHION v0.2 proof kernel, check the independent Fraction verifier, or establish any assumptions. Those checks remain mandatory and separate.

## 8. SIRM Stream Container v1

The stream container uses one fresh ML-KEM encapsulation per independently encrypted object. Let K be the 32-byte ML-KEM shared secret, salt a fresh 32-byte salt, R the recipient public-key identifier, S the 16-byte stream identifier, and C the ML-KEM ciphertext. The data key is:

    K_s = HKDF-SHA256(K, salt, info_s, 32)

where info_s is the fixed stream domain label concatenated with R, S and SHA-256(C). This prevents the derived key from being silently reused for a different recipient, stream identifier or KEM ciphertext context.

The fixed header contains a fresh 4-byte nonce prefix P. For record sequence number i, the 96-bit AES-GCM nonce is:

    N_i = P || I2OSP(i, 8)

This uses the deterministic IV construction in NIST SP 800-38D, Section 8.2.1: P is the fixed field for the one-container key context, and the 64-bit sequence number is the invocation field. The writer uses monotonically increasing sequence numbers. Data records use indices 0 through n-1; the authenticated final record uses index n. No index is repeated under the same derived key. A container is never resumed after an interrupted write; a retry creates a fresh KEM encapsulation and derived key. The complete signed header is hashed, and each record authenticates that digest together with its record type, sequence number and plaintext length as associated data.

A ML-DSA-87 signature over the fixed header authenticates the sender and session parameters before payload processing. The final encrypted record contains the chunk count, total byte count, whole-stream SHA-256 digest and an ML-DSA-87 signature over a canonical manifest. The receiver returns a summary only after validating every record, the final counters, the digest, the final signature and end-of-file.

The implementation uses the deterministic 96-bit IV construction in NIST SP 800-38D, Sections 8.2.1 and 8.3: the 32-bit prefix is the fixed field for one container/key context and the 64-bit big-endian record sequence is the invocation field. One key is scoped to one container. At most 2^23 data records plus one final record are permitted, far below the 2^64 invocation-field capacity. The 2^32 global invocation cap in Section 8.3 applies to RBG-based IVs and deterministic IVs whose length is not 96 bits; it does not apply to an implementation that exclusively uses deterministic 96-bit IVs.

The implementation limits each container to 32 GiB of plaintext, a chunk size of 4 KiB through 1 MiB, at most 2^23 data records, and a final trailer no larger than 16 KiB. A conservative aggregate bound is 2^31 + 2^23 + 5(2^23 + 1) + (2^23 + 1) + 2^10 GHASH input blocks: total plaintext/ciphertext blocks, worst-case per-record padding, five AAD blocks per invocation (76-byte AAD), one GCM length block per invocation, and the maximum 16-KiB final trailer. This is below 2^32 blocks per key and deliberately overcounts framing; it is a project-specific cap, not a general security theorem. Each individual record is at most 1 MiB, far below the GCM per-invocation plaintext limit in NIST SP 800-38D, Section 5.2.1.1. Larger objects are divided into independently encapsulated containers. NIST published a second pre-draft call for comments on SP 800-38D Revision 1 on 1 June 2026, but said an initial draft was not yet available; reassess this design when the revision is published.

The container is ordered and archival. It rejects gaps, duplicates, reordering, truncation and trailing bytes. Its single KEM-derived key is bound to the recipient's ML-KEM key and does not provide forward secrecy. The file helpers publish destination paths only after successful end-to-end verification; direct stream callers must quarantine output themselves. Sender and recipient public-key identity, replay state, secure storage and key revocation remain external responsibilities. It is not a live video transport, SFrame, SRTP, MLS, TLS or a formal proof of the implementation.
## 9. Trusted-computing-base boundary

The standardized algorithms are supplied by the `cryptography` backend. The application-level envelope, JSON parser, key selection, identity binding, key storage, runtime, and operating system remain part of the effective trusted computing base.

This document is a mathematical description of the implemented composition. It is not a reduction proof for the full product, a machine-checked proof of the Python code, an independent cryptographic review, or a FIPS 140-3 validation.
