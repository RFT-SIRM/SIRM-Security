"""Post-quantum signing and payload protection for RFT-SIRM software."""

from .integrations import (
    ARITHION_PROOF_CONTEXT,
    SIRM_AUDIT_CONTEXT,
    sign_arithion_proof_object,
    sign_sirm_audit_entry,
    verify_arithion_proof_object,
    verify_sirm_audit_entry,
)
from .kem import (
    KEM_ALGORITHM,
    KEMEncapsulation,
    KEMPrivateKey,
    KEMPublicKey,
    SealedMessage,
    derive_key,
)
from .signatures import (
    SIGNATURE_ALGORITHM,
    SignatureEnvelope,
    SigningKey,
    VerificationKey,
)

__all__ = [
    "ARITHION_PROOF_CONTEXT",
    "KEM_ALGORITHM",
    "KEMEncapsulation",
    "KEMPrivateKey",
    "KEMPublicKey",
    "SIRM_AUDIT_CONTEXT",
    "SIGNATURE_ALGORITHM",
    "SealedMessage",
    "SignatureEnvelope",
    "SigningKey",
    "VerificationKey",
    "derive_key",
    "sign_arithion_proof_object",
    "sign_sirm_audit_entry",
    "verify_arithion_proof_object",
    "verify_sirm_audit_entry",
]
