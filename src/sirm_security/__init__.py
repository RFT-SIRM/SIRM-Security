"""Post-quantum encryption and signature controls for RFT-SIRM software."""

from .integrations import (
    ARITHION_PROOF_CONTEXT,
    SIRM_AUDIT_CONTEXT,
    sign_arithion_proof_object,
    sign_sirm_audit_entry,
    verify_arithion_proof_object,
    verify_sirm_audit_entry,
)
from .kem import (
    ENVELOPE_ALGORITHM,
    KEM_ALGORITHM,
    AuthenticationError,
    KEMEncapsulation,
    KEMError,
    KEMPrivateKey,
    KEMPublicKey,
    SealedMessage,
    derive_key,
)
from .signatures import (
    SIGNATURE_ALGORITHM,
    SignatureEnvelope,
    SignatureError,
    SigningKey,
    VerificationKey,
)
from .signed_envelope import (
    MAX_SIGNED_PAYLOAD_BYTES,
    SIGNED_ENVELOPE_CONTEXT,
    open_and_verify,
    sign_and_seal,
)

__all__ = [
    "ARITHION_PROOF_CONTEXT",
    "AuthenticationError",
    "ENVELOPE_ALGORITHM",
    "KEM_ALGORITHM",
    "KEMEncapsulation",
    "KEMPrivateKey",
    "KEMError",
    "KEMPublicKey",
    "MAX_SIGNED_PAYLOAD_BYTES",
    "SIGNATURE_ALGORITHM",
    "SIRM_AUDIT_CONTEXT",
    "SIGNED_ENVELOPE_CONTEXT",
    "SealedMessage",
    "SignatureEnvelope",
    "SignatureError",
    "SigningKey",
    "VerificationKey",
    "derive_key",
    "open_and_verify",
    "sign_and_seal",
    "sign_arithion_proof_object",
    "sign_sirm_audit_entry",
    "verify_arithion_proof_object",
    "verify_sirm_audit_entry",
]
