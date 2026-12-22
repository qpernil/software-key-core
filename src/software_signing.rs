//! Protocol-neutral software signing keys.
//!
//! This module owns key generation, compact private-key serialization, public
//! projection, message and prehash signing, verification, and algorithm-specific
//! controls such as RSA-PSS salt length. Callers retain responsibility for
//! protocol identifiers, public-key containers, signature formatting, policy,
//! and error mapping. The optional `certificate_signing` module supplies the
//! standard X.509 container and signature encoding used by multiple callers.

use crate::{
    brainpool512::{BrainpoolP512r1, SecretKey as BrainpoolP512SecretKey},
    post_quantum::{MlDsaParameterSet, MlDsaPrivateKey, validate_ml_dsa_public_key, verify_ml_dsa},
    rsa_signing::{
        RsaConstructionError, RsaHashAlgorithm, RsaPssParameters, rsa_decrypt_oaep_digest,
        rsa_decrypt_pkcs1v15, rsa_encrypt_oaep_digest, rsa_encrypt_pkcs1v15,
        rsa_sign_pkcs1v15_digest, rsa_sign_pkcs1v15_payload, rsa_sign_pss_digest, rsa_sign_raw,
        rsa_verify_pkcs1v15_digest, rsa_verify_pss_digest, rsa_verify_raw,
    },
};
use bp256::r1::SecretKey as BrainpoolP256SecretKey;
use bp384::r1::SecretKey as BrainpoolP384SecretKey;
use ed448_goldilocks::SigningKey as Ed448SigningKey;
use ed25519_dalek::SigningKey as Ed25519SigningKey;
use elliptic_curve::pkcs8::{
    DecodePrivateKey as DecodeEcPrivateKey, EncodePrivateKey as EncodeEcPrivateKey,
};
use k256::SecretKey as K256SecretKey;
use k256::ecdsa::SigningKey as K256SigningKey;
use p224::SecretKey as P224SecretKey;
use p256::SecretKey as P256SecretKey;
use p256::ecdsa::SigningKey as P256SigningKey;
use p256::elliptic_curve::sec1::ToSec1Point;
use p384::SecretKey as P384SecretKey;
use p384::ecdsa::SigningKey as P384SigningKey;
use p521::SecretKey as P521SecretKey;
use p521::ecdsa::SigningKey as P521SigningKey;
use rsa::traits::{PrivateKeyParts, PublicKeyParts};
use rsa::{PrivateKey, PublicKey};
use signature::hazmat::{PrehashSigner, PrehashVerifier};
use signature::{Signer, Verifier};
use std::fmt;
#[cfg(test)]
use std::sync::Arc;
use zeroize::{ZeroizeOnDrop, Zeroizing};

/// A signing operation, independent of how the private key was created or stored.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SignatureScheme {
    EcdsaP224Sha224,
    EcdsaP256Sha256,
    Ed25519,
    Ed448,
    EcdsaP384Sha384,
    EcdsaP521Sha512,
    EcdsaSecp256k1Sha256,
    EcdsaBrainpoolP256Sha256,
    EcdsaBrainpoolP384Sha384,
    EcdsaBrainpoolP512Sha512,
    RsaPssSha256,
    RsaPssSha384,
    RsaPssSha512,
    RsaPkcs1Sha256,
    RsaPkcs1Sha384,
    RsaPkcs1Sha512,
    MlDsa(MlDsaParameterSet),
}

impl SignatureScheme {
    const fn is_rsa(self) -> bool {
        matches!(
            self,
            Self::RsaPssSha256
                | Self::RsaPssSha384
                | Self::RsaPssSha512
                | Self::RsaPkcs1Sha256
                | Self::RsaPkcs1Sha384
                | Self::RsaPkcs1Sha512
        )
    }

    /// Return the curve used by an ECDSA algorithm, independently of where
    /// the corresponding private key is implemented.
    pub const fn ec_curve(self) -> Option<EcCurve> {
        match self {
            Self::EcdsaP224Sha224 => Some(EcCurve::P224),
            Self::EcdsaP256Sha256 => Some(EcCurve::P256),
            Self::EcdsaP384Sha384 => Some(EcCurve::P384),
            Self::EcdsaP521Sha512 => Some(EcCurve::P521),
            Self::EcdsaSecp256k1Sha256 => Some(EcCurve::Secp256k1),
            Self::EcdsaBrainpoolP256Sha256 => Some(EcCurve::BrainpoolP256),
            Self::EcdsaBrainpoolP384Sha384 => Some(EcCurve::BrainpoolP384),
            Self::EcdsaBrainpoolP512Sha512 => Some(EcCurve::BrainpoolP512),
            Self::Ed25519
            | Self::Ed448
            | Self::RsaPssSha256
            | Self::RsaPssSha384
            | Self::RsaPssSha512
            | Self::RsaPkcs1Sha256
            | Self::RsaPkcs1Sha384
            | Self::RsaPkcs1Sha512
            | Self::MlDsa(_) => None,
        }
    }
}

/// Compatibility name for callers which have not yet adopted the explicit
/// key-kind/signature-scheme terminology.
#[deprecated(note = "use SignatureScheme")]
pub type SoftwareSigningAlgorithm = SignatureScheme;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SoftwareSigningError {
    AlgorithmMismatch,
    InvalidPublicKey,
    InvalidPrivateKey,
    InvalidSignature,
    RandomnessUnavailable,
    SigningFailed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EcCurve {
    P224,
    P256,
    P384,
    P521,
    Secp256k1,
    BrainpoolP256,
    BrainpoolP384,
    BrainpoolP512,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EdwardsCurve {
    Ed25519,
    Ed448,
}

impl EdwardsCurve {
    pub const fn signature_scheme(self) -> SignatureScheme {
        match self {
            Self::Ed25519 => SignatureScheme::Ed25519,
            Self::Ed448 => SignatureScheme::Ed448,
        }
    }

    pub const fn private_key_length(self) -> usize {
        match self {
            Self::Ed25519 => 32,
            Self::Ed448 => 57,
        }
    }

    pub const fn public_key_length(self) -> usize {
        self.private_key_length()
    }

    pub const fn signature_length(self) -> usize {
        match self {
            Self::Ed25519 => 64,
            Self::Ed448 => 114,
        }
    }
}

impl EcCurve {
    /// Maximum length of a caller-supplied ECDSA prehash, in bytes.
    pub const fn field_bytes(self) -> usize {
        match self {
            Self::P224 => 28,
            Self::P256 | Self::Secp256k1 | Self::BrainpoolP256 => 32,
            Self::P384 | Self::BrainpoolP384 => 48,
            Self::BrainpoolP512 => 64,
            Self::P521 => 66,
        }
    }

    /// Return the signature scheme supported for this curve by the shared
    /// software implementation.
    pub const fn signature_scheme(self) -> SignatureScheme {
        match self {
            Self::P224 => SignatureScheme::EcdsaP224Sha224,
            Self::P256 => SignatureScheme::EcdsaP256Sha256,
            Self::P384 => SignatureScheme::EcdsaP384Sha384,
            Self::P521 => SignatureScheme::EcdsaP521Sha512,
            Self::Secp256k1 => SignatureScheme::EcdsaSecp256k1Sha256,
            Self::BrainpoolP256 => SignatureScheme::EcdsaBrainpoolP256Sha256,
            Self::BrainpoolP384 => SignatureScheme::EcdsaBrainpoolP384Sha384,
            Self::BrainpoolP512 => SignatureScheme::EcdsaBrainpoolP512Sha512,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SoftwarePublicKey {
    Ec {
        curve: EcCurve,
        uncompressed: Vec<u8>,
    },
    Edwards {
        curve: EdwardsCurve,
        public_key: Vec<u8>,
    },
    MlDsa {
        parameter_set: MlDsaParameterSet,
        public_key: Vec<u8>,
    },
    Rsa {
        modulus: Vec<u8>,
        exponent: Vec<u8>,
    },
}

macro_rules! verify_ecdsa {
    ($ec:ident, $public:expr, $message:expr, $signature:expr) => {{
        let key = $ec::ecdsa::VerifyingKey::from_sec1_bytes($public)
            .map_err(|_| SoftwareSigningError::InvalidPublicKey)?;
        let signature = $ec::ecdsa::Signature::from_slice($signature)
            .map_err(|_| SoftwareSigningError::InvalidSignature)?;
        let signature = signature.normalize_s();
        key.verify($message, &signature)
            .map_err(|_| SoftwareSigningError::InvalidSignature)
    }};
}

macro_rules! verify_ecdsa_prehash {
    ($ec:ident, $public:expr, $prehash:expr, $signature:expr) => {{
        let key = $ec::ecdsa::VerifyingKey::from_sec1_bytes($public)
            .map_err(|_| SoftwareSigningError::InvalidPublicKey)?;
        let signature = $ec::ecdsa::Signature::from_slice($signature)
            .map_err(|_| SoftwareSigningError::InvalidSignature)?;
        let signature = signature.normalize_s();
        key.verify_prehash($prehash, &signature)
            .map_err(|_| SoftwareSigningError::InvalidSignature)
    }};
}

macro_rules! verify_generic_ecdsa {
    ($curve:ty, $public:expr, $message:expr, $signature:expr) => {{
        let key = ecdsa::VerifyingKey::<$curve>::from_sec1_bytes($public)
            .map_err(|_| SoftwareSigningError::InvalidPublicKey)?;
        let signature = ecdsa::Signature::<$curve>::from_slice($signature)
            .map_err(|_| SoftwareSigningError::InvalidSignature)?;
        let signature = signature.normalize_s();
        key.verify($message, &signature)
            .map_err(|_| SoftwareSigningError::InvalidSignature)
    }};
}

macro_rules! verify_generic_ecdsa_prehash {
    ($curve:ty, $public:expr, $prehash:expr, $signature:expr) => {{
        let key = ecdsa::VerifyingKey::<$curve>::from_sec1_bytes($public)
            .map_err(|_| SoftwareSigningError::InvalidPublicKey)?;
        let signature = ecdsa::Signature::<$curve>::from_slice($signature)
            .map_err(|_| SoftwareSigningError::InvalidSignature)?;
        let signature = signature.normalize_s();
        key.verify_prehash($prehash, &signature)
            .map_err(|_| SoftwareSigningError::InvalidSignature)
    }};
}

// RFC 8032 §5.1.3 encoding checks plus Dalek's weak-key rejection.
// Private Ed25519 seeds remain arbitrary 32-byte strings; these checks apply
// to public points, including keys reconstructed from certificates/state.
pub(crate) fn checked_ed25519_verifying_key(
    encoded: &[u8],
) -> Result<ed25519_dalek::VerifyingKey, SoftwareSigningError> {
    let invalid = || SoftwareSigningError::InvalidPublicKey;
    let bytes = encoded.try_into().map_err(|_| invalid())?;
    let key = ed25519_dalek::VerifyingKey::from_bytes(bytes).map_err(|_| invalid())?;
    if key.is_weak() || key.to_edwards().compress().as_bytes() != bytes {
        return Err(invalid());
    }
    Ok(key)
}

// The Ed448 constructor uses checked decompression (on-curve and prime-order
// subgroup) and rejects identity keys. Re-encoding also rejects unused bits and
// noncanonical field encodings, RFC 8032 §5.2.3, without duplicating curve math.
fn checked_ed448_verifying_key(
    encoded: &[u8],
) -> Result<ed448_goldilocks::VerifyingKey, SoftwareSigningError> {
    let invalid = || SoftwareSigningError::InvalidPublicKey;
    let bytes = encoded.try_into().map_err(|_| invalid())?;
    let key = ed448_goldilocks::VerifyingKey::from_bytes(bytes).map_err(|_| invalid())?;
    if key.to_edwards().to_affine().compress().as_bytes() != bytes {
        return Err(invalid());
    }
    Ok(key)
}

// RFC 8032 requires a canonical point encoding. The dependency's decoder
// ignores unused bits, so check re-encoding before accepting A or R.
fn canonical_ed448_point(encoded: &[u8]) -> bool {
    let Ok(bytes) = <[u8; 57]>::try_from(encoded) else {
        return false;
    };
    let Some(point) = ed448_goldilocks::CompressedEdwardsY(bytes)
        .decompress()
        .into_option()
    else {
        return false;
    };
    point.to_edwards() != ed448_goldilocks::EdwardsPoint::IDENTITY
        && point.compress().as_bytes() == &bytes
}

impl SoftwarePublicKey {
    /// Validate that the encoded public key is structurally valid and belongs
    /// to the declared algorithm family.
    pub fn validate(&self) -> Result<(), SoftwareSigningError> {
        match self {
            Self::Ec {
                curve,
                uncompressed,
            } => {
                macro_rules! validate_ec {
                    ($curve:ty) => {
                        ecdsa::VerifyingKey::<$curve>::from_sec1_bytes(uncompressed)
                            .map(|_| ())
                            .map_err(|_| SoftwareSigningError::InvalidPublicKey)
                    };
                }
                match curve {
                    EcCurve::P224 => validate_ec!(p224::NistP224),
                    EcCurve::P256 => validate_ec!(p256::NistP256),
                    EcCurve::P384 => validate_ec!(p384::NistP384),
                    EcCurve::P521 => validate_ec!(p521::NistP521),
                    EcCurve::Secp256k1 => validate_ec!(k256::Secp256k1),
                    EcCurve::BrainpoolP256 => validate_ec!(bp256::BrainpoolP256r1),
                    EcCurve::BrainpoolP384 => validate_ec!(bp384::BrainpoolP384r1),
                    EcCurve::BrainpoolP512 => validate_ec!(BrainpoolP512r1),
                }
            }
            Self::Edwards {
                curve: EdwardsCurve::Ed25519,
                public_key,
            } => checked_ed25519_verifying_key(public_key).map(|_| ()),
            Self::Edwards {
                curve: EdwardsCurve::Ed448,
                public_key,
            } => checked_ed448_verifying_key(public_key).map(|_| ()),
            Self::MlDsa {
                parameter_set,
                public_key,
            } => validate_ml_dsa_public_key(*parameter_set, public_key)
                .map_err(|_| SoftwareSigningError::InvalidPublicKey),
            Self::Rsa { modulus, exponent } => rsa_public_key(modulus, exponent).map(|_| ()),
        }
    }

    pub fn encrypt_rsa_pkcs1v15(&self, plaintext: &[u8]) -> Result<Vec<u8>, SoftwareSigningError> {
        let Self::Rsa { modulus, exponent } = self else {
            return Err(SoftwareSigningError::AlgorithmMismatch);
        };
        rsa_encrypt_pkcs1v15(&rsa_public_key(modulus, exponent)?, plaintext)
            .map_err(map_rsa_signing_error)
    }

    pub fn encrypt_rsa_oaep_digest(
        &self,
        plaintext: &[u8],
        label_digest: &[u8],
        mgf_hash: RsaHashAlgorithm,
    ) -> Result<Vec<u8>, SoftwareSigningError> {
        let Self::Rsa { modulus, exponent } = self else {
            return Err(SoftwareSigningError::AlgorithmMismatch);
        };
        rsa_encrypt_oaep_digest(
            &rsa_public_key(modulus, exponent)?,
            plaintext,
            label_digest,
            mgf_hash,
        )
        .map_err(map_rsa_signing_error)
    }

    /// Verify a raw RSA private-key operation against the caller-supplied
    /// modulus-width encoded input.
    pub fn verify_rsa_raw(
        &self,
        input: &[u8],
        signature: &[u8],
    ) -> Result<(), SoftwareSigningError> {
        let Self::Rsa { modulus, exponent } = self else {
            return Err(SoftwareSigningError::AlgorithmMismatch);
        };
        let key = rsa_public_key(modulus, exponent)?;
        rsa_verify_raw(&key, input, signature).map_err(map_rsa_verification_error)
    }

    /// Verify a signature over an unhashed message.
    ///
    /// ECDSA signatures use fixed-width `r || s`; Ed25519 and ML-DSA use their
    /// standard raw encodings. Protocol layers remain responsible for
    /// converting formats such as WebAuthn's DER-encoded ECDSA signatures.
    pub fn verify_message(
        &self,
        algorithm: SignatureScheme,
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), SoftwareSigningError> {
        match (algorithm, self) {
            (
                SignatureScheme::EcdsaP224Sha224,
                Self::Ec {
                    curve: EcCurve::P224,
                    uncompressed,
                },
            ) => verify_ecdsa!(p224, uncompressed, message, signature),
            (
                SignatureScheme::EcdsaP256Sha256,
                Self::Ec {
                    curve: EcCurve::P256,
                    uncompressed,
                },
            ) => verify_ecdsa!(p256, uncompressed, message, signature),
            (
                SignatureScheme::EcdsaP384Sha384,
                Self::Ec {
                    curve: EcCurve::P384,
                    uncompressed,
                },
            ) => verify_ecdsa!(p384, uncompressed, message, signature),
            (
                SignatureScheme::EcdsaP521Sha512,
                Self::Ec {
                    curve: EcCurve::P521,
                    uncompressed,
                },
            ) => verify_ecdsa!(p521, uncompressed, message, signature),
            (
                SignatureScheme::EcdsaSecp256k1Sha256,
                Self::Ec {
                    curve: EcCurve::Secp256k1,
                    uncompressed,
                },
            ) => verify_ecdsa!(k256, uncompressed, message, signature),
            (
                SignatureScheme::EcdsaBrainpoolP256Sha256,
                Self::Ec {
                    curve: EcCurve::BrainpoolP256,
                    uncompressed,
                },
            ) => verify_generic_ecdsa!(bp256::BrainpoolP256r1, uncompressed, message, signature),
            (
                SignatureScheme::EcdsaBrainpoolP384Sha384,
                Self::Ec {
                    curve: EcCurve::BrainpoolP384,
                    uncompressed,
                },
            ) => verify_generic_ecdsa!(bp384::BrainpoolP384r1, uncompressed, message, signature),
            (
                SignatureScheme::EcdsaBrainpoolP512Sha512,
                Self::Ec {
                    curve: EcCurve::BrainpoolP512,
                    uncompressed,
                },
            ) => {
                use sha2::Digest as _;
                crate::brainpool512::verify_prehash(
                    uncompressed,
                    &sha2::Sha512::digest(message),
                    signature,
                )
                .map_err(|_| SoftwareSigningError::InvalidSignature)
            }
            (
                SignatureScheme::Ed25519,
                Self::Edwards {
                    curve: EdwardsCurve::Ed25519,
                    public_key,
                },
            ) => {
                let key = checked_ed25519_verifying_key(public_key)?;
                let signature = ed25519_dalek::Signature::try_from(signature)
                    .map_err(|_| SoftwareSigningError::InvalidSignature)?;
                key.verify_strict(message, &signature)
                    .map_err(|_| SoftwareSigningError::InvalidSignature)
            }
            (
                SignatureScheme::Ed448,
                Self::Edwards {
                    curve: EdwardsCurve::Ed448,
                    public_key,
                },
            ) => {
                let key = checked_ed448_verifying_key(public_key)?;
                if signature.len() != 114 || !canonical_ed448_point(&signature[..57]) {
                    return Err(SoftwareSigningError::InvalidSignature);
                }
                let signature = ed448_goldilocks::Signature::try_from(signature)
                    .map_err(|_| SoftwareSigningError::InvalidSignature)?;
                key.verify_raw(&signature, message)
                    .map_err(|_| SoftwareSigningError::InvalidSignature)
            }
            (
                SignatureScheme::MlDsa(expected),
                Self::MlDsa {
                    parameter_set,
                    public_key,
                },
            ) if expected == *parameter_set => {
                verify_ml_dsa(*parameter_set, public_key, message, &[], signature)
                    .map_err(|_| SoftwareSigningError::InvalidSignature)
            }
            (
                algorithm @ (SignatureScheme::RsaPssSha256
                | SignatureScheme::RsaPssSha384
                | SignatureScheme::RsaPssSha512
                | SignatureScheme::RsaPkcs1Sha256
                | SignatureScheme::RsaPkcs1Sha384
                | SignatureScheme::RsaPkcs1Sha512),
                Self::Rsa { modulus, exponent },
            ) => {
                let key = PublicKey::new_with_size_limits(
                    rsa::BoxedUint::from_be_slice_vartime(modulus),
                    rsa::BoxedUint::from_be_slice_vartime(exponent),
                    crate::rsa_private_validation::MIN_RSA_BITS
                        ..=crate::rsa_private_validation::MAX_RSA_BITS,
                )
                .map_err(|_| SoftwareSigningError::InvalidPublicKey)?;
                verify_rsa_message(algorithm, &key, message, signature)
            }
            _ => Err(SoftwareSigningError::AlgorithmMismatch),
        }
    }

    /// Verify a signature over a digest supplied by the caller.
    ///
    /// This is available for ECDSA and RSA. Ed25519 and ML-DSA define their
    /// own message processing and therefore use [`Self::verify_message`].
    pub fn verify_prehash(
        &self,
        algorithm: SignatureScheme,
        prehash: &[u8],
        signature: &[u8],
    ) -> Result<(), SoftwareSigningError> {
        match (algorithm, self) {
            (
                SignatureScheme::EcdsaP224Sha224,
                Self::Ec {
                    curve: EcCurve::P224,
                    uncompressed,
                },
            ) => verify_ecdsa_prehash!(p224, uncompressed, prehash, signature),
            (
                SignatureScheme::EcdsaP256Sha256,
                Self::Ec {
                    curve: EcCurve::P256,
                    uncompressed,
                },
            ) => verify_ecdsa_prehash!(p256, uncompressed, prehash, signature),
            (
                SignatureScheme::EcdsaP384Sha384,
                Self::Ec {
                    curve: EcCurve::P384,
                    uncompressed,
                },
            ) => verify_ecdsa_prehash!(p384, uncompressed, prehash, signature),
            (
                SignatureScheme::EcdsaP521Sha512,
                Self::Ec {
                    curve: EcCurve::P521,
                    uncompressed,
                },
            ) => verify_ecdsa_prehash!(p521, uncompressed, prehash, signature),
            (
                SignatureScheme::EcdsaSecp256k1Sha256,
                Self::Ec {
                    curve: EcCurve::Secp256k1,
                    uncompressed,
                },
            ) => verify_ecdsa_prehash!(k256, uncompressed, prehash, signature),
            (
                SignatureScheme::EcdsaBrainpoolP256Sha256,
                Self::Ec {
                    curve: EcCurve::BrainpoolP256,
                    uncompressed,
                },
            ) => verify_generic_ecdsa_prehash!(
                bp256::BrainpoolP256r1,
                uncompressed,
                prehash,
                signature
            ),
            (
                SignatureScheme::EcdsaBrainpoolP384Sha384,
                Self::Ec {
                    curve: EcCurve::BrainpoolP384,
                    uncompressed,
                },
            ) => verify_generic_ecdsa_prehash!(
                bp384::BrainpoolP384r1,
                uncompressed,
                prehash,
                signature
            ),
            (
                SignatureScheme::EcdsaBrainpoolP512Sha512,
                Self::Ec {
                    curve: EcCurve::BrainpoolP512,
                    uncompressed,
                },
            ) => crate::brainpool512::verify_prehash(uncompressed, prehash, signature)
                .map_err(|_| SoftwareSigningError::InvalidSignature),
            (
                algorithm @ (SignatureScheme::RsaPssSha256
                | SignatureScheme::RsaPssSha384
                | SignatureScheme::RsaPssSha512
                | SignatureScheme::RsaPkcs1Sha256
                | SignatureScheme::RsaPkcs1Sha384
                | SignatureScheme::RsaPkcs1Sha512),
                Self::Rsa { modulus, exponent },
            ) => {
                let key = rsa_public_key(modulus, exponent)?;
                verify_rsa_prehash(algorithm, &key, prehash, signature, None)
            }
            _ => Err(SoftwareSigningError::AlgorithmMismatch),
        }
    }

    /// Verify an RSA-PSS signature over a digest with an explicit salt length.
    pub fn verify_rsa_pss_prehash(
        &self,
        algorithm: SignatureScheme,
        prehash: &[u8],
        salt_length: usize,
        signature: &[u8],
    ) -> Result<(), SoftwareSigningError> {
        let Self::Rsa { modulus, exponent } = self else {
            return Err(SoftwareSigningError::AlgorithmMismatch);
        };
        let key = rsa_public_key(modulus, exponent)?;
        verify_rsa_prehash(algorithm, &key, prehash, signature, Some(salt_length))
    }
}

fn rsa_public_key(modulus: &[u8], exponent: &[u8]) -> Result<PublicKey, SoftwareSigningError> {
    PublicKey::new_with_size_limits(
        rsa::BoxedUint::from_be_slice_vartime(modulus),
        rsa::BoxedUint::from_be_slice_vartime(exponent),
        crate::rsa_private_validation::MIN_RSA_BITS..=crate::rsa_private_validation::MAX_RSA_BITS,
    )
    .map_err(|_| SoftwareSigningError::InvalidPublicKey)
}

fn rsa_profile(algorithm: SignatureScheme) -> Option<(RsaHashAlgorithm, bool)> {
    match algorithm {
        SignatureScheme::RsaPssSha256 => Some((RsaHashAlgorithm::Sha256, true)),
        SignatureScheme::RsaPssSha384 => Some((RsaHashAlgorithm::Sha384, true)),
        SignatureScheme::RsaPssSha512 => Some((RsaHashAlgorithm::Sha512, true)),
        SignatureScheme::RsaPkcs1Sha256 => Some((RsaHashAlgorithm::Sha256, false)),
        SignatureScheme::RsaPkcs1Sha384 => Some((RsaHashAlgorithm::Sha384, false)),
        SignatureScheme::RsaPkcs1Sha512 => Some((RsaHashAlgorithm::Sha512, false)),
        _ => None,
    }
}

fn verify_rsa_message(
    algorithm: SignatureScheme,
    key: &PublicKey,
    message: &[u8],
    signature: &[u8],
) -> Result<(), SoftwareSigningError> {
    let (hash, _) = rsa_profile(algorithm).ok_or(SoftwareSigningError::AlgorithmMismatch)?;
    verify_rsa_prehash(algorithm, key, &hash.digest(message), signature, None)
}

fn verify_rsa_prehash(
    algorithm: SignatureScheme,
    key: &PublicKey,
    prehash: &[u8],
    signature: &[u8],
    pss_salt_length: Option<usize>,
) -> Result<(), SoftwareSigningError> {
    let (hash, pss) = rsa_profile(algorithm).ok_or(SoftwareSigningError::AlgorithmMismatch)?;
    let result = if pss {
        rsa_verify_pss_digest(
            key,
            RsaPssParameters {
                hash,
                mgf_hash: hash,
                salt_length: pss_salt_length.unwrap_or_else(|| hash.output_length()),
            },
            prehash,
            signature,
        )
    } else {
        rsa_verify_pkcs1v15_digest(key, hash, prehash, signature)
    };
    result.map_err(map_rsa_verification_error)
}

fn map_rsa_verification_error(error: RsaConstructionError) -> SoftwareSigningError {
    match error {
        RsaConstructionError::InvalidKey => SoftwareSigningError::InvalidPublicKey,
        RsaConstructionError::InputTooLong
        | RsaConstructionError::InputOutOfRange
        | RsaConstructionError::InvalidDigestLength
        | RsaConstructionError::InvalidSignature
        | RsaConstructionError::RandomnessUnavailable
        | RsaConstructionError::OperationFailed => SoftwareSigningError::InvalidSignature,
    }
}

/// A signature in the algorithm's fixed-width native representation.
///
/// ECDSA values are the concatenated, fixed-width `r || s` form. Ed25519 and
/// ML-DSA values are their standard raw signature encodings.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SoftwareSignature(Vec<u8>);

impl SoftwareSignature {
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.0
    }

    /// Encode a fixed-width ECDSA signature as ASN.1 DER without requiring a
    /// private or public key implementation.
    pub fn to_ecdsa_der(&self, curve: EcCurve) -> Result<Vec<u8>, SoftwareSigningError> {
        macro_rules! encode {
            ($curve:ty) => {{
                ecdsa::Signature::<$curve>::from_slice(&self.0)
                    .map(|signature| signature.to_der().as_bytes().to_vec())
                    .map_err(|_| SoftwareSigningError::InvalidSignature)
            }};
        }
        match curve {
            EcCurve::P224 => encode!(p224::NistP224),
            EcCurve::P256 => encode!(p256::NistP256),
            EcCurve::P384 => encode!(p384::NistP384),
            EcCurve::P521 => encode!(p521::NistP521),
            EcCurve::Secp256k1 => encode!(k256::Secp256k1),
            EcCurve::BrainpoolP256 => encode!(bp256::BrainpoolP256r1),
            EcCurve::BrainpoolP384 => encode!(bp384::BrainpoolP384r1),
            EcCurve::BrainpoolP512 => encode!(BrainpoolP512r1),
        }
    }
}

fn der_length(encoded: &[u8], offset: &mut usize) -> Option<usize> {
    let first = *encoded.get(*offset)?;
    *offset += 1;
    match first {
        0..=0x7f => Some(first as usize),
        0x81 => {
            let length = *encoded.get(*offset)? as usize;
            *offset += 1;
            (length >= 0x80).then_some(length)
        }
        _ => None,
    }
}

fn der_positive_integer<'a>(encoded: &'a [u8], offset: &mut usize) -> Option<&'a [u8]> {
    if *encoded.get(*offset)? != 0x02 {
        return None;
    }
    *offset += 1;
    let length = der_length(encoded, offset)?;
    let value = encoded.get(*offset..offset.checked_add(length)?)?;
    *offset += length;
    if value.is_empty() || value[0] & 0x80 != 0 {
        return None;
    }
    if value.len() > 1 && value[0] == 0 {
        if value[1] & 0x80 == 0 {
            return None;
        }
        Some(&value[1..])
    } else {
        Some(value)
    }
}

/// Convert a canonical ASN.1 DER ECDSA signature to fixed-width `r || s`
/// without requiring a public or private key implementation.
pub fn ecdsa_signature_from_der(
    signature: &[u8],
    coordinate_length: usize,
) -> Result<Vec<u8>, SoftwareSigningError> {
    let invalid = || SoftwareSigningError::InvalidSignature;
    let mut offset = 0;
    if coordinate_length == 0 || signature.get(offset) != Some(&0x30) {
        return Err(invalid());
    }
    offset += 1;
    let sequence_length = der_length(signature, &mut offset).ok_or_else(invalid)?;
    if offset.checked_add(sequence_length) != Some(signature.len()) {
        return Err(invalid());
    }
    let r = der_positive_integer(signature, &mut offset).ok_or_else(invalid)?;
    let s = der_positive_integer(signature, &mut offset).ok_or_else(invalid)?;
    if offset != signature.len() || r.len() > coordinate_length || s.len() > coordinate_length {
        return Err(invalid());
    }
    let output_length = coordinate_length.checked_mul(2).ok_or_else(invalid)?;
    let mut output = vec![0; output_length];
    output[coordinate_length - r.len()..coordinate_length].copy_from_slice(r);
    output[output_length - s.len()..].copy_from_slice(s);
    Ok(output)
}

#[derive(Clone)]
pub(crate) enum EcKeyBackend {
    P224(P224SecretKey),
    P256(P256SecretKey),
    P384(P384SecretKey),
    P521(P521SecretKey),
    Secp256k1(K256SecretKey),
    BrainpoolP256(BrainpoolP256SecretKey),
    BrainpoolP384(BrainpoolP384SecretKey),
    BrainpoolP512(BrainpoolP512SecretKey),
}

/// A persistent short-Weierstrass EC private key. Concrete crypto
/// implementations remain encapsulated behind the curve identity.
#[derive(Clone)]
pub struct SoftwareEcKey(pub(crate) EcKeyBackend);

impl ZeroizeOnDrop for SoftwareEcKey {}

impl fmt::Debug for SoftwareEcKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SoftwareEcKey")
            .field("curve", &self.curve())
            .finish_non_exhaustive()
    }
}

impl SoftwareEcKey {
    pub fn generate(curve: EcCurve) -> Result<Self, SoftwareSigningError> {
        let backend = match curve {
            EcCurve::P224 => EcKeyBackend::P224(random_p224_secret()?),
            EcCurve::P256 => EcKeyBackend::P256(random_p256_secret()?),
            EcCurve::P384 => EcKeyBackend::P384(random_p384_secret()?),
            EcCurve::P521 => EcKeyBackend::P521(random_p521_secret()?),
            EcCurve::Secp256k1 => EcKeyBackend::Secp256k1(random_k256_secret()?),
            EcCurve::BrainpoolP256 => EcKeyBackend::BrainpoolP256(random_brainpool_p256_secret()?),
            EcCurve::BrainpoolP384 => EcKeyBackend::BrainpoolP384(random_brainpool_p384_secret()?),
            EcCurve::BrainpoolP512 => EcKeyBackend::BrainpoolP512(random_brainpool_p512_secret()?),
        };
        Ok(Self(backend))
    }

    pub fn from_serialized(
        curve: EcCurve,
        serialized: &[u8],
    ) -> Result<Self, SoftwareSigningError> {
        let invalid = |_| SoftwareSigningError::InvalidPrivateKey;
        let backend = match curve {
            EcCurve::P224 => P224SecretKey::from_slice(serialized)
                .map(EcKeyBackend::P224)
                .map_err(invalid)?,
            EcCurve::P256 => P256SecretKey::from_slice(serialized)
                .map(EcKeyBackend::P256)
                .map_err(invalid)?,
            EcCurve::P384 => P384SecretKey::from_slice(serialized)
                .map(EcKeyBackend::P384)
                .map_err(invalid)?,
            EcCurve::P521 => P521SecretKey::from_slice(serialized)
                .map(EcKeyBackend::P521)
                .map_err(invalid)?,
            EcCurve::Secp256k1 => K256SecretKey::from_slice(serialized)
                .map(EcKeyBackend::Secp256k1)
                .map_err(invalid)?,
            EcCurve::BrainpoolP256 => BrainpoolP256SecretKey::from_slice(serialized)
                .map(EcKeyBackend::BrainpoolP256)
                .map_err(invalid)?,
            EcCurve::BrainpoolP384 => BrainpoolP384SecretKey::from_slice(serialized)
                .map(EcKeyBackend::BrainpoolP384)
                .map_err(invalid)?,
            EcCurve::BrainpoolP512 => BrainpoolP512SecretKey::from_slice(serialized)
                .map(EcKeyBackend::BrainpoolP512)
                .map_err(invalid)?,
        };
        Ok(Self(backend))
    }

    pub fn from_pkcs8_der(curve: EcCurve, serialized: &[u8]) -> Result<Self, SoftwareSigningError> {
        let invalid = |_| SoftwareSigningError::InvalidPrivateKey;
        let backend = match curve {
            EcCurve::P224 => P224SecretKey::from_pkcs8_der(serialized)
                .map(EcKeyBackend::P224)
                .map_err(invalid)?,
            EcCurve::P256 => P256SecretKey::from_pkcs8_der(serialized)
                .map(EcKeyBackend::P256)
                .map_err(invalid)?,
            EcCurve::P384 => P384SecretKey::from_pkcs8_der(serialized)
                .map(EcKeyBackend::P384)
                .map_err(invalid)?,
            EcCurve::P521 => P521SecretKey::from_pkcs8_der(serialized)
                .map(EcKeyBackend::P521)
                .map_err(invalid)?,
            EcCurve::Secp256k1 => K256SecretKey::from_pkcs8_der(serialized)
                .map(EcKeyBackend::Secp256k1)
                .map_err(invalid)?,
            EcCurve::BrainpoolP256 => BrainpoolP256SecretKey::from_pkcs8_der(serialized)
                .map(EcKeyBackend::BrainpoolP256)
                .map_err(invalid)?,
            EcCurve::BrainpoolP384 => BrainpoolP384SecretKey::from_pkcs8_der(serialized)
                .map(EcKeyBackend::BrainpoolP384)
                .map_err(invalid)?,
            EcCurve::BrainpoolP512 => BrainpoolP512SecretKey::from_pkcs8_der(serialized)
                .map(EcKeyBackend::BrainpoolP512)
                .map_err(invalid)?,
        };
        Ok(Self(backend))
    }

    pub fn to_pkcs8_der(&self) -> Result<Zeroizing<Vec<u8>>, SoftwareSigningError> {
        let encoded = match &self.0 {
            EcKeyBackend::P224(key) => key.to_pkcs8_der(),
            EcKeyBackend::P256(key) => key.to_pkcs8_der(),
            EcKeyBackend::P384(key) => key.to_pkcs8_der(),
            EcKeyBackend::P521(key) => key.to_pkcs8_der(),
            EcKeyBackend::Secp256k1(key) => key.to_pkcs8_der(),
            EcKeyBackend::BrainpoolP256(key) => key.to_pkcs8_der(),
            EcKeyBackend::BrainpoolP384(key) => key.to_pkcs8_der(),
            EcKeyBackend::BrainpoolP512(key) => key.to_pkcs8_der(),
        }
        .map_err(|_| SoftwareSigningError::InvalidPrivateKey)?;
        Ok(Zeroizing::new(encoded.as_bytes().to_vec()))
    }

    pub const fn curve(&self) -> EcCurve {
        match &self.0 {
            EcKeyBackend::P224(_) => EcCurve::P224,
            EcKeyBackend::P256(_) => EcCurve::P256,
            EcKeyBackend::P384(_) => EcCurve::P384,
            EcKeyBackend::P521(_) => EcCurve::P521,
            EcKeyBackend::Secp256k1(_) => EcCurve::Secp256k1,
            EcKeyBackend::BrainpoolP256(_) => EcCurve::BrainpoolP256,
            EcKeyBackend::BrainpoolP384(_) => EcCurve::BrainpoolP384,
            EcKeyBackend::BrainpoolP512(_) => EcCurve::BrainpoolP512,
        }
    }

    pub const fn kind_name(&self) -> &'static str {
        match self.curve() {
            EcCurve::P224 => "P-224",
            EcCurve::P256 => "P-256",
            EcCurve::P384 => "P-384",
            EcCurve::P521 => "P-521",
            EcCurve::Secp256k1 => "secp256k1",
            EcCurve::BrainpoolP256 => "brainpoolP256r1",
            EcCurve::BrainpoolP384 => "brainpoolP384r1",
            EcCurve::BrainpoolP512 => "brainpoolP512r1",
        }
    }

    pub fn serialized(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(match &self.0 {
            EcKeyBackend::P224(key) => key.to_bytes().to_vec(),
            EcKeyBackend::P256(key) => key.to_bytes().to_vec(),
            EcKeyBackend::P384(key) => key.to_bytes().to_vec(),
            EcKeyBackend::P521(key) => key.to_bytes().to_vec(),
            EcKeyBackend::Secp256k1(key) => key.to_bytes().to_vec(),
            EcKeyBackend::BrainpoolP256(key) => key.to_bytes().to_vec(),
            EcKeyBackend::BrainpoolP384(key) => key.to_bytes().to_vec(),
            EcKeyBackend::BrainpoolP512(key) => key.to_bytes().to_vec(),
        })
    }

    pub fn public_key(&self) -> Vec<u8> {
        match &self.0 {
            EcKeyBackend::P224(key) => key.public_key().to_sec1_point(false).as_bytes().to_vec(),
            EcKeyBackend::P256(key) => key.public_key().to_sec1_point(false).as_bytes().to_vec(),
            EcKeyBackend::P384(key) => key.public_key().to_sec1_point(false).as_bytes().to_vec(),
            EcKeyBackend::P521(key) => key.public_key().to_sec1_point(false).as_bytes().to_vec(),
            EcKeyBackend::Secp256k1(key) => {
                key.public_key().to_sec1_point(false).as_bytes().to_vec()
            }
            EcKeyBackend::BrainpoolP256(key) => {
                key.public_key().to_sec1_point(false).as_bytes().to_vec()
            }
            EcKeyBackend::BrainpoolP384(key) => {
                key.public_key().to_sec1_point(false).as_bytes().to_vec()
            }
            EcKeyBackend::BrainpoolP512(key) => {
                key.public_key().to_sec1_point(false).as_bytes().to_vec()
            }
        }
    }

    pub fn sign_message(&self, message: &[u8]) -> Vec<u8> {
        match &self.0 {
            EcKeyBackend::P224(key) => {
                let signature: p224::ecdsa::Signature =
                    p224::ecdsa::SigningKey::from(key.clone()).sign(message);
                signature.to_bytes().to_vec()
            }
            EcKeyBackend::P256(key) => {
                let signature: p256::ecdsa::Signature =
                    P256SigningKey::from(key.clone()).sign(message);
                signature.to_bytes().to_vec()
            }
            EcKeyBackend::P384(key) => {
                let signature: p384::ecdsa::Signature =
                    P384SigningKey::from(key.clone()).sign(message);
                signature.to_bytes().to_vec()
            }
            EcKeyBackend::P521(key) => {
                let signature: p521::ecdsa::Signature =
                    P521SigningKey::from(key.clone()).sign(message);
                signature.to_bytes().to_vec()
            }
            EcKeyBackend::Secp256k1(key) => {
                let signature: k256::ecdsa::Signature =
                    K256SigningKey::from(key.clone()).sign(message);
                signature.to_bytes().to_vec()
            }
            EcKeyBackend::BrainpoolP256(key) => {
                let signature: ecdsa::Signature<bp256::BrainpoolP256r1> =
                    ecdsa::SigningKey::<bp256::BrainpoolP256r1>::from(key.clone()).sign(message);
                signature.to_bytes().to_vec()
            }
            EcKeyBackend::BrainpoolP384(key) => {
                let signature: ecdsa::Signature<bp384::BrainpoolP384r1> =
                    ecdsa::SigningKey::<bp384::BrainpoolP384r1>::from(key.clone()).sign(message);
                signature.to_bytes().to_vec()
            }
            EcKeyBackend::BrainpoolP512(key) => {
                let signature: crate::brainpool512::Signature =
                    ecdsa::SigningKey::<BrainpoolP512r1>::from(key.clone()).sign(message);
                signature.to_bytes().to_vec()
            }
        }
    }

    pub fn sign_prehash(&self, prehash: &[u8]) -> Result<Vec<u8>, SoftwareSigningError> {
        if prehash.len() > self.curve().field_bytes() {
            return Err(SoftwareSigningError::SigningFailed);
        }
        macro_rules! sign {
            ($key:expr, $signing_key:ty, $signature:ty) => {{
                let key = <$signing_key>::from($key.clone());
                let signature: $signature = key
                    .sign_prehash(prehash)
                    .map_err(|_| SoftwareSigningError::SigningFailed)?;
                signature.to_bytes().to_vec()
            }};
        }
        Ok(match &self.0 {
            EcKeyBackend::P224(key) => {
                sign!(key, p224::ecdsa::SigningKey, p224::ecdsa::Signature)
            }
            EcKeyBackend::P256(key) => sign!(key, P256SigningKey, p256::ecdsa::Signature),
            EcKeyBackend::P384(key) => sign!(key, P384SigningKey, p384::ecdsa::Signature),
            EcKeyBackend::P521(key) => sign!(key, P521SigningKey, p521::ecdsa::Signature),
            EcKeyBackend::Secp256k1(key) => sign!(key, K256SigningKey, k256::ecdsa::Signature),
            EcKeyBackend::BrainpoolP256(key) => sign!(
                key,
                ecdsa::SigningKey<bp256::BrainpoolP256r1>,
                ecdsa::Signature<bp256::BrainpoolP256r1>
            ),
            EcKeyBackend::BrainpoolP384(key) => sign!(
                key,
                ecdsa::SigningKey<bp384::BrainpoolP384r1>,
                ecdsa::Signature<bp384::BrainpoolP384r1>
            ),
            EcKeyBackend::BrainpoolP512(key) => sign!(
                key,
                ecdsa::SigningKey<BrainpoolP512r1>,
                crate::brainpool512::Signature
            ),
        })
    }
}

#[derive(Clone)]
enum EdwardsKeyBackend {
    Curve25519(Box<Ed25519SigningKey>),
    Curve448(Box<Ed448SigningKey>),
}

/// A persistent Edwards-curve private key. Concrete crypto implementations
/// remain encapsulated so callers model the curve rather than a library type.
#[derive(Clone)]
pub struct SoftwareEdwardsKey(EdwardsKeyBackend);

impl ZeroizeOnDrop for SoftwareEdwardsKey {}

impl fmt::Debug for SoftwareEdwardsKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SoftwareEdwardsKey")
            .field("curve", &self.curve())
            .finish_non_exhaustive()
    }
}

impl SoftwareEdwardsKey {
    pub fn generate(curve: EdwardsCurve) -> Result<Self, SoftwareSigningError> {
        match curve {
            EdwardsCurve::Ed25519 => {
                let mut seed = Zeroizing::new([0_u8; 32]);
                getrandom::fill(seed.as_mut())
                    .map_err(|_| SoftwareSigningError::RandomnessUnavailable)?;
                Ok(Self(EdwardsKeyBackend::Curve25519(Box::new(
                    Ed25519SigningKey::from_bytes(&seed),
                ))))
            }
            EdwardsCurve::Ed448 => {
                let mut seed = Zeroizing::new([0_u8; 57]);
                getrandom::fill(seed.as_mut())
                    .map_err(|_| SoftwareSigningError::RandomnessUnavailable)?;
                Ed448SigningKey::try_from(seed.as_slice())
                    .map(|key| Self(EdwardsKeyBackend::Curve448(Box::new(key))))
                    .map_err(|_| SoftwareSigningError::InvalidPrivateKey)
            }
        }
    }

    pub fn from_serialized(
        curve: EdwardsCurve,
        serialized: &[u8],
    ) -> Result<Self, SoftwareSigningError> {
        match curve {
            EdwardsCurve::Ed25519 => {
                let seed = serialized
                    .try_into()
                    .map_err(|_| SoftwareSigningError::InvalidPrivateKey)?;
                Ok(Self(EdwardsKeyBackend::Curve25519(Box::new(
                    Ed25519SigningKey::from_bytes(seed),
                ))))
            }
            EdwardsCurve::Ed448 => Ed448SigningKey::try_from(serialized)
                .map(|key| Self(EdwardsKeyBackend::Curve448(Box::new(key))))
                .map_err(|_| SoftwareSigningError::InvalidPrivateKey),
        }
    }

    pub fn from_pkcs8_der(
        curve: EdwardsCurve,
        serialized: &[u8],
    ) -> Result<Self, SoftwareSigningError> {
        match curve {
            EdwardsCurve::Ed25519 => Ed25519SigningKey::from_pkcs8_der(serialized)
                .map(|key| Self(EdwardsKeyBackend::Curve25519(Box::new(key)))),
            EdwardsCurve::Ed448 => Ed448SigningKey::from_pkcs8_der(serialized)
                .map(|key| Self(EdwardsKeyBackend::Curve448(Box::new(key)))),
        }
        .map_err(|_| SoftwareSigningError::InvalidPrivateKey)
    }

    pub fn to_pkcs8_der(&self) -> Result<Zeroizing<Vec<u8>>, SoftwareSigningError> {
        match &self.0 {
            EdwardsKeyBackend::Curve25519(key) => key.to_pkcs8_der(),
            EdwardsKeyBackend::Curve448(key) => key.to_pkcs8_der(),
        }
        .map(|value| Zeroizing::new(value.as_bytes().to_vec()))
        .map_err(|_| SoftwareSigningError::InvalidPrivateKey)
    }

    pub const fn curve(&self) -> EdwardsCurve {
        match &self.0 {
            EdwardsKeyBackend::Curve25519(_) => EdwardsCurve::Ed25519,
            EdwardsKeyBackend::Curve448(_) => EdwardsCurve::Ed448,
        }
    }

    pub fn serialized(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(match &self.0 {
            EdwardsKeyBackend::Curve25519(key) => key.to_bytes().to_vec(),
            EdwardsKeyBackend::Curve448(key) => key.to_bytes().to_vec(),
        })
    }

    pub fn public_key(&self) -> Vec<u8> {
        match &self.0 {
            EdwardsKeyBackend::Curve25519(key) => key.verifying_key().to_bytes().to_vec(),
            EdwardsKeyBackend::Curve448(key) => key.verifying_key().to_bytes().to_vec(),
        }
    }

    pub fn sign_message(&self, message: &[u8]) -> Vec<u8> {
        match &self.0 {
            EdwardsKeyBackend::Curve25519(key) => key.sign(message).to_bytes().to_vec(),
            EdwardsKeyBackend::Curve448(key) => key.sign_raw(message).to_bytes().to_vec(),
        }
    }
}

#[derive(Clone)]
pub enum SoftwareSigningKey {
    Ec(SoftwareEcKey),
    Edwards(Box<SoftwareEdwardsKey>),
    Rsa(crate::rsa_keys::RsaKey),
    MlDsa(MlDsaPrivateKey),
}

// Every contained private-key implementation is built with its zeroization
// support enabled and clears its secret state on final-owner drop. The marker on
// the protocol-neutral wrapper lets runtime object stores preserve that
// guarantee without re-serializing the key.
impl ZeroizeOnDrop for SoftwareSigningKey {}

/// The identity of a private signing key at generation and import boundaries.
///
/// Unlike [`SignatureScheme`], this contains no padding or digest choice. RSA
/// size belongs here because it is a property of the key, not of an operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KeyKind {
    Ec(EcCurve),
    Edwards(EdwardsCurve),
    Rsa { modulus_bits: usize },
    MlDsa(MlDsaParameterSet),
}

impl fmt::Debug for SoftwareSigningKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SoftwareSigningKey")
            .field("kind", &self.kind_name())
            .finish_non_exhaustive()
    }
}

fn rsa_key_error(
    error: crate::rsa_private_validation::RsaPrivateValidationError,
) -> SoftwareSigningError {
    match error {
        crate::rsa_private_validation::RsaPrivateValidationError::InvalidPrivateKey => {
            SoftwareSigningError::InvalidPrivateKey
        }
        crate::rsa_private_validation::RsaPrivateValidationError::RandomnessUnavailable => {
            SoftwareSigningError::RandomnessUnavailable
        }
    }
}

impl SoftwareSigningKey {
    pub fn key_kind(&self) -> KeyKind {
        match self {
            Self::Ec(key) => KeyKind::Ec(key.curve()),
            Self::Edwards(key) => KeyKind::Edwards(key.curve()),
            Self::Rsa(key) => KeyKind::Rsa {
                modulus_bits: key.n().bit_width() as usize,
            },
            Self::MlDsa(key) => KeyKind::MlDsa(key.parameter_set()),
        }
    }

    /// Raw private value used by token APIs. RSA private components have
    /// dedicated accessors and are intentionally not returned here.
    pub fn private_value(&self) -> Option<Zeroizing<Vec<u8>>> {
        match self {
            Self::Rsa(_) => None,
            Self::MlDsa(key) => Some(key.expanded_private_key()),
            _ => self.serialized().ok(),
        }
    }

    pub fn rsa_size(&self) -> Result<usize, SoftwareSigningError> {
        let Self::Rsa(key) = self else {
            return Err(SoftwareSigningError::AlgorithmMismatch);
        };
        Ok(key.size())
    }

    /// Export `d, p, q, dP, dQ, qInv` as unsigned big-endian integers.
    pub fn rsa_private_components(&self) -> Result<[Zeroizing<Vec<u8>>; 6], SoftwareSigningError> {
        let Self::Rsa(key) = self else {
            return Err(SoftwareSigningError::AlgorithmMismatch);
        };
        let [p, q] = key.primes() else {
            return Err(SoftwareSigningError::InvalidPrivateKey);
        };
        let dp = key.dp().ok_or(SoftwareSigningError::InvalidPrivateKey)?;
        let dq = key.dq().ok_or(SoftwareSigningError::InvalidPrivateKey)?;
        let qinv = key
            .qinv()
            .map(|value| Zeroizing::new(value.retrieve()))
            .ok_or(SoftwareSigningError::InvalidPrivateKey)?;
        Ok([
            Zeroizing::new(key.d().to_be_bytes_trimmed_vartime().into_vec()),
            Zeroizing::new(p.to_be_bytes_trimmed_vartime().into_vec()),
            Zeroizing::new(q.to_be_bytes_trimmed_vartime().into_vec()),
            Zeroizing::new(dp.to_be_bytes_trimmed_vartime().into_vec()),
            Zeroizing::new(dq.to_be_bytes_trimmed_vartime().into_vec()),
            Zeroizing::new(qinv.to_be_bytes_trimmed_vartime().into_vec()),
        ])
    }

    /// Import the PKCS#8 `PrivateKeyInfo` representation used by YubiHSM's
    /// RSA-wrapped asymmetric-key commands.
    pub fn from_pkcs8_der(
        algorithm: SignatureScheme,
        serialized: &[u8],
    ) -> Result<Self, SoftwareSigningError> {
        if let Some(curve) = algorithm.ec_curve() {
            return SoftwareEcKey::from_pkcs8_der(curve, serialized).map(Self::Ec);
        }
        match algorithm {
            SignatureScheme::Ed25519 => {
                SoftwareEdwardsKey::from_pkcs8_der(EdwardsCurve::Ed25519, serialized)
                    .map(Box::new)
                    .map(Self::Edwards)
            }
            SignatureScheme::Ed448 => {
                SoftwareEdwardsKey::from_pkcs8_der(EdwardsCurve::Ed448, serialized)
                    .map(Box::new)
                    .map(Self::Edwards)
            }
            SignatureScheme::EcdsaP224Sha224
            | SignatureScheme::EcdsaP256Sha256
            | SignatureScheme::EcdsaP384Sha384
            | SignatureScheme::EcdsaP521Sha512
            | SignatureScheme::EcdsaSecp256k1Sha256
            | SignatureScheme::EcdsaBrainpoolP256Sha256
            | SignatureScheme::EcdsaBrainpoolP384Sha384
            | SignatureScheme::EcdsaBrainpoolP512Sha512 => {
                Err(SoftwareSigningError::AlgorithmMismatch)
            }
            SignatureScheme::RsaPssSha256
            | SignatureScheme::RsaPssSha384
            | SignatureScheme::RsaPssSha512
            | SignatureScheme::RsaPkcs1Sha256
            | SignatureScheme::RsaPkcs1Sha384
            | SignatureScheme::RsaPkcs1Sha512 => crate::rsa_keys::RsaKey::import_pkcs8(serialized)
                .map(Self::Rsa)
                .map_err(rsa_key_error),
            SignatureScheme::MlDsa(parameter_set) => {
                MlDsaPrivateKey::from_pkcs8_der(parameter_set, serialized)
                    .map(Self::MlDsa)
                    .map_err(|_| SoftwareSigningError::InvalidPrivateKey)
            }
        }
    }

    /// Import a key using only key identity. Operation choices such as RSA
    /// padding are deliberately absent from this boundary.
    pub fn from_pkcs8_der_for_kind(
        kind: KeyKind,
        serialized: &[u8],
    ) -> Result<Self, SoftwareSigningError> {
        let key = match kind {
            KeyKind::Ec(curve) => Self::from_pkcs8_der(curve.signature_scheme(), serialized)?,
            KeyKind::Edwards(curve) => Self::from_pkcs8_der(curve.signature_scheme(), serialized)?,
            KeyKind::Rsa { modulus_bits } => {
                let key = Self::from_pkcs8_der(SignatureScheme::RsaPssSha256, serialized)?;
                if key.rsa_size()?.checked_mul(8) != Some(modulus_bits) {
                    return Err(SoftwareSigningError::InvalidPrivateKey);
                }
                key
            }
            KeyKind::MlDsa(parameter_set) => {
                Self::from_pkcs8_der(SignatureScheme::MlDsa(parameter_set), serialized)?
            }
        };
        Ok(key)
    }

    /// Export the PKCS#8 `PrivateKeyInfo` representation used by YubiHSM's
    /// RSA-wrapped asymmetric-key commands.
    pub fn to_pkcs8_der(&self) -> Result<Zeroizing<Vec<u8>>, SoftwareSigningError> {
        match self {
            Self::Ec(key) => key.to_pkcs8_der(),
            Self::Edwards(key) => key.to_pkcs8_der(),
            Self::Rsa(key) => key
                .to_pkcs8_der()
                .map(|value| Zeroizing::new(value.as_bytes().to_vec()))
                .map_err(|_| SoftwareSigningError::InvalidPrivateKey),
            Self::MlDsa(key) => key
                .to_pkcs8_der()
                .map_err(|_| SoftwareSigningError::InvalidPrivateKey),
        }
    }

    pub fn generate(algorithm: SignatureScheme) -> Result<Self, SoftwareSigningError> {
        if let Some(curve) = algorithm.ec_curve() {
            return SoftwareEcKey::generate(curve).map(Self::Ec);
        }
        match algorithm {
            SignatureScheme::Ed25519 => SoftwareEdwardsKey::generate(EdwardsCurve::Ed25519)
                .map(Box::new)
                .map(Self::Edwards),
            SignatureScheme::Ed448 => SoftwareEdwardsKey::generate(EdwardsCurve::Ed448)
                .map(Box::new)
                .map(Self::Edwards),
            SignatureScheme::EcdsaP224Sha224
            | SignatureScheme::EcdsaP256Sha256
            | SignatureScheme::EcdsaP384Sha384
            | SignatureScheme::EcdsaP521Sha512
            | SignatureScheme::EcdsaSecp256k1Sha256
            | SignatureScheme::EcdsaBrainpoolP256Sha256
            | SignatureScheme::EcdsaBrainpoolP384Sha384
            | SignatureScheme::EcdsaBrainpoolP512Sha512 => {
                Err(SoftwareSigningError::AlgorithmMismatch)
            }
            SignatureScheme::RsaPssSha256
            | SignatureScheme::RsaPssSha384
            | SignatureScheme::RsaPssSha512
            | SignatureScheme::RsaPkcs1Sha256
            | SignatureScheme::RsaPkcs1Sha384
            | SignatureScheme::RsaPkcs1Sha512 => Self::generate_rsa(2048),
            SignatureScheme::MlDsa(parameter_set) => MlDsaPrivateKey::generate(parameter_set)
                .map(Self::MlDsa)
                .map_err(|_| SoftwareSigningError::RandomnessUnavailable),
        }
    }

    /// Generate a private key without selecting a signing operation.
    pub fn generate_for_kind(kind: KeyKind) -> Result<Self, SoftwareSigningError> {
        match kind {
            KeyKind::Ec(curve) => Self::generate(curve.signature_scheme()),
            KeyKind::Edwards(curve) => Self::generate(curve.signature_scheme()),
            KeyKind::Rsa { modulus_bits } => Self::generate_rsa(modulus_bits),
            KeyKind::MlDsa(parameter_set) => Self::generate(SignatureScheme::MlDsa(parameter_set)),
        }
    }

    /// Generate an RSA key with an explicit modulus size.
    pub fn generate_rsa(modulus_bits: usize) -> Result<Self, SoftwareSigningError> {
        crate::rsa_keys::RsaKey::generate(modulus_bits)
            .map(Self::Rsa)
            .map_err(rsa_key_error)
    }

    /// Import untrusted p/q material through the shared validation boundary.
    pub fn from_rsa_primes(
        p: &[u8],
        q: &[u8],
        exponent: &[u8],
    ) -> Result<Self, SoftwareSigningError> {
        crate::rsa_keys::RsaKey::import_primes(
            num_bigint_dig::BigUint::from_bytes_be(p),
            num_bigint_dig::BigUint::from_bytes_be(q),
            num_bigint_dig::BigUint::from_bytes_be(exponent),
        )
        .map(Self::Rsa)
        .map_err(rsa_key_error)
    }

    /// Reconstruct trusted persisted p/q material; never use for a new import.
    pub fn restore_rsa_primes(
        p: &[u8],
        q: &[u8],
        exponent: &[u8],
    ) -> Result<Self, SoftwareSigningError> {
        crate::rsa_keys::RsaKey::restore_primes(
            num_bigint_dig::BigUint::from_bytes_be(p),
            num_bigint_dig::BigUint::from_bytes_be(q),
            num_bigint_dig::BigUint::from_bytes_be(exponent),
        )
        .map(Self::Rsa)
        .map_err(rsa_key_error)
    }

    /// Import PKCS #11 RSA components. Optional factor recovery is owned here.
    pub fn from_rsa_components(
        n: num_bigint_dig::BigUint,
        e: num_bigint_dig::BigUint,
        d: num_bigint_dig::BigUint,
        primes: Vec<num_bigint_dig::BigUint>,
    ) -> Result<Self, SoftwareSigningError> {
        crate::rsa_keys::RsaKey::import_components(n, e, d, primes)
            .map(Self::Rsa)
            .map_err(rsa_key_error)
    }

    /// Restore trusted software-slot PKCS#1 state through the shared boundary.
    pub fn restore_rsa_pkcs1(encoded: &[u8]) -> Result<Self, SoftwareSigningError> {
        crate::rsa_keys::RsaKey::restore_pkcs1(encoded)
            .map(Self::Rsa)
            .map_err(rsa_key_error)
    }

    pub fn from_serialized(
        algorithm: SignatureScheme,
        serialized: &[u8],
    ) -> Result<Self, SoftwareSigningError> {
        if let Some(curve) = algorithm.ec_curve() {
            return SoftwareEcKey::from_serialized(curve, serialized).map(Self::Ec);
        }
        match algorithm {
            SignatureScheme::Ed25519 => {
                SoftwareEdwardsKey::from_serialized(EdwardsCurve::Ed25519, serialized)
                    .map(Box::new)
                    .map(Self::Edwards)
            }
            SignatureScheme::Ed448 => {
                SoftwareEdwardsKey::from_serialized(EdwardsCurve::Ed448, serialized)
                    .map(Box::new)
                    .map(Self::Edwards)
            }
            SignatureScheme::EcdsaP224Sha224
            | SignatureScheme::EcdsaP256Sha256
            | SignatureScheme::EcdsaP384Sha384
            | SignatureScheme::EcdsaP521Sha512
            | SignatureScheme::EcdsaSecp256k1Sha256
            | SignatureScheme::EcdsaBrainpoolP256Sha256
            | SignatureScheme::EcdsaBrainpoolP384Sha384
            | SignatureScheme::EcdsaBrainpoolP512Sha512 => {
                Err(SoftwareSigningError::AlgorithmMismatch)
            }
            SignatureScheme::RsaPssSha256
            | SignatureScheme::RsaPssSha384
            | SignatureScheme::RsaPssSha512
            | SignatureScheme::RsaPkcs1Sha256
            | SignatureScheme::RsaPkcs1Sha384
            | SignatureScheme::RsaPkcs1Sha512 => crate::rsa_keys::RsaKey::restore_pkcs8(serialized)
                .map(Self::Rsa)
                .map_err(rsa_key_error),
            SignatureScheme::MlDsa(parameter_set) => {
                MlDsaPrivateKey::from_serialized(parameter_set, serialized)
                    .map(Self::MlDsa)
                    .map_err(|_| SoftwareSigningError::InvalidPrivateKey)
            }
        }
    }

    /// Restore a compact private value using only key identity.
    pub fn from_serialized_for_kind(
        kind: KeyKind,
        serialized: &[u8],
    ) -> Result<Self, SoftwareSigningError> {
        let key = match kind {
            KeyKind::Ec(curve) => Self::from_serialized(curve.signature_scheme(), serialized)?,
            KeyKind::Edwards(curve) => Self::from_serialized(curve.signature_scheme(), serialized)?,
            KeyKind::Rsa { modulus_bits } => {
                let key = Self::from_serialized(SignatureScheme::RsaPssSha256, serialized)?;
                if key.rsa_size()?.checked_mul(8) != Some(modulus_bits) {
                    return Err(SoftwareSigningError::InvalidPrivateKey);
                }
                key
            }
            KeyKind::MlDsa(parameter_set) => {
                Self::from_serialized(SignatureScheme::MlDsa(parameter_set), serialized)?
            }
        };
        Ok(key)
    }

    const fn kind_name(&self) -> &'static str {
        match self {
            Self::Ec(key) => key.kind_name(),
            Self::Edwards(key) => match key.curve() {
                EdwardsCurve::Ed25519 => "Ed25519",
                EdwardsCurve::Ed448 => "Ed448",
            },
            Self::Rsa(_) => "RSA",
            Self::MlDsa(_) => "ML-DSA",
        }
    }

    pub fn serialized(&self) -> Result<Zeroizing<Vec<u8>>, SoftwareSigningError> {
        let serialized = match self {
            Self::Ec(key) => return Ok(key.serialized()),
            Self::Edwards(key) => return Ok(key.serialized()),
            Self::Rsa(key) => key
                .to_pkcs8_der()
                .map_err(|_| SoftwareSigningError::InvalidPrivateKey)?
                .as_bytes()
                .to_vec(),
            Self::MlDsa(key) => return Ok(key.serialized()),
        };
        Ok(Zeroizing::new(serialized))
    }

    pub fn public_key(&self) -> SoftwarePublicKey {
        match self {
            Self::Ec(key) => SoftwarePublicKey::Ec {
                curve: key.curve(),
                uncompressed: key.public_key(),
            },
            Self::Edwards(key) => SoftwarePublicKey::Edwards {
                curve: key.curve(),
                public_key: key.public_key(),
            },
            Self::Rsa(key) => SoftwarePublicKey::Rsa {
                modulus: key.n().to_be_bytes_trimmed_vartime().into_vec(),
                exponent: key.e().to_be_bytes_trimmed_vartime().into_vec(),
            },
            Self::MlDsa(key) => SoftwarePublicKey::MlDsa {
                parameter_set: key.parameter_set(),
                public_key: key.public_key(),
            },
        }
    }

    pub fn sign_message(
        &self,
        algorithm: SignatureScheme,
        message: &[u8],
    ) -> Result<SoftwareSignature, SoftwareSigningError> {
        let signature = match (algorithm, self) {
            (scheme, Self::Ec(key)) if scheme == key.curve().signature_scheme() => {
                key.sign_message(message)
            }
            (scheme, Self::Edwards(key)) if scheme == key.curve().signature_scheme() => {
                key.sign_message(message)
            }
            (algorithm, Self::Rsa(key)) if algorithm.is_rsa() => {
                rsa_sign_message(algorithm, key, message)?
            }
            (SignatureScheme::MlDsa(parameter_set), Self::MlDsa(key))
                if parameter_set == key.parameter_set() =>
            {
                key.sign_hedged(message, &[])
                    .map_err(|_| SoftwareSigningError::SigningFailed)?
            }
            _ => return Err(SoftwareSigningError::AlgorithmMismatch),
        };
        Ok(SoftwareSignature(signature))
    }

    /// Sign a digest supplied by the caller.
    ///
    /// This is available for ECDSA and RSA. Ed25519 and ML-DSA define their
    /// own message processing and therefore use [`Self::sign_message`].
    pub fn sign_prehash(
        &self,
        algorithm: SignatureScheme,
        prehash: &[u8],
    ) -> Result<SoftwareSignature, SoftwareSigningError> {
        let signature = match (algorithm, self) {
            (scheme, Self::Ec(key)) if scheme == key.curve().signature_scheme() => {
                key.sign_prehash(prehash)?
            }
            (algorithm, Self::Rsa(key)) if algorithm.is_rsa() => {
                rsa_sign_prehash(algorithm, key, prehash, None)?
            }
            _ => return Err(SoftwareSigningError::AlgorithmMismatch),
        };
        Ok(SoftwareSignature(signature))
    }

    /// Sign a digest with RSA-PSS and a caller-selected salt length.
    pub fn sign_rsa_pss_prehash(
        &self,
        algorithm: SignatureScheme,
        prehash: &[u8],
        salt_length: usize,
    ) -> Result<SoftwareSignature, SoftwareSigningError> {
        let Self::Rsa(key) = self else {
            return Err(SoftwareSigningError::AlgorithmMismatch);
        };
        rsa_sign_prehash(algorithm, key, prehash, Some(salt_length)).map(SoftwareSignature)
    }

    /// Sign caller-supplied PKCS #1 v1.5 payload bytes. The protocol layer may
    /// pass either a DigestInfo value or another explicitly encoded payload.
    pub fn sign_rsa_pkcs1v15_payload(
        &self,
        payload: &[u8],
    ) -> Result<SoftwareSignature, SoftwareSigningError> {
        let Self::Rsa(key) = self else {
            return Err(SoftwareSigningError::AlgorithmMismatch);
        };
        rsa_sign_pkcs1v15_payload(key, payload)
            .map(SoftwareSignature)
            .map_err(map_rsa_signing_error)
    }

    /// Sign a digest after applying the selected PKCS #1 DigestInfo prefix.
    pub fn sign_rsa_pkcs1v15_digest(
        &self,
        hash: RsaHashAlgorithm,
        digest: &[u8],
    ) -> Result<SoftwareSignature, SoftwareSigningError> {
        let Self::Rsa(key) = self else {
            return Err(SoftwareSigningError::AlgorithmMismatch);
        };
        rsa_sign_pkcs1v15_digest(key, hash, digest)
            .map(SoftwareSignature)
            .map_err(map_rsa_signing_error)
    }

    /// Sign a digest with independently selected message and MGF1 hashes.
    pub fn sign_rsa_pss_digest(
        &self,
        hash: RsaHashAlgorithm,
        mgf_hash: RsaHashAlgorithm,
        salt_length: usize,
        digest: &[u8],
    ) -> Result<SoftwareSignature, SoftwareSigningError> {
        let Self::Rsa(key) = self else {
            return Err(SoftwareSigningError::AlgorithmMismatch);
        };
        rsa_sign_pss_digest(
            key,
            RsaPssParameters {
                hash,
                mgf_hash,
                salt_length,
            },
            digest,
        )
        .map(SoftwareSignature)
        .map_err(map_rsa_signing_error)
    }

    pub fn decrypt_rsa_pkcs1v15(
        &self,
        ciphertext: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, SoftwareSigningError> {
        let Self::Rsa(key) = self else {
            return Err(SoftwareSigningError::AlgorithmMismatch);
        };
        rsa_decrypt_pkcs1v15(key, ciphertext).map_err(map_rsa_signing_error)
    }

    pub fn decrypt_rsa_oaep_digest(
        &self,
        ciphertext: &[u8],
        label_digest: &[u8],
        mgf_hash: RsaHashAlgorithm,
    ) -> Result<Zeroizing<Vec<u8>>, SoftwareSigningError> {
        let Self::Rsa(key) = self else {
            return Err(SoftwareSigningError::AlgorithmMismatch);
        };
        rsa_decrypt_oaep_digest(key, ciphertext, label_digest, mgf_hash)
            .map_err(map_rsa_signing_error)
    }

    /// Perform the raw RSA private-key operation used by protocols that supply
    /// their own modulus-width encoding.
    pub fn sign_rsa_raw(&self, input: &[u8]) -> Result<SoftwareSignature, SoftwareSigningError> {
        let Self::Rsa(key) = self else {
            return Err(SoftwareSigningError::AlgorithmMismatch);
        };
        rsa_sign_raw(key, input)
            .map(SoftwareSignature)
            .map_err(map_rsa_signing_error)
    }

    /// Export the two primes and precomputed CRT values as unsigned big-endian
    /// integers in P, Q, dP, dQ, QInv order.
    pub fn rsa_crt_components(&self) -> Result<[Zeroizing<Vec<u8>>; 5], SoftwareSigningError> {
        let Self::Rsa(key) = self else {
            return Err(SoftwareSigningError::AlgorithmMismatch);
        };
        let [p, q] = key.primes() else {
            return Err(SoftwareSigningError::InvalidPrivateKey);
        };
        let dp = key.dp().ok_or(SoftwareSigningError::InvalidPrivateKey)?;
        let dq = key.dq().ok_or(SoftwareSigningError::InvalidPrivateKey)?;
        let qinv = key
            .qinv()
            .map(|value| Zeroizing::new(value.retrieve()))
            .ok_or(SoftwareSigningError::InvalidPrivateKey)?;
        Ok([
            Zeroizing::new(p.to_be_bytes_trimmed_vartime().into_vec()),
            Zeroizing::new(q.to_be_bytes_trimmed_vartime().into_vec()),
            Zeroizing::new(dp.to_be_bytes_trimmed_vartime().into_vec()),
            Zeroizing::new(dq.to_be_bytes_trimmed_vartime().into_vec()),
            Zeroizing::new(qinv.to_be_bytes_trimmed_vartime().into_vec()),
        ])
    }
}

fn rsa_sign_message(
    algorithm: SignatureScheme,
    key: &PrivateKey,
    message: &[u8],
) -> Result<Vec<u8>, SoftwareSigningError> {
    let (hash, _) = rsa_profile(algorithm).ok_or(SoftwareSigningError::AlgorithmMismatch)?;
    rsa_sign_prehash(algorithm, key, &hash.digest(message), None)
}

fn rsa_sign_prehash(
    algorithm: SignatureScheme,
    key: &PrivateKey,
    prehash: &[u8],
    pss_salt_length: Option<usize>,
) -> Result<Vec<u8>, SoftwareSigningError> {
    let (hash, pss) = rsa_profile(algorithm).ok_or(SoftwareSigningError::AlgorithmMismatch)?;
    let result = if pss {
        rsa_sign_pss_digest(
            key,
            RsaPssParameters {
                hash,
                mgf_hash: hash,
                salt_length: pss_salt_length.unwrap_or_else(|| hash.output_length()),
            },
            prehash,
        )
    } else {
        rsa_sign_pkcs1v15_digest(key, hash, prehash)
    };
    result.map_err(map_rsa_signing_error)
}

fn map_rsa_signing_error(error: RsaConstructionError) -> SoftwareSigningError {
    match error {
        RsaConstructionError::InvalidKey => SoftwareSigningError::InvalidPrivateKey,
        RsaConstructionError::RandomnessUnavailable => SoftwareSigningError::RandomnessUnavailable,
        RsaConstructionError::InputTooLong
        | RsaConstructionError::InputOutOfRange
        | RsaConstructionError::InvalidDigestLength
        | RsaConstructionError::InvalidSignature
        | RsaConstructionError::OperationFailed => SoftwareSigningError::SigningFailed,
    }
}

fn random_p256_secret() -> Result<P256SecretKey, SoftwareSigningError> {
    loop {
        let mut bytes = Zeroizing::new([0_u8; 32]);
        getrandom::fill(bytes.as_mut()).map_err(|_| SoftwareSigningError::RandomnessUnavailable)?;
        if let Ok(secret) = P256SecretKey::from_slice(bytes.as_ref()) {
            return Ok(secret);
        }
    }
}

fn random_p224_secret() -> Result<P224SecretKey, SoftwareSigningError> {
    loop {
        let mut bytes = Zeroizing::new([0_u8; 28]);
        getrandom::fill(bytes.as_mut()).map_err(|_| SoftwareSigningError::RandomnessUnavailable)?;
        if let Ok(secret) = P224SecretKey::from_slice(bytes.as_ref()) {
            return Ok(secret);
        }
    }
}

fn random_p384_secret() -> Result<P384SecretKey, SoftwareSigningError> {
    loop {
        let mut bytes = Zeroizing::new([0_u8; 48]);
        getrandom::fill(bytes.as_mut()).map_err(|_| SoftwareSigningError::RandomnessUnavailable)?;
        if let Ok(secret) = P384SecretKey::from_slice(bytes.as_ref()) {
            return Ok(secret);
        }
    }
}

fn random_p521_secret() -> Result<P521SecretKey, SoftwareSigningError> {
    loop {
        let mut bytes = Zeroizing::new([0_u8; 66]);
        getrandom::fill(bytes.as_mut()).map_err(|_| SoftwareSigningError::RandomnessUnavailable)?;
        if let Ok(secret) = P521SecretKey::from_slice(bytes.as_ref()) {
            return Ok(secret);
        }
    }
}

fn random_k256_secret() -> Result<K256SecretKey, SoftwareSigningError> {
    loop {
        let mut bytes = Zeroizing::new([0_u8; 32]);
        getrandom::fill(bytes.as_mut()).map_err(|_| SoftwareSigningError::RandomnessUnavailable)?;
        if let Ok(secret) = K256SecretKey::from_slice(bytes.as_ref()) {
            return Ok(secret);
        }
    }
}

fn random_brainpool_p256_secret() -> Result<BrainpoolP256SecretKey, SoftwareSigningError> {
    loop {
        let mut bytes = Zeroizing::new([0_u8; 32]);
        getrandom::fill(bytes.as_mut()).map_err(|_| SoftwareSigningError::RandomnessUnavailable)?;
        if let Ok(secret) = BrainpoolP256SecretKey::from_slice(bytes.as_ref()) {
            return Ok(secret);
        }
    }
}

fn random_brainpool_p384_secret() -> Result<BrainpoolP384SecretKey, SoftwareSigningError> {
    loop {
        let mut bytes = Zeroizing::new([0_u8; 48]);
        getrandom::fill(bytes.as_mut()).map_err(|_| SoftwareSigningError::RandomnessUnavailable)?;
        if let Ok(secret) = BrainpoolP384SecretKey::from_slice(bytes.as_ref()) {
            return Ok(secret);
        }
    }
}

fn random_brainpool_p512_secret() -> Result<BrainpoolP512SecretKey, SoftwareSigningError> {
    loop {
        let mut bytes = Zeroizing::new([0_u8; 64]);
        getrandom::fill(bytes.as_mut()).map_err(|_| SoftwareSigningError::RandomnessUnavailable)?;
        if let Ok(secret) = BrainpoolP512SecretKey::from_slice(bytes.as_ref()) {
            return Ok(secret);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256, Sha384, Sha512};

    fn hex(encoded: &str) -> Vec<u8> {
        encoded
            .as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| {
                let digit = |value: u8| match value {
                    b'0'..=b'9' => value - b'0',
                    b'a'..=b'f' => value - b'a' + 10,
                    b'A'..=b'F' => value - b'A' + 10,
                    _ => panic!("invalid test-vector hex"),
                };
                digit(pair[0]) << 4 | digit(pair[1])
            })
            .collect()
    }

    #[test]
    fn edwards_private_seeds_keep_their_full_input_domain() {
        for (curve, length) in [(EdwardsCurve::Ed25519, 32), (EdwardsCurve::Ed448, 57)] {
            for byte in [0u8, 0xff] {
                let key = SoftwareEdwardsKey::from_serialized(curve, &vec![byte; length]).unwrap();
                let public = SoftwarePublicKey::Edwards {
                    curve,
                    public_key: key.public_key(),
                };
                public.validate().unwrap();
                let message = b"private seeds are not public point encodings";
                public
                    .verify_message(
                        curve.signature_scheme(),
                        message,
                        &key.sign_message(message),
                    )
                    .unwrap();
            }
        }
    }

    #[test]
    fn ed25519_rejects_weak_public_keys_and_identity_forgery() {
        let mut identity = vec![0; 32];
        identity[0] = 1;
        let mut minus_one = vec![0xff; 32];
        minus_one[0] = 0xec;
        minus_one[31] = 0x7f;
        let mut forged = vec![0; 64];
        forged[0] = 1; // R = identity, S = 0.
        for encoded in [identity, vec![0; 32], minus_one] {
            let parsed =
                ed25519_dalek::VerifyingKey::from_bytes(encoded.as_slice().try_into().unwrap())
                    .unwrap();
            assert!(parsed.is_weak());
            let public = SoftwarePublicKey::Edwards {
                curve: EdwardsCurve::Ed25519,
                public_key: encoded,
            };
            assert_eq!(
                public.validate(),
                Err(SoftwareSigningError::InvalidPublicKey)
            );
            assert!(
                public
                    .verify_message(SignatureScheme::Ed25519, b"forged", &forged)
                    .is_err()
            );
        }
    }

    #[test]
    fn ed25519_strict_verification_rejects_low_order_signature_r() {
        // A = B (scalar 1), R = identity (nonce 0), S = H(R || A || M) mod L.
        // This satisfies the ordinary verification equation, but Dalek's strict
        // verifier rejects the low-order R. No private seed is imported here.
        let mut public = [0x66; 32];
        public[0] = 0x58;
        let message = b"strict verification regression";
        let mut signature = [0; 64];
        signature[0] = 1;
        let mut hash = Sha512::new();
        hash.update(&signature[..32]);
        hash.update(public);
        hash.update(message);
        let order = (num_bigint_dig::BigUint::from(1u8) << 252)
            + num_bigint_dig::BigUint::parse_bytes(b"27742317777372353535851937790883648493", 10)
                .unwrap();
        let scalar =
            (num_bigint_dig::BigUint::from_bytes_le(&hash.finalize()) % order).to_bytes_le();
        signature[32..32 + scalar.len()].copy_from_slice(&scalar);
        let parsed = ed25519_dalek::VerifyingKey::from_bytes(&public).unwrap();
        let sig = ed25519_dalek::Signature::from_bytes(&signature);
        parsed.verify(message, &sig).unwrap();
        let public = SoftwarePublicKey::Edwards {
            curve: EdwardsCurve::Ed25519,
            public_key: public.to_vec(),
        };
        public.validate().unwrap();
        assert_eq!(
            public.verify_message(SignatureScheme::Ed25519, message, &signature),
            Err(SoftwareSigningError::InvalidSignature)
        );
    }

    #[test]
    fn ed448_rejects_identity_torsion_and_mixed_order_public_keys() {
        let mut identity = vec![0; 57];
        identity[0] = 1;
        let order_two = ((num_bigint_dig::BigUint::from(1u8) << 448)
            - (num_bigint_dig::BigUint::from(1u8) << 224)
            - num_bigint_dig::BigUint::from(2u8))
        .to_bytes_le();
        let mut order_two_bytes = [0; 57];
        order_two_bytes[..order_two.len()].copy_from_slice(&order_two);
        let torsion = ed448_goldilocks::CompressedEdwardsY(order_two_bytes)
            .decompress_unchecked()
            .unwrap()
            .to_edwards();
        let mixed = (ed448_goldilocks::EdwardsPoint::GENERATOR + torsion)
            .to_affine()
            .compress()
            .to_bytes();
        for encoded in [
            identity,
            vec![0; 57],
            order_two_bytes.to_vec(),
            mixed.to_vec(),
        ] {
            let public = SoftwarePublicKey::Edwards {
                curve: EdwardsCurve::Ed448,
                public_key: encoded,
            };
            assert_eq!(
                public.validate(),
                Err(SoftwareSigningError::InvalidPublicKey)
            );
            assert!(
                public
                    .verify_message(SignatureScheme::Ed448, b"forged", &[0; 114])
                    .is_err()
            );
        }
    }

    #[test]
    fn edwards_rejects_noncanonical_public_and_signature_points() {
        for curve in [EdwardsCurve::Ed25519, EdwardsCurve::Ed448] {
            let key = SoftwareEdwardsKey::generate(curve).unwrap();
            let message = b"canonical encodings";
            let public_bytes = key.public_key();
            let valid = SoftwarePublicKey::Edwards {
                curve,
                public_key: public_bytes.clone(),
            };
            valid.validate().unwrap();
            let signature = key.sign_message(message);
            valid
                .verify_message(curve.signature_scheme(), message, &signature)
                .unwrap();
            let mut malformed = signature.clone();
            if curve == EdwardsCurve::Ed448 {
                let mut public = public_bytes;
                public[56] |= 1;
                assert_eq!(
                    SoftwarePublicKey::Edwards {
                        curve,
                        public_key: public
                    }
                    .validate(),
                    Err(SoftwareSigningError::InvalidPublicKey)
                );
                malformed[56] |= 1;
            } else {
                // y = p + 1 aliases the identity under permissive decoding.
                let mut public = vec![0xff; 32];
                public[0] = 0xee;
                public[31] = 0x7f;
                assert_eq!(
                    SoftwarePublicKey::Edwards {
                        curve,
                        public_key: public
                    }
                    .validate(),
                    Err(SoftwareSigningError::InvalidPublicKey)
                );
                malformed[..32].fill(0xff);
            }
            assert!(
                valid
                    .verify_message(curve.signature_scheme(), message, &malformed)
                    .is_err()
            );
        }
    }

    #[test]
    fn ed448_matches_rfc_8032_blank_message_known_answer() {
        let secret = hex(concat!(
            "6c82a562cb808d10d632be89c8513ebf6c929f34ddfa8c9f63c9960ef6e348a3",
            "528c8a3fcc2f044e39a3fc5b94492f8f032e7549a20098f95b"
        ));
        let expected_public = hex(concat!(
            "5fd7449b59b461fd2ce787ec616ad46a1da1342485a70e1f8a0ea75d80e96778",
            "edf124769b46c7061bd6783df1e50f6cd1fa1abeafe8256180"
        ));
        let expected_signature = hex(concat!(
            "533a37f6bbe457251f023c0d88f976ae2dfb504a843e34d2074fd823d41a591f",
            "2b233f034f628281f2fd7a22ddd47d7828c59bd0a21bfd3980ff0d2028d4b18a",
            "9df63e006c5d1c2d345b925d8dc00b4104852db99ac5c7cdda8530a113a0f4db",
            "b61149f05a7363268c71d95808ff2e652600"
        ));
        let key = SoftwareEdwardsKey::from_serialized(EdwardsCurve::Ed448, &secret).unwrap();
        assert_eq!(key.public_key(), expected_public);
        assert_eq!(key.sign_message(&[]), expected_signature);
        SoftwarePublicKey::Edwards {
            curve: EdwardsCurve::Ed448,
            public_key: expected_public,
        }
        .verify_message(SignatureScheme::Ed448, &[], &expected_signature)
        .unwrap();
    }

    #[test]
    fn every_key_kind_round_trips_compact_private_material() {
        for algorithm in [
            SignatureScheme::EcdsaP224Sha224,
            SignatureScheme::EcdsaP256Sha256,
            SignatureScheme::Ed25519,
            SignatureScheme::Ed448,
            SignatureScheme::EcdsaP384Sha384,
            SignatureScheme::EcdsaP521Sha512,
            SignatureScheme::EcdsaSecp256k1Sha256,
            SignatureScheme::EcdsaBrainpoolP256Sha256,
            SignatureScheme::EcdsaBrainpoolP384Sha384,
            SignatureScheme::RsaPssSha256,
            SignatureScheme::MlDsa(MlDsaParameterSet::MlDsa44),
            SignatureScheme::MlDsa(MlDsaParameterSet::MlDsa65),
            SignatureScheme::MlDsa(MlDsaParameterSet::MlDsa87),
        ] {
            let key = SoftwareSigningKey::generate(algorithm).unwrap();
            let serialized = key.serialized().unwrap();
            let restored = SoftwareSigningKey::from_serialized(algorithm, &serialized).unwrap();
            let public_key = key.public_key();
            assert_eq!(restored.public_key(), public_key);
            let signature = restored
                .sign_message(algorithm, b"shared signing test")
                .unwrap();
            public_key
                .verify_message(algorithm, b"shared signing test", signature.as_bytes())
                .unwrap();
            assert_eq!(
                public_key.verify_message(algorithm, b"changed", signature.as_bytes()),
                Err(SoftwareSigningError::InvalidSignature)
            );
        }
    }

    #[test]
    fn every_classical_asymmetric_key_round_trips_pkcs8() {
        for algorithm in [
            SignatureScheme::EcdsaP224Sha224,
            SignatureScheme::EcdsaP256Sha256,
            SignatureScheme::Ed25519,
            SignatureScheme::Ed448,
            SignatureScheme::EcdsaP384Sha384,
            SignatureScheme::EcdsaP521Sha512,
            SignatureScheme::EcdsaSecp256k1Sha256,
            SignatureScheme::EcdsaBrainpoolP256Sha256,
            SignatureScheme::EcdsaBrainpoolP384Sha384,
            SignatureScheme::EcdsaBrainpoolP512Sha512,
            SignatureScheme::RsaPssSha256,
        ] {
            let key = SoftwareSigningKey::generate(algorithm).unwrap();
            let encoded = key.to_pkcs8_der().unwrap();
            let restored = SoftwareSigningKey::from_pkcs8_der(algorithm, &encoded).unwrap();
            assert_eq!(restored.public_key(), key.public_key());
        }
    }

    #[test]
    fn private_key_import_checks_each_encoded_length() {
        use crate::post_quantum::{MlKemParameterSet, MlKemPrivateKey};
        let key = SoftwareSigningKey::generate(SignatureScheme::EcdsaP256Sha256).unwrap();
        let encoded = key.to_pkcs8_der().unwrap();
        for end in 0..encoded.len() {
            assert!(
                SoftwareSigningKey::from_pkcs8_der_for_kind(
                    KeyKind::Ec(EcCurve::P256),
                    &encoded[..end]
                )
                .is_err()
            );
        }
        let seed = [0x42; 128];
        for end in 0..=seed.len() {
            assert_eq!(
                MlKemPrivateKey::from_serialized(MlKemParameterSet::MlKem768, &seed[..end]).is_ok(),
                end == 64
            );
        }
    }

    #[test]
    fn ecdsa_keys_sign_and_verify_caller_supplied_digests() {
        for (algorithm, prehash) in [
            (SignatureScheme::EcdsaP224Sha224, vec![0x22; 28]),
            (
                SignatureScheme::EcdsaP256Sha256,
                Sha256::digest(b"prehashed signing test").to_vec(),
            ),
            (
                SignatureScheme::EcdsaP384Sha384,
                Sha384::digest(b"prehashed signing test").to_vec(),
            ),
            (
                SignatureScheme::EcdsaP521Sha512,
                Sha512::digest(b"prehashed signing test").to_vec(),
            ),
            (
                SignatureScheme::EcdsaSecp256k1Sha256,
                Sha256::digest(b"prehashed signing test").to_vec(),
            ),
            (
                SignatureScheme::EcdsaBrainpoolP256Sha256,
                Sha256::digest(b"prehashed signing test").to_vec(),
            ),
            (
                SignatureScheme::EcdsaBrainpoolP384Sha384,
                Sha384::digest(b"prehashed signing test").to_vec(),
            ),
            (
                SignatureScheme::EcdsaBrainpoolP512Sha512,
                Sha512::digest(b"prehashed signing test").to_vec(),
            ),
        ] {
            let key = SoftwareSigningKey::generate(algorithm).unwrap();
            let public_key = key.public_key();
            let oversized = vec![
                0;
                if algorithm == SignatureScheme::EcdsaP521Sha512 {
                    67
                } else {
                    prehash.len() + 1
                }
            ];
            assert!(matches!(
                key.sign_prehash(algorithm, &oversized),
                Err(SoftwareSigningError::SigningFailed)
            ));
            let signature = key.sign_prehash(algorithm, &prehash).unwrap();
            let der = signature
                .to_ecdsa_der(algorithm.ec_curve().unwrap())
                .unwrap();
            assert_eq!(der.first(), Some(&0x30));
            assert_eq!(
                ecdsa_signature_from_der(&der, signature.as_bytes().len() / 2).unwrap(),
                signature.as_bytes()
            );
            public_key
                .verify_prehash(algorithm, &prehash, signature.as_bytes())
                .unwrap();
            let mut changed = prehash;
            changed[0] ^= 1;
            assert_eq!(
                public_key.verify_prehash(algorithm, &changed, signature.as_bytes()),
                Err(SoftwareSigningError::InvalidSignature)
            );
        }
    }

    #[test]
    fn secp256k1_verification_accepts_equivalent_high_s_signatures() {
        let algorithm = SignatureScheme::EcdsaSecp256k1Sha256;
        let key = SoftwareSigningKey::generate(algorithm).unwrap();
        let public_key = key.public_key();
        let prehash = Sha256::digest(b"high-S verification regression");
        let signature = key.sign_prehash(algorithm, &prehash).unwrap();
        let signature = k256::ecdsa::Signature::from_slice(signature.as_bytes())
            .unwrap()
            .normalize_s();
        let (r, s) = signature.split_scalars();
        let high_s = k256::ecdsa::Signature::from_scalars(r.to_bytes(), (-s).to_bytes()).unwrap();

        assert_ne!(signature.to_bytes(), high_s.to_bytes());
        public_key
            .verify_prehash(algorithm, &prehash, &high_s.to_bytes())
            .unwrap();
    }

    #[test]
    fn brainpool_p512_private_material_round_trips_and_signs_prehashes() {
        let algorithm = SignatureScheme::EcdsaBrainpoolP512Sha512;
        let key = SoftwareSigningKey::generate(algorithm).unwrap();
        let serialized = key.serialized().unwrap();
        let restored = SoftwareSigningKey::from_serialized(algorithm, &serialized).unwrap();
        assert_eq!(restored.public_key(), key.public_key());
        let digest = [0x51; 64];
        let signature = restored.sign_prehash(algorithm, &digest).unwrap();
        assert_eq!(signature.as_bytes().len(), 128);
        restored
            .public_key()
            .verify_prehash(algorithm, &digest, signature.as_bytes())
            .unwrap();
    }

    #[test]
    fn rsa_clones_share_precomputed_key_until_the_last_owner_drops() {
        let original = SoftwareSigningKey::generate_rsa(1_024).unwrap();
        let cloned = original.clone();
        let (SoftwareSigningKey::Rsa(a), SoftwareSigningKey::Rsa(b)) = (&original, &cloned) else {
            unreachable!();
        };
        assert!(Arc::ptr_eq(a, b));
        let weak = Arc::downgrade(a);
        let public = original.public_key();
        let message = b"shared RSA key";
        let ciphertext = public.encrypt_rsa_pkcs1v15(message).unwrap();
        drop(original);
        assert_eq!(weak.strong_count(), 1);
        assert_eq!(
            cloned.decrypt_rsa_pkcs1v15(&ciphertext).unwrap().as_slice(),
            message
        );
        let digest = [0x5a; 32];
        let signature = cloned
            .sign_prehash(SignatureScheme::RsaPkcs1Sha256, &digest)
            .unwrap();
        public
            .verify_prehash(
                SignatureScheme::RsaPkcs1Sha256,
                &digest,
                signature.as_bytes(),
            )
            .unwrap();
        drop(cloned);
        assert!(weak.upgrade().is_none());
    }

    #[test]
    fn rsa_keys_sign_and_verify_caller_supplied_digests() {
        let original = SoftwareSigningKey::generate(SignatureScheme::RsaPssSha256)
            .unwrap()
            .serialized()
            .unwrap();
        for (algorithm, digest_length) in [
            (SignatureScheme::RsaPssSha256, 32),
            (SignatureScheme::RsaPssSha384, 48),
            (SignatureScheme::RsaPssSha512, 64),
            (SignatureScheme::RsaPkcs1Sha256, 32),
            (SignatureScheme::RsaPkcs1Sha384, 48),
            (SignatureScheme::RsaPkcs1Sha512, 64),
        ] {
            let key = SoftwareSigningKey::from_serialized(algorithm, &original).unwrap();
            let public_key = key.public_key();
            let prehash = vec![0x5a; digest_length];
            let signature = key.sign_prehash(algorithm, &prehash).unwrap();
            public_key
                .verify_prehash(algorithm, &prehash, signature.as_bytes())
                .unwrap();
        }
    }

    #[test]
    fn rsa_pss_accepts_an_explicit_salt_length() {
        let algorithm = SignatureScheme::RsaPssSha256;
        let key = SoftwareSigningKey::generate(algorithm).unwrap();
        let public_key = key.public_key();
        let prehash = [0x73; 32];
        let signature = key.sign_rsa_pss_prehash(algorithm, &prehash, 17).unwrap();
        public_key
            .verify_rsa_pss_prehash(algorithm, &prehash, 17, signature.as_bytes())
            .unwrap();
        assert_eq!(
            public_key.verify_rsa_pss_prehash(algorithm, &prehash, 16, signature.as_bytes()),
            Err(SoftwareSigningError::InvalidSignature)
        );
    }

    #[test]
    fn explicit_rsa_sizes_and_prime_import_support_raw_operations() {
        let key = SoftwareSigningKey::generate_rsa(1_024).unwrap();
        let public_key = key.public_key();
        let mut input = vec![0; 128];
        input[1] = 1;
        input[127] = 0x42;
        let signature = key.sign_rsa_raw(&input).unwrap();
        public_key
            .verify_rsa_raw(&input, signature.as_bytes())
            .unwrap();

        let SoftwareSigningKey::Rsa(key) = &key else {
            unreachable!();
        };
        let rebuilt = SoftwareSigningKey::from_rsa_primes(
            &key.primes()[0].to_be_bytes_trimmed_vartime(),
            &key.primes()[1].to_be_bytes_trimmed_vartime(),
            &[1, 0, 1],
        )
        .unwrap();
        assert_eq!(rebuilt.public_key(), public_key);
        let signature = rebuilt.sign_rsa_raw(&input).unwrap();
        public_key
            .verify_rsa_raw(&input, signature.as_bytes())
            .unwrap();
    }

    #[test]
    fn rsa_pkcs1_and_oaep_encryption_round_trip() {
        let key = SoftwareSigningKey::generate_rsa(1_024).unwrap();
        let public = key.public_key();
        let plaintext = b"encrypted protocol payload";
        let ciphertext = public.encrypt_rsa_pkcs1v15(plaintext).unwrap();
        assert_eq!(
            key.decrypt_rsa_pkcs1v15(&ciphertext).unwrap().as_slice(),
            plaintext
        );

        let label_digest = RsaHashAlgorithm::Sha256.digest(b"label");
        let ciphertext = public
            .encrypt_rsa_oaep_digest(plaintext, &label_digest, RsaHashAlgorithm::Sha384)
            .unwrap();
        assert_eq!(
            key.decrypt_rsa_oaep_digest(&ciphertext, &label_digest, RsaHashAlgorithm::Sha384)
                .unwrap()
                .as_slice(),
            plaintext
        );
    }

    #[test]
    fn signing_keys_reject_malformed_material_and_algorithm_mismatches() {
        for algorithm in [
            SignatureScheme::EcdsaP224Sha224,
            SignatureScheme::EcdsaP256Sha256,
            SignatureScheme::Ed25519,
            SignatureScheme::Ed448,
            SignatureScheme::EcdsaP384Sha384,
            SignatureScheme::EcdsaP521Sha512,
            SignatureScheme::EcdsaSecp256k1Sha256,
            SignatureScheme::EcdsaBrainpoolP256Sha256,
            SignatureScheme::EcdsaBrainpoolP384Sha384,
            SignatureScheme::EcdsaBrainpoolP512Sha512,
            SignatureScheme::RsaPssSha256,
            SignatureScheme::MlDsa(MlDsaParameterSet::MlDsa44),
        ] {
            assert!(matches!(
                SoftwareSigningKey::from_serialized(algorithm, &[0; 1]),
                Err(SoftwareSigningError::InvalidPrivateKey)
            ));
        }

        let ed25519 = SoftwareSigningKey::generate(SignatureScheme::Ed25519).unwrap();
        assert_eq!(
            ed25519.sign_prehash(SignatureScheme::EcdsaP256Sha256, &[0; 32]),
            Err(SoftwareSigningError::AlgorithmMismatch)
        );
        assert_eq!(
            ed25519.rsa_size(),
            Err(SoftwareSigningError::AlgorithmMismatch)
        );

        let p256 = SoftwareSigningKey::generate(SignatureScheme::EcdsaP256Sha256).unwrap();
        assert_eq!(
            p256.sign_message(SignatureScheme::Ed25519, b"message"),
            Err(SoftwareSigningError::AlgorithmMismatch)
        );
    }

    #[test]
    fn ecdsa_der_conversion_rejects_noncanonical_and_trailing_encodings() {
        for (signature, coordinate_length) in [
            (Vec::new(), 32),
            (vec![0x30, 0], 0),
            (vec![0x31, 0], 32),
            (vec![0x30, 6, 2, 1, 0x80, 2, 1, 1], 32),
            (vec![0x30, 6, 2, 1, 1, 2, 1, 1, 0], 32),
            (vec![0x30, 7, 2, 2, 0, 1, 2, 1, 1], 32),
        ] {
            assert_eq!(
                ecdsa_signature_from_der(&signature, coordinate_length),
                Err(SoftwareSigningError::InvalidSignature)
            );
        }
    }
}
