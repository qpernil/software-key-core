//! RFC 10073 Composite ML-DSA signatures with inseparable component keys.
//!
//! The RFC fixes the component algorithms, message prehash, domain separation,
//! and public/private/signature encodings for each construction. Component keys
//! are generated together and are never exposed as standalone key objects.

use crate::{
    digest::HashAlgorithm,
    post_quantum::{
        MlDsaError, MlDsaParameterSet, MlDsaPrivateKey, MlDsaRandomization,
        validate_ml_dsa_public_key, verify_ml_dsa,
    },
    software_signing::checked_ed25519_verifying_key,
};
use ml_dsa::pkcs8::{
    AlgorithmIdentifierRef, ObjectIdentifier, PrivateKeyInfoRef,
    der::{
        Decode, Encode,
        asn1::{BitStringRef, OctetStringRef},
    },
    spki::SubjectPublicKeyInfoRef,
};
use signature::{Signer, Verifier};
use std::{fmt, sync::Arc};
use zeroize::{ZeroizeOnDrop, Zeroizing};

const PREFIX: &[u8] = b"CompositeAlgorithmSignatures2025";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CompositeMlDsaConstruction {
    MlDsa44P256,
    MlDsa65P384,
    MlDsa87P384,
    MlDsa44Ed25519,
}

impl CompositeMlDsaConstruction {
    pub const ALL: [Self; 4] = [
        Self::MlDsa44P256,
        Self::MlDsa65P384,
        Self::MlDsa87P384,
        Self::MlDsa44Ed25519,
    ];

    pub const fn ml_dsa(self) -> MlDsaParameterSet {
        match self {
            Self::MlDsa44P256 | Self::MlDsa44Ed25519 => MlDsaParameterSet::MlDsa44,
            Self::MlDsa65P384 => MlDsaParameterSet::MlDsa65,
            Self::MlDsa87P384 => MlDsaParameterSet::MlDsa87,
        }
    }

    pub const fn prehash(self) -> HashAlgorithm {
        match self {
            Self::MlDsa44P256 => HashAlgorithm::Sha256,
            Self::MlDsa65P384 | Self::MlDsa87P384 | Self::MlDsa44Ed25519 => HashAlgorithm::Sha512,
        }
    }

    pub const fn label(self) -> &'static [u8] {
        match self {
            Self::MlDsa44P256 => b"COMPSIG-MLDSA44-ECDSA-P256-SHA256",
            Self::MlDsa65P384 => b"COMPSIG-MLDSA65-ECDSA-P384-SHA512",
            Self::MlDsa87P384 => b"COMPSIG-MLDSA87-ECDSA-P384-SHA512",
            Self::MlDsa44Ed25519 => b"COMPSIG-MLDSA44-Ed25519-SHA512",
        }
    }

    pub const fn oid(self) -> ObjectIdentifier {
        ObjectIdentifier::new_unwrap(match self {
            Self::MlDsa44P256 => "1.3.6.1.5.5.7.6.40",
            Self::MlDsa65P384 => "1.3.6.1.5.5.7.6.46",
            Self::MlDsa87P384 => "1.3.6.1.5.5.7.6.49",
            Self::MlDsa44Ed25519 => "1.3.6.1.5.5.7.6.39",
        })
    }

    pub fn from_oid(oid: ObjectIdentifier) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|construction| construction.oid() == oid)
    }

    const fn ecdsa_curve_oid(self) -> Option<ObjectIdentifier> {
        match self {
            Self::MlDsa44P256 => Some(ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7")),
            Self::MlDsa65P384 | Self::MlDsa87P384 => {
                Some(ObjectIdentifier::new_unwrap("1.3.132.0.34"))
            }
            Self::MlDsa44Ed25519 => None,
        }
    }

    const fn scalar_length(self) -> usize {
        match self {
            Self::MlDsa44P256 | Self::MlDsa44Ed25519 => 32,
            _ => 48,
        }
    }

    pub const fn public_key_length(self) -> usize {
        let traditional_length = match self {
            Self::MlDsa44Ed25519 => 32,
            _ => 1 + 2 * self.scalar_length(),
        };
        self.ml_dsa().public_key_length() + traditional_length
    }

    /// The ECDSA component uses variable-length DER; Ed25519 uses 64 bytes.
    pub const fn signature_max_length(self) -> usize {
        let traditional_length = match self {
            Self::MlDsa44Ed25519 => 64,
            _ => 2 * self.scalar_length() + 8,
        };
        self.ml_dsa().signature_length() + traditional_length
    }

    pub const fn private_key_length(self) -> usize {
        match self {
            Self::MlDsa44P256 => 83,
            Self::MlDsa44Ed25519 => 64,
            _ => 96,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CompositeMlDsaError {
    InvalidPrivateKey,
    InvalidPublicKey,
    InvalidSignature,
    InvalidContext,
    InvalidPrehash,
    RandomnessUnavailable,
    SigningFailed,
    EncodingFailed,
}

impl From<MlDsaError> for CompositeMlDsaError {
    fn from(error: MlDsaError) -> Self {
        match error {
            MlDsaError::InvalidContext => Self::InvalidContext,
            MlDsaError::InvalidPublicKey => Self::InvalidPublicKey,
            MlDsaError::InvalidSignature => Self::InvalidSignature,
            MlDsaError::RandomnessUnavailable => Self::RandomnessUnavailable,
            MlDsaError::SigningFailed => Self::SigningFailed,
            _ => Self::InvalidPrivateKey,
        }
    }
}

enum TraditionalPrivate {
    P256(p256::ecdsa::SigningKey),
    P384(p384::ecdsa::SigningKey),
    Ed25519(ed25519_dalek::SigningKey),
}

struct Components {
    ml_dsa: MlDsaPrivateKey,
    traditional: TraditionalPrivate,
}

/// Cached typed keys share ownership and zeroize when their final owner drops.
#[derive(Clone)]
pub struct CompositeMlDsaPrivateKey {
    construction: CompositeMlDsaConstruction,
    components: Arc<Components>,
}

impl ZeroizeOnDrop for CompositeMlDsaPrivateKey {}

impl fmt::Debug for CompositeMlDsaPrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CompositeMlDsaPrivateKey")
            .field("construction", &self.construction)
            .finish_non_exhaustive()
    }
}

impl CompositeMlDsaPrivateKey {
    pub fn generate(construction: CompositeMlDsaConstruction) -> Result<Self, CompositeMlDsaError> {
        let ml_dsa = MlDsaPrivateKey::generate(construction.ml_dsa())?;
        // The traditional key is generated independently of the ML-DSA seed.
        let mut secret = Zeroizing::new(vec![0u8; construction.scalar_length()]);
        let traditional = loop {
            getrandom::fill(&mut secret).map_err(|_| CompositeMlDsaError::RandomnessUnavailable)?;
            let key = match construction {
                CompositeMlDsaConstruction::MlDsa44P256 => {
                    p256::ecdsa::SigningKey::from_slice(&secret).map(TraditionalPrivate::P256)
                }
                CompositeMlDsaConstruction::MlDsa65P384
                | CompositeMlDsaConstruction::MlDsa87P384 => {
                    p384::ecdsa::SigningKey::from_slice(&secret).map(TraditionalPrivate::P384)
                }
                CompositeMlDsaConstruction::MlDsa44Ed25519 => {
                    let seed = secret
                        .as_slice()
                        .try_into()
                        .map_err(|_| CompositeMlDsaError::InvalidPrivateKey)?;
                    break TraditionalPrivate::Ed25519(ed25519_dalek::SigningKey::from_bytes(seed));
                }
            };
            if let Ok(key) = key {
                break key;
            }
        };
        Ok(Self {
            construction,
            components: Arc::new(Components {
                ml_dsa,
                traditional,
            }),
        })
    }

    pub const fn construction(&self) -> CompositeMlDsaConstruction {
        self.construction
    }

    /// RFC 10073 section 4.2 concatenates the ML-DSA seed and the traditional
    /// private key. Ed25519 uses its raw seed; ECDSA uses DER ECPrivateKey.
    pub fn from_serialized(
        construction: CompositeMlDsaConstruction,
        bytes: &[u8],
    ) -> Result<Self, CompositeMlDsaError> {
        let invalid = || CompositeMlDsaError::InvalidPrivateKey;
        let (seed, traditional_key) = bytes.split_at_checked(32).ok_or_else(invalid)?;
        let traditional = match construction.ecdsa_curve_oid() {
            None => {
                let seed = traditional_key.try_into().map_err(|_| invalid())?;
                TraditionalPrivate::Ed25519(ed25519_dalek::SigningKey::from_bytes(seed))
            }
            Some(curve) => {
                let ec = sec1::EcPrivateKey::from_der(traditional_key).map_err(|_| invalid())?;
                if ec.parameters != Some(sec1::EcParameters::NamedCurve(curve))
                    || ec.public_key.is_some()
                    || ec.private_key.len() != construction.scalar_length()
                {
                    return Err(invalid());
                }
                if construction == CompositeMlDsaConstruction::MlDsa44P256 {
                    p256::ecdsa::SigningKey::from_slice(ec.private_key)
                        .map(TraditionalPrivate::P256)
                } else {
                    p384::ecdsa::SigningKey::from_slice(ec.private_key)
                        .map(TraditionalPrivate::P384)
                }
                .map_err(|_| invalid())?
            }
        };
        let ml_dsa = MlDsaPrivateKey::from_seed_slice(construction.ml_dsa(), seed)?;
        Ok(Self {
            construction,
            components: Arc::new(Components {
                ml_dsa,
                traditional,
            }),
        })
    }

    pub fn serialized(&self) -> Result<Zeroizing<Vec<u8>>, CompositeMlDsaError> {
        let mut bytes = Zeroizing::new(Vec::with_capacity(self.construction.private_key_length()));
        let seed = self
            .components
            .ml_dsa
            .seed()
            .ok_or(CompositeMlDsaError::InvalidPrivateKey)?;
        bytes.extend_from_slice(seed.as_slice());
        let scalar = Zeroizing::new(match &self.components.traditional {
            TraditionalPrivate::P256(key) => key.to_bytes().to_vec(),
            TraditionalPrivate::P384(key) => key.to_bytes().to_vec(),
            TraditionalPrivate::Ed25519(key) => {
                bytes.extend_from_slice(key.as_bytes());
                return Ok(bytes);
            }
        });
        let curve = self
            .construction
            .ecdsa_curve_oid()
            .ok_or(CompositeMlDsaError::EncodingFailed)?;
        let ec = Zeroizing::new(
            sec1::EcPrivateKey {
                private_key: &scalar,
                parameters: Some(sec1::EcParameters::NamedCurve(curve)),
                public_key: None,
            }
            .to_der()
            .map_err(|_| CompositeMlDsaError::EncodingFailed)?,
        );
        bytes.extend_from_slice(&ec);
        Ok(bytes)
    }

    pub fn public_key(&self) -> Vec<u8> {
        let mut public = self.components.ml_dsa.public_key();
        match &self.components.traditional {
            TraditionalPrivate::P256(key) => {
                public.extend_from_slice(key.verifying_key().to_sec1_point(false).as_bytes())
            }
            TraditionalPrivate::P384(key) => {
                public.extend_from_slice(key.verifying_key().to_sec1_point(false).as_bytes())
            }
            TraditionalPrivate::Ed25519(key) => {
                public.extend_from_slice(key.verifying_key().as_bytes())
            }
        }
        public
    }

    pub fn sign(
        &self,
        message: &[u8],
        context: &[u8],
        randomization: MlDsaRandomization,
    ) -> Result<Vec<u8>, CompositeMlDsaError> {
        self.sign_prehashed(
            &self.construction.prehash().digest(message),
            context,
            randomization,
        )
    }

    /// Sign an externally computed PH(M), preserving the RFC combiner and
    /// pure ML-DSA context. This is not FIPS 204 HashML-DSA.
    pub fn sign_prehashed(
        &self,
        digest: &[u8],
        context: &[u8],
        randomization: MlDsaRandomization,
    ) -> Result<Vec<u8>, CompositeMlDsaError> {
        let message = message_representative(self.construction, digest, context)?;
        let mut signature =
            self.components
                .ml_dsa
                .sign(&message, self.construction.label(), randomization)?;
        match &self.components.traditional {
            TraditionalPrivate::P256(key) => {
                let traditional: p256::ecdsa::Signature = key
                    .try_sign(&message)
                    .map_err(|_| CompositeMlDsaError::SigningFailed)?;
                signature.extend_from_slice(traditional.to_der().as_bytes());
            }
            TraditionalPrivate::P384(key) => {
                let traditional: p384::ecdsa::Signature = key
                    .try_sign(&message)
                    .map_err(|_| CompositeMlDsaError::SigningFailed)?;
                signature.extend_from_slice(traditional.to_der().as_bytes());
            }
            TraditionalPrivate::Ed25519(key) => {
                let traditional: ed25519_dalek::Signature = key
                    .try_sign(&message)
                    .map_err(|_| CompositeMlDsaError::SigningFailed)?;
                signature.extend_from_slice(&traditional.to_bytes());
            }
        }
        Ok(signature)
    }

    pub fn to_pkcs8_der(&self) -> Result<Zeroizing<Vec<u8>>, CompositeMlDsaError> {
        let bytes = self.serialized()?;
        PrivateKeyInfoRef::new(
            AlgorithmIdentifierRef {
                oid: self.construction.oid(),
                parameters: None,
            },
            OctetStringRef::new(&bytes).map_err(|_| CompositeMlDsaError::EncodingFailed)?,
        )
        .to_der()
        .map(Zeroizing::new)
        .map_err(|_| CompositeMlDsaError::EncodingFailed)
    }

    pub fn from_pkcs8_der(bytes: &[u8]) -> Result<Self, CompositeMlDsaError> {
        let info = PrivateKeyInfoRef::from_der(bytes)
            .map_err(|_| CompositeMlDsaError::InvalidPrivateKey)?;
        if info.algorithm.parameters.is_some() {
            return Err(CompositeMlDsaError::InvalidPrivateKey);
        }
        let construction = CompositeMlDsaConstruction::from_oid(info.algorithm.oid)
            .ok_or(CompositeMlDsaError::InvalidPrivateKey)?;
        let key = Self::from_serialized(construction, info.private_key.as_bytes())?;
        if info
            .public_key
            .is_some_and(|public| public.as_bytes() != Some(key.public_key().as_slice()))
        {
            return Err(CompositeMlDsaError::InvalidPrivateKey);
        }
        Ok(key)
    }
}

pub fn validate_public_key(
    construction: CompositeMlDsaConstruction,
    public: &[u8],
) -> Result<(), CompositeMlDsaError> {
    if public.len() != construction.public_key_length() {
        return Err(CompositeMlDsaError::InvalidPublicKey);
    }
    let (pq, traditional) = public.split_at(construction.ml_dsa().public_key_length());
    validate_ml_dsa_public_key(construction.ml_dsa(), pq)?;
    if construction == CompositeMlDsaConstruction::MlDsa44Ed25519 {
        return checked_ed25519_verifying_key(traditional)
            .map(|_| ())
            .map_err(|_| CompositeMlDsaError::InvalidPublicKey);
    }
    if traditional.first() != Some(&4) {
        return Err(CompositeMlDsaError::InvalidPublicKey);
    }
    if construction == CompositeMlDsaConstruction::MlDsa44P256 {
        p256::ecdsa::VerifyingKey::from_sec1_bytes(traditional).map(|_| ())
    } else {
        p384::ecdsa::VerifyingKey::from_sec1_bytes(traditional).map(|_| ())
    }
    .map_err(|_| CompositeMlDsaError::InvalidPublicKey)
}

pub fn public_key_info(
    construction: CompositeMlDsaConstruction,
    public: &[u8],
) -> Result<Vec<u8>, CompositeMlDsaError> {
    validate_public_key(construction, public)?;
    SubjectPublicKeyInfoRef {
        algorithm: AlgorithmIdentifierRef {
            oid: construction.oid(),
            parameters: None,
        },
        subject_public_key: BitStringRef::from_bytes(public)
            .map_err(|_| CompositeMlDsaError::EncodingFailed)?,
    }
    .to_der()
    .map_err(|_| CompositeMlDsaError::EncodingFailed)
}

pub fn verify(
    construction: CompositeMlDsaConstruction,
    public: &[u8],
    message: &[u8],
    context: &[u8],
    signature: &[u8],
) -> Result<(), CompositeMlDsaError> {
    verify_prehashed(
        construction,
        public,
        &construction.prehash().digest(message),
        context,
        signature,
    )
}

pub fn verify_prehashed(
    construction: CompositeMlDsaConstruction,
    public: &[u8],
    digest: &[u8],
    context: &[u8],
    signature: &[u8],
) -> Result<(), CompositeMlDsaError> {
    validate_public_key(construction, public)?;
    let message = message_representative(construction, digest, context)?;
    let (pq, traditional) = public.split_at(construction.ml_dsa().public_key_length());
    let (pq_sig, traditional_sig) = signature
        .split_at_checked(construction.ml_dsa().signature_length())
        .ok_or(CompositeMlDsaError::InvalidSignature)?;
    verify_ml_dsa(
        construction.ml_dsa(),
        pq,
        &message,
        construction.label(),
        pq_sig,
    )?;
    match construction {
        CompositeMlDsaConstruction::MlDsa44P256 => {
            let key = p256::ecdsa::VerifyingKey::from_sec1_bytes(traditional)
                .map_err(|_| CompositeMlDsaError::InvalidPublicKey)?;
            let signature = p256::ecdsa::Signature::from_der(traditional_sig)
                .map_err(|_| CompositeMlDsaError::InvalidSignature)?;
            key.verify(&message, &signature)
                .map_err(|_| CompositeMlDsaError::InvalidSignature)
        }
        CompositeMlDsaConstruction::MlDsa65P384 | CompositeMlDsaConstruction::MlDsa87P384 => {
            let key = p384::ecdsa::VerifyingKey::from_sec1_bytes(traditional)
                .map_err(|_| CompositeMlDsaError::InvalidPublicKey)?;
            let signature = p384::ecdsa::Signature::from_der(traditional_sig)
                .map_err(|_| CompositeMlDsaError::InvalidSignature)?;
            key.verify(&message, &signature)
                .map_err(|_| CompositeMlDsaError::InvalidSignature)
        }
        CompositeMlDsaConstruction::MlDsa44Ed25519 => {
            let key = checked_ed25519_verifying_key(traditional)
                .map_err(|_| CompositeMlDsaError::InvalidPublicKey)?;
            let signature = ed25519_dalek::Signature::try_from(traditional_sig)
                .map_err(|_| CompositeMlDsaError::InvalidSignature)?;
            key.verify_strict(&message, &signature)
                .map_err(|_| CompositeMlDsaError::InvalidSignature)
        }
    }
}

fn message_representative(
    construction: CompositeMlDsaConstruction,
    digest: &[u8],
    context: &[u8],
) -> Result<Vec<u8>, CompositeMlDsaError> {
    let length = u8::try_from(context.len()).map_err(|_| CompositeMlDsaError::InvalidContext)?;
    if digest.len() != construction.prehash().output_length() {
        return Err(CompositeMlDsaError::InvalidPrehash);
    }
    let mut message = PREFIX.to_vec();
    message.extend_from_slice(construction.label());
    message.push(length);
    message.extend_from_slice(context);
    message.extend_from_slice(digest);
    Ok(message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine, engine::general_purpose::STANDARD};
    use serde_json::Value;

    fn vectors() -> Value {
        serde_json::from_str(include_str!("../tests/vectors/rfc10073.json")).unwrap()
    }

    fn decode(value: &Value) -> Vec<u8> {
        STANDARD.decode(value.as_str().unwrap()).unwrap()
    }

    fn construction(test: &Value) -> CompositeMlDsaConstruction {
        match test["tcId"].as_str().unwrap() {
            "id-MLDSA44-ECDSA-P256-SHA256" => CompositeMlDsaConstruction::MlDsa44P256,
            "id-MLDSA65-ECDSA-P384-SHA512" => CompositeMlDsaConstruction::MlDsa65P384,
            "id-MLDSA87-ECDSA-P384-SHA512" => CompositeMlDsaConstruction::MlDsa87P384,
            "id-MLDSA44-Ed25519-SHA512" => CompositeMlDsaConstruction::MlDsa44Ed25519,
            _ => panic!("unexpected RFC vector"),
        }
    }

    #[test]
    fn kat_rfc10073_public_private_encodings_and_signatures() {
        let vectors = vectors();
        let message = decode(&vectors["m"]);
        let context = decode(&vectors["ctx"]);
        assert_eq!(
            vectors["tests"].as_array().unwrap().len(),
            CompositeMlDsaConstruction::ALL.len()
        );
        for test in vectors["tests"].as_array().unwrap() {
            let construction = construction(test);
            let public = decode(&test["pk"]);
            let serialized = decode(&test["sk"]);
            let private =
                CompositeMlDsaPrivateKey::from_serialized(construction, &serialized).unwrap();
            assert_eq!(private.public_key(), public);
            assert_eq!(*private.serialized().unwrap(), serialized);
            assert_eq!(*private.to_pkcs8_der().unwrap(), decode(&test["sk_pkcs8"]));
            let restored =
                CompositeMlDsaPrivateKey::from_pkcs8_der(&decode(&test["sk_pkcs8"])).unwrap();
            assert_eq!(restored.construction(), construction);
            assert_eq!(restored.public_key(), public);
            for (field, context) in [("s", &[][..]), ("sWithContext", context.as_slice())] {
                let signature = decode(&test[field]);
                verify(construction, &public, &message, context, &signature).unwrap();
                let digest = construction.prehash().digest(&message);
                verify_prehashed(construction, &public, &digest, context, &signature).unwrap();
                for offset in [
                    0,
                    construction.ml_dsa().signature_length(),
                    signature.len() - 1,
                ] {
                    let mut corrupt = signature.clone();
                    corrupt[offset] ^= 1;
                    assert!(
                        verify(construction, &public, &message, context, &corrupt).is_err(),
                        "{} offset {offset}",
                        test["tcId"]
                    );
                }
                assert!(
                    verify(construction, &public, b"wrong message", context, &signature).is_err()
                );
                assert!(
                    verify(
                        construction,
                        &public,
                        &message,
                        b"wrong context",
                        &signature
                    )
                    .is_err()
                );
                let mut trailing = signature.clone();
                trailing.push(0);
                assert!(verify(construction, &public, &message, context, &trailing).is_err());
                assert!(
                    verify(
                        construction,
                        &public,
                        &message,
                        context,
                        &signature[..signature.len() - 1]
                    )
                    .is_err()
                );
                let generated = private
                    .sign(&message, context, MlDsaRandomization::Deterministic)
                    .unwrap();
                assert!(generated.len() <= construction.signature_max_length());
                verify(construction, &public, &message, context, &generated).unwrap();
                assert_eq!(
                    generated,
                    private
                        .sign_prehashed(&digest, context, MlDsaRandomization::Deterministic)
                        .unwrap()
                );
            }
        }
    }

    #[test]
    fn kat_rfc10073_self_signed_certificates() {
        use x509_cert::Certificate;
        let vectors = vectors();
        for test in vectors["tests"].as_array().unwrap() {
            let construction = construction(test);
            let certificate = Certificate::from_der(&decode(&test["x5c"])).unwrap();
            let spki = &certificate.tbs_certificate().subject_public_key_info();
            assert_eq!(spki.algorithm.oid, construction.oid());
            assert!(spki.algorithm.parameters.is_none());
            assert_eq!(
                certificate.signature_algorithm(),
                certificate.tbs_certificate().signature()
            );
            assert_eq!(certificate.signature_algorithm().oid, construction.oid());
            assert!(certificate.signature_algorithm().parameters.is_none());
            let public = decode(&test["pk"]);
            assert_eq!(spki.subject_public_key.as_bytes().unwrap(), public);
            assert_eq!(
                spki.to_der().unwrap(),
                public_key_info(construction, &public).unwrap()
            );
            verify(
                construction,
                &public,
                &certificate.tbs_certificate().to_der().unwrap(),
                &[],
                certificate.signature().as_bytes().unwrap(),
            )
            .unwrap();
        }
    }

    #[test]
    fn pkcs8_optional_public_key_must_match_and_parameters_must_be_absent() {
        use ml_dsa::pkcs8::der::asn1::AnyRef;
        for suite in CompositeMlDsaConstruction::ALL {
            let key = CompositeMlDsaPrivateKey::generate(suite).unwrap();
            let raw = key.serialized().unwrap();
            let public = key.public_key();
            let mut info = PrivateKeyInfoRef::new(
                AlgorithmIdentifierRef {
                    oid: suite.oid(),
                    parameters: None,
                },
                OctetStringRef::new(&raw).unwrap(),
            );
            info.public_key = Some(BitStringRef::from_bytes(&public).unwrap());
            let encoded = Zeroizing::new(info.to_der().unwrap());
            assert_eq!(
                CompositeMlDsaPrivateKey::from_pkcs8_der(&encoded)
                    .unwrap()
                    .public_key(),
                public
            );
            let mut corrupted_public = public.clone();
            corrupted_public[0] ^= 1;
            info.public_key = Some(BitStringRef::from_bytes(&corrupted_public).unwrap());
            let encoded = Zeroizing::new(info.to_der().unwrap());
            assert!(CompositeMlDsaPrivateKey::from_pkcs8_der(&encoded).is_err());
            info.public_key = None;
            info.algorithm.parameters = Some(AnyRef::NULL);
            let encoded = Zeroizing::new(info.to_der().unwrap());
            assert!(CompositeMlDsaPrivateKey::from_pkcs8_der(&encoded).is_err());
        }
    }

    #[test]
    fn generated_keys_context_limits_import_validation_and_cross_construction() {
        for construction in CompositeMlDsaConstruction::ALL {
            let private = CompositeMlDsaPrivateKey::generate(construction).unwrap();
            let public = private.public_key();
            assert_eq!(public.len(), construction.public_key_length());
            assert_eq!(
                private.serialized().unwrap().len(),
                construction.private_key_length()
            );
            for context in [&[][..], &[7; 255][..]] {
                let signature = private
                    .sign(&[], context, MlDsaRandomization::Randomized)
                    .unwrap();
                verify(construction, &public, &[], context, &signature).unwrap();
                for other in CompositeMlDsaConstruction::ALL {
                    if other != construction {
                        assert!(verify(other, &public, &[], context, &signature).is_err());
                    }
                }
            }
            assert_eq!(
                private
                    .sign(b"m", &[0; 256], MlDsaRandomization::Deterministic)
                    .unwrap_err(),
                CompositeMlDsaError::InvalidContext
            );
            assert_eq!(
                private
                    .sign_prehashed(&[], &[], MlDsaRandomization::Deterministic)
                    .unwrap_err(),
                CompositeMlDsaError::InvalidPrehash
            );
            let mut malformed = public.clone();
            malformed[construction.ml_dsa().public_key_length()..].fill(0);
            assert!(validate_public_key(construction, &malformed).is_err());
            let mut encoded = private.serialized().unwrap();
            encoded.push(0);
            assert!(CompositeMlDsaPrivateKey::from_serialized(construction, &encoded).is_err());
            assert!(CompositeMlDsaPrivateKey::from_serialized(construction, &[0; 31]).is_err());
            let mut pkcs8 = private.to_pkcs8_der().unwrap();
            pkcs8.push(0);
            assert!(CompositeMlDsaPrivateKey::from_pkcs8_der(&pkcs8).is_err());
            assert_eq!(
                format!("{private:?}"),
                format!("CompositeMlDsaPrivateKey {{ construction: {construction:?}, .. }}")
            );
        }
    }
}
