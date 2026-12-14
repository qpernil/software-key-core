//! Protocol-neutral FIPS 205 SLH-DSA operations and RFC 9909 key encodings.

use ml_dsa::pkcs8::{
    AlgorithmIdentifierRef, ObjectIdentifier, PrivateKeyInfoRef,
    der::{
        Decode, Encode, SecretDocument,
        asn1::{BitStringRef, OctetStringRef},
    },
    spki::SubjectPublicKeyInfoRef,
};
use slh_dsa::{ParameterSet, Signature, SigningKey, VerifyingKey};
use std::{fmt, sync::Arc};
use subtle::ConstantTimeEq;
use zeroize::{ZeroizeOnDrop, Zeroizing};

pub use super::{SignaturePrehash as SlhDsaPrehash, SignatureRandomization as SlhDsaRandomization};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SlhDsaError {
    InvalidPrivateKeyLength,
    InvalidPrivateKey,
    InvalidPublicKey,
    InvalidSignatureLength,
    InvalidSignature,
    InvalidContext,
    InvalidPrehash,
    RandomnessUnavailable,
    SigningFailed,
    InvalidEncoding,
}

macro_rules! parameter_sets {
    ($(($variant:ident, $algorithm:ty, $seed_length:literal, $signature_length:literal)),+ $(,)?) => {
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        pub enum SlhDsaParameterSet {
            $($variant),+
        }

        impl SlhDsaParameterSet {
            pub const ALL: [Self; 12] = [$(Self::$variant),+];

            const fn seed_length(self) -> usize {
                match self {
                    $(Self::$variant => $seed_length),+
                }
            }

            pub const fn signature_length(self) -> usize {
                match self {
                    $(Self::$variant => $signature_length),+
                }
            }

            pub const fn oid(self) -> ObjectIdentifier {
                match self {
                    $(Self::$variant => <$algorithm>::ALGORITHM_OID),+
                }
            }

            fn derive(self, seeds: &[u8]) -> Zeroizing<Vec<u8>> {
                match self {
                    $(Self::$variant => derive_key::<$algorithm>(seeds, self.seed_length())),+
                }
            }

            fn verify(
                self, public_key: &[u8], data: &[u8], context: &[u8],
                prehash: Option<SlhDsaPrehash>, signature: &[u8],
            ) -> Result<(), SlhDsaError> {
                if signature.len() != self.signature_length() {
                    return Err(SlhDsaError::InvalidSignatureLength);
                }
                validate_input(data, context, prehash)?;
                match self {
                    $(Self::$variant => verify::<$algorithm>(public_key, data, context, prehash, signature)),+
                }
            }
        }

        impl SlhDsaPrivateKey {
            fn sign_inner(
                &self, data: &[u8], context: &[u8], prehash: Option<SlhDsaPrehash>,
                randomization: SlhDsaRandomization,
            ) -> Result<Vec<u8>, SlhDsaError> {
                validate_input(data, context, prehash)?;
                let mut randomizer = Zeroizing::new(vec![0; self.parameter_set.seed_length()]);
                let randomizer = if randomization == SlhDsaRandomization::Deterministic {
                    None
                } else if getrandom::fill(&mut randomizer).is_ok() {
                    Some(randomizer.as_slice())
                } else if randomization == SlhDsaRandomization::Randomized {
                    return Err(SlhDsaError::RandomnessUnavailable);
                } else {
                    None
                };
                match self.parameter_set {
                    $(SlhDsaParameterSet::$variant => sign::<$algorithm>(&self.raw, data, context, prehash, randomizer)),+
                }
            }
        }
    };
}

parameter_sets!(
    (Sha2_128s, slh_dsa::Sha2_128s, 16, 7856),
    (Shake128s, slh_dsa::Shake128s, 16, 7856),
    (Sha2_128f, slh_dsa::Sha2_128f, 16, 17088),
    (Shake128f, slh_dsa::Shake128f, 16, 17088),
    (Sha2_192s, slh_dsa::Sha2_192s, 24, 16224),
    (Shake192s, slh_dsa::Shake192s, 24, 16224),
    (Sha2_192f, slh_dsa::Sha2_192f, 24, 35664),
    (Shake192f, slh_dsa::Shake192f, 24, 35664),
    (Sha2_256s, slh_dsa::Sha2_256s, 32, 29792),
    (Shake256s, slh_dsa::Shake256s, 32, 29792),
    (Sha2_256f, slh_dsa::Sha2_256f, 32, 49856),
    (Shake256f, slh_dsa::Shake256f, 32, 49856),
);

impl SlhDsaParameterSet {
    pub fn from_oid(oid: ObjectIdentifier) -> Option<Self> {
        Self::ALL.into_iter().find(|set| set.oid() == oid)
    }

    pub const fn public_key_length(self) -> usize {
        2 * self.seed_length()
    }

    pub const fn private_key_length(self) -> usize {
        4 * self.seed_length()
    }

    const fn algorithm(self) -> AlgorithmIdentifierRef<'static> {
        AlgorithmIdentifierRef {
            oid: self.oid(),
            parameters: None,
        }
    }
}

#[derive(Clone)]
pub struct SlhDsaPrivateKey {
    parameter_set: SlhDsaParameterSet,
    raw: Arc<Zeroizing<Vec<u8>>>,
}

impl ZeroizeOnDrop for SlhDsaPrivateKey {}

impl fmt::Debug for SlhDsaPrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SlhDsaPrivateKey")
            .field("parameter_set", &self.parameter_set)
            .finish_non_exhaustive()
    }
}

impl SlhDsaPrivateKey {
    pub fn generate(parameter_set: SlhDsaParameterSet) -> Result<Self, SlhDsaError> {
        let mut seeds = Zeroizing::new(vec![0; 3 * parameter_set.seed_length()]);
        getrandom::fill(&mut seeds).map_err(|_| SlhDsaError::RandomnessUnavailable)?;
        Ok(Self {
            parameter_set,
            raw: Arc::new(parameter_set.derive(&seeds)),
        })
    }

    /// Import the four FIPS 205 key components and verify the public root.
    pub fn from_serialized(
        parameter_set: SlhDsaParameterSet,
        raw: &[u8],
    ) -> Result<Self, SlhDsaError> {
        if raw.len() != parameter_set.private_key_length() {
            return Err(SlhDsaError::InvalidPrivateKeyLength);
        }
        let derived = parameter_set.derive(raw);
        let root = 3 * parameter_set.seed_length();
        if !bool::from(derived[root..].ct_eq(&raw[root..])) {
            return Err(SlhDsaError::InvalidPrivateKey);
        }
        Ok(Self {
            parameter_set,
            raw: Arc::new(derived),
        })
    }

    pub const fn parameter_set(&self) -> SlhDsaParameterSet {
        self.parameter_set
    }

    pub fn public_key(&self) -> &[u8] {
        &self.raw[2 * self.parameter_set.seed_length()..]
    }

    pub fn serialized(&self) -> &[u8] {
        &self.raw
    }

    pub fn sign(
        &self,
        message: &[u8],
        context: &[u8],
        randomization: SlhDsaRandomization,
    ) -> Result<Vec<u8>, SlhDsaError> {
        self.sign_inner(message, context, None, randomization)
    }

    pub fn sign_prehash(
        &self,
        digest: &[u8],
        context: &[u8],
        hash: SlhDsaPrehash,
        randomization: SlhDsaRandomization,
    ) -> Result<Vec<u8>, SlhDsaError> {
        self.sign_inner(digest, context, Some(hash), randomization)
    }

    pub fn to_pkcs8_der(&self) -> Result<Zeroizing<Vec<u8>>, SlhDsaError> {
        let info = PrivateKeyInfoRef::new(
            self.parameter_set.algorithm(),
            OctetStringRef::new(self.serialized()).map_err(|_| SlhDsaError::InvalidEncoding)?,
        );
        let document =
            SecretDocument::encode_msg(&info).map_err(|_| SlhDsaError::InvalidEncoding)?;
        Ok(Zeroizing::new(document.as_bytes().to_vec()))
    }

    pub fn from_pkcs8_der(encoded: &[u8]) -> Result<Self, SlhDsaError> {
        let info =
            PrivateKeyInfoRef::from_der(encoded).map_err(|_| SlhDsaError::InvalidEncoding)?;
        let set =
            SlhDsaParameterSet::from_oid(info.algorithm.oid).ok_or(SlhDsaError::InvalidEncoding)?;
        if info.algorithm.parameters.is_some() {
            return Err(SlhDsaError::InvalidEncoding);
        }
        let key = Self::from_serialized(set, info.private_key.as_bytes())?;
        if info
            .public_key
            .is_some_and(|public| public.as_bytes() != Some(key.public_key()))
        {
            return Err(SlhDsaError::InvalidEncoding);
        }
        Ok(key)
    }
}

pub fn slh_dsa_public_key_info(
    parameter_set: SlhDsaParameterSet,
    public_key: &[u8],
) -> Result<Vec<u8>, SlhDsaError> {
    if public_key.len() != parameter_set.public_key_length() {
        return Err(SlhDsaError::InvalidPublicKey);
    }
    SubjectPublicKeyInfoRef {
        algorithm: parameter_set.algorithm(),
        subject_public_key: BitStringRef::from_bytes(public_key)
            .map_err(|_| SlhDsaError::InvalidEncoding)?,
    }
    .to_der()
    .map_err(|_| SlhDsaError::InvalidEncoding)
}

pub fn verify_slh_dsa(
    parameter_set: SlhDsaParameterSet,
    public_key: &[u8],
    message: &[u8],
    context: &[u8],
    signature: &[u8],
) -> Result<(), SlhDsaError> {
    parameter_set.verify(public_key, message, context, None, signature)
}

pub fn verify_slh_dsa_prehash(
    parameter_set: SlhDsaParameterSet,
    public_key: &[u8],
    digest: &[u8],
    context: &[u8],
    hash: SlhDsaPrehash,
    signature: &[u8],
) -> Result<(), SlhDsaError> {
    parameter_set.verify(public_key, digest, context, Some(hash), signature)
}

fn validate_input(
    data: &[u8],
    context: &[u8],
    prehash: Option<SlhDsaPrehash>,
) -> Result<(), SlhDsaError> {
    if context.len() > 255 {
        return Err(SlhDsaError::InvalidContext);
    }
    if prehash.is_some_and(|hash| data.len() != hash.digest_length()) {
        return Err(SlhDsaError::InvalidPrehash);
    }
    Ok(())
}

fn derive_key<P: ParameterSet>(seeds: &[u8], n: usize) -> Zeroizing<Vec<u8>> {
    let sk =
        SigningKey::<P>::slh_keygen_internal(&seeds[..n], &seeds[n..2 * n], &seeds[2 * n..3 * n]);
    let raw = Zeroizing::new(sk.to_bytes());
    Zeroizing::new(raw.to_vec())
}

fn sign<P: ParameterSet>(
    raw: &[u8],
    data: &[u8],
    context: &[u8],
    prehash: Option<SlhDsaPrehash>,
    randomizer: Option<&[u8]>,
) -> Result<Vec<u8>, SlhDsaError> {
    let key = SigningKey::<P>::try_from(raw).map_err(|_| SlhDsaError::InvalidPrivateKey)?;
    let signature = if let Some(hash) = prehash {
        // FIPS 204 and FIPS 205 define the same domain-separated prehash input.
        let message = hash
            .encode(data, context)
            .map_err(|_| SlhDsaError::InvalidPrehash)?;
        key.slh_sign_internal(&[&message], randomizer)
    } else {
        key.try_sign_with_context(data, context, randomizer)
            .map_err(|_| SlhDsaError::SigningFailed)?
    };
    Ok(signature.to_vec())
}

fn verify<P: ParameterSet>(
    public_key: &[u8],
    data: &[u8],
    context: &[u8],
    prehash: Option<SlhDsaPrehash>,
    signature: &[u8],
) -> Result<(), SlhDsaError> {
    let key = VerifyingKey::<P>::try_from(public_key).map_err(|_| SlhDsaError::InvalidPublicKey)?;
    let signature =
        Signature::<P>::try_from(signature).map_err(|_| SlhDsaError::InvalidSignature)?;
    if let Some(hash) = prehash {
        let message = hash
            .encode(data, context)
            .map_err(|_| SlhDsaError::InvalidPrehash)?;
        key.slh_verify_internal(&[&message], &signature)
    } else {
        key.try_verify_with_context(data, context, &signature)
    }
    .map_err(|_| SlhDsaError::InvalidSignature)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kat_fips205_slh_dsa_prehash_signature() {
        // NIST ACVP SLH-DSA-sigGen-FIPS205, deterministic external HashSLH-DSA,
        // group 8 test 65. Compare the hash of the 17088-byte reference signature.
        use base64::{Engine, engine::general_purpose::STANDARD};
        let decode = |value| STANDARD.decode(value).unwrap();
        let seed = Zeroizing::new(decode(
            "AAfLSbaacXtU094jyISN8qXXGHrsJBp0RV33GdAlM33sm2i6Rti8e/WV+0dyXFY0DGtmHfVhyQDDZUgNos2qSA==",
        ));
        let key = SlhDsaPrivateKey::from_serialized(SlhDsaParameterSet::Shake128f, &seed).unwrap();
        let message = decode("vg==");
        let context = decode(
            "gxY2ZNhwGjzNJJi12boCX1IphM3MhOl1lwK61STEaqh6wPUR2rBSDY6r+IjcLbqBiki1GN2WCXgoEBUqfannxax145Q7jKcIQmFj1vwRhawtOH4LihceXVQwnoK4lG7ygfWZYtnnuQlTPy/7816oxpLO",
        );
        let prehash = SlhDsaPrehash::from_id(11).unwrap();
        let digest = prehash.digest(&message);
        let signature = key
            .sign_prehash(
                &digest,
                &context,
                prehash,
                SlhDsaRandomization::Deterministic,
            )
            .unwrap();
        let expected = decode("+Uxk+/LzkdwDZRGs3aB/1xP/oyuLNaqW+LrUd1nManc=");
        assert_eq!(
            crate::digest::HashAlgorithm::Sha256.digest(&signature),
            expected
        );
    }
}
