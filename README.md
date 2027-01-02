# software-key-core

This repository contains two independently usable workspace crates shared by
security-token providers and device emulators:

| Crate | Responsibility |
| --- | --- |
| `software-key-core` | Protocol-neutral software keys, cryptographic constructions, and optional X.509 adapters. |
| [`durable-state`](crates/durable-state/README.md) | Portable atomic file publication, Unix file locking, and durable mutation scheduling. No cryptographic dependency. |

The `software-key-core` crate owns reusable RSA, elliptic-curve, Ed25519 and X25519 key generation,
public-key projection, signing, verification and raw key agreement. Its
symmetric adapters cover AES and Triple-DES, while its construction APIs cover
CBC, CTR, CMAC, CCM, GCM/GMAC, PKCS #7 padding, RFC 3394 key wrap and RFC 5649
key wrap with padding. The construction APIs operate over caller-supplied block
capabilities, allowing the same implementation to serve software keys and
hardware-held keys. AES-specific names are reserved for convenience APIs which
actually accept AES key bytes. `cmac_with_cbc` combines one block encryption
for CMAC subkeys with one unpadded, zero-IV CBC call for the complete prepared
message, reducing hardware round trips. It shares final-block/subkey handling
with the block-only `cmac_with` construction.

Digest support is similarly centralized: SHA-1, SHA-2 and SHA-3 hashing,
streaming hash contexts, HMAC, MGF1, X9.63 KDF, HKDF and PBKDF2-HMAC. RSA
PKCS #1 v1.5, OAEP and PSS encodings can be composed with caller-supplied raw
RSA operations, independently of where the key lives. ML-KEM and ML-DSA key
operations and serialization are shared as well. Fixed-width/DER ECDSA
signature conversion is likewise key-implementation independent. The crate also owns SCP03
KDF, cryptogram and padding operations, the Yubico password KDF, and both sides
of the ARKG-P256 public/private derivation. Supported Weierstrass curves include
P-224/P-256/P-384/P-521, secp256k1, and Brainpool P-256/P-384/P-512. Classical
asymmetric keys also support PKCS#8 import/export at protocol boundaries such
as YubiHSM RSA-AES key wrapping.

RSA generation and untrusted private/public import use the shared
[`rsa_keys` boundary](docs/rsa-key-validation.md). It validates key quality,
recalculates CRT parameters and performs private-key pairwise tests. Protocol
size/exponent acceptance is separate; trusted state restoration is explicit.

Ed25519 and Ed448 public points and signatures use the shared
[Edwards validation policy](docs/edwards-key-validation.md). Private seeds retain
their full 32-byte or 57-byte input domain; weak-key and encoding checks apply
to public points and signature verification.

Expanded ML-KEM private imports use the shared
[key validation policy](docs/ml-kem-key-validation.md): encoding and hash checks
followed by randomized encapsulation/decapsulation pairwise consistency for all
three parameter sets. Expanded ML-DSA imports use the shared
[ML-DSA validation policy](docs/ml-dsa-key-validation.md): coefficient ranges,
`tr`/`t0` consistency and a signing/verification pairwise test. Both algorithms
accept RFC PKCS #8 seed, expanded and combined encodings; combined forms must
match completely. The software token, virtual PIV, and virtual YubiHSM share
standalone import validation and seed-preferred serialization, preserving
expanded keys when no seed exists. Concrete hybrid KEMs retain their inseparable
seed formats.

The `x509-validation` feature validates configured certificate roots and
explicitly provisioned P-256 CA public keys with the portable RFC 5280 validator.
A bare key is represented as an RFC 5914 trust anchor, without fabricating a
signed CA certificate. Presented issuer names help build paths, but signatures
must terminate at the configured key. Critical certificate policies, including
GlobalPlatform OCE policies, are processed; malformed policy syntax, unknown
critical extensions, invalid signatures, expiry, and incompatible key usage are
rejected. A bare key supplies no CA validity interval or name constraints; those
remain the provisioning owner's policy. Public DER vectors cover direct and
intermediate OCE paths and rejection cases.

The `counter_kdf` module supplies a single-output SP 800-108 AES-CMAC counter
KDF with caller-ordered byte arrays, one iteration counter, and an optional
encoded output length. It supports AES-128/192/256 base keys, byte-aligned
8–32-bit counters, 8–64-bit length fields, both byte orders, and requested-key
or generated-segment length accounting. Results and working buffers use
zeroizing storage. `cmac_counter_kdf_with` accepts a fallible CMAC operation,
allowing hardware key handles without exporting their values. The byte-key
convenience function uses the same engine. All fields are validated before
invoking CMAC; callback failures discard partial output and propagate to the
caller. The caller retains output-size limits and object policy;
PKCS #11 parameter parsing and permissions remain in pkcs11rs. Independent
OpenSSL-CMAC vectors cover SCP03 layouts and multi-block truncation.

ML-DSA public-key validation and SubjectPublicKeyInfo encoding operate on the
fixed-size raw encoding without expanding a verification matrix. Every
correctly sized FIPS 204 public-key encoding is decodable. Tests compare DER
against the upstream encoder for all parameter sets and exercise metadata
operations on a 64 KiB stack. ML-DSA uses upstream
[RustCrypto/signatures](https://github.com/RustCrypto/signatures) release
0.1.2 from crates.io, including the matrix stack fix. The stack regression
suite covers all three parameter sets in debug and release builds. With
allocation enabled, the ML-DSA implementation stores private matrices as `MaybeBox` rows,
so sampling and cloning avoid a full inline matrix. The public lattice types
and constructors are unchanged; other vectors and intermediate values still
use stack space.
Private-key generation and import, public-key construction, signing, and
verification run directly on the caller's thread. Tests cover all three
ML-DSA parameter sets on 512 KiB stacks, including unoptimized builds. This is
a tested configuration rather than a portable bound; callers need additional
headroom for their own stack frames.
Cloned ML-DSA and ML-KEM handles share immutable expanded key state through
`Arc`. RSA handles similarly share the private key and its CRT precomputation.
Cloning does not duplicate key material or spawn a worker. Each underlying key
is zeroized when its last owner is dropped; object metadata and policy remain
owned by the caller. Sharing and last-owner release are covered by clone-lifetime
tests, including signing/decryption or decapsulation after the original is dropped.

`MlDsaPrivateKey::sign_prehash` and `verify_ml_dsa_prehash` implement FIPS 204
HashML-DSA for caller-computed digests. `MlDsaPrehash` validates SHA-2, SHA-3,
and SHAKE digest lengths and constructs the domain separator, context, and DER
hash OID. Context length is
0–255 bytes inclusive for both modes. `MlDsaPrehash::context` exposes clonable
incremental SHA-2/SHA-3/SHAKE hashing; `digest` supplies the one-shot equivalent.

`MlDsaPrivateKey::sign_external_mu` accepts an exact 64-byte FIPS 204
message representative μ and uses randomized signing. The caller must
incorporate the public-key hash, domain, context and message into μ.
The signer cannot validate those inputs from μ alone. It signs μ directly
without repeating message formatting or hashing. The explicit deterministic
variant is `sign_external_mu_deterministic`.
`sign_external_mu_with_randomization` accepts all three `MlDsaRandomization`
policies. `Randomized` reports `RandomnessUnavailable` if fresh randomness
fails, while `HedgePreferred` allows deterministic fallback. `Deterministic`
skips the RNG.

For pure ML-DSA, `MlDsaParameterSet::message_mu` initializes a constant-size
SHAKE256 state with the raw public key hash, domain and context. Feed the
original message to `MlDsaMuContext::update` in any number of chunks and
call `finalize` to obtain μ. A verifier can pass its independently computed
representative to `verify_ml_dsa_mu`. The verifier must compute μ from the
expected public key, context and message.

For HashML-DSA, `MlDsaParameterSet::prehash_mu` computes μ from the raw public key,
digest, context and hash algorithm. A local signer can use `sign_prehash`
directly.

### SLH-DSA

The `slh-dsa` feature exposes all twelve FIPS 205 SHA-2 and SHAKE parameter
sets through `post_quantum`. It provides key generation, validated raw key
import, pure and prehash signing and verification, and RFC 9909 PKCS #8 and
SubjectPublicKeyInfo encoding. Private key material is zeroized when its last
owner is dropped. A NIST ACVP known-answer test covers deterministic
HashSLH-DSA with a caller-computed SHAKE128 digest. ML-DSA and SLH-DSA
share the `SignaturePrehash` and `SignatureRandomization` types.

### Concrete hybrid KEM specification profile

The `hybrid_kem` module implements exactly
`draft-irtf-cfrg-concrete-hybrid-kems-04` (6 July 2026), with the generic CG
framework fixed by `draft-irtf-cfrg-hybrid-kems-12`. The three supported
constructions are `MLKEM768-P256`, `MLKEM768-X25519`, and
`MLKEM1024-P384`; the X25519 construction is byte-for-byte the X-Wing
construction in `draft-connolly-cfrg-xwing-kem-10`.

The component specifications are FIPS 203 for ML-KEM, FIPS 202 for SHAKE256
and SHA3-256, SEC 1 version 2.0 uncompressed point encoding for P-256/P-384,
and RFC 7748 for X25519. Public keys are `ek_PQ || ek_T`, ciphertexts are
`ct_PQ || ct_T`, and the combiner returns 32 bytes. The respective public-key
lengths are 1249, 1216, and 1665 bytes; ciphertext lengths are 1153, 1120, and
1665 bytes. A private key is the draft's single 32-byte seed. The library
derives both components internally and never exposes either private component
as a separately usable key. Official draft-04 vectors cover all three
constructions, alongside malformed-point, non-contributory-X25519, and
cross-construction rejection tests.

The `composite_ml_dsa` module implements RFC 10073's MLDSA44-ECDSA-P256-SHA256,
MLDSA65-ECDSA-P384-SHA512, MLDSA87-ECDSA-P384-SHA512, and
MLDSA44-Ed25519-SHA512 constructions. Each private object owns independently
generated component keys. Public values concatenate the FIPS 204 public key
and the uncompressed ECDSA point or 32-byte Ed25519 public key. Private values
concatenate the 32-byte ML-DSA seed and either DER ECPrivateKey with its named
curve and without its publicKey field or the 32-byte Ed25519 seed. Composite
PKCS #8 and SPKI use the RFC's standard OIDs and absent parameters.

Signing forms the RFC's message representative from the fixed prefix, suite
label, application context and PH(M). Pure ML-DSA signs that representative
with the suite label as its FIPS context. ECDSA or Ed25519 signs the same
representative. Verification requires both component signatures. The signature
encoding is fixed-width ML-DSA followed by variable-length DER ECDSA or a
64-byte Ed25519 signature.
`signature_max_length` returns the required buffer size. The prehashed entry
points accept exactly the suite's PH(M) length and preserve the same domain
separation. ML-DSA hedging follows the caller's selected policy; ECDSA uses
deterministic signing. Typed component keys are cached and zeroize on final-owner
drop. RFC Appendix E signatures, private encodings, SPKI and self-signed
certificates are tested offline for all four constructions, with both empty
and nonempty contexts and rejection of corruption in either signature.

The optional `x509-signing` feature provides standard SubjectPublicKeyInfo
projection and X.509 certificate-signing adapters for software keys, including
ML-DSA certificate signatures. `CertificateSigner::from_key` uses each EC
curve's default digest. Protocols that require ECDSA with SHA-256 across
curves can select `CertificateSigner::ecdsa_sha256` explicitly.
`CertificateSigner::from_composite` signs with the RFC 10073 suite's OID,
an empty context and randomized ML-DSA.
Callers retain certificate profiles, names, extensions, validity, serial-number policy,
and protocol error mapping. The separate `x509-validation` feature provides
strict certificate parsing, signature verification, and certificate-chain
validation. Trust is supplied explicitly as CA certificates or a P-256 CA public
key; presented certificates never become anchors. Certificate-based trust uses
portable `certval` RFC 5280 path validation, including critical certificate
policies, name constraints, policy constraints, and CA path limits. Signature
verification retains the ring-backed algorithm allowlist. Revocation fetching is
not enabled. Bare P-256 CA-key trust retains the webpki path and has no
certificate-based anchor validity or constraints. Certificate validation uses
the published `certval` 0.2 release candidate with its `std` feature; consumer
workspaces do not need an OCSP dependency override.

Attestation consumers can explicitly name one exact non-root CA certificate
whose KeyUsage extension may be absent with
`CertificateTrust::validate_p256_attestation_chain`. Ordinary validation stays
strict. This opt-in does not add trust anchors or disregard present KeyUsage
restrictions. Signature verification, validity, policies, name constraints,
critical extensions, and path limits still apply to the complete original chain.
The caller must pin the trusted root and independently verify the attested key.

Private-key identity and operations are separate in the API. `KeyKind`
selects what is generated or restored, including the RSA modulus size, while
`SignatureScheme` selects the digest and padding used by one operation. Runtime
owners retain parsed keys through the protocol-neutral `SoftwarePrivateKey`
union: RSA CRT precomputation, Ed25519 expansion, EC public
derivation, X25519 setup, and ML-DSA/ML-KEM expansion happen when a key crosses
the generation/import/restore boundary rather than for every command. Compact
seeds, scalars, RSA components, and PKCS#8 are boundary representations only.
Private key allocations are zeroized on final-owner drop, and exported private
bytes are returned in zeroizing buffers.

Generic filesystem persistence mechanics belong to the independent
[`durable-state`](crates/durable-state/README.md) workspace crate. Device cores
depend on it directly for exclusive ownership, atomic writes, and immediate or
batched persistence. The provider also uses its portable file-publication helpers
for local objects, software-token headers, and device-trust records. State
formats, restoration, mutation policy, and device
lifecycle remain with consumers. `software-key-core` has no persistence
dependency or feature.

The crate does not own device- or protocol-specific identifiers and encodings,
PKCS #11 types, device authorization, object lifecycle, transport framing,
session state, or protocol-specific error mapping. Standard X.509 SPKI and
certificate-signature encoding are shared; certificate profiles and extensions
remain with callers. In particular, ARKG COSE/CBOR stays with the previewSign
callers, and SCP03 session counters and message framing stay with the
device/provider protocol layers.

The local consumers intentionally use dependency-by-path so each working
directory directly represents the code being built:

```text
software-key-core
├── ../pkcs11rs
├── ../virtual-yubikey
└── ../virtual-yubihsm
```

## Signing and buffer contracts

Raw ECDSA signing rejects prehashes wider than the curve field in bytes.
Pass the original SHA-512 digest for P-521 without padding. Protocol adapters
that accept a wider hash on smaller curves apply ECDSA truncation before signing.

The CBC, CCM, GCM and key-wrap constructions return `Zeroizing<Vec<u8>>`
for both directions. Borrow output as a slice and keep the guard until the
last use. Any copy made for a protocol response has its own lifetime.
`gcm_with` accepts 96, 104, 112, 120 and 128-bit tags. Only protocols with
the message and key usage limits in [NIST SP 800-38D, Appendix C](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38D.pdf)
should use `gcm_with_policy` with `GcmTagPolicy::AllowShort` for 32 or 64 bits.

## Development

Use `cargo build --profile dev-fast --locked` for repeated local optimized
builds and `--release` for distribution. Test builds optimize dependencies.

Rust 1.95 or newer is required. CI checks that minimum as well as stable Rust.

Dependency updates prefer stable releases and must not add prerelease dependencies.
Brainpool P-256/P-384 use stable releases. P-224, Ed448 and X448 retain the
prereleases needed for the shared RustCrypto 0.14-era interfaces; their older
stable releases use incompatible crypto dependency generations. Optional
certificate validation uses the published `certval` 0.2 release candidate and
its compatible CMS 0.3 release candidate because the corresponding stable APIs
are not published. Review these exceptions when compatible stable releases
become available. Update shared dependency versions in the consumer lockfiles
and validate with `--locked`, including known-answer tests and Rust 1.95 checks.

Run the workspace test suite with:

```console
cargo test --workspace --locked
cargo test --locked -p software-key-core kat_
cargo test --locked -p durable-state
```

The [published known-answer test coverage](docs/known-answer-tests.md) includes
FIPS 203/204 for every parameter set, NIST SHA/Triple-DES and Wycheproof
classical signature, agreement, MAC, KDF, AEAD and key-wrap corpora.

The crates are not currently published. Consumers use local paths to the
appropriate workspace package.

The current cross-project ownership review is recorded in the
[cryptographic-construction audit](docs/cryptographic-construction-audit.md).
