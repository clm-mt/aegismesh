//! KeyWitness cryptographic primitives.
//!
//! Everything here is a thin, explicit wrapper around AWS-LC (via `aws-lc-rs`).
//! No novel primitives are defined. The only "constructions" are:
//!
//! * domain-separated SHA-256 (`hash`), and
//! * an AND-composite hybrid signature (Ed25519 + ML-DSA-65) where *both*
//!   component signatures must verify over the same suite-bound message.
//!
//! Signature suites are identified by a 16-bit code point so that identities can
//! migrate between algorithms without changing the identity architecture.

use aws_lc_rs::digest;
use aws_lc_rs::encoding::AsDer;
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use aws_lc_rs::signature::{
    self, Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519, ML_DSA_65, ML_DSA_65_SIGNING,
};
use aws_lc_rs::signature::PqdsaKeyPair;
use thiserror::Error;

/// Protocol label used as the prefix of every domain-separation tag.
pub const PROTOCOL_LABEL: &str = "KeyWitness-v0";

pub const ED25519_PK_LEN: usize = 32;
pub const ED25519_SIG_LEN: usize = 64;
pub const MLDSA65_PK_LEN: usize = 1952;
pub const MLDSA65_SIG_LEN: usize = 3309;
pub const SEED_LEN: usize = 32;

pub type Digest32 = [u8; 32];

#[derive(Debug, Error, PartialEq, Eq)]
pub enum CryptoError {
    #[error("unknown signature suite 0x{0:04x}")]
    UnknownSuite(u16),
    #[error("malformed public key for suite {0:?}")]
    BadPublicKey(Suite),
    #[error("malformed signature for suite {0:?}")]
    BadSignatureEncoding(Suite),
    #[error("signature verification failed")]
    VerificationFailed,
    #[error("key generation or encoding failed")]
    KeyError,
    #[error("randomness failure")]
    Rng,
}

/// Signature suite code points (see draft-grima-tls-keywitness, "Signature Suites").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[repr(u16)]
pub enum Suite {
    Ed25519 = 0x0001,
    MlDsa65 = 0x0002,
    /// AND-composite: Ed25519 and ML-DSA-65 must both verify.
    HybridEd25519MlDsa65 = 0x0003,
}

impl Suite {
    pub fn from_u16(v: u16) -> Result<Self, CryptoError> {
        match v {
            0x0001 => Ok(Suite::Ed25519),
            0x0002 => Ok(Suite::MlDsa65),
            0x0003 => Ok(Suite::HybridEd25519MlDsa65),
            other => Err(CryptoError::UnknownSuite(other)),
        }
    }
    pub fn code(self) -> u16 {
        self as u16
    }
    pub fn public_key_len(self) -> usize {
        match self {
            Suite::Ed25519 => ED25519_PK_LEN,
            Suite::MlDsa65 => MLDSA65_PK_LEN,
            Suite::HybridEd25519MlDsa65 => ED25519_PK_LEN + MLDSA65_PK_LEN,
        }
    }
    pub fn signature_len(self) -> usize {
        match self {
            Suite::Ed25519 => ED25519_SIG_LEN,
            Suite::MlDsa65 => MLDSA65_SIG_LEN,
            Suite::HybridEd25519MlDsa65 => ED25519_SIG_LEN + MLDSA65_SIG_LEN,
        }
    }
    pub fn seed_len(self) -> usize {
        match self {
            Suite::HybridEd25519MlDsa65 => 2 * SEED_LEN,
            _ => SEED_LEN,
        }
    }
    /// True if the suite resists a cryptographically relevant quantum computer
    /// under the assumption that ML-DSA-65 is secure.
    pub fn is_post_quantum(self) -> bool {
        !matches!(self, Suite::Ed25519)
    }
    pub fn name(self) -> &'static str {
        match self {
            Suite::Ed25519 => "Ed25519",
            Suite::MlDsa65 => "ML-DSA-65",
            Suite::HybridEd25519MlDsa65 => "Ed25519+ML-DSA-65",
        }
    }
}

/// Domain-separated SHA-256: `SHA-256("KeyWitness-v0/" || tag || 0x00 || data)`.
pub fn hash(tag: &str, data: &[u8]) -> Digest32 {
    hash_parts(tag, &[data])
}

pub fn hash_parts(tag: &str, parts: &[&[u8]]) -> Digest32 {
    let mut ctx = digest::Context::new(&digest::SHA256);
    ctx.update(PROTOCOL_LABEL.as_bytes());
    ctx.update(b"/");
    ctx.update(tag.as_bytes());
    ctx.update(&[0u8]);
    for p in parts {
        ctx.update(p);
    }
    let d = ctx.finish();
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

/// Plain SHA-256 (used for RFC 6962/9162-compatible Merkle hashing and SPKI hashing).
pub fn sha256(data: &[u8]) -> Digest32 {
    let d = digest::digest(&digest::SHA256, data);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

pub fn sha256_parts(parts: &[&[u8]]) -> Digest32 {
    let mut ctx = digest::Context::new(&digest::SHA256);
    for p in parts {
        ctx.update(p);
    }
    let d = ctx.finish();
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

pub fn random_bytes<const N: usize>() -> Result<[u8; N], CryptoError> {
    let mut b = [0u8; N];
    SystemRandom::new().fill(&mut b).map_err(|_| CryptoError::Rng)?;
    Ok(b)
}

/// Constant-time equality for digests and keys.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && aws_lc_rs::constant_time::verify_slices_are_equal(a, b).is_ok()
}

/// The exact byte string that is signed: binds protocol, suite and context.
///
/// `"KeyWitness-v0/sig" || 0x00 || suite(u16 BE) || len(context)(u8) || context || message`
///
/// Binding the suite prevents a component of a hybrid signature from being
/// presented as a standalone signature under a different suite ("stripping").
pub fn signing_input(suite: Suite, context: &str, message: &[u8]) -> Vec<u8> {
    assert!(context.len() < 256, "context too long");
    let mut v = Vec::with_capacity(32 + context.len() + message.len());
    v.extend_from_slice(PROTOCOL_LABEL.as_bytes());
    v.extend_from_slice(b"/sig\0");
    v.extend_from_slice(&suite.code().to_be_bytes());
    v.push(context.len() as u8);
    v.extend_from_slice(context.as_bytes());
    v.extend_from_slice(message);
    v
}

#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PublicKey {
    pub suite: Suite,
    pub bytes: Vec<u8>,
}

impl std::fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "PublicKey({}, {})", self.suite.name(), hex::encode(&self.key_id()[..8]))
    }
}

impl PublicKey {
    pub fn new(suite: Suite, bytes: Vec<u8>) -> Result<Self, CryptoError> {
        if bytes.len() != suite.public_key_len() {
            return Err(CryptoError::BadPublicKey(suite));
        }
        Ok(Self { suite, bytes })
    }

    /// `KeyId = H("key-id", suite(u16) || public key bytes)`.
    pub fn key_id(&self) -> Digest32 {
        hash_parts("key-id", &[&self.suite.code().to_be_bytes(), &self.bytes])
    }

    pub fn verify(&self, context: &str, message: &[u8], sig: &[u8]) -> Result<(), CryptoError> {
        if sig.len() != self.suite.signature_len() {
            return Err(CryptoError::BadSignatureEncoding(self.suite));
        }
        let input = signing_input(self.suite, context, message);
        match self.suite {
            Suite::Ed25519 => verify_ed25519(&self.bytes, &input, sig),
            Suite::MlDsa65 => verify_mldsa65(&self.bytes, &input, sig),
            Suite::HybridEd25519MlDsa65 => {
                let (pk_e, pk_m) = self.bytes.split_at(ED25519_PK_LEN);
                let (sig_e, sig_m) = sig.split_at(ED25519_SIG_LEN);
                // Evaluate both, then combine, so that timing does not reveal which failed.
                let a = verify_ed25519(pk_e, &input, sig_e);
                let b = verify_mldsa65(pk_m, &input, sig_m);
                a.and(b)
            }
        }
    }
}

/// Plain RFC 8032 Ed25519 verification, without the KeyWitness signing input. Only for formats defined
/// elsewhere that carry their own domain separation (C2SP signed notes and `cosignature/v1`).
pub fn verify_ed25519_raw(pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<(), CryptoError> {
    if pk.len() != ED25519_PK_LEN {
        return Err(CryptoError::BadPublicKey(Suite::Ed25519));
    }
    if sig.len() != ED25519_SIG_LEN {
        return Err(CryptoError::BadSignatureEncoding(Suite::Ed25519));
    }
    verify_ed25519(pk, msg, sig)
}

fn verify_ed25519(pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<(), CryptoError> {
    UnparsedPublicKey::new(&ED25519, pk)
        .verify(msg, sig)
        .map_err(|_| CryptoError::VerificationFailed)
}

fn verify_mldsa65(pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<(), CryptoError> {
    UnparsedPublicKey::new(&ML_DSA_65, pk)
        .verify(msg, sig)
        .map_err(|_| CryptoError::VerificationFailed)
}

enum Inner {
    Ed(Ed25519KeyPair),
    Ml(PqdsaKeyPair),
    Hybrid(Ed25519KeyPair, PqdsaKeyPair),
}

/// A private signing key. Serialised form is `suite(u16 BE) || seed`.
///
/// Laboratory keys are stored as seeds on disk. Production deployments are
/// expected to keep controller, recovery and witness keys in HSMs; see RISKS.md.
pub struct SigningKey {
    suite: Suite,
    seed: Vec<u8>,
    inner: Inner,
    public: PublicKey,
}

impl std::fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SigningKey({:?})", self.public)
    }
}

impl SigningKey {
    pub fn generate(suite: Suite) -> Result<Self, CryptoError> {
        let mut seed = vec![0u8; suite.seed_len()];
        SystemRandom::new().fill(&mut seed).map_err(|_| CryptoError::Rng)?;
        Self::from_seed(suite, &seed)
    }

    pub fn from_seed(suite: Suite, seed: &[u8]) -> Result<Self, CryptoError> {
        if seed.len() != suite.seed_len() {
            return Err(CryptoError::KeyError);
        }
        let (inner, pk) = match suite {
            Suite::Ed25519 => {
                let kp = Ed25519KeyPair::from_seed_unchecked(seed).map_err(|_| CryptoError::KeyError)?;
                let pk = kp.public_key().as_ref().to_vec();
                (Inner::Ed(kp), pk)
            }
            Suite::MlDsa65 => {
                let kp = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, seed).map_err(|_| CryptoError::KeyError)?;
                let pk = kp.public_key().as_ref().to_vec();
                (Inner::Ml(kp), pk)
            }
            Suite::HybridEd25519MlDsa65 => {
                let e = Ed25519KeyPair::from_seed_unchecked(&seed[..SEED_LEN]).map_err(|_| CryptoError::KeyError)?;
                let m = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &seed[SEED_LEN..])
                    .map_err(|_| CryptoError::KeyError)?;
                let mut pk = e.public_key().as_ref().to_vec();
                pk.extend_from_slice(m.public_key().as_ref());
                (Inner::Hybrid(e, m), pk)
            }
        };
        let public = PublicKey::new(suite, pk)?;
        Ok(Self { suite, seed: seed.to_vec(), inner, public })
    }

    pub fn suite(&self) -> Suite {
        self.suite
    }

    pub fn public_key(&self) -> &PublicKey {
        &self.public
    }

    pub fn key_id(&self) -> Digest32 {
        self.public.key_id()
    }

    pub fn sign(&self, context: &str, message: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let input = signing_input(self.suite, context, message);
        match &self.inner {
            Inner::Ed(kp) => Ok(kp.sign(&input).as_ref().to_vec()),
            Inner::Ml(kp) => sign_mldsa(kp, &input),
            Inner::Hybrid(e, m) => {
                let mut s = e.sign(&input).as_ref().to_vec();
                s.extend_from_slice(&sign_mldsa(m, &input)?);
                Ok(s)
            }
        }
    }

    /// Plain RFC 8032 Ed25519 over `message`, without the KeyWitness signing input. Only for formats
    /// defined elsewhere that carry their own domain separation (C2SP signed notes); give such
    /// formats a key of their own. Ed25519 keys only.
    pub fn sign_ed25519_raw(&self, message: &[u8]) -> Result<Vec<u8>, CryptoError> {
        match &self.inner {
            Inner::Ed(kp) => Ok(kp.sign(message).as_ref().to_vec()),
            _ => Err(CryptoError::KeyError),
        }
    }

    /// Serialise as `suite || seed` (secret!).
    pub fn to_secret_bytes(&self) -> Vec<u8> {
        let mut v = self.suite.code().to_be_bytes().to_vec();
        v.extend_from_slice(&self.seed);
        v
    }

    pub fn from_secret_bytes(b: &[u8]) -> Result<Self, CryptoError> {
        if b.len() < 2 {
            return Err(CryptoError::KeyError);
        }
        let suite = Suite::from_u16(u16::from_be_bytes([b[0], b[1]]))?;
        Self::from_seed(suite, &b[2..])
    }

    /// PKCS#8 v1 encoding of a TLS-capable (non-hybrid) key, for handing to rustls.
    pub fn to_pkcs8_der(&self) -> Result<Vec<u8>, CryptoError> {
        match &self.inner {
            Inner::Ed(kp) => kp.to_pkcs8v1().map(|d| d.as_ref().to_vec()).map_err(|_| CryptoError::KeyError),
            Inner::Ml(kp) => kp.to_pkcs8v1().map(|d| d.as_ref().to_vec()).map_err(|_| CryptoError::KeyError),
            Inner::Hybrid(..) => Err(CryptoError::KeyError),
        }
    }

    /// X.509 SubjectPublicKeyInfo DER (the RFC 7250 raw public key form).
    pub fn spki_der(&self) -> Result<Vec<u8>, CryptoError> {
        match &self.inner {
            Inner::Ed(kp) => kp
                .public_key()
                .as_der()
                .map(|d| d.as_ref().to_vec())
                .map_err(|_| CryptoError::KeyError),
            Inner::Ml(kp) => kp
                .public_key()
                .as_der()
                .map(|d| d.as_ref().to_vec())
                .map_err(|_| CryptoError::KeyError),
            Inner::Hybrid(..) => Err(CryptoError::KeyError),
        }
    }
}

fn sign_mldsa(kp: &PqdsaKeyPair, input: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let mut sig = vec![0u8; MLDSA65_SIG_LEN];
    let n = kp.sign(input, &mut sig).map_err(|_| CryptoError::KeyError)?;
    sig.truncate(n);
    Ok(sig)
}

/// Hash of an RFC 7250 SubjectPublicKeyInfo: `SHA-256(spki_der)`.
pub fn spki_hash(spki_der: &[u8]) -> Digest32 {
    sha256(spki_der)
}

#[allow(unused)]
fn _assert_signature_module_used() {
    let _ = signature::ED25519;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_all_suites() {
        for suite in [Suite::Ed25519, Suite::MlDsa65, Suite::HybridEd25519MlDsa65] {
            let k = SigningKey::generate(suite).unwrap();
            let sig = k.sign("test", b"hello").unwrap();
            assert_eq!(sig.len(), suite.signature_len());
            k.public_key().verify("test", b"hello", &sig).unwrap();
            assert!(k.public_key().verify("test", b"hellO", &sig).is_err());
            assert!(k.public_key().verify("other", b"hello", &sig).is_err());
            let k2 = SigningKey::from_secret_bytes(&k.to_secret_bytes()).unwrap();
            assert_eq!(k2.public_key(), k.public_key());
        }
    }

    #[test]
    fn hybrid_requires_both_components() {
        let k = SigningKey::generate(Suite::HybridEd25519MlDsa65).unwrap();
        let mut sig = k.sign("ctx", b"m").unwrap();
        // corrupt only the ML-DSA half
        let last = sig.len() - 1;
        sig[last] ^= 1;
        assert!(k.public_key().verify("ctx", b"m", &sig).is_err());
        let mut sig = k.sign("ctx", b"m").unwrap();
        sig[0] ^= 1; // corrupt only the Ed25519 half
        assert!(k.public_key().verify("ctx", b"m", &sig).is_err());
    }

    #[test]
    fn hybrid_component_cannot_be_stripped() {
        // An Ed25519 component extracted from a hybrid signature must not verify
        // as a standalone Ed25519 signature under the same Ed25519 key.
        let k = SigningKey::generate(Suite::HybridEd25519MlDsa65).unwrap();
        let sig = k.sign("ctx", b"m").unwrap();
        let ed_pk = PublicKey::new(Suite::Ed25519, k.public_key().bytes[..32].to_vec()).unwrap();
        assert!(ed_pk.verify("ctx", b"m", &sig[..64]).is_err());
    }

    #[test]
    fn spki_and_pkcs8_for_tls_suites() {
        for suite in [Suite::Ed25519, Suite::MlDsa65] {
            let k = SigningKey::generate(suite).unwrap();
            assert!(!k.spki_der().unwrap().is_empty());
            assert!(!k.to_pkcs8_der().unwrap().is_empty());
        }
    }

    #[test]
    fn hash_domain_separation() {
        assert_ne!(hash("a", b"bc"), hash("ab", b"c"));
    }
}
