//! KeyWitness protocol data structures (wire version 0).
//!
//! See `docs/protocol/draft-grima-tls-keywitness-00.md` for the normative text.
//! Every structure here has exactly one canonical encoding (see [`codec`]).

pub mod codec;

pub use keywitness_crypto::{Digest32, PublicKey, Suite};
use keywitness_crypto::{hash, CryptoError};
pub use codec::{DResult, Decode, DecodeError, Encode, Reader, Writer};

pub const WIRE_VERSION: u8 = 0;
pub const ZERO32: Digest32 = [0u8; 32];

/// Magic prefix of a stapled evidence bundle ("KWIT").
pub const BUNDLE_MAGIC: [u8; 4] = *b"KWIT";

/// Signature contexts (domain separation for every signed object).
pub mod ctx {
    pub const EVENT: &str = "identity-event";
    pub const CHECKPOINT: &str = "log-checkpoint";
    pub const COSIGNATURE: &str = "witness-cosignature";
    pub const DOMAIN_ATTESTATION: &str = "witness-domain-attestation";
}

// ---------------------------------------------------------------------------
// Primitive encodings
// ---------------------------------------------------------------------------

impl Encode for PublicKey {
    fn encode_to(&self, w: &mut Writer) {
        w.u16(self.suite.code()).opaque16(&self.bytes);
    }
}
impl Decode for PublicKey {
    fn decode_from(r: &mut Reader<'_>) -> DResult<Self> {
        let suite = Suite::from_u16(r.u16()?).map_err(|_| DecodeError::Invalid("suite"))?;
        let bytes = r.opaque16()?.to_vec();
        PublicKey::new(suite, bytes).map_err(|_| DecodeError::Invalid("public key length"))
    }
}

/// A validated, lower-case DNS name (LDH labels, no trailing dot).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct DnsName(String);

impl DnsName {
    pub fn new(s: &str) -> Result<Self, DecodeError> {
        let s = s.trim_end_matches('.').to_ascii_lowercase();
        if s.is_empty() || s.len() > 253 {
            return Err(DecodeError::Invalid("dns name length"));
        }
        let labels: Vec<&str> = s.split('.').collect();
        if labels.len() < 2 {
            return Err(DecodeError::Invalid("dns name needs at least two labels"));
        }
        for l in labels {
            if l.is_empty() || l.len() > 63 {
                return Err(DecodeError::Invalid("dns label length"));
            }
            if l.starts_with('-') || l.ends_with('-') {
                return Err(DecodeError::Invalid("dns label hyphen"));
            }
            if !l.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-') {
                return Err(DecodeError::Invalid("dns label charset"));
            }
        }
        Ok(DnsName(s))
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
impl Encode for DnsName {
    fn encode_to(&self, w: &mut Writer) {
        w.opaque8(self.0.as_bytes());
    }
}
impl Decode for DnsName {
    fn decode_from(r: &mut Reader<'_>) -> DResult<Self> {
        let b = r.opaque8()?;
        let s = std::str::from_utf8(b).map_err(|_| DecodeError::Invalid("dns utf8"))?;
        let n = DnsName::new(s)?;
        // Canonical form only: reject inputs that would normalise to something else.
        if n.0.as_bytes() != b {
            return Err(DecodeError::Invalid("non-canonical dns name"));
        }
        Ok(n)
    }
}

fn enc_keys(w: &mut Writer, keys: &[PublicKey]) {
    w.list(keys, |w, k| k.encode_to(w));
}
fn dec_keys(r: &mut Reader<'_>) -> DResult<Vec<PublicKey>> {
    r.list(PublicKey::decode_from)
}
fn enc_digests(w: &mut Writer, v: &[Digest32]) {
    w.list(v, |w, d| {
        w.fixed32(d);
    });
}
fn dec_digests(r: &mut Reader<'_>) -> DResult<Vec<Digest32>> {
    r.list(|r| r.fixed32())
}

// ---------------------------------------------------------------------------
// Operational keys (RFC 7250 SubjectPublicKeyInfo)
// ---------------------------------------------------------------------------

/// DER prefix of an Ed25519 SubjectPublicKeyInfo (RFC 8410); total length 44.
pub const ED25519_SPKI_PREFIX: [u8; 12] =
    [0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00];
/// DER prefix of an ML-DSA-65 SubjectPublicKeyInfo (OID 2.16.840.1.101.3.4.3.18); total length 1974.
pub const MLDSA65_SPKI_PREFIX: [u8; 22] = [
    0x30, 0x82, 0x07, 0xb2, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03,
    0x12, 0x03, 0x82, 0x07, 0xa1, 0x00,
];

/// Identify the signature suite of a TLS operational key from its exact SPKI DER.
/// Only byte-exact canonical encodings are recognised.
pub fn op_key_suite(spki: &[u8]) -> Option<Suite> {
    if spki.len() == 44 && spki.starts_with(&ED25519_SPKI_PREFIX) {
        Some(Suite::Ed25519)
    } else if spki.len() == 22 + 1952 && spki.starts_with(&MLDSA65_SPKI_PREFIX) {
        Some(Suite::MlDsa65)
    } else {
        None
    }
}

/// Kind of a TLS operational key. Codes 0x0001/0x0002 are the KeyWitness signature suites
/// (RFC 7250 raw keys). Codes 0x01xx are keys of ordinary X.509 TLS certificates (for example
/// a Let's Encrypt certificate already deployed in nginx or Caddy): KeyWitness only *binds* them
/// to the identity; it never signs with them. The TLS handshake proves possession.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OpKeyKind(pub u16);
impl OpKeyKind {
    pub const ED25519: OpKeyKind = OpKeyKind(0x0001);
    pub const MLDSA65: OpKeyKind = OpKeyKind(0x0002);
    pub const ECDSA_P256: OpKeyKind = OpKeyKind(0x0101);
    pub const ECDSA_P384: OpKeyKind = OpKeyKind(0x0102);
    /// RSA (rsaEncryption), modulus of at least 2048 bits.
    pub const RSA: OpKeyKind = OpKeyKind(0x0103);
    pub const ALL: [OpKeyKind; 5] = [Self::ED25519, Self::MLDSA65, Self::ECDSA_P256, Self::ECDSA_P384, Self::RSA];
    pub fn code(&self) -> u16 {
        self.0
    }
    pub fn name(&self) -> &'static str {
        match self.0 {
            0x0001 => "Ed25519",
            0x0002 => "ML-DSA-65",
            0x0101 => "ECDSA-P256",
            0x0102 => "ECDSA-P384",
            0x0103 => "RSA",
            _ => "unknown",
        }
    }
    pub fn from_name(s: &str) -> Option<Self> {
        let n = s.to_ascii_lowercase().replace(['-', '_'], "");
        Self::ALL.into_iter().find(|k| k.name().to_ascii_lowercase().replace('-', "") == n)
    }
    pub fn is_known(code: u16) -> bool {
        Self::ALL.iter().any(|k| k.0 == code)
    }
}

/// DER prefix of a P-256 SubjectPublicKeyInfo with an uncompressed point; total length 91.
pub const P256_SPKI_PREFIX: [u8; 27] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86,
    0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04,
];
/// DER prefix of a P-384 SubjectPublicKeyInfo with an uncompressed point; total length 120.
pub const P384_SPKI_PREFIX: [u8; 24] = [
    0x30, 0x76, 0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x05, 0x2b, 0x81,
    0x04, 0x00, 0x22, 0x03, 0x62, 0x00, 0x04,
];
/// rsaEncryption AlgorithmIdentifier (with NULL parameters) as it appears inside an SPKI.
const RSA_ALG_ID: [u8; 15] =
    [0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00];

/// Identify the kind of any supported TLS operational key from its exact SPKI DER.
pub fn op_key_kind(spki: &[u8]) -> Option<OpKeyKind> {
    if let Some(s) = op_key_suite(spki) {
        return Some(OpKeyKind(s.code()));
    }
    if spki.len() == 91 && spki.starts_with(&P256_SPKI_PREFIX) {
        return Some(OpKeyKind::ECDSA_P256);
    }
    if spki.len() == 120 && spki.starts_with(&P384_SPKI_PREFIX) {
        return Some(OpKeyKind::ECDSA_P384);
    }
    // 30 82 LL LL <alg id> 03 82 ...: a 2048-bit key gives a 294-byte SPKI.
    if spki.len() >= 294 && spki.len() <= 2200 && spki[0] == 0x30 && spki[1] == 0x82
        && usize::from(u16::from_be_bytes([spki[2], spki[3]])) + 4 == spki.len()
        && spki[4..].starts_with(&RSA_ALG_ID)
    {
        return Some(OpKeyKind::RSA);
    }
    None
}

/// Minimal, strict DER reading of an X.509 certificate: just enough to get the leaf's
/// SubjectPublicKeyInfo (byte-exact) and validity. No chain or signature validation is done
/// here or needed: KeyWitness authenticates the *key*, the TLS handshake proves possession.
pub mod x509 {
    pub struct LeafInfo<'a> {
        pub spki_der: &'a [u8],
        pub not_before: u64,
        pub not_after: u64,
    }

    /// Read one DER TLV; returns (tag, whole element, content, rest).
    fn tlv(b: &[u8]) -> Option<(u8, &[u8], &[u8], &[u8])> {
        let tag = *b.first()?;
        let l0 = *b.get(1)? as usize;
        let (len, hdr) = if l0 < 0x80 {
            (l0, 2)
        } else {
            let n = l0 & 0x7f;
            if n == 0 || n > 3 {
                return None;
            }
            let mut len = 0usize;
            for i in 0..n {
                len = (len << 8) | *b.get(2 + i)? as usize;
            }
            (len, 2 + n)
        };
        let end = hdr.checked_add(len)?;
        if end > b.len() {
            return None;
        }
        Some((tag, &b[..end], &b[hdr..end], &b[end..]))
    }

    fn time(tag: u8, c: &[u8]) -> Option<u64> {
        let s = std::str::from_utf8(c).ok()?;
        let s = s.strip_suffix('Z')?;
        let (y, rest) = match tag {
            0x17 if s.len() == 12 => {
                let yy: i64 = s[..2].parse().ok()?;
                (if yy >= 50 { 1900 + yy } else { 2000 + yy }, &s[2..])
            }
            0x18 if s.len() == 14 => (s[..4].parse().ok()?, &s[4..]),
            _ => return None,
        };
        let f = |i: usize| -> Option<i64> { rest.get(i..i + 2)?.parse().ok() };
        let (mo, d, h, mi, se) = (f(0)?, f(2)?, f(4)?, f(6)?, f(8)?);
        if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || se > 60 {
            return None;
        }
        // Days from civil (Howard Hinnant).
        let y2 = if mo <= 2 { y - 1 } else { y };
        let era = y2.div_euclid(400);
        let yoe = y2 - era * 400;
        let mp = (mo + 9) % 12;
        let doy = (153 * mp + 2) / 5 + d - 1;
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        let days = era * 146097 + doe - 719468;
        u64::try_from(days * 86400 + h * 3600 + mi * 60 + se).ok()
    }

    /// Parse the leaf certificate (DER).
    pub fn leaf(cert: &[u8]) -> Option<LeafInfo<'_>> {
        let (t, _, cert_c, rest) = tlv(cert)?;
        if t != 0x30 || !rest.is_empty() {
            return None;
        }
        let (t, _, tbs, _) = tlv(cert_c)?;
        if t != 0x30 {
            return None;
        }
        let mut r = tbs;
        let (t, _, _, next) = tlv(r)?;
        if t == 0xa0 {
            r = next; // explicit version
            r = tlv(r)?.3; // serial
        } else {
            r = next; // that was the serial (v1)
        }
        r = tlv(r)?.3; // signature algorithm
        r = tlv(r)?.3; // issuer
        let (t, _, validity, next) = tlv(r)?;
        if t != 0x30 {
            return None;
        }
        let (t1, _, nb, vrest) = tlv(validity)?;
        let (t2, _, na, _) = tlv(vrest)?;
        let (not_before, not_after) = (time(t1, nb)?, time(t2, na)?);
        r = next;
        r = tlv(r)?.3; // subject
        let (t, spki_der, _, _) = tlv(r)?;
        if t != 0x30 {
            return None;
        }
        Some(LeafInfo { spki_der, not_before, not_after })
    }

    /// DER blocks of every CERTIFICATE in a PEM bundle, in order.
    pub fn pem_certs(pem: &str) -> Vec<Vec<u8>> {
        let mut out = vec![];
        let mut cur: Option<String> = None;
        for line in pem.lines() {
            let l = line.trim();
            if l == "-----BEGIN CERTIFICATE-----" {
                cur = Some(String::new());
            } else if l == "-----END CERTIFICATE-----" {
                if let Some(b) = cur.take().and_then(|s| b64(&s)) {
                    out.push(b);
                }
            } else if let Some(c) = cur.as_mut() {
                c.push_str(l);
            }
        }
        out
    }

    /// Standard base64 (RFC 4648) decoder, strict alphabet.
    pub fn b64(s: &str) -> Option<Vec<u8>> {
        let mut out = Vec::with_capacity(s.len() * 3 / 4);
        let (mut acc, mut bits) = (0u32, 0u32);
        for c in s.bytes() {
            let v = match c {
                b'A'..=b'Z' => c - b'A',
                b'a'..=b'z' => c - b'a' + 26,
                b'0'..=b'9' => c - b'0' + 52,
                b'+' => 62,
                b'/' => 63,
                b'=' => continue,
                b' ' | b'\n' | b'\r' => continue,
                _ => return None,
            } as u32;
            acc = (acc << 6) | v;
            bits += 6;
            if bits >= 8 {
                bits -= 8;
                out.push((acc >> bits) as u8);
            }
        }
        Some(out)
    }

    /// Standard base64 encoder.
    pub fn b64_encode(b: &[u8]) -> String {
        const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut s = String::with_capacity(b.len().div_ceil(3) * 4);
        for ch in b.chunks(3) {
            let n = (ch[0] as u32) << 16 | (*ch.get(1).unwrap_or(&0) as u32) << 8 | *ch.get(2).unwrap_or(&0) as u32;
            for i in 0..4 {
                if i <= ch.len() {
                    s.push(A[(n >> (18 - 6 * i) & 63) as usize] as char);
                } else {
                    s.push('=');
                }
            }
        }
        s
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperationalKey {
    pub spki_der: Vec<u8>,
    pub not_before: u64,
    pub not_after: u64,
}
impl OperationalKey {
    pub fn spki_hash(&self) -> Digest32 {
        keywitness_crypto::spki_hash(&self.spki_der)
    }
}
impl Encode for OperationalKey {
    fn encode_to(&self, w: &mut Writer) {
        w.opaque16(&self.spki_der).u64(self.not_before).u64(self.not_after);
    }
}
impl Decode for OperationalKey {
    fn decode_from(r: &mut Reader<'_>) -> DResult<Self> {
        Ok(Self { spki_der: r.opaque16()?.to_vec(), not_before: r.u64()?, not_after: r.u64()? })
    }
}

// ---------------------------------------------------------------------------
// Policies
// ---------------------------------------------------------------------------

/// Pre-committed recovery policy. Only `H(policy)` is published until recovery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryPolicy {
    pub keys: Vec<PublicKey>,
    pub threshold: u8,
    /// Seconds between RecoveryInitiate and the earliest RecoveryFinalize.
    pub delay_secs: u64,
    /// Random salt so that the commitment does not reveal the (offline) keys.
    pub salt: Digest32,
}
impl RecoveryPolicy {
    pub fn commitment(&self) -> Digest32 {
        hash("recovery-commitment", &self.encode())
    }
}
impl Encode for RecoveryPolicy {
    fn encode_to(&self, w: &mut Writer) {
        enc_keys(w, &self.keys);
        w.u8(self.threshold).u64(self.delay_secs).fixed32(&self.salt);
    }
}
impl Decode for RecoveryPolicy {
    fn decode_from(r: &mut Reader<'_>) -> DResult<Self> {
        Ok(Self { keys: dec_keys(r)?, threshold: r.u8()?, delay_secs: r.u64()?, salt: r.fixed32()? })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityPolicy {
    /// Upper bound on `not_after - not_before` of any operational key.
    pub max_op_key_lifetime: u64,
    /// Upper bound on concurrently authorised operational keys.
    pub max_op_keys: u8,
    /// Signature suites permitted for operational (TLS) keys.
    pub allowed_op_suites: Vec<u16>,
}
impl Default for IdentityPolicy {
    fn default() -> Self {
        Self {
            max_op_key_lifetime: 7 * 24 * 3600,
            max_op_keys: 4,
            allowed_op_suites: vec![Suite::Ed25519.code(), Suite::MlDsa65.code()],
        }
    }
}
impl Encode for IdentityPolicy {
    fn encode_to(&self, w: &mut Writer) {
        w.u64(self.max_op_key_lifetime).u8(self.max_op_keys);
        w.list(&self.allowed_op_suites, |w, s| {
            w.u16(*s);
        });
    }
}
impl Decode for IdentityPolicy {
    fn decode_from(r: &mut Reader<'_>) -> DResult<Self> {
        Ok(Self { max_op_key_lifetime: r.u64()?, max_op_keys: r.u8()?, allowed_op_suites: r.list(|r| r.u16())? })
    }
}

// ---------------------------------------------------------------------------
// Identity events
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EventBody {
    /// Creates an identity. `identity_id = event_hash(genesis)`.
    Genesis {
        domain: DnsName,
        controllers: Vec<PublicKey>,
        threshold: u8,
        recovery_commitment: Digest32,
        policy: IdentityPolicy,
        nonce: Digest32,
        /// All-zero, or the identity this one replaces for `domain` (domain transfer).
        supersedes: Digest32,
    },
    AuthorizeKey { key: OperationalKey },
    RevokeKey { spki_hash: Digest32, reason: u8 },
    RotateControllers { controllers: Vec<PublicKey>, threshold: u8 },
    UpdatePolicy { policy: IdentityPolicy },
    /// Replace the recovery commitment. Needs controller AND recovery quorums.
    UpdateRecovery { reveal: RecoveryPolicy, new_recovery_commitment: Digest32 },
    /// Start a delayed recovery using pre-committed recovery keys.
    RecoveryInitiate {
        reveal: RecoveryPolicy,
        new_controllers: Vec<PublicKey>,
        new_threshold: u8,
        new_recovery_commitment: Digest32,
    },
    /// Current controllers dispute a pending recovery: its delay is extended once.
    RecoveryContest,
    /// After the delay, the pending recovery takes effect.
    RecoveryFinalize,
    /// Cancel a pending recovery and/or rotate everything; needs controller AND recovery quorums.
    JointResolve {
        reveal: RecoveryPolicy,
        controllers: Vec<PublicKey>,
        threshold: u8,
        new_recovery_commitment: Digest32,
    },
    /// Complete a pending domain transfer after the transfer delay.
    BindFinalize,
}

impl EventBody {
    pub fn tag(&self) -> u8 {
        match self {
            EventBody::Genesis { .. } => 1,
            EventBody::AuthorizeKey { .. } => 2,
            EventBody::RevokeKey { .. } => 3,
            EventBody::RotateControllers { .. } => 4,
            EventBody::UpdatePolicy { .. } => 5,
            EventBody::UpdateRecovery { .. } => 6,
            EventBody::RecoveryInitiate { .. } => 7,
            EventBody::RecoveryContest => 8,
            EventBody::RecoveryFinalize => 9,
            EventBody::JointResolve { .. } => 10,
            EventBody::BindFinalize => 11,
        }
    }
    pub fn name(&self) -> &'static str {
        match self {
            EventBody::Genesis { .. } => "Genesis",
            EventBody::AuthorizeKey { .. } => "AuthorizeKey",
            EventBody::RevokeKey { .. } => "RevokeKey",
            EventBody::RotateControllers { .. } => "RotateControllers",
            EventBody::UpdatePolicy { .. } => "UpdatePolicy",
            EventBody::UpdateRecovery { .. } => "UpdateRecovery",
            EventBody::RecoveryInitiate { .. } => "RecoveryInitiate",
            EventBody::RecoveryContest => "RecoveryContest",
            EventBody::RecoveryFinalize => "RecoveryFinalize",
            EventBody::JointResolve { .. } => "JointResolve",
            EventBody::BindFinalize => "BindFinalize",
        }
    }
    /// Events that change who has authority over the identity.
    pub fn is_authority_change(&self) -> bool {
        matches!(
            self,
            EventBody::Genesis { .. }
                | EventBody::RotateControllers { .. }
                | EventBody::UpdateRecovery { .. }
                | EventBody::RecoveryInitiate { .. }
                | EventBody::RecoveryContest
                | EventBody::RecoveryFinalize
                | EventBody::JointResolve { .. }
        )
    }
}

impl Encode for EventBody {
    fn encode_to(&self, w: &mut Writer) {
        w.u8(self.tag());
        match self {
            EventBody::Genesis { domain, controllers, threshold, recovery_commitment, policy, nonce, supersedes } => {
                domain.encode_to(w);
                enc_keys(w, controllers);
                w.u8(*threshold).fixed32(recovery_commitment);
                policy.encode_to(w);
                w.fixed32(nonce).fixed32(supersedes);
            }
            EventBody::AuthorizeKey { key } => key.encode_to(w),
            EventBody::RevokeKey { spki_hash, reason } => {
                w.fixed32(spki_hash).u8(*reason);
            }
            EventBody::RotateControllers { controllers, threshold } => {
                enc_keys(w, controllers);
                w.u8(*threshold);
            }
            EventBody::UpdatePolicy { policy } => policy.encode_to(w),
            EventBody::UpdateRecovery { reveal, new_recovery_commitment } => {
                reveal.encode_to(w);
                w.fixed32(new_recovery_commitment);
            }
            EventBody::RecoveryInitiate { reveal, new_controllers, new_threshold, new_recovery_commitment } => {
                reveal.encode_to(w);
                enc_keys(w, new_controllers);
                w.u8(*new_threshold).fixed32(new_recovery_commitment);
            }
            EventBody::RecoveryContest | EventBody::RecoveryFinalize | EventBody::BindFinalize => {}
            EventBody::JointResolve { reveal, controllers, threshold, new_recovery_commitment } => {
                reveal.encode_to(w);
                enc_keys(w, controllers);
                w.u8(*threshold).fixed32(new_recovery_commitment);
            }
        }
    }
}

impl Decode for EventBody {
    fn decode_from(r: &mut Reader<'_>) -> DResult<Self> {
        Ok(match r.u8()? {
            1 => EventBody::Genesis {
                domain: DnsName::decode_from(r)?,
                controllers: dec_keys(r)?,
                threshold: r.u8()?,
                recovery_commitment: r.fixed32()?,
                policy: IdentityPolicy::decode_from(r)?,
                nonce: r.fixed32()?,
                supersedes: r.fixed32()?,
            },
            2 => EventBody::AuthorizeKey { key: OperationalKey::decode_from(r)? },
            3 => EventBody::RevokeKey { spki_hash: r.fixed32()?, reason: r.u8()? },
            4 => EventBody::RotateControllers { controllers: dec_keys(r)?, threshold: r.u8()? },
            5 => EventBody::UpdatePolicy { policy: IdentityPolicy::decode_from(r)? },
            6 => EventBody::UpdateRecovery {
                reveal: RecoveryPolicy::decode_from(r)?,
                new_recovery_commitment: r.fixed32()?,
            },
            7 => EventBody::RecoveryInitiate {
                reveal: RecoveryPolicy::decode_from(r)?,
                new_controllers: dec_keys(r)?,
                new_threshold: r.u8()?,
                new_recovery_commitment: r.fixed32()?,
            },
            8 => EventBody::RecoveryContest,
            11 => EventBody::BindFinalize,
            9 => EventBody::RecoveryFinalize,
            10 => EventBody::JointResolve {
                reveal: RecoveryPolicy::decode_from(r)?,
                controllers: dec_keys(r)?,
                threshold: r.u8()?,
                new_recovery_commitment: r.fixed32()?,
            },
            _ => return Err(DecodeError::Invalid("event tag")),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    pub version: u8,
    /// All-zero for Genesis; otherwise the identity identifier.
    pub identity: Digest32,
    pub seq: u64,
    /// Hash of the previous event of this identity; all-zero for Genesis.
    pub prev: Digest32,
    /// Seconds since the Unix epoch, asserted by the signers, checked by witnesses.
    pub timestamp: u64,
    pub body: EventBody,
}
impl Event {
    pub fn hash(&self) -> Digest32 {
        hash("event", &self.encode())
    }
}
impl Encode for Event {
    fn encode_to(&self, w: &mut Writer) {
        w.u8(self.version).fixed32(&self.identity).u64(self.seq).fixed32(&self.prev).u64(self.timestamp);
        self.body.encode_to(w);
    }
}
impl Decode for Event {
    fn decode_from(r: &mut Reader<'_>) -> DResult<Self> {
        let version = r.u8()?;
        if version != WIRE_VERSION {
            return Err(DecodeError::Invalid("event version"));
        }
        Ok(Self {
            version,
            identity: r.fixed32()?,
            seq: r.u64()?,
            prev: r.fixed32()?,
            timestamp: r.u64()?,
            body: EventBody::decode_from(r)?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Approval {
    pub key_id: Digest32,
    pub signature: Vec<u8>,
}
impl Encode for Approval {
    fn encode_to(&self, w: &mut Writer) {
        w.fixed32(&self.key_id).opaque16(&self.signature);
    }
}
impl Decode for Approval {
    fn decode_from(r: &mut Reader<'_>) -> DResult<Self> {
        Ok(Self { key_id: r.fixed32()?, signature: r.opaque16()?.to_vec() })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedEvent {
    pub event: Event,
    pub approvals: Vec<Approval>,
    /// Witness domain-control attestations (Genesis and BindFinalize only; empty otherwise).
    pub dcv: Vec<DomainAttestation>,
}

/// A witness's signed statement: "at `timestamp`, `_keywitness.<domain>` TXT contained
/// `keywitness1 id=<identity_id>` from my vantage point". Collected at submission time
/// so that sequencing never depends on live DNS (no split-view stalls) and the
/// domain-control validation is permanently auditable in the log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainAttestation {
    pub witness_key_id: Digest32,
    pub timestamp: u64,
    pub signature: Vec<u8>,
}
impl DomainAttestation {
    pub fn signed_message(domain: &DnsName, identity_id: &Digest32, timestamp: u64) -> Vec<u8> {
        let mut w = Writer::new();
        domain.encode_to(&mut w);
        w.fixed32(identity_id).u64(timestamp);
        w.finish()
    }
}
impl Encode for DomainAttestation {
    fn encode_to(&self, w: &mut Writer) {
        w.fixed32(&self.witness_key_id).u64(self.timestamp).opaque16(&self.signature);
    }
}
impl Decode for DomainAttestation {
    fn decode_from(r: &mut Reader<'_>) -> DResult<Self> {
        Ok(Self { witness_key_id: r.fixed32()?, timestamp: r.u64()?, signature: r.opaque16()?.to_vec() })
    }
}

impl SignedEvent {
    pub fn new(event: Event) -> Self {
        Self { event, approvals: vec![], dcv: vec![] }
    }
    /// The (domain, identity) pair whose DNS binding this event asserts, if any.
    /// For BindFinalize the domain is not in the event; the caller supplies it.
    pub fn dcv_target(&self) -> Option<(Option<&DnsName>, Digest32)> {
        match &self.event.body {
            EventBody::Genesis { domain, .. } => Some((Some(domain), self.event.hash())),
            EventBody::BindFinalize => Some((None, self.event.identity)),
            _ => None,
        }
    }
    pub fn hash(&self) -> Digest32 {
        self.event.hash()
    }
    /// Add an approval by `key` (idempotent per key).
    pub fn approve(&mut self, key: &keywitness_crypto::SigningKey) -> Result<(), CryptoError> {
        let id = key.key_id();
        if self.approvals.iter().any(|a| a.key_id == id) {
            return Ok(());
        }
        let sig = key.sign(ctx::EVENT, &self.event.hash())?;
        self.approvals.push(Approval { key_id: id, signature: sig });
        self.approvals.sort_by(|a, b| a.key_id.cmp(&b.key_id));
        Ok(())
    }
    pub fn identity_id(&self) -> Digest32 {
        if matches!(self.event.body, EventBody::Genesis { .. }) {
            self.event.hash()
        } else {
            self.event.identity
        }
    }
}
impl Encode for SignedEvent {
    fn encode_to(&self, w: &mut Writer) {
        self.event.encode_to(w);
        w.list(&self.approvals, |w, a| a.encode_to(w));
        w.list(&self.dcv, |w, a| a.encode_to(w));
    }
}
impl Decode for SignedEvent {
    fn decode_from(r: &mut Reader<'_>) -> DResult<Self> {
        let event = Event::decode_from(r)?;
        let approvals: Vec<Approval> = r.list(Approval::decode_from)?;
        // canonical: strictly increasing key ids (no duplicates)
        if approvals.windows(2).any(|w| w[0].key_id >= w[1].key_id) {
            return Err(DecodeError::Invalid("approvals not strictly sorted"));
        }
        let dcv: Vec<DomainAttestation> = r.list(DomainAttestation::decode_from)?;
        if dcv.windows(2).any(|w| w[0].witness_key_id >= w[1].witness_key_id) {
            return Err(DecodeError::Invalid("attestations not strictly sorted"));
        }
        Ok(Self { event, approvals, dcv })
    }
}

// ---------------------------------------------------------------------------
// Identity state (what the state tree commits to)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpKeyState {
    pub spki_hash: Digest32,
    pub suite: u16,
    pub not_before: u64,
    pub not_after: u64,
}
impl Encode for OpKeyState {
    fn encode_to(&self, w: &mut Writer) {
        w.fixed32(&self.spki_hash).u16(self.suite).u64(self.not_before).u64(self.not_after);
    }
}
impl Decode for OpKeyState {
    fn decode_from(r: &mut Reader<'_>) -> DResult<Self> {
        Ok(Self { spki_hash: r.fixed32()?, suite: r.u16()?, not_before: r.u64()?, not_after: r.u64()? })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingRecovery {
    pub effective_at: u64,
    /// Set once the current controllers contest; extends `effective_at` exactly once.
    pub contested: bool,
    pub new_controllers: Vec<Digest32>,
    pub new_threshold: u8,
    pub new_recovery_commitment: Digest32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Status {
    Active,
    RecoveryPending(PendingRecovery),
}
impl Status {
    pub fn name(&self) -> &'static str {
        match self {
            Status::Active => "active",
            Status::RecoveryPending(_) => "recovery-pending",
        }
    }
}
impl Encode for Status {
    fn encode_to(&self, w: &mut Writer) {
        match self {
            Status::Active => {
                w.u8(0);
            }
            Status::RecoveryPending(p) => {
                w.u8(1).u64(p.effective_at);
                w.u8(p.contested as u8);
                enc_digests(w, &p.new_controllers);
                w.u8(p.new_threshold).fixed32(&p.new_recovery_commitment);
            }
        }
    }
}
impl Decode for Status {
    fn decode_from(r: &mut Reader<'_>) -> DResult<Self> {
        Ok(match r.u8()? {
            0 => Status::Active,
            1 => Status::RecoveryPending(PendingRecovery {
                effective_at: r.u64()?,
                contested: r.bool()?,
                new_controllers: dec_digests(r)?,
                new_threshold: r.u8()?,
                new_recovery_commitment: r.fixed32()?,
            }),
            _ => return Err(DecodeError::Invalid("status")),
        })
    }
}

/// Whether this identity is the one currently bound to its domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Binding {
    /// The current identity for its domain.
    Bound,
    /// Transfer in progress: becomes bound at `effective_at` if finalized (with DNS re-validation).
    Pending { effective_at: u64 },
    /// Replaced by a later identity for the same domain; permanently unusable.
    Superseded,
}
impl Binding {
    pub fn name(&self) -> &'static str {
        match self {
            Binding::Bound => "bound",
            Binding::Pending { .. } => "transfer-pending",
            Binding::Superseded => "superseded",
        }
    }
}
impl Encode for Binding {
    fn encode_to(&self, w: &mut Writer) {
        match self {
            Binding::Bound => {
                w.u8(0);
            }
            Binding::Pending { effective_at } => {
                w.u8(1).u64(*effective_at);
            }
            Binding::Superseded => {
                w.u8(2);
            }
        }
    }
}
impl Decode for Binding {
    fn decode_from(r: &mut Reader<'_>) -> DResult<Self> {
        Ok(match r.u8()? {
            0 => Binding::Bound,
            1 => Binding::Pending { effective_at: r.u64()? },
            2 => Binding::Superseded,
            _ => return Err(DecodeError::Invalid("binding")),
        })
    }
}

/// The compact, committed state of one identity after applying event `seq`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityState {
    pub identity_id: Digest32,
    pub domain: DnsName,
    pub seq: u64,
    pub head: Digest32,
    pub last_timestamp: u64,
    /// Sorted controller key ids.
    pub controllers: Vec<Digest32>,
    pub threshold: u8,
    pub recovery_commitment: Digest32,
    /// Hash of the most recent authority-changing event (lineage head).
    pub authority_head: Digest32,
    pub policy: IdentityPolicy,
    /// Sorted by spki_hash.
    pub op_keys: Vec<OpKeyState>,
    pub status: Status,
    /// Identity this one replaced for the domain (all-zero if none).
    pub supersedes: Digest32,
    pub binding: Binding,
}
impl IdentityState {
    pub fn hash(&self) -> Digest32 {
        hash("identity-state", &self.encode())
    }
    pub fn op_key(&self, spki_hash: &Digest32) -> Option<&OpKeyState> {
        self.op_keys.iter().find(|k| &k.spki_hash == spki_hash)
    }
}
impl Encode for IdentityState {
    fn encode_to(&self, w: &mut Writer) {
        w.fixed32(&self.identity_id);
        self.domain.encode_to(w);
        w.u64(self.seq).fixed32(&self.head).u64(self.last_timestamp);
        enc_digests(w, &self.controllers);
        w.u8(self.threshold).fixed32(&self.recovery_commitment).fixed32(&self.authority_head);
        self.policy.encode_to(w);
        w.list(&self.op_keys, |w, k| k.encode_to(w));
        self.status.encode_to(w);
        w.fixed32(&self.supersedes);
        self.binding.encode_to(w);
    }
}
impl Decode for IdentityState {
    fn decode_from(r: &mut Reader<'_>) -> DResult<Self> {
        Ok(Self {
            identity_id: r.fixed32()?,
            domain: DnsName::decode_from(r)?,
            seq: r.u64()?,
            head: r.fixed32()?,
            last_timestamp: r.u64()?,
            controllers: dec_digests(r)?,
            threshold: r.u8()?,
            recovery_commitment: r.fixed32()?,
            authority_head: r.fixed32()?,
            policy: IdentityPolicy::decode_from(r)?,
            op_keys: r.list(OpKeyState::decode_from)?,
            status: Status::decode_from(r)?,
            supersedes: r.fixed32()?,
            binding: Binding::decode_from(r)?,
        })
    }
}

/// Leaf of the state tree: `identity_id || seq || state_hash`.
pub fn state_leaf(identity_id: &Digest32, seq: u64, state_hash: &Digest32) -> Vec<u8> {
    let mut w = Writer::new();
    w.fixed32(identity_id).u64(seq).fixed32(state_hash);
    w.finish()
}

// ---------------------------------------------------------------------------
// Checkpoints and cosignatures
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checkpoint {
    /// Log origin, e.g. "lab.keywitness.test/log/0".
    pub origin: String,
    pub size: u64,
    pub log_root: Digest32,
    pub state_count: u64,
    pub state_root: Digest32,
    pub timestamp: u64,
}
impl Encode for Checkpoint {
    fn encode_to(&self, w: &mut Writer) {
        w.opaque8(self.origin.as_bytes())
            .u64(self.size)
            .fixed32(&self.log_root)
            .u64(self.state_count)
            .fixed32(&self.state_root)
            .u64(self.timestamp);
    }
}
impl Decode for Checkpoint {
    fn decode_from(r: &mut Reader<'_>) -> DResult<Self> {
        let origin = String::from_utf8(r.opaque8()?.to_vec()).map_err(|_| DecodeError::Invalid("origin"))?;
        Ok(Self {
            origin,
            size: r.u64()?,
            log_root: r.fixed32()?,
            state_count: r.u64()?,
            state_root: r.fixed32()?,
            timestamp: r.u64()?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cosignature {
    pub witness_key_id: Digest32,
    pub timestamp: u64,
    pub signature: Vec<u8>,
}
impl Cosignature {
    pub fn signed_message(cp: &Checkpoint, timestamp: u64) -> Vec<u8> {
        let mut w = Writer::new();
        cp.encode_to(&mut w);
        w.u64(timestamp);
        w.finish()
    }
}
impl Encode for Cosignature {
    fn encode_to(&self, w: &mut Writer) {
        w.fixed32(&self.witness_key_id).u64(self.timestamp).opaque16(&self.signature);
    }
}
impl Decode for Cosignature {
    fn decode_from(r: &mut Reader<'_>) -> DResult<Self> {
        Ok(Self { witness_key_id: r.fixed32()?, timestamp: r.u64()?, signature: r.opaque16()?.to_vec() })
    }
}

/// A C2SP checkpoint cosignature (c2sp.org/tlog-cosignature) from an external witness over
/// (origin, size, log_root): the cosigner name and the note signature bytes
/// (`key ID(4) || timestamp(8) || signature`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExternalCosignature {
    pub name: String,
    pub signature: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedCheckpoint {
    pub checkpoint: Checkpoint,
    pub log_signature: Vec<u8>,
    pub cosignatures: Vec<Cosignature>,
    /// Optional trailing field: omitted from the encoding when empty, so it MUST stay the last
    /// field of every structure that contains a `SignedCheckpoint`.
    pub external: Vec<ExternalCosignature>,
}
impl Encode for SignedCheckpoint {
    fn encode_to(&self, w: &mut Writer) {
        self.checkpoint.encode_to(w);
        w.opaque16(&self.log_signature);
        w.list(&self.cosignatures, |w, c| c.encode_to(w));
        if !self.external.is_empty() {
            w.list(&self.external, |w, c| {
                w.opaque8(c.name.as_bytes()).opaque16(&c.signature);
            });
        }
    }
}
impl Decode for SignedCheckpoint {
    fn decode_from(r: &mut Reader<'_>) -> DResult<Self> {
        let checkpoint = Checkpoint::decode_from(r)?;
        let log_signature = r.opaque16()?.to_vec();
        let cosignatures = r.list(Cosignature::decode_from)?;
        let external = if r.is_empty() {
            vec![]
        } else {
            let v = r.list(|r| {
                let name = String::from_utf8(r.opaque8()?.to_vec()).map_err(|_| DecodeError::Invalid("cosigner name"))?;
                Ok(ExternalCosignature { name, signature: r.opaque16()?.to_vec() })
            })?;
            if v.is_empty() {
                return Err(DecodeError::Invalid("empty external cosignature list")); // canonical: omit instead
            }
            v
        };
        Ok(Self { checkpoint, log_signature, cosignatures, external })
    }
}

// ---------------------------------------------------------------------------
// Evidence bundle (stapled in the TLS handshake)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidenceBundle {
    pub state: IdentityState,
    pub state_index: u64,
    pub state_proof: Vec<Digest32>,
    pub checkpoint: SignedCheckpoint,
}
impl Encode for EvidenceBundle {
    fn encode_to(&self, w: &mut Writer) {
        w.u32(u32::from_be_bytes(BUNDLE_MAGIC)).u8(WIRE_VERSION);
        self.state.encode_to(w);
        w.u64(self.state_index);
        enc_digests(w, &self.state_proof);
        self.checkpoint.encode_to(w);
    }
}
impl Decode for EvidenceBundle {
    fn decode_from(r: &mut Reader<'_>) -> DResult<Self> {
        if r.u32()?.to_be_bytes() != BUNDLE_MAGIC {
            return Err(DecodeError::Invalid("bundle magic"));
        }
        if r.u8()? != WIRE_VERSION {
            return Err(DecodeError::Invalid("bundle version"));
        }
        Ok(Self {
            state: IdentityState::decode_from(r)?,
            state_index: r.u64()?,
            state_proof: dec_digests(r)?,
            checkpoint: SignedCheckpoint::decode_from(r)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use keywitness_crypto::SigningKey;

    #[test]
    fn spki_prefixes_match_aws_lc() {
        let e = SigningKey::generate(Suite::Ed25519).unwrap().spki_der().unwrap();
        assert_eq!(op_key_suite(&e), Some(Suite::Ed25519));
        let m = SigningKey::generate(Suite::MlDsa65).unwrap().spki_der().unwrap();
        assert_eq!(op_key_suite(&m), Some(Suite::MlDsa65), "prefix {}", hex::encode(&m[..24]));
    }

    #[test]
    fn dns_names() {
        assert!(DnsName::new("Example.TEST.").is_ok());
        assert_eq!(DnsName::new("Example.TEST.").unwrap().as_str(), "example.test");
        assert!(DnsName::new("localhost").is_err());
        assert!(DnsName::new("bad_name.test").is_err());
        assert!(DnsName::new("-a.test").is_err());
        // non-canonical encodings are rejected on decode
        let mut w = Writer::new();
        w.opaque8(b"EXAMPLE.test");
        assert!(DnsName::decode_exact(&w.finish()).is_err());
    }

    #[test]
    fn event_roundtrip() {
        let k = SigningKey::generate(Suite::Ed25519).unwrap();
        let ev = Event {
            version: 0,
            identity: ZERO32,
            seq: 0,
            prev: ZERO32,
            timestamp: 1,
            body: EventBody::Genesis {
                domain: DnsName::new("a.test").unwrap(),
                controllers: vec![k.public_key().clone()],
                threshold: 1,
                recovery_commitment: [7; 32],
                policy: IdentityPolicy::default(),
                nonce: [1; 32],
                supersedes: ZERO32,
            },
        };
        let mut se = SignedEvent::new(ev);
        se.approve(&k).unwrap();
        let b = se.encode();
        assert_eq!(SignedEvent::decode_exact(&b).unwrap(), se);
        let mut b2 = b.clone();
        b2.push(0);
        assert_eq!(SignedEvent::decode_exact(&b2), Err(DecodeError::TrailingBytes));
    }
}

/// Hex helpers for configuration files (keys are `hex(encode(PublicKey))`).
pub mod hexfmt {
    use super::*;
    pub fn pk_to_hex(pk: &PublicKey) -> String {
        hex::encode(pk.encode())
    }
    pub fn pk_from_hex(s: &str) -> Result<PublicKey, DecodeError> {
        let b = hex::decode(s.trim()).map_err(|_| DecodeError::Invalid("hex"))?;
        PublicKey::decode_exact(&b)
    }
    pub fn d32_from_hex(s: &str) -> Result<Digest32, DecodeError> {
        let b = hex::decode(s.trim()).map_err(|_| DecodeError::Invalid("hex"))?;
        b.try_into().map_err(|_| DecodeError::Invalid("digest length"))
    }
}

/// Service-to-service messages (laboratory HTTP API, `application/octet-stream`).
pub mod api {
    use super::*;

    /// Log -> witness: "extend your replica from `old_size` with `entries` and cosign `checkpoint`".
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct AddCheckpoint {
        pub old_size: u64,
        pub entries: Vec<SignedEvent>,
        pub checkpoint: Checkpoint,
        pub log_signature: Vec<u8>,
    }
    impl Encode for AddCheckpoint {
        fn encode_to(&self, w: &mut Writer) {
            w.u64(self.old_size);
            w.list(&self.entries, |w, e| {
                w.opaque32(&e.encode());
            });
            self.checkpoint.encode_to(w);
            w.opaque16(&self.log_signature);
        }
    }
    impl Decode for AddCheckpoint {
        fn decode_from(r: &mut Reader<'_>) -> DResult<Self> {
            Ok(Self {
                old_size: r.u64()?,
                entries: r.list(|r| SignedEvent::decode_exact(r.opaque32()?))?,
                checkpoint: Checkpoint::decode_from(r)?,
                log_signature: r.opaque16()?.to_vec(),
            })
        }
    }

    pub fn encode_events(v: &[SignedEvent]) -> Vec<u8> {
        let mut w = Writer::new();
        w.list(v, |w, e| {
            w.opaque32(&e.encode());
        });
        w.finish()
    }
    pub fn decode_events(b: &[u8]) -> DResult<Vec<SignedEvent>> {
        let mut r = Reader::new(b);
        let v = r.list(|r| SignedEvent::decode_exact(r.opaque32()?))?;
        r.expect_end()?;
        Ok(v)
    }
}
