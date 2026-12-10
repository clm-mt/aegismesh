//! KeyWitness client.
//!
//! [`verify_evidence`] is the complete KeyWitness authentication decision for a
//! TLS connection. [`KeyWitnessVerifier`] plugs it into rustls as an RFC 7250
//! `ServerCertVerifier`, so the decision is made *inside* the TLS 1.3 handshake:
//!
//! 1. the server's `Certificate` message carries its raw public key (SPKI) and,
//!    in the same `CertificateEntry`, the stapled evidence bundle;
//! 2. `verify_server_cert` runs [`verify_evidence`] on exactly that SPKI;
//! 3. `verify_tls13_signature` checks `CertificateVerify` (a signature over the
//!    handshake transcript) with exactly that SPKI.
//!
//! If either step fails rustls sends a fatal alert and the connection never
//! reaches application data. There is no fallback to X.509 for pinned domains.

use keywitness_crypto::{ct_eq, sha256, Digest32};
use keywitness_protocol::hexfmt::*;
use keywitness_protocol::*;
use keywitness_transparency::c2sp::{verify_external, ExternalPolicy, Vkey, TYPE_COSIG_V1};
use keywitness_transparency::{verify_signed_checkpoint, verify_state_inclusion, CheckpointError, WitnessPolicy};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{verify_tls13_signature_with_raw_key, CryptoProvider};
use rustls::pki_types::{CertificateDer, ServerName, SubjectPublicKeyInfoDer, UnixTime};
use rustls::{CertificateError, DigitallySignedStruct, Error as TlsError, OtherError, SignatureScheme};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum AuthError {
    #[error("first contact needs ordinary Web PKI validation too")]
    FirstContactNeedsWebPki,
    #[error("server name is not a DNS name")]
    BadServerName,
    #[error("no KeyWitness identity is provisioned for {0} (no secure bootstrap)")]
    UnknownIdentity(String),
    #[error("no KeyWitness evidence stapled in the handshake")]
    NoEvidence,
    #[error("malformed evidence: {0}")]
    MalformedEvidence(DecodeError),
    #[error("checkpoint rejected: {0}")]
    Checkpoint(CheckpointError),
    #[error("checkpoint is stale: age {age}s > max {max}s")]
    StaleCheckpoint { age: u64, max: u64 },
    #[error("checkpoint timestamp is in the future")]
    FutureCheckpoint,
    #[error("state is not committed by the checkpoint")]
    StateNotCommitted,
    #[error("evidence is for a different identity than the one pinned")]
    IdentityMismatch,
    #[error("evidence is for a different domain")]
    DomainMismatch,
    #[error("server key is not a recognised raw public key")]
    BadServerKey,
    #[error("server key is not authorised by the identity")]
    UnauthorisedKey,
    #[error("server key is outside its validity window")]
    KeyNotValidNow,
    #[error("rollback: evidence older than previously seen (seq {seen_seq} / size {seen_size})")]
    Rollback { seen_seq: u64, seen_size: u64 },
    #[error("intermediate certificates are not permitted")]
    UnexpectedChain,
    #[error("identity is not (yet) bound to the domain: {0}")]
    NotBound(&'static str),
    #[error("domain rollback: evidence older than the domain binding previously seen")]
    DomainRollback,
}

/// How a client may authenticate a domain it has no pin for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum Bootstrap {
    /// Only explicitly pinned domains are accepted.
    #[default]
    PinnedOnly,
    /// Accept the identity a witness quorum committed as currently bound to the domain
    /// (domain control was validated by >= quorum witnesses at genesis), then pin it.
    DomainValidated,
}

/// JSON trust configuration (explicit provisioning for the laboratory milestone).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrustConfig {
    pub origin: String,
    pub log_key: String,
    pub witnesses: Vec<String>,
    pub quorum: u8,
    #[serde(default = "default_max_age")]
    pub max_checkpoint_age_secs: u64,
    #[serde(default = "default_skew")]
    pub max_clock_skew_secs: u64,
    pub pins: Vec<Pin>,
    #[serde(default)]
    pub bootstrap: Bootstrap,
    /// Follow completed, witness-validated domain transfers (30-day delay, DNS re-validated).
    #[serde(default = "default_true")]
    pub accept_transfers: bool,
    /// Certificate-key mode: a FIRST contact (no static or learned pin) additionally needs the
    /// browser's ordinary Web PKI validation to pass (multi-channel bootstrap). Afterwards the
    /// KeyWitness identity alone decides. Defends a DNS hijack that predates registration.
    #[serde(default = "default_true")]
    pub first_contact_requires_webpki: bool,
    /// Witnesses (each also listed in `witnesses`) that must cosign, on top of the quorum; e.g. the
    /// site owner's own witness.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub required_witnesses: Vec<String>,
    /// External C2SP witnesses (c2sp.org/tlog-witness), as signed-note verifier keys of type 0x04.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub external_witnesses: Vec<String>,
    /// How many of them must have cosigned the checkpoint's (origin, size, root). 0 = not required.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub external_quorum: u8,
    #[serde(default = "default_max_age")]
    pub max_external_age_secs: u64,
}
fn is_zero(v: &u8) -> bool {
    *v == 0
}
fn default_true() -> bool {
    true
}
fn default_max_age() -> u64 {
    3600
}
fn default_skew() -> u64 {
    60
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Pin {
    pub domain: String,
    pub identity_id: String,
}

/// Parsed client policy.
#[derive(Debug, Clone)]
pub struct ClientPolicy {
    pub witness: WitnessPolicy,
    pub max_checkpoint_age: u64,
    pub max_clock_skew: u64,
    pub pins: BTreeMap<DnsName, Digest32>,
    pub bootstrap: Bootstrap,
    pub accept_transfers: bool,
    pub first_contact_requires_webpki: bool,
}

impl ClientPolicy {
    pub fn from_config(c: &TrustConfig) -> anyhow::Result<Self> {
        let mut pins = BTreeMap::new();
        for p in &c.pins {
            pins.insert(DnsName::new(&p.domain)?, d32_from_hex(&p.identity_id)?);
        }
        let witnesses: Vec<_> = c.witnesses.iter().map(|w| pk_from_hex(w)).collect::<Result<_, _>>()?;
        let mut required = vec![];
        for r in &c.required_witnesses {
            let k = pk_from_hex(r)?;
            anyhow::ensure!(witnesses.contains(&k), "required witness {r} is not in witnesses");
            required.push(k);
        }
        Ok(Self {
            witness: WitnessPolicy {
                origin: c.origin.clone(),
                log_key: pk_from_hex(&c.log_key)?,
                witnesses,
                quorum: c.quorum,
                required,
                external: ExternalPolicy {
                    cosigners: c
                        .external_witnesses
                        .iter()
                        .map(|v| match Vkey::parse(v) {
                            Ok(k) if k.sig_type == TYPE_COSIG_V1 => Ok(k),
                            Ok(_) => Err(anyhow::anyhow!("external witness {v}: not a cosignature key (type 0x04)")),
                            Err(e) => Err(anyhow::anyhow!("external witness {v}: {e}")),
                        })
                        .collect::<Result<_, _>>()?,
                    quorum: c.external_quorum,
                    max_age: c.max_external_age_secs,
                    max_skew: c.max_clock_skew_secs,
                },
            },
            max_checkpoint_age: c.max_checkpoint_age_secs,
            max_clock_skew: c.max_clock_skew_secs,
            pins,
            bootstrap: c.bootstrap,
            accept_transfers: c.accept_transfers,
            first_contact_requires_webpki: c.first_contact_requires_webpki,
        })
    }
    pub fn load(path: &str) -> anyhow::Result<Self> {
        Self::from_json(&std::fs::read_to_string(path)?)
    }
    /// Same as `load`, from the file's contents (browser add-ons have no file system).
    pub fn from_json(txt: &str) -> anyhow::Result<Self> {
        let c: TrustConfig = serde_json::from_str(txt)?;
        Self::from_config(&c)
    }
}

/// Highest evidence previously accepted per identity (rollback protection).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Seen {
    pub seq: u64,
    pub checkpoint_size: u64,
    pub checkpoint_timestamp: u64,
}

/// A pin learned at first contact or by following a transfer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Learned {
    #[serde(with = "hex_d32")]
    pub identity_id: Digest32,
    /// Largest checkpoint size seen for this domain (domain-level rollback guard).
    pub checkpoint_size: u64,
}

mod hex_d32 {
    use serde::{Deserialize, Deserializer, Serializer};
    pub fn serialize<S: Serializer>(v: &[u8; 32], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(v))
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 32], D::Error> {
        let s = String::deserialize(d)?;
        keywitness_protocol::hexfmt::d32_from_hex(&s).map_err(serde::de::Error::custom)
    }
}

#[derive(Debug, Default)]
pub struct SeenStore {
    pub map: BTreeMap<Digest32, Seen>,
    pub learned: BTreeMap<String, Learned>,
    pub path: Option<String>,
}

#[derive(Serialize, Deserialize, Default)]
struct StoreFile {
    seen: BTreeMap<String, Seen>,
    #[serde(default)]
    pins: BTreeMap<String, Learned>,
}

impl SeenStore {
    pub fn open(path: Option<String>) -> Self {
        let mut s = SeenStore { map: BTreeMap::new(), learned: BTreeMap::new(), path: path.clone() };
        if let Some(p) = path {
            if let Ok(txt) = std::fs::read_to_string(&p) {
                if let Ok(f) = serde_json::from_str::<StoreFile>(&txt) {
                    for (k, v) in f.seen {
                        if let Ok(id) = d32_from_hex(&k) {
                            s.map.insert(id, v);
                        }
                    }
                    s.learned = f.pins;
                }
            }
        }
        s
    }
    /// In-memory store from the JSON that `to_json` produced (malformed input → empty store).
    pub fn from_json(txt: &str) -> Self {
        let mut s = SeenStore::default();
        if let Ok(f) = serde_json::from_str::<StoreFile>(txt) {
            for (k, v) in f.seen {
                if let Ok(id) = d32_from_hex(&k) {
                    s.map.insert(id, v);
                }
            }
            s.learned = f.pins;
        }
        s
    }
    pub fn to_json(&self) -> String {
        let f = StoreFile { seen: self.map.iter().map(|(k, v)| (hex::encode(k), *v)).collect(), pins: self.learned.clone() };
        serde_json::to_string(&f).unwrap()
    }
    fn persist(&self) {
        if let Some(p) = &self.path {
            let tmp = format!("{p}.tmp");
            if std::fs::write(&tmp, self.to_json()).is_ok() {
                let _ = std::fs::rename(tmp, p);
            }
        }
    }
}

/// Details of a successful authentication.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    pub identity_id: Digest32,
    pub domain: String,
    pub state_seq: u64,
    pub checkpoint_size: u64,
    pub checkpoint_age: u64,
    pub cosignatures: u8,
    pub key_suite: OpKeyKind,
    pub key_not_after: u64,
    pub status: &'static str,
    /// "pinned", "learned", "first-contact" or "transfer".
    pub trust_basis: &'static str,
}

/// The KeyWitness authentication decision (pure except for the rollback store).
pub fn verify_evidence(
    policy: &ClientPolicy,
    store: &Mutex<SeenStore>,
    server_name: &str,
    spki_der: &[u8],
    staple: &[u8],
    now: u64,
) -> Result<Verified, AuthError> {
    let domain = DnsName::new(server_name).map_err(|_| AuthError::BadServerName)?;
    let static_pin = policy.pins.get(&domain).copied();
    let learned = store.lock().unwrap().learned.get(domain.as_str()).copied();
    let pin = learned.map(|l| l.identity_id).or(static_pin);
    if pin.is_none() && policy.bootstrap == Bootstrap::PinnedOnly {
        return Err(AuthError::UnknownIdentity(domain.as_str().into()));
    }
    if staple.is_empty() {
        return Err(AuthError::NoEvidence);
    }
    let b = EvidenceBundle::decode_exact(staple).map_err(AuthError::MalformedEvidence)?;
    let cp = &b.checkpoint.checkpoint;

    // 1. Checkpoint authenticity: log signature + witness quorum.
    let cosigs = verify_signed_checkpoint(&b.checkpoint, &policy.witness).map_err(AuthError::Checkpoint)?;
    // 1b. External (C2SP) witnesses, if the policy requires them: no split view of the log.
    verify_external(&b.checkpoint, &policy.witness.external, now).map_err(AuthError::Checkpoint)?;
    // 2. Freshness.
    if cp.timestamp > now + policy.max_clock_skew {
        return Err(AuthError::FutureCheckpoint);
    }
    let age = now.saturating_sub(cp.timestamp);
    if age > policy.max_checkpoint_age {
        return Err(AuthError::StaleCheckpoint { age, max: policy.max_checkpoint_age });
    }
    // 3. The state is the committed latest state of its identity at this checkpoint.
    if !verify_state_inclusion(cp, &b.state, b.state_index, &b.state_proof) {
        return Err(AuthError::StateNotCommitted);
    }
    // 4. It is the identity currently bound to this domain, and consistent with our pin.
    if b.state.domain != domain {
        return Err(AuthError::DomainMismatch);
    }
    if b.state.binding != Binding::Bound {
        return Err(AuthError::NotBound(b.state.binding.name()));
    }
    if let Some(l) = learned {
        if cp.size < l.checkpoint_size {
            return Err(AuthError::DomainRollback);
        }
    }
    let id = b.state.identity_id;
    let trust_basis = match pin {
        Some(p) if ct_eq(&p, &id) => {
            if learned.is_some() {
                "learned"
            } else {
                "pinned"
            }
        }
        // The witness quorum committed a completed (delayed, DNS re-validated) transfer.
        Some(_) if policy.accept_transfers => "transfer",
        Some(_) => return Err(AuthError::IdentityMismatch),
        None => "first-contact",
    };
    let pinned = id;
    // 5. The TLS key is currently authorised by that state.
    let suite = op_key_kind(spki_der).ok_or(AuthError::BadServerKey)?;
    let op = b.state.op_key(&sha256(spki_der)).ok_or(AuthError::UnauthorisedKey)?;
    if op.suite != suite.code() {
        return Err(AuthError::UnauthorisedKey);
    }
    if now + policy.max_clock_skew < op.not_before || now >= op.not_after {
        return Err(AuthError::KeyNotValidNow);
    }
    // 6. Rollback protection (monotonic per identity).
    let mut st = store.lock().unwrap();
    let seen = st.map.get(&pinned).copied().unwrap_or_default();
    if b.state.seq < seen.seq || cp.size < seen.checkpoint_size {
        return Err(AuthError::Rollback { seen_seq: seen.seq, seen_size: seen.checkpoint_size });
    }
    let new = Seen {
        seq: b.state.seq,
        checkpoint_size: cp.size,
        checkpoint_timestamp: seen.checkpoint_timestamp.max(cp.timestamp),
    };
    let learn = Learned { identity_id: pinned, checkpoint_size: cp.size };
    let learn_changed = trust_basis != "pinned" && st.learned.get(domain.as_str()) != Some(&learn);
    if learn_changed {
        st.learned.insert(domain.as_str().to_string(), learn);
    }
    if new != seen || learn_changed {
        st.map.insert(pinned, new);
        st.persist();
    }
    Ok(Verified {
        identity_id: pinned,
        domain: domain.as_str().into(),
        state_seq: b.state.seq,
        checkpoint_size: cp.size,
        checkpoint_age: age,
        cosignatures: cosigs,
        key_suite: suite,
        key_not_after: op.not_after,
        status: b.state.status.name(),
        trust_basis,
    })
}

/// KeyWitness authentication of an ordinary X.509 TLS connection (browser integration).
///
/// The site keeps its usual certificate (any CA, or self-signed). The browser's TLS stack
/// performs the handshake, which proves possession of the leaf key; this function decides
/// whether that key is the one the witness-confirmed identity bound to `server_name`
/// currently authorises. The CA's opinion is irrelevant: a mis-issued or rogue certificate
/// has a different key and is refused. `evidence` is the bundle the site publishes at
/// `/.well-known/keywitness` (self-authenticating, so it may be fetched over any channel).
///
/// `webpki_ok`: whether the browser's ordinary certificate validation succeeded for this
/// connection. With `first_contact_requires_webpki`, a domain with no pin is refused unless it
/// is true, and nothing is learned, so a refused first contact cannot plant a pin.
pub fn verify_certificate(
    policy: &ClientPolicy,
    store: &Mutex<SeenStore>,
    server_name: &str,
    leaf_cert_der: &[u8],
    evidence: &[u8],
    now: u64,
    webpki_ok: bool,
) -> Result<Verified, AuthError> {
    let leaf = x509::leaf(leaf_cert_der).ok_or(AuthError::BadServerKey)?;
    if policy.first_contact_requires_webpki && !webpki_ok {
        let domain = DnsName::new(server_name).map_err(|_| AuthError::BadServerName)?;
        let pinned = policy.pins.contains_key(&domain) || store.lock().unwrap().learned.contains_key(domain.as_str());
        if !pinned {
            return Err(AuthError::FirstContactNeedsWebPki);
        }
    }
    verify_evidence(policy, store, server_name, leaf.spki_der, evidence, now)
}

/// Plain-language explanation of a verification failure, for browser error pages.
pub fn explain(reason: &str) -> &'static str {
    const M: &[(&str, &str)] = &[
        ("UnauthorisedKey", "The server's key is not one the site's identity has authorised. This is what a hijack or a mis-issued certificate looks like: someone else answered for this name."),
        ("FirstContactNeedsWebPki", "This is the first visit to this KeyWitness site, and its certificate is not valid to the ordinary certificate system. A first visit needs both checks; later visits rely on the site's identity alone."),
        ("BadServerKey", "The server's key type is not supported, or its certificate could not be read."),
        ("NoEvidence", "The site published no KeyWitness proof, or the proof was stripped in transit."),
        ("MalformedEvidence", "The site's KeyWitness proof is damaged or not a proof at all."),
        ("UnknownIdentity", "No identity is known for this domain, and first-contact validation is not allowed by your settings."),
        ("NotBound", "This identity is not currently the one bound to the domain (a transfer is pending, or it was replaced)."),
        ("IdentityMismatch", "The site presented a different identity from the one you have seen before for this domain."),
        ("DomainMismatch", "The proof is for a different domain."),
        ("StaleCheckpoint", "The proof is too old. The site may be cut off from the witnesses, or someone is replaying old evidence."),
        ("Rollback", "The proof is older than one already seen. Someone may be replaying old evidence."),
        ("DomainRollback", "The proof is older than one already seen for this domain. Someone may be replaying old evidence."),
        ("KeyNotValidNow", "The server's key is outside its authorised validity period."),
        ("Checkpoint", "The proof is not confirmed by enough independent witnesses."),
        ("HandshakeFailure", "The server could not do raw-public-key TLS."),
        ("dns error", "The domain name could not be resolved."),
        ("Connect", "The server could not be reached."),
    ];
    M.iter().find(|(k, _)| reason.contains(k)).map(|(_, v)| *v).unwrap_or("The connection could not be verified.")
}

/// Shared slot recording the last successful verification (for reporting).
pub type LastVerified = Arc<Mutex<Option<Verified>>>;

/// rustls verifier enforcing KeyWitness authentication over RFC 7250 raw public keys.
#[derive(Debug)]
pub struct KeyWitnessVerifier {
    pub policy: Arc<ClientPolicy>,
    pub store: Arc<Mutex<SeenStore>>,
    pub provider: Arc<CryptoProvider>,
    pub last: LastVerified,
    /// Proof obtained outside the handshake (`/.well-known/keywitness`), used only when the
    /// server sends none in-band: stock TLS servers (e.g. nginx/OpenSSL with RFC 7250 raw
    /// keys) cannot send the KeyWitness extension. The proof is self-authenticating and is
    /// bound to the handshake by the key check, so its transport does not matter.
    pub external_evidence: Option<Vec<u8>>,
}

fn tls_err(e: AuthError) -> TlsError {
    TlsError::InvalidCertificate(CertificateError::Other(OtherError(Arc::new(e))))
}

impl ServerCertVerifier for KeyWitnessVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        if !intermediates.is_empty() {
            return Err(tls_err(AuthError::UnexpectedChain));
        }
        let name = match server_name {
            ServerName::DnsName(d) => d.as_ref().to_string(),
            _ => return Err(tls_err(AuthError::BadServerName)),
        };
        // In RFC 7250 mode `end_entity` is the server's SubjectPublicKeyInfo.
        // The KeyWitness bundle travels in the same CertificateEntry (see ADR-0003).
        let evidence = match (&self.external_evidence, ocsp_response.is_empty()) {
            (Some(e), true) => e.as_slice(),
            _ => ocsp_response,
        };
        let v = verify_evidence(&self.policy, &self.store, &name, end_entity.as_ref(), evidence, now.as_secs())
            .map_err(tls_err)?;
        *self.last.lock().unwrap() = Some(v);
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Err(TlsError::General("KeyWitness requires TLS 1.3".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_signature_with_raw_key(
            message,
            &SubjectPublicKeyInfoDer::from(cert.as_ref()),
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        // Raw keys may also be certificate-kind keys bound by policy (ADR-0011).
        vec![
            SignatureScheme::ED25519,
            SignatureScheme::ML_DSA_65,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
        ]
    }

    fn requires_raw_public_keys(&self) -> bool {
        true
    }
}

/// Build a TLS 1.3-only, raw-public-key-only rustls client configuration.
pub fn client_config(
    policy: Arc<ClientPolicy>,
    store: Arc<Mutex<SeenStore>>,
    time: Option<Arc<dyn rustls::time_provider::TimeProvider>>,
) -> anyhow::Result<(rustls::ClientConfig, LastVerified)> {
    client_config_with_evidence(policy, store, time, None)
}

/// As [`client_config`], with an out-of-band proof for servers that cannot staple it.
pub fn client_config_with_evidence(
    policy: Arc<ClientPolicy>,
    store: Arc<Mutex<SeenStore>>,
    time: Option<Arc<dyn rustls::time_provider::TimeProvider>>,
    external_evidence: Option<Vec<u8>>,
) -> anyhow::Result<(rustls::ClientConfig, LastVerified)> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let last: LastVerified = Arc::new(Mutex::new(None));
    let verifier = KeyWitnessVerifier { policy, store, provider: provider.clone(), last: last.clone(), external_evidence };
    let builder = match time {
        Some(t) => rustls::ClientConfig::builder_with_details(provider, t),
        None => rustls::ClientConfig::builder_with_provider(provider),
    };
    let mut cfg = builder
        .with_protocol_versions(&[&rustls::version::TLS13])?
        // "dangerous" is rustls' name for installing a custom verifier; verification is NOT disabled.
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth();
    // v0: no session resumption / 0-RTT, so every connection re-verifies fresh evidence.
    cfg.resumption = rustls::client::Resumption::disabled();
    cfg.enable_early_data = false;
    Ok((cfg, last))
}

/// A fixed clock, for deterministic tests and clock-manipulation experiments.
#[derive(Debug)]
pub struct FixedClock(pub std::sync::atomic::AtomicU64);
impl rustls::time_provider::TimeProvider for FixedClock {
    fn current_time(&self) -> Option<UnixTime> {
        Some(UnixTime::since_unix_epoch(std::time::Duration::from_secs(
            self.0.load(std::sync::atomic::Ordering::SeqCst),
        )))
    }
}

pub fn unix_now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()
}
