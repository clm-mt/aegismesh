//! Validating witness.
//!
//! A witness keeps a full replica of the identity log. It cosigns a checkpoint
//! only if (a) the log operator signed it, (b) it is an append-only extension
//! of the last checkpoint this witness cosigned, (c) every new entry is an
//! authorised identity transition (one event per identity+seq, one identity
//! per domain), (d) the log root and state root equal what the witness itself
//! computed, and (e) the checkpoint time is within the witness's clock skew.
//!
//! Consequently two conflicting checkpoints for the same log cannot both be
//! cosigned by an honest witness. With n = 4 witnesses and quorum q = 3, any
//! two quorums intersect in 2q - n = 2 witnesses, so a split view requires at
//! least two witnesses to misbehave (f = 1 tolerated).

use keywitness_crypto::{Digest32, PublicKey, SigningKey};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use keywitness_protocol::*;
use keywitness_transparency::{cosign, sign_domain_attestation, verify_dcv, DcvPolicy, LogError, LogState};
use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum WitnessError {
    #[error("witness offline (fault injection)")]
    Offline,
    #[error("checkpoint origin mismatch")]
    Origin,
    #[error("invalid log operator signature")]
    LogSignature,
    #[error("size mismatch: witness has {have}, request starts at {got}")]
    SizeMismatch { have: u64, got: u64 },
    #[error("entry {index} rejected: {err}")]
    InvalidEntry { index: u64, err: LogError },
    #[error("event timestamp outside acceptance window")]
    EventTime,
    #[error("checkpoint does not match the witness's own computation (split view or corruption)")]
    RootMismatch,
    #[error("checkpoint time outside clock skew")]
    Clock,
    #[error("checkpoint time regresses")]
    TimeRegression,
    #[error("domain control validation failed: {0}")]
    DomainValidation(String),
}

/// Validates control of a domain when an identity is created for it (Genesis) or a
/// transfer completes (BindFinalize). Each witness runs its own validator from its own
/// network vantage point; a checkpoint needs a quorum, so a quorum of witnesses must agree.
///
/// Expected DNS record: `_keywitness.<domain> TXT "keywitness1 id=<identity_id hex>"`.
pub trait DomainValidator: Send + Sync {
    fn check(&self, domain: &DnsName, identity_id: &Digest32) -> Result<(), String>;
}

/// The TXT value a domain publishes to authorise an identity.
pub fn txt_value(identity_id: &Digest32) -> String {
    format!("keywitness1 id={}", hex::encode(identity_id))
}

fn txt_matches(values: &[String], id: &Digest32) -> bool {
    let want = txt_value(id);
    values.iter().any(|v| v == &want)
}

/// Explicitly insecure: no domain validation (unit tests of unrelated logic only).
pub struct SkipValidation;
impl DomainValidator for SkipValidation {
    fn check(&self, _: &DnsName, _: &Digest32) -> Result<(), String> {
        Ok(())
    }
}

/// In-memory "DNS" for tests: domain -> TXT values.
#[derive(Clone, Default)]
pub struct StaticTxt(pub Arc<Mutex<BTreeMap<String, Vec<String>>>>);
impl StaticTxt {
    pub fn set(&self, domain: &str, values: Vec<String>) {
        self.0.lock().unwrap().insert(domain.to_string(), values);
    }
}
/// Real DNS validation: `_keywitness.<domain>` TXT must contain `txt_value(id)`.
///
/// Each witness should resolve from its own network vantage point; agreement of a
/// witness quorum is what gives multi-perspective validation (cf. CA/B Forum MPIC).
/// DNSSEC is not validated here (lab limitation, see RISKS R-BOOT-1).
pub struct DnsTxt {
    resolver: hickory_resolver::TokioResolver,
}

impl DnsTxt {
    /// `server`: explicit nameserver IP, or `None` for the system resolver (/etc/resolv.conf).
    pub fn new(server: Option<std::net::IpAddr>) -> Result<Self, String> {
        use hickory_resolver::config::{NameServerConfig, ResolverConfig, ResolverOpts};
        use hickory_resolver::net::runtime::TokioRuntimeProvider;
        let mut opts = ResolverOpts::default();
        opts.timeout = std::time::Duration::from_secs(2);
        opts.attempts = 2;
        opts.cache_size = 0; // always ask: a stale positive answer must not validate
        let b = match server {
            Some(ip) => hickory_resolver::Resolver::builder_with_config(
                ResolverConfig::from_parts(None, vec![], vec![NameServerConfig::udp_and_tcp(ip)]),
                TokioRuntimeProvider::default(),
            ),
            None => hickory_resolver::Resolver::builder_tokio().map_err(|e| e.to_string())?,
        };
        let resolver = b.with_options(opts).build().map_err(|e| e.to_string())?;
        Ok(Self { resolver })
    }

    /// TXT values at `_keywitness.<domain>`.
    pub async fn lookup(&self, domain: &str) -> Result<Vec<String>, String> {
        self.lookup_name(&format!("_keywitness.{domain}.")).await
    }

    async fn lookup_name(&self, name: &str) -> Result<Vec<String>, String> {
        let l = self.resolver.txt_lookup(name).await.map_err(|e| format!("{name}: {e}"))?;
        Ok(l.answers()
            .iter()
            .filter_map(|r| match &r.data {
                hickory_resolver::proto::rr::RData::TXT(t) => {
                    Some(t.txt_data.iter().map(|c| String::from_utf8_lossy(c)).collect::<String>())
                }
                _ => None,
            })
            .collect())
    }
}

impl DomainValidator for DnsTxt {
    fn check(&self, domain: &DnsName, id: &Digest32) -> Result<(), String> {
        let want = txt_value(id);
        // Must be called off the async workers (e.g. from spawn_blocking) inside a tokio runtime.
        let got = tokio::runtime::Handle::current().block_on(self.lookup(domain.as_str()))?;
        if txt_matches(&got, id) {
            Ok(())
        } else {
            Err(format!("_keywitness.{} TXT {:?} does not contain {want:?}", domain.as_str(), got))
        }
    }
}

impl DomainValidator for StaticTxt {
    fn check(&self, domain: &DnsName, id: &Digest32) -> Result<(), String> {
        let want = txt_value(id);
        match self.0.lock().unwrap().get(domain.as_str()) {
            Some(v) if txt_matches(v, id) => Ok(()),
            _ => Err(format!("no TXT {want:?} at _keywitness.{}", domain.as_str())),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    /// Honest behaviour.
    None,
    /// Refuse all requests (simulated outage / partition).
    Offline,
    /// Compromised: cosign anything signed by the log key (models a malicious witness).
    SignAnything,
}

pub struct Witness {
    pub key: SigningKey,
    pub log_key: PublicKey,
    pub replica: LogState,
    pub last: Option<Checkpoint>,
    pub max_skew: u64,
    pub max_event_age: u64,
    pub fault: Fault,
    /// Live DNS check used when *making* attestations (submission time).
    pub validator: Arc<dyn DomainValidator>,
    /// Attestations required when *validating* entries (sequencing time, offline).
    /// `None` disables domain-control validation (isolated unit tests only).
    pub dcv: Option<DcvPolicy>,
}

impl Witness {
    pub fn new(key: SigningKey, log_key: PublicKey, origin: &str) -> Self {
        Self {
            key,
            log_key,
            replica: LogState::new(origin),
            last: None,
            max_skew: 60,
            max_event_age: 3600,
            fault: Fault::None,
            validator: Arc::new(SkipValidation),
            dcv: None,
        }
    }

    /// The (domain, identity) an event asks this witness to attest, checking the event
    /// is current. BindFinalize needs the identity in this witness's replica.
    pub fn dcv_target(&self, se: &SignedEvent, now: u64) -> Result<(DnsName, Digest32), WitnessError> {
        let t = se.event.timestamp;
        if t > now + self.max_skew || t + self.max_event_age < now {
            return Err(WitnessError::EventTime);
        }
        match se.dcv_target() {
            Some((Some(d), id)) => Ok((d.clone(), id)),
            Some((None, id)) => match self.replica.records.get(&id) {
                Some(r) => Ok((r.state.domain.clone(), id)),
                None => Err(WitnessError::DomainValidation("unknown identity".into())),
            },
            None => Err(WitnessError::DomainValidation("event asserts no domain binding".into())),
        }
    }

    /// Live domain-control check from this witness's vantage point, then sign.
    pub fn attest(&self, se: &SignedEvent, now: u64) -> Result<DomainAttestation, WitnessError> {
        if self.fault == Fault::Offline {
            return Err(WitnessError::Offline);
        }
        let (d, id) = self.dcv_target(se, now)?;
        self.validator.check(&d, &id).map_err(WitnessError::DomainValidation)?;
        Ok(sign_domain_attestation(&self.key, &d, &id, now))
    }

    pub fn size(&self) -> u64 {
        self.replica.size()
    }

    pub fn add_checkpoint(
        &mut self,
        old_size: u64,
        entries: &[SignedEvent],
        cp: &Checkpoint,
        log_signature: &[u8],
        now: u64,
    ) -> Result<Cosignature, WitnessError> {
        match self.fault {
            Fault::Offline => return Err(WitnessError::Offline),
            Fault::SignAnything => {
                self.log_key.verify(ctx::CHECKPOINT, &cp.encode(), log_signature).map_err(|_| WitnessError::LogSignature)?;
                return Ok(cosign(&self.key, cp, now));
            }
            Fault::None => {}
        }
        if cp.origin != self.replica.origin {
            return Err(WitnessError::Origin);
        }
        self.log_key.verify(ctx::CHECKPOINT, &cp.encode(), log_signature).map_err(|_| WitnessError::LogSignature)?;
        if old_size != self.replica.size() {
            return Err(WitnessError::SizeMismatch { have: self.replica.size(), got: old_size });
        }
        if cp.timestamp + self.max_skew < now || cp.timestamp > now + self.max_skew {
            return Err(WitnessError::Clock);
        }
        if let Some(last) = &self.last {
            if cp.timestamp < last.timestamp {
                return Err(WitnessError::TimeRegression);
            }
        }
        // Validate on a scratch copy; commit only if the whole checkpoint is valid.
        let mut next = self.replica.clone();
        for (i, se) in entries.iter().enumerate() {
            let t = se.event.timestamp;
            if t > now + self.max_skew || t + self.max_event_age < now {
                return Err(WitnessError::EventTime);
            }
            // Domain-control validation: offline check of the attestations collected at
            // submission (deterministic, so witnesses never diverge on live DNS).
            if let Some(p) = &self.dcv {
                let domain = match &se.event.body {
                    EventBody::Genesis { domain, .. } => Some(domain.clone()),
                    EventBody::BindFinalize => next.records.get(&se.event.identity).map(|r| r.state.domain.clone()),
                    _ => None,
                };
                match domain {
                    Some(d) => verify_dcv(p, &d, se).map(|_| ()),
                    None if se.dcv.is_empty() => Ok(()),
                    None => Err("unexpected attestations".into()),
                }
                .map_err(WitnessError::DomainValidation)?;
            }
            next.append(se.clone())
                .map_err(|err| WitnessError::InvalidEntry { index: old_size + i as u64, err })?;
        }
        if !next.matches(cp) {
            return Err(WitnessError::RootMismatch);
        }
        self.replica = next;
        self.last = Some(cp.clone());
        Ok(cosign(&self.key, cp, now))
    }
}

/// Two checkpoints of the same origin and size with different roots, both
/// carrying a valid cosignature from the same witness, are a transferable
/// proof that the witness equivocated. Returns the guilty witness key ids.
pub fn detect_equivocation(a: &SignedCheckpoint, b: &SignedCheckpoint, witnesses: &[PublicKey]) -> Vec<[u8; 32]> {
    let (ca, cb) = (&a.checkpoint, &b.checkpoint);
    if ca.origin != cb.origin || ca.size != cb.size || (ca.log_root == cb.log_root && ca.state_root == cb.state_root) {
        return vec![];
    }
    let mut guilty = vec![];
    for w in witnesses {
        let sa = a.cosignatures.iter().any(|c| keywitness_transparency::verify_cosignature(w, ca, c));
        let sb = b.cosignatures.iter().any(|c| keywitness_transparency::verify_cosignature(w, cb, c));
        if sa && sb {
            guilty.push(w.key_id());
        }
    }
    guilty
}
