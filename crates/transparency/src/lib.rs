//! KeyWitness transparency layer.
//!
//! * An append-only RFC 9162 Merkle log whose leaves are canonical `SignedEvent`s.
//! * A *validated* replica (`LogState`): every appended event must be an
//!   authorised transition of its identity (via `keywitness-identity`), at most one
//!   event per (identity, seq) can ever be appended, and at most one identity
//!   may claim a DNS name.
//! * A state tree: an RFC 9162 Merkle tree over `identity_id || seq || H(state)`
//!   leaves sorted by identity id, committing to the *latest* state of every
//!   identity at a checkpoint.
//! * Checkpoints signed by the log operator and cosigned by witnesses.
//!
//! The log operator is NOT trusted for correctness: witnesses run the same
//! `LogState` replica and only cosign roots they computed themselves.

pub mod c2sp;
pub mod merkle;

use keywitness_crypto::{ct_eq, Digest32, PublicKey, SigningKey};
use keywitness_identity::{apply, genesis, IdentityRecord, TransitionError};
use keywitness_protocol::*;
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum LogError {
    #[error("invalid transition: {0}")]
    Transition(#[from] TransitionError),
    #[error("unknown identity")]
    UnknownIdentity,
    #[error("identity already exists")]
    DuplicateIdentity,
    #[error("domain already bound to another identity")]
    DomainTaken,
    #[error("transfer must supersede the identity currently bound to the domain")]
    BadTransfer,
    #[error("another transfer for this domain is in progress")]
    TransferInProgress,
}

/// A pending transfer that was never finalized may be replaced after this grace period.
pub const TRANSFER_GRACE_SECS: u64 = 7 * 24 * 3600;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CheckpointError {
    #[error("checkpoint origin mismatch")]
    Origin,
    #[error("invalid log signature")]
    LogSignature,
    #[error("insufficient witness cosignatures: need {need}, have {have}")]
    Quorum { need: u8, have: u8 },
    #[error("invalid or duplicate cosignature from a known witness")]
    BadCosignature,
    #[error("a required witness did not cosign")]
    RequiredWitness,
    #[error("insufficient external (C2SP) witness cosignatures: need {need}, have {have}")]
    ExternalQuorum { need: u8, have: u8 },
    #[error("invalid or duplicate cosignature from a known external witness")]
    BadExternalCosignature,
}

/// Client-side trust policy for checkpoints.
#[derive(Debug, Clone)]
pub struct WitnessPolicy {
    pub origin: String,
    pub log_key: PublicKey,
    pub witnesses: Vec<PublicKey>,
    pub quorum: u8,
    /// Witnesses (members of `witnesses`) whose valid cosignature is required in addition to the
    /// quorum, e.g. the site owner's own witness (roadmap M1).
    pub required: Vec<PublicKey>,
    /// External C2SP witnesses (split-view protection from witnesses outside this project).
    pub external: c2sp::ExternalPolicy,
}

pub fn sign_checkpoint(log_key: &SigningKey, cp: &Checkpoint) -> Vec<u8> {
    log_key.sign(ctx::CHECKPOINT, &cp.encode()).expect("sign")
}

pub fn cosign(witness: &SigningKey, cp: &Checkpoint, timestamp: u64) -> Cosignature {
    let sig = witness
        .sign(ctx::COSIGNATURE, &Cosignature::signed_message(cp, timestamp))
        .expect("sign");
    Cosignature { witness_key_id: witness.key_id(), timestamp, signature: sig }
}

/// Witness set whose domain-control attestations are required on Genesis/BindFinalize.
#[derive(Debug, Clone)]
pub struct DcvPolicy {
    pub witnesses: Vec<PublicKey>,
    pub quorum: u8,
}

/// An attestation may be made up to this long before the event timestamp ...
pub const DCV_MAX_BEFORE_SECS: u64 = 300;
/// ... and up to this long after it.
pub const DCV_MAX_AFTER_SECS: u64 = 3600;

pub fn sign_domain_attestation(key: &SigningKey, domain: &DnsName, id: &Digest32, ts: u64) -> DomainAttestation {
    let sig = key.sign(ctx::DOMAIN_ATTESTATION, &DomainAttestation::signed_message(domain, id, ts)).expect("sign");
    DomainAttestation { witness_key_id: key.key_id(), timestamp: ts, signature: sig }
}

/// Verify the domain-control attestations on `se` for `domain`. Same strictness as
/// checkpoints: an attestation claiming a policy witness MUST verify and be inside the
/// time window, each witness counts once, unknown witnesses are ignored. Returns the
/// number of valid attestations, which must reach the quorum.
pub fn verify_dcv(p: &DcvPolicy, domain: &DnsName, se: &SignedEvent) -> Result<usize, String> {
    let Some((_, id)) = se.dcv_target() else {
        return if se.dcv.is_empty() { Ok(0) } else { Err("attestations on an event that asserts no domain binding".into()) };
    };
    let t = se.event.timestamp;
    let mut seen = std::collections::BTreeSet::new();
    for a in &se.dcv {
        let Some(w) = p.witnesses.iter().find(|w| ct_eq(&w.key_id(), &a.witness_key_id)) else { continue };
        if !seen.insert(a.witness_key_id) {
            return Err("duplicate attestation".into());
        }
        if a.timestamp + DCV_MAX_BEFORE_SECS < t || a.timestamp > t + DCV_MAX_AFTER_SECS {
            return Err("attestation outside time window".into());
        }
        w.verify(ctx::DOMAIN_ATTESTATION, &DomainAttestation::signed_message(domain, &id, a.timestamp), &a.signature)
            .map_err(|_| "invalid attestation signature".to_string())?;
    }
    if seen.len() < p.quorum as usize {
        return Err(format!("{} of {} required domain attestations", seen.len(), p.quorum));
    }
    Ok(seen.len())
}

pub fn verify_cosignature(witness: &PublicKey, cp: &Checkpoint, c: &Cosignature) -> bool {
    ct_eq(&witness.key_id(), &c.witness_key_id)
        && witness
            .verify(ctx::COSIGNATURE, &Cosignature::signed_message(cp, c.timestamp), &c.signature)
            .is_ok()
}

/// Verify the log signature and count distinct valid cosignatures from the
/// policy's witness set.
///
/// Strictness rules (to avoid malleable evidence):
/// * a cosignature whose key id belongs to a policy witness MUST verify, and
///   each policy witness may appear at most once — otherwise the checkpoint is rejected;
/// * cosignatures from key ids unknown to this client's policy are ignored, so
///   that witness sets can evolve without breaking older clients.
pub fn verify_signed_checkpoint(sc: &SignedCheckpoint, p: &WitnessPolicy) -> Result<u8, CheckpointError> {
    if sc.checkpoint.origin != p.origin {
        return Err(CheckpointError::Origin);
    }
    p.log_key
        .verify(ctx::CHECKPOINT, &sc.checkpoint.encode(), &sc.log_signature)
        .map_err(|_| CheckpointError::LogSignature)?;
    let mut counted = BTreeSet::new();
    for c in &sc.cosignatures {
        if let Some(w) = p.witnesses.iter().find(|w| ct_eq(&w.key_id(), &c.witness_key_id)) {
            if counted.contains(&c.witness_key_id) || !verify_cosignature(w, &sc.checkpoint, c) {
                return Err(CheckpointError::BadCosignature);
            }
            counted.insert(c.witness_key_id);
        }
    }
    let have = counted.len() as u8;
    if have < p.quorum {
        return Err(CheckpointError::Quorum { need: p.quorum, have });
    }
    if p.required.iter().any(|r| !counted.contains(&r.key_id())) {
        return Err(CheckpointError::RequiredWitness);
    }
    Ok(have)
}

/// Verify that `state` is the committed latest state of its identity at the checkpoint.
pub fn verify_state_inclusion(cp: &Checkpoint, state: &IdentityState, index: u64, proof: &[Digest32]) -> bool {
    let leaf = merkle::leaf_hash(&state_leaf(&state.identity_id, state.seq, &state.hash()));
    merkle::verify_inclusion(&leaf, index, cp.state_count, proof, &cp.state_root)
}

/// Validated replica of the identity log.
#[derive(Clone, Default)]
pub struct LogState {
    pub origin: String,
    pub entries: Vec<SignedEvent>,
    pub leaf_hashes: Vec<Digest32>,
    pub records: BTreeMap<Digest32, IdentityRecord>,
    /// Domain -> identity currently bound to it.
    pub domains: BTreeMap<DnsName, Digest32>,
    /// Domain -> identity with a pending transfer.
    pub pending: BTreeMap<DnsName, Digest32>,
    /// Incremental state: identity -> state-tree leaf hash (kept in sync with `records`).
    state_leaves: BTreeMap<Digest32, Digest32>,
    /// Incremental log root.
    frontier: merkle::Frontier,
    /// Cached state-tree levels; rebuilt lazily after a change (not shared between clones).
    cache: TreeCache,
}

#[derive(Default)]
struct TreeCache(std::sync::Mutex<Option<std::sync::Arc<Vec<Vec<Digest32>>>>>);
impl Clone for TreeCache {
    fn clone(&self) -> Self {
        Self(std::sync::Mutex::new(self.0.lock().unwrap().clone()))
    }
}

fn record_leaf(r: &IdentityRecord) -> Digest32 {
    merkle::leaf_hash(&state_leaf(&r.state.identity_id, r.state.seq, &r.state.hash()))
}

impl LogState {
    pub fn new(origin: &str) -> Self {
        Self { origin: origin.to_string(), ..Default::default() }
    }

    /// Validate `se` against the current replica without modifying it.
    pub fn validate(&self, se: &SignedEvent) -> Result<IdentityRecord, LogError> {
        match &se.event.body {
            EventBody::Genesis { domain, supersedes, .. } => {
                let rec = genesis(se)?;
                if self.records.contains_key(&rec.id()) {
                    return Err(LogError::DuplicateIdentity);
                }
                if *supersedes == ZERO32 {
                    if self.domains.contains_key(domain) || self.pending.contains_key(domain) {
                        return Err(LogError::DomainTaken);
                    }
                } else {
                    if self.domains.get(domain) != Some(supersedes) {
                        return Err(LogError::BadTransfer);
                    }
                    if let Some(p) = self.pending.get(domain) {
                        let stale = match self.records[p].state.binding {
                            Binding::Pending { effective_at } => effective_at + TRANSFER_GRACE_SECS < se.event.timestamp,
                            _ => true,
                        };
                        if !stale {
                            return Err(LogError::TransferInProgress);
                        }
                    }
                }
                Ok(rec)
            }
            _ => {
                let cur = self.records.get(&se.event.identity).ok_or(LogError::UnknownIdentity)?;
                Ok(apply(cur, se)?)
            }
        }
    }

    /// Validate and append. Returns the log index of the new entry.
    pub fn append(&mut self, se: SignedEvent) -> Result<u64, LogError> {
        let rec = self.validate(&se)?;
        let domain = rec.state.domain.clone();
        match &se.event.body {
            EventBody::Genesis { supersedes, .. } if *supersedes == ZERO32 => {
                self.domains.insert(domain, rec.id());
            }
            EventBody::Genesis { .. } => {
                // A stale, never-finalized transfer is killed when replaced.
                if let Some(old) = self.pending.insert(domain, rec.id()) {
                    self.supersede(&old);
                }
            }
            EventBody::BindFinalize => {
                // The transfer completes: the previous identity is permanently superseded.
                if let Some(old) = self.domains.insert(domain.clone(), rec.id()) {
                    self.supersede(&old);
                }
                self.pending.remove(&domain);
            }
            _ => {}
        }
        self.state_leaves.insert(rec.id(), record_leaf(&rec));
        self.records.insert(rec.id(), rec);
        *self.cache.0.lock().unwrap() = None;
        let lh = merkle::leaf_hash(&se.encode());
        self.leaf_hashes.push(lh);
        self.frontier.push(lh);
        self.entries.push(se);
        Ok(self.entries.len() as u64 - 1)
    }

    pub fn size(&self) -> u64 {
        self.entries.len() as u64
    }

    fn supersede(&mut self, id: &Digest32) {
        if let Some(r) = self.records.get_mut(id) {
            r.state.binding = Binding::Superseded;
            self.state_leaves.insert(*id, record_leaf(r));
        }
    }

    pub fn log_root(&self) -> Digest32 {
        self.frontier.root()
    }

    /// State-tree levels over leaves sorted by identity id (cached until the next change).
    fn state_levels(&self) -> std::sync::Arc<Vec<Vec<Digest32>>> {
        let mut c = self.cache.0.lock().unwrap();
        c.get_or_insert_with(|| std::sync::Arc::new(merkle::levels(self.state_leaves.values().copied().collect()))).clone()
    }

    pub fn state_root(&self) -> (u64, Digest32) {
        (self.state_leaves.len() as u64, merkle::levels_root(&self.state_levels()))
    }

    pub fn checkpoint(&self, timestamp: u64) -> Checkpoint {
        let (state_count, state_root) = self.state_root();
        Checkpoint {
            origin: self.origin.clone(),
            size: self.size(),
            log_root: self.log_root(),
            state_count,
            state_root,
            timestamp,
        }
    }

    /// Does `cp` describe exactly this replica's current contents?
    pub fn matches(&self, cp: &Checkpoint) -> bool {
        let (c, r) = self.state_root();
        cp.origin == self.origin && cp.size == self.size() && ct_eq(&cp.log_root, &self.log_root()) && cp.state_count == c && ct_eq(&cp.state_root, &r)
    }

    /// Build the stapleable evidence bundle for `id` under a checkpoint of the current contents.
    pub fn evidence(&self, id: &Digest32, sc: &SignedCheckpoint) -> Option<EvidenceBundle> {
        if !self.matches(&sc.checkpoint) {
            return None;
        }
        let index = self.state_leaves.range(..*id).count();
        self.state_leaves.get(id)?;
        Some(EvidenceBundle {
            state: self.records[id].state.clone(),
            state_index: index as u64,
            state_proof: merkle::levels_inclusion_proof(&self.state_levels(), index),
            checkpoint: sc.clone(),
        })
    }

    pub fn consistency_proof(&self, old_size: u64) -> Vec<Digest32> {
        merkle::consistency_proof(&self.leaf_hashes, old_size as usize)
    }

    pub fn inclusion_proof(&self, index: u64) -> Vec<Digest32> {
        merkle::inclusion_proof(&self.leaf_hashes, index as usize)
    }

    /// Event history of one identity (for audit, lineage and monitoring).
    pub fn history(&self, id: &Digest32) -> Vec<SignedEvent> {
        self.entries.iter().filter(|e| &e.identity_id() == id).cloned().collect()
    }
}

/// What an outside monitor previously verified: the log's size and root at that size.
#[derive(Debug, Clone, Copy)]
pub struct SeenCheckpoint {
    pub size: u64,
    pub log_root: Digest32,
}

/// Full outside audit of a log: the published checkpoint verifies under `policy` (log
/// signature + witness quorum); replaying `entries` with the witnesses' own rules (state
/// transitions, domain-control attestations by the same witness set and quorum) reproduces
/// its roots; and, if `seen` is given, the log still extends what was seen before.
/// Returns the replayed log and the cosignature count, or a description of the misbehaviour.
pub fn audit_log(
    policy: &WitnessPolicy,
    sc: &SignedCheckpoint,
    entries: &[SignedEvent],
    seen: Option<SeenCheckpoint>,
) -> Result<(LogState, u8), String> {
    let cosigs = verify_signed_checkpoint(sc, policy).map_err(|e| format!("published checkpoint does not verify: {e:?}"))?;
    let cp = &sc.checkpoint;
    if (entries.len() as u64) < cp.size {
        return Err(format!("log serves {} entries but its checkpoint commits to {}", entries.len(), cp.size));
    }
    if let Some(s) = seen {
        if cp.size < s.size {
            return Err(format!("log shrank: saw size {} before, now {}", s.size, cp.size));
        }
    }
    let dcv = DcvPolicy { witnesses: policy.witnesses.clone(), quorum: policy.quorum };
    let mut log = LogState::new(&cp.origin);
    let check_seen = |log: &LogState| match seen {
        Some(s) if log.size() == s.size && !ct_eq(&log.log_root(), &s.log_root) => {
            Err(format!("history rewritten: the first {} entries no longer match the root seen before", s.size))
        }
        _ => Ok(()),
    };
    for (i, se) in entries.iter().take(cp.size as usize).enumerate() {
        check_seen(&log)?;
        let domain = match &se.event.body {
            EventBody::Genesis { domain, .. } => Some(domain.clone()),
            EventBody::BindFinalize => log.records.get(&se.event.identity).map(|r| r.state.domain.clone()),
            _ => None,
        };
        match domain {
            Some(d) => verify_dcv(&dcv, &d, se).map(|_| ()),
            None if se.dcv.is_empty() => Ok(()),
            None => Err("unexpected attestations".into()),
        }
        .map_err(|e| format!("entry {i}: domain control not proven: {e}"))?;
        log.append(se.clone()).map_err(|e| format!("entry {i} ({}): invalid: {e}", se.event.body.name()))?;
    }
    check_seen(&log)?;
    if !log.matches(cp) {
        return Err("replaying the entries does not reproduce the checkpoint's roots".into());
    }
    Ok((log, cosigs))
}

#[cfg(test)]
mod tests {
    use super::*;
    use keywitness_crypto::Suite;
    use keywitness_identity::build;

    const T0: u64 = 1_800_000_000;

    fn mk_identity(domain: &str) -> (Vec<SigningKey>, SignedEvent) {
        let ctrl: Vec<SigningKey> = (0..3).map(|_| SigningKey::generate(Suite::Ed25519).unwrap()).collect();
        let mut g = build::genesis_event(
            domain,
            ctrl.iter().map(|k| k.public_key().clone()).collect(),
            2,
            [5; 32],
            IdentityPolicy::default(),
            T0,
        );
        for k in &ctrl {
            g.approve(k).unwrap();
        }
        (ctrl, g)
    }

    #[test]
    fn log_rejects_forks_and_domain_squatting() {
        let mut log = LogState::new("test/log");
        let (ctrl, g) = mk_identity("a.example.test");
        let id = g.event.hash();
        log.append(g.clone()).unwrap();
        assert_eq!(log.append(g), Err(LogError::DuplicateIdentity));
        let (_, g2) = mk_identity("a.example.test");
        assert_eq!(log.append(g2), Err(LogError::DomainTaken));

        let rec = log.records[&id].clone();
        let k1 = SigningKey::generate(Suite::Ed25519).unwrap();
        let k2 = SigningKey::generate(Suite::Ed25519).unwrap();
        let mk = |k: &SigningKey| {
            let mut se = build::event(
                &rec,
                T0 + 1,
                EventBody::AuthorizeKey {
                    key: OperationalKey { spki_der: k.spki_der().unwrap(), not_before: T0, not_after: T0 + 3600 },
                },
            );
            se.approve(&ctrl[0]).unwrap();
            se.approve(&ctrl[1]).unwrap();
            se
        };
        let (a, b) = (mk(&k1), mk(&k2));
        log.append(a).unwrap();
        // the conflicting sibling (same identity, same seq) can never enter the log
        assert!(matches!(log.append(b), Err(LogError::Transition(TransitionError::WrongSeq { .. }))));
    }

    #[test]
    fn checkpoint_quorum_and_state_proofs() {
        let mut log = LogState::new("test/log");
        let mut ids = vec![];
        for i in 0..5 {
            let (_, g) = mk_identity(&format!("s{i}.example.test"));
            ids.push(g.event.hash());
            log.append(g).unwrap();
        }
        let log_key = SigningKey::generate(Suite::Ed25519).unwrap();
        let wits: Vec<SigningKey> = (0..4).map(|_| SigningKey::generate(Suite::Ed25519).unwrap()).collect();
        let policy = WitnessPolicy {
            origin: "test/log".into(),
            log_key: log_key.public_key().clone(),
            witnesses: wits.iter().map(|w| w.public_key().clone()).collect(),
            quorum: 3,
            required: vec![],
            external: Default::default(),
        };
        let cp = log.checkpoint(T0 + 10);
        let mut sc = SignedCheckpoint { log_signature: sign_checkpoint(&log_key, &cp), checkpoint: cp.clone(), cosignatures: vec![], external: vec![] };
        sc.cosignatures.push(cosign(&wits[0], &cp, T0 + 10));
        sc.cosignatures.push(cosign(&wits[1], &cp, T0 + 10));
        assert_eq!(verify_signed_checkpoint(&sc, &policy), Err(CheckpointError::Quorum { need: 3, have: 2 }));
        // duplicate cosignature from the same witness is rejected outright
        let mut dup = sc.clone();
        dup.cosignatures.push(cosign(&wits[1], &cp, T0 + 11));
        assert_eq!(verify_signed_checkpoint(&dup, &policy), Err(CheckpointError::BadCosignature));
        // a cosignature from an unknown key does not count
        let rogue = SigningKey::generate(Suite::Ed25519).unwrap();
        sc.cosignatures.push(cosign(&rogue, &cp, T0 + 10));
        assert!(verify_signed_checkpoint(&sc, &policy).is_err());
        sc.cosignatures.push(cosign(&wits[3], &cp, T0 + 10));
        assert_eq!(verify_signed_checkpoint(&sc, &policy), Ok(3));

        for id in &ids {
            let b = log.evidence(id, &sc).unwrap();
            assert!(verify_state_inclusion(&cp, &b.state, b.state_index, &b.state_proof));
            // a modified state does not verify
            let mut s2 = b.state.clone();
            s2.seq += 1;
            assert!(!verify_state_inclusion(&cp, &s2, b.state_index, &b.state_proof));
        }
        // modified checkpoint invalidates log signature
        let mut sc2 = sc.clone();
        sc2.checkpoint.timestamp += 1;
        assert_eq!(verify_signed_checkpoint(&sc2, &policy), Err(CheckpointError::LogSignature));
    }
}
