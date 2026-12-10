//! KeyWitness identity state machine.
//!
//! `apply` is a pure, deterministic function `(record, signed_event) -> record'`.
//! Every party that validates identity history (witnesses, log, controllers,
//! auditing clients, simulators) uses exactly this function, so there is one
//! definition of "authorised state transition".
//!
//! Wall-clock checks (is the event timestamp close to *now*?) are deliberately
//! NOT performed here: replaying history must be deterministic. Witnesses add
//! that check when they first accept an event (see `keywitness-witness`).

use keywitness_crypto::{ct_eq, Digest32, PublicKey};
use keywitness_protocol::*;
use std::collections::BTreeSet;
use thiserror::Error;

/// Maximum number of controllers / recovery keys in a set.
pub const MAX_KEYSET: usize = 16;
/// A contest extends a pending recovery by this many seconds (exactly once).
pub const CONTEST_EXTENSION_SECS: u64 = 30 * 24 * 3600;
pub const MIN_RECOVERY_DELAY_SECS: u64 = 3600;
pub const MAX_RECOVERY_DELAY_SECS: u64 = 30 * 24 * 3600;
/// Operational keys may not be back-dated by more than this.
pub const MAX_BACKDATE_SECS: u64 = 300;
pub const MAX_OP_KEYS_LIMIT: u8 = 16;
/// A domain transfer (superseding genesis) becomes effective only after this delay,
/// and only if domain control is re-validated at finalization.
pub const TRANSFER_DELAY_SECS: u64 = 30 * 24 * 3600;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum TransitionError {
    #[error("wrong wire version")]
    Version,
    #[error("event does not belong to this identity")]
    WrongIdentity,
    #[error("sequence number {got} != expected {expected}")]
    WrongSeq { expected: u64, got: u64 },
    #[error("prev hash does not match current head (fork or replay)")]
    WrongPrev,
    #[error("event timestamp goes backwards")]
    TimestampRegression,
    #[error("genesis must be the first event")]
    UnexpectedGenesis,
    #[error("first event must be genesis")]
    NotGenesis,
    #[error("malformed key set: {0}")]
    BadKeySet(&'static str),
    #[error("approval from a key that is not entitled to sign this event")]
    UnknownSigner,
    #[error("invalid signature in approval")]
    BadSignature,
    #[error("insufficient approvals: {role} needs {need}, has {have}")]
    InsufficientApprovals { role: &'static str, need: u8, have: u8 },
    #[error("recovery reveal does not match the committed recovery policy")]
    BadRecoveryReveal,
    #[error("bad recovery policy: {0}")]
    BadRecoveryPolicy(&'static str),
    #[error("operation not permitted in status {0}")]
    WrongStatus(&'static str),
    #[error("bad operational key: {0}")]
    BadOpKey(&'static str),
    #[error("unknown operational key")]
    UnknownOpKey,
    #[error("bad identity policy: {0}")]
    BadPolicy(&'static str),
    #[error("recovery delay has not elapsed")]
    RecoveryNotDue,
    #[error("identity has been superseded by a domain transfer")]
    Superseded,
    #[error("no domain transfer is pending")]
    NoTransferPending,
    #[error("transfer delay has not elapsed")]
    TransferNotDue,
}

/// Full validator view of an identity: the committed state plus the public
/// keys needed to verify future approvals (only key ids are committed).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityRecord {
    pub state: IdentityState,
    pub controller_keys: Vec<PublicKey>,
    /// Keys of the controller set that a pending recovery would install.
    pub pending_keys: Vec<PublicKey>,
}

impl IdentityRecord {
    pub fn id(&self) -> Digest32 {
        self.state.identity_id
    }
}

fn sorted_ids(keys: &[PublicKey]) -> Vec<Digest32> {
    let mut ids: Vec<Digest32> = keys.iter().map(|k| k.key_id()).collect();
    ids.sort();
    ids
}

fn check_keyset(keys: &[PublicKey], threshold: u8) -> Result<(), TransitionError> {
    if keys.is_empty() || keys.len() > MAX_KEYSET {
        return Err(TransitionError::BadKeySet("size"));
    }
    if threshold == 0 || threshold as usize > keys.len() {
        return Err(TransitionError::BadKeySet("threshold"));
    }
    let ids: BTreeSet<Digest32> = keys.iter().map(|k| k.key_id()).collect();
    if ids.len() != keys.len() {
        return Err(TransitionError::BadKeySet("duplicate key"));
    }
    Ok(())
}

fn check_policy(p: &IdentityPolicy) -> Result<(), TransitionError> {
    if p.max_op_key_lifetime == 0 || p.max_op_key_lifetime > 90 * 24 * 3600 {
        return Err(TransitionError::BadPolicy("max_op_key_lifetime"));
    }
    if p.max_op_keys == 0 || p.max_op_keys > MAX_OP_KEYS_LIMIT {
        return Err(TransitionError::BadPolicy("max_op_keys"));
    }
    if p.allowed_op_suites.is_empty() {
        return Err(TransitionError::BadPolicy("allowed_op_suites empty"));
    }
    for s in &p.allowed_op_suites {
        if !OpKeyKind::is_known(*s) {
            return Err(TransitionError::BadPolicy("suite not usable for TLS"));
        }
    }
    if p.allowed_op_suites.windows(2).any(|w| w[0] >= w[1]) {
        return Err(TransitionError::BadPolicy("allowed_op_suites not strictly sorted"));
    }
    Ok(())
}

fn check_recovery_policy(p: &RecoveryPolicy) -> Result<(), TransitionError> {
    check_keyset(&p.keys, p.threshold).map_err(|_| TransitionError::BadRecoveryPolicy("key set"))?;
    if p.delay_secs < MIN_RECOVERY_DELAY_SECS || p.delay_secs > MAX_RECOVERY_DELAY_SECS {
        return Err(TransitionError::BadRecoveryPolicy("delay out of range"));
    }
    Ok(())
}

/// A role whose approvals an event requires.
#[derive(Clone, Copy)]
struct Role<'a> {
    name: &'static str,
    keys: &'a [PublicKey],
    /// Number of distinct valid approvals required from this role.
    need: u8,
}

/// Verify approvals. Every approval must come from a key in at least one role
/// and carry a valid signature; each role must reach its threshold.
fn verify_approvals(se: &SignedEvent, roles: &[Role<'_>]) -> Result<(), TransitionError> {
    let msg = se.event.hash();
    let mut seen = BTreeSet::new();
    for a in &se.approvals {
        if !seen.insert(a.key_id) {
            return Err(TransitionError::BadKeySet("duplicate approval"));
        }
        let key = roles
            .iter()
            .flat_map(|r| r.keys.iter())
            .find(|k| ct_eq(&k.key_id(), &a.key_id))
            .ok_or(TransitionError::UnknownSigner)?;
        key.verify(ctx::EVENT, &msg, &a.signature).map_err(|_| TransitionError::BadSignature)?;
    }
    for r in roles {
        let have = r.keys.iter().filter(|k| seen.contains(&k.key_id())).count() as u8;
        if have < r.need {
            return Err(TransitionError::InsufficientApprovals { role: r.name, need: r.need, have });
        }
    }
    Ok(())
}

fn check_reveal(state: &IdentityState, reveal: &RecoveryPolicy) -> Result<(), TransitionError> {
    if !ct_eq(&reveal.commitment(), &state.recovery_commitment) {
        return Err(TransitionError::BadRecoveryReveal);
    }
    check_recovery_policy(reveal)
}

/// Validate a Genesis event and create the identity record.
pub fn genesis(se: &SignedEvent) -> Result<IdentityRecord, TransitionError> {
    let ev = &se.event;
    if ev.version != WIRE_VERSION {
        return Err(TransitionError::Version);
    }
    let EventBody::Genesis { domain, controllers, threshold, recovery_commitment, policy, supersedes, .. } = &ev.body else {
        return Err(TransitionError::NotGenesis);
    };
    if ev.seq != 0 || ev.prev != ZERO32 || ev.identity != ZERO32 {
        return Err(TransitionError::WrongSeq { expected: 0, got: ev.seq });
    }
    check_keyset(controllers, *threshold)?;
    check_policy(policy)?;
    // Proof of possession: every initial controller must sign.
    verify_approvals(se, &[Role { name: "controllers(all)", keys: controllers, need: controllers.len() as u8 }])?;
    let id = ev.hash();
    let state = IdentityState {
        identity_id: id,
        domain: domain.clone(),
        seq: 0,
        head: id,
        last_timestamp: ev.timestamp,
        controllers: sorted_ids(controllers),
        threshold: *threshold,
        recovery_commitment: *recovery_commitment,
        authority_head: id,
        policy: policy.clone(),
        op_keys: vec![],
        status: Status::Active,
        supersedes: *supersedes,
        binding: if *supersedes == ZERO32 {
            Binding::Bound
        } else {
            Binding::Pending { effective_at: ev.timestamp + TRANSFER_DELAY_SECS }
        },
    };
    Ok(IdentityRecord { state, controller_keys: controllers.clone(), pending_keys: vec![] })
}

/// Apply a non-genesis event to an identity record.
pub fn apply(rec: &IdentityRecord, se: &SignedEvent) -> Result<IdentityRecord, TransitionError> {
    let ev = &se.event;
    let st = &rec.state;
    if ev.version != WIRE_VERSION {
        return Err(TransitionError::Version);
    }
    if matches!(ev.body, EventBody::Genesis { .. }) {
        return Err(TransitionError::UnexpectedGenesis);
    }
    if !ct_eq(&ev.identity, &st.identity_id) {
        return Err(TransitionError::WrongIdentity);
    }
    if st.binding == Binding::Superseded {
        return Err(TransitionError::Superseded);
    }
    if ev.seq != st.seq + 1 {
        return Err(TransitionError::WrongSeq { expected: st.seq + 1, got: ev.seq });
    }
    if !ct_eq(&ev.prev, &st.head) {
        return Err(TransitionError::WrongPrev);
    }
    if ev.timestamp < st.last_timestamp {
        return Err(TransitionError::TimestampRegression);
    }
    let now = ev.timestamp;
    let ctrl = Role { name: "controllers", keys: &rec.controller_keys, need: st.threshold };

    let mut next = rec.clone();
    let ns = &mut next.state;
    // Expired operational keys are pruned deterministically at every transition.
    ns.op_keys.retain(|k| k.not_after > now);

    match &ev.body {
        EventBody::Genesis { .. } => unreachable!(),

        EventBody::AuthorizeKey { key } => {
            if !matches!(st.status, Status::Active) {
                return Err(TransitionError::WrongStatus(st.status.name()));
            }
            verify_approvals(se, &[ctrl])?;
            let suite = op_key_kind(&key.spki_der).ok_or(TransitionError::BadOpKey("unrecognised SPKI"))?;
            if !st.policy.allowed_op_suites.contains(&suite.code()) {
                return Err(TransitionError::BadOpKey("suite not allowed by policy"));
            }
            if key.not_before >= key.not_after {
                return Err(TransitionError::BadOpKey("empty validity"));
            }
            if key.not_after - key.not_before > st.policy.max_op_key_lifetime {
                return Err(TransitionError::BadOpKey("lifetime exceeds policy"));
            }
            if key.not_after <= now {
                return Err(TransitionError::BadOpKey("already expired"));
            }
            if key.not_before + MAX_BACKDATE_SECS < now {
                return Err(TransitionError::BadOpKey("back-dated"));
            }
            if key.not_before > now + st.policy.max_op_key_lifetime {
                return Err(TransitionError::BadOpKey("too far in the future"));
            }
            let h = key.spki_hash();
            if ns.op_key(&h).is_some() {
                return Err(TransitionError::BadOpKey("already authorised"));
            }
            if ns.op_keys.len() >= st.policy.max_op_keys as usize {
                return Err(TransitionError::BadOpKey("too many operational keys"));
            }
            ns.op_keys.push(OpKeyState {
                spki_hash: h,
                suite: suite.code(),
                not_before: key.not_before,
                not_after: key.not_after,
            });
            ns.op_keys.sort_by(|a, b| a.spki_hash.cmp(&b.spki_hash));
        }

        EventBody::RevokeKey { spki_hash, .. } => {
            // Current controllers may always revoke. During a pending recovery,
            // the incoming controller set may also revoke (containment).
            let ok_ctrl = verify_approvals(se, &[Role { ..ctrl }]);
            if ok_ctrl.is_err() {
                match &st.status {
                    Status::RecoveryPending(p) => verify_approvals(
                        se,
                        &[Role { name: "pending-controllers", keys: &rec.pending_keys, need: p.new_threshold }],
                    )?,
                    Status::Active => ok_ctrl?,
                }
            }
            if ns.op_key(spki_hash).is_none() {
                return Err(TransitionError::UnknownOpKey);
            }
            ns.op_keys.retain(|k| &k.spki_hash != spki_hash);
        }

        EventBody::RotateControllers { controllers, threshold } => {
            if !matches!(st.status, Status::Active) {
                return Err(TransitionError::WrongStatus(st.status.name()));
            }
            check_keyset(controllers, *threshold)?;
            verify_approvals(
                se,
                &[ctrl, Role { name: "new-controllers(all)", keys: controllers, need: controllers.len() as u8 }],
            )?;
            ns.controllers = sorted_ids(controllers);
            ns.threshold = *threshold;
            next.controller_keys = controllers.clone();
        }

        EventBody::UpdatePolicy { policy } => {
            if !matches!(st.status, Status::Active) {
                return Err(TransitionError::WrongStatus(st.status.name()));
            }
            check_policy(policy)?;
            verify_approvals(se, &[ctrl])?;
            ns.policy = policy.clone();
        }

        EventBody::UpdateRecovery { reveal, new_recovery_commitment } => {
            if !matches!(st.status, Status::Active) {
                return Err(TransitionError::WrongStatus(st.status.name()));
            }
            check_reveal(st, reveal)?;
            verify_approvals(se, &[ctrl, Role { name: "recovery", keys: &reveal.keys, need: reveal.threshold }])?;
            ns.recovery_commitment = *new_recovery_commitment;
        }

        EventBody::RecoveryInitiate { reveal, new_controllers, new_threshold, new_recovery_commitment } => {
            if !matches!(st.status, Status::Active) {
                return Err(TransitionError::WrongStatus(st.status.name()));
            }
            check_reveal(st, reveal)?;
            check_keyset(new_controllers, *new_threshold)?;
            verify_approvals(
                se,
                &[
                    Role { name: "recovery", keys: &reveal.keys, need: reveal.threshold },
                    Role { name: "new-controllers(all)", keys: new_controllers, need: new_controllers.len() as u8 },
                ],
            )?;
            ns.status = Status::RecoveryPending(PendingRecovery {
                effective_at: now + reveal.delay_secs,
                contested: false,
                new_controllers: sorted_ids(new_controllers),
                new_threshold: *new_threshold,
                new_recovery_commitment: *new_recovery_commitment,
            });
            next.pending_keys = new_controllers.clone();
        }

        EventBody::RecoveryContest => {
            let Status::RecoveryPending(p) = &st.status else {
                return Err(TransitionError::WrongStatus(st.status.name()));
            };
            if p.contested {
                return Err(TransitionError::WrongStatus("already contested"));
            }
            verify_approvals(se, &[ctrl])?;
            let mut p2 = p.clone();
            p2.contested = true;
            p2.effective_at = p.effective_at.saturating_add(CONTEST_EXTENSION_SECS);
            ns.status = Status::RecoveryPending(p2);
        }

        EventBody::RecoveryFinalize => {
            let Status::RecoveryPending(p) = &st.status else {
                return Err(TransitionError::WrongStatus(st.status.name()));
            };
            if now < p.effective_at {
                return Err(TransitionError::RecoveryNotDue);
            }
            verify_approvals(
                se,
                &[Role { name: "pending-controllers", keys: &rec.pending_keys, need: p.new_threshold }],
            )?;
            ns.controllers = p.new_controllers.clone();
            ns.threshold = p.new_threshold;
            ns.recovery_commitment = p.new_recovery_commitment;
            // Recovery assumes compromise: every operational key is invalidated.
            ns.op_keys.clear();
            ns.status = Status::Active;
            next.controller_keys = std::mem::take(&mut next.pending_keys);
        }

        EventBody::BindFinalize => {
            let Binding::Pending { effective_at } = st.binding else {
                return Err(TransitionError::NoTransferPending);
            };
            if now < effective_at {
                return Err(TransitionError::TransferNotDue);
            }
            if !matches!(st.status, Status::Active) {
                return Err(TransitionError::WrongStatus(st.status.name()));
            }
            verify_approvals(se, &[ctrl])?;
            ns.binding = Binding::Bound;
        }

        EventBody::JointResolve { reveal, controllers, threshold, new_recovery_commitment } => {
            check_reveal(st, reveal)?;
            check_keyset(controllers, *threshold)?;
            verify_approvals(
                se,
                &[
                    ctrl,
                    Role { name: "recovery", keys: &reveal.keys, need: reveal.threshold },
                    Role { name: "new-controllers(all)", keys: controllers, need: controllers.len() as u8 },
                ],
            )?;
            ns.controllers = sorted_ids(controllers);
            ns.threshold = *threshold;
            ns.recovery_commitment = *new_recovery_commitment;
            ns.status = Status::Active;
            next.controller_keys = controllers.clone();
            next.pending_keys.clear();
        }
    }

    let ns = &mut next.state;
    ns.seq = ev.seq;
    ns.head = ev.hash();
    ns.last_timestamp = now;
    if ev.body.is_authority_change() {
        ns.authority_head = ns.head;
    }
    Ok(next)
}

/// Validate a full event history from genesis.
pub fn replay(events: &[SignedEvent]) -> Result<IdentityRecord, (usize, TransitionError)> {
    let first = events.first().ok_or((0, TransitionError::NotGenesis))?;
    let mut rec = genesis(first).map_err(|e| (0, e))?;
    for (i, se) in events.iter().enumerate().skip(1) {
        rec = apply(&rec, se).map_err(|e| (i, e))?;
    }
    Ok(rec)
}

/// Convenience builders used by controllers, tools and tests.
pub mod build {
    use super::*;

    pub fn event(rec: &IdentityRecord, timestamp: u64, body: EventBody) -> SignedEvent {
        SignedEvent::new(Event {
            version: WIRE_VERSION,
            identity: rec.state.identity_id,
            seq: rec.state.seq + 1,
            prev: rec.state.head,
            timestamp,
            body,
        })
    }

    pub fn genesis_event(
        domain: &str,
        controllers: Vec<PublicKey>,
        threshold: u8,
        recovery_commitment: Digest32,
        policy: IdentityPolicy,
        timestamp: u64,
    ) -> SignedEvent {
        genesis_event_superseding(domain, controllers, threshold, recovery_commitment, policy, timestamp, ZERO32)
    }

    /// Genesis of a new identity that takes over `domain` from identity `supersedes`.
    pub fn genesis_event_superseding(
        domain: &str,
        controllers: Vec<PublicKey>,
        threshold: u8,
        recovery_commitment: Digest32,
        policy: IdentityPolicy,
        timestamp: u64,
        supersedes: Digest32,
    ) -> SignedEvent {
        SignedEvent::new(Event {
            version: WIRE_VERSION,
            identity: ZERO32,
            seq: 0,
            prev: ZERO32,
            timestamp,
            body: EventBody::Genesis {
                domain: DnsName::new(domain).expect("valid domain"),
                controllers,
                threshold,
                recovery_commitment,
                policy,
                nonce: keywitness_crypto::random_bytes::<32>().expect("rng"),
                supersedes,
            },
        })
    }
}

#[cfg(test)]
mod tests;
