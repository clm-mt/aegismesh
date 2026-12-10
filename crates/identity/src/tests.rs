use super::build::*;
use super::*;
use keywitness_crypto::SigningKey;

const T0: u64 = 1_800_000_000;
const DAY: u64 = 86_400;

pub struct Fx {
    pub ctrl: Vec<SigningKey>,
    pub rec_keys: Vec<SigningKey>,
    pub rec_policy: RecoveryPolicy,
    pub rec: IdentityRecord,
}

fn keys(suite: Suite, n: usize) -> Vec<SigningKey> {
    (0..n).map(|_| SigningKey::generate(suite).unwrap()).collect()
}

fn recovery_policy(keys: &[SigningKey]) -> RecoveryPolicy {
    RecoveryPolicy {
        keys: keys.iter().map(|k| k.public_key().clone()).collect(),
        threshold: 2,
        delay_secs: 3 * DAY,
        salt: [9; 32],
    }
}

impl Fx {
    pub fn new(suite: Suite) -> Self {
        let ctrl = keys(suite, 3);
        let rec_keys = keys(suite, 3);
        let rec_policy = recovery_policy(&rec_keys);
        let mut g = genesis_event(
            "shop.example.test",
            ctrl.iter().map(|k| k.public_key().clone()).collect(),
            2,
            rec_policy.commitment(),
            IdentityPolicy::default(),
            T0,
        );
        for k in &ctrl {
            g.approve(k).unwrap();
        }
        let rec = genesis(&g).unwrap();
        Fx { ctrl, rec_keys, rec_policy, rec }
    }

    fn signed(&self, ts: u64, body: EventBody, signers: &[&SigningKey]) -> SignedEvent {
        let mut se = event(&self.rec, ts, body);
        for k in signers {
            se.approve(k).unwrap();
        }
        se
    }

    fn op_key(&self, suite: Suite, nb: u64, na: u64) -> (SigningKey, OperationalKey) {
        let k = SigningKey::generate(suite).unwrap();
        let ok = OperationalKey { spki_der: k.spki_der().unwrap(), not_before: nb, not_after: na };
        (k, ok)
    }
}

#[test]
fn genesis_requires_all_controllers() {
    let ctrl = keys(Suite::Ed25519, 3);
    let mut g = genesis_event(
        "a.test",
        ctrl.iter().map(|k| k.public_key().clone()).collect(),
        2,
        [0; 32],
        IdentityPolicy::default(),
        T0,
    );
    g.approve(&ctrl[0]).unwrap();
    g.approve(&ctrl[1]).unwrap();
    assert!(matches!(genesis(&g), Err(TransitionError::InsufficientApprovals { .. })));
    g.approve(&ctrl[2]).unwrap();
    let r = genesis(&g).unwrap();
    assert_eq!(r.state.identity_id, g.event.hash());
}

#[test]
fn authorise_with_quorum_and_reject_single_stolen_controller() {
    let mut fx = Fx::new(Suite::Ed25519);
    let (_, ok) = fx.op_key(Suite::Ed25519, T0, T0 + DAY);
    // single (stolen) controller: rejected
    let se = fx.signed(T0 + 1, EventBody::AuthorizeKey { key: ok.clone() }, &[&fx.ctrl[0]]);
    assert!(matches!(apply(&fx.rec, &se), Err(TransitionError::InsufficientApprovals { have: 1, need: 2, .. })));
    // forged second approval from an outsider key: rejected
    let outsider = SigningKey::generate(Suite::Ed25519).unwrap();
    let se = fx.signed(T0 + 1, EventBody::AuthorizeKey { key: ok.clone() }, &[&fx.ctrl[0], &outsider]);
    assert_eq!(apply(&fx.rec, &se), Err(TransitionError::UnknownSigner));
    // quorum: accepted
    let se = fx.signed(T0 + 1, EventBody::AuthorizeKey { key: ok.clone() }, &[&fx.ctrl[0], &fx.ctrl[2]]);
    fx.rec = apply(&fx.rec, &se).unwrap();
    assert!(fx.rec.state.op_key(&ok.spki_hash()).is_some());
    assert_eq!(fx.rec.state.identity_id, fx.rec.state.authority_head, "op key auth is not an authority change");
}

#[test]
fn tampered_signature_rejected() {
    let fx = Fx::new(Suite::Ed25519);
    let (_, ok) = fx.op_key(Suite::Ed25519, T0, T0 + DAY);
    let mut se = fx.signed(T0 + 1, EventBody::AuthorizeKey { key: ok }, &[&fx.ctrl[0], &fx.ctrl[1]]);
    se.approvals[0].signature[5] ^= 0x40;
    assert_eq!(apply(&fx.rec, &se), Err(TransitionError::BadSignature));
}

#[test]
fn signature_does_not_transfer_to_modified_event() {
    let fx = Fx::new(Suite::Ed25519);
    let (_, ok) = fx.op_key(Suite::Ed25519, T0, T0 + DAY);
    let (_, evil) = fx.op_key(Suite::Ed25519, T0, T0 + DAY);
    let se = fx.signed(T0 + 1, EventBody::AuthorizeKey { key: ok }, &[&fx.ctrl[0], &fx.ctrl[1]]);
    let mut forged = se.clone();
    forged.event.body = EventBody::AuthorizeKey { key: evil };
    assert_eq!(apply(&fx.rec, &forged), Err(TransitionError::BadSignature));
}

#[test]
fn replay_and_fork_rejected() {
    let mut fx = Fx::new(Suite::Ed25519);
    let (_, k1) = fx.op_key(Suite::Ed25519, T0, T0 + DAY);
    let (_, k2) = fx.op_key(Suite::Ed25519, T0, T0 + DAY);
    let se1 = fx.signed(T0 + 1, EventBody::AuthorizeKey { key: k1 }, &[&fx.ctrl[0], &fx.ctrl[1]]);
    // a conflicting sibling event at the same seq, also properly signed (fork attempt)
    let se1b = fx.signed(T0 + 1, EventBody::AuthorizeKey { key: k2 }, &[&fx.ctrl[1], &fx.ctrl[2]]);
    let before = fx.rec.clone();
    fx.rec = apply(&fx.rec, &se1).unwrap();
    // replay of the same event
    assert!(matches!(apply(&fx.rec, &se1), Err(TransitionError::WrongSeq { .. })));
    // sibling cannot be appended after its competitor
    assert!(matches!(apply(&fx.rec, &se1b), Err(TransitionError::WrongSeq { .. })));
    // NOTE: se1b is valid against `before`. Fork *prevention* therefore relies on the
    // log/witness layer accepting only one event per (identity, seq); see transparency tests.
    assert!(apply(&before, &se1b).is_ok());
}

#[test]
fn op_key_policy_limits() {
    let fx = Fx::new(Suite::Ed25519);
    let q = [&fx.ctrl[0], &fx.ctrl[1]];
    let cases = [
        (T0, T0 + 8 * DAY, "lifetime exceeds policy"),
        (T0 - 2 * DAY, T0 - DAY, "already expired"),
        (T0 - 3600, T0 + DAY, "back-dated"),
        (T0 + 10, T0 + 10, "empty validity"),
        (T0 + 30 * DAY, T0 + 31 * DAY, "too far in the future"),
    ];
    for (nb, na, why) in cases {
        let (_, ok) = fx.op_key(Suite::Ed25519, nb, na);
        let se = fx.signed(T0 + 1, EventBody::AuthorizeKey { key: ok }, &q);
        assert_eq!(apply(&fx.rec, &se), Err(TransitionError::BadOpKey(why)), "{why}");
    }
    // garbage SPKI
    let se = fx.signed(
        T0 + 1,
        EventBody::AuthorizeKey { key: OperationalKey { spki_der: vec![0x30, 0x00], not_before: T0, not_after: T0 + DAY } },
        &q,
    );
    assert_eq!(apply(&fx.rec, &se), Err(TransitionError::BadOpKey("unrecognised SPKI")));
}

#[test]
fn max_op_keys_and_expiry_pruning() {
    let mut fx = Fx::new(Suite::Ed25519);
    let q = [&fx.ctrl[0], &fx.ctrl[1]];
    for i in 0..4 {
        let (_, ok) = fx.op_key(Suite::Ed25519, T0, T0 + DAY);
        let se = fx.signed(T0 + i, EventBody::AuthorizeKey { key: ok }, &q);
        fx.rec = apply(&fx.rec, &se).unwrap();
    }
    let (_, ok) = fx.op_key(Suite::Ed25519, T0, T0 + DAY);
    let se = fx.signed(T0 + 10, EventBody::AuthorizeKey { key: ok }, &q);
    assert_eq!(apply(&fx.rec, &se), Err(TransitionError::BadOpKey("too many operational keys")));
    // after expiry, keys are pruned and new keys can be authorised
    let (_, ok) = fx.op_key(Suite::Ed25519, T0 + 2 * DAY, T0 + 3 * DAY);
    let se = fx.signed(T0 + 2 * DAY, EventBody::AuthorizeKey { key: ok }, &q);
    fx.rec = apply(&fx.rec, &se).unwrap();
    assert_eq!(fx.rec.state.op_keys.len(), 1);
}

#[test]
fn revocation() {
    let mut fx = Fx::new(Suite::Ed25519);
    let q = [&fx.ctrl[0], &fx.ctrl[1]];
    let (_, ok) = fx.op_key(Suite::Ed25519, T0, T0 + DAY);
    let h = ok.spki_hash();
    fx.rec = apply(&fx.rec, &fx.signed(T0 + 1, EventBody::AuthorizeKey { key: ok }, &q)).unwrap();
    let se = fx.signed(T0 + 2, EventBody::RevokeKey { spki_hash: h, reason: 1 }, &[&fx.ctrl[2]]);
    assert!(apply(&fx.rec, &se).is_err(), "single controller cannot revoke");
    fx.rec = apply(&fx.rec, &fx.signed(T0 + 2, EventBody::RevokeKey { spki_hash: h, reason: 1 }, &q)).unwrap();
    assert!(fx.rec.state.op_key(&h).is_none());
}

#[test]
fn controller_rotation_and_algorithm_migration() {
    // Start classical, migrate controllers to hybrid PQ and op keys to ML-DSA.
    let mut fx = Fx::new(Suite::Ed25519);
    let id = fx.rec.id();
    let new_ctrl = keys(Suite::HybridEd25519MlDsa65, 3);
    let body = EventBody::RotateControllers {
        controllers: new_ctrl.iter().map(|k| k.public_key().clone()).collect(),
        threshold: 2,
    };
    // old quorum alone is not enough (proof-of-possession of new keys required)
    let se = fx.signed(T0 + 5, body.clone(), &[&fx.ctrl[0], &fx.ctrl[1]]);
    assert!(apply(&fx.rec, &se).is_err());
    // new keys alone (attacker adding own keys) not enough
    let refs: Vec<&SigningKey> = new_ctrl.iter().collect();
    let se = fx.signed(T0 + 5, body.clone(), &refs);
    assert!(apply(&fx.rec, &se).is_err());
    let mut all: Vec<&SigningKey> = vec![&fx.ctrl[0], &fx.ctrl[1]];
    all.extend(new_ctrl.iter());
    fx.rec = apply(&fx.rec, &fx.signed(T0 + 5, body, &all)).unwrap();
    assert_eq!(fx.rec.id(), id, "identity is unchanged by controller rotation");
    assert_eq!(fx.rec.state.authority_head, fx.rec.state.head);
    // old controllers are now powerless
    let (_, ok) = fx.op_key(Suite::MlDsa65, T0 + 6, T0 + DAY);
    let se = fx.signed(T0 + 6, EventBody::AuthorizeKey { key: ok.clone() }, &[&fx.ctrl[0], &fx.ctrl[1]]);
    assert_eq!(apply(&fx.rec, &se), Err(TransitionError::UnknownSigner));
    // new hybrid controllers authorise an ML-DSA-65 operational key
    fx.ctrl = new_ctrl;
    let se = fx.signed(T0 + 6, EventBody::AuthorizeKey { key: ok }, &[&fx.ctrl[1], &fx.ctrl[2]]);
    fx.rec = apply(&fx.rec, &se).unwrap();
    assert_eq!(fx.rec.state.op_keys[0].suite, Suite::MlDsa65.code());
}

#[test]
fn policy_restricts_op_suites() {
    let mut fx = Fx::new(Suite::Ed25519);
    let q = [&fx.ctrl[0], &fx.ctrl[1]];
    let pq_only = IdentityPolicy { allowed_op_suites: vec![Suite::MlDsa65.code()], ..Default::default() };
    fx.rec = apply(&fx.rec, &fx.signed(T0 + 1, EventBody::UpdatePolicy { policy: pq_only }, &q)).unwrap();
    let (_, ok) = fx.op_key(Suite::Ed25519, T0 + 2, T0 + DAY);
    let se = fx.signed(T0 + 2, EventBody::AuthorizeKey { key: ok }, &q);
    assert_eq!(apply(&fx.rec, &se), Err(TransitionError::BadOpKey("suite not allowed by policy")));
}

fn new_ctrl_set(n: usize) -> (Vec<SigningKey>, Vec<PublicKey>) {
    let k = keys(Suite::Ed25519, n);
    let p = k.iter().map(|k| k.public_key().clone()).collect();
    (k, p)
}

#[test]
fn recovery_after_controller_compromise() {
    let mut fx = Fx::new(Suite::Ed25519);
    let q = [&fx.ctrl[0], &fx.ctrl[1]];
    // a stolen op key is authorised (attacker holds 2 controllers)
    let (_, stolen) = fx.op_key(Suite::Ed25519, T0, T0 + 7 * DAY);
    fx.rec = apply(&fx.rec, &fx.signed(T0 + 1, EventBody::AuthorizeKey { key: stolen.clone() }, &q)).unwrap();

    let (nk, np) = new_ctrl_set(3);
    let new_rec_keys = keys(Suite::Ed25519, 3);
    let new_commit = recovery_policy(&new_rec_keys).commitment();
    let body = EventBody::RecoveryInitiate {
        reveal: fx.rec_policy.clone(),
        new_controllers: np,
        new_threshold: 2,
        new_recovery_commitment: new_commit,
    };
    let mut signers: Vec<&SigningKey> = vec![&fx.rec_keys[0], &fx.rec_keys[2]];
    signers.extend(nk.iter());
    fx.rec = apply(&fx.rec, &fx.signed(T0 + 100, body, &signers)).unwrap();
    assert!(matches!(fx.rec.state.status, Status::RecoveryPending(_)));

    // compromised controllers can no longer authorise keys while recovery is pending
    let (_, k2) = fx.op_key(Suite::Ed25519, T0 + 200, T0 + DAY);
    let se = fx.signed(T0 + 200, EventBody::AuthorizeKey { key: k2 }, &q);
    assert!(matches!(apply(&fx.rec, &se), Err(TransitionError::WrongStatus(_))));
    // the incoming controllers can revoke the stolen key immediately (containment)
    let se = fx.signed(T0 + 300, EventBody::RevokeKey { spki_hash: stolen.spki_hash(), reason: 2 }, &[&nk[0], &nk[1]]);
    fx.rec = apply(&fx.rec, &se).unwrap();
    // finalize too early -> rejected
    let se = fx.signed(T0 + DAY, EventBody::RecoveryFinalize, &[&nk[0], &nk[1]]);
    assert_eq!(apply(&fx.rec, &se), Err(TransitionError::RecoveryNotDue));
    // after delay -> accepted
    let se = fx.signed(T0 + 100 + 3 * DAY, EventBody::RecoveryFinalize, &[&nk[0], &nk[1]]);
    let id = fx.rec.id();
    fx.rec = apply(&fx.rec, &se).unwrap();
    assert_eq!(fx.rec.id(), id);
    assert!(matches!(fx.rec.state.status, Status::Active));
    assert_eq!(fx.rec.state.recovery_commitment, new_commit);
    assert!(fx.rec.state.op_keys.is_empty());
    // old (compromised) controllers are locked out
    let (_, k3) = fx.op_key(Suite::Ed25519, T0 + 3 * DAY + 200, T0 + 4 * DAY);
    let se = fx.signed(T0 + 3 * DAY + 200, EventBody::AuthorizeKey { key: k3.clone() }, &q);
    assert_eq!(apply(&fx.rec, &se), Err(TransitionError::UnknownSigner));
    let se = fx.signed(T0 + 3 * DAY + 200, EventBody::AuthorizeKey { key: k3 }, &[&nk[1], &nk[2]]);
    assert!(apply(&fx.rec, &se).is_ok());
}

#[test]
fn malicious_recovery_attempts() {
    let fx = Fx::new(Suite::Ed25519);
    let (nk, np) = new_ctrl_set(3);
    // 1. wrong reveal (attacker invents a recovery policy)
    let fake_keys = keys(Suite::Ed25519, 3);
    let fake = recovery_policy(&fake_keys);
    let body = EventBody::RecoveryInitiate {
        reveal: fake.clone(),
        new_controllers: np.clone(),
        new_threshold: 2,
        new_recovery_commitment: [0; 32],
    };
    let mut s: Vec<&SigningKey> = fake_keys.iter().collect();
    s.extend(nk.iter());
    assert_eq!(apply(&fx.rec, &fx.signed(T0 + 1, body, &s)), Err(TransitionError::BadRecoveryReveal));
    // 2. correct reveal but only one stolen recovery key
    let body = EventBody::RecoveryInitiate {
        reveal: fx.rec_policy.clone(),
        new_controllers: np.clone(),
        new_threshold: 2,
        new_recovery_commitment: [0; 32],
    };
    let mut s: Vec<&SigningKey> = vec![&fx.rec_keys[0]];
    s.extend(nk.iter());
    assert!(matches!(
        apply(&fx.rec, &fx.signed(T0 + 1, body.clone(), &s)),
        Err(TransitionError::InsufficientApprovals { role: "recovery", .. })
    ));
    // 3. controllers (even all of them) cannot perform recovery
    let mut s: Vec<&SigningKey> = fx.ctrl.iter().collect();
    s.extend(nk.iter());
    assert!(apply(&fx.rec, &fx.signed(T0 + 1, body, &s)).is_err());
    // 4. controllers alone cannot replace the recovery commitment
    let body = EventBody::UpdateRecovery { reveal: fx.rec_policy.clone(), new_recovery_commitment: [1; 32] };
    let s: Vec<&SigningKey> = fx.ctrl.iter().collect();
    assert!(matches!(
        apply(&fx.rec, &fx.signed(T0 + 1, body, &s)),
        Err(TransitionError::InsufficientApprovals { role: "recovery", .. })
    ));
}

#[test]
fn stolen_recovery_keys_contested_then_jointly_resolved() {
    let mut fx = Fx::new(Suite::Ed25519);
    let q = [&fx.ctrl[0], &fx.ctrl[1]];
    // attacker has (copies of) recovery keys and initiates recovery to own controllers
    let (ak, ap) = new_ctrl_set(3);
    let body = EventBody::RecoveryInitiate {
        reveal: fx.rec_policy.clone(),
        new_controllers: ap,
        new_threshold: 2,
        new_recovery_commitment: [6; 32],
    };
    let mut s: Vec<&SigningKey> = vec![&fx.rec_keys[0], &fx.rec_keys[1]];
    s.extend(ak.iter());
    fx.rec = apply(&fx.rec, &fx.signed(T0 + 10, body, &s)).unwrap();
    // owner contests -> delay extended by 30 days
    fx.rec = apply(&fx.rec, &fx.signed(T0 + 20, EventBody::RecoveryContest, &q)).unwrap();
    let se = fx.signed(T0 + 10 + 3 * DAY, EventBody::RecoveryFinalize, &[&ak[0], &ak[1]]);
    assert_eq!(apply(&fx.rec, &se), Err(TransitionError::RecoveryNotDue));
    // a second contest is not possible (no indefinite veto)
    assert!(apply(&fx.rec, &fx.signed(T0 + 30, EventBody::RecoveryContest, &q)).is_err());
    // owner, holding both controller quorum and recovery keys, resolves and rotates recovery keys
    let (nk, np) = new_ctrl_set(3);
    let new_rk = keys(Suite::Ed25519, 3);
    let body = EventBody::JointResolve {
        reveal: fx.rec_policy.clone(),
        controllers: np,
        threshold: 2,
        new_recovery_commitment: recovery_policy(&new_rk).commitment(),
    };
    let mut s: Vec<&SigningKey> = vec![&fx.ctrl[0], &fx.ctrl[2], &fx.rec_keys[1], &fx.rec_keys[2]];
    s.extend(nk.iter());
    fx.rec = apply(&fx.rec, &fx.signed(T0 + 40, body, &s)).unwrap();
    assert!(matches!(fx.rec.state.status, Status::Active));
    // attacker's finalize is now impossible
    let se = fx.signed(T0 + 40 * DAY, EventBody::RecoveryFinalize, &[&ak[0], &ak[1]]);
    assert!(matches!(apply(&fx.rec, &se), Err(TransitionError::WrongStatus(_))));
}

#[test]
fn timestamps_monotonic() {
    let mut fx = Fx::new(Suite::Ed25519);
    let q = [&fx.ctrl[0], &fx.ctrl[1]];
    let (_, ok) = fx.op_key(Suite::Ed25519, T0 + 100, T0 + DAY);
    fx.rec = apply(&fx.rec, &fx.signed(T0 + 100, EventBody::AuthorizeKey { key: ok }, &q)).unwrap();
    let (_, ok) = fx.op_key(Suite::Ed25519, T0 + 50, T0 + DAY);
    let se = fx.signed(T0 + 50, EventBody::AuthorizeKey { key: ok }, &q);
    assert_eq!(apply(&fx.rec, &se), Err(TransitionError::TimestampRegression));
}

#[test]
fn hybrid_controllers_full_flow() {
    let mut fx = Fx::new(Suite::HybridEd25519MlDsa65);
    let (_, ok) = fx.op_key(Suite::Ed25519, T0, T0 + DAY);
    let se = fx.signed(T0 + 1, EventBody::AuthorizeKey { key: ok }, &[&fx.ctrl[0], &fx.ctrl[1]]);
    fx.rec = apply(&fx.rec, &se).unwrap();
    assert_eq!(fx.rec.state.seq, 1);
}

mod props {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]

        /// Any subset of controllers smaller than the threshold, plus any number of
        /// outsider keys, can never change identity state.
        #[test]
        fn sub_threshold_never_changes_state(signer_mask in 0u8..8, outsiders in 0usize..3, kind in 0u8..4) {
            let fx = Fx::new(Suite::Ed25519);
            let n_ctrl = (signer_mask.count_ones()) as usize;
            prop_assume!(n_ctrl < 2);
            let mut signers: Vec<&SigningKey> = fx.ctrl.iter().enumerate()
                .filter(|(i, _)| signer_mask & (1 << i) != 0).map(|(_, k)| k).collect();
            let out = keys(Suite::Ed25519, outsiders);
            signers.extend(out.iter());
            let (_, ok) = fx.op_key(Suite::Ed25519, T0, T0 + DAY);
            let (_, np) = new_ctrl_set(3);
            let body = match kind {
                0 => EventBody::AuthorizeKey { key: ok },
                1 => EventBody::RotateControllers { controllers: np, threshold: 2 },
                2 => EventBody::UpdatePolicy { policy: IdentityPolicy::default() },
                _ => EventBody::RecoveryContest,
            };
            let se = fx.signed(T0 + 1, body, &signers);
            prop_assert!(apply(&fx.rec, &se).is_err());
        }

        /// Random byte mutations of a valid signed event either fail to decode or fail to apply.
        #[test]
        fn mutated_events_rejected(pos in any::<prop::sample::Index>(), bit in 0u8..8) {
            let fx = Fx::new(Suite::Ed25519);
            let (_, ok) = fx.op_key(Suite::Ed25519, T0, T0 + DAY);
            let se = fx.signed(T0 + 1, EventBody::AuthorizeKey { key: ok }, &[&fx.ctrl[0], &fx.ctrl[1]]);
            let mut b = se.encode();
            let i = pos.index(b.len());
            b[i] ^= 1 << bit;
            if let Ok(m) = SignedEvent::decode_exact(&b) {
                // a mutation that only touched an approval's signature/key id or the event is fatal
                prop_assert!(apply(&fx.rec, &m).is_err());
            }
        }
    }
}
