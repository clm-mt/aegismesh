//! Required witnesses (roadmap M1): the site owner runs a witness that every checkpoint must
//! carry, so the log operator plus all of its own witnesses cannot substitute the owner's key.
//! Scenario ids R01..R04 are referenced from TEST_RESULTS.md.

use keywitness_client::{verify_evidence, AuthError, ClientPolicy, SeenStore, TrustConfig};
use keywitness_crypto::{sha256, SigningKey, Suite};
use keywitness_protocol::*;
use keywitness_tests::*;
use keywitness_transparency::{cosign, merkle, sign_checkpoint, CheckpointError};
use std::sync::Mutex;

/// Witness 3 plays the site owner's own witness; 0..=2 are the operator's.
const OWNER: usize = 3;

fn setup() -> (Lab, SigningKey) {
    let mut lab = Lab::new(Suite::Ed25519, Suite::Ed25519);
    let k = lab.authorize_new_key(Suite::Ed25519, 7 * 86400);
    lab.checkpoint_all();
    (lab, k)
}

fn owner_policy(lab: &Lab) -> ClientPolicy {
    let mut p = lab.policy(600);
    p.witness.required = vec![lab.witnesses[OWNER].public_key().clone()];
    p
}

fn verify(p: &ClientPolicy, k: &SigningKey, b: &EvidenceBundle, now: u64) -> Result<&'static str, AuthError> {
    verify_evidence(p, &Mutex::new(SeenStore::default()), DOMAIN, &k.spki_der().unwrap(), &b.encode(), now).map(|v| v.trust_basis)
}

#[test]
fn r01_all_witnesses_including_owner() {
    let (lab, k) = setup();
    assert_eq!(verify(&owner_policy(&lab), &k, &lab.bundle(), lab.now), Ok("pinned"));
}

#[test]
fn r02_quorum_without_owner_witness_refused() {
    let (mut lab, k) = setup();
    lab.now += 10;
    lab.checkpoint_with(&[0, 1, 2]); // quorum (3 of 4) met, owner's witness absent
    let b = lab.bundle();
    assert_eq!(verify(&lab.policy(600), &k, &b, lab.now), Ok("pinned"));
    assert_eq!(verify(&owner_policy(&lab), &k, &b, lab.now), Err(AuthError::Checkpoint(CheckpointError::RequiredWitness)));
}

/// The operator's log and all three of its witnesses forge a state that authorises the attacker's
/// key. Without a required witness the client accepts it (the R-WIT-1 threat, made concrete). The
/// owner's witness replays the log, so it refuses to cosign, and a client that requires it refuses.
#[test]
fn r03_operator_collusion_stopped_by_owner_witness() {
    let (mut lab, _) = setup();
    let attacker = SigningKey::generate(Suite::Ed25519).unwrap();
    let honest = lab.bundle();
    let mut forged = honest.state.clone();
    forged.op_keys = vec![OpKeyState { spki_hash: sha256(&attacker.spki_der().unwrap()), suite: Suite::Ed25519.code(), not_before: 0, not_after: u64::MAX }];
    let leaf = merkle::leaf_hash(&state_leaf(&forged.identity_id, forged.seq, &forged.hash()));
    let mut cp = honest.checkpoint.checkpoint.clone();
    cp.state_count = 1;
    cp.state_root = leaf;
    let log_signature = sign_checkpoint(&lab.log_key, &cp);
    let b = EvidenceBundle {
        state: forged,
        state_index: 0,
        state_proof: vec![],
        checkpoint: SignedCheckpoint {
            log_signature: log_signature.clone(),
            cosignatures: (0..3).map(|i| cosign(&lab.witnesses[i], &cp, lab.now)).collect(),
            checkpoint: cp.clone(),
            external: vec![],
        },
    };
    assert_eq!(verify(&lab.policy(600), &attacker, &b, lab.now), Ok("pinned"), "colluding quorum alone succeeds");
    // The owner's validating witness will not cosign it.
    let size = lab.log.size();
    assert!(lab.wit[OWNER].add_checkpoint(size, &[], &cp, &log_signature, lab.now).is_err());
    assert_eq!(verify(&owner_policy(&lab), &attacker, &b, lab.now), Err(AuthError::Checkpoint(CheckpointError::RequiredWitness)));
}

#[test]
fn r04_required_witness_must_be_listed() {
    let (lab, _) = setup();
    let base = serde_json::json!({
        "origin": ORIGIN,
        "log_key": keywitness_protocol::hexfmt::pk_to_hex(lab.log_key.public_key()),
        "witnesses": lab.witnesses[..3].iter().map(|w| keywitness_protocol::hexfmt::pk_to_hex(w.public_key())).collect::<Vec<_>>(),
        "quorum": 2, "pins": [],
        "required_witnesses": [keywitness_protocol::hexfmt::pk_to_hex(lab.witnesses[OWNER].public_key())],
    });
    let c: TrustConfig = serde_json::from_value(base).unwrap();
    assert!(ClientPolicy::from_config(&c).is_err());
}
