//! Outside monitoring (keywitness-monitor, `audit_log`): anyone holding only the browsers' trust
//! file can detect a log or witness quorum that misbehaves. Scenario ids M01..M08 are referenced
//! from TEST_RESULTS.md.

use keywitness_crypto::{Digest32, SigningKey, Suite};
use keywitness_identity::build;
use keywitness_protocol::*;
use keywitness_tests::*;
use keywitness_transparency::{audit_log as audit, cosign, sign_checkpoint, LogState, SeenCheckpoint, WitnessPolicy};

fn lab() -> Lab {
    let mut lab = Lab::new(Suite::Ed25519, Suite::Ed25519);
    lab.now += 60;
    lab.authorize_new_key(Suite::Ed25519, 86400);
    lab.checkpoint_all();
    lab
}

fn policy(lab: &Lab) -> WitnessPolicy {
    lab.policy(3600).witness
}

/// What a dishonest log plus a colluding witness quorum can publish for `log`.
fn collude(lab: &Lab, log: &LogState) -> SignedCheckpoint {
    let cp = log.checkpoint(lab.now);
    SignedCheckpoint {
        log_signature: sign_checkpoint(&lab.log_key, &cp),
        cosignatures: lab.witnesses.iter().map(|w| cosign(w, &cp, lab.now)).collect(),
        checkpoint: cp,
        external: vec![],
    }
}

/// Summary of a passing audit: (size, cosignatures, identities). LogState has no Debug.
fn audit_log(p: &WitnessPolicy, sc: &SignedCheckpoint, e: &[SignedEvent], s: Option<SeenCheckpoint>) -> Result<(u64, u8, Vec<Digest32>), String> {
    audit(p, sc, e, s).map(|(log, n)| (log.size(), n, log.records.keys().copied().collect()))
}

fn seen(lab: &Lab) -> SeenCheckpoint {
    SeenCheckpoint { size: lab.log.size(), log_root: lab.log.log_root() }
}

#[test]
fn m01_honest_log_passes() {
    let lab = lab();
    let (size, cosigs, ids) = audit_log(&policy(&lab), lab.sc.as_ref().unwrap(), &lab.log.entries, None).unwrap();
    assert_eq!((size, cosigs), (2, 4));
    assert!(ids.contains(&lab.id));
    // ... and again with the previous checkpoint remembered.
    audit_log(&policy(&lab), lab.sc.as_ref().unwrap(), &lab.log.entries, Some(seen(&lab))).unwrap();
}

#[test]
fn m02_checkpoint_without_witness_quorum() {
    let mut lab = lab();
    let (sc, _) = lab.try_checkpoint(&[0, 1]);
    let e = audit_log(&policy(&lab), &sc, &lab.log.entries, None).unwrap_err();
    assert!(e.contains("does not verify"), "{e}");
}

#[test]
fn m03_log_withholds_entries() {
    let lab = lab();
    let e = audit_log(&policy(&lab), lab.sc.as_ref().unwrap(), &lab.log.entries[..1], None).unwrap_err();
    assert!(e.contains("serves 1 entries"), "{e}");
}

#[test]
fn m04_tampered_entry() {
    let lab = lab();
    let mut entries = lab.log.entries.clone();
    entries[1].event.timestamp += 1; // controller signatures no longer match
    let e = audit_log(&policy(&lab), lab.sc.as_ref().unwrap(), &entries, None).unwrap_err();
    assert!(e.contains("entry 1"), "{e}");
}

#[test]
fn m05_forked_history_detected_even_with_colluding_witnesses() {
    let lab = lab();
    let before = seen(&lab);
    // The log rewrites entry 1 (a different key) and a full witness quorum cosigns it.
    let mut fork = LogState::new(ORIGIN);
    fork.append(lab.log.entries[0].clone()).unwrap();
    let k = SigningKey::generate(Suite::Ed25519).unwrap();
    let rec = fork.records[&lab.id].clone();
    let mut se = build::event(
        &rec,
        lab.now,
        EventBody::AuthorizeKey {
            key: OperationalKey { spki_der: k.spki_der().unwrap(), not_before: lab.now, not_after: lab.now + 86400 },
        },
    );
    for c in lab.ctrl.iter().take(2) {
        se.approve(c).unwrap();
    }
    fork.append(se).unwrap();
    let sc = collude(&lab, &fork);
    // Without memory, a fork is internally consistent ...
    audit_log(&policy(&lab), &sc, &fork.entries, None).unwrap();
    // ... but a monitor that saw the honest log catches it.
    let e = audit_log(&policy(&lab), &sc, &fork.entries, Some(before)).unwrap_err();
    assert!(e.contains("history rewritten"), "{e}");
}

#[test]
fn m06_log_shrinks() {
    let lab = lab();
    let mut big = seen(&lab);
    big.size += 1;
    let e = audit_log(&policy(&lab), lab.sc.as_ref().unwrap(), &lab.log.entries, Some(big)).unwrap_err();
    assert!(e.contains("shrank"), "{e}");
}

#[test]
fn m07_identity_without_domain_proof_caught_even_with_colluding_witnesses() {
    let lab = lab();
    // A quorum colludes to register victim.test without the domain-control attestations.
    let mut log = lab.log.clone();
    let ctrl = keys(Suite::Ed25519, 2);
    let mut g = build::genesis_event(
        "victim.test",
        ctrl.iter().map(|k| k.public_key().clone()).collect(),
        2,
        lab.rec_policy.commitment(),
        IdentityPolicy::default(),
        lab.now,
    );
    for k in &ctrl {
        g.approve(k).unwrap();
    }
    log.append(g).unwrap();
    let sc = collude(&lab, &log);
    let e = audit_log(&policy(&lab), &sc, &log.entries, None).unwrap_err();
    assert!(e.contains("domain control not proven"), "{e}");
}

#[test]
fn m08_entries_newer_than_checkpoint_are_ignored() {
    let mut lab = lab();
    let sc = lab.sc.clone().unwrap();
    lab.now += 10;
    lab.authorize_new_key(Suite::Ed25519, 86400); // appended, not yet checkpointed
    let (size, _, _) = audit_log(&policy(&lab), &sc, &lab.log.entries, None).unwrap();
    assert_eq!(size, 2);
}
