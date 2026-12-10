//! Domain-validated bootstrap and domain transfer (ADR-0009, R-BOOT-1/2).
//! Scenario ids B01..B10 are referenced from TEST_RESULTS.md.

use keywitness_client::{verify_evidence, AuthError, Bootstrap, ClientPolicy, SeenStore};
use keywitness_crypto::{Digest32, SigningKey, Suite};
use keywitness_identity::{build, TransitionError, TRANSFER_DELAY_SECS};
use keywitness_protocol::*;
use keywitness_tests::*;
use keywitness_transparency::LogError;
use keywitness_witness::{txt_value, StaticTxt, WitnessError};
use std::sync::Arc;
use std::sync::Mutex;

fn serving_lab() -> (Lab, SigningKey) {
    let mut lab = Lab::new(Suite::Ed25519, Suite::Ed25519);
    let k = lab.authorize_new_key(Suite::Ed25519, 7 * 86400);
    lab.checkpoint_all();
    (lab, k)
}

fn dv_policy(lab: &Lab) -> ClientPolicy {
    let mut p = lab.policy(600);
    p.pins.clear();
    p.bootstrap = Bootstrap::DomainValidated;
    p
}

fn verify(p: &ClientPolicy, st: &Mutex<SeenStore>, k: &SigningKey, bundle: &[u8], now: u64) -> Result<&'static str, AuthError> {
    verify_evidence(p, st, DOMAIN, &k.spki_der().unwrap(), bundle, now).map(|v| v.trust_basis)
}

/// A new owner of DOMAIN: fresh controllers + superseding genesis + one op key.
struct NewOwner {
    ctrl: Vec<SigningKey>,
    id: Digest32,
}

fn superseding_genesis(lab: &mut Lab) -> Result<NewOwner, LogError> {
    let ctrl = keys(Suite::Ed25519, 3);
    let mut g = build::genesis_event_superseding(
        DOMAIN,
        ctrl.iter().map(|k| k.public_key().clone()).collect(),
        2,
        [7; 32],
        IdentityPolicy::default(),
        lab.now,
        lab.id,
    );
    for c in &ctrl {
        g.approve(c).unwrap();
    }
    let id = g.event.hash();
    // The new owner (or a hijacker) controls DNS and obtains the witnesses' attestations.
    lab.dns.set(DOMAIN, vec![txt_value(&id)]);
    lab.attest(&mut g);
    lab.log.append(g)?;
    Ok(NewOwner { ctrl, id })
}

fn owner_event(lab: &mut Lab, o: &NewOwner, body: EventBody) -> Result<u64, LogError> {
    let mut se = build::event(&lab.log.records[&o.id], lab.now, body);
    se.approve(&o.ctrl[0]).unwrap();
    se.approve(&o.ctrl[1]).unwrap();
    if matches!(se.event.body, EventBody::BindFinalize) {
        lab.attest(&mut se);
    }
    lab.log.append(se)
}

fn owner_key(lab: &mut Lab, o: &NewOwner) -> SigningKey {
    let k = SigningKey::generate(Suite::Ed25519).unwrap();
    let body = EventBody::AuthorizeKey {
        key: OperationalKey { spki_der: k.spki_der().unwrap(), not_before: lab.now, not_after: lab.now + 7 * 86400 },
    };
    owner_event(lab, o, body).unwrap();
    k
}

/// Runs a full transfer to a new owner who controls DNS; returns (owner, op key).
fn transfer(lab: &mut Lab) -> (NewOwner, SigningKey) {
    let o = superseding_genesis(lab).unwrap();
    lab.dns.set(DOMAIN, vec![txt_value(&o.id)]);
    lab.checkpoint_all();
    lab.now += TRANSFER_DELAY_SECS;
    owner_event(lab, &o, EventBody::BindFinalize).unwrap();
    let k = owner_key(lab, &o);
    lab.checkpoint_all();
    (o, k)
}

#[test]
fn b01_domain_validated_first_contact_then_learned_pin() {
    let (lab, k) = serving_lab();
    let p = dv_policy(&lab);
    let st = Mutex::new(SeenStore::default());
    assert_eq!(verify(&p, &st, &k, &lab.bundle_bytes(), lab.now + 1), Ok("first-contact"));
    assert_eq!(verify(&p, &st, &k, &lab.bundle_bytes(), lab.now + 2), Ok("learned"));
    assert_eq!(st.lock().unwrap().learned[DOMAIN].identity_id, lab.id);
    // Over real TLS as well.
    let c = TestClient::new(dv_policy(&lab), lab.now + 1);
    let o = connect(server_cfg(&k, lab.bundle_bytes()), &c, DOMAIN).expect("DV first contact");
    assert_eq!(o.verified.trust_basis, "first-contact");
}

#[test]
fn b02_pinned_only_has_no_first_contact() {
    let (lab, k) = serving_lab();
    let mut p = dv_policy(&lab);
    p.bootstrap = Bootstrap::PinnedOnly;
    let st = Mutex::new(SeenStore::default());
    assert!(matches!(verify(&p, &st, &k, &lab.bundle_bytes(), lab.now + 1), Err(AuthError::UnknownIdentity(_))));
}

#[test]
fn b03_genesis_without_dns_proof_is_not_witnessed() {
    let (mut lab, _) = serving_lab();
    let ctrl = keys(Suite::Ed25519, 3);
    let mut g = build::genesis_event(
        "nodns.keywitness.test",
        ctrl.iter().map(|k| k.public_key().clone()).collect(),
        2,
        [1; 32],
        IdentityPolicy::default(),
        lab.now,
    );
    for c in &ctrl {
        g.approve(c).unwrap();
    }
    lab.log.append(g).unwrap(); // a malicious log accepts it ...
    let (sc, errs) = lab.try_checkpoint(&[0, 1, 2, 3]);
    assert_eq!(errs.len(), 4, "every validating witness refuses");
    assert!(errs.iter().all(|(_, e)| matches!(e, WitnessError::DomainValidation(_))));
    assert!(sc.cosignatures.is_empty()); // ... so it can never be published.
}

#[test]
fn b04_dns_hijack_cannot_take_over_a_bound_domain() {
    let (mut lab, k) = serving_lab();
    // Plain genesis for a bound domain is refused outright.
    let ctrl = keys(Suite::Ed25519, 3);
    let mut g = build::genesis_event(DOMAIN, ctrl.iter().map(|k| k.public_key().clone()).collect(), 2, [1; 32], IdentityPolicy::default(), lab.now);
    for c in &ctrl {
        g.approve(c).unwrap();
    }
    assert_eq!(lab.log.append(g).unwrap_err(), LogError::DomainTaken);
    // A hijacker with DNS can only start a *delayed* transfer, which is publicly visible.
    let evil = superseding_genesis(&mut lab).unwrap();
    lab.dns.set(DOMAIN, vec![txt_value(&evil.id)]);
    let ek = owner_key(&mut lab, &evil);
    lab.checkpoint_all();
    let st = Mutex::new(SeenStore::default());
    let evil_bundle = lab.log.evidence(&evil.id, lab.sc.as_ref().unwrap()).unwrap().encode();
    for p in [lab.policy(600), dv_policy(&lab)] {
        assert!(matches!(verify(&p, &st, &ek, &evil_bundle, lab.now + 1), Err(AuthError::NotBound("transfer-pending"))));
    }
    // The legitimate owner keeps working throughout the delay.
    assert_eq!(verify(&lab.policy(600), &st, &k, &lab.bundle_bytes(), lab.now + 1), Ok("pinned"));
    // Owner restores DNS before the delay ends: the hijacker's finalize is never witnessed.
    lab.dns.set(DOMAIN, vec![txt_value(&lab.id)]);
    lab.now += TRANSFER_DELAY_SECS;
    let mut fin = build::event(&lab.log.records[&evil.id], lab.now, EventBody::BindFinalize);
    fin.approve(&evil.ctrl[0]).unwrap();
    fin.approve(&evil.ctrl[1]).unwrap();
    let refusals = lab.attest(&mut fin);
    assert_eq!(refusals.len(), 4, "no witness attests the hijacker's finalize");
    lab.log.append(fin).unwrap(); // a malicious log accepts it anyway ...
    let (_, errs) = lab.try_checkpoint(&[0, 1, 2, 3]);
    assert_eq!(errs.len(), 4);
    assert!(errs.iter().all(|(_, e)| matches!(e, WitnessError::DomainValidation(_))));
}

#[test]
fn b05_second_concurrent_transfer_refused() {
    let (mut lab, _) = serving_lab();
    superseding_genesis(&mut lab).unwrap();
    assert_eq!(superseding_genesis(&mut lab).err(), Some(LogError::TransferInProgress));
}

#[test]
fn b06_finalize_before_delay_refused() {
    let (mut lab, _) = serving_lab();
    let o = superseding_genesis(&mut lab).unwrap();
    lab.now += TRANSFER_DELAY_SECS - 1;
    let e = owner_event(&mut lab, &o, EventBody::BindFinalize).unwrap_err();
    assert_eq!(e, LogError::Transition(TransitionError::TransferNotDue));
}

#[test]
fn b07_completed_transfer_followed_and_old_identity_dead() {
    let (mut lab, old_k) = serving_lab();
    let p = lab.policy(600);
    let st = Mutex::new(SeenStore::default());
    assert_eq!(verify(&p, &st, &old_k, &lab.bundle_bytes(), lab.now + 1), Ok("pinned"));
    let old_id = lab.id;
    let (o, k) = transfer(&mut lab);
    let sc = lab.sc.clone().unwrap();
    let new_bundle = lab.log.evidence(&o.id, &sc).unwrap().encode();
    assert_eq!(verify(&p, &st, &k, &new_bundle, lab.now + 1), Ok("transfer"));
    assert_eq!(verify(&p, &st, &k, &new_bundle, lab.now + 2), Ok("learned"));
    // The previous identity is permanently superseded: its fresh evidence is rejected ...
    let old_bundle = lab.log.evidence(&old_id, &sc).unwrap().encode();
    assert!(matches!(verify(&p, &st, &old_k, &old_bundle, lab.now + 1), Err(AuthError::NotBound("superseded"))));
    // ... and it can no longer change state.
    let se = lab.event(EventBody::RevokeKey { spki_hash: [0; 32], reason: 0 }, &lab.quorum_signers());
    assert_eq!(lab.log.append(se).err(), Some(LogError::Transition(TransitionError::Superseded)));
}

#[test]
fn b08_transfers_can_be_refused_by_policy() {
    let (mut lab, _) = serving_lab();
    let mut p = lab.policy(600);
    p.accept_transfers = false;
    let (o, k) = transfer(&mut lab);
    let b = lab.log.evidence(&o.id, lab.sc.as_ref().unwrap()).unwrap().encode();
    let st = Mutex::new(SeenStore::default());
    assert!(matches!(verify(&p, &st, &k, &b, lab.now + 1), Err(AuthError::IdentityMismatch)));
}

#[test]
fn b09_previous_owner_cannot_roll_a_learned_client_back() {
    // The old owner kept a still-fresh checkpoint from just before finalize.
    let (mut lab, old_k) = serving_lab();
    let o = superseding_genesis(&mut lab).unwrap();
    lab.dns.set(DOMAIN, vec![txt_value(&o.id)]);
    lab.checkpoint_all();
    lab.now += TRANSFER_DELAY_SECS;
    lab.checkpoint_all();
    let stale_old = lab.bundle_bytes(); // old identity, still Bound in this checkpoint
    lab.now += 1;
    owner_event(&mut lab, &o, EventBody::BindFinalize).unwrap();
    let k = owner_key(&mut lab, &o);
    lab.checkpoint_all();
    let new_b = lab.log.evidence(&o.id, lab.sc.as_ref().unwrap()).unwrap().encode();
    let p = lab.policy(600);
    let st = Mutex::new(SeenStore::default());
    assert_eq!(verify(&p, &st, &k, &new_b, lab.now + 1), Ok("transfer"));
    assert!(matches!(verify(&p, &st, &old_k, &stale_old, lab.now + 2), Err(AuthError::DomainRollback)));
}

#[test]
fn b10_learned_pins_persist() {
    let (lab, k) = serving_lab();
    let path = std::env::temp_dir().join(format!("keywitness-b10-{}.json", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let p = dv_policy(&lab);
    {
        let st = Mutex::new(SeenStore::open(Some(path.to_string_lossy().into())));
        assert_eq!(verify(&p, &st, &k, &lab.bundle_bytes(), lab.now + 1), Ok("first-contact"));
    }
    let st = Mutex::new(SeenStore::open(Some(path.to_string_lossy().into())));
    assert_eq!(verify(&p, &st, &k, &lab.bundle_bytes(), lab.now + 2), Ok("learned"));
    let _ = std::fs::remove_file(&path);
}

fn new_genesis(lab: &Lab, domain: &str) -> SignedEvent {
    let ctrl = keys(Suite::Ed25519, 3);
    let mut g = build::genesis_event(domain, ctrl.iter().map(|k| k.public_key().clone()).collect(), 2, [1; 32], IdentityPolicy::default(), lab.now);
    for c in &ctrl {
        g.approve(c).unwrap();
    }
    g
}

#[test]
fn b11_split_view_dns_does_not_stall_the_log() {
    // One witness sees different DNS (split horizon / its resolver is attacked).
    let (mut lab, _) = serving_lab();
    lab.wit[3].validator = Arc::new(StaticTxt::default());
    let mut g = new_genesis(&lab, "split.keywitness.test");
    lab.dns.set("split.keywitness.test", vec![txt_value(&g.event.hash())]);
    let refusals = lab.attest(&mut g);
    assert_eq!(refusals.len(), 1);
    assert_eq!(g.dcv.len(), 3);
    lab.log.append(g).unwrap();
    // Sequencing is deterministic: even the dissenting witness cosigns (quorum attested).
    let sc = lab.checkpoint_all();
    assert_eq!(sc.cosignatures.len(), 4);
}

#[test]
fn b12_attestations_cannot_be_forged_replayed_or_short() {
    let (mut lab, _) = serving_lab();
    let mut a = new_genesis(&lab, "a.keywitness.test");
    lab.dns.set("a.keywitness.test", vec![txt_value(&a.event.hash())]);
    assert!(lab.attest(&mut a).is_empty());
    // (1) Below quorum: only 2 of 4 attestations.
    let mut short = a.clone();
    short.dcv.truncate(2);
    lab.log.append(short).unwrap();
    let (_, errs) = lab.try_checkpoint(&[0, 1, 2, 3]);
    assert!(errs.len() == 4 && errs.iter().all(|(_, e)| matches!(e, WitnessError::DomainValidation(_))));
    // (2) Replay: a's attestations moved onto a genesis for another identity/domain.
    let (mut lab, _) = serving_lab();
    let mut b = new_genesis(&lab, "b.keywitness.test");
    b.dcv = a.dcv.clone();
    lab.log.append(b).unwrap();
    let (_, errs) = lab.try_checkpoint(&[0, 1, 2, 3]);
    assert!(errs.len() == 4 && errs.iter().all(|(_, e)| matches!(e, WitnessError::DomainValidation(_))));
    // (3) A tampered attestation from a known witness poisons the entry (strictness).
    let (mut lab, _) = serving_lab();
    let mut c = new_genesis(&lab, "c.keywitness.test");
    lab.dns.set("c.keywitness.test", vec![txt_value(&c.event.hash())]);
    assert!(lab.attest(&mut c).is_empty());
    c.dcv[0].timestamp += 1;
    lab.log.append(c).unwrap();
    let (_, errs) = lab.try_checkpoint(&[0, 1, 2, 3]);
    assert_eq!(errs.len(), 4);
    // (4) Encoding is canonical: duplicate attestations do not decode.
    let mut d = a.clone();
    d.dcv.push(d.dcv[0].clone());
    assert!(SignedEvent::decode_exact(&d.encode()).is_err());
}
