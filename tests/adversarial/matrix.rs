//! Adversarial test matrix (mission section 11). Test names carry the scenario
//! id used in TEST_RESULTS.md and docs/threat-model/THREAT_MODEL.md.

use keywitness_crypto::{SigningKey, Suite};
use keywitness_identity::TransitionError;
use keywitness_protocol::*;
use keywitness_tests::*;
use keywitness_transparency::{sign_checkpoint, verify_signed_checkpoint, LogError, LogState};
use keywitness_witness::{detect_equivocation, Fault, Witness, WitnessError};
use std::sync::Arc;

fn lab() -> Lab {
    Lab::new(Suite::HybridEd25519MlDsa65, Suite::Ed25519)
}

fn serving_lab() -> (Lab, SigningKey) {
    let mut lab = lab();
    let k = lab.authorize_new_key(Suite::Ed25519, 86400);
    lab.checkpoint_all();
    (lab, k)
}

fn client(lab: &Lab) -> TestClient {
    TestClient::new(lab.policy(600), lab.now + 1)
}

fn rejects(r: Result<Outcome, String>, what: &str) {
    match r {
        Ok(o) => panic!("expected rejection containing {what:?}, but connection was accepted: {o:?}"),
        Err(e) => assert!(e.contains(what), "expected {what:?}, got {e}"),
    }
}

#[test]
fn s01_valid_identity_and_key_accepted() {
    let (lab, k) = serving_lab();
    assert!(connect(server_cfg(&k, lab.bundle_bytes()), &client(&lab), DOMAIN).is_ok());
}

#[test]
fn s02_unknown_identity_rejected() {
    // (a) a domain with no pinned identity: no silent TOFU, rejected.
    let (lab, k) = serving_lab();
    rejects(connect(server_cfg(&k, lab.bundle_bytes()), &client(&lab), "other.keywitness.test"), "UnknownIdentity");
    // (b) a different identity (attacker's own, perfectly valid, in the same log) for another domain.
    let mut lab = lab;
    let ctrl = keys(Suite::Ed25519, 3);
    let mut g = keywitness_identity::build::genesis_event(
        "evil.keywitness.test",
        ctrl.iter().map(|k| k.public_key().clone()).collect(),
        2,
        [1; 32],
        IdentityPolicy::default(),
        lab.now,
    );
    for c in &ctrl {
        g.approve(c).unwrap();
    }
    let evil_id = g.event.hash();
    // The attacker legitimately controls DNS for their own domain.
    lab.dns.set("evil.keywitness.test", vec![keywitness_witness::txt_value(&evil_id)]);
    assert!(lab.attest(&mut g).is_empty());
    lab.log.append(g).unwrap();
    let rec = lab.log.records[&evil_id].clone();
    let ek = SigningKey::generate(Suite::Ed25519).unwrap();
    let mut se = keywitness_identity::build::event(
        &rec,
        lab.now,
        EventBody::AuthorizeKey { key: OperationalKey { spki_der: ek.spki_der().unwrap(), not_before: lab.now, not_after: lab.now + 3600 } },
    );
    se.approve(&ctrl[0]).unwrap();
    se.approve(&ctrl[1]).unwrap();
    lab.log.append(se).unwrap();
    let sc = lab.checkpoint_all();
    let evil_bundle = lab.log.evidence(&evil_id, &sc).unwrap().encode();
    rejects(connect(server_cfg(&ek, evil_bundle), &client(&lab), DOMAIN), "DomainMismatch");
    // (c) the attacker cannot register a second identity for the victim's domain.
    let mut g2 = keywitness_identity::build::genesis_event(
        DOMAIN,
        ctrl.iter().map(|k| k.public_key().clone()).collect(),
        2,
        [1; 32],
        IdentityPolicy::default(),
        lab.now,
    );
    for c in &ctrl {
        g2.approve(c).unwrap();
    }
    assert_eq!(lab.log.append(g2), Err(LogError::DomainTaken));
}

#[test]
fn s03_unauthorised_server_key_rejected() {
    let (lab, _k) = serving_lab();
    let attacker = SigningKey::generate(Suite::Ed25519).unwrap();
    rejects(connect(server_cfg(&attacker, lab.bundle_bytes()), &client(&lab), DOMAIN), "UnauthorisedKey");
    let attacker_pq = SigningKey::generate(Suite::MlDsa65).unwrap();
    rejects(connect(server_cfg(&attacker_pq, lab.bundle_bytes()), &client(&lab), DOMAIN), "UnauthorisedKey");
}

#[test]
fn s04_stolen_single_controller_cannot_change_identity() {
    let (mut lab, _k) = serving_lab();
    let attacker = SigningKey::generate(Suite::Ed25519).unwrap();
    let body = EventBody::AuthorizeKey {
        key: OperationalKey { spki_der: attacker.spki_der().unwrap(), not_before: lab.now, not_after: lab.now + 3600 },
    };
    let stolen = SigningKey::from_secret_bytes(&lab.ctrl[0].to_secret_bytes()).unwrap();
    let r = lab.submit(body, &[&stolen]);
    assert!(matches!(r, Err(LogError::Transition(TransitionError::InsufficientApprovals { .. }))), "{r:?}");
    // Even a compromised log operator cannot get it cosigned by honest witnesses:
    let mut forged = lab.log.clone();
    let mut se = keywitness_identity::build::event(&lab.record(), lab.now, EventBody::RevokeKey { spki_hash: [0; 32], reason: 0 });
    se.approve(&stolen).unwrap();
    // bypass validation by pushing the raw entry into a tampered copy of the log
    forged.leaf_hashes.push(keywitness_transparency::merkle::leaf_hash(&se.encode()));
    forged.entries.push(se.clone());
    let cp = forged.checkpoint(lab.now);
    let sig = sign_checkpoint(&lab.log_key, &cp);
    let w = &mut lab.wit[0];
    let from = w.size();
    let r = w.add_checkpoint(from, &forged.entries[from as usize..], &cp, &sig, lab.now);
    assert!(matches!(r, Err(WitnessError::InvalidEntry { .. })), "{r:?}");
}

#[test]
fn s05_insufficient_witness_approvals_rejected() {
    let mut lab = lab();
    let k = lab.authorize_new_key(Suite::Ed25519, 86400);
    lab.checkpoint_with(&[0, 1]);
    rejects(connect(server_cfg(&k, lab.bundle_bytes()), &client(&lab), DOMAIN), "Quorum");
    // forged cosignatures from non-policy keys do not help
    let mut b = lab.bundle();
    for _ in 0..3 {
        let rogue = SigningKey::generate(Suite::Ed25519).unwrap();
        b.checkpoint.cosignatures.push(keywitness_transparency::cosign(&rogue, &b.checkpoint.checkpoint, lab.now));
    }
    rejects(connect(server_cfg(&k, b.encode()), &client(&lab), DOMAIN), "Quorum");
}

#[test]
fn s06_authorised_rotation_accepted() {
    let (mut lab, k1) = serving_lab();
    let c = client(&lab);
    let a = connect(server_cfg(&k1, lab.bundle_bytes()), &c, DOMAIN).unwrap();
    lab.now += 60;
    c.set_time(lab.now);
    let k2 = lab.authorize_new_key(Suite::MlDsa65, 86400);
    lab.checkpoint_all();
    // both keys valid during overlap
    let b = connect(server_cfg(&k2, lab.bundle_bytes()), &c, DOMAIN).unwrap();
    assert!(connect(server_cfg(&k1, lab.bundle_bytes()), &c, DOMAIN).is_ok());
    assert_eq!(a.verified.identity_id, b.verified.identity_id);
}

#[test]
fn s07_revoked_key_rejected_with_fresh_evidence() {
    let (mut lab, k1) = serving_lab();
    lab.now += 30;
    lab.revoke(&k1);
    lab.checkpoint_all();
    rejects(connect(server_cfg(&k1, lab.bundle_bytes()), &client(&lab), DOMAIN), "UnauthorisedKey");
}

#[test]
fn s08_replay_of_historical_state_rejected() {
    let (mut lab, k1) = serving_lab();
    let old = lab.bundle_bytes();
    let c = client(&lab);
    lab.now += 120;
    c.set_time(lab.now);
    let k2 = lab.authorize_new_key(Suite::Ed25519, 86400);
    lab.revoke(&k1);
    lab.checkpoint_all();
    connect(server_cfg(&k2, lab.bundle_bytes()), &c, DOMAIN).unwrap();
    rejects(connect(server_cfg(&k1, old.clone()), &c, DOMAIN), "Rollback");
    // a client without history rejects it once outside the freshness window
    let late = TestClient::new(lab.policy(600), lab.now + 600);
    rejects(connect(server_cfg(&k1, old), &late, DOMAIN), "StaleCheckpoint");
}

/// Split view by a malicious log operator. With n=4, q=3: f=1 compromised witness
/// cannot produce two conflicting quorum checkpoints; f=2 can (documented bound),
/// and gossiping both checkpoints yields transferable proof against the culprits.
#[test]
fn s09_conflicting_histories() {
    let base = lab();
    // The attacker also holds a controller quorum (worst case) and wants victims to see
    // an attacker key while the owner's monitor sees a clean log.
    let attacker = SigningKey::generate(Suite::Ed25519).unwrap();
    let mut view_a = base.log.clone();
    let mut view_b = base.log.clone();
    let rec = base.record();
    let mut ev_a = keywitness_identity::build::event(&rec, base.now, EventBody::UpdatePolicy { policy: IdentityPolicy::default() });
    let mut ev_b = keywitness_identity::build::event(
        &rec,
        base.now,
        EventBody::AuthorizeKey { key: OperationalKey { spki_der: attacker.spki_der().unwrap(), not_before: base.now, not_after: base.now + 3600 } },
    );
    for k in base.ctrl.iter().take(2) {
        ev_a.approve(k).unwrap();
        ev_b.approve(k).unwrap();
    }
    view_a.append(ev_a).unwrap();
    view_b.append(ev_b).unwrap();
    let run = |faulty: &[usize]| -> (u8, u8, SignedCheckpoint, SignedCheckpoint) {
        let mut wit: Vec<Witness> = base
            .witnesses
            .iter()
            .map(|w| {
                let mut x = Witness::new(SigningKey::from_secret_bytes(&w.to_secret_bytes()).unwrap(), base.log_key.public_key().clone(), ORIGIN);
                x.replica = base.log.clone();
                x
            })
            .collect();
        for &f in faulty {
            wit[f].fault = Fault::SignAnything;
        }
        let mk = |v: &LogState| {
            let cp = v.checkpoint(base.now);
            SignedCheckpoint { log_signature: sign_checkpoint(&base.log_key, &cp), checkpoint: cp, cosignatures: vec![], external: vec![] }
        };
        let (mut a, mut b) = (mk(&view_a), mk(&view_b));
        let from = base.log.size() as usize;
        // Partition: honest w0 sees view A first, honest w2 sees view B first; everyone is then
        // asked to sign both views.
        for (i, w) in wit.iter_mut().enumerate() {
            let order: [(&LogState, bool); 2] = if i < 2 { [(&view_a, true), (&view_b, false)] } else { [(&view_b, false), (&view_a, true)] };
            for (v, is_a) in order {
                let sc = if is_a { &mut a } else { &mut b };
                let from = if w.fault == Fault::None { w.size() as usize } else { from };
                if let Ok(c) = w.add_checkpoint(from as u64, &v.entries[from.min(v.entries.len())..], &sc.checkpoint, &sc.log_signature, base.now) {
                    sc.cosignatures.push(c);
                }
            }
        }
        let p = base.policy(600).witness;
        let qa = verify_signed_checkpoint(&a, &p).map(|n| n).unwrap_or(0);
        let qb = verify_signed_checkpoint(&b, &p).map(|n| n).unwrap_or(0);
        (qa, qb, a, b)
    };
    // f = 0 and f = 1: at most one view reaches quorum.
    for faulty in [&[][..], &[1][..], &[3][..]] {
        let (qa, qb, _, _) = run(faulty);
        assert!(!(qa >= 3 && qb >= 3), "split view with faulty={faulty:?}: {qa} / {qb}");
    }
    // f = 2 (exceeds the assumption): a split view is possible — but detectable.
    let (qa, qb, a, b) = run(&[1, 3]);
    assert!(qa >= 3 && qb >= 3, "expected split with f=2, got {qa}/{qb}");
    let guilty = detect_equivocation(&a, &b, &base.witnesses.iter().map(|w| w.public_key().clone()).collect::<Vec<_>>());
    let mut expect = vec![base.witnesses[1].key_id(), base.witnesses[3].key_id()];
    expect.sort();
    let mut g = guilty.clone();
    g.sort();
    assert_eq!(g, expect, "equivocation proof must identify exactly the faulty witnesses");
}

/// Builds a "compromised Web PKI CA" that issues a perfectly valid X.509 cert for DOMAIN.
fn rogue_ca_server() -> (Arc<rustls::ServerConfig>, rustls::RootCertStore) {
    use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let issuer = Issuer::new(ca_params, ca_key);
    let leaf_key = KeyPair::generate().unwrap();
    let leaf = CertificateParams::new(vec![DOMAIN.to_string()]).unwrap().signed_by(&leaf_key, &issuer).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(ca_cert.der().clone()).unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![leaf.der().clone()],
            rustls::pki_types::PrivateKeyDer::Pkcs8(leaf_key.serialize_der().into()),
        )
        .unwrap();
    (Arc::new(cfg), roots)
}

#[test]
fn s10_s11_dns_hijack_with_compromised_ca_certificate_rejected() {
    let (lab, _k) = serving_lab();
    let (rogue, roots) = rogue_ca_server();
    // Sanity: a conventional Web PKI client that trusts the compromised CA is fooled.
    {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let legacy = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let r2 = rogue.clone();
        let t = std::thread::spawn(move || {
            let (s, _) = l.accept().unwrap();
            let mut c = rustls::ServerConnection::new(r2).unwrap();
            let mut s = s;
            while c.is_handshaking() {
                if c.complete_io(&mut s).is_err() {
                    break;
                }
            }
        });
        let mut c = rustls::ClientConnection::new(Arc::new(legacy), DOMAIN.try_into().unwrap()).unwrap();
        let mut s = std::net::TcpStream::connect(addr).unwrap();
        let mut ok = true;
        while c.is_handshaking() {
            if c.complete_io(&mut s).is_err() {
                ok = false;
                break;
            }
        }
        t.join().unwrap();
        assert!(ok, "legacy client should accept the rogue CA certificate (that is the attack)");
    }
    // The KeyWitness client for a committed domain never accepts X.509 authentication.
    let e = connect(rogue, &client(&lab), DOMAIN).unwrap_err();
    assert!(!e.is_empty());
    eprintln!("S10/S11 KeyWitness client rejected rogue-CA server: {e}");
}

#[test]
fn s12_protocol_downgrade_rejected() {
    let (lab, k) = serving_lab();
    // (a) TLS 1.2-only server
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let resolver = keywitness_server::KeyWitnessResolver::new();
    resolver.set(keywitness_server::certified_key(&k, lab.bundle_bytes()).unwrap());
    let tls12 = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS12])
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(resolver);
    let e = connect(Arc::new(tls12), &client(&lab), DOMAIN).unwrap_err();
    eprintln!("S12a TLS1.2 downgrade rejected: {e}");
    // (b) server that ignores the raw-public-key negotiation (offers X.509 only)
    let (rogue, _) = rogue_ca_server();
    assert!(connect(rogue, &client(&lab), DOMAIN).is_err());
    // (c) authorised key but evidence stripped
    let mut ck = (*keywitness_server::certified_key(&k, vec![]).unwrap()).clone();
    ck.ocsp = None;
    rejects(connect(server_cfg_ck(Arc::new(ck)), &client(&lab), DOMAIN), "NoEvidence");
}

#[test]
fn s13_single_witness_outage_service_continues() {
    let mut lab = lab();
    lab.wit[2].fault = Fault::Offline;
    let k = lab.authorize_new_key(Suite::Ed25519, 86400);
    let (_, errs) = lab.try_checkpoint(&[0, 1, 2, 3]);
    assert_eq!(errs.len(), 1);
    let out = connect(server_cfg(&k, lab.bundle_bytes()), &client(&lab), DOMAIN).unwrap();
    assert_eq!(out.verified.cosignatures, 3);
    // The recovered witness catches up from its own size on the next checkpoint.
    lab.wit[2].fault = Fault::None;
    lab.now += 10;
    lab.checkpoint_all();
}

#[test]
fn s14_quorum_loss_fails_safe() {
    let (mut lab, k) = serving_lab();
    let good = lab.bundle_bytes();
    lab.wit[1].fault = Fault::Offline;
    lab.wit[2].fault = Fault::Offline;
    lab.now += 300;
    let (sc, errs) = lab.try_checkpoint(&[0, 1, 2, 3]);
    assert_eq!(errs.len(), 2);
    assert_eq!(sc.cosignatures.len(), 2);
    // Within the freshness window, the last quorum evidence still authenticates (availability).
    let c = TestClient::new(lab.policy(600), lab.now);
    assert!(connect(server_cfg(&k, good.clone()), &c, DOMAIN).is_ok());
    // New sub-quorum evidence is useless; after the window, connections fail closed.
    rejects(connect(server_cfg(&k, lab.bundle_bytes()), &c, DOMAIN), "Quorum");
    c.set_time(lab.now + 400);
    rejects(connect(server_cfg(&k, good), &c, DOMAIN), "StaleCheckpoint");
}

#[test]
fn s15_network_partition_no_conflicting_acceptance() {
    // Covered structurally by s09 (two partitions each lacking quorum); here: a partition
    // of the log from 2 witnesses means no new state is accepted anywhere.
    let mut lab = lab();
    for i in [0, 1] {
        lab.wit[i].fault = Fault::Offline;
    }
    let _k = lab.authorize_new_key(Suite::Ed25519, 86400);
    let (sc, _) = lab.try_checkpoint(&[0, 1, 2, 3]);
    assert!(verify_signed_checkpoint(&sc, &lab.policy(600).witness).is_err());
    // healing: witnesses catch up and quorum resumes
    for i in [0, 1] {
        lab.wit[i].fault = Fault::None;
    }
    lab.now += 5;
    let sc = lab.checkpoint_all();
    assert_eq!(verify_signed_checkpoint(&sc, &lab.policy(600).witness), Ok(4));
}

#[test]
fn s16_recovery_after_compromise_succeeds_and_s17_malicious_recovery_rejected() {
    let (mut lab, stolen_op) = serving_lab();
    let c = client(&lab);
    // Attacker stole controllers 0 and 1 (quorum) — modelled by them being "theirs".
    // Owner uses offline recovery keys.
    let new_ctrl = keys(Suite::HybridEd25519MlDsa65, 3);
    let new_rec = keys(Suite::HybridEd25519MlDsa65, 3);
    let body = EventBody::RecoveryInitiate {
        reveal: lab.rec_policy.clone(),
        new_controllers: new_ctrl.iter().map(|k| k.public_key().clone()).collect(),
        new_threshold: 2,
        new_recovery_commitment: recovery_policy(&new_rec, 3 * 86400).commitment(),
    };
    // S17: one recovery key is insufficient
    let (r0, r1) = (lab.rec_keys[0].clone_key(), lab.rec_keys[1].clone_key());
    let mut s: Vec<&SigningKey> = vec![&r0];
    s.extend(new_ctrl.iter());
    assert!(lab.submit(body.clone(), &s).is_err());
    let mut s: Vec<&SigningKey> = vec![&r0, &r1];
    s.extend(new_ctrl.iter());
    lab.now += 10;
    lab.submit(body, &s).unwrap();
    // incoming controllers revoke the stolen op key immediately
    lab.submit(
        EventBody::RevokeKey { spki_hash: keywitness_crypto::sha256(&stolen_op.spki_der().unwrap()), reason: 2 },
        &[&new_ctrl[0], &new_ctrl[1]],
    )
    .unwrap();
    lab.checkpoint_all();
    c.set_time(lab.now);
    rejects(connect(server_cfg(&stolen_op, lab.bundle_bytes()), &c, DOMAIN), "UnauthorisedKey");
    // the attacker's controllers cannot authorise new keys during the pending recovery
    let ak = SigningKey::generate(Suite::Ed25519).unwrap();
    let r = lab.submit(
        EventBody::AuthorizeKey { key: OperationalKey { spki_der: ak.spki_der().unwrap(), not_before: lab.now, not_after: lab.now + 3600 } },
        &[&lab.ctrl[0].clone_key(), &lab.ctrl[1].clone_key()],
    );
    assert!(matches!(r, Err(LogError::Transition(TransitionError::WrongStatus(_)))), "{r:?}");
    // finalize after the delay; the identity (pin) is unchanged
    lab.now += 3 * 86400;
    for w in lab.wit.iter_mut() {
        w.max_event_age = u64::MAX / 4;
    }
    lab.submit(EventBody::RecoveryFinalize, &[&new_ctrl[1], &new_ctrl[2]]).unwrap();
    lab.ctrl = new_ctrl;
    let k = lab.authorize_new_key(Suite::MlDsa65, 86400);
    lab.checkpoint_all();
    let c2 = TestClient::new(lab.policy(600), lab.now + 1);
    let out = connect(server_cfg(&k, lab.bundle_bytes()), &c2, DOMAIN).unwrap();
    assert_eq!(out.verified.identity_id, lab.id);
}

trait CloneKey {
    fn clone_key(&self) -> SigningKey;
}
impl CloneKey for SigningKey {
    fn clone_key(&self) -> SigningKey {
        SigningKey::from_secret_bytes(&self.to_secret_bytes()).unwrap()
    }
}

#[test]
fn s18_algorithm_migration_preserves_identity() {
    // Start fully classical (controllers, op keys, witnesses), migrate to PQ.
    let mut lab = Lab::new(Suite::Ed25519, Suite::Ed25519);
    let k1 = lab.authorize_new_key(Suite::Ed25519, 86400);
    lab.checkpoint_all();
    let c = client(&lab);
    connect(server_cfg(&k1, lab.bundle_bytes()), &c, DOMAIN).unwrap();
    let pq = keys(Suite::HybridEd25519MlDsa65, 3);
    let mut s: Vec<&SigningKey> = vec![&lab.ctrl[0], &lab.ctrl[2]];
    s.extend(pq.iter());
    let s: Vec<SigningKey> = s.into_iter().map(|k| k.clone_key()).collect();
    let sr: Vec<&SigningKey> = s.iter().collect();
    lab.submit(EventBody::RotateControllers { controllers: pq.iter().map(|k| k.public_key().clone()).collect(), threshold: 2 }, &sr)
        .unwrap();
    lab.ctrl = pq;
    let q = [lab.ctrl[0].clone_key(), lab.ctrl[1].clone_key()];
    lab.submit(
        EventBody::UpdatePolicy { policy: IdentityPolicy { allowed_op_suites: vec![Suite::MlDsa65.code()], ..Default::default() } },
        &[&q[0], &q[1]],
    )
    .unwrap();
    let k2 = lab.authorize_new_key(Suite::MlDsa65, 86400);
    lab.revoke(&k1);
    lab.checkpoint_all();
    let out = connect(server_cfg(&k2, lab.bundle_bytes()), &c, DOMAIN).unwrap();
    assert_eq!(out.verified.identity_id, lab.id);
    assert_eq!(out.verified.key_suite, OpKeyKind::MLDSA65);
    rejects(connect(server_cfg(&k1, lab.bundle_bytes()), &c, DOMAIN), "UnauthorisedKey");
}

#[test]
fn s19_stale_client_state_and_clock_manipulation() {
    let (lab, k) = serving_lab();
    // client clock far in the future (or evidence too old): stale
    let c = TestClient::new(lab.policy(600), lab.now + 10_000);
    rejects(connect(server_cfg(&k, lab.bundle_bytes()), &c, DOMAIN), "StaleCheckpoint");
    // client clock in the past: evidence appears to come from the future
    let c = TestClient::new(lab.policy(600), lab.now - 10_000);
    rejects(connect(server_cfg(&k, lab.bundle_bytes()), &c, DOMAIN), "FutureCheckpoint");
    // client clock past the key's not_after while evidence is "fresh" (attacker-controlled
    // NTP cannot extend a key's validity): reject
    let mut lab2 = lab;
    let short = lab2.authorize_new_key(Suite::Ed25519, 100);
    lab2.checkpoint_all();
    let c = TestClient::new(lab2.policy(100_000), lab2.now + 200);
    rejects(connect(server_cfg(&short, lab2.bundle_bytes()), &c, DOMAIN), "KeyNotValidNow");
}

#[test]
fn witness_rejects_time_regression_and_skew() {
    let mut lab = lab();
    lab.now += 100;
    lab.checkpoint_all();
    lab.now -= 50;
    let (_, errs) = lab.try_checkpoint(&[0]);
    assert!(matches!(errs[0].1, WitnessError::TimeRegression), "{errs:?}");
    // log operator lies about time by more than the skew
    let cp = lab.log.checkpoint(lab.now + 3600);
    let sig = sign_checkpoint(&lab.log_key, &cp);
    let w = &mut lab.wit[1];
    let from = w.size();
    assert_eq!(w.add_checkpoint(from, &[], &cp, &sig, lab.now), Err(WitnessError::Clock));
}

#[test]
fn witness_crash_restart_recovers_by_replay() {
    let mut lab = lab();
    for _ in 0..3 {
        lab.now += 10;
        lab.authorize_new_key(Suite::Ed25519, 3600);
        lab.checkpoint_all();
    }
    // "crash": discard witness 0's in-memory replica; restart by replaying the log entries
    let key = lab.witnesses[0].clone_key();
    let mut w = Witness::new(key, lab.log_key.public_key().clone(), ORIGIN);
    w.max_event_age = u64::MAX / 4;
    for e in &lab.log.entries {
        w.replica.append(e.clone()).unwrap();
    }
    w.last = Some(lab.sc.as_ref().unwrap().checkpoint.clone());
    w.max_event_age = 3600;
    lab.wit[0] = w;
    lab.now += 10;
    lab.checkpoint_all();
}

mod fuzz_like {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(256))]
        /// Any single-bit mutation of a valid evidence bundle is either rejected, or
        /// (only if it touched a field the verifier ignores, e.g. an unknown witness
        /// key id) accepted with byte-identical authenticated content.
        #[test]
        fn mutated_bundles_never_change_authenticated_content(pos in any::<prop::sample::Index>(), bit in 0u8..8) {
            let (lab, k) = serving_lab_cached();
            let orig = EvidenceBundle::decode_exact(&lab.1).unwrap();
            let mut b = lab.1.clone();
            let i = pos.index(b.len());
            b[i] ^= 1 << bit;
            let policy = lab.0.clone();
            let store = std::sync::Mutex::new(keywitness_client::SeenStore::default());
            let spki = k.spki_der().unwrap();
            if keywitness_client::verify_evidence(&policy, &store, DOMAIN, &spki, &b, lab.2 + 1).is_ok() {
                let m = EvidenceBundle::decode_exact(&b).unwrap();
                prop_assert_eq!(&m.state, &orig.state);
                prop_assert_eq!(&m.checkpoint.checkpoint, &orig.checkpoint.checkpoint);
                prop_assert_eq!(&m.state_proof, &orig.state_proof);
            }
        }

        /// Arbitrary bytes never crash the decoder or verifier.
        #[test]
        fn random_bytes_never_panic(data in proptest::collection::vec(any::<u8>(), 0..4096)) {
            let _ = EvidenceBundle::decode_exact(&data);
            let _ = SignedEvent::decode_exact(&data);
        }
    }

    type Cached = (keywitness_client::ClientPolicy, Vec<u8>, u64);
    fn serving_lab_cached() -> (Cached, SigningKey) {
        use std::sync::OnceLock;
        static C: OnceLock<(keywitness_client::ClientPolicy, Vec<u8>, u64, Vec<u8>)> = OnceLock::new();
        let c = C.get_or_init(|| {
            let (lab, k) = serving_lab();
            (lab.policy(600), lab.bundle_bytes(), lab.now, k.to_secret_bytes())
        });
        ((c.0.clone(), c.1.clone(), c.2), SigningKey::from_secret_bytes(&c.3).unwrap())
    }
}
