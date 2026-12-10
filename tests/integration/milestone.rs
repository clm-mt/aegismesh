//! First working milestone (mission section 10), over real TLS 1.3 handshakes.

use keywitness_crypto::Suite;
use keywitness_tests::*;

fn lab() -> Lab {
    Lab::new(Suite::HybridEd25519MlDsa65, Suite::Ed25519)
}

/// M1-M5: certificate-free TLS 1.3, authenticated by the pinned KeyWitness identity.
#[test]
fn m1_valid_identity_and_authorised_key_is_accepted() {
    let mut lab = lab();
    let k = lab.authorize_new_key(Suite::Ed25519, 86400);
    lab.checkpoint_all();
    let client = TestClient::new(lab.policy(3600), lab.now + 5);
    let out = connect(server_cfg(&k, lab.bundle_bytes()), &client, DOMAIN).expect("connection must succeed");
    assert_eq!(out.body, "hello from an KeyWitness-authenticated origin\n");
    assert_eq!(out.verified.identity_id, lab.id);
    assert_eq!(out.verified.cosignatures, 4);
    assert_eq!(out.version, "Some(TLSv1_3)");
    assert!(out.kx_group.contains("X25519MLKEM768"), "hybrid PQ key exchange expected, got {}", out.kx_group);
    eprintln!("M1 accepted: {out:?}");
}

/// M6: an unauthorised replacement server key is rejected, even with genuine evidence stapled.
#[test]
fn m6_unauthorised_replacement_key_is_rejected() {
    let mut lab = lab();
    let _good = lab.authorize_new_key(Suite::Ed25519, 86400);
    lab.checkpoint_all();
    let attacker = keywitness_crypto::SigningKey::generate(Suite::Ed25519).unwrap();
    let client = TestClient::new(lab.policy(3600), lab.now + 5);
    let err = connect(server_cfg(&attacker, lab.bundle_bytes()), &client, DOMAIN).unwrap_err();
    assert!(err.contains("UnauthorisedKey"), "{err}");
}

/// M7: an authorised rotation succeeds without changing the permanent identity,
/// and the retired key is rejected once fresh revocation evidence exists.
#[test]
fn m7_rotation_preserves_identity_and_revocation_takes_effect() {
    let mut lab = lab();
    let k1 = lab.authorize_new_key(Suite::Ed25519, 86400);
    lab.checkpoint_all();
    let client = TestClient::new(lab.policy(600), lab.now + 1);
    let b1 = lab.bundle_bytes();
    let o1 = connect(server_cfg(&k1, b1.clone()), &client, DOMAIN).unwrap();

    lab.now += 100;
    client.set_time(lab.now + 1);
    let k2 = lab.authorize_new_key(Suite::Ed25519, 86400);
    lab.revoke(&k1);
    lab.checkpoint_all();
    let o2 = connect(server_cfg(&k2, lab.bundle_bytes()), &client, DOMAIN).unwrap();
    assert_eq!(o1.verified.identity_id, o2.verified.identity_id, "identity unchanged by rotation");
    assert!(o2.verified.state_seq > o1.verified.state_seq);

    // Old key with the *new* evidence: rejected (revoked).
    let e = connect(server_cfg(&k1, lab.bundle_bytes()), &client, DOMAIN).unwrap_err();
    assert!(e.contains("UnauthorisedKey"), "{e}");
    // Old key with its *old* (still fresh) evidence, against a client that has seen
    // the newer state: rejected by rollback protection.
    let e = connect(server_cfg(&k1, b1.clone()), &client, DOMAIN).unwrap_err();
    assert!(e.contains("Rollback"), "{e}");
    // DOCUMENTED LIMITATION: a client with no history accepts the revoked key with
    // old evidence until that evidence exceeds max_checkpoint_age (bounded window).
    let fresh_client = TestClient::new(lab.policy(600), lab.now + 1);
    assert!(connect(server_cfg(&k1, b1.clone()), &fresh_client, DOMAIN).is_ok());
    // ...and rejects it once the window has passed.
    let b1_ts = lab.now - 100;
    let late_client = TestClient::new(lab.policy(600), b1_ts + 601);
    let e = connect(server_cfg(&k1, b1), &late_client, DOMAIN).unwrap_err();
    assert!(e.contains("StaleCheckpoint"), "{e}");
}

/// Post-quantum operational authentication: ML-DSA-65 raw public key in TLS 1.3.
#[test]
fn pq_ml_dsa_operational_key_is_accepted() {
    let mut lab = lab();
    let k = lab.authorize_new_key(Suite::MlDsa65, 86400);
    lab.checkpoint_all();
    let client = TestClient::new(lab.policy(3600), lab.now + 5);
    let out = connect(server_cfg(&k, lab.bundle_bytes()), &client, DOMAIN).unwrap();
    assert_eq!(out.verified.key_suite, keywitness_protocol::OpKeyKind::MLDSA65);
    assert!(out.kx_group.contains("X25519MLKEM768"));
}

/// The evidence is carried inside the handshake: a server that presents an
/// authorised key but staples nothing is rejected before application data.
#[test]
fn evidence_is_required_in_handshake() {
    let mut lab = lab();
    let k = lab.authorize_new_key(Suite::Ed25519, 86400);
    lab.checkpoint_all();
    let client = TestClient::new(lab.policy(3600), lab.now + 5);
    let resolver = keywitness_server::KeyWitnessResolver::new();
    let mut ck = (*keywitness_server::certified_key(&k, vec![]).unwrap()).clone();
    ck.ocsp = None;
    resolver.set(std::sync::Arc::new(ck));
    let cfg = std::sync::Arc::new(keywitness_server::server_config(resolver).unwrap());
    let e = connect(cfg, &client, DOMAIN).unwrap_err();
    assert!(e.contains("NoEvidence"), "{e}");
}
