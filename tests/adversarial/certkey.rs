//! Certificate-key mode (ADR-0010): the site keeps its ordinary X.509 certificate; KeyWitness
//! binds that certificate's key to the identity and browsers check the key, not the CA.
//! Scenario ids C01..C12 are referenced from TEST_RESULTS.md.

use keywitness_client::{verify_certificate, AuthError, Bootstrap, SeenStore};
use keywitness_crypto::{sha256, SigningKey, Suite};
use keywitness_identity::TransitionError;
use keywitness_protocol::x509::{b64_encode, leaf};
use keywitness_protocol::*;
use keywitness_tests::*;
use keywitness_transparency::LogError;
use std::sync::Mutex;
use std::time::{Duration, UNIX_EPOCH};

fn cert(alg: &'static rcgen::SignatureAlgorithm, nb: u64, na: u64) -> Vec<u8> {
    let kp = rcgen::KeyPair::generate_for(alg).unwrap();
    let mut p = rcgen::CertificateParams::new(vec![DOMAIN.to_string()]).unwrap();
    p.not_before = (UNIX_EPOCH + Duration::from_secs(nb)).into();
    p.not_after = (UNIX_EPOCH + Duration::from_secs(na)).into();
    p.self_signed(&kp).unwrap().der().to_vec()
}

fn ctrl2(lab: &Lab) -> Vec<SigningKey> {
    lab.ctrl.iter().take(2).map(|k| SigningKey::from_secret_bytes(&k.to_secret_bytes()).unwrap()).collect()
}

fn allow(lab: &mut Lab, kinds: &[OpKeyKind], days: u64) -> Result<u64, LogError> {
    let mut p = IdentityPolicy::default();
    p.allowed_op_suites = kinds.iter().map(|k| k.code()).collect();
    p.allowed_op_suites.sort();
    p.max_op_key_lifetime = days * 86400;
    let c = ctrl2(lab);
    lab.submit(EventBody::UpdatePolicy { policy: p }, &c.iter().collect::<Vec<_>>())
}

fn bind(lab: &mut Lab, der: &[u8]) -> Result<u64, LogError> {
    let l = leaf(der).unwrap();
    let key = OperationalKey { spki_der: l.spki_der.to_vec(), not_before: lab.now, not_after: l.not_after.min(lab.now + 90 * 86400) };
    let c = ctrl2(lab);
    lab.submit(EventBody::AuthorizeKey { key }, &c.iter().collect::<Vec<_>>())
}

/// A lab whose identity accepts ordinary certificate keys and has one bound.
fn cert_lab() -> (Lab, Vec<u8>) {
    let mut lab = Lab::new(Suite::Ed25519, Suite::Ed25519);
    allow(&mut lab, &[OpKeyKind::ED25519, OpKeyKind::ECDSA_P256, OpKeyKind::ECDSA_P384, OpKeyKind::RSA], 90).unwrap();
    let der = cert(&rcgen::PKCS_ECDSA_P256_SHA256, lab.now - 3600, lab.now + 90 * 86400 - 3600);
    bind(&mut lab, &der).unwrap();
    lab.checkpoint_all();
    (lab, der)
}

fn check(lab: &Lab, der: &[u8], ev: &[u8], now: u64) -> Result<keywitness_client::Verified, AuthError> {
    verify_certificate(&lab.policy(600), &Mutex::new(SeenStore::open(None)), DOMAIN, der, ev, now, false)
}

/// C01: the site's own (CA or self-signed) certificate key, bound to the identity, verifies.
#[test]
fn c01_bound_certificate_key_verifies() {
    let (lab, der) = cert_lab();
    let v = check(&lab, &der, &lab.bundle_bytes(), lab.now).unwrap();
    assert_eq!(v.key_suite, OpKeyKind::ECDSA_P256);
    assert_eq!(v.trust_basis, "pinned");
    assert_eq!(v.identity_id, lab.id);
}

/// C02: a mis-issued / rogue certificate for the same name (valid to the Web PKI or not) has a
/// different key and is refused even with the genuine, fresh evidence.
#[test]
fn c02_rogue_certificate_same_name_refused() {
    let (lab, _) = cert_lab();
    let rogue = cert(&rcgen::PKCS_ECDSA_P256_SHA256, lab.now - 60, lab.now + 86400);
    assert!(matches!(check(&lab, &rogue, &lab.bundle_bytes(), lab.now), Err(AuthError::UnauthorisedKey)));
}

/// C03: the identity's policy gates certificate key kinds (default: raw-key suites only).
#[test]
fn c03_policy_gates_certificate_keys() {
    let mut lab = Lab::new(Suite::Ed25519, Suite::Ed25519);
    let der = cert(&rcgen::PKCS_ECDSA_P256_SHA256, lab.now - 60, lab.now + 86400);
    match bind(&mut lab, &der) {
        Err(LogError::Transition(TransitionError::BadOpKey(m))) => assert!(m.contains("not allowed"), "{m}"),
        r => panic!("expected policy refusal, got {r:?}"),
    }
}

/// C04: unknown key-kind codes cannot be smuggled into a policy.
#[test]
fn c04_policy_rejects_unknown_kind() {
    let mut lab = Lab::new(Suite::Ed25519, Suite::Ed25519);
    let r = allow(&mut lab, &[OpKeyKind::ED25519, OpKeyKind(0x0999)], 7);
    assert!(matches!(r, Err(LogError::Transition(TransitionError::BadPolicy(_)))), "{r:?}");
}

/// C05: a revoked certificate key (e.g. after renewal or key compromise) is refused.
#[test]
fn c05_revoked_certificate_key_refused() {
    let (mut lab, der) = cert_lab();
    let c = ctrl2(&lab);
    let h = sha256(leaf(&der).unwrap().spki_der);
    lab.submit(EventBody::RevokeKey { spki_hash: h, reason: 1 }, &c.iter().collect::<Vec<_>>()).unwrap();
    lab.checkpoint_all();
    assert!(matches!(check(&lab, &der, &lab.bundle_bytes(), lab.now), Err(AuthError::UnauthorisedKey)));
}

/// C06: stale proof (site cut off from witnesses, or replay) is refused.
#[test]
fn c06_stale_proof_refused() {
    let (lab, der) = cert_lab();
    let r = check(&lab, &der, &lab.bundle_bytes(), lab.now + 601);
    assert!(matches!(r, Err(AuthError::StaleCheckpoint { .. })), "{r:?}");
}

/// C07: malformed / truncated / bit-flipped certificates never panic and never verify.
#[test]
fn c07_malformed_certificates_refused() {
    let (lab, der) = cert_lab();
    let ev = lab.bundle_bytes();
    assert!(matches!(check(&lab, b"not a certificate", &ev, lab.now), Err(AuthError::BadServerKey)));
    for n in 0..der.len() {
        assert!(check(&lab, &der[..n], &ev, lab.now).is_err(), "truncated at {n}");
    }
    for i in (0..der.len()).step_by(3) {
        let mut d = der.clone();
        d[i] ^= 0x01;
        // A flip inside the signature leaves the key intact (fine: the handshake proves
        // possession); any flip that changes the key must be refused.
        if let Ok(v) = check(&lab, &d, &ev, lab.now) {
            assert_eq!(leaf(&d).unwrap().spki_der, leaf(&der).unwrap().spki_der, "flip at {i} verified, id {:?}", v.identity_id);
        }
    }
}

/// C08: validity is read exactly (UTCTime and GeneralizedTime), so the agent never binds
/// a key for longer than its certificate.
#[test]
fn c08_validity_parsed_exactly() {
    let (nb, na) = (1_700_000_000, 4_102_444_800 + 86400); // second one is past 2050: GeneralizedTime
    let der = cert(&rcgen::PKCS_ECDSA_P256_SHA256, nb, na);
    let l = leaf(&der).unwrap();
    assert_eq!((l.not_before, l.not_after), (nb, na));
}

/// C09: key kinds are recognised only from exact canonical encodings.
#[test]
fn c09_key_kind_exact() {
    let p384 = cert(&rcgen::PKCS_ECDSA_P384_SHA384, 1_700_000_000, 1_800_000_000);
    assert_eq!(op_key_kind(leaf(&p384).unwrap().spki_der), Some(OpKeyKind::ECDSA_P384));
    let p256 = cert(&rcgen::PKCS_ECDSA_P256_SHA256, 1_700_000_000, 1_800_000_000);
    let spki = leaf(&p256).unwrap().spki_der.to_vec();
    assert_eq!(op_key_kind(&spki), Some(OpKeyKind::ECDSA_P256));
    let mut extra = spki.clone();
    extra.push(0);
    assert_eq!(op_key_kind(&extra), None);
    let mut compressed = spki.clone();
    compressed[26] = 0x02;
    assert_eq!(op_key_kind(&compressed), None);
    // A 1024-bit RSA SPKI is too short to be accepted.
    let mut rsa_small = vec![0x30, 0x81, 0x9f, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00];
    rsa_small.resize(162, 0);
    assert_eq!(op_key_kind(&rsa_small), None);
}

/// C10: first contact over domain-validated bootstrap works with a certificate key.
#[test]
fn c10_first_contact_domain_validated() {
    let (lab, der) = cert_lab();
    let mut p = lab.policy(600);
    p.pins.clear();
    p.bootstrap = Bootstrap::DomainValidated;
    let v = verify_certificate(&p, &Mutex::new(SeenStore::open(None)), DOMAIN, &der, &lab.bundle_bytes(), lab.now, false).unwrap();
    assert_eq!(v.trust_basis, "first-contact");
}

/// C11: proof for another domain cannot be reused (attacker's own identity + own key).
#[test]
fn c11_wrong_host_refused() {
    let (lab, der) = cert_lab();
    let r = verify_certificate(&lab.policy(600), &Mutex::new(SeenStore::open(None)), "other.example", &der, &lab.bundle_bytes(), lab.now, false);
    assert!(r.is_err());
}

/// C12: the browser-facing JSON verifier (used via JNI on Android and as a helper on desktop)
/// returns a verdict and a plain-language reason, never a panic.
#[test]
fn c12_json_verifier() {
    let (lab, der) = cert_lab();
    let dir = std::env::temp_dir().join(format!("keywitness-c12-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let trust = dir.join("trust.json");
    let p = lab.policy(600);
    let tc = serde_json::json!({
        "origin": ORIGIN, "log_key": hexfmt::pk_to_hex(&p.witness.log_key),
        "witnesses": p.witness.witnesses.iter().map(hexfmt::pk_to_hex).collect::<Vec<_>>(),
        "quorum": p.witness.quorum, "max_checkpoint_age_secs": 600, "max_clock_skew_secs": 60,
        "pins": [{"domain": DOMAIN, "identity_id": hex::encode(lab.id)}], "bootstrap": "pinned-only"
    });
    std::fs::write(&trust, tc.to_string()).unwrap();
    let req = |c: &[u8]| serde_json::json!({"host": DOMAIN, "cert": b64_encode(c), "evidence": b64_encode(&lab.bundle_bytes()),
        "trust": trust.to_str().unwrap(), "store": "", "now": lab.now});
    let ok = keywitness_verify::verify(&req(&der));
    assert_eq!(ok["ok"], true, "{ok}");
    assert_eq!(ok["key_kind"], "ECDSA-P256");
    let rogue = cert(&rcgen::PKCS_ECDSA_P256_SHA256, lab.now - 60, lab.now + 86400);
    let bad = keywitness_verify::verify(&req(&rogue));
    assert_eq!(bad["ok"], false);
    assert!(bad["explain"].as_str().unwrap().contains("hijack"), "{bad}");
    let junk = keywitness_verify::verify_json("{not json");
    assert!(junk.contains("\"ok\":false"));
}

/// A raw-key server that sends no KeyWitness extension at all (like stock nginx/OpenSSL).
fn stock_rpk_server(k: &SigningKey) -> std::sync::Arc<rustls::ServerConfig> {
    let mut ck = (*keywitness_server::certified_key(k, vec![0]).unwrap()).clone();
    ck.ocsp = None;
    server_cfg_ck(std::sync::Arc::new(ck))
}

/// C13: stock-server raw-key mode (nginx/OpenSSL RFC 7250 via LD_PRELOAD shim, ADR-0012). The
/// server sends the bare key but cannot staple the proof; the client uses the proof from
/// /.well-known/keywitness. The handshake key must still match: an impostor key with the
/// genuine proof is refused, and no proof at all is refused.
#[test]
fn c13_raw_key_with_out_of_band_proof() {
    let mut lab = Lab::new(Suite::Ed25519, Suite::Ed25519);
    let k = lab.authorize_new_key(Suite::Ed25519, 7 * 86400);
    lab.checkpoint_all();
    let proof = lab.bundle_bytes();
    let client = TestClient::new(lab.policy(600), lab.now);
    *client.external.lock().unwrap() = Some(proof.clone());
    let out = connect(stock_rpk_server(&k), &client, DOMAIN).expect("genuine key + out-of-band proof");
    assert_eq!(out.verified.identity_id, lab.id);
    let impostor = SigningKey::generate(Suite::Ed25519).unwrap();
    let e = connect(stock_rpk_server(&impostor), &client, DOMAIN).unwrap_err();
    assert!(e.contains("UnauthorisedKey"), "{e}");
    let bare = TestClient::new(lab.policy(600), lab.now);
    let e = connect(stock_rpk_server(&k), &bare, DOMAIN).unwrap_err();
    assert!(e.contains("NoEvidence"), "{e}");
}

/// C14: multi-channel first contact (R-BOOT-1). With `first_contact_requires_webpki`, an
/// unpinned domain needs BOTH the witness-validated identity and ordinary Web PKI validation.
/// A refused first contact must not learn a pin (otherwise the next visit would pass on the
/// attacker's identity alone). Once learned, the identity alone decides (CA no longer needed).
#[test]
fn c14_first_contact_needs_webpki_and_learns_nothing_when_refused() {
    let (lab, der) = cert_lab();
    let mut p = lab.policy(600);
    p.pins.clear();
    p.bootstrap = Bootstrap::DomainValidated;
    p.first_contact_requires_webpki = true;
    let st = Mutex::new(SeenStore::open(None));
    let ev = lab.bundle_bytes();
    let r = verify_certificate(&p, &st, DOMAIN, &der, &ev, lab.now, false);
    assert!(matches!(r, Err(AuthError::FirstContactNeedsWebPki)), "{r:?}");
    assert!(st.lock().unwrap().learned.is_empty(), "refused first contact learned a pin");
    // Second attempt without Web PKI is still refused (nothing was learned).
    assert!(verify_certificate(&p, &st, DOMAIN, &der, &ev, lab.now, false).is_err());
    // Both channels agree: accepted and learned.
    let v = verify_certificate(&p, &st, DOMAIN, &der, &ev, lab.now, true).unwrap();
    assert_eq!(v.trust_basis, "first-contact");
    // Later visits: the identity alone decides, even if the CA no longer vouches.
    let v = verify_certificate(&p, &st, DOMAIN, &der, &ev, lab.now, false).unwrap();
    assert_eq!(v.trust_basis, "learned");
    // And the CA can never override KeyWitness: a CA-valid rogue key is refused.
    let rogue = cert(&rcgen::PKCS_ECDSA_P256_SHA256, lab.now - 60, lab.now + 86400);
    assert!(matches!(verify_certificate(&p, &st, DOMAIN, &rogue, &ev, lab.now, true), Err(AuthError::UnauthorisedKey)));
    // Statically pinned domains never need Web PKI.
    let mut pinned = lab.policy(600);
    pinned.first_contact_requires_webpki = true;
    assert!(verify_certificate(&pinned, &Mutex::new(SeenStore::open(None)), DOMAIN, &der, &ev, lab.now, false).is_ok());
}

/// C15 (regression, 2026-12-10): the agent's self-signed mode wrote the TLS private key with the
/// default (world-readable) mode. Private keys are now created 0600, also when replacing a file.
#[cfg(unix)]
#[test]
fn c15_agent_private_key_files_are_owner_only() {
    use std::os::unix::fs::PermissionsExt;
    let d = std::env::temp_dir().join(format!("kw-c15-{}", std::process::id()));
    let p = d.join("tls/key.pem");
    keywitness_server::ops::atomic_write_private(&p, b"first").unwrap();
    assert_eq!(std::fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o600);
    // Replacing an existing (even world-readable) file keeps it private.
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
    keywitness_server::ops::atomic_write_private(&p, b"second").unwrap();
    assert_eq!(std::fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o600);
    assert_eq!(std::fs::read(&p).unwrap(), b"second");
    std::fs::remove_dir_all(&d).unwrap();
}
