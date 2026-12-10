//! Generates `test-vectors/v0/vectors.json`: certificate-key verification cases (draft Section 9.4)
//! with expected verdicts, for anyone writing a second verifier. Every input is real (keys,
//! signatures, Merkle proofs from the in-process lab, three identities in the state tree); every
//! expected verdict is what the reference verifier (crates/verify) answers.
//!
//!     cargo run -q -p keywitness-tests --bin test-vectors > test-vectors/v0/vectors.json

use keywitness_crypto::{sha256, Digest32, SigningKey, Suite};
use keywitness_identity::build;
use keywitness_protocol::hexfmt::pk_to_hex;
use keywitness_protocol::x509::{b64_encode, leaf};
use keywitness_protocol::*;
use keywitness_tests::*;
use keywitness_transparency::{c2sp, cosign};
use keywitness_witness::txt_value;
use serde_json::{json, Value};
use std::time::{Duration, UNIX_EPOCH};

const DOMAIN2: &str = "blog.keywitness.test";

fn cert(alg: &'static rcgen::SignatureAlgorithm, nb: u64, na: u64, name: &str) -> Vec<u8> {
    let kp = rcgen::KeyPair::generate_for(alg).unwrap();
    let mut p = rcgen::CertificateParams::new(vec![name.to_string()]).unwrap();
    p.not_before = (UNIX_EPOCH + Duration::from_secs(nb)).into();
    p.not_after = (UNIX_EPOCH + Duration::from_secs(na)).into();
    p.self_signed(&kp).unwrap().der().to_vec()
}

fn clone_keys(k: &[SigningKey]) -> Vec<SigningKey> {
    k.iter().map(|k| SigningKey::from_secret_bytes(&k.to_secret_bytes()).unwrap()).collect()
}

fn policy_all() -> IdentityPolicy {
    let mut p = IdentityPolicy::default();
    p.allowed_op_suites = [OpKeyKind::ED25519, OpKeyKind::ECDSA_P256, OpKeyKind::ECDSA_P384, OpKeyKind::RSA].iter().map(|k| k.code()).collect();
    p.allowed_op_suites.sort();
    p.max_op_key_lifetime = 90 * 86400;
    p.max_op_keys = 8;
    p
}

/// Append an event for identity `id` signed by `ctrl` (2 of them) to the lab log.
fn submit(lab: &mut Lab, id: &Digest32, ctrl: &[SigningKey], body: EventBody) {
    let rec = lab.log.records[id].clone();
    let mut se = build::event(&rec, lab.now, body);
    for c in ctrl.iter().take(2) {
        se.approve(c).unwrap();
    }
    lab.log.append(se).unwrap();
}

fn bind(lab: &mut Lab, id: &Digest32, ctrl: &[SigningKey], der: &[u8], not_before: u64) {
    let l = leaf(der).unwrap();
    let key = OperationalKey { spki_der: l.spki_der.to_vec(), not_before, not_after: l.not_after.min(lab.now + 90 * 86400) };
    submit(lab, id, ctrl, EventBody::AuthorizeKey { key });
}

/// New identity for `domain` (3 controllers, 2 required), registered with witness DNS validation.
fn register(lab: &mut Lab, domain: &str, supersedes: Option<Digest32>) -> (Digest32, Vec<SigningKey>) {
    let ctrl = keys(Suite::Ed25519, 3);
    let pks = ctrl.iter().map(|k| k.public_key().clone()).collect();
    let mut g = match supersedes {
        None => build::genesis_event(domain, pks, 2, lab.rec_policy.commitment(), policy_all(), lab.now),
        Some(s) => build::genesis_event_superseding(domain, pks, 2, lab.rec_policy.commitment(), policy_all(), lab.now, s),
    };
    for k in &ctrl {
        g.approve(k).unwrap();
    }
    let id = g.event.hash();
    let mut txt = lab.dns.0.lock().unwrap().get(domain).cloned().unwrap_or_default();
    txt.push(txt_value(&id));
    lab.dns.set(domain, txt);
    let errs = attest_with(&lab.wit, &mut g, lab.now);
    assert!(errs.is_empty(), "{errs:?}");
    lab.log.append(g).unwrap();
    (id, ctrl)
}

fn trust(lab: &Lab, origin: &str, pins: Value, bootstrap: &str, accept_transfers: bool) -> String {
    json!({
        "origin": origin,
        "log_key": pk_to_hex(lab.log_key.public_key()),
        "witnesses": lab.witnesses.iter().map(|w| pk_to_hex(w.public_key())).collect::<Vec<_>>(),
        "quorum": lab.quorum,
        "max_checkpoint_age_secs": 600,
        "max_clock_skew_secs": 60,
        "pins": pins,
        "bootstrap": bootstrap,
        "accept_transfers": accept_transfers,
        "first_contact_requires_webpki": true,
    })
    .to_string()
}

struct Case {
    name: &'static str,
    description: &'static str,
    trust: String,
    host: String,
    cert: Vec<u8>,
    evidence: Vec<u8>,
    now: u64,
    webpki_ok: bool,
    state: String,
}

fn main() {
    let mut lab = Lab::new(Suite::Ed25519, Suite::Ed25519);
    let ctrl1 = clone_keys(&lab.ctrl);
    let id1 = lab.id;
    submit(&mut lab, &id1, &ctrl1, EventBody::UpdatePolicy { policy: policy_all() });
    let now = lab.now;
    let (nb, na) = (now - 3600, now + 60 * 86400);
    let p256 = cert(&rcgen::PKCS_ECDSA_P256_SHA256, nb, na, DOMAIN);
    let ed = cert(&rcgen::PKCS_ED25519, nb, na, DOMAIN);
    let rsa = cert(&rcgen::PKCS_RSA_SHA256, nb, na, DOMAIN);
    let revoked = cert(&rcgen::PKCS_ECDSA_P384_SHA384, nb, na, DOMAIN);
    let future = cert(&rcgen::PKCS_ECDSA_P256_SHA256, nb, na, DOMAIN);
    for der in [&p256, &ed, &rsa, &revoked] {
        bind(&mut lab, &id1, &ctrl1, der, now);
    }
    bind(&mut lab, &id1, &ctrl1, &future, now + 3600); // authorised from one hour later
    submit(&mut lab, &id1, &ctrl1, EventBody::RevokeKey { spki_hash: sha256(leaf(&revoked).unwrap().spki_der), reason: 1 });
    // A second, bound identity for another domain, and a pending transfer of that domain.
    let (id2, ctrl2) = register(&mut lab, DOMAIN2, None);
    let blog = cert(&rcgen::PKCS_ECDSA_P256_SHA256, nb, na, DOMAIN2);
    bind(&mut lab, &id2, &ctrl2, &blog, now);
    let (id3, _) = register(&mut lab, DOMAIN2, Some(id2));
    lab.checkpoint_all();

    // Re-cosign the final checkpoint with distinct cosignature timestamps (each witness signs its own).
    let mut sc = lab.sc.clone().unwrap();
    sc.cosignatures = lab.witnesses.iter().enumerate().map(|(i, w)| cosign(w, &sc.checkpoint, now + 2 + 3 * i as u64)).collect();
    let ev = |id: &Digest32, sc: &SignedCheckpoint| lab.log.evidence(id, sc).unwrap().encode();
    let evidence = ev(&id1, &sc);
    let evidence2 = ev(&id2, &sc);
    let evidence3 = ev(&id3, &sc);
    let mut weak = sc.clone();
    weak.cosignatures.truncate(2);
    let weak_ev = ev(&id1, &weak);
    let mut dup = sc.clone();
    dup.cosignatures[3] = dup.cosignatures[0].clone();
    let dup_ev = ev(&id1, &dup);
    let mut flipped = sc.clone();
    flipped.checkpoint.timestamp ^= 1; // log signature no longer matches
    let flipped_ev = ev(&id1, &flipped);
    let mut b = EvidenceBundle::decode_exact(&evidence).unwrap();
    b.state.last_timestamp += 1; // a field the identity state commits to
    let tampered_ev = b.encode();
    let rogue = cert(&rcgen::PKCS_ECDSA_P256_SHA256, nb, na, DOMAIN);
    let size = sc.checkpoint.size;
    let seq1 = EvidenceBundle::decode_exact(&evidence).unwrap().state.seq;

    let pins = |id: &Digest32| json!([{"domain": DOMAIN, "identity_id": hex::encode(id)}]);
    let pinned = trust(&lab, ORIGIN, pins(&id1), "pinned-only", true);
    let pinned_other = trust(&lab, ORIGIN, pins(&[7u8; 32]), "pinned-only", false);
    let pinned_other_t = trust(&lab, ORIGIN, pins(&[7u8; 32]), "pinned-only", true);
    let wrong_origin = trust(&lab, "other.example/log/0", pins(&id1), "pinned-only", true);
    let dv = trust(&lab, ORIGIN, json!([]), "domain-validated", true);
    let learned = |sz: u64| json!({"seen": {}, "pins": {DOMAIN: {"identity_id": hex::encode(id1), "checkpoint_size": sz}}}).to_string();
    let seen_ahead = json!({"seen": {hex::encode(id1): {"seq": seq1 + 5, "checkpoint_size": size, "checkpoint_timestamp": now}}, "pins": {}}).to_string();

    // External C2SP witnesses (c2sp.org/tlog-cosignature): 3 configured, 2 required.
    let ext_keys: Vec<SigningKey> = (0..3).map(|_| SigningKey::generate(Suite::Ed25519).unwrap()).collect();
    let ext_name = |i: usize| format!("witness{i}.external.example/w");
    let ext_vkey = |i: usize| c2sp::Vkey::new(&ext_name(i), c2sp::TYPE_COSIG_V1, ext_keys[i].public_key().bytes.clone().try_into().unwrap()).unwrap().encode();
    let ext_cosig = |i: usize, cp: &Checkpoint, ts: u64| c2sp::cosign_v1(&ext_name(i), &ext_keys[i], ts, &c2sp::checkpoint_text(cp)).unwrap().to_external();
    let mut pinned_ext: Value = serde_json::from_str(&pinned).unwrap();
    pinned_ext["external_witnesses"] = json!((0..3).map(ext_vkey).collect::<Vec<_>>());
    pinned_ext["external_quorum"] = json!(2);
    pinned_ext["max_external_age_secs"] = json!(3600);
    let pinned_ext = pinned_ext.to_string();
    let with_ext = |ext: Vec<ExternalCosignature>| {
        let mut x = sc.clone();
        x.external = ext;
        ev(&id1, &x)
    };
    // Required witness (roadmap M1): witness 3 plays the site owner's own witness.
    let mut pinned_req: Value = serde_json::from_str(&pinned).unwrap();
    pinned_req["required_witnesses"] = json!([pk_to_hex(lab.witnesses[3].public_key())]);
    let pinned_req = pinned_req.to_string();
    let mut no_owner = sc.clone();
    no_owner.cosignatures.truncate(3);
    let no_owner_ev = ev(&id1, &no_owner);
    let cp = &sc.checkpoint;
    let mut other_tree = cp.clone();
    other_tree.size += 1;
    let ext_ok = with_ext(vec![ext_cosig(0, cp, now - 10), ext_cosig(2, cp, now - 20)]);
    let ext_bad = with_ext(vec![ext_cosig(0, cp, now - 10), ext_cosig(1, &other_tree, now - 10)]);
    let ext_stale = with_ext(vec![ext_cosig(0, cp, now - 10), ext_cosig(1, cp, now - 3601)]);

    let c = |name, description, trust: &String, host: &str, cert: &Vec<u8>, evidence: &Vec<u8>, now: u64, webpki_ok: bool, state: &str| Case {
        name,
        description,
        trust: trust.clone(),
        host: host.into(),
        cert: cert.clone(),
        evidence: evidence.clone(),
        now,
        webpki_ok,
        state: state.into(),
    };
    let cases = vec![
        c("pinned-p256", "ECDSA P-256 certificate key authorised by the pinned identity.", &pinned, DOMAIN, &p256, &evidence, now, false, ""),
        c("pinned-ed25519", "Ed25519 certificate key authorised by the pinned identity.", &pinned, DOMAIN, &ed, &evidence, now, false, ""),
        c("pinned-rsa", "RSA-2048 certificate key authorised by the pinned identity.", &pinned, DOMAIN, &rsa, &evidence, now, false, ""),
        c("rogue-key", "A different key for the same name (e.g. a mis-issued CA certificate).", &pinned, DOMAIN, &rogue, &evidence, now, true, ""),
        c("revoked-key", "A P-384 key that was authorised and later revoked: it is not in state.op_keys.", &pinned, DOMAIN, &revoked, &evidence, now, false, ""),
        c("key-not-yet-valid", "Authorised key whose not_before is one hour after now (beyond the 60 s skew).", &pinned, DOMAIN, &future, &evidence, now, false, ""),
        c("stale-evidence", "Evidence older than max_checkpoint_age_secs (600).", &pinned, DOMAIN, &p256, &evidence, now + 601, false, ""),
        c("future-evidence", "Checkpoint timestamp beyond the 60 s clock skew.", &pinned, DOMAIN, &p256, &evidence, now - 61, false, ""),
        c("witness-quorum-short", "Checkpoint cosigned by 2 witnesses; quorum is 3.", &pinned, DOMAIN, &p256, &weak_ev, now, false, ""),
        c("duplicate-cosignature", "The same witness's cosignature twice (counts once; rejected outright).", &pinned, DOMAIN, &p256, &dup_ev, now, false, ""),
        c("wrong-origin", "Trust configuration names another log origin.", &wrong_origin, DOMAIN, &p256, &evidence, now, false, ""),
        c("checkpoint-modified", "Checkpoint timestamp changed after signing.", &pinned, DOMAIN, &p256, &flipped_ev, now, false, ""),
        c("state-modified", "Identity state field changed: no longer the committed leaf.", &pinned, DOMAIN, &p256, &tampered_ev, now, false, ""),
        c("evidence-truncated", "Evidence bundle truncated by one byte.", &pinned, DOMAIN, &p256, &evidence[..evidence.len() - 1].to_vec(), now, false, ""),
        c("no-evidence", "The site served an empty proof.", &pinned, DOMAIN, &p256, &vec![], now, false, ""),
        c("not-a-certificate", "Garbage instead of a DER certificate.", &pinned, DOMAIN, &b"not a certificate".to_vec(), &evidence, now, false, ""),
        c("first-contact", "No pin; domain-validated bootstrap; the browser's CA check passed.", &dv, DOMAIN, &p256, &evidence, now, true, ""),
        c("first-contact-without-webpki", "No pin; a first visit also needs the CA check, which failed.", &dv, DOMAIN, &p256, &evidence, now, false, ""),
        c("first-contact-second-identity", "First contact with another domain (second leaf of the state tree).", &dv, DOMAIN2, &blog, &evidence2, now, true, ""),
        c("learned-pin", "Pin learned on an earlier visit: the CA check is no longer needed.", &dv, DOMAIN, &p256, &evidence, now, false, &learned(size)),
        c("domain-rollback", "Learned pin saw a larger checkpoint for this domain than the evidence.", &dv, DOMAIN, &p256, &evidence, now, false, &learned(size + 10)),
        c("identity-rollback", "Client accepted a newer state of this identity before.", &pinned, DOMAIN, &p256, &evidence, now, false, &seen_ahead),
        c("unknown-host", "Host with no pin under pinned-only bootstrap.", &pinned, "other.keywitness.test", &p256, &evidence, now, true, ""),
        c("bad-server-name", "Host is not a DNS name with at least two labels.", &dv, "localhost", &p256, &evidence, now, true, ""),
        c("domain-mismatch", "Valid evidence for one domain presented for another.", &dv, DOMAIN2, &p256, &evidence, now, true, ""),
        c("required-witness", "The site owner's own witness is required and cosigned (4 of 4).", &pinned_req, DOMAIN, &p256, &evidence, now, false, ""),
        c("required-witness-missing", "Quorum met (3 of 4) but the required owner's witness did not cosign.", &pinned_req, DOMAIN, &p256, &no_owner_ev, now, false, ""),
        c("external-quorum", "External C2SP witnesses required (2 of 3); two cosigned this checkpoint.", &pinned_ext, DOMAIN, &p256, &ext_ok, now, false, ""),
        c("external-quorum-short", "External witnesses required, but the evidence carries no external cosignatures.", &pinned_ext, DOMAIN, &p256, &evidence, now, false, ""),
        c("external-cosignature-invalid", "A configured external witness's cosignature is for another tree (split view).", &pinned_ext, DOMAIN, &p256, &ext_bad, now, false, ""),
        c("external-cosignature-stale", "One external cosignature is older than max_external_age_secs: 1 of 2 counts.", &pinned_ext, DOMAIN, &p256, &ext_stale, now, false, ""),
        c("transfer-pending", "Evidence for an identity whose takeover of the domain is still pending.", &dv, DOMAIN2, &blog, &evidence3, now, true, ""),
        c("identity-mismatch", "Pinned to another identity; transfers not followed.", &pinned_other, DOMAIN, &p256, &evidence, now, false, ""),
        c("transfer-followed", "Pinned to another identity; the quorum shows a completed transfer and transfers are followed.", &pinned_other_t, DOMAIN, &p256, &evidence, now, false, ""),
    ];
    let out: Vec<Value> = cases
        .iter()
        .map(|k| {
            let input = json!({
                "host": k.host, "cert": b64_encode(&k.cert), "evidence": b64_encode(&k.evidence),
                "now": k.now, "webpki_ok": k.webpki_ok, "trust_json": k.trust, "state": k.state,
            });
            let v = keywitness_verify::verify(&input);
            let ok = v["ok"].as_bool().unwrap();
            let mut expected = json!({"ok": ok});
            if ok {
                for f in ["identity", "witnesses", "trust_basis"] {
                    expected[f] = v[f].clone();
                }
            } else {
                expected["error_code"] = json!(error_code(v["error"].as_str().unwrap_or("")));
            }
            json!({"name": k.name, "description": k.description, "input": input, "expected": expected})
        })
        .collect();
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "version": "keywitness-test-vectors-v0",
            "spec": "draft-grima-tls-keywitness-01, Section 9.4 (algorithm) and Section 13 (this format)",
            "cases": out,
        }))
        .unwrap()
    );
}

/// Conformance error code (draft 9.4): "Checkpoint(Quorum { .. })" -> "Checkpoint.Quorum";
/// MalformedEvidence sub-reasons are implementation-specific, so only the top level is kept.
fn error_code(e: &str) -> String {
    let mut parts = vec![];
    let mut rest = e;
    loop {
        let id: String = rest.chars().take_while(|c| c.is_ascii_alphanumeric()).collect();
        if id.is_empty() {
            break;
        }
        rest = &rest[id.len()..];
        parts.push(id);
        match rest.strip_prefix('(') {
            Some(r) => rest = r,
            None => break,
        }
    }
    if parts.first().map(String::as_str) == Some("MalformedEvidence") {
        parts.truncate(1);
    }
    parts.join(".")
}
