//! Generates `test-vectors/v0/vectors.json`: certificate-key verification cases with expected
//! verdicts, for anyone writing a second verifier. Every input is real (keys, signatures, Merkle
//! proofs from the in-process lab); every expected verdict is what keywitness-verify answers.
//!
//!     cargo run -p keywitness-tests --bin test-vectors > test-vectors/v0/vectors.json

use keywitness_crypto::{sha256, SigningKey, Suite};
use keywitness_protocol::hexfmt::pk_to_hex;
use keywitness_protocol::x509::{b64_encode, leaf};
use keywitness_protocol::*;
use keywitness_tests::*;
use serde_json::{json, Value};
use std::time::{Duration, UNIX_EPOCH};

fn cert(alg: &'static rcgen::SignatureAlgorithm, nb: u64, na: u64, name: &str) -> Vec<u8> {
    let kp = rcgen::KeyPair::generate_for(alg).unwrap();
    let mut p = rcgen::CertificateParams::new(vec![name.to_string()]).unwrap();
    p.not_before = (UNIX_EPOCH + Duration::from_secs(nb)).into();
    p.not_after = (UNIX_EPOCH + Duration::from_secs(na)).into();
    p.self_signed(&kp).unwrap().der().to_vec()
}

fn ctrl2(lab: &Lab) -> Vec<SigningKey> {
    lab.ctrl.iter().take(2).map(|k| SigningKey::from_secret_bytes(&k.to_secret_bytes()).unwrap()).collect()
}

fn submit(lab: &mut Lab, body: EventBody) {
    let c = ctrl2(lab);
    lab.submit(body, &c.iter().collect::<Vec<_>>()).unwrap();
}

fn trust(lab: &Lab, pinned: bool, max_age: u64) -> String {
    json!({
        "origin": ORIGIN,
        "log_key": pk_to_hex(lab.log_key.public_key()),
        "witnesses": lab.witnesses.iter().map(|w| pk_to_hex(w.public_key())).collect::<Vec<_>>(),
        "quorum": lab.quorum,
        "max_checkpoint_age_secs": max_age,
        "max_clock_skew_secs": 60,
        "pins": if pinned { json!([{"domain": DOMAIN, "identity_id": hex::encode(lab.id)}]) } else { json!([]) },
        "bootstrap": if pinned { "pinned-only" } else { "domain-validated" },
        "accept_transfers": true,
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
}

fn main() {
    let mut lab = Lab::new(Suite::Ed25519, Suite::Ed25519);
    let mut p = IdentityPolicy::default();
    p.allowed_op_suites = [OpKeyKind::ED25519, OpKeyKind::ECDSA_P256, OpKeyKind::ECDSA_P384, OpKeyKind::RSA].iter().map(|k| k.code()).collect();
    p.allowed_op_suites.sort();
    p.max_op_key_lifetime = 90 * 86400;
    submit(&mut lab, EventBody::UpdatePolicy { policy: p });
    let now = lab.now;
    let good = cert(&rcgen::PKCS_ECDSA_P256_SHA256, now - 3600, now + 60 * 86400, DOMAIN);
    let revoked = cert(&rcgen::PKCS_ECDSA_P384_SHA384, now - 3600, now + 60 * 86400, DOMAIN);
    for der in [&good, &revoked] {
        let l = leaf(der).unwrap();
        let key = OperationalKey { spki_der: l.spki_der.to_vec(), not_before: now, not_after: l.not_after.min(now + 90 * 86400) };
        submit(&mut lab, EventBody::AuthorizeKey { key });
    }
    submit(&mut lab, EventBody::RevokeKey { spki_hash: sha256(leaf(&revoked).unwrap().spki_der), reason: 1 });
    lab.checkpoint_all();
    let evidence = lab.bundle_bytes();
    let (weak, _) = lab.try_checkpoint(&[0, 1]);
    let weak_ev = lab.log.evidence(&lab.id, &weak).unwrap().encode();
    lab.checkpoint_all();
    let rogue = cert(&rcgen::PKCS_ECDSA_P256_SHA256, now - 3600, now + 60 * 86400, DOMAIN);
    let mut flipped = evidence.clone();
    let mid = flipped.len() / 2;
    flipped[mid] ^= 0x01;
    let (pinned, dv) = (trust(&lab, true, 600), trust(&lab, false, 600));
    let c = |name, description, trust: &String, cert: &Vec<u8>, evidence: &Vec<u8>, now, webpki_ok| Case {
        name,
        description,
        trust: trust.clone(),
        host: DOMAIN.into(),
        cert: cert.clone(),
        evidence: evidence.clone(),
        now,
        webpki_ok,
    };
    let mut cases = vec![
        c("bound-key-pinned", "The certificate's key is authorised by the pinned identity.", &pinned, &good, &evidence, now, false),
        c("rogue-key", "A different key for the same name (e.g. a mis-issued CA certificate).", &pinned, &rogue, &evidence, now, true),
        c("revoked-key", "A key the identity authorised and later revoked.", &pinned, &revoked, &evidence, now, false),
        c("stale-evidence", "Evidence older than max_checkpoint_age_secs (600).", &pinned, &good, &evidence, now + 601, false),
        c("future-evidence", "Checkpoint timestamp beyond the allowed clock skew.", &pinned, &good, &evidence, now - 61, false),
        c("witness-quorum-short", "Checkpoint cosigned by 2 witnesses; quorum is 3.", &pinned, &good, &weak_ev, now, false),
        c("evidence-bit-flip", "One bit flipped in the evidence bundle.", &pinned, &good, &flipped, now, false),
        c("evidence-truncated", "Evidence bundle truncated by one byte.", &pinned, &good, &evidence[..evidence.len() - 1].to_vec(), now, false),
        c("not-a-certificate", "Garbage instead of a DER certificate.", &pinned, &b"not a certificate".to_vec(), &evidence, now, false),
        c("first-contact-webpki-ok", "No pin; domain-validated bootstrap; the browser's CA check passed.", &dv, &good, &evidence, now, true),
        c("first-contact-without-webpki", "No pin; first contact also requires the CA check, which failed.", &dv, &good, &evidence, now, false),
    ];
    let mut wrong = c("wrong-host", "Valid evidence presented for another name.", &pinned, &good, &evidence, now, true);
    wrong.host = "other.keywitness.test".into();
    cases.push(wrong);
    let out: Vec<Value> = cases
        .iter()
        .map(|k| {
            let input = json!({
                "host": k.host, "cert": b64_encode(&k.cert), "evidence": b64_encode(&k.evidence),
                "now": k.now, "webpki_ok": k.webpki_ok, "trust_json": k.trust, "state": "",
            });
            let v = keywitness_verify::verify(&input);
            let ok = v["ok"].as_bool().unwrap();
            let error = v["error"].as_str().unwrap_or("");
            let code = error_code(error);
            let mut expected = json!({"ok": ok});
            if ok {
                expected["identity"] = v["identity"].clone();
                expected["witnesses"] = v["witnesses"].clone();
                expected["trust_basis"] = v["trust_basis"].clone();
            } else {
                expected["error_code"] = json!(code);
            }
            json!({"name": k.name, "description": k.description, "input": input, "expected": expected})
        })
        .collect();
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "version": "keywitness-test-vectors-v0",
            "format": "Each input is one call of the JSON verifier (crates/verify): host, cert (base64 DER leaf), evidence \
                       (base64 bundle from /.well-known/keywitness), now (unix seconds), webpki_ok (the browser's own CA \
                       check passed), trust_json (trust configuration), state (empty: a fresh client). A conforming verifier \
                       must reach the same ok value and, when refusing, the same error_code.",
            "cases": out,
        }))
        .unwrap()
    );
}

/// Stable error code: the error's variant path, e.g. "Checkpoint(Quorum { .. })" -> "Checkpoint.Quorum".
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
    parts.join(".")
}
