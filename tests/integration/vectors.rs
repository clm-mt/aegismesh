//! The published test vectors (test-vectors/v0/vectors.json) still give their expected verdicts.
//! A change that alters any verdict must regenerate the vectors deliberately.

use serde_json::Value;

#[test]
fn published_vectors_hold() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../test-vectors/v0/vectors.json");
    let v: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let cases = v["cases"].as_array().unwrap();
    assert!(cases.len() >= 32);
    for c in cases {
        let out = keywitness_verify::verify(&c["input"]);
        let exp = &c["expected"];
        assert_eq!(out["ok"], exp["ok"], "{}: {out}", c["name"]);
        if exp["ok"] == true {
            for k in ["identity", "witnesses", "trust_basis"] {
                assert_eq!(out[k], exp[k], "{}: {k}", c["name"]);
            }
        } else {
            let code = error_code(out["error"].as_str().unwrap());
            assert_eq!(code, exp["error_code"].as_str().unwrap(), "{}", c["name"]);
        }
    }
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
    if parts.first().map(String::as_str) == Some("MalformedEvidence") {
        parts.truncate(1);
    }
    parts.join(".")
}
