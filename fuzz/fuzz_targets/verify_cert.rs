#![no_main]
//! Full certificate-key verification with the real public trust anchors and an empty store.
//! Input: u16 BE cert length, cert DER, evidence. Seeds are the live site's cert + proof, so
//! mutations reach signature, Merkle and policy checks. Must never panic or accept a mutation
//! of the seed that changes the bound key.
use keywitness_client::{verify_certificate, ClientPolicy, SeenStore};
use libfuzzer_sys::fuzz_target;
use std::sync::{Mutex, OnceLock};

fn policy() -> &'static ClientPolicy {
    static P: OnceLock<ClientPolicy> = OnceLock::new();
    P.get_or_init(|| {
        let path = std::env::var("KEYWITNESS_FUZZ_TRUST").unwrap_or_else(|_| "../lab/public-secrets/trust-dv.json".into());
        ClientPolicy::load(&path).expect("set KEYWITNESS_FUZZ_TRUST to a trust file")
    })
}

fuzz_target!(|data: &[u8]| {
    if data.len() < 2 {
        return;
    }
    let n = u16::from_be_bytes([data[0], data[1]]) as usize;
    let rest = &data[2..];
    if n > rest.len() {
        return;
    }
    let (cert, ev) = rest.split_at(n);
    let now = std::env::var("KEYWITNESS_FUZZ_NOW").ok().and_then(|s| s.parse().ok()).unwrap_or(0);
    let store = Mutex::new(SeenStore::open(None));
    let _ = verify_certificate(policy(), &store, "keywitness.clm.mt", cert, ev, now, true);
});
