#![no_main]
//! Browser-facing JSON entry point (desktop helper stdin, Android JNI): no panics.
//! "trust" and "store" are pinned so the fuzzer cannot make the verifier touch arbitrary files.
use libfuzzer_sys::fuzz_target;
use serde_json::Value;

fuzz_target!(|data: &[u8]| {
    let Ok(s) = std::str::from_utf8(data) else { return };
    match serde_json::from_str::<Value>(s) {
        Ok(Value::Object(mut m)) => {
            let trust = std::env::var("KEYWITNESS_FUZZ_TRUST").unwrap_or_else(|_| "../lab/public-secrets/trust-dv.json".into());
            m.insert("trust".into(), Value::String(trust));
            m.insert("store".into(), Value::String(String::new()));
            let _ = keywitness_verify::verify(&Value::Object(m));
        }
        _ => {
            if !s.contains("\"trust\"") && !s.contains("\"store\"") {
                let _ = keywitness_verify::verify_json(s);
            }
        }
    }
});
