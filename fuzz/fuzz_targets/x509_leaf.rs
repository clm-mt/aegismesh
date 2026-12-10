#![no_main]
//! Certificate reader, key classifier, PEM and base64 decoders: no panics on any input.
use keywitness_protocol::{op_key_kind, x509};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Some(l) = x509::leaf(data) {
        assert!(l.spki_der.len() <= data.len());
        let _ = op_key_kind(l.spki_der);
    }
    let _ = op_key_kind(data);
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = x509::pem_certs(s);
        if let Some(b) = x509::b64(s) {
            // Round trip through our encoder must be stable.
            assert_eq!(x509::b64(&x509::b64_encode(&b)).as_deref(), Some(&b[..]));
        }
    }
});
