#![no_main]
//! Evidence bundle decoder: no panics, and canonical (decode → encode is the identity).
use aegis_protocol::codec::{Decode, Encode};
use aegis_protocol::EvidenceBundle;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(b) = EvidenceBundle::decode_exact(data) {
        assert_eq!(b.encode(), data, "non-canonical encoding accepted");
    }
});
