//! KeyWitness verification for ordinary browsers, as one pure JSON-in/JSON-out function.
//!
//! The browser keeps doing TLS itself (native networking, HTTP/2/3, forms, websockets).
//! For an KeyWitness site it hands this function the leaf certificate it received and the
//! evidence the site publishes at `/.well-known/keywitness`; the answer is "this key is the
//! one the witness-confirmed identity for this domain currently authorises" or a reason.
//!
//! Input:  {"host","cert" (base64 DER leaf),"evidence" (base64),"trust" (path),"store" (path),
//!          "webpki_ok" (bool: the browser's own CA validation passed),"now"?}
//! Output: {"ok":true,"identity","witnesses","trust_basis","key_kind","evidence_age","state_seq","key_not_after"}
//!      or {"ok":false,"error","explain"}

use keywitness_client::{explain, unix_now, verify_certificate, ClientPolicy, SeenStore};
use keywitness_protocol::x509::b64;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};

/// Stores are shared per path inside one process (Android keeps the library loaded).
fn store(path: &str) -> Arc<Mutex<SeenStore>> {
    static S: OnceLock<Mutex<HashMap<String, Arc<Mutex<SeenStore>>>>> = OnceLock::new();
    let m = S.get_or_init(Default::default);
    let mut g = m.lock().unwrap();
    g.entry(path.to_string())
        .or_insert_with(|| Arc::new(Mutex::new(SeenStore::open((!path.is_empty()).then(|| path.to_string())))))
        .clone()
}

fn fail(e: impl std::fmt::Display) -> Value {
    let e = e.to_string();
    json!({"ok": false, "explain": explain(&e), "error": e})
}

pub fn verify(input: &Value) -> Value {
    let s = |k: &str| input.get(k).and_then(Value::as_str).unwrap_or("");
    // Browser add-ons: trust config and state travel inline ("trust_json", "state"); the updated
    // state comes back in the answer's "state" for the caller to keep.
    if let Some(state) = input.get("state").and_then(Value::as_str) {
        let policy = match ClientPolicy::from_json(s("trust_json")) {
            Ok(p) => p,
            Err(e) => return fail(format!("trust configuration: {e}")),
        };
        let st = Mutex::new(SeenStore::from_json(state));
        let mut out = run(&policy, &st, input);
        out["state"] = Value::String(st.lock().unwrap().to_json());
        return out;
    }
    let policy = match ClientPolicy::load(s("trust")) {
        Ok(p) => p,
        Err(e) => return fail(format!("trust configuration: {e}")),
    };
    run(&policy, &store(s("store")), input)
}

fn run(policy: &ClientPolicy, st: &Mutex<SeenStore>, input: &Value) -> Value {
    let s = |k: &str| input.get(k).and_then(Value::as_str).unwrap_or("");
    let (Some(cert), Some(ev)) = (b64(s("cert")), b64(s("evidence"))) else {
        return fail("MalformedEvidence: bad base64");
    };
    let now = input.get("now").and_then(Value::as_u64).unwrap_or_else(unix_now);
    let webpki_ok = input.get("webpki_ok").and_then(Value::as_bool).unwrap_or(false);
    match verify_certificate(policy, st, &s("host").to_ascii_lowercase(), &cert, &ev, now, webpki_ok) {
        Ok(v) => json!({
            "ok": true,
            "identity": hex::encode(v.identity_id),
            "domain": v.domain,
            "witnesses": v.cosignatures,
            "trust_basis": v.trust_basis,
            "key_kind": v.key_suite.name(),
            "key_not_after": v.key_not_after,
            "evidence_age": v.checkpoint_age,
            "state_seq": v.state_seq,
        }),
        Err(e) => fail(format!("{e:?}")),
    }
}

pub fn verify_json(input: &str) -> String {
    match serde_json::from_str::<Value>(input) {
        Ok(v) => verify(&v),
        Err(e) => fail(format!("bad request: {e}")),
    }
    .to_string()
}

/// Android: `fulguris.network.KeyWitness.nativeVerify(String): String`.
#[cfg(feature = "jni")]
#[no_mangle]
pub extern "system" fn Java_fulguris_network_KeyWitness_nativeVerify<'l>(
    mut env: jni::JNIEnv<'l>,
    _class: jni::objects::JClass<'l>,
    input: jni::objects::JString<'l>,
) -> jni::sys::jstring {
    let req: String = match env.get_string(&input) {
        Ok(s) => s.into(),
        Err(_) => return std::ptr::null_mut(),
    };
    let out = std::panic::catch_unwind(|| verify_json(&req)).unwrap_or_else(|_| fail("internal error").to_string());
    env.new_string(out).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut())
}

/// WebAssembly (wasm32-wasip1 reactor) entry points for the KeyWitness Firefox add-on:
/// `keywitness_alloc(len) -> ptr`, write the UTF-8 request there, `keywitness_verify(ptr, len) -> ptr` of
/// a 4-byte little-endian length followed by the UTF-8 answer; `keywitness_free(ptr, len)` either buffer.
#[cfg(target_family = "wasm")]
mod wasm {
    #[no_mangle]
    pub extern "C" fn keywitness_alloc(len: usize) -> *mut u8 {
        let mut v = Vec::<u8>::with_capacity(len);
        let p = v.as_mut_ptr();
        std::mem::forget(v);
        p
    }
    #[no_mangle]
    pub unsafe extern "C" fn keywitness_free(ptr: *mut u8, len: usize) {
        drop(Vec::from_raw_parts(ptr, 0, len));
    }
    #[no_mangle]
    pub unsafe extern "C" fn keywitness_verify(ptr: *const u8, len: usize) -> *mut u8 {
        let req = String::from_utf8_lossy(std::slice::from_raw_parts(ptr, len)).into_owned();
        let out = super::verify_json(&req).into_bytes();
        let mut buf = Vec::with_capacity(4 + out.len());
        buf.extend_from_slice(&(out.len() as u32).to_le_bytes());
        buf.extend_from_slice(&out);
        let p = buf.as_mut_ptr();
        std::mem::forget(buf);
        p
    }
}
