//! KeyWitness transparency log service.
//!
//! The log operator is untrusted for correctness: it sequences submitted events
//! (after validating them itself), and periodically asks the witnesses to
//! cosign a checkpoint. Only checkpoints that reach the witness quorum are
//! *published*; evidence bundles are served only for published checkpoints.

use keywitness_crypto::{Digest32, SigningKey};
use keywitness_protocol::api::*;
use keywitness_protocol::hexfmt::*;
use keywitness_protocol::*;
use keywitness_transparency::c2sp::{self, ExternalPolicy, NoteSignature, Vkey};
use keywitness_transparency::{sign_checkpoint, verify_dcv, verify_signed_checkpoint, DcvPolicy, LogState, WitnessPolicy};
use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Json, Response};
use axum::routing::{get, post};
use axum::Router;
use clap::Parser;
use serde::Deserialize;
use serde_json::json;
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Parser, Debug)]
struct Args {
    #[arg(long, env = "LISTEN", default_value = "0.0.0.0:8000")]
    listen: String,
    #[arg(long, env = "ORIGIN")]
    origin: String,
    #[arg(long, env = "KEY_FILE")]
    key_file: String,
    /// Comma-separated witness base URLs.
    #[arg(long, env = "WITNESS_URLS")]
    witness_urls: String,
    /// Client trust config (to check the witness quorum before publishing).
    #[arg(long, env = "TRUST_FILE")]
    trust_file: String,
    #[arg(long, env = "INTERVAL_SECS", default_value_t = 5)]
    interval_secs: u64,
    #[arg(long, env = "STATE_DIR", default_value = "/var/lib/keywitness")]
    state_dir: String,
    /// Optional genesis event to submit when the log is empty.
    #[arg(long, env = "BOOTSTRAP_FILE")]
    bootstrap_file: Option<String>,
    /// Ed25519 key (hex `suite || seed`) that signs the checkpoint as a C2SP signed note, for
    /// external witnesses. Must not be the log's KeyWitness key.
    #[arg(long, env = "NOTE_KEY_FILE")]
    note_key_file: Option<String>,
    /// External C2SP witnesses: comma-separated `<cosigner name> <submission prefix URL>` pairs.
    /// Their verifier keys and quorum come from the trust file.
    #[arg(long, env = "EXTERNAL_WITNESS_URLS", default_value = "")]
    external_witness_urls: String,
}

struct ExtWitness {
    vkey: Vkey,
    url: String,
    /// Latest tree size this witness cosigned for our origin.
    size: u64,
    /// Latest cosignature: (size, root, signature, timestamp).
    cached: Option<(u64, Digest32, NoteSignature, u64)>,
    last_error: Option<String>,
}

struct WitnessStatus {
    url: String,
    size: u64,
    last_ok: Option<u64>,
    last_error: Option<String>,
}

struct Inner {
    working: LogState,
    published: Option<(LogState, SignedCheckpoint)>,
    witnesses: Vec<WitnessStatus>,
    external: Vec<ExtWitness>,
    /// The published checkpoint as a C2SP signed note (log note signature + external cosignatures).
    published_note: Option<String>,
    entries_file: String,
}

#[derive(Clone)]
struct App {
    inner: Arc<Mutex<Inner>>,
    key: Arc<SigningKey>,
    note_key: Option<Arc<SigningKey>>,
    policy: Arc<WitnessPolicy>,
    http: reqwest::Client,
}

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()
}

fn err(code: StatusCode, msg: impl ToString) -> Response {
    (code, msg.to_string()).into_response()
}

fn append_entry_file(path: &str, se: &SignedEvent) -> std::io::Result<()> {
    use std::io::Write;
    let mut f = std::fs::OpenOptions::new().create(true).append(true).open(path)?;
    let b = se.encode();
    f.write_all(&(b.len() as u32).to_be_bytes())?;
    f.write_all(&b)?;
    f.sync_data()
}

fn load_entries(path: &str) -> Vec<SignedEvent> {
    let Ok(b) = std::fs::read(path) else { return vec![] };
    let mut r = Reader::new(&b);
    let mut v = vec![];
    while !r.is_empty() {
        match r.opaque32().ok().and_then(|x| SignedEvent::decode_exact(x).ok()) {
            Some(e) => v.push(e),
            None => break, // torn final write: ignore the partial record
        }
    }
    v
}

async fn submit(State(app): State<App>, body: Bytes) -> Response {
    let se = match SignedEvent::decode_exact(&body) {
        Ok(s) => s,
        Err(e) => return err(StatusCode::BAD_REQUEST, format!("decode: {e}")),
    };
    match accept(&app, se).await {
        Ok(v) => Json(v).into_response(),
        Err((c, m)) => err(c, m),
    }
}

/// Domain-control validation at submission: Genesis/BindFinalize entries must carry a
/// quorum of witness domain attestations. Missing ones are requested from the witnesses
/// (each checks DNS from its own vantage point). Sequencing then never touches DNS, so a
/// DNS change cannot stall the log or split the witnesses.
async fn collect_attestations(app: &App, domain: &DnsName, se: &mut SignedEvent) -> Result<usize, String> {
    let dcv = DcvPolicy { witnesses: app.policy.witnesses.clone(), quorum: app.policy.quorum };
    if let Ok(n) = verify_dcv(&dcv, domain, se) {
        return Ok(n);
    }
    let urls: Vec<String> = app.inner.lock().unwrap().witnesses.iter().map(|w| w.url.clone()).collect();
    let body = SignedEvent { dcv: vec![], ..se.clone() }.encode();
    let mut futs = vec![];
    for u in urls {
        let (http, body) = (app.http.clone(), body.clone());
        futs.push(tokio::spawn(async move {
            let r = http.post(format!("{u}/v0/attest-domain")).body(body).send().await.map_err(|e| format!("{u}: {e}"))?;
            let ok = r.status().is_success();
            let b = r.bytes().await.unwrap_or_default();
            if !ok {
                return Err(format!("{u}: {}", String::from_utf8_lossy(&b)));
            }
            DomainAttestation::decode_exact(&b).map_err(|e| format!("{u}: {e}"))
        }));
    }
    let mut atts: Vec<DomainAttestation> = vec![];
    let mut errs = vec![];
    for f in futs {
        match f.await {
            Ok(Ok(a)) => atts.push(a),
            Ok(Err(e)) => errs.push(e),
            Err(e) => errs.push(e.to_string()),
        }
    }
    atts.sort_by(|a, b| a.witness_key_id.cmp(&b.witness_key_id));
    atts.dedup_by(|a, b| a.witness_key_id == b.witness_key_id);
    se.dcv = atts;
    verify_dcv(&dcv, domain, se).map_err(|e| format!("{e}; witness refusals: {errs:?}"))
}

async fn accept(app: &App, mut se: SignedEvent) -> Result<serde_json::Value, (StatusCode, String)> {
    let domain = {
        let g = app.inner.lock().unwrap();
        g.working.validate(&se).map_err(|e| (StatusCode::UNPROCESSABLE_ENTITY, format!("rejected: {e}")))?;
        match &se.event.body {
            EventBody::Genesis { domain, .. } => Some(domain.clone()),
            EventBody::BindFinalize => g.working.records.get(&se.event.identity).map(|r| r.state.domain.clone()),
            _ => None,
        }
    };
    match &domain {
        Some(d) => {
            let n = collect_attestations(app, d, &mut se)
                .await
                .map_err(|e| (StatusCode::UNPROCESSABLE_ENTITY, format!("domain control not validated: {e}")))?;
            tracing::info!(domain = d.as_str(), attestations = n, "domain control validated");
        }
        None if !se.dcv.is_empty() => return Err((StatusCode::UNPROCESSABLE_ENTITY, "unexpected attestations".into())),
        None => {}
    }
    let mut g = app.inner.lock().unwrap();
    // Re-validate: the log may have advanced while attestations were collected.
    g.working.validate(&se).map_err(|e| (StatusCode::UNPROCESSABLE_ENTITY, format!("rejected: {e}")))?;
    append_entry_file(&g.entries_file, &se).map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("persist: {e}")))?;
    let idx = g.working.append(se.clone()).expect("validated");
    tracing::info!(index = idx, kind = se.event.body.name(), "accepted event");
    Ok(json!({"index": idx, "identity": hex::encode(se.identity_id()), "seq": se.event.seq}))
}

async fn checkpoint(State(app): State<App>) -> Response {
    match &app.inner.lock().unwrap().published {
        Some((_, sc)) => sc.encode().into_response(),
        None => err(StatusCode::SERVICE_UNAVAILABLE, "no published checkpoint yet"),
    }
}

async fn checkpoint_note(State(app): State<App>) -> Response {
    match &app.inner.lock().unwrap().published_note {
        Some(n) => ([(axum::http::header::CONTENT_TYPE, "text/plain; charset=utf-8")], n.clone()).into_response(),
        None => err(StatusCode::NOT_FOUND, "no C2SP checkpoint (no note key configured or nothing published)"),
    }
}

async fn evidence(State(app): State<App>, Path(id): Path<String>) -> Response {
    let Ok(id) = d32_from_hex(&id) else { return err(StatusCode::BAD_REQUEST, "id") };
    let g = app.inner.lock().unwrap();
    let Some((snap, sc)) = &g.published else { return err(StatusCode::SERVICE_UNAVAILABLE, "no checkpoint") };
    match snap.evidence(&id, sc) {
        Some(b) => b.encode().into_response(),
        None => err(StatusCode::NOT_FOUND, "unknown identity at published checkpoint"),
    }
}

fn state_json(st: &IdentityState) -> serde_json::Value {
    json!({
        "identity_id": hex::encode(st.identity_id),
        "domain": st.domain.as_str(),
        "seq": st.seq,
        "head": hex::encode(st.head),
        "threshold": st.threshold,
        "controllers": st.controllers.iter().map(hex::encode).collect::<Vec<_>>(),
        "authority_head": hex::encode(st.authority_head),
        "status": st.status.name(),
        "last_timestamp": st.last_timestamp,
        "op_keys": st.op_keys.iter().map(|k| json!({
            "spki_sha256": hex::encode(k.spki_hash), "suite": k.suite,
            "not_before": k.not_before, "not_after": k.not_after})).collect::<Vec<_>>(),
    })
}

async fn state(State(app): State<App>, Path(id): Path<String>) -> Response {
    let Ok(id) = d32_from_hex(&id) else { return err(StatusCode::BAD_REQUEST, "id") };
    let g = app.inner.lock().unwrap();
    match g.working.records.get(&id) {
        Some(r) => Json(state_json(&r.state)).into_response(),
        None => err(StatusCode::NOT_FOUND, "unknown identity"),
    }
}

async fn history(State(app): State<App>, Path(id): Path<String>) -> Response {
    let Ok(id) = d32_from_hex(&id) else { return err(StatusCode::BAD_REQUEST, "id") };
    let g = app.inner.lock().unwrap();
    encode_events(&g.working.history(&id)).into_response()
}

#[derive(Deserialize)]
struct From {
    from: Option<u64>,
}

const ENTRIES_PAGE: usize = 1000;

async fn entries(State(app): State<App>, Query(q): Query<From>) -> Response {
    let g = app.inner.lock().unwrap();
    // Paged (public endpoint): at most ENTRIES_PAGE entries per request.
    let from = q.from.unwrap_or(0).min(g.working.size()) as usize;
    let to = (from + ENTRIES_PAGE).min(g.working.entries.len());
    encode_events(&g.working.entries[from..to]).into_response()
}

async fn status(State(app): State<App>) -> Response {
    let g = app.inner.lock().unwrap();
    let published = g.published.as_ref().map(|(_, sc)| {
        json!({
            "size": sc.checkpoint.size, "timestamp": sc.checkpoint.timestamp,
            "log_root": hex::encode(sc.checkpoint.log_root), "state_root": hex::encode(sc.checkpoint.state_root),
            "state_count": sc.checkpoint.state_count,
            "cosigners": sc.cosignatures.iter().map(|c| hex::encode(&c.witness_key_id[..8])).collect::<Vec<_>>(),
            "age_secs": now().saturating_sub(sc.checkpoint.timestamp),
        })
    });
    let events: Vec<_> = g
        .working
        .entries
        .iter()
        .enumerate()
        .rev()
        .take(50)
        .map(|(i, e)| json!({"index": i, "kind": e.event.body.name(), "identity": hex::encode(&e.identity_id()[..8]),
            "seq": e.event.seq, "timestamp": e.event.timestamp, "approvals": e.approvals.len()}))
        .collect();
    Json(json!({
        "origin": g.working.origin,
        "size": g.working.size(),
        "published": published,
        "identities": g.working.records.values().map(|r| state_json(&r.state)).collect::<Vec<_>>(),
        "witnesses": g.witnesses.iter().map(|w| json!({"url": w.url, "size": w.size, "last_ok": w.last_ok, "last_error": w.last_error})).collect::<Vec<_>>(),
        "note_vkey": app.note_key.as_ref().map(|k| note_vkey(&g.working.origin, k)),
        "external_witnesses": g.external.iter().map(|w| json!({"name": w.vkey.name, "url": w.url, "size": w.size,
            "last_cosigned": w.cached.as_ref().map(|c| c.3), "last_error": w.last_error})).collect::<Vec<_>>(),
        "recent_events": events,
    }))
    .into_response()
}

fn note_vkey(origin: &str, k: &SigningKey) -> String {
    Vkey::new(origin, c2sp::TYPE_ED25519, k.public_key().bytes.as_slice().try_into().expect("Ed25519 note key"))
        .expect("origin is a valid key name")
        .encode()
}

/// c2sp.org/tlog-witness: ask each external witness to cosign (origin, size, root), with a
/// consistency proof from the size it last cosigned. A cosignature is reused while the tree is
/// unchanged and it is younger than half the clients' maximum age. Returns the note and the
/// valid cosignatures.
async fn external_round(app: &App, cp: &Checkpoint, snap: &LogState) -> (Option<String>, Vec<NoteSignature>) {
    let Some(nk) = &app.note_key else { return (None, vec![]) };
    let text = c2sp::checkpoint_text(cp);
    let log_sig = c2sp::sign_note(&cp.origin, nk, &text).expect("note signature");
    let signed = c2sp::note(&text, std::slice::from_ref(&log_sig));
    let refresh = app.policy.external.max_age / 2;
    let jobs: Vec<_> = app.inner.lock().unwrap().external.iter().enumerate().map(|(i, w)| (i, w.vkey.clone(), w.url.clone(), w.size, w.cached.clone())).collect();
    let mut futs = vec![];
    for (i, vkey, url, size, cached) in jobs {
        if let Some(c) = cached.filter(|c| c.0 == cp.size && c.1 == cp.log_root && now().saturating_sub(c.3) < refresh) {
            futs.push(tokio::spawn(async move { (i, Ok(c), size) }));
            continue;
        }
        let (app, text, signed, cp_size, root, snap) = (app.clone(), text.clone(), signed.clone(), cp.size, cp.log_root, snap.clone());
        futs.push(tokio::spawn(async move {
            let mut from = size;
            for _attempt in 0..2 {
                if from > cp_size {
                    return (i, Err(format!("witness has size {from} > ours {cp_size}")), from);
                }
                let proof = if from == 0 || from >= cp_size { vec![] } else { snap.consistency_proof(from) };
                let body = c2sp::add_checkpoint_body(from, &proof, &signed);
                let r = app.http.post(format!("{}/add-checkpoint", url.trim_end_matches('/'))).body(body).send().await;
                match r {
                    Ok(resp) if resp.status().is_success() => {
                        let t = resp.text().await.unwrap_or_default();
                        for l in t.lines() {
                            let Ok(s) = NoteSignature::parse_line(l) else { continue };
                            if s.name == vkey.name && s.id == vkey.id {
                                return match c2sp::verify(&vkey, &text, &s) {
                                    Ok(ts) => (i, Ok((cp_size, root, s, ts)), cp_size),
                                    Err(e) => (i, Err(format!("cosignature: {e}")), from),
                                };
                            }
                        }
                        return (i, Err("no cosignature from the expected key".into()), from);
                    }
                    Ok(resp) if resp.status() == StatusCode::CONFLICT => {
                        let b = resp.text().await.unwrap_or_default();
                        from = b.trim().parse().unwrap_or(u64::MAX);
                    }
                    Ok(resp) => {
                        let st = resp.status();
                        return (i, Err(format!("{st}: {}", resp.text().await.unwrap_or_default().trim())), from);
                    }
                    Err(e) => return (i, Err(format!("unreachable: {e}")), from),
                }
            }
            (i, Err("size negotiation failed".into()), from)
        }));
    }
    let mut sigs = vec![log_sig];
    let mut ext = vec![];
    let mut results = vec![];
    for f in futs {
        if let Ok(r) = f.await {
            results.push(r);
        }
    }
    let mut g = app.inner.lock().unwrap();
    for (i, r, size) in results {
        let w = &mut g.external[i];
        match r {
            Ok(c) => {
                w.size = size;
                w.last_error = None;
                ext.push(c.2.clone());
                w.cached = Some(c);
            }
            Err(e) => {
                if size != u64::MAX {
                    w.size = size;
                }
                w.last_error = Some(e);
            }
        }
    }
    sigs.extend(ext.iter().cloned());
    (Some(c2sp::note(&text, &sigs)), ext)
}

/// One sequencing round: checkpoint the working log and collect cosignatures.
async fn round(app: &App) {
    let (cp, sig, reqs) = {
        let g = app.inner.lock().unwrap();
        let cp = g.working.checkpoint(now());
        let sig = sign_checkpoint(&app.key, &cp);
        let reqs: Vec<(usize, String, u64)> = g.witnesses.iter().enumerate().map(|(i, w)| (i, w.url.clone(), w.size)).collect();
        (cp, sig, reqs)
    };
    let snapshot = app.inner.lock().unwrap().working.clone();
    if snapshot.size() != cp.size {
        return; // raced with a submission; try next round
    }
    let mut futs = vec![];
    for (i, url, size) in reqs {
        let app = app.clone();
        let (cp, sig, snap) = (cp.clone(), sig.clone(), snapshot.clone());
        futs.push(tokio::spawn(async move {
            let mut from = size.min(snap.size());
            for _attempt in 0..2 {
                let req = AddCheckpoint {
                    old_size: from,
                    entries: snap.entries[from as usize..].to_vec(),
                    checkpoint: cp.clone(),
                    log_signature: sig.clone(),
                };
                let r = app.http.post(format!("{url}/v0/add-checkpoint")).body(req.encode()).send().await;
                match r {
                    Ok(resp) if resp.status().is_success() => {
                        let b = resp.bytes().await.unwrap_or_default();
                        return (i, Cosignature::decode_exact(&b).map_err(|e| e.to_string()), snap.size());
                    }
                    Ok(resp) if resp.status() == StatusCode::CONFLICT => {
                        let b = resp.bytes().await.unwrap_or_default();
                        from = std::str::from_utf8(&b).ok().and_then(|s| s.trim().parse().ok()).unwrap_or(0).min(snap.size());
                        continue;
                    }
                    Ok(resp) => {
                        let s = resp.status();
                        let t = resp.text().await.unwrap_or_default();
                        return (i, Err(format!("{s}: {t}")), from);
                    }
                    Err(e) => return (i, Err(format!("unreachable: {e}")), from),
                }
            }
            (i, Err("size negotiation failed".into()), from)
        }));
    }
    let mut sc = SignedCheckpoint { checkpoint: cp.clone(), log_signature: sig, cosignatures: vec![], external: vec![] };
    let mut results = vec![];
    for f in futs {
        if let Ok(r) = f.await {
            results.push(r);
        }
    }
    let (note, ext) = external_round(app, &cp, &snapshot).await;
    sc.external = ext.iter().map(|s| s.to_external()).collect();
    let mut g = app.inner.lock().unwrap();
    for (i, r, size) in results {
        let w = &mut g.witnesses[i];
        match r {
            Ok(c) => {
                w.size = size;
                w.last_ok = Some(cp.timestamp);
                w.last_error = None;
                sc.cosignatures.push(c);
            }
            Err(e) => {
                w.last_error = Some(e);
            }
        }
    }
    let verified = verify_signed_checkpoint(&sc, &app.policy)
        .and_then(|n| c2sp::verify_external(&sc, &app.policy.external, now()).map(|e| (n, e)));
    match verified {
        Ok((n, e)) => {
            tracing::debug!(size = cp.size, cosigs = n, external = e, "published checkpoint");
            g.published = Some((snapshot, sc));
            g.published_note = note;
        }
        Err(e) => tracing::warn!(size = cp.size, "checkpoint not published: {e}"),
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // reqwest is built with rustls (workspace feature unification): select AWS-LC.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    tracing_subscriber::fmt().with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into())).init();
    let a = Args::parse();
    let key = SigningKey::from_secret_bytes(&hex::decode(std::fs::read_to_string(&a.key_file)?.trim())?)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let trust: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&a.trust_file)?)?;
    let policy = WitnessPolicy {
        origin: a.origin.clone(),
        log_key: key.public_key().clone(),
        witnesses: trust["witnesses"].as_array().unwrap().iter().map(|w| pk_from_hex(w.as_str().unwrap()).unwrap()).collect(),
        quorum: trust["quorum"].as_u64().unwrap() as u8,
        required: trust["required_witnesses"]
            .as_array()
            .map(|a| a.iter().map(|w| pk_from_hex(w.as_str().unwrap_or_default())).collect::<Result<Vec<_>, _>>())
            .transpose()?
            .unwrap_or_default(),
        external: ExternalPolicy {
            cosigners: trust["external_witnesses"]
                .as_array()
                .map(|a| a.iter().map(|v| Vkey::parse(v.as_str().unwrap_or_default())).collect::<Result<Vec<_>, _>>())
                .transpose()
                .map_err(|e| anyhow::anyhow!("external_witnesses: {e}"))?
                .unwrap_or_default(),
            quorum: trust["external_quorum"].as_u64().unwrap_or(0) as u8,
            max_age: trust["max_external_age_secs"].as_u64().unwrap_or(3600),
            max_skew: trust["max_clock_skew_secs"].as_u64().unwrap_or(60),
        },
    };
    let note_key = match &a.note_key_file {
        Some(f) => {
            let k = SigningKey::from_secret_bytes(&hex::decode(std::fs::read_to_string(f)?.trim())?).map_err(|e| anyhow::anyhow!("{e}"))?;
            anyhow::ensure!(k.suite() == keywitness_crypto::Suite::Ed25519, "NOTE_KEY_FILE must be an Ed25519 key");
            anyhow::ensure!(k.public_key() != key.public_key(), "NOTE_KEY_FILE must not be the log key");
            tracing::info!(vkey = %note_vkey(&a.origin, &k), "C2SP checkpoint note key");
            Some(Arc::new(k))
        }
        None => None,
    };
    let mut external = vec![];
    for pair in a.external_witness_urls.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        let (name, url) = pair.split_once(' ').ok_or_else(|| anyhow::anyhow!("EXTERNAL_WITNESS_URLS: expected '<name> <url>'"))?;
        let vkey = policy
            .external
            .cosigners
            .iter()
            .find(|v| v.name == name && v.sig_type == c2sp::TYPE_COSIG_V1)
            .ok_or_else(|| anyhow::anyhow!("external witness {name} is not in the trust file"))?
            .clone();
        external.push(ExtWitness { vkey, url: url.trim().into(), size: 0, cached: None, last_error: None });
    }
    anyhow::ensure!(policy.external.quorum == 0 || note_key.is_some(), "external_quorum needs NOTE_KEY_FILE");
    anyhow::ensure!(external.len() >= policy.external.quorum as usize, "fewer external witness URLs than external_quorum");
    std::fs::create_dir_all(&a.state_dir)?;
    let entries_file = format!("{}/entries.bin", a.state_dir);
    let mut working = LogState::new(&a.origin);
    let stored = load_entries(&entries_file);
    for e in stored {
        working.append(e).map_err(|e| anyhow::anyhow!("stored log invalid: {e}"))?;
    }
    tracing::info!(size = working.size(), "log replayed from disk");
    let bootstrap = match (&a.bootstrap_file, working.size()) {
        (Some(b), 0) => Some(SignedEvent::decode_exact(&std::fs::read(b)?)?),
        _ => None,
    };
    let witnesses = a
        .witness_urls
        .split(',')
        .filter(|s| !s.is_empty())
        .map(|u| WitnessStatus { url: u.trim().to_string(), size: 0, last_ok: None, last_error: None })
        .collect();
    let _ = Digest32::default();
    let app = App {
        inner: Arc::new(Mutex::new(Inner { working, published: None, witnesses, external, published_note: None, entries_file })),
        key: Arc::new(key),
        note_key,
        policy: Arc::new(policy),
        http: reqwest::Client::builder().timeout(Duration::from_secs(5)).build()?,
    };
    if let Some(g) = bootstrap {
        // Same path as any submission (domain attestations from the witnesses); retry
        // until the witnesses are up.
        let app = app.clone();
        tokio::spawn(async move {
            loop {
                match accept(&app, g.clone()).await {
                    Ok(_) => break tracing::info!("bootstrapped genesis"),
                    Err((_, e)) => tracing::warn!("bootstrap genesis not yet accepted: {e}"),
                }
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        });
    }
    let bg = app.clone();
    let interval = a.interval_secs;
    tokio::spawn(async move {
        loop {
            round(&bg).await;
            tokio::time::sleep(Duration::from_secs(interval)).await;
        }
    });
    let router = Router::new()
        .route("/v0/submit", post(submit))
        .route("/v0/checkpoint", get(checkpoint))
        .route("/v0/checkpoint.note", get(checkpoint_note))
        .route("/v0/evidence/{id}", get(evidence))
        .route("/v0/state/{id}", get(state))
        .route("/v0/history/{id}", get(history))
        .route("/v0/entries", get(entries))
        .route("/v0/status", get(status))
        .route("/healthz", get(|| async { "ok" }))
        .with_state(app);
    let l = tokio::net::TcpListener::bind(&a.listen).await?;
    tracing::info!("keywitness-log listening on {}", a.listen);
    axum::serve(l, router).await?;
    Ok(())
}
