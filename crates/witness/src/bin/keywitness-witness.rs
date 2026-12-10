//! KeyWitness witness service.
//!
//! Persistence: every accepted batch of entries is appended (length-prefixed)
//! to `entries.bin` and the last cosigned checkpoint is written to
//! `last.bin` (write-then-rename). On restart the replica is rebuilt by
//! replaying `entries.bin` through the same validation code; `last.bin`
//! restores the time-regression guard.

use keywitness_crypto::SigningKey;
use keywitness_protocol::api::AddCheckpoint;
use keywitness_protocol::hexfmt::{pk_from_hex, pk_to_hex};
use keywitness_protocol::*;
use keywitness_transparency::DcvPolicy;
use keywitness_witness::{DnsTxt, Fault, SkipValidation, Witness, WitnessError};
use axum::body::Bytes;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Json, Response};
use axum::routing::{get, post};
use axum::Router;
use clap::Parser;
use serde_json::json;
use std::io::Write;
use std::sync::{Arc, Mutex};

#[derive(Parser, Debug)]
struct Args {
    #[arg(long, env = "LISTEN", default_value = "0.0.0.0:8000")]
    listen: String,
    #[arg(long, env = "NAME", default_value = "witness")]
    name: String,
    /// Log origin (default: `origin` from TRUST_FILE).
    #[arg(long, env = "ORIGIN")]
    origin: Option<String>,
    #[arg(long, env = "KEY_FILE")]
    key_file: String,
    /// Log public key, hex (default: `log_key` from TRUST_FILE).
    #[arg(long, env = "LOG_KEY")]
    log_key: Option<String>,
    #[arg(long, env = "STATE_DIR", default_value = "/var/lib/keywitness")]
    state_dir: String,
    /// Enable the /lab/fault endpoint (laboratory only!).
    #[arg(long, env = "LAB_FAULTS", default_value_t = false)]
    lab_faults: bool,
    /// Domain-control validation for Genesis/BindFinalize: `dns` (default) or `skip`.
    /// `skip` removes the DNS bootstrap guarantee and is for isolated tests only.
    #[arg(long, env = "DOMAIN_VALIDATION", default_value = "dns")]
    domain_validation: String,
    /// Nameserver (IP or hostname) for `dns` validation; default: system resolver.
    #[arg(long, env = "DNS_SERVER")]
    dns_server: Option<String>,
    /// Trust file listing the witness set and quorum whose domain attestations are required.
    #[arg(long, env = "TRUST_FILE")]
    trust_file: Option<String>,
}

struct St {
    w: Witness,
    dir: String,
    name: String,
    lab_faults: bool,
    domain_validation: String,
    accepted: u64,
    refused: u64,
    last_error: Option<String>,
}

type App = Arc<Mutex<St>>;

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()
}

fn persist(dir: &str, new: &[SignedEvent], cp: &Checkpoint) -> std::io::Result<()> {
    let mut f = std::fs::OpenOptions::new().create(true).append(true).open(format!("{dir}/entries.bin"))?;
    for e in new {
        let b = e.encode();
        f.write_all(&(b.len() as u32).to_be_bytes())?;
        f.write_all(&b)?;
    }
    f.sync_data()?;
    let tmp = format!("{dir}/last.bin.tmp");
    std::fs::write(&tmp, cp.encode())?;
    std::fs::rename(tmp, format!("{dir}/last.bin"))
}

async fn add_checkpoint(State(app): State<App>, body: Bytes) -> Response {
    let req = match AddCheckpoint::decode_exact(&body) {
        Ok(r) => r,
        Err(e) => return (StatusCode::BAD_REQUEST, format!("decode: {e}")).into_response(),
    };
    let mut g = app.lock().unwrap();
    let before = g.w.size();
    let res = g.w.add_checkpoint(req.old_size, &req.entries, &req.checkpoint, &req.log_signature, now());
    match res {
        Ok(c) => {
            if g.w.fault == Fault::None {
                let new = &g.w.replica.entries[before as usize..];
                if let Err(e) = persist(&g.dir, new, &req.checkpoint) {
                    return (StatusCode::INTERNAL_SERVER_ERROR, format!("persist: {e}")).into_response();
                }
            }
            g.accepted += 1;
            g.last_error = None;
            c.encode().into_response()
        }
        Err(WitnessError::SizeMismatch { have, .. }) => (StatusCode::CONFLICT, have.to_string()).into_response(),
        Err(WitnessError::Offline) => (StatusCode::SERVICE_UNAVAILABLE, "offline").into_response(),
        Err(e) => {
            g.refused += 1;
            g.last_error = Some(e.to_string());
            tracing::warn!("refused checkpoint: {e}");
            (StatusCode::UNPROCESSABLE_ENTITY, e.to_string()).into_response()
        }
    }
}

/// Submission-time domain-control validation: live DNS check, then a signed attestation.
async fn attest_domain(State(app): State<App>, body: Bytes) -> Response {
    let se = match SignedEvent::decode_exact(&body) {
        Ok(s) => s,
        Err(e) => return (StatusCode::BAD_REQUEST, format!("decode: {e}")).into_response(),
    };
    // Resolve the target under the lock, query DNS without it, sign under it again.
    let (target, validator) = {
        let g = app.lock().unwrap();
        if g.w.fault == Fault::Offline {
            return (StatusCode::SERVICE_UNAVAILABLE, "offline").into_response();
        }
        (g.w.dcv_target(&se, now()), g.w.validator.clone())
    };
    let (d, id) = match target {
        Ok(t) => t,
        Err(e) => return (StatusCode::UNPROCESSABLE_ENTITY, e.to_string()).into_response(),
    };
    let check = tokio::task::spawn_blocking({
        let d = d.clone();
        move || validator.check(&d, &id)
    })
    .await
    .unwrap_or_else(|e| Err(e.to_string()));
    if let Err(e) = check {
        tracing::warn!(domain = d.as_str(), "domain attestation refused: {e}");
        return (StatusCode::UNPROCESSABLE_ENTITY, e).into_response();
    }
    let g = app.lock().unwrap();
    tracing::info!(domain = d.as_str(), identity = hex::encode(id), "domain control attested");
    keywitness_transparency::sign_domain_attestation(&g.w.key, &d, &id, now()).encode().into_response()
}

async fn status(State(app): State<App>) -> Response {
    let g = app.lock().unwrap();
    Json(json!({
        "name": g.name,
        "key_id": hex::encode(g.w.key.key_id()),
        "public_key": pk_to_hex(g.w.key.public_key()),
        "suite": g.w.key.suite().name(),
        "size": g.w.size(),
        "last_checkpoint": g.w.last.as_ref().map(|c| json!({"size": c.size, "timestamp": c.timestamp, "log_root": hex::encode(c.log_root)})),
        "fault": format!("{:?}", g.w.fault),
        "domain_validation": g.domain_validation,
        "dcv_quorum": g.w.dcv.as_ref().map(|p| p.quorum),
        "accepted": g.accepted,
        "refused": g.refused,
        "last_error": g.last_error,
    }))
    .into_response()
}

async fn fault(State(app): State<App>, body: String) -> Response {
    let mut g = app.lock().unwrap();
    if !g.lab_faults {
        return (StatusCode::FORBIDDEN, "fault injection disabled").into_response();
    }
    g.w.fault = match body.trim() {
        "none" => Fault::None,
        "offline" => Fault::Offline,
        "sign-anything" => Fault::SignAnything,
        _ => return (StatusCode::BAD_REQUEST, "none|offline|sign-anything").into_response(),
    };
    tracing::warn!("LAB FAULT INJECTION: {:?}", g.w.fault);
    format!("{:?}", g.w.fault).into_response()
}

/// Load the witness key, or create one (Ed25519) on first start: owner-only file, written
/// atomically, never overwritten.
fn load_or_create_key(path: &str) -> anyhow::Result<SigningKey> {
    match std::fs::read_to_string(path) {
        Ok(s) => SigningKey::from_secret_bytes(&hex::decode(s.trim())?).map_err(|e| anyhow::anyhow!("{e}")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            use std::os::unix::fs::OpenOptionsExt;
            let k = SigningKey::generate(keywitness_crypto::Suite::Ed25519).map_err(|e| anyhow::anyhow!("{e}"))?;
            let p = std::path::Path::new(path);
            if let Some(d) = p.parent() {
                std::fs::create_dir_all(d)?;
            }
            let tmp = p.with_extension("tmp");
            let _ = std::fs::remove_file(&tmp);
            let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp)?;
            f.write_all(hex::encode(k.to_secret_bytes()).as_bytes())?;
            f.sync_all()?;
            std::fs::hard_link(&tmp, p).map_err(|e| anyhow::anyhow!("{path}: {e}"))?; // fails if it appeared meanwhile
            std::fs::remove_file(&tmp)?;
            tracing::warn!("created a new witness key at {path}; back it up");
            Ok(k)
        }
        Err(e) => Err(anyhow::anyhow!("{path}: {e}")),
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt().with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into())).init();
    let a = Args::parse();
    let key = load_or_create_key(&a.key_file)?;
    tracing::info!(public_key = %pk_to_hex(key.public_key()), "witness key (give this to the log operator)");
    let trust: Option<serde_json::Value> = match &a.trust_file {
        Some(f) => Some(serde_json::from_str(&std::fs::read_to_string(f)?)?),
        None => None,
    };
    let from_trust = |k: &str| trust.as_ref().and_then(|t| t[k].as_str()).map(str::to_string);
    let origin = a.origin.clone().or_else(|| from_trust("origin")).ok_or_else(|| anyhow::anyhow!("ORIGIN or TRUST_FILE required"))?;
    let log_key = a.log_key.clone().or_else(|| from_trust("log_key")).ok_or_else(|| anyhow::anyhow!("LOG_KEY or TRUST_FILE required"))?;
    let mut w = Witness::new(key, pk_from_hex(&log_key)?, &origin);
    let dv = match a.domain_validation.as_str() {
        "dns" => {
            let ip = match &a.dns_server {
                Some(h) => Some(
                    std::net::ToSocketAddrs::to_socket_addrs(&(h.as_str(), 53))?
                        .next()
                        .ok_or_else(|| anyhow::anyhow!("cannot resolve DNS_SERVER {h}"))?
                        .ip(),
                ),
                None => None,
            };
            w.validator = Arc::new(DnsTxt::new(ip).map_err(|e| anyhow::anyhow!(e))?);
            let tf = a.trust_file.as_ref().ok_or_else(|| anyhow::anyhow!("DOMAIN_VALIDATION=dns requires TRUST_FILE (witness set + quorum)"))?;
            let t: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(tf)?)?;
            let witnesses = t["witnesses"]
                .as_array()
                .ok_or_else(|| anyhow::anyhow!("trust file: witnesses"))?
                .iter()
                .map(|w| pk_from_hex(w.as_str().unwrap_or_default()))
                .collect::<Result<Vec<_>, _>>()?;
            let quorum = t["quorum"].as_u64().ok_or_else(|| anyhow::anyhow!("trust file: quorum"))? as u8;
            w.dcv = Some(DcvPolicy { witnesses, quorum });
            format!("dns via {}", ip.map(|i| i.to_string()).unwrap_or("system resolver".into()))
        }
        "skip" => {
            tracing::warn!("DOMAIN VALIDATION DISABLED: any genesis for any domain will be cosigned");
            w.validator = Arc::new(SkipValidation);
            "SKIPPED (insecure)".into()
        }
        o => anyhow::bail!("DOMAIN_VALIDATION must be dns|skip, got {o}"),
    };
    tracing::info!("domain validation: {dv}");
    std::fs::create_dir_all(&a.state_dir)?;
    // Crash recovery: replay persisted entries through full validation.
    if let Ok(b) = std::fs::read(format!("{}/entries.bin", a.state_dir)) {
        let mut r = Reader::new(&b);
        while !r.is_empty() {
            let Some(e) = r.opaque32().ok().and_then(|x| SignedEvent::decode_exact(x).ok()) else { break };
            w.replica.append(e).map_err(|e| anyhow::anyhow!("persisted replica invalid: {e}"))?;
        }
    }
    if let Ok(b) = std::fs::read(format!("{}/last.bin", a.state_dir)) {
        let cp = Checkpoint::decode_exact(&b)?;
        if !w.replica.matches(&cp) {
            anyhow::bail!("persisted checkpoint does not match replayed replica; refusing to start");
        }
        w.last = Some(cp);
    }
    tracing::info!(size = w.size(), "witness replica restored");
    let app: App = Arc::new(Mutex::new(St { w, dir: a.state_dir.clone(), name: a.name.clone(), lab_faults: a.lab_faults, domain_validation: dv, accepted: 0, refused: 0, last_error: None }));
    let router = Router::new()
        .route("/v0/add-checkpoint", post(add_checkpoint))
        .route("/v0/status", get(status))
        .route("/v0/attest-domain", post(attest_domain))
        .route("/lab/fault", post(fault))
        .route("/healthz", get(|| async { "ok" }))
        .with_state(app);
    let l = tokio::net::TcpListener::bind(&a.listen).await?;
    tracing::info!("keywitness-witness {} listening on {}", a.name, a.listen);
    axum::serve(l, router).await?;
    Ok(())
}
