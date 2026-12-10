//! KeyWitness identity controller service.
//!
//! A controller holds one controller key. Before approving an event it
//! independently fetches the identity's full history from the log, replays it
//! with the reference state machine (so a lying log cannot trick it about the
//! current head), checks the proposal is the immediate next event with a sane
//! timestamp, and applies local policy:
//!
//! * operational-key events (AuthorizeKey / RevokeKey) are approved for
//!   authenticated operator requests, subject to a rate limit;
//! * authority-changing events require `--allow-authority-changes`
//!   (in production: out-of-band human approval on a separate device).

use keywitness_crypto::SigningKey;
use keywitness_identity::replay;
use keywitness_protocol::api::decode_events;
use keywitness_protocol::*;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Json, Response};
use axum::routing::{get, post};
use axum::Router;
use clap::Parser;
use serde_json::json;
use std::sync::{Arc, Mutex};

#[derive(Parser, Debug)]
struct Args {
    #[arg(long, env = "LISTEN", default_value = "0.0.0.0:8000")]
    listen: String,
    #[arg(long, env = "NAME", default_value = "controller")]
    name: String,
    #[arg(long, env = "KEY_FILE")]
    key_file: String,
    #[arg(long, env = "LOG_URL")]
    log_url: String,
    #[arg(long, env = "TOKEN_FILE")]
    token_file: String,
    #[arg(long, env = "ALLOW_AUTHORITY_CHANGES", default_value_t = false)]
    allow_authority_changes: bool,
    #[arg(long, env = "MAX_AUTH_PER_HOUR", default_value_t = 60)]
    max_auth_per_hour: usize,
    #[arg(long, env = "LAB_FAULTS", default_value_t = false)]
    lab_faults: bool,
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Mode {
    Honest,
    Offline,
    /// Simulates a stolen controller key: signs anything presented.
    Compromised,
}

struct St {
    key: SigningKey,
    name: String,
    token: String,
    allow_authority: bool,
    max_per_hour: usize,
    mode: Mode,
    lab_faults: bool,
    approved: u64,
    refused: u64,
    last_decision: Option<String>,
}

#[derive(Clone)]
struct App {
    st: Arc<Mutex<St>>,
    http: reqwest::Client,
    log_url: String,
}

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()
}

fn refuse(app: &App, code: StatusCode, why: String) -> Response {
    let mut g = app.st.lock().unwrap();
    g.refused += 1;
    g.last_decision = Some(format!("refused: {why}"));
    tracing::warn!("refused: {why}");
    (code, why).into_response()
}

async fn approve(State(app): State<App>, headers: HeaderMap, body: Bytes) -> Response {
    let (mode, token) = {
        let g = app.st.lock().unwrap();
        (g.mode, g.token.clone())
    };
    if mode == Mode::Offline {
        return (StatusCode::SERVICE_UNAVAILABLE, "offline").into_response();
    }
    let auth = headers.get("authorization").and_then(|v| v.to_str().ok()).unwrap_or("");
    let ok_token = keywitness_crypto::ct_eq(auth.as_bytes(), format!("Bearer {token}").as_bytes());
    if !ok_token && mode != Mode::Compromised {
        return refuse(&app, StatusCode::UNAUTHORIZED, "operator authentication failed".into());
    }
    let se = match SignedEvent::decode_exact(&body) {
        Ok(s) => s,
        Err(e) => return refuse(&app, StatusCode::BAD_REQUEST, format!("decode: {e}")),
    };
    if mode == Mode::Honest {
        // Independent validation against the log's history (replayed locally).
        let id = se.identity_id();
        let hist = match app.http.get(format!("{}/v0/history/{}", app.log_url, hex::encode(id))).send().await {
            Ok(r) if r.status().is_success() => decode_events(&r.bytes().await.unwrap_or_default()),
            Ok(r) => return refuse(&app, StatusCode::BAD_GATEWAY, format!("log: {}", r.status())),
            Err(e) => return refuse(&app, StatusCode::BAD_GATEWAY, format!("log unreachable: {e}")),
        };
        let hist = match hist {
            Ok(h) => h,
            Err(e) => return refuse(&app, StatusCode::BAD_GATEWAY, format!("log history undecodable: {e}")),
        };
        let rec = match replay(&hist) {
            Ok(r) => r,
            Err((i, e)) => return refuse(&app, StatusCode::CONFLICT, format!("log history invalid at {i}: {e}")),
        };
        let ev = &se.event;
        if ev.seq != rec.state.seq + 1 || ev.prev != rec.state.head || ev.identity != rec.state.identity_id {
            return refuse(&app, StatusCode::CONFLICT, "proposal does not extend the current head".into());
        }
        if ev.timestamp + 120 < now() || ev.timestamp > now() + 60 {
            return refuse(&app, StatusCode::UNPROCESSABLE_ENTITY, "proposal timestamp outside window".into());
        }
        let my_id = app.st.lock().unwrap().key.key_id();
        if !rec.state.controllers.contains(&my_id)
            && !matches!(&rec.state.status, Status::RecoveryPending(p) if p.new_controllers.contains(&my_id))
            && !matches!(&ev.body, EventBody::RotateControllers { .. } | EventBody::JointResolve { .. })
        {
            return refuse(&app, StatusCode::FORBIDDEN, "this controller is not part of the identity's controller set".into());
        }
        match &ev.body {
            EventBody::AuthorizeKey { .. } => {
                // Count authorisations actually committed in the last hour (from the replayed
                // log history), not requests: failed or duplicate proposals do not consume the
                // budget, and at most one proposal per sequence number can ever commit.
                let t = now();
                let committed = hist
                    .iter()
                    .filter(|e| matches!(e.event.body, EventBody::AuthorizeKey { .. }) && e.event.timestamp + 3600 > t)
                    .count();
                if committed >= app.st.lock().unwrap().max_per_hour {
                    return refuse(&app, StatusCode::TOO_MANY_REQUESTS, "rate limit for key authorisations".into());
                }
            }
            EventBody::RevokeKey { .. } => {}
            other => {
                if !app.st.lock().unwrap().allow_authority {
                    return refuse(&app, StatusCode::FORBIDDEN, format!("{} requires out-of-band approval", other.name()));
                }
            }
        }
    }
    let mut g = app.st.lock().unwrap();
    let sig = g.key.sign(ctx::EVENT, &se.event.hash()).expect("sign");
    let a = Approval { key_id: g.key.key_id(), signature: sig };
    g.approved += 1;
    g.last_decision = Some(format!("approved {} seq {}", se.event.body.name(), se.event.seq));
    tracing::info!("approved {} seq {} (mode {:?})", se.event.body.name(), se.event.seq, g.mode);
    a.encode().into_response()
}

async fn status(State(app): State<App>) -> Response {
    let g = app.st.lock().unwrap();
    Json(json!({
        "name": g.name, "key_id": hex::encode(g.key.key_id()), "suite": g.key.suite().name(),
        "mode": format!("{:?}", g.mode), "approved": g.approved, "refused": g.refused,
        "last_decision": g.last_decision,
    }))
    .into_response()
}

async fn fault(State(app): State<App>, body: String) -> Response {
    let mut g = app.st.lock().unwrap();
    if !g.lab_faults {
        return (StatusCode::FORBIDDEN, "fault injection disabled").into_response();
    }
    g.mode = match body.trim() {
        "none" => Mode::Honest,
        "offline" => Mode::Offline,
        "compromised" => Mode::Compromised,
        _ => return (StatusCode::BAD_REQUEST, "none|offline|compromised").into_response(),
    };
    tracing::warn!("LAB FAULT INJECTION: {:?}", g.mode);
    format!("{:?}", g.mode).into_response()
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // reqwest is built with rustls (workspace feature unification): select AWS-LC.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    tracing_subscriber::fmt().with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into())).init();
    let a = Args::parse();
    let key = SigningKey::from_secret_bytes(&hex::decode(std::fs::read_to_string(&a.key_file)?.trim())?)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let token = std::fs::read_to_string(&a.token_file)?.trim().to_string();
    let app = App {
        st: Arc::new(Mutex::new(St {
            key,
            name: a.name.clone(),
            token,
            allow_authority: a.allow_authority_changes,
            max_per_hour: a.max_auth_per_hour,
            mode: Mode::Honest,
            lab_faults: a.lab_faults,
            approved: 0,
            refused: 0,
            last_decision: None,
        })),
        http: reqwest::Client::builder().timeout(std::time::Duration::from_secs(5)).build()?,
        log_url: a.log_url.clone(),
    };
    let router = Router::new()
        .route("/v0/approve", post(approve))
        .route("/v0/status", get(status))
        .route("/lab/fault", post(fault))
        .route("/healthz", get(|| async { "ok" }))
        .with_state(app);
    let l = tokio::net::TcpListener::bind(&a.listen).await?;
    tracing::info!("keywitness-controller {} listening on {}", a.name, a.listen);
    axum::serve(l, router).await?;
    Ok(())
}
