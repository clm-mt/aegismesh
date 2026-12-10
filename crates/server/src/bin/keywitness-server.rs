//! KeyWitness laboratory origin server.
//!
//! Modes:
//! * `origin` (default): serves HTTPS over TLS 1.3 with an RFC 7250 raw public
//!   key, staples fresh KeyWitness evidence, and rotates its operational key
//!   automatically through the controller quorum.
//! * `impostor-key`: attacker that hijacked DNS/routing; presents its own key
//!   and staples the victim's genuine (publicly fetchable) evidence.
//! * `impostor-x509`: attacker holding a certificate from a compromised Web PKI CA.

use keywitness_crypto::{sha256, SigningKey, Suite};
use keywitness_protocol::hexfmt::d32_from_hex;
use keywitness_protocol::*;
use keywitness_server::{certified_key, server_config, KeyWitnessResolver};
use clap::Parser;
use serde_json::json;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[derive(Parser, Debug, Clone)]
struct Args {
    #[arg(long, env = "MODE", default_value = "origin")]
    mode: String,
    #[arg(long, env = "LISTEN", default_value = "0.0.0.0:443")]
    listen: String,
    #[arg(long, env = "ADMIN_LISTEN", default_value = "0.0.0.0:8080")]
    admin_listen: String,
    #[arg(long, env = "DOMAIN")]
    domain: String,
    #[arg(long, env = "IDENTITY_ID")]
    identity_id: String,
    #[arg(long, env = "LOG_URL")]
    log_url: String,
    #[arg(long, env = "CONTROLLER_URLS", default_value = "")]
    controller_urls: String,
    #[arg(long, env = "TOKEN_FILE", default_value = "")]
    token_file: String,
    #[arg(long, env = "KEY_SUITE", default_value = "ed25519")]
    key_suite: String,
    #[arg(long, env = "KEY_LIFETIME_SECS", default_value_t = 3600)]
    lifetime: u64,
    /// Rotate when less than this many seconds of validity remain.
    #[arg(long, env = "ROTATE_BEFORE_SECS", default_value_t = 1800)]
    rotate_before: u64,
    #[arg(long, env = "REFRESH_SECS", default_value_t = 5)]
    refresh: u64,
    /// Reverse-proxy decrypted traffic to this plain-HTTP backend (host:port), like a
    /// TLS-terminating front end. Without it, a built-in status page is served.
    #[arg(long, env = "UPSTREAM")]
    upstream: Option<String>,
    /// Dual stack (migration): clients that do NOT ask for raw public keys get this ordinary
    /// X.509 certificate chain (PEM) instead of a handshake failure. KeyWitness clients always
    /// get the raw key + evidence and never accept X.509 for an KeyWitness site.
    #[arg(long, env = "LEGACY_CERT")]
    legacy_cert: Option<String>,
    #[arg(long, env = "LEGACY_KEY")]
    legacy_key: Option<String>,
    /// Backend for legacy (X.509) clients, e.g. a page explaining how to get an KeyWitness browser.
    #[arg(long, env = "LEGACY_UPSTREAM")]
    legacy_upstream: Option<String>,
}

fn legacy_config(a: &Args) -> anyhow::Result<Option<Arc<rustls::ServerConfig>>> {
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    let (Some(c), Some(k)) = (&a.legacy_cert, &a.legacy_key) else { return Ok(None) };
    let certs = CertificateDer::pem_file_iter(c)?.collect::<Result<Vec<_>, _>>()?;
    let key = PrivateKeyDer::from_pem_file(k)?;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Some(Arc::new(cfg)))
}

#[derive(Default)]
struct Status {
    current_spki: Option<String>,
    suite: Option<String>,
    not_after: u64,
    rotations: u64,
    evidence_size: Option<u64>,
    evidence_timestamp: Option<u64>,
    evidence_bytes: usize,
    last_error: Option<String>,
    history: Vec<serde_json::Value>,
}

struct App {
    a: Args,
    id: [u8; 32],
    http: reqwest::Client,
    resolver: Arc<KeyWitnessResolver>,
    current: Mutex<Option<Arc<SigningKey>>>,
    status: Mutex<Status>,
    rotate_lock: tokio::sync::Mutex<()>,
}

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()
}

impl App {
    async fn evidence(&self) -> anyhow::Result<(EvidenceBundle, Vec<u8>)> {
        let r = self.http.get(format!("{}/v0/evidence/{}", self.a.log_url, hex::encode(self.id))).send().await?;
        anyhow::ensure!(r.status().is_success(), "evidence: {}", r.status());
        let b = r.bytes().await?.to_vec();
        Ok((EvidenceBundle::decode_exact(&b)?, b))
    }

    /// Collect a controller quorum for `body` and submit it to the log.
    async fn propose(&self, body: EventBody) -> anyhow::Result<()> {
        let st: serde_json::Value =
            self.http.get(format!("{}/v0/state/{}", self.a.log_url, hex::encode(self.id))).send().await?.json().await?;
        let mut se = SignedEvent::new(Event {
            version: WIRE_VERSION,
            identity: self.id,
            seq: st["seq"].as_u64().unwrap() + 1,
            prev: d32_from_hex(st["head"].as_str().unwrap())?,
            timestamp: now(),
            body,
        });
        let threshold = st["threshold"].as_u64().unwrap() as usize;
        let token = std::fs::read_to_string(&self.a.token_file)?.trim().to_string();
        let mut errors = vec![];
        for url in self.a.controller_urls.split(',').filter(|s| !s.is_empty()) {
            if se.approvals.len() >= threshold {
                break;
            }
            let r = self.http.post(format!("{url}/v0/approve")).bearer_auth(&token).body(se.encode()).send().await;
            match r {
                Ok(r) if r.status().is_success() => {
                    let a = Approval::decode_exact(&r.bytes().await?)?;
                    if !se.approvals.iter().any(|x| x.key_id == a.key_id) {
                        se.approvals.push(a);
                        se.approvals.sort_by(|x, y| x.key_id.cmp(&y.key_id));
                    }
                }
                Ok(r) => errors.push(format!("{url}: {} {}", r.status(), r.text().await.unwrap_or_default())),
                Err(e) => errors.push(format!("{url}: {e}")),
            }
        }
        anyhow::ensure!(se.approvals.len() >= threshold, "controller quorum not reached: {errors:?}");
        let r = self.http.post(format!("{}/v0/submit", self.a.log_url)).body(se.encode()).send().await?;
        anyhow::ensure!(r.status().is_success(), "log rejected: {}", r.text().await.unwrap_or_default());
        Ok(())
    }

    async fn rotate(&self, reason: &str) -> anyhow::Result<()> {
        let _g = self.rotate_lock.lock().await;
        let t0 = std::time::Instant::now();
        let suite = if self.a.key_suite.contains("dsa") { Suite::MlDsa65 } else { Suite::Ed25519 };
        let k = Arc::new(SigningKey::generate(suite).map_err(|e| anyhow::anyhow!("{e}"))?);
        let spki = k.spki_der().map_err(|e| anyhow::anyhow!("{e}"))?;
        let h = sha256(&spki);
        let (nb, na) = (now(), now() + self.a.lifetime);
        // Keys left behind by earlier instances of this server (restarts) that we cannot use.
        let mine = self.current.lock().unwrap().as_ref().map(|k| sha256(&k.spki_der().unwrap()));
        let stale: Vec<OpKeyState> = match self.evidence().await {
            Ok((b, _)) => {
                let mut v: Vec<_> = b.state.op_keys.iter().filter(|o| Some(o.spki_hash) != mine).cloned().collect();
                v.sort_by_key(|o| o.not_after);
                // Make room if the identity is at its key limit.
                let excess = (b.state.op_keys.len() + 1).saturating_sub(b.state.policy.max_op_keys as usize);
                for o in v.iter().take(excess) {
                    tracing::info!("revoking orphaned key {} to make room", hex::encode(&o.spki_hash[..8]));
                    if let Err(e) = self.propose(EventBody::RevokeKey { spki_hash: o.spki_hash, reason: 0 }).await {
                        tracing::warn!("orphaned key revocation skipped: {e}");
                    }
                }
                if excess > 0 {
                    let limit = b.state.policy.max_op_keys as usize;
                    let deadline = std::time::Instant::now() + Duration::from_secs(60);
                    while self.evidence().await.map(|(e, _)| e.state.op_keys.len() >= limit).unwrap_or(true) {
                        anyhow::ensure!(std::time::Instant::now() < deadline, "revocation not committed in time");
                        tokio::time::sleep(Duration::from_millis(500)).await;
                    }
                }
                v.into_iter().skip(excess).collect()
            }
            Err(_) => vec![],
        };
        self.propose(EventBody::AuthorizeKey { key: OperationalKey { spki_der: spki, not_before: nb, not_after: na } }).await?;
        // Wait until a witness-quorum checkpoint commits the new key.
        let deadline = std::time::Instant::now() + Duration::from_secs(120);
        let (bundle, bytes) = loop {
            if let Ok((b, bytes)) = self.evidence().await {
                if b.state.op_key(&h).is_some() {
                    break (b, bytes);
                }
            }
            anyhow::ensure!(std::time::Instant::now() < deadline, "new key not committed in time");
            tokio::time::sleep(Duration::from_millis(500)).await;
        };
        let old = self.current.lock().unwrap().replace(k.clone());
        self.resolver.set(certified_key(&k, bytes.clone())?);
        {
            let mut s = self.status.lock().unwrap();
            s.current_spki = Some(hex::encode(h));
            s.suite = Some(suite.name().into());
            s.not_after = na;
            s.rotations += 1;
            s.evidence_size = Some(bundle.checkpoint.checkpoint.size);
            s.evidence_timestamp = Some(bundle.checkpoint.checkpoint.timestamp);
            s.evidence_bytes = bytes.len();
            s.history.push(json!({"at": now(), "spki_sha256": hex::encode(h), "suite": suite.name(), "reason": reason,
                "duration_ms": t0.elapsed().as_millis()}));
        }
        tracing::info!("rotated to {} key {} ({reason}) in {:?}", suite.name(), hex::encode(&h[..8]), t0.elapsed());
        // Retire the previous key promptly (bounded exposure even before expiry).
        if let Some(old) = old {
            let oh = sha256(&old.spki_der().unwrap());
            if let Err(e) = self.propose(EventBody::RevokeKey { spki_hash: oh, reason: 0 }).await {
                tracing::warn!("revoking previous key failed (it will still expire): {e}");
            }
        } else {
            // Fresh start: retire every key from earlier instances.
            for o in stale {
                if let Err(e) = self.propose(EventBody::RevokeKey { spki_hash: o.spki_hash, reason: 0 }).await {
                    tracing::warn!("revoking orphaned key failed (it will still expire): {e}");
                }
            }
        }
        Ok(())
    }

    async fn refresh(&self) -> anyhow::Result<()> {
        let Some(k) = self.current.lock().unwrap().clone() else { return Ok(()) };
        let (b, bytes) = self.evidence().await?;
        let h = sha256(&k.spki_der().unwrap());
        match b.state.op_key(&h) {
            Some(op) if op.not_after > now() + self.a.rotate_before => {
                self.resolver.set(certified_key(&k, bytes.clone())?);
                let mut s = self.status.lock().unwrap();
                s.evidence_size = Some(b.checkpoint.checkpoint.size);
                s.evidence_timestamp = Some(b.checkpoint.checkpoint.timestamp);
                s.evidence_bytes = bytes.len();
                s.last_error = None;
                Ok(())
            }
            Some(_) => {
                self.resolver.set(certified_key(&k, bytes)?);
                self.rotate("approaching expiry").await
            }
            None => self.rotate("current key no longer authorised").await,
        }
    }
}

async fn serve_tls(app: Arc<App>, cfg: Arc<rustls::ServerConfig>) -> anyhow::Result<()> {
    let legacy = legacy_config(&app.a)?;
    if legacy.is_some() {
        tracing::info!("dual stack: X.509 for clients that do not offer raw public keys");
    }
    let l = tokio::net::TcpListener::bind(&app.a.listen).await?;
    tracing::info!("TLS listening on {} as {} (mode {})", app.a.listen, app.a.domain, app.a.mode);
    loop {
        let (sock, peer) = l.accept().await?;
        let (cfg, legacy) = (cfg.clone(), legacy.clone());
        let app = app.clone();
        tokio::spawn(async move {
            let start = match tokio_rustls::LazyConfigAcceptor::new(rustls::server::Acceptor::default(), sock).await {
                Ok(s) => s,
                Err(e) => return tracing::debug!("bad ClientHello from {peer}: {e}"),
            };
            let wants_rpk = start
                .client_hello()
                .server_cert_types()
                .is_some_and(|t| t.contains(&rustls::server::CertificateType::RawPublicKey));
            let (use_cfg, is_legacy) = match (&legacy, wants_rpk) {
                (Some(l), false) => (l.clone(), true),
                _ => (cfg.clone(), false),
            };
            let mut tls = match start.into_stream(use_cfg).await {
                Ok(t) => t,
                Err(e) => {
                    tracing::info!("handshake with {peer} failed: {e}");
                    return;
                }
            };
            let upstream = if is_legacy { app.a.legacy_upstream.clone().or(app.a.upstream.clone()) } else { app.a.upstream.clone() };
            if let Some(up) = upstream {
                match tokio::net::TcpStream::connect(&up).await {
                    Ok(mut backend) => {
                        let _ = tokio::io::copy_bidirectional(&mut tls, &mut backend).await;
                    }
                    Err(e) => {
                        tracing::warn!("upstream {up}: {e}");
                        let _ = tls.write_all(b"HTTP/1.1 502 Bad Gateway\r\ncontent-length: 0\r\nconnection: close\r\n\r\n").await;
                    }
                }
                return;
            }
            let mut buf = vec![0u8; 4096];
            let _ = tls.read(&mut buf).await;
            let body = {
            let s = app.status.lock().unwrap();
            format!(
                "<!doctype html><title>{d}</title><h1>{d}</h1><p>Served over TLS 1.3 with an KeyWitness-authenticated raw public key (no X.509).</p>\
                 <pre>identity  {id}\nkey       {k} ({suite})\nnot_after {na}\nrotations {r}\nmode      {m}</pre>\n",
                d = app.a.domain,
                id = hex::encode(app.id),
                k = s.current_spki.clone().unwrap_or_default(),
                suite = s.suite.clone().unwrap_or_default(),
                na = s.not_after,
                r = s.rotations,
                m = app.a.mode
            )
            };
            let resp = format!("HTTP/1.1 200 OK\r\ncontent-type: text/html\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}", body.len(), body);
            let _ = tls.write_all(resp.as_bytes()).await;
            let _ = tls.shutdown().await;
        });
    }
}

async fn admin(app: Arc<App>) -> anyhow::Result<()> {
    use axum::routing::{get, post};
    let a1 = app.clone();
    let a2 = app.clone();
    let router = axum::Router::new()
        .route(
            "/status",
            get(move || {
                let app = a1.clone();
                async move {
                    let s = app.status.lock().unwrap();
                    axum::Json(json!({
                        "mode": app.a.mode, "domain": app.a.domain, "identity_id": hex::encode(app.id),
                        "current_spki_sha256": s.current_spki, "suite": s.suite, "not_after": s.not_after,
                        "rotations": s.rotations, "evidence_checkpoint_size": s.evidence_size,
                        "evidence_checkpoint_timestamp": s.evidence_timestamp, "evidence_bytes": s.evidence_bytes,
                        "last_error": s.last_error, "history": s.history,
                    }))
                }
            }),
        )
        .route(
            "/rotate",
            post(move || {
                let app = a2.clone();
                async move {
                    match app.rotate("manual").await {
                        Ok(()) => "rotated".to_string(),
                        Err(e) => format!("rotation failed: {e}"),
                    }
                }
            }),
        );
    let l = tokio::net::TcpListener::bind(&app.a.admin_listen).await?;
    axum::serve(l, router).await?;
    Ok(())
}

fn rogue_x509(domain: &str) -> anyhow::Result<Arc<rustls::ServerConfig>> {
    use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
    let ca_key = KeyPair::generate()?;
    let mut ca_params = CertificateParams::new(Vec::<String>::new())?;
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let issuer = Issuer::new(ca_params, ca_key);
    let leaf_key = KeyPair::generate()?;
    let leaf = CertificateParams::new(vec![domain.to_string()])?.signed_by(&leaf_key, &issuer)?;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(vec![leaf.der().clone()], rustls::pki_types::PrivateKeyDer::Pkcs8(leaf_key.serialize_der().into()))?;
    Ok(Arc::new(cfg))
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // reqwest is built with rustls (workspace feature unification): select AWS-LC.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    tracing_subscriber::fmt().with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into())).init();
    let a = Args::parse();
    let id = d32_from_hex(&a.identity_id)?;
    let resolver = KeyWitnessResolver::new();
    let app = Arc::new(App {
        a: a.clone(),
        id,
        http: reqwest::Client::builder().timeout(Duration::from_secs(10)).build()?,
        resolver: resolver.clone(),
        current: Mutex::new(None),
        status: Mutex::new(Status::default()),
        rotate_lock: tokio::sync::Mutex::new(()),
    });
    tokio::spawn(admin(app.clone()));
    match a.mode.as_str() {
        "impostor-x509" => {
            app.status.lock().unwrap().suite = Some("X.509 from compromised CA".into());
            serve_tls(app, rogue_x509(&a.domain)?).await
        }
        "impostor-key" => {
            let k = Arc::new(SigningKey::generate(Suite::Ed25519).map_err(|e| anyhow::anyhow!("{e}"))?);
            app.status.lock().unwrap().current_spki = Some(hex::encode(sha256(&k.spki_der().unwrap())));
            let (app2, k2) = (app.clone(), k.clone());
            tokio::spawn(async move {
                loop {
                    // Staple the victim's genuine, fresh evidence next to the attacker's key.
                    if let Ok((_, bytes)) = app2.evidence().await {
                        app2.resolver.set(certified_key(&k2, bytes).unwrap());
                    }
                    tokio::time::sleep(Duration::from_secs(app2.a.refresh)).await;
                }
            });
            serve_tls(app, Arc::new(server_config(resolver)?)).await
        }
        _ => {
            // Obtain the first operational key (retry until the lab is up).
            loop {
                match app.rotate("startup").await {
                    Ok(()) => break,
                    Err(e) => {
                        tracing::warn!("initial key provisioning failed, retrying: {e}");
                        app.status.lock().unwrap().last_error = Some(e.to_string());
                        tokio::time::sleep(Duration::from_secs(3)).await;
                    }
                }
            }
            let app2 = app.clone();
            tokio::spawn(async move {
                loop {
                    tokio::time::sleep(Duration::from_secs(app2.a.refresh)).await;
                    if let Err(e) = app2.refresh().await {
                        tracing::warn!("evidence refresh: {e}");
                        app2.status.lock().unwrap().last_error = Some(e.to_string());
                    }
                }
            });
            serve_tls(app, Arc::new(server_config(resolver)?)).await
        }
    }
}
