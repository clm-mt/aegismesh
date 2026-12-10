//! KeyWitness browser gateway.
//!
//! No browser speaks RFC 7250 raw-public-key TLS or verifies KeyWitness evidence, so this
//! small local agent does it for them:
//!
//!   browser --(loopback HTTP)--> keywitness-gateway --(TLS 1.3, raw key + KeyWitness evidence)--> site
//!
//! Zero browser configuration: open `http://<domain>.localhost:7777/`. Browsers resolve
//! every `*.localhost` name to the loopback interface without DNS and treat it as a
//! secure context, so no CA certificate is installed and no proxy is configured.
//! (Proxy mode also works: point a browser/PAC at the gateway and browse `http://<domain>/`.)
//!
//! Security properties and limits:
//! * The gateway, not the browser, authenticates the site. The browser-to-gateway hop is
//!   loopback-only and unencrypted; bind the gateway to 127.0.0.1 only.
//! * Verification failures are fail-closed: an error page, never a bypass.
//! * Every request opens a fresh handshake (no pooling), so every response is backed by
//!   evidence verified at most `max_checkpoint_age` ago.

use keywitness_client::{client_config, ClientPolicy, LastVerified, SeenStore, Verified};
use keywitness_protocol::DnsName;
use axum::body::{Body, Bytes};
use axum::extract::{Request, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use clap::Parser;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

#[derive(Parser, Debug)]
struct Args {
    #[arg(long, env = "LISTEN", default_value = "127.0.0.1:7777")]
    listen: String,
    /// Trust anchors (log key, witnesses, quorum). Pins are optional.
    #[arg(long, env = "TRUST_FILE")]
    trust: String,
    /// Where learned pins and rollback state are kept.
    #[arg(long, env = "STATE_FILE", default_value = "keywitness-gateway-state.json")]
    state: String,
    /// TCP port of KeyWitness sites.
    #[arg(long, env = "SITE_PORT", default_value_t = 443)]
    site_port: u16,
    /// Lab only: `domain=host[,domain=host]` DNS overrides (e.g. to simulate a DNS hijack).
    #[arg(long, env = "RESOLVE", default_value = "")]
    resolve: String,
    /// Browser-embedding mode: requests carrying `x-keywitness-token: <TOKEN>` may name their
    /// target in `x-keywitness-target` and use `/v0/classify`. Generated per launch by the browser.
    #[arg(long, env = "GATEWAY_TOKEN")]
    token: Option<String>,
    /// Nameserver for `_keywitness` discovery (default: system resolver).
    #[arg(long, env = "DNS_SERVER")]
    dns_server: Option<String>,
    /// Print `KEYWITNESS_GATEWAY_READY <port>` on stdout once listening (for embedding).
    #[arg(long, env = "ANNOUNCE", default_value_t = false)]
    announce: bool,
}

struct App {
    http: reqwest::Client,
    last: LastVerified,
    store: Arc<Mutex<SeenStore>>,
    recent: Mutex<BTreeMap<String, (u64, Result<Verified, String>)>>,
    site_port: u16,
    token: Option<String>,
    dns: Option<keywitness_witness::DnsTxt>,
    /// host -> (checked_at, is KeyWitness)
    classified: Mutex<BTreeMap<String, (u64, bool)>>,
}

fn authed(app: &App, req: &Request) -> bool {
    match (&app.token, req.headers().get("x-keywitness-token").and_then(|v| v.to_str().ok())) {
        (Some(t), Some(g)) => t.len() == g.len() && t.bytes().zip(g.bytes()).fold(0u8, |a, (x, y)| a | (x ^ y)) == 0,
        _ => false,
    }
}

/// Is `host` an KeyWitness site? Learned pin => yes (sticky, like HSTS). Otherwise look for
/// `_keywitness.<host>` TXT. Fail-open to the browser's normal TLS only if neither exists.
async fn classify(app: &App, host: &str) -> (bool, &'static str) {
    if DnsName::new(host).is_err() {
        return (false, "not-a-domain");
    }
    if app.store.lock().unwrap().learned.contains_key(host) {
        return (true, "learned");
    }
    if let Some((t, v)) = app.classified.lock().unwrap().get(host) {
        if now().saturating_sub(*t) < 300 {
            return (*v, "dns-cached");
        }
    }
    let Some(dns) = &app.dns else { return (false, "no-resolver") };
    let found = dns.lookup(host).await.map(|v| v.iter().any(|x| x.starts_with("keywitness1 "))).unwrap_or(false);
    app.classified.lock().unwrap().insert(host.to_string(), (now(), found));
    (found, if found { "dns" } else { "none" })
}

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

/// Which KeyWitness domain does this request target? `None` = the gateway's own pages.
fn target(req: &Request) -> Result<Option<String>, String> {
    let host = req
        .uri()
        .host()
        .map(str::to_string)
        .or_else(|| req.headers().get(header::HOST).and_then(|h| h.to_str().ok()).map(|h| h.split(':').next().unwrap_or("").to_string()))
        .unwrap_or_default()
        .to_ascii_lowercase();
    let host = host.trim_end_matches('.');
    if matches!(host, "" | "localhost" | "keywitness.localhost" | "127.0.0.1") {
        return Ok(None);
    }
    let domain = host.strip_suffix(".localhost").unwrap_or(host);
    DnsName::new(domain).map_err(|_| format!("not a valid domain: {domain}"))?;
    Ok(Some(domain.to_string()))
}

fn short(id: &[u8; 32]) -> String {
    hex::encode(&id[..8])
}

fn banner(v: &Verified) -> String {
    format!(
        r#"<div id="keywitness-bar" style="all:initial;position:sticky;top:0;z-index:2147483647;display:block;background:#0b3d2e;color:#e8fff4;font:13px/1.5 system-ui,sans-serif;padding:6px 12px;border-bottom:2px solid #2fd39a">
<b style="all:unset;font-weight:700">&#128274; KeyWitness verified</b> &middot; {d} &middot; identity {id}&hellip; &middot; {c}/4 witnesses &middot; evidence {age}s old &middot; key {suite} &middot; {basis} &middot; <i style="all:unset;font-style:italic">no certificate authority involved</i></div>"#,
        d = esc(&v.domain),
        id = short(&v.identity_id),
        c = v.cosignatures,
        age = v.checkpoint_age,
        suite = v.key_suite.name(),
        basis = match v.trust_basis {
            "first-contact" => "first visit: bound to the domain by witness-validated DNS",
            "learned" => "same identity as previous visits",
            "pinned" => "matches configured pin",
            "transfer" => "domain transferred (30-day public delay)",
            o => o,
        }
    )
}

fn inject(html: &[u8], bar: &str) -> Vec<u8> {
    let lower = html.to_ascii_lowercase();
    let pos = lower
        .windows(5)
        .position(|w| w == b"<body")
        .and_then(|i| lower[i..].iter().position(|&c| c == b'>').map(|j| i + j + 1))
        .unwrap_or(0);
    let mut out = Vec::with_capacity(html.len() + bar.len());
    out.extend_from_slice(&html[..pos]);
    out.extend_from_slice(bar.as_bytes());
    out.extend_from_slice(&html[pos..]);
    out
}

/// Plain-language explanation of a verification failure.
use keywitness_client::explain;

fn error_page(domain: &str, reason: &str) -> Response {
    let body = format!(
        r#"<!doctype html><meta charset="utf-8"><title>Not verified: {d}</title>
<body style="font:16px/1.5 system-ui,sans-serif;max-width:46rem;margin:4rem auto;padding:0 1rem;color:#222">
<h1 style="color:#b00020">&#9888; {d} could not be verified</h1>
<p>The KeyWitness gateway refused this connection. The site did not prove that it holds a key
currently authorised by the identity bound to <b>{d}</b>, confirmed by a quorum of independent witnesses.</p>
<p style="font-weight:600">{x}</p>
<details><summary>Technical details</summary><pre style="background:#f6f6f6;padding:1rem;white-space:pre-wrap">{r}</pre></details>
<p>There is no "proceed anyway" option. <a href="http://keywitness.localhost:7777/">Gateway status</a></p>"#,
        d = esc(domain),
        r = esc(reason),
        x = esc(explain(reason))
    );
    (StatusCode::BAD_GATEWAY, Html(body)).into_response()
}

fn reason(e: &reqwest::Error) -> String {
    let mut s = e.to_string();
    let mut src: Option<&dyn std::error::Error> = std::error::Error::source(e);
    while let Some(x) = src {
        s = format!("{s}\n  caused by: {x}");
        src = x.source();
    }
    s
}

async fn status_page(app: &App) -> Response {
    let mut rows = String::new();
    for (d, (t, r)) in app.recent.lock().unwrap().iter() {
        let (ok, detail) = match r {
            Ok(v) => ("&#9989;", format!("identity {}&hellip; seq {} &middot; {}/4 witnesses &middot; {}", short(&v.identity_id), v.state_seq, v.cosignatures, v.trust_basis)),
            Err(e) => ("&#10060;", esc(e.lines().last().unwrap_or(e))),
        };
        rows += &format!(
            "<tr><td>{ok}</td><td><a href=\"http://{d}.localhost:7777/\">{d}</a></td><td>{}s ago</td><td>{detail}</td></tr>",
            now().saturating_sub(*t),
            d = esc(d)
        );
    }
    let pins: String = app
        .store
        .lock()
        .unwrap()
        .learned
        .iter()
        .map(|(d, l)| format!("<tr><td>{}</td><td><code>{}</code></td><td>{}</td></tr>", esc(d), hex::encode(l.identity_id), l.checkpoint_size))
        .collect();
    Html(format!(
        r#"<!doctype html><meta charset="utf-8"><title>KeyWitness gateway</title>
<body style="font:15px/1.5 system-ui,sans-serif;max-width:60rem;margin:3rem auto;padding:0 1rem">
<h1>KeyWitness gateway</h1>
<p>Open any KeyWitness site as <code>http://&lt;domain&gt;.localhost:7777/</code>, for example
<a href="http://shop.keywitness.test.localhost:7777/">shop.keywitness.test</a>. The gateway connects with TLS 1.3 using the
site's raw public key and verifies its KeyWitness evidence. No X.509 certificate or certificate authority is involved.</p>
<h2>Recent sites</h2><table cellpadding=6><tr><th></th><th>domain</th><th>when</th><th>result</th></tr>{rows}</table>
<h2>Learned identities</h2><table cellpadding=6><tr><th>domain</th><th>identity</th><th>checkpoint floor</th></tr>{pins}</table>"#
    ))
    .into_response()
}

const HOP: &[&str] = &["connection", "keep-alive", "proxy-connection", "transfer-encoding", "upgrade", "te", "trailer", "host", "accept-encoding", "content-length"];

async fn handle(State(app): State<Arc<App>>, req: Request) -> Response {
    let browser = authed(&app, &req);
    if browser && req.uri().path() == "/v0/classify" {
        let host = req.uri().query().and_then(|q| q.strip_prefix("host=")).unwrap_or("").to_ascii_lowercase();
        let (keywitness, basis) = classify(&app, &host).await;
        return axum::Json(serde_json::json!({"host": host, "keywitness": keywitness, "basis": basis})).into_response();
    }
    if browser && req.uri().path() == "/v0/status" {
        return status_page(&app).await;
    }
    let forced = if browser { req.headers().get("x-keywitness-target").and_then(|v| v.to_str().ok()).map(str::to_string) } else { None };
    let domain = match forced.map(|d| DnsName::new(&d).map(|_| Some(d)).map_err(|_| "bad target".to_string())).unwrap_or_else(|| target(&req)) {
        Ok(Some(d)) => d,
        Ok(None) => return status_page(&app).await,
        Err(e) => return (StatusCode::BAD_REQUEST, e).into_response(),
    };
    let pq = req.uri().path_and_query().map(|p| p.as_str()).unwrap_or("/").to_string();
    let url = format!("https://{domain}:{}{pq}", app.site_port);
    let method = req.method().clone();
    let mut headers = HeaderMap::new();
    for (k, v) in req.headers() {
        if !HOP.contains(&k.as_str()) && !k.as_str().starts_with("x-keywitness-") {
            headers.append(k.clone(), v.clone());
        }
    }
    let body = match axum::body::to_bytes(req.into_body(), 16 << 20).await {
        Ok(b) => b,
        Err(e) => return (StatusCode::PAYLOAD_TOO_LARGE, e.to_string()).into_response(),
    };
    let res = app.http.request(method, &url).headers(headers).body(body).send().await;
    let v = app.last.lock().unwrap().clone().filter(|v| v.domain == domain);
    let resp = match (res, v) {
        (Ok(r), Some(v)) => Ok((r, v)),
        (Ok(_), None) => Err("connection succeeded but no KeyWitness verification was recorded".to_string()),
        (Err(e), _) => Err(reason(&e)),
    };
    let (r, v) = match resp {
        Ok(x) => x,
        Err(e) => {
            tracing::warn!(domain, "refused: {e}");
            app.recent.lock().unwrap().insert(domain.clone(), (now(), Err(e.clone())));
            return error_page(&domain, &e);
        }
    };
    app.recent.lock().unwrap().insert(domain.clone(), (now(), Ok(v.clone())));
    let status = r.status();
    let mut out = HeaderMap::new();
    for (k, val) in r.headers() {
        if !HOP.contains(&k.as_str()) && k != header::CONTENT_ENCODING {
            out.append(k.clone(), val.clone());
        }
    }
    let ins = |out: &mut HeaderMap, k: &'static str, val: String| {
        if let Ok(h) = HeaderValue::from_str(&val) {
            out.insert(k, h);
        }
    };
    ins(&mut out, "x-keywitness-identity", hex::encode(v.identity_id));
    ins(&mut out, "x-keywitness-witnesses", v.cosignatures.to_string());
    ins(&mut out, "x-keywitness-trust-basis", v.trust_basis.to_string());
    ins(&mut out, "x-keywitness-key-suite", v.key_suite.name().to_string());
    ins(&mut out, "x-keywitness-evidence-age", v.checkpoint_age.to_string());
    ins(&mut out, "x-keywitness-state-seq", v.state_seq.to_string());
    let is_html = out.get(header::CONTENT_TYPE).and_then(|c| c.to_str().ok()).is_some_and(|c| c.starts_with("text/html"));
    let bytes: Bytes = r.bytes().await.unwrap_or_default();
    // In browser mode the browser shows its own verified indicator; no page injection.
    let body = if is_html && !browser { Bytes::from(inject(&bytes, &banner(&v))) } else { bytes };
    let mut resp = Response::new(Body::from(body));
    *resp.status_mut() = status;
    *resp.headers_mut() = out;
    resp
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt().with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into())).init();
    let a = Args::parse();
    let policy = Arc::new(ClientPolicy::load(&a.trust)?);
    let store = Arc::new(Mutex::new(SeenStore::open(Some(a.state.clone()))));
    let (cfg, last) = client_config(policy, store.clone(), None)?;
    let mut b = reqwest::Client::builder();
    for pair in a.resolve.split(',').filter(|x| !x.is_empty()) {
        let (d, h) = pair.split_once('=').ok_or_else(|| anyhow::anyhow!("RESOLVE: domain=host"))?;
        let addr = tokio::net::lookup_host((h, a.site_port)).await?.next().ok_or_else(|| anyhow::anyhow!("cannot resolve {h}"))?;
        tracing::warn!("DNS override: {d} -> {h} ({addr})");
        b = b.resolve(d, addr);
    }
    let http = b
        .use_preconfigured_tls(cfg)
        .pool_max_idle_per_host(0) // fresh, freshly verified handshake for every request
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(15))
        .build()?;
    let dns_ip = match &a.dns_server {
        Some(h) => Some(tokio::net::lookup_host((h.as_str(), 53)).await?.next().ok_or_else(|| anyhow::anyhow!("DNS_SERVER {h}"))?.ip()),
        None => None,
    };
    let dns = keywitness_witness::DnsTxt::new(dns_ip).map_err(|e| tracing::warn!("no DNS discovery: {e}")).ok();
    let app = Arc::new(App {
        http,
        last,
        store,
        recent: Mutex::new(BTreeMap::new()),
        site_port: a.site_port,
        token: a.token.clone(),
        dns,
        classified: Mutex::new(BTreeMap::new()),
    });
    let router = axum::Router::new().fallback(handle).with_state(app);
    let l = tokio::net::TcpListener::bind(&a.listen).await?;
    let port = l.local_addr()?.port();
    tracing::info!("keywitness-gateway on http://{} - open http://<domain>.localhost:{}/", a.listen, port);
    if a.announce {
        println!("KEYWITNESS_GATEWAY_READY {port}");
    }
    axum::serve(l, router).await?;
    Ok(())
}
