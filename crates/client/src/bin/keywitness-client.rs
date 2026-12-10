//! `keywitness-client`: connect to an origin over TLS 1.3, authenticate it with
//! KeyWitness (no X.509), and print a JSON report. Exit code 0 = authenticated.

use keywitness_client::{client_config_with_evidence, ClientPolicy, SeenStore};
use clap::Parser;
use serde_json::json;
use std::io::{Read, Write};
use std::sync::{Arc, Mutex};
use std::time::Instant;

#[derive(Parser, Debug)]
struct Args {
    /// host:port to connect to (TCP destination; may be an attacker after DNS hijack)
    #[arg(long)]
    connect: String,
    /// TLS server name (the domain being authenticated)
    #[arg(long)]
    sni: String,
    #[arg(long, env = "TRUST_FILE")]
    trust: String,
    /// Rollback-protection state file (per client)
    #[arg(long)]
    state: Option<String>,
    #[arg(long, default_value = "/")]
    path: String,
    /// Repeat the connection N times (for latency measurement)
    #[arg(long, default_value_t = 1)]
    repeat: usize,
    /// Proof file to use when the server staples none (stock servers, e.g. nginx/OpenSSL
    /// raw-public-key mode). Fetch it from https://<site>/.well-known/keywitness.
    #[arg(long)]
    evidence_file: Option<String>,
}

fn main() {
    let a = Args::parse();
    let policy = Arc::new(ClientPolicy::load(&a.trust).expect("trust config"));
    let store = Arc::new(Mutex::new(SeenStore::open(a.state.clone())));
    let mut last_report = json!({});
    let mut ok_all = true;
    let mut times = vec![];
    for _ in 0..a.repeat {
        let ext = a.evidence_file.as_ref().map(|f| std::fs::read(f).expect("evidence file"));
        let (cfg, last) = client_config_with_evidence(policy.clone(), store.clone(), None, ext).expect("config");
        let t0 = Instant::now();
        let r = (|| -> Result<serde_json::Value, String> {
            let name = rustls::pki_types::ServerName::try_from(a.sni.clone()).map_err(|e| e.to_string())?;
            let mut conn = rustls::ClientConnection::new(Arc::new(cfg), name).map_err(|e| e.to_string())?;
            let mut sock = std::net::TcpStream::connect(&a.connect).map_err(|e| format!("tcp: {e}"))?;
            while conn.is_handshaking() {
                conn.complete_io(&mut sock).map_err(|e| e.to_string())?;
            }
            let hs = t0.elapsed();
            let mut tls = rustls::Stream::new(&mut conn, &mut sock);
            tls.write_all(format!("GET {} HTTP/1.1\r\nhost: {}\r\nconnection: close\r\n\r\n", a.path, a.sni).as_bytes())
                .map_err(|e| e.to_string())?;
            let mut out = Vec::new();
            let _ = tls.read_to_end(&mut out);
            let v = last.lock().unwrap().clone().ok_or("no verification recorded")?;
            Ok(json!({
                "authenticated": true,
                "handshake_ms": hs.as_secs_f64() * 1000.0,
                "tls_version": format!("{:?}", conn.protocol_version()),
                "cipher_suite": format!("{:?}", conn.negotiated_cipher_suite().map(|s| s.suite())),
                "key_exchange": format!("{:?}", conn.negotiated_key_exchange_group().map(|g| g.name())),
                "server_auth": "RFC 7250 raw public key + KeyWitness evidence (no X.509)",
                "identity_id": hex::encode(v.identity_id),
                "domain": v.domain,
                "state_seq": v.state_seq,
                "checkpoint_size": v.checkpoint_size,
                "checkpoint_age_secs": v.checkpoint_age,
                "witness_cosignatures": v.cosignatures,
                "operational_key_suite": v.key_suite.name(),
                "operational_key_not_after": v.key_not_after,
                "identity_status": v.status,
                "trust_basis": v.trust_basis,
                "http_status_line": String::from_utf8_lossy(&out).lines().next().unwrap_or("").to_string(),
            }))
        })();
        times.push(t0.elapsed().as_secs_f64() * 1000.0);
        match r {
            Ok(v) => last_report = v,
            Err(e) => {
                ok_all = false;
                last_report = json!({"authenticated": false, "error": e, "connect": a.connect, "sni": a.sni});
                break;
            }
        }
    }
    if a.repeat > 1 {
        times.sort_by(|x, y| x.partial_cmp(y).unwrap());
        last_report["latency_ms"] = json!({"n": times.len(), "min": times[0], "median": times[times.len()/2], "max": times[times.len()-1]});
    }
    println!("{}", serde_json::to_string_pretty(&last_report).unwrap());
    std::process::exit(if ok_all { 0 } else { 1 });
}
