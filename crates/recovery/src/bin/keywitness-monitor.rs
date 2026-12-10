//! keywitness-monitor: audit a public KeyWitness log from the outside.
//!
//! Anyone can run it. It downloads the published checkpoint and every entry and checks the
//! log signature and witness quorum (from the trust file browsers ship), every entry's
//! signatures and state transition and domain-control attestations (the witnesses' own
//! rules), that replaying the entries reproduces the checkpoint, and, with `--state`, that
//! the log never rewrote what this monitor saw before (append-only).
//! Exit 0: consistent. Exit 2: the log or its witnesses misbehaved. Exit 1: could not check.
//!
//!     keywitness-monitor --log https://keywitness.clm.mt/log --trust trust-public.json --state seen.json

use anyhow::{anyhow, bail, Context};
use clap::Parser;
use keywitness_protocol::api::decode_events;
use keywitness_protocol::hexfmt::*;
use keywitness_protocol::*;
use keywitness_transparency::c2sp::{verify_external, ExternalPolicy, Vkey};
use keywitness_transparency::{audit_log, SeenCheckpoint, WitnessPolicy};
use serde_json::json;

#[derive(Parser)]
#[command(about = "Audit a KeyWitness transparency log: signatures, witness quorum, full replay, append-only")]
struct Args {
    /// Base URL of the log's read API (e.g. https://keywitness.clm.mt/log).
    #[arg(long)]
    log: String,
    /// Trust file (origin, log key, witness keys, quorum), as shipped to browsers.
    #[arg(long)]
    trust: String,
    /// Remember the last verified checkpoint here; later runs require the log to extend it.
    #[arg(long)]
    state: Option<String>,
    /// Only list identities for this domain.
    #[arg(long)]
    domain: Option<String>,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct Seen {
    origin: String,
    size: u64,
    log_root: String,
    timestamp: u64,
}

fn get(http: &reqwest::blocking::Client, url: &str) -> anyhow::Result<Vec<u8>> {
    let r = http.get(url).send().with_context(|| format!("GET {url}"))?;
    if !r.status().is_success() {
        bail!("GET {url}: {}", r.status());
    }
    Ok(r.bytes()?.to_vec())
}

fn run(a: &Args) -> anyhow::Result<i32> {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let trust: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&a.trust)?)?;
    let policy = WitnessPolicy {
        origin: trust["origin"].as_str().ok_or_else(|| anyhow!("trust: origin"))?.to_string(),
        log_key: pk_from_hex(trust["log_key"].as_str().ok_or_else(|| anyhow!("trust: log_key"))?)?,
        witnesses: trust["witnesses"]
            .as_array()
            .ok_or_else(|| anyhow!("trust: witnesses"))?
            .iter()
            .map(|w| pk_from_hex(w.as_str().unwrap_or_default()))
            .collect::<Result<_, _>>()?,
        quorum: trust["quorum"].as_u64().ok_or_else(|| anyhow!("trust: quorum"))? as u8,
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
                .map_err(|e| anyhow!("trust: external_witnesses: {e}"))?
                .unwrap_or_default(),
            quorum: trust["external_quorum"].as_u64().unwrap_or(0) as u8,
            max_age: trust["max_external_age_secs"].as_u64().unwrap_or(3600),
            max_skew: trust["max_clock_skew_secs"].as_u64().unwrap_or(60),
        },
    };
    let http = reqwest::blocking::Client::builder().timeout(std::time::Duration::from_secs(30)).build()?;
    let base = a.log.trim_end_matches('/');
    let sc = SignedCheckpoint::decode_exact(&get(&http, &format!("{base}/v0/checkpoint"))?).map_err(|e| anyhow!("checkpoint: {e:?}"))?;
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_secs();
    if let Err(e) = verify_external(&sc, &policy.external, now) {
        println!("{}", json!({"ok": false, "misbehaviour": format!("external witnesses: {e}"), "log": base}));
        return Ok(2);
    }
    let mut entries = vec![];
    while (entries.len() as u64) < sc.checkpoint.size {
        let page = decode_events(&get(&http, &format!("{base}/v0/entries?from={}", entries.len()))?).map_err(|e| anyhow!("entries: {e:?}"))?;
        if page.is_empty() {
            break;
        }
        entries.extend(page);
    }
    let seen: Option<Seen> = match &a.state {
        Some(p) if std::path::Path::new(p).exists() => Some(serde_json::from_str(&std::fs::read_to_string(p)?)?),
        _ => None,
    };
    if let Some(s) = &seen {
        if s.origin != sc.checkpoint.origin {
            bail!("state file is for {}, this log is {}", s.origin, sc.checkpoint.origin);
        }
    }
    let prev = match &seen {
        Some(s) => Some(SeenCheckpoint { size: s.size, log_root: d32_from_hex(&s.log_root)? }),
        None => None,
    };
    let (log, cosigs) = match audit_log(&policy, &sc, &entries, prev) {
        Ok(r) => r,
        Err(why) => {
            println!("{}", json!({"ok": false, "misbehaviour": why, "log": base}));
            return Ok(2);
        }
    };
    let cp = &sc.checkpoint;
    if let Some(p) = &a.state {
        let s = Seen { origin: cp.origin.clone(), size: cp.size, log_root: hex::encode(cp.log_root), timestamp: cp.timestamp };
        std::fs::write(p, serde_json::to_string_pretty(&s)?)?;
    }
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_secs();
    let identities: Vec<_> = log
        .records
        .values()
        .map(|r| &r.state)
        .filter(|st| a.domain.as_deref().is_none_or(|d| st.domain.as_str() == d))
        .map(|st| {
            json!({
                "identity": hex::encode(st.identity_id), "domain": st.domain.as_str(), "status": st.status.name(), "seq": st.seq,
                "keys": st.op_keys.iter().map(|k| json!({"spki_sha256": hex::encode(k.spki_hash), "not_after": k.not_after})).collect::<Vec<_>>(),
            })
        })
        .collect();
    let report = json!({
        "ok": true, "origin": cp.origin, "size": cp.size, "log_root": hex::encode(cp.log_root),
        "checkpoint_age_secs": now.saturating_sub(cp.timestamp), "cosignatures": cosigs, "quorum": policy.quorum,
        "identities": identities,
    });
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(0)
}

fn main() {
    let a = Args::parse();
    match run(&a) {
        Ok(code) => std::process::exit(code),
        Err(e) => {
            eprintln!("{}", json!({"ok": false, "error": format!("{e:#}")}));
            std::process::exit(1)
        }
    }
}
