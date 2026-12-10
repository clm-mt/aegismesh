//! `keywitness-recovery`: offline ceremony tooling.
//!
//! * `lab-init`   — generate every laboratory key, the genesis event and the client trust file.
//! * `recovery-initiate` / `recovery-finalize` / `contest` — recovery ceremonies against a running log.
//!
//! Laboratory secrets are written as hex seed files. In production, controller,
//! recovery, witness and log keys belong in separate HSMs / offline devices
//! under different administrative control (see RISKS.md R-OPS-1).

use keywitness_crypto::{SigningKey, Suite};
use keywitness_identity::build;
use keywitness_protocol::hexfmt::*;
use keywitness_protocol::*;
use anyhow::{bail, Context};
use clap::{Parser, Subcommand};
use serde_json::json;
use std::path::{Path, PathBuf};

#[derive(Parser)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    LabInit {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long, default_value = "shop.keywitness.test")]
        domain: String,
        #[arg(long, default_value = "lab.keywitness.test/log/0")]
        origin: String,
        #[arg(long, default_value = "hybrid")]
        controller_suite: String,
        #[arg(long, default_value = "ed25519")]
        witness_suite: String,
        #[arg(long, default_value_t = 120)]
        max_age: u64,
        #[arg(long, default_value_t = 3600)]
        recovery_delay: u64,
        /// Certificate-key mode from the start: also allow ECDSA P-256/P-384 and RSA keys, valid up to
        /// 90 days (a CA certificate's lifetime, the state machine's maximum), so `keywitness-agent` can bind a web server's key.
        #[arg(long)]
        certificate_keys: bool,
        #[arg(long)]
        force: bool,
    },
    RecoveryInitiate {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        log_url: String,
    },
    RecoveryFinalize {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        log_url: String,
    },
    Contest {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        log_url: String,
    },
    /// Register a new identity for `domain` with ephemeral controllers (lab/testing).
    /// Prints the TXT record the witnesses will look for, then submits.
    Register {
        #[arg(long)]
        domain: String,
        #[arg(long)]
        log_url: String,
    },
}

fn suite(s: &str) -> Suite {
    match s {
        "ed25519" => Suite::Ed25519,
        "mldsa65" => Suite::MlDsa65,
        _ => Suite::HybridEd25519MlDsa65,
    }
}

fn write_secret(p: &Path, k: &SigningKey) -> anyhow::Result<()> {
    std::fs::write(p, hex::encode(k.to_secret_bytes()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // Readable by the (single, unprivileged) lab container user; never commit.
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o644))?;
    }
    Ok(())
}

fn read_secret(p: &Path) -> anyhow::Result<SigningKey> {
    SigningKey::from_secret_bytes(&hex::decode(std::fs::read_to_string(p).with_context(|| p.display().to_string())?.trim())?)
        .map_err(|e| anyhow::anyhow!("{e}"))
}

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()
}

/// Write the lab zone for `domain` with `_keywitness` TXT records for `ids`.
fn write_zone(dir: &Path, domain: &str, ids: &[&str], serial: u32) -> anyhow::Result<()> {
    let d = dir.join("dns");
    std::fs::create_dir_all(&d)?;
    std::fs::write(d.join("Corefile"), format!("{domain}:53 {{\n    file /dns/zone {{\n        reload 2s\n    }}\n    log\n    errors\n}}\n"))?;
    let mut z = format!(
        "$ORIGIN {domain}.\n$TTL 5\n@ IN SOA ns.{domain}. hostmaster.{domain}. {serial} 60 60 3600 5\n@ IN NS ns.{domain}.\nns IN A 127.0.0.1\n"
    );
    for id in ids {
        z += &format!("_keywitness IN TXT \"keywitness1 id={id}\"\n");
    }
    std::fs::write(d.join("zone"), z)?;
    Ok(())
}

fn lab_env(dir: &Path) -> anyhow::Result<serde_json::Value> {
    Ok(serde_json::from_str(&std::fs::read_to_string(dir.join("lab.json"))?)?)
}

fn next_event(log_url: &str, id: &str, body: EventBody) -> anyhow::Result<SignedEvent> {
    let st: serde_json::Value = reqwest::blocking::get(format!("{log_url}/v0/state/{id}"))?.json()?;
    Ok(SignedEvent::new(Event {
        version: WIRE_VERSION,
        identity: d32_from_hex(id)?,
        seq: st["seq"].as_u64().unwrap() + 1,
        prev: d32_from_hex(st["head"].as_str().unwrap())?,
        timestamp: now(),
        body,
    }))
}

fn submit(log_url: &str, se: &SignedEvent) -> anyhow::Result<()> {
    let r = reqwest::blocking::Client::new().post(format!("{log_url}/v0/submit")).body(se.encode()).send()?;
    let s = r.status();
    let t = r.text()?;
    if !s.is_success() {
        bail!("log rejected {}: {t}", se.event.body.name());
    }
    println!("submitted {}: {t}", se.event.body.name());
    Ok(())
}

fn main() -> anyhow::Result<()> {
    // reqwest is built with rustls (workspace feature unification): select AWS-LC.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    match Cli::parse().cmd {
        Cmd::LabInit { dir, domain, origin, controller_suite, witness_suite, max_age, recovery_delay, certificate_keys, force } => {
            if dir.join("genesis.bin").exists() && !force {
                bail!("{} already initialised (use --force to overwrite)", dir.display());
            }
            std::fs::create_dir_all(&dir)?;
            let cs = suite(&controller_suite);
            let ws = suite(&witness_suite);
            let log = SigningKey::generate(ws).unwrap();
            write_secret(&dir.join("log.key"), &log)?;
            let mut wit_pks = vec![];
            for i in 1..=4 {
                let w = SigningKey::generate(ws).unwrap();
                write_secret(&dir.join(format!("witness-{i}.key")), &w)?;
                wit_pks.push(pk_to_hex(w.public_key()));
            }
            let mut ctrl = vec![];
            for i in 1..=3 {
                let c = SigningKey::generate(cs).unwrap();
                write_secret(&dir.join(format!("controller-{i}.key")), &c)?;
                ctrl.push(c);
            }
            let mut rec = vec![];
            for i in 1..=3 {
                let r = SigningKey::generate(cs).unwrap();
                write_secret(&dir.join(format!("recovery-{i}.key")), &r)?;
                rec.push(r);
            }
            let policy = RecoveryPolicy {
                keys: rec.iter().map(|k| k.public_key().clone()).collect(),
                threshold: 2,
                delay_secs: recovery_delay,
                salt: keywitness_crypto::random_bytes::<32>().unwrap(),
            };
            std::fs::write(dir.join("recovery-policy.bin"), policy.encode())?;
            std::fs::write(dir.join("controller-token"), hex::encode(keywitness_crypto::random_bytes::<32>().unwrap()))?;
            let mut g = build::genesis_event(
                &domain,
                ctrl.iter().map(|k| k.public_key().clone()).collect(),
                2,
                policy.commitment(),
                if certificate_keys {
                    IdentityPolicy {
                        max_op_key_lifetime: 90 * 86400,
                        allowed_op_suites: vec![
                            OpKeyKind::ED25519.code(),
                            OpKeyKind::MLDSA65.code(),
                            OpKeyKind::ECDSA_P256.code(),
                            OpKeyKind::ECDSA_P384.code(),
                            OpKeyKind::RSA.code(),
                        ],
                        ..IdentityPolicy::default()
                    }
                } else {
                    IdentityPolicy::default()
                },
                now(),
            );
            for c in &ctrl {
                g.approve(c).unwrap();
            }
            keywitness_identity::genesis(&g).map_err(|e| anyhow::anyhow!("{e}"))?;
            let id = hex::encode(g.event.hash());
            std::fs::write(dir.join("genesis.bin"), g.encode())?;
            let trust = json!({
                "origin": origin,
                "log_key": pk_to_hex(log.public_key()),
                "witnesses": wit_pks,
                "quorum": 3,
                "max_checkpoint_age_secs": max_age,
                "max_clock_skew_secs": 60,
                "pins": [{"domain": domain, "identity_id": id}],
            });
            std::fs::write(dir.join("trust.json"), serde_json::to_string_pretty(&trust)?)?;
            // Same trust anchors, no pins: first contact is domain-validated by the witness quorum.
            let mut dv = trust.clone();
            dv["pins"] = json!([]);
            dv["bootstrap"] = json!("domain-validated");
            std::fs::write(dir.join("trust-dv.json"), serde_json::to_string_pretty(&dv)?)?;
            // Lab DNS (CoreDNS): the domain-control proof the witnesses check.
            write_zone(&dir, &domain, &[&id], 1)?;
            let env = json!({"identity_id": id, "domain": domain, "origin": origin, "log_key": pk_to_hex(log.public_key())});
            std::fs::write(dir.join("lab.json"), serde_json::to_string_pretty(&env)?)?;
            std::fs::write(
                dir.join("lab.env"),
                format!(
                    "IDENTITY_ID={id}\nDOMAIN={domain}\nORIGIN={origin}\nLOG_KEY={}\nGATEWAY_TOKEN={}\n",
                    pk_to_hex(log.public_key()),
                    hex::encode(keywitness_crypto::random_bytes::<16>().unwrap())
                ),
            )?;
            println!("{}", serde_json::to_string_pretty(&json!({
                "identity_id": id, "domain": domain, "controllers": "3 (2 required), suite ".to_string() + cs.name(),
                "recovery": format!("3 offline keys (2 required), delay {recovery_delay}s"),
                "witnesses": format!("4 (3 required), suite {}", ws.name()), "dir": dir,
            }))?);
        }
        Cmd::RecoveryInitiate { dir, log_url } => {
            let env = lab_env(&dir)?;
            let id = env["identity_id"].as_str().unwrap();
            let reveal = RecoveryPolicy::decode_exact(&std::fs::read(dir.join("recovery-policy.bin"))?)?;
            let suite = reveal.keys[0].suite;
            let mut new_ctrl = vec![];
            for i in 1..=3 {
                let k = SigningKey::generate(suite).unwrap();
                write_secret(&dir.join(format!("new-controller-{i}.key")), &k)?;
                new_ctrl.push(k);
            }
            let mut new_rec = vec![];
            for i in 1..=3 {
                let k = SigningKey::generate(suite).unwrap();
                write_secret(&dir.join(format!("new-recovery-{i}.key")), &k)?;
                new_rec.push(k);
            }
            let new_policy = RecoveryPolicy {
                keys: new_rec.iter().map(|k| k.public_key().clone()).collect(),
                threshold: 2,
                delay_secs: reveal.delay_secs,
                salt: keywitness_crypto::random_bytes::<32>().unwrap(),
            };
            std::fs::write(dir.join("new-recovery-policy.bin"), new_policy.encode())?;
            let mut se = next_event(
                &log_url,
                id,
                EventBody::RecoveryInitiate {
                    reveal,
                    new_controllers: new_ctrl.iter().map(|k| k.public_key().clone()).collect(),
                    new_threshold: 2,
                    new_recovery_commitment: new_policy.commitment(),
                },
            )?;
            for i in [1, 2] {
                se.approve(&read_secret(&dir.join(format!("recovery-{i}.key")))?).unwrap();
            }
            for k in &new_ctrl {
                se.approve(k).unwrap();
            }
            submit(&log_url, &se)?;
        }
        Cmd::RecoveryFinalize { dir, log_url } => {
            let env = lab_env(&dir)?;
            let mut se = next_event(&log_url, env["identity_id"].as_str().unwrap(), EventBody::RecoveryFinalize)?;
            for i in [1, 2] {
                se.approve(&read_secret(&dir.join(format!("new-controller-{i}.key")))?).unwrap();
            }
            submit(&log_url, &se)?;
        }
        Cmd::Contest { dir, log_url } => {
            let env = lab_env(&dir)?;
            let mut se = next_event(&log_url, env["identity_id"].as_str().unwrap(), EventBody::RecoveryContest)?;
            for i in [1, 2] {
                se.approve(&read_secret(&dir.join(format!("controller-{i}.key")))?).unwrap();
            }
            submit(&log_url, &se)?;
        }
        Cmd::Register { domain, log_url } => {
            let ctrl: Vec<SigningKey> = (0..3).map(|_| SigningKey::generate(Suite::Ed25519).unwrap()).collect();
            let mut g = keywitness_identity::build::genesis_event(
                &domain,
                ctrl.iter().map(|k| k.public_key().clone()).collect(),
                2,
                keywitness_crypto::random_bytes::<32>().unwrap(),
                IdentityPolicy::default(),
                now(),
            );
            for c in &ctrl {
                g.approve(c).unwrap();
            }
            println!("expects: _keywitness.{domain} TXT \"keywitness1 id={}\"", hex::encode(g.event.hash()));
            submit(&log_url, &g)?;
        }
    }
    Ok(())
}
