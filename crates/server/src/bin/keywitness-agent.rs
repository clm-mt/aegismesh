//! keywitness-agent: KeyWitness for an existing web server, the way certbot does certificates.
//!
//! Keep nginx / Caddy / Apache and your certificate (Let's Encrypt, any CA, or one this
//! agent self-signs). The agent:
//!  1. binds the certificate's key to your KeyWitness identity (controller quorum + witnesses),
//!     re-binding automatically whenever the certificate is renewed, and retiring old keys;
//!  2. keeps a fresh, witness-cosigned proof at `<webroot>/.well-known/keywitness`, which the
//!     web server serves as a static file.
//!
//! Ordinary browsers keep using the CA certificate. KeyWitness browsers check that the key in
//! the TLS handshake is the one the witnesses confirmed for the domain, and ignore the CA. No
//! proxy in front of the site, no port, no change to the TLS stack.
//!
//!   keywitness-agent run      # loop (default): sync the key, refresh the proof every INTERVAL
//!   keywitness-agent once     # one sync, e.g. as a certbot --deploy-hook
//!   keywitness-agent policy --allow ecdsa-p256,ed25519 --max-key-days 90   # one-time policy change

use keywitness_crypto::sha256;
use keywitness_protocol::hexfmt::d32_from_hex;
use keywitness_protocol::x509;
use keywitness_protocol::*;
use keywitness_server::ops::{now, LogOps};
use clap::{Parser, Subcommand};
use std::path::{Path, PathBuf};
use std::time::Duration;

#[derive(Parser)]
#[command(about = "Bind your web server's certificate key to its KeyWitness identity and publish fresh proof")]
struct Args {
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
    /// Certificate (PEM; the first block is the leaf), e.g. /etc/letsencrypt/live/<domain>/fullchain.pem.
    /// A directory means "the newest <domain>*.crt in it" (nginx's ACME module state_path).
    #[arg(long, env = "CERT")]
    cert: PathBuf,
    /// With --self-signed: where the private key is written.
    #[arg(long, env = "KEY")]
    key: Option<PathBuf>,
    /// No CA at all: generate and renew a P-256 self-signed certificate (KeyWitness-only sites,
    /// internal services, devices). Ordinary browsers will warn; KeyWitness browsers verify it.
    #[arg(long, env = "SELF_SIGNED", default_value_t = false)]
    self_signed: bool,
    /// Web root; the proof goes to <webroot>/.well-known/keywitness
    #[arg(long, env = "WEBROOT")]
    webroot: PathBuf,
    /// Seconds between proof refreshes (keep well under the browsers' max checkpoint age).
    #[arg(long, env = "INTERVAL", default_value_t = 30)]
    interval: u64,
    /// Several servers share the identity with different keys: never revoke other keys.
    #[arg(long, env = "SHARED_KEYS", default_value_t = false)]
    shared_keys: bool,
    /// Command run after a self-signed certificate is (re)generated, e.g. "nginx -s reload".
    #[arg(long, env = "RELOAD_CMD")]
    reload_cmd: Option<String>,
    #[command(subcommand)]
    cmd: Option<Cmd>,
}

#[derive(Subcommand)]
enum Cmd {
    Run,
    Once,
    /// Change which key kinds and lifetimes the identity accepts (controller quorum).
    Policy {
        #[arg(long, value_delimiter = ',')]
        allow: Vec<String>,
        #[arg(long)]
        max_key_days: Option<u64>,
        #[arg(long)]
        max_keys: Option<u8>,
    },
}

struct Agent {
    a: Args,
    ops: LogOps,
}

fn atomic_write(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    if let Some(d) = path.parent() {
        std::fs::create_dir_all(d)?;
    }
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, bytes)?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

impl Agent {
    /// The certificate file to bind. For a directory (nginx ACME module state), the most recently
    /// written `<domain>*.crt`; private key files are never opened.
    fn cert_path(&self) -> anyhow::Result<PathBuf> {
        if !self.a.cert.is_dir() {
            return Ok(self.a.cert.clone());
        }
        let mut best: Option<(std::time::SystemTime, PathBuf)> = None;
        for e in std::fs::read_dir(&self.a.cert)? {
            let e = e?;
            let name = e.file_name().to_string_lossy().into_owned();
            if !(name.starts_with(&self.a.domain) && name.ends_with(".crt")) {
                continue;
            }
            let m = e.metadata()?.modified()?;
            if best.as_ref().is_none_or(|(t, _)| m > *t) {
                best = Some((m, e.path()));
            }
        }
        best.map(|(_, p)| p).ok_or_else(|| anyhow::anyhow!("no {}*.crt in {:?} yet", self.a.domain, self.a.cert))
    }

    /// Self-signed mode: (re)generate when missing or past two thirds of its life.
    fn ensure_self_signed(&self) -> anyhow::Result<bool> {
        if let Ok(pem) = std::fs::read_to_string(&self.a.cert) {
            if let Some(der) = x509::pem_certs(&pem).first() {
                if let Some(l) = x509::leaf(der) {
                    if now() < l.not_before + (l.not_after - l.not_before) * 2 / 3 {
                        return Ok(false);
                    }
                }
            }
        }
        let key_path = self.a.key.clone().ok_or_else(|| anyhow::anyhow!("--self-signed needs --key"))?;
        let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
        let mut p = rcgen::CertificateParams::new(vec![self.a.domain.clone()])?;
        let t = std::time::SystemTime::now();
        p.not_before = (t - Duration::from_secs(60)).into();
        p.not_after = (t + Duration::from_secs(30 * 86400)).into();
        p.distinguished_name.push(rcgen::DnType::CommonName, self.a.domain.clone());
        let cert = p.self_signed(&kp)?;
        atomic_write(&key_path, kp.serialize_pem().as_bytes())?;
        atomic_write(&self.a.cert, cert.pem().as_bytes())?;
        tracing::info!("generated self-signed P-256 certificate for {}", self.a.domain);
        Ok(true)
    }

    async fn sync(&self) -> anyhow::Result<()> {
        if self.a.self_signed && self.ensure_self_signed()? {
            if let Some(cmd) = &self.a.reload_cmd {
                let st = std::process::Command::new("sh").arg("-c").arg(cmd).status()?;
                anyhow::ensure!(st.success(), "reload command failed: {st}");
            }
        }
        let cert_path = self.cert_path()?;
        let pem = std::fs::read_to_string(&cert_path)?;
        let der = x509::pem_certs(&pem).into_iter().next().ok_or_else(|| anyhow::anyhow!("no certificate in {cert_path:?}"))?;
        let leaf = x509::leaf(&der).ok_or_else(|| anyhow::anyhow!("cannot parse the certificate"))?;
        let kind = op_key_kind(leaf.spki_der).ok_or_else(|| anyhow::anyhow!("unsupported key type in certificate"))?;
        let h = sha256(leaf.spki_der);
        let (b, mut bytes) = self.ops.evidence().await?;
        anyhow::ensure!(b.state.domain.as_str() == self.a.domain, "identity is bound to {}, not {}", b.state.domain.as_str(), self.a.domain);
        let t = now();
        anyhow::ensure!(leaf.not_after > t, "the certificate has expired");
        let pol = &b.state.policy;
        anyhow::ensure!(
            pol.allowed_op_suites.contains(&kind.code()),
            "identity policy does not allow {} keys; run: keywitness-agent policy --allow {}",
            kind.name(),
            kind.name().to_lowercase()
        );
        let renew_margin = (pol.max_op_key_lifetime / 4).min(86400);
        let current = b.state.op_key(&h).cloned();
        let need = match &current {
            None => true,
            // Authorisation ends before the certificate does: renew it in time.
            Some(op) => op.not_after < leaf.not_after.min(t + pol.max_op_key_lifetime) && op.not_after <= t + renew_margin,
        };
        if need {
            if current.is_some() {
                // Same key, authorisation running out: re-bind (brief window, logged).
                self.ops.propose(EventBody::RevokeKey { spki_hash: h, reason: 0 }).await?;
                self.ops.wait_for(120, |e| e.state.op_key(&h).is_none()).await?;
            }
            // Make room at the key limit (oldest first, never the new key).
            let mut others: Vec<_> = b.state.op_keys.iter().filter(|o| o.spki_hash != h).cloned().collect();
            others.sort_by_key(|o| o.not_after);
            let excess = (others.len() + 1).saturating_sub(pol.max_op_keys as usize);
            for o in others.iter().take(excess) {
                self.ops.propose(EventBody::RevokeKey { spki_hash: o.spki_hash, reason: 0 }).await?;
            }
            let key = OperationalKey {
                spki_der: leaf.spki_der.to_vec(),
                not_before: t,
                not_after: leaf.not_after.min(t + pol.max_op_key_lifetime),
            };
            let t0 = std::time::Instant::now();
            self.ops.propose(EventBody::AuthorizeKey { key }).await?;
            let (_, nb) = self.ops.wait_for(120, |e| e.state.op_key(&h).is_some()).await?;
            bytes = nb;
            tracing::info!("bound {} key {} to {} in {:?}", kind.name(), hex::encode(&h[..8]), self.a.domain, t0.elapsed());
            if !self.a.shared_keys {
                for o in others.iter().skip(excess) {
                    if let Err(e) = self.ops.propose(EventBody::RevokeKey { spki_hash: o.spki_hash, reason: 0 }).await {
                        tracing::warn!("retiring old key {} failed (it still expires): {e}", hex::encode(&o.spki_hash[..8]));
                    } else {
                        tracing::info!("retired old key {}", hex::encode(&o.spki_hash[..8]));
                    }
                }
            }
        }
        atomic_write(&self.a.webroot.join(".well-known/keywitness"), &bytes)?;
        // Human-readable summary (transparency for visitors and operators; not used to verify).
        let e = EvidenceBundle::decode_exact(&bytes)?;
        let cp = &e.checkpoint.checkpoint;
        let op = e.state.op_key(&h);
        let summary = serde_json::json!({
            "domain": e.state.domain.as_str(),
            "identity": hex::encode(e.state.identity_id),
            "status": e.state.status.name(),
            "binding": e.state.binding.name(),
            "state_seq": e.state.seq,
            "tls_key_sha256": hex::encode(h),
            "tls_key_kind": kind.name(),
            "tls_key_bound_until": op.map(|o| o.not_after),
            "certificate_not_after": leaf.not_after,
            "authorised_keys": e.state.op_keys.len(),
            "checkpoint_size": cp.size,
            "checkpoint_time": cp.timestamp,
            "witness_cosignatures": e.checkpoint.cosignatures.len(),
            "proof_bytes": bytes.len(),
            "generated_at": now(),
        });
        let json = serde_json::to_string_pretty(&summary)?;
        atomic_write(&self.a.webroot.join(".well-known/keywitness.json"), json.as_bytes())?;
        Ok(())
    }

    async fn policy(&self, allow: &[String], days: Option<u64>, keys: Option<u8>) -> anyhow::Result<()> {
        let (b, _) = self.ops.evidence().await?;
        let mut p = b.state.policy.clone();
        if !allow.is_empty() {
            let mut v = allow
                .iter()
                .map(|s| OpKeyKind::from_name(s).map(|k| k.code()).ok_or_else(|| anyhow::anyhow!("unknown key kind {s}")))
                .collect::<anyhow::Result<Vec<u16>>>()?;
            v.sort();
            v.dedup();
            p.allowed_op_suites = v;
        }
        if let Some(d) = days {
            p.max_op_key_lifetime = d * 86400;
        }
        if let Some(k) = keys {
            p.max_op_keys = k;
        }
        self.ops.propose(EventBody::UpdatePolicy { policy: p.clone() }).await?;
        self.ops.wait_for(120, |e| e.state.policy == p).await?;
        let names: Vec<_> = p.allowed_op_suites.iter().map(|c| OpKeyKind(*c).name()).collect();
        println!("policy updated: keys {names:?}, max lifetime {} days, max keys {}", p.max_op_key_lifetime / 86400, p.max_op_keys);
        Ok(())
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    tracing_subscriber::fmt().with_env_filter(std::env::var("RUST_LOG").unwrap_or_else(|_| "info".into())).init();
    let a = Args::parse();
    let ops = LogOps {
        http: reqwest::Client::builder().timeout(Duration::from_secs(20)).build()?,
        log_url: a.log_url.clone(),
        id: d32_from_hex(&a.identity_id)?,
        controller_urls: a.controller_urls.split(',').filter(|s| !s.is_empty()).map(String::from).collect(),
        token_file: a.token_file.clone(),
    };
    let cmd = a.cmd.as_ref().map(|c| match c {
        Cmd::Run => 0,
        Cmd::Once => 1,
        Cmd::Policy { .. } => 2,
    });
    let policy_args = match &a.cmd {
        Some(Cmd::Policy { allow, max_key_days, max_keys }) => Some((allow.clone(), *max_key_days, *max_keys)),
        _ => None,
    };
    let ag = Agent { a, ops };
    match cmd.unwrap_or(0) {
        1 => ag.sync().await,
        2 => {
            let (allow, d, k) = policy_args.unwrap();
            ag.policy(&allow, d, k).await
        }
        _ => loop {
            if let Err(e) = ag.sync().await {
                tracing::error!("sync failed: {e:#}");
            }
            tokio::time::sleep(Duration::from_secs(ag.a.interval)).await;
        },
    }
}
