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
//!   keywitness-agent init --domain example.com   # once: create the identity (prints one DNS record)
//!   keywitness-agent run      # loop (default): sync the key, refresh the proof every INTERVAL
//!   keywitness-agent once     # one sync, e.g. as a certbot --deploy-hook
//!   keywitness-agent policy --allow ecdsa-p256,ed25519 --max-key-days 90   # one-time policy change

use anyhow::Context;
use keywitness_crypto::{sha256, SigningKey, Suite};
use keywitness_protocol::hexfmt::d32_from_hex;
use keywitness_protocol::x509;
use keywitness_protocol::*;
use keywitness_server::ops::{atomic_write_private, now, LogOps};
use clap::{Parser, Subcommand};
use std::path::{Path, PathBuf};
use std::time::Duration;

#[derive(Parser)]
#[command(about = "Bind your web server's certificate key to its KeyWitness identity and publish fresh proof")]
struct Args {
    /// Where `init` keeps this site's identity (agent.json, controllers.key, recovery-kit/).
    /// Values in agent.json are used when the options below are not given.
    #[arg(long, env = "KEYWITNESS_DIR", default_value = "/etc/keywitness", global = true)]
    dir: PathBuf,
    #[arg(long, env = "DOMAIN", global = true)]
    domain: Option<String>,
    #[arg(long, env = "IDENTITY_ID")]
    identity_id: Option<String>,
    /// The transparency log (default: the public KeyWitness test log).
    #[arg(long, env = "LOG_URL", global = true)]
    log_url: Option<String>,
    #[arg(long, env = "CONTROLLER_URLS", default_value = "")]
    controller_urls: String,
    #[arg(long, env = "TOKEN_FILE", default_value = "")]
    token_file: String,
    /// Certificate (PEM; the first block is the leaf), e.g. /etc/letsencrypt/live/<domain>/fullchain.pem.
    /// A directory means "the newest <domain>*.crt in it" (nginx's ACME module state_path).
    /// `tls://<host>:<port>` means "the certificate that server presents for the domain", read over
    /// TLS from the same machine or a private network (works with any web server; no file access).
    #[arg(long, env = "CERT")]
    cert: Option<PathBuf>,
    /// With --self-signed: where the private key is written.
    #[arg(long, env = "KEY")]
    key: Option<PathBuf>,
    /// No CA at all: generate and renew a P-256 self-signed certificate (KeyWitness-only sites,
    /// internal services, devices). Ordinary browsers will warn; KeyWitness browsers verify it.
    #[arg(long, env = "SELF_SIGNED", default_value_t = false)]
    self_signed: bool,
    /// Web root; the proof goes to <webroot>/.well-known/keywitness
    #[arg(long, env = "WEBROOT")]
    webroot: Option<PathBuf>,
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
    /// Create this site's identity: keys, one DNS TXT record to add, then wait for the witnesses.
    Init {
        /// Give up waiting for the DNS record after this many minutes (the record is valid for ~55).
        #[arg(long, default_value_t = 50)]
        wait_minutes: u64,
    },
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
    domain: String,
    cert: PathBuf,
    webroot: PathBuf,
}

/// What `init` saves in `<dir>/agent.json` (no secrets).
#[derive(serde::Serialize, serde::Deserialize)]
struct Saved {
    domain: String,
    identity_id: String,
    log_url: String,
}

const PUBLIC_LOG: &str = "https://keywitness.clm.mt/log";

fn secret_write(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    use std::io::Write;
    #[cfg(unix)]
    use std::os::unix::fs::OpenOptionsExt;
    if let Some(d) = path.parent() {
        std::fs::create_dir_all(d)?;
    }
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    o.mode(0o600);
    o.open(path).with_context(|| format!("{path:?} (refusing to overwrite an existing key)"))?.write_all(bytes)?;
    Ok(())
}

fn read_keys(path: &Path) -> anyhow::Result<Vec<SigningKey>> {
    std::fs::read_to_string(path)?
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| SigningKey::from_secret_bytes(&hex::decode(l.trim())?).map_err(|e| anyhow::anyhow!("{e}")))
        .collect()
}

/// `keywitness-agent init`: create the identity and get it into the log.
async fn init(dir: &Path, domain: &str, log_url: &str, wait_minutes: u64) -> anyhow::Result<()> {
    DnsName::new(domain).map_err(|e| anyhow::anyhow!("domain: {e}"))?;
    let cfg = dir.join("agent.json");
    let saved: Option<Saved> = std::fs::read_to_string(&cfg).ok().and_then(|t| serde_json::from_str(&t).ok());
    let http = reqwest::Client::builder().timeout(Duration::from_secs(60)).build()?;
    // Resume: an identity created earlier for this domain whose record may still be pending.
    let genesis_path = dir.join("genesis.bin");
    let g = match (&saved, std::fs::read(&genesis_path)) {
        (Some(s), Ok(b)) if s.domain == domain => {
            let g = SignedEvent::decode_exact(&b)?;
            anyhow::ensure!(
                now() < g.event.timestamp + 55 * 60,
                "the identity in {dir:?} was created over 55 minutes ago and its DNS record can no longer be validated; \
                 move {dir:?} aside and run init again (it prints a new record)"
            );
            g
        }
        (Some(s), _) => anyhow::bail!("{dir:?} already holds the identity for {}; use another --dir", s.domain),
        _ => {
            for d in [dir.to_path_buf(), dir.join("recovery-kit")] {
                std::fs::create_dir_all(&d)?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700))?;
                }
            }
            let suite = Suite::HybridEd25519MlDsa65;
            let gen = |n| (0..n).map(|_| SigningKey::generate(suite).map_err(|e| anyhow::anyhow!("{e}"))).collect::<anyhow::Result<Vec<_>>>();
            let (ctrl, rec) = (gen(3)?, gen(3)?);
            let recovery = RecoveryPolicy {
                keys: rec.iter().map(|k| k.public_key().clone()).collect(),
                threshold: 2,
                delay_secs: 7 * 86400,
                salt: keywitness_crypto::random_bytes::<32>().map_err(|e| anyhow::anyhow!("{e}"))?,
            };
            let policy = IdentityPolicy {
                max_op_key_lifetime: 90 * 86400,
                allowed_op_suites: {
                    let mut v: Vec<u16> =
                        [OpKeyKind::ED25519, OpKeyKind::ECDSA_P256, OpKeyKind::ECDSA_P384, OpKeyKind::RSA].iter().map(|k| k.code()).collect();
                    v.sort();
                    v
                },
                ..IdentityPolicy::default()
            };
            let mut g = keywitness_identity::build::genesis_event(
                domain,
                ctrl.iter().map(|k| k.public_key().clone()).collect(),
                2,
                recovery.commitment(),
                policy,
                now(),
            );
            for c in &ctrl {
                g.approve(c).map_err(|e| anyhow::anyhow!("{e}"))?;
            }
            keywitness_identity::genesis(&g).map_err(|e| anyhow::anyhow!("{e}"))?;
            // Online: two controller keys (enough to re-bind renewed certificate keys unattended).
            let hexk = |k: &SigningKey| hex::encode(k.to_secret_bytes());
            secret_write(&dir.join("controllers.key"), format!("{}\n{}\n", hexk(&ctrl[0]), hexk(&ctrl[1])).as_bytes())?;
            // Offline: the third controller key and the recovery keys (keywitness-recovery format).
            let kit = dir.join("recovery-kit");
            secret_write(&kit.join("controller-3.key"), hexk(&ctrl[2]).as_bytes())?;
            for (i, r) in rec.iter().enumerate() {
                secret_write(&kit.join(format!("recovery-{}.key", i + 1)), hexk(r).as_bytes())?;
            }
            secret_write(&kit.join("recovery-policy.bin"), &recovery.encode())?;
            secret_write(&genesis_path, &g.encode())?;
            let s = Saved { domain: domain.into(), identity_id: hex::encode(g.event.hash()), log_url: log_url.into() };
            std::fs::write(&cfg, serde_json::to_string_pretty(&s)?)?;
            g
        }
    };
    let id = hex::encode(g.event.hash());
    println!("\nAdd this DNS record for {domain} (any DNS provider, TTL as low as it allows):\n");
    println!("    _keywitness.{domain}.  TXT  \"keywitness1 id={id}\"\n");
    println!("Waiting until the witnesses see it (checking every 20 s, up to {wait_minutes} min)...");
    let deadline = std::time::Instant::now() + Duration::from_secs(wait_minutes * 60);
    let mut last = String::new();
    loop {
        let r = http.post(format!("{log_url}/v0/submit")).body(g.encode()).send().await;
        match r {
            Ok(r) if r.status().is_success() => break,
            Ok(r) => {
                let msg = r.text().await.unwrap_or_default();
                if msg.contains("identity already exists") {
                    break; // submitted on an earlier run
                }
                anyhow::ensure!(
                    !msg.contains("domain already bound"),
                    "{domain} already has a KeyWitness identity in this log; moving a domain to a new identity is a transfer (30-day delay), see deploy/README.md"
                );
                // "domain control not validated: 2 of 3 required domain attestations; ..." -> "2 of 3"
                let short = match msg.find(" required domain attestations") {
                    Some(i) => format!("{} witnesses see the record so far", msg[..i].rsplit(": ").next().unwrap_or("?")),
                    None => msg.trim().to_string(),
                };
                if short != last {
                    println!("  not yet: {short}");
                    last = short;
                }
            }
            Err(e) => println!("  log unreachable: {e}"),
        }
        anyhow::ensure!(std::time::Instant::now() < deadline, "gave up; run init again to keep waiting");
        tokio::time::sleep(Duration::from_secs(20)).await;
    }
    let ops = LogOps {
        http,
        log_url: log_url.into(),
        id: g.event.hash(),
        controller_urls: vec![],
        token_file: String::new(),
        local_controllers: vec![],
    };
    ops.wait_for(180, |_| true).await?;
    println!(
        "\nDone: {domain} has KeyWitness identity {id}, confirmed by the witnesses.\n\n\
         NOW: copy {kit:?} to offline storage (USB stick, password manager) and delete it from this server.\n\
         It is how you recover if this server is lost or taken over. Keep {dir:?}/controllers.key private.\n\n\
         Then run the agent with your certificate and web root, for example:\n\
         \n    keywitness-agent --dir {dir:?} --cert /etc/letsencrypt/live/{domain}/fullchain.pem --webroot /var/www/html run\n\n\
         and add to your web server, for the {domain} site: the response header `KeyWitness: v=1` and\n\
         serving /.well-known/keywitness from the web root (deploy/README.md has nginx, Caddy and Apache snippets).",
        kit = dir.join("recovery-kit")
    );
    Ok(())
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

/// Loopback, private (RFC 1918 / RFC 4193) or link-local addresses: the same host or a private
/// container network. A certificate read from anywhere else could come from a network attacker.
fn is_local(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v) => v.is_loopback() || v.is_private() || v.is_link_local(),
        std::net::IpAddr::V6(v) => v.is_loopback() || (v.segments()[0] & 0xfe00) == 0xfc00 || (v.segments()[0] & 0xffc0) == 0xfe80,
    }
}

/// Accepts whatever certificate the local server presents, but still checks its handshake
/// signature, so the server is proven to hold that certificate's private key.
#[derive(Debug)]
struct CaptureLeaf(std::sync::Arc<rustls::crypto::CryptoProvider>);
impl rustls::client::danger::ServerCertVerifier for CaptureLeaf {
    fn verify_server_cert(
        &self,
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &[rustls::pki_types::CertificateDer<'_>],
        _: &rustls::pki_types::ServerName<'_>,
        _: &[u8],
        _: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        m: &[u8],
        c: &rustls::pki_types::CertificateDer<'_>,
        d: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &rustls::pki_types::CertificateDer<'_>,
        d: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// The leaf certificate (DER) that `target` (host:port, local or private network only) presents
/// for `domain`.
async fn served_leaf(target: &str, domain: &str) -> anyhow::Result<Vec<u8>> {
    let addrs: Vec<_> = tokio::net::lookup_host(target).await?.collect();
    anyhow::ensure!(!addrs.is_empty(), "{target}: no address");
    anyhow::ensure!(
        addrs.iter().all(|a| is_local(a.ip())),
        "{target} is not on this machine or a private network; refusing to bind a certificate read over the Internet"
    );
    let provider = std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let cfg = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(std::sync::Arc::new(CaptureLeaf(provider)))
        .with_no_client_auth();
    let tcp = tokio::time::timeout(Duration::from_secs(10), tokio::net::TcpStream::connect(addrs[0])).await??;
    let name = rustls::pki_types::ServerName::try_from(domain.to_string())?;
    let tls = tokio::time::timeout(Duration::from_secs(10), tokio_rustls::TlsConnector::from(std::sync::Arc::new(cfg)).connect(name, tcp)).await??;
    let leaf = tls.get_ref().1.peer_certificates().and_then(|c| c.first()).ok_or_else(|| anyhow::anyhow!("{target}: no certificate"))?;
    Ok(leaf.to_vec())
}

impl Agent {
    /// The certificate file to bind. For a directory (nginx ACME module state), the most recently
    /// written `<domain>*.crt`; private key files are never opened.
    fn cert_path(&self) -> anyhow::Result<PathBuf> {
        if !self.cert.is_dir() {
            return Ok(self.cert.clone());
        }
        let mut best: Option<(std::time::SystemTime, PathBuf)> = None;
        for e in std::fs::read_dir(&self.cert)? {
            let e = e?;
            let name = e.file_name().to_string_lossy().into_owned();
            if !(name.starts_with(&self.domain) && name.ends_with(".crt")) {
                continue;
            }
            let m = e.metadata()?.modified()?;
            if best.as_ref().is_none_or(|(t, _)| m > *t) {
                best = Some((m, e.path()));
            }
        }
        best.map(|(_, p)| p).ok_or_else(|| anyhow::anyhow!("no {}*.crt in {:?} yet", self.domain, self.cert))
    }

    /// Self-signed mode: (re)generate when missing or past two thirds of its life.
    fn ensure_self_signed(&self) -> anyhow::Result<bool> {
        if let Ok(pem) = std::fs::read_to_string(&self.cert) {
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
        let mut p = rcgen::CertificateParams::new(vec![self.domain.clone()])?;
        let t = std::time::SystemTime::now();
        p.not_before = (t - Duration::from_secs(60)).into();
        p.not_after = (t + Duration::from_secs(30 * 86400)).into();
        p.distinguished_name.push(rcgen::DnType::CommonName, self.domain.clone());
        let cert = p.self_signed(&kp)?;
        atomic_write_private(&key_path, kp.serialize_pem().as_bytes())?;
        atomic_write(&self.cert, cert.pem().as_bytes())?;
        tracing::info!("generated self-signed P-256 certificate for {}", self.domain);
        Ok(true)
    }

    async fn sync(&self) -> anyhow::Result<()> {
        if self.a.self_signed && self.ensure_self_signed()? {
            if let Some(cmd) = &self.a.reload_cmd {
                let st = std::process::Command::new("sh").arg("-c").arg(cmd).status()?;
                anyhow::ensure!(st.success(), "reload command failed: {st}");
            }
        }
        let der = match self.cert.to_str().and_then(|s| s.strip_prefix("tls://")) {
            Some(target) => served_leaf(target, &self.domain).await?,
            None => {
                let cert_path = self.cert_path()?;
                let pem = std::fs::read_to_string(&cert_path)?;
                x509::pem_certs(&pem).into_iter().next().ok_or_else(|| anyhow::anyhow!("no certificate in {cert_path:?}"))?
            }
        };
        let leaf = x509::leaf(&der).ok_or_else(|| anyhow::anyhow!("cannot parse the certificate"))?;
        let kind = op_key_kind(leaf.spki_der).ok_or_else(|| anyhow::anyhow!("unsupported key type in certificate"))?;
        let h = sha256(leaf.spki_der);
        let (b, mut bytes) = self.ops.evidence().await?;
        anyhow::ensure!(b.state.domain.as_str() == self.domain, "identity is bound to {}, not {}", b.state.domain.as_str(), self.domain);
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
            tracing::info!("bound {} key {} to {} in {:?}", kind.name(), hex::encode(&h[..8]), self.domain, t0.elapsed());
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
        atomic_write(&self.webroot.join(".well-known/keywitness"), &bytes)?;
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
        atomic_write(&self.webroot.join(".well-known/keywitness.json"), json.as_bytes())?;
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
    let saved: Option<Saved> = std::fs::read_to_string(a.dir.join("agent.json")).ok().and_then(|t| serde_json::from_str(&t).ok());
    if let Some(Cmd::Init { wait_minutes }) = &a.cmd {
        let domain = a.domain.clone().ok_or_else(|| anyhow::anyhow!("init needs --domain"))?;
        let log_url = a.log_url.clone().or(saved.as_ref().map(|s| s.log_url.clone())).unwrap_or_else(|| PUBLIC_LOG.into());
        return init(&a.dir, &domain.to_ascii_lowercase(), log_url.trim_end_matches('/'), *wait_minutes).await;
    }
    let need = |v: Option<String>, what: &str| v.ok_or_else(|| anyhow::anyhow!("missing {what} (run `keywitness-agent init` first, or pass it)"));
    let domain = need(a.domain.clone().or(saved.as_ref().map(|s| s.domain.clone())), "--domain")?;
    let identity_id = need(a.identity_id.clone().or(saved.as_ref().map(|s| s.identity_id.clone())), "--identity-id")?;
    let log_url = a.log_url.clone().or(saved.as_ref().map(|s| s.log_url.clone())).unwrap_or_else(|| PUBLIC_LOG.into());
    let cert = a.cert.clone().ok_or_else(|| anyhow::anyhow!("missing --cert"))?;
    let webroot = a.webroot.clone().ok_or_else(|| anyhow::anyhow!("missing --webroot"))?;
    let keys_file = a.dir.join("controllers.key");
    let local_controllers = if keys_file.exists() { read_keys(&keys_file)? } else { vec![] };
    let ops = LogOps {
        http: reqwest::Client::builder().timeout(Duration::from_secs(20)).build()?,
        log_url: log_url.trim_end_matches('/').to_string(),
        id: d32_from_hex(&identity_id)?,
        controller_urls: a.controller_urls.split(',').filter(|s| !s.is_empty()).map(String::from).collect(),
        token_file: a.token_file.clone(),
        local_controllers,
    };
    let policy_args = match &a.cmd {
        Some(Cmd::Policy { allow, max_key_days, max_keys }) => Some((allow.clone(), *max_key_days, *max_keys)),
        _ => None,
    };
    let once = matches!(a.cmd, Some(Cmd::Once));
    let ag = Agent { a, ops, domain, cert, webroot };
    if let Some((allow, d, k)) = policy_args {
        return ag.policy(&allow, d, k).await;
    }
    if once {
        return ag.sync().await;
    }
    loop {
        if let Err(e) = ag.sync().await {
            tracing::error!("sync failed: {e:#}");
        }
        tokio::time::sleep(Duration::from_secs(ag.a.interval)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::is_local;

    /// Security regression: `--cert tls://` must never read a certificate over the Internet.
    #[test]
    fn tls_source_only_local_or_private() {
        for ok in ["127.0.0.1", "10.1.2.3", "172.16.0.5", "192.168.1.1", "169.254.1.1", "::1", "fd00::1", "fe80::1"] {
            assert!(is_local(ok.parse().unwrap()), "{ok}");
        }
        for no in ["8.8.8.8", "1.1.1.1", "172.32.0.1", "100.64.0.1", "2001:4860::8888", "::ffff:8.8.8.8", "::"] {
            assert!(!is_local(no.parse().unwrap()), "{no}");
        }
    }
}
