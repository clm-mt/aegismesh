//! Talking to the log and the controller quorum (shared by the server and the agent).

use keywitness_protocol::hexfmt::d32_from_hex;
use keywitness_protocol::*;
use std::path::Path;
use std::time::Duration;

/// Like `atomic_write`, but the file is created readable by its owner only (private keys).
pub fn atomic_write_private(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    use std::io::Write;
    #[cfg(unix)]
    use std::os::unix::fs::OpenOptionsExt;
    if let Some(d) = path.parent() {
        std::fs::create_dir_all(d)?;
    }
    let tmp = path.with_extension("tmp");
    let _ = std::fs::remove_file(&tmp);
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    o.mode(0o600);
    o.open(&tmp)?.write_all(bytes)?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

pub fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()
}

pub struct LogOps {
    pub http: reqwest::Client,
    pub log_url: String,
    pub id: keywitness_crypto::Digest32,
    pub controller_urls: Vec<String>,
    pub token_file: String,
    /// Controller keys held by this server (self-serve sites, `keywitness-agent init`). When
    /// enough are present, approvals are signed locally instead of asking controller services.
    pub local_controllers: Vec<keywitness_crypto::SigningKey>,
}

impl LogOps {
    /// Submit a fully approved event (the log collects domain-control attestations itself).
    /// Returns the HTTP status and the log's message.
    pub async fn submit(&self, se: &SignedEvent) -> anyhow::Result<(u16, String)> {
        let r = self.http.post(format!("{}/v0/submit", self.log_url)).body(se.encode()).send().await?;
        Ok((r.status().as_u16(), r.text().await.unwrap_or_default()))
    }

    pub async fn evidence(&self) -> anyhow::Result<(EvidenceBundle, Vec<u8>)> {
        let r = self.http.get(format!("{}/v0/evidence/{}", self.log_url, hex::encode(self.id))).send().await?;
        anyhow::ensure!(r.status().is_success(), "evidence: {}", r.status());
        let b = r.bytes().await?.to_vec();
        Ok((EvidenceBundle::decode_exact(&b)?, b))
    }

    /// Collect a controller quorum for `body` and submit it to the log.
    pub async fn propose(&self, body: EventBody) -> anyhow::Result<()> {
        let st: serde_json::Value =
            self.http.get(format!("{}/v0/state/{}", self.log_url, hex::encode(self.id))).send().await?.json().await?;
        let mut se = SignedEvent::new(Event {
            version: WIRE_VERSION,
            identity: self.id,
            seq: st["seq"].as_u64().ok_or_else(|| anyhow::anyhow!("state: no seq"))? + 1,
            prev: d32_from_hex(st["head"].as_str().unwrap_or_default())?,
            timestamp: now(),
            body,
        });
        let threshold = st["threshold"].as_u64().unwrap_or(u64::MAX) as usize;
        for k in &self.local_controllers {
            if se.approvals.len() < threshold {
                se.approve(k).map_err(|e| anyhow::anyhow!("sign: {e}"))?;
            }
        }
        let token = if se.approvals.len() < threshold { std::fs::read_to_string(&self.token_file)?.trim().to_string() } else { String::new() };
        let mut errors = vec![];
        for url in &self.controller_urls {
            if se.approvals.len() >= threshold {
                break;
            }
            match self.http.post(format!("{url}/v0/approve")).bearer_auth(&token).body(se.encode()).send().await {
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
        let r = self.http.post(format!("{}/v0/submit", self.log_url)).body(se.encode()).send().await?;
        anyhow::ensure!(r.status().is_success(), "log rejected: {}", r.text().await.unwrap_or_default());
        Ok(())
    }

    /// Wait until a witness-quorum checkpoint satisfies `pred`.
    pub async fn wait_for(
        &self,
        secs: u64,
        pred: impl Fn(&EvidenceBundle) -> bool,
    ) -> anyhow::Result<(EvidenceBundle, Vec<u8>)> {
        let deadline = std::time::Instant::now() + Duration::from_secs(secs);
        loop {
            if let Ok((b, bytes)) = self.evidence().await {
                if pred(&b) {
                    return Ok((b, bytes));
                }
            }
            anyhow::ensure!(std::time::Instant::now() < deadline, "change not committed by the witnesses in time");
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    }
}
