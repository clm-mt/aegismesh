//! Talking to the log and the controller quorum (shared by the server and the agent).

use keywitness_protocol::hexfmt::d32_from_hex;
use keywitness_protocol::*;
use std::time::Duration;

pub fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()
}

pub struct LogOps {
    pub http: reqwest::Client,
    pub log_url: String,
    pub id: keywitness_crypto::Digest32,
    pub controller_urls: Vec<String>,
    pub token_file: String,
}

impl LogOps {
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
        let token = std::fs::read_to_string(&self.token_file)?.trim().to_string();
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
