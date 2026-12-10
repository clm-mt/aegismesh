//! In-process KeyWitness laboratory used by the integration and adversarial suites.
//!
//! Everything cryptographic is real (AWS-LC signatures, RFC 9162 proofs, real
//! TLS 1.3 handshakes over loopback TCP). What is simulated is *independence*:
//! all controllers and witnesses are keys held by one process.

use keywitness_client::{client_config, ClientPolicy, FixedClock, LastVerified, SeenStore, Verified};
use keywitness_crypto::{Digest32, SigningKey, Suite};
use keywitness_identity::{build, IdentityRecord};
use keywitness_protocol::*;
use keywitness_transparency::{sign_checkpoint, DcvPolicy, LogState, WitnessPolicy};
use keywitness_witness::{txt_value, StaticTxt, Witness, WitnessError};
use rustls::sign::CertifiedKey;
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex};

pub const T0: u64 = 1_900_000_000;
pub const DOMAIN: &str = "shop.keywitness.test";
pub const ORIGIN: &str = "lab.keywitness.test/log/0";

pub struct Lab {
    pub now: u64,
    pub ctrl: Vec<SigningKey>,
    pub threshold: u8,
    pub rec_keys: Vec<SigningKey>,
    pub rec_policy: RecoveryPolicy,
    pub log_key: SigningKey,
    pub witnesses: Vec<SigningKey>,
    /// Validating witness replicas (each holds the corresponding key in `witnesses`).
    pub wit: Vec<Witness>,
    pub quorum: u8,
    pub log: LogState,
    pub id: Digest32,
    pub sc: Option<SignedCheckpoint>,
    /// Fake DNS shared by all witnesses (`_keywitness.<domain>` TXT records).
    pub dns: StaticTxt,
}

pub fn attest_with(wit: &[Witness], se: &mut SignedEvent, now: u64) -> Vec<(usize, WitnessError)> {
    let mut errs = vec![];
    for (i, w) in wit.iter().enumerate() {
        match w.attest(se, now) {
            Ok(a) => se.dcv.push(a),
            Err(e) => errs.push((i, e)),
        }
    }
    se.dcv.sort_by(|a, b| a.witness_key_id.cmp(&b.witness_key_id));
    errs
}

pub fn keys(suite: Suite, n: usize) -> Vec<SigningKey> {
    (0..n).map(|_| SigningKey::generate(suite).unwrap()).collect()
}

pub fn recovery_policy(k: &[SigningKey], delay: u64) -> RecoveryPolicy {
    RecoveryPolicy {
        keys: k.iter().map(|k| k.public_key().clone()).collect(),
        threshold: 2,
        delay_secs: delay,
        salt: keywitness_crypto::random_bytes::<32>().unwrap(),
    }
}

impl Lab {
    /// 3 controllers (2 required), 3 recovery keys (2 required, 3-day delay), 4 witnesses (3 required).
    pub fn new(ctrl_suite: Suite, witness_suite: Suite) -> Self {
        let ctrl = keys(ctrl_suite, 3);
        let rec_keys = keys(ctrl_suite, 3);
        let rec_policy = recovery_policy(&rec_keys, 3 * 86400);
        let mut g = build::genesis_event(
            DOMAIN,
            ctrl.iter().map(|k| k.public_key().clone()).collect(),
            2,
            rec_policy.commitment(),
            IdentityPolicy::default(),
            T0,
        );
        for k in &ctrl {
            g.approve(k).unwrap();
        }
        let id = g.event.hash();
        let log_key = SigningKey::generate(witness_suite).unwrap();
        let witnesses = keys(witness_suite, 4);
        let dns = StaticTxt::default();
        dns.set(DOMAIN, vec![txt_value(&id)]);
        let dcv = DcvPolicy { witnesses: witnesses.iter().map(|w| w.public_key().clone()).collect(), quorum: 3 };
        let wit: Vec<Witness> = witnesses
            .iter()
            .map(|w| {
                let mut w = Witness::new(SigningKey::from_secret_bytes(&w.to_secret_bytes()).unwrap(), log_key.public_key().clone(), ORIGIN);
                w.validator = Arc::new(dns.clone());
                w.dcv = Some(dcv.clone());
                w
            })
            .collect();
        let errs = attest_with(&wit, &mut g, T0);
        assert!(errs.is_empty(), "{errs:?}");
        let mut log = LogState::new(ORIGIN);
        log.append(g).unwrap();
        let mut lab = Lab {
            now: T0,
            ctrl,
            threshold: 2,
            rec_keys,
            rec_policy,
            log_key,
            witnesses,
            wit,
            quorum: 3,
            log,
            id,
            sc: None,
            dns,
        };
        lab.checkpoint_all();
        lab
    }

    /// Ask every witness for a domain-control attestation (live check against `self.dns`)
    /// and attach the ones obtained. Returns the refusals.
    pub fn attest(&self, se: &mut SignedEvent) -> Vec<(usize, WitnessError)> {
        attest_with(&self.wit, se, self.now)
    }

    pub fn record(&self) -> IdentityRecord {
        self.log.records[&self.id].clone()
    }

    pub fn event(&self, body: EventBody, signers: &[&SigningKey]) -> SignedEvent {
        let mut se = build::event(&self.record(), self.now, body);
        for k in signers {
            se.approve(k).unwrap();
        }
        se
    }

    pub fn submit(&mut self, body: EventBody, signers: &[&SigningKey]) -> Result<u64, keywitness_transparency::LogError> {
        let se = self.event(body, signers);
        self.log.append(se)
    }

    pub fn quorum_signers(&self) -> Vec<&SigningKey> {
        self.ctrl.iter().take(self.threshold as usize).collect()
    }

    /// Generate and authorise (with controller quorum) a new operational key.
    pub fn authorize_new_key(&mut self, suite: Suite, lifetime: u64) -> SigningKey {
        let k = SigningKey::generate(suite).unwrap();
        let body = EventBody::AuthorizeKey {
            key: OperationalKey { spki_der: k.spki_der().unwrap(), not_before: self.now, not_after: self.now + lifetime },
        };
        let s: Vec<&SigningKey> = self.ctrl.iter().take(2).collect();
        let se = self.event(body, &s);
        self.log.append(se).unwrap();
        k
    }

    pub fn revoke(&mut self, k: &SigningKey) {
        let body = EventBody::RevokeKey { spki_hash: keywitness_crypto::sha256(&k.spki_der().unwrap()), reason: 1 };
        let s: Vec<&SigningKey> = self.ctrl.iter().take(2).collect();
        let se = self.event(body, &s);
        self.log.append(se).unwrap();
    }

    /// Ask the witnesses at `idx` to cosign a checkpoint of the current log. Each
    /// witness validates every entry it has not yet seen. Returns the signed
    /// checkpoint (with however many cosignatures were obtained) and the errors.
    pub fn try_checkpoint(&mut self, idx: &[usize]) -> (SignedCheckpoint, Vec<(usize, WitnessError)>) {
        let cp = self.log.checkpoint(self.now);
        let log_signature = sign_checkpoint(&self.log_key, &cp);
        let mut sc = SignedCheckpoint { checkpoint: cp.clone(), log_signature: log_signature.clone(), cosignatures: vec![], external: vec![] };
        let mut errs = vec![];
        for &i in idx {
            let w = &mut self.wit[i];
            let from = w.size().min(self.log.size());
            let entries = &self.log.entries[from as usize..];
            match w.add_checkpoint(from, entries, &cp, &log_signature, self.now) {
                Ok(c) => sc.cosignatures.push(c),
                Err(e) => errs.push((i, e)),
            }
        }
        self.sc = Some(sc.clone());
        (sc, errs)
    }

    /// Like `try_checkpoint` but panics if any selected witness refuses.
    pub fn checkpoint_with(&mut self, idx: &[usize]) -> SignedCheckpoint {
        let (sc, errs) = self.try_checkpoint(idx);
        assert!(errs.is_empty(), "witness refused: {errs:?}");
        sc
    }

    pub fn checkpoint_all(&mut self) -> SignedCheckpoint {
        self.checkpoint_with(&[0, 1, 2, 3])
    }

    pub fn bundle(&self) -> EvidenceBundle {
        self.log.evidence(&self.id, self.sc.as_ref().unwrap()).expect("checkpoint matches log")
    }

    pub fn bundle_bytes(&self) -> Vec<u8> {
        self.bundle().encode()
    }

    pub fn policy(&self, max_age: u64) -> ClientPolicy {
        let mut pins = BTreeMap::new();
        pins.insert(DnsName::new(DOMAIN).unwrap(), self.id);
        ClientPolicy {
            witness: WitnessPolicy {
                origin: ORIGIN.into(),
                log_key: self.log_key.public_key().clone(),
                witnesses: self.witnesses.iter().map(|w| w.public_key().clone()).collect(),
                quorum: self.quorum,
                required: vec![],
                external: Default::default(),
            },
            max_checkpoint_age: max_age,
            max_clock_skew: 60,
            pins,
            bootstrap: keywitness_client::Bootstrap::PinnedOnly,
            accept_transfers: true,
            first_contact_requires_webpki: false,
        }
    }
}

/// A client with its own rollback store and a controllable clock.
pub struct TestClient {
    pub policy: Arc<ClientPolicy>,
    pub store: Arc<Mutex<SeenStore>>,
    pub clock: Arc<FixedClock>,
    /// Out-of-band proof (stock servers that cannot staple it).
    pub external: Mutex<Option<Vec<u8>>>,
}

impl TestClient {
    pub fn new(policy: ClientPolicy, now: u64) -> Self {
        Self {
            policy: Arc::new(policy),
            store: Arc::new(Mutex::new(SeenStore::default())),
            clock: Arc::new(FixedClock(AtomicU64::new(now))),
            external: Mutex::new(None),
        }
    }
    pub fn set_time(&self, t: u64) {
        self.clock.0.store(t, std::sync::atomic::Ordering::SeqCst);
    }
    pub fn config(&self) -> (rustls::ClientConfig, LastVerified) {
        keywitness_client::client_config_with_evidence(
            self.policy.clone(),
            self.store.clone(),
            Some(self.clock.clone()),
            self.external.lock().unwrap().clone(),
        )
        .unwrap()
    }
}

#[derive(Debug)]
pub struct Outcome {
    pub body: String,
    pub verified: Verified,
    pub kx_group: String,
    pub sig_scheme: String,
    pub version: String,
}

/// One real TLS 1.3 connection over loopback: server presents `server_cfg`,
/// client connects as `sni`. Returns the HTTP body or the TLS error string.
pub fn connect(server_cfg: Arc<rustls::ServerConfig>, client: &TestClient, sni: &str) -> Result<Outcome, String> {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = std::thread::spawn(move || {
        let (sock, _) = listener.accept().unwrap();
        let conn = rustls::ServerConnection::new(server_cfg).unwrap();
        let mut tls = rustls::StreamOwned::new(conn, sock);
        let mut buf = [0u8; 1024];
        match tls.read(&mut buf) {
            Ok(_) => {
                let body = "hello from an KeyWitness-authenticated origin\n";
                let _ = write!(tls, "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}", body.len(), body);
                tls.conn.send_close_notify();
                let _ = tls.flush();
            }
            Err(_) => {}
        }
    });
    let (cfg, last) = client.config();
    let name = rustls::pki_types::ServerName::try_from(sni.to_string()).map_err(|e| e.to_string())?;
    let conn = rustls::ClientConnection::new(Arc::new(cfg), name).map_err(|e| e.to_string())?;
    let sock = TcpStream::connect(addr).unwrap();
    let mut tls = rustls::StreamOwned::new(conn, sock);
    let res = (|| -> Result<Outcome, String> {
        tls.write_all(format!("GET / HTTP/1.1\r\nhost: {sni}\r\n\r\n").as_bytes()).map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        match tls.read_to_end(&mut out) {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof && !out.is_empty() => {}
            Err(e) => return Err(e.to_string()),
        }
        let text = String::from_utf8_lossy(&out).to_string();
        let body = text.split("\r\n\r\n").nth(1).unwrap_or_default().to_string();
        let verified = last.lock().unwrap().clone().ok_or("no KeyWitness verification recorded")?;
        Ok(Outcome {
            body,
            verified,
            kx_group: format!("{:?}", tls.conn.negotiated_key_exchange_group().map(|g| g.name())),
            sig_scheme: format!("{:?}", tls.conn.peer_certificates().map(|c| c.len())),
            version: format!("{:?}", tls.conn.protocol_version()),
        })
    })();
    drop(tls);
    let _ = srv.join();
    res
}

/// Server config presenting `op_key` with `bundle` stapled.
pub fn server_cfg(op_key: &SigningKey, bundle: Vec<u8>) -> Arc<rustls::ServerConfig> {
    let resolver = keywitness_server::KeyWitnessResolver::new();
    resolver.set(keywitness_server::certified_key(op_key, bundle).unwrap());
    Arc::new(keywitness_server::server_config(resolver).unwrap())
}

pub fn server_cfg_ck(ck: Arc<CertifiedKey>) -> Arc<rustls::ServerConfig> {
    let resolver = keywitness_server::KeyWitnessResolver::new();
    resolver.set(ck);
    Arc::new(keywitness_server::server_config(resolver).unwrap())
}
