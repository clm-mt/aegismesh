//! KeyWitness origin server TLS configuration.
//!
//! The server presents an RFC 7250 raw public key (its current *operational*
//! key) and staples the KeyWitness evidence bundle into the same TLS 1.3
//! `CertificateEntry`. The active key + bundle can be swapped atomically while
//! the server runs (automatic rotation).

use keywitness_crypto::SigningKey;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use std::sync::{Arc, RwLock};

pub mod ops;
pub mod rotation;

/// Build a rustls `CertifiedKey` whose "certificate" is the raw SPKI and whose
/// stapled status data is the KeyWitness evidence bundle.
pub fn certified_key(op_key: &SigningKey, bundle: Vec<u8>) -> anyhow::Result<Arc<CertifiedKey>> {
    let pkcs8 = op_key.to_pkcs8_der().map_err(|e| anyhow::anyhow!("{e}"))?;
    let key = rustls::crypto::aws_lc_rs::sign::any_supported_type(&PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8)))?;
    let spki = op_key.spki_der().map_err(|e| anyhow::anyhow!("{e}"))?;
    let mut ck = CertifiedKey::new(vec![CertificateDer::from(spki)], key);
    ck.ocsp = Some(bundle);
    Ok(Arc::new(ck))
}

/// Hot-swappable raw-public-key resolver.
#[derive(Debug)]
pub struct KeyWitnessResolver {
    current: RwLock<Option<Arc<CertifiedKey>>>,
}

impl KeyWitnessResolver {
    pub fn new() -> Arc<Self> {
        Arc::new(Self { current: RwLock::new(None) })
    }
    pub fn set(&self, ck: Arc<CertifiedKey>) {
        *self.current.write().unwrap() = Some(ck);
    }
    pub fn get(&self) -> Option<Arc<CertifiedKey>> {
        self.current.read().unwrap().clone()
    }
}

impl ResolvesServerCert for KeyWitnessResolver {
    fn resolve(&self, _hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.get()
    }
    fn only_raw_public_keys(&self) -> bool {
        true
    }
}

/// TLS 1.3-only server config, no resumption tickets (every handshake carries fresh evidence).
pub fn server_config(resolver: Arc<dyn ResolvesServerCert>) -> anyhow::Result<rustls::ServerConfig> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_cert_resolver(resolver);
    cfg.send_tls13_tickets = 0;
    cfg.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(cfg)
}
