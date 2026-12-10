//! Reproducible micro-benchmarks: KeyWitness vs conventional X.509 TLS 1.3.
//! Run: `make benchmark` (= cargo run --release -p keywitness-tests --bin bench).
//! Loopback TCP on one machine; numbers describe CPU/protocol cost, not network RTT.

use keywitness_client::{verify_evidence, SeenStore};
use keywitness_crypto::{SigningKey, Suite};
use keywitness_tests::*;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::time::Instant;

struct Counting<'a> {
    s: &'a mut TcpStream,
    read: usize,
    written: usize,
}
impl Read for Counting<'_> {
    fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
        let n = self.s.read(b)?;
        self.read += n;
        Ok(n)
    }
}
impl Write for Counting<'_> {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        let n = self.s.write(b)?;
        self.written += n;
        Ok(n)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.s.flush()
    }
}

struct Stats {
    median_ms: f64,
    p90_ms: f64,
    server_to_client_bytes: usize,
    client_to_server_bytes: usize,
}

fn run(n: usize, server: Arc<rustls::ServerConfig>, client: Arc<rustls::ClientConfig>, sni: &str) -> Stats {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let t = std::thread::spawn(move || {
        for _ in 0..n {
            let (mut s, _) = l.accept().unwrap();
            let mut c = rustls::ServerConnection::new(server.clone()).unwrap();
            while c.is_handshaking() {
                if c.complete_io(&mut s).is_err() {
                    break;
                }
            }
            let _ = c.complete_io(&mut s);
        }
    });
    let mut times = vec![];
    let (mut rb, mut wb) = (0, 0);
    for _ in 0..n {
        let t0 = Instant::now();
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_nodelay(true).unwrap();
        let mut c = rustls::ClientConnection::new(client.clone(), sni.to_string().try_into().unwrap()).unwrap();
        let mut cs = Counting { s: &mut s, read: 0, written: 0 };
        while c.is_handshaking() {
            c.complete_io(&mut cs).expect("handshake");
        }
        times.push(t0.elapsed().as_secs_f64() * 1e3);
        rb = cs.read;
        wb = cs.written;
    }
    t.join().unwrap();
    times.sort_by(|a, b| a.partial_cmp(b).unwrap());
    Stats { median_ms: times[n / 2], p90_ms: times[n * 9 / 10], server_to_client_bytes: rb, client_to_server_bytes: wb }
}

fn x509_pair() -> (Arc<rustls::ServerConfig>, Arc<rustls::ClientConfig>) {
    use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
    let root_key = KeyPair::generate().unwrap();
    let mut rp = CertificateParams::new(Vec::<String>::new()).unwrap();
    rp.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let root = rp.self_signed(&root_key).unwrap();
    let root_issuer = Issuer::new(rp, root_key);
    let int_key = KeyPair::generate().unwrap();
    let mut ip = CertificateParams::new(Vec::<String>::new()).unwrap();
    ip.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let int = ip.signed_by(&int_key, &root_issuer).unwrap();
    let int_issuer = Issuer::new(ip, int_key);
    let leaf_key = KeyPair::generate().unwrap();
    let leaf = CertificateParams::new(vec![DOMAIN.to_string()]).unwrap().signed_by(&leaf_key, &int_issuer).unwrap();
    let p = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut s = rustls::ServerConfig::builder_with_provider(p.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![leaf.der().clone(), int.der().clone()], rustls::pki_types::PrivateKeyDer::Pkcs8(leaf_key.serialize_der().into()))
        .unwrap();
    s.send_tls13_tickets = 0;
    let mut roots = rustls::RootCertStore::empty();
    roots.add(root.der().clone()).unwrap();
    let mut c = rustls::ClientConfig::builder_with_provider(p)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    c.resumption = rustls::client::Resumption::disabled();
    (Arc::new(s), Arc::new(c))
}

fn main() {
    let n: usize = std::env::args().nth(1).and_then(|s| s.parse().ok()).unwrap_or(300);
    println!("# KeyWitness benchmark (n = {n} handshakes per case, loopback, TLS 1.3, X25519MLKEM768)");
    println!("host: {} cores, {}", std::thread::available_parallelism().map(|x| x.get()).unwrap_or(0), std::env::consts::ARCH);
    println!();
    println!("| case | median ms | p90 ms | server→client bytes | client→server bytes |");
    println!("|---|---|---|---|---|");
    let (xs, xc) = x509_pair();
    let s = run(n, xs, xc, DOMAIN);
    println!("| X.509 ECDSA-P256 leaf+intermediate (webpki) | {:.3} | {:.3} | {} | {} |", s.median_ms, s.p90_ms, s.server_to_client_bytes, s.client_to_server_bytes);

    for (label, ctrl, wit, op) in [
        ("KeyWitness RPK Ed25519, Ed25519 witnesses", Suite::HybridEd25519MlDsa65, Suite::Ed25519, Suite::Ed25519),
        ("KeyWitness RPK ML-DSA-65, Ed25519 witnesses", Suite::HybridEd25519MlDsa65, Suite::Ed25519, Suite::MlDsa65),
        ("KeyWitness RPK ML-DSA-65, ML-DSA-65 witnesses (full PQ)", Suite::HybridEd25519MlDsa65, Suite::MlDsa65, Suite::MlDsa65),
    ] {
        let mut lab = Lab::new(ctrl, wit);
        let k = lab.authorize_new_key(op, 86400);
        lab.checkpoint_all();
        let client = TestClient::new(lab.policy(u64::MAX / 4), lab.now + 1);
        let (cfg, _) = client.config();
        let s = run(n, server_cfg(&k, lab.bundle_bytes()), Arc::new(cfg), DOMAIN);
        println!("| {label} | {:.3} | {:.3} | {} | {} |", s.median_ms, s.p90_ms, s.server_to_client_bytes, s.client_to_server_bytes);
    }

    println!();
    println!("| evidence bundle (witness suite) | bytes | verify_evidence median µs |");
    println!("|---|---|---|");
    for wit in [Suite::Ed25519, Suite::MlDsa65] {
        let mut lab = Lab::new(Suite::HybridEd25519MlDsa65, wit);
        let k = lab.authorize_new_key(Suite::Ed25519, 86400);
        lab.checkpoint_all();
        let b = lab.bundle_bytes();
        let p = lab.policy(u64::MAX / 4);
        let spki = k.spki_der().unwrap();
        let mut t = vec![];
        for _ in 0..n {
            let store = std::sync::Mutex::new(SeenStore::default());
            let t0 = Instant::now();
            verify_evidence(&p, &store, DOMAIN, &spki, &b, lab.now + 1).unwrap();
            t.push(t0.elapsed().as_secs_f64() * 1e6);
        }
        t.sort_by(|a, b| a.partial_cmp(b).unwrap());
        println!("| 4 cosignatures, {} | {} | {:.1} |", wit.name(), b.len(), t[n / 2]);
    }

    println!();
    println!("| identity operation | median ms |");
    println!("|---|---|");
    let mut lab = Lab::new(Suite::HybridEd25519MlDsa65, Suite::Ed25519);
    let mut t_auth = vec![];
    let mut t_cp = vec![];
    for _ in 0..20 {
        lab.now += 10;
        let t0 = Instant::now();
        let k = lab.authorize_new_key(Suite::Ed25519, 3600);
        t_auth.push(t0.elapsed().as_secs_f64() * 1e3);
        let t0 = Instant::now();
        lab.checkpoint_all();
        t_cp.push(t0.elapsed().as_secs_f64() * 1e3);
        lab.revoke(&k);
    }
    t_auth.sort_by(|a, b| a.partial_cmp(b).unwrap());
    t_cp.sort_by(|a, b| a.partial_cmp(b).unwrap());
    println!("| AuthorizeKey: 2 hybrid controller signatures + log validation | {:.2} |", t_auth[10]);
    println!("| Checkpoint: 4 witnesses validate + cosign (Ed25519) | {:.2} |", t_cp[10]);
    let ev = lab.log.entries.last().unwrap();
    use keywitness_protocol::Encode;
    println!();
    println!("hybrid-signed identity event size: {} bytes (not sent in handshakes)", ev.encode().len());
    let _ = SigningKey::generate(Suite::Ed25519);
}
