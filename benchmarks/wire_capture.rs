//! One KeyWitness handshake on 127.0.0.1:44443 with SSLKEYLOGFILE support, for packet inspection.
use keywitness_crypto::Suite;
use keywitness_tests::*;
use std::sync::Arc;
fn main() {
    let mut lab = Lab::new(Suite::HybridEd25519MlDsa65, Suite::Ed25519);
    let k = lab.authorize_new_key(Suite::Ed25519, 86400);
    lab.checkpoint_all();
    let server = server_cfg(&k, lab.bundle_bytes());
    let l = std::net::TcpListener::bind("127.0.0.1:44443").unwrap();
    let t = std::thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        let mut c = rustls::ServerConnection::new(server).unwrap();
        while c.is_handshaking() { if c.complete_io(&mut s).is_err() { break; } }
        let _ = c.complete_io(&mut s);
    });
    let client = TestClient::new(lab.policy(600), lab.now + 1);
    let (mut cfg, last) = client.config();
    cfg.key_log = Arc::new(rustls::KeyLogFile::new());
    let mut c = rustls::ClientConnection::new(Arc::new(cfg), DOMAIN.try_into().unwrap()).unwrap();
    let mut s = std::net::TcpStream::connect("127.0.0.1:44443").unwrap();
    while c.is_handshaking() { c.complete_io(&mut s).expect("handshake"); }
    drop(s);
    t.join().unwrap();
    println!("authenticated: {:?}", last.lock().unwrap().as_ref().map(|v| v.state_seq));
    println!("bundle bytes: {}", lab.bundle_bytes().len());
}
