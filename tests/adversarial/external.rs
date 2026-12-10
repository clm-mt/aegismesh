//! External C2SP witnesses (ADR-0014, c2sp.org/tlog-cosignature): with `external_quorum` set, a
//! checkpoint needs cosignatures from witnesses outside this project too, so the log plus every
//! KeyWitness witness colluding cannot show a client a split view. Scenario ids X01..X06 are
//! referenced from TEST_RESULTS.md.

use keywitness_client::{verify_evidence, AuthError, ClientPolicy, SeenStore};
use keywitness_crypto::{SigningKey, Suite};
use keywitness_protocol::*;
use keywitness_tests::*;
use keywitness_transparency::c2sp::{checkpoint_text, cosign_v1, Vkey, TYPE_COSIG_V1};
use keywitness_transparency::{cosign, sign_checkpoint, CheckpointError};
use std::sync::Mutex;

struct Ext {
    keys: Vec<SigningKey>,
}
impl Ext {
    fn new(n: usize) -> Self {
        Self { keys: keys(Suite::Ed25519, n) }
    }
    fn name(i: usize) -> String {
        format!("witness{i}.external.example/w")
    }
    fn vkey(&self, i: usize) -> Vkey {
        Vkey::new(&Self::name(i), TYPE_COSIG_V1, self.keys[i].public_key().bytes.clone().try_into().unwrap()).unwrap()
    }
    fn cosign(&self, i: usize, cp: &Checkpoint, ts: u64) -> ExternalCosignature {
        cosign_v1(&Self::name(i), &self.keys[i], ts, &checkpoint_text(cp)).unwrap().to_external()
    }
}

fn setup() -> (Lab, SigningKey, Ext, ClientPolicy) {
    let mut lab = Lab::new(Suite::Ed25519, Suite::Ed25519);
    let k = lab.authorize_new_key(Suite::Ed25519, 7 * 86400);
    lab.checkpoint_all();
    let ext = Ext::new(3);
    let mut p = lab.policy(600);
    p.witness.external.cosigners = (0..3).map(|i| ext.vkey(i)).collect();
    p.witness.external.quorum = 2;
    p.witness.external.max_age = 3600;
    p.witness.external.max_skew = 60;
    (lab, k, ext, p)
}

fn verify(p: &ClientPolicy, k: &SigningKey, b: &EvidenceBundle, now: u64) -> Result<&'static str, AuthError> {
    verify_evidence(p, &Mutex::new(SeenStore::default()), DOMAIN, &k.spki_der().unwrap(), &b.encode(), now).map(|v| v.trust_basis)
}

#[test]
fn x01_external_quorum_required() {
    let (lab, k, _, p) = setup();
    let b = lab.bundle();
    assert_eq!(verify(&p, &k, &b, lab.now), Err(AuthError::Checkpoint(CheckpointError::ExternalQuorum { need: 2, have: 0 })));
}

#[test]
fn x02_external_quorum_met() {
    let (lab, k, ext, p) = setup();
    let mut b = lab.bundle();
    let cp = b.checkpoint.checkpoint.clone();
    b.checkpoint.external = vec![ext.cosign(0, &cp, lab.now - 5), ext.cosign(2, &cp, lab.now - 5)];
    assert_eq!(verify(&p, &k, &b, lab.now), Ok("pinned"));
    // Same bundle survives the wire encoding.
    assert_eq!(EvidenceBundle::decode_exact(&b.encode()).unwrap(), b);
}

/// The log and all four KeyWitness witnesses collude on a split view (a different tree). Their
/// quorum is complete, but no external witness cosigned that tree.
#[test]
fn x03_colluding_log_and_witnesses_split_view() {
    let (lab, k, ext, p) = setup();
    let honest = lab.bundle();
    let mut cp = honest.checkpoint.checkpoint.clone();
    cp.size += 1;
    cp.log_root = [0x66; 32];
    let mut b = honest.clone();
    b.checkpoint = SignedCheckpoint {
        log_signature: sign_checkpoint(&lab.log_key, &cp),
        cosignatures: lab.witnesses.iter().map(|w| cosign(w, &cp, lab.now)).collect(),
        checkpoint: cp,
        external: vec![],
    };
    assert_eq!(verify(&p, &k, &b, lab.now), Err(AuthError::Checkpoint(CheckpointError::ExternalQuorum { need: 2, have: 0 })));
    // Replaying the external cosignatures of the honest tree does not help: they fail to verify.
    let hcp = &honest.checkpoint.checkpoint;
    b.checkpoint.external = vec![ext.cosign(0, hcp, lab.now), ext.cosign(1, hcp, lab.now)];
    assert_eq!(verify(&p, &k, &b, lab.now), Err(AuthError::Checkpoint(CheckpointError::BadExternalCosignature)));
}

#[test]
fn x04_stale_or_future_external_cosignatures_do_not_count() {
    let (lab, k, ext, p) = setup();
    let mut b = lab.bundle();
    let cp = b.checkpoint.checkpoint.clone();
    b.checkpoint.external = vec![ext.cosign(0, &cp, lab.now - 3601), ext.cosign(1, &cp, lab.now + 61)];
    assert_eq!(verify(&p, &k, &b, lab.now), Err(AuthError::Checkpoint(CheckpointError::ExternalQuorum { need: 2, have: 0 })));
}

#[test]
fn x05_duplicate_external_cosigner_rejected_unknown_ignored() {
    let (lab, k, ext, p) = setup();
    let mut b = lab.bundle();
    let cp = b.checkpoint.checkpoint.clone();
    b.checkpoint.external = vec![ext.cosign(0, &cp, lab.now), ext.cosign(0, &cp, lab.now - 1)];
    assert_eq!(verify(&p, &k, &b, lab.now), Err(AuthError::Checkpoint(CheckpointError::BadExternalCosignature)));
    let stranger = Ext::new(1);
    b.checkpoint.external = vec![stranger.cosign(0, &cp, lab.now), ext.cosign(0, &cp, lab.now), ext.cosign(1, &cp, lab.now)];
    assert_eq!(verify(&p, &k, &b, lab.now), Ok("pinned"));
}

/// Wire compatibility: with no external cosignatures the encoding is unchanged (no trailer), so
/// clients released before this change keep working; an empty trailer list is not canonical.
#[test]
fn x06_encoding_compatible_and_canonical() {
    let (lab, _, _, _) = setup();
    let b = lab.bundle();
    let enc = b.encode();
    let sc = &b.checkpoint;
    let mut w = keywitness_protocol::codec::Writer::new();
    sc.checkpoint.encode_to(&mut w);
    w.opaque16(&sc.log_signature);
    w.list(&sc.cosignatures, |w, c| c.encode_to(w));
    let old_style = w.finish();
    assert!(enc.ends_with(&old_style));
    let mut bad = enc.clone();
    bad.extend_from_slice(&0u16.to_be_bytes()); // empty list trailer
    assert!(EvidenceBundle::decode_exact(&bad).is_err());
}
