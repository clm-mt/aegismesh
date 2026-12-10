//! C2SP interoperability: checkpoints as signed notes (c2sp.org/signed-note, c2sp.org/tlog-checkpoint),
//! Ed25519 checkpoint cosignatures (c2sp.org/tlog-cosignature, `cosignature/v1`) and the request body
//! of c2sp.org/tlog-witness `add-checkpoint`.
//!
//! External witnesses (any C2SP witness) check only that the log is append-only and that everyone
//! sees the same tree. KeyWitness witnesses additionally replay every entry. A client policy can
//! require both: the state root is a deterministic function of the log entries, so once a split
//! view of the log is excluded, a wrong state root is caught by any monitor replaying the log.
//!
//! Only Ed25519 (signature types 0x01 and 0x04) is implemented: ML-DSA-44 cosignatures (0x06) are
//! ignored like signatures from unknown keys.

use crate::merkle;
use crate::CheckpointError;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use keywitness_crypto::{sha256_parts, verify_ed25519_raw, Digest32, SigningKey};
use keywitness_protocol::{Checkpoint, ExternalCosignature, SignedCheckpoint};
use std::collections::BTreeSet;

/// Signed-note signature type: Ed25519 over the note text (log signatures).
pub const TYPE_ED25519: u8 = 0x01;
/// Signed-note signature type: timestamped Ed25519 checkpoint cosignature (`cosignature/v1`).
pub const TYPE_COSIG_V1: u8 = 0x04;

/// Verifiers must accept at least 16 signatures per note; we refuse more than this.
pub const MAX_NOTE_SIGNATURES: usize = 64;

/// `SHA-256(name || "\n" || type || public key)[:4]` (c2sp.org/signed-note).
pub fn key_id(name: &str, sig_type: u8, pk: &[u8]) -> [u8; 4] {
    let h = sha256_parts(&[name.as_bytes(), b"\n", &[sig_type], pk]);
    [h[0], h[1], h[2], h[3]]
}

fn valid_name(n: &str) -> bool {
    !n.is_empty() && n.len() <= 255 && !n.chars().any(|c| c.is_whitespace() || c == '+' || (c as u32) < 0x20)
}

/// Canonical base64 only (RFC 4648 §3.5): re-encoding must give the same string.
pub fn b64_decode(s: &str) -> Result<Vec<u8>, String> {
    let v = B64.decode(s).map_err(|_| "bad base64".to_string())?;
    if B64.encode(&v) != s {
        return Err("non-canonical base64".into());
    }
    Ok(v)
}

pub fn b64(v: &[u8]) -> String {
    B64.encode(v)
}

/// A verifier key (`<name>+<hex key ID>+<base64(type || public key)>`), Ed25519 types only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Vkey {
    pub name: String,
    pub id: [u8; 4],
    pub sig_type: u8,
    pub public_key: [u8; 32],
}

impl Vkey {
    pub fn new(name: &str, sig_type: u8, public_key: [u8; 32]) -> Result<Self, String> {
        if !valid_name(name) {
            return Err("invalid key name".into());
        }
        if sig_type != TYPE_ED25519 && sig_type != TYPE_COSIG_V1 {
            return Err(format!("unsupported signature type {sig_type:#04x}"));
        }
        Ok(Self { name: name.into(), id: key_id(name, sig_type, &public_key), sig_type, public_key })
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        // Names and IDs contain no '+'; the base64 key may.
        let mut it = s.splitn(3, '+');
        let (Some(name), Some(id), Some(key)) = (it.next(), it.next(), it.next()) else {
            return Err("vkey must be name+id+key".into());
        };
        let raw = b64_decode(key)?;
        let Some((&t, pk)) = raw.split_first() else { return Err("empty key".into()) };
        let pk: [u8; 32] = pk.try_into().map_err(|_| "Ed25519 public key must be 32 bytes".to_string())?;
        let v = Self::new(name, t, pk)?;
        if id.len() != 8 || hex_lower(&v.id) != id {
            return Err("vkey key ID does not match the key".into());
        }
        Ok(v)
    }

    pub fn encode(&self) -> String {
        let mut k = vec![self.sig_type];
        k.extend_from_slice(&self.public_key);
        format!("{}+{}+{}", self.name, hex_lower(&self.id), b64(&k))
    }
}

fn hex_lower(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// The checkpoint note text: origin, tree size, base64 root hash; no extension lines.
pub fn checkpoint_text(cp: &Checkpoint) -> String {
    format!("{}\n{}\n{}\n", cp.origin, cp.size, b64(&cp.log_root))
}

/// `cosignature/v1` signed message for a checkpoint note text.
pub fn cosignature_message(timestamp: u64, text: &str) -> Vec<u8> {
    format!("cosignature/v1\ntime {timestamp}\n{text}").into_bytes()
}

/// A note signature line, decoded: key name, key ID and the bytes after the key ID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NoteSignature {
    pub name: String,
    pub id: [u8; 4],
    pub sig: Vec<u8>,
}

impl NoteSignature {
    pub fn line(&self) -> String {
        let mut v = self.id.to_vec();
        v.extend_from_slice(&self.sig);
        format!("\u{2014} {} {}\n", self.name, b64(&v))
    }

    pub fn parse_line(l: &str) -> Result<Self, String> {
        let rest = l.strip_prefix("\u{2014} ").ok_or("signature line must start with an em dash")?;
        let (name, sig) = rest.split_once(' ').ok_or("signature line needs name and signature")?;
        if !valid_name(name) {
            return Err("invalid key name".into());
        }
        let v = b64_decode(sig)?;
        if v.len() < 5 {
            return Err("signature too short".into());
        }
        Ok(Self { name: name.into(), id: [v[0], v[1], v[2], v[3]], sig: v[4..].to_vec() })
    }

    pub fn to_external(&self) -> ExternalCosignature {
        let mut v = self.id.to_vec();
        v.extend_from_slice(&self.sig);
        ExternalCosignature { name: self.name.clone(), signature: v }
    }

    pub fn from_external(e: &ExternalCosignature) -> Result<Self, String> {
        if !valid_name(&e.name) || e.signature.len() < 5 {
            return Err("malformed external cosignature".into());
        }
        let s = &e.signature;
        Ok(Self { name: e.name.clone(), id: [s[0], s[1], s[2], s[3]], sig: s[4..].to_vec() })
    }
}

/// Sign a note text with an Ed25519 key (type 0x01), e.g. the log's checkpoint signature.
pub fn sign_note(name: &str, key: &SigningKey, text: &str) -> Result<NoteSignature, String> {
    let pk: [u8; 32] = key.public_key().bytes.as_slice().try_into().map_err(|_| "Ed25519 key required".to_string())?;
    let sig = key.sign_ed25519_raw(text.as_bytes()).map_err(|e| e.to_string())?;
    Ok(NoteSignature { name: name.into(), id: key_id(name, TYPE_ED25519, &pk), sig })
}

/// Produce a `cosignature/v1` (type 0x04). Used by tests and by an operator acting as a witness.
pub fn cosign_v1(name: &str, key: &SigningKey, timestamp: u64, text: &str) -> Result<NoteSignature, String> {
    let pk: [u8; 32] = key.public_key().bytes.as_slice().try_into().map_err(|_| "Ed25519 key required".to_string())?;
    let mut sig = timestamp.to_be_bytes().to_vec();
    sig.extend_from_slice(&key.sign_ed25519_raw(&cosignature_message(timestamp, text)).map_err(|e| e.to_string())?);
    Ok(NoteSignature { name: name.into(), id: key_id(name, TYPE_COSIG_V1, &pk), sig })
}

/// Verify a signature from `v` over a note text. Returns the cosignature timestamp (0 for type 0x01).
pub fn verify(v: &Vkey, text: &str, s: &NoteSignature) -> Result<u64, String> {
    if s.name != v.name || s.id != v.id {
        return Err("signature is from a different key".into());
    }
    match v.sig_type {
        TYPE_ED25519 => verify_ed25519_raw(&v.public_key, text.as_bytes(), &s.sig).map(|_| 0),
        _ => {
            if s.sig.len() != 8 + 64 {
                return Err("cosignature must be 72 bytes".into());
            }
            let ts = u64::from_be_bytes(s.sig[..8].try_into().unwrap());
            verify_ed25519_raw(&v.public_key, &cosignature_message(ts, text), &s.sig[8..]).map(|_| ts)
        }
    }
    .map_err(|_| "invalid signature".to_string())
}

/// A signed note: the text (ending in a newline), a blank line, signature lines.
pub fn note(text: &str, sigs: &[NoteSignature]) -> String {
    let mut s = format!("{text}\n");
    for x in sigs {
        s.push_str(&x.line());
    }
    s
}

/// Split a signed note into text and signatures (format checks only; nothing is verified).
pub fn parse_note(n: &str) -> Result<(String, Vec<NoteSignature>), String> {
    if n.chars().any(|c| (c as u32) < 0x20 && c != '\n') {
        return Err("control character in note".into());
    }
    let i = n.rfind("\n\n").ok_or("note has no blank line")?;
    let (text, sigs) = (&n[..i + 1], &n[i + 2..]);
    if !sigs.ends_with('\n') {
        return Err("note must end with a newline".into());
    }
    let v = sigs.lines().map(NoteSignature::parse_line).collect::<Result<Vec<_>, _>>()?;
    if v.is_empty() || v.len() > MAX_NOTE_SIGNATURES {
        return Err("wrong number of signatures".into());
    }
    Ok((text.to_string(), v))
}

/// Body of a c2sp.org/tlog-witness `add-checkpoint` request.
pub fn add_checkpoint_body(old_size: u64, proof: &[Digest32], signed_note: &str) -> String {
    let mut s = format!("old {old_size}\n");
    for h in proof {
        s.push_str(&b64(h));
        s.push('\n');
    }
    s.push('\n');
    s.push_str(signed_note);
    s
}

/// Client policy for external (C2SP) witnesses. `quorum == 0` disables the check.
#[derive(Debug, Clone, Default)]
pub struct ExternalPolicy {
    pub cosigners: Vec<Vkey>,
    pub quorum: u8,
    /// A cosignature older than this, or more than `max_skew` in the future, does not count.
    pub max_age: u64,
    pub max_skew: u64,
}

/// Count external cosigners that cosigned `sc`'s (origin, size, log_root) recently enough.
/// Strictness as for KeyWitness witnesses: a signature claiming a configured cosigner (name and
/// key ID) MUST verify and appear once; unknown ones are ignored.
pub fn verify_external(sc: &SignedCheckpoint, p: &ExternalPolicy, now: u64) -> Result<u8, CheckpointError> {
    if p.quorum == 0 {
        return Ok(0);
    }
    let text = checkpoint_text(&sc.checkpoint);
    let mut seen = BTreeSet::new();
    let mut fresh = 0u8;
    for e in &sc.external {
        let Ok(s) = NoteSignature::from_external(e) else { continue }; // cannot match a configured key
        let Some(v) = p.cosigners.iter().find(|v| v.sig_type == TYPE_COSIG_V1 && v.name == s.name && v.id == s.id) else {
            continue;
        };
        if !seen.insert((v.name.clone(), v.id)) {
            return Err(CheckpointError::BadExternalCosignature);
        }
        let ts = verify(v, &text, &s).map_err(|_| CheckpointError::BadExternalCosignature)?;
        if ts <= now + p.max_skew && now.saturating_sub(ts) <= p.max_age {
            fresh += 1;
        }
    }
    if fresh < p.quorum {
        return Err(CheckpointError::ExternalQuorum { need: p.quorum, have: fresh });
    }
    Ok(fresh)
}

/// RFC 9162 consistency proof between two sizes of the log's leaf hashes, for `add-checkpoint`.
pub fn consistency(leaf_hashes: &[Digest32], old_size: u64) -> Vec<Digest32> {
    if old_size == 0 || old_size as usize >= leaf_hashes.len() {
        return vec![];
    }
    merkle::consistency_proof(leaf_hashes, old_size as usize)
}

#[cfg(test)]
mod tests {
    use super::*;
    use keywitness_crypto::Suite;

    /// The example in c2sp.org/signed-note (verifier key and signed note from the spec).
    #[test]
    fn signed_note_spec_example() {
        let v = Vkey::parse("example.com/foo+530d903a+AekyeRrm56hApGFkyQR4ZCbV54Id2LKaANYcrnKv3U2k").unwrap();
        let n = "This is an example message.\n\n\u{2014} example.com/foo Uw2QOkn8srV1yJGh2VYRlL1Tnagv1YEq6TfXppzi2ONncAlTgK7Ztg1ERYNZXsYjOBH3mFXmRKuwHjG1Yu72IneyaQM=\n";
        let (text, sigs) = parse_note(n).unwrap();
        assert_eq!(text, "This is an example message.\n");
        assert_eq!(verify(&v, &text, &sigs[0]), Ok(0));
        assert!(verify(&v, "This is an example message!\n", &sigs[0]).is_err());
        assert_eq!(v.encode(), "example.com/foo+530d903a+AekyeRrm56hApGFkyQR4ZCbV54Id2LKaANYcrnKv3U2k");
    }

    /// Regression: base64 key material may contain '+' (found by the external-witness test vectors).
    #[test]
    fn vkey_with_plus_in_key() {
        for _ in 0..64 {
            let k = SigningKey::generate(Suite::Ed25519).unwrap();
            let v = Vkey::new("w.example/x", TYPE_COSIG_V1, k.public_key().bytes.clone().try_into().unwrap()).unwrap();
            assert_eq!(Vkey::parse(&v.encode()).unwrap(), v);
        }
    }

    #[test]
    fn vkey_rejects_wrong_id_and_noncanonical() {
        assert!(Vkey::parse("example.com/foo+530d903b+AekyeRrm56hApGFkyQR4ZCbV54Id2LKaANYcrnKv3U2k").is_err());
        assert!(b64_decode("AB==").is_err()); // non-zero padding bits
        assert!(Vkey::parse("a b+530d903a+AekyeRrm56hApGFkyQR4ZCbV54Id2LKaANYcrnKv3U2k").is_err());
    }

    #[test]
    fn cosignature_roundtrip_and_policy() {
        let cp = Checkpoint { origin: "example.com/log".into(), size: 5, log_root: [7; 32], state_count: 1, state_root: [1; 32], timestamp: 1000 };
        let keys: Vec<SigningKey> = (0..3).map(|_| SigningKey::generate(Suite::Ed25519).unwrap()).collect();
        let vk = |i: usize| Vkey::new(&format!("w{i}.example"), TYPE_COSIG_V1, keys[i].public_key().bytes.clone().try_into().unwrap()).unwrap();
        let text = checkpoint_text(&cp);
        assert_eq!(text, "example.com/log\n5\nBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=\n");
        let mut sc = SignedCheckpoint { checkpoint: cp, log_signature: vec![], cosignatures: vec![], external: vec![] };
        for i in 0..2 {
            let s = cosign_v1(&format!("w{i}.example"), &keys[i], 990, &text).unwrap();
            assert_eq!(verify(&vk(i), &text, &s), Ok(990));
            sc.external.push(s.to_external());
        }
        let p = ExternalPolicy { cosigners: (0..3).map(vk).collect(), quorum: 2, max_age: 60, max_skew: 10 };
        assert_eq!(verify_external(&sc, &p, 1000), Ok(2));
        assert_eq!(verify_external(&sc, &ExternalPolicy { quorum: 3, ..p.clone() }, 1000), Err(CheckpointError::ExternalQuorum { need: 3, have: 2 }));
        // Stale cosignatures do not count.
        assert_eq!(verify_external(&sc, &p, 2000), Err(CheckpointError::ExternalQuorum { need: 2, have: 0 }));
        // A different tree: a known cosigner's signature fails -> reject.
        let mut other = sc.clone();
        other.checkpoint.size = 6;
        assert_eq!(verify_external(&other, &p, 1000), Err(CheckpointError::BadExternalCosignature));
        // Duplicate cosigner -> reject.
        let mut dup = sc.clone();
        dup.external.push(dup.external[0].clone());
        assert_eq!(verify_external(&dup, &p, 1000), Err(CheckpointError::BadExternalCosignature));
        // Unknown cosigners are ignored.
        let stranger = SigningKey::generate(Suite::Ed25519).unwrap();
        let mut unk = sc.clone();
        unk.external.push(cosign_v1("stranger.example", &stranger, 990, &text).unwrap().to_external());
        assert_eq!(verify_external(&unk, &p, 1000), Ok(2));
    }

    #[test]
    fn note_roundtrip() {
        let k = SigningKey::generate(Suite::Ed25519).unwrap();
        let text = "example.com/log\n0\n47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=\n";
        let s = sign_note("example.com/log", &k, text).unwrap();
        let n = note(text, &[s.clone()]);
        let (t, v) = parse_note(&n).unwrap();
        assert_eq!((t.as_str(), v), (text, vec![s.clone()]));
        let vk = Vkey::new("example.com/log", TYPE_ED25519, k.public_key().bytes.clone().try_into().unwrap()).unwrap();
        assert_eq!(verify(&vk, text, &s), Ok(0));
        assert!(parse_note("x\n\n\u{2014} a AAAAAA==\n").is_err()); // 4 bytes: key ID only
        assert!(parse_note("x\n\u{2014} a AAAAAAAA\n").is_err()); // no blank line
    }
}
