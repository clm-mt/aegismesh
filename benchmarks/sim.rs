//! Long-term simulation (NEXT item): decades of weekly key rotation, yearly controller
//! rotation, a mid-life algorithm migration to hybrid PQ controllers, and domain transfers,
//! through the real state machine and log. Every signature is real.
//!
//! Part 2 measures how checkpointing and evidence generation scale with the number of
//! identities (R-SCALE-1).
//!
//! Usage: sim [identities=60] [years=20]

use keywitness_client::{verify_evidence, Bootstrap, ClientPolicy, SeenStore};
use keywitness_crypto::{Digest32, SigningKey, Suite};
use keywitness_identity::{build, IdentityRecord, TRANSFER_DELAY_SECS};
use keywitness_protocol::*;
use keywitness_transparency::{cosign, sign_checkpoint, LogState, WitnessPolicy};
use std::collections::BTreeMap;
use std::sync::Mutex;
use std::time::Instant;

const WEEK: u64 = 7 * 86400;
const YEAR_WEEKS: u64 = 52;
const T0: u64 = 1_900_000_000;
const ORIGIN: &str = "sim.keywitness.test/log/0";

struct Owner {
    domain: String,
    id: Digest32,
    ctrl: Vec<SigningKey>,
    op: Option<SigningKey>,
    /// Pending transfer: (new owner, finalize time).
    pending: Option<(Box<Owner>, u64)>,
}

fn ks(s: Suite, n: usize) -> Vec<SigningKey> {
    (0..n).map(|_| SigningKey::generate(s).unwrap()).collect()
}

fn genesis(domain: &str, ctrl: &[SigningKey], t: u64, supersedes: Option<Digest32>) -> SignedEvent {
    let pks = ctrl.iter().map(|k| k.public_key().clone()).collect();
    let mut g = match supersedes {
        None => build::genesis_event(domain, pks, 2, [9; 32], IdentityPolicy::default(), t),
        Some(s) => build::genesis_event_superseding(domain, pks, 2, [9; 32], IdentityPolicy::default(), t, s),
    };
    for c in ctrl {
        g.approve(c).unwrap();
    }
    g
}

fn ev(rec: &IdentityRecord, t: u64, body: EventBody, signers: &[&SigningKey]) -> SignedEvent {
    let mut se = build::event(rec, t, body);
    for k in signers {
        se.approve(k).unwrap();
    }
    se
}

fn main() {
    let a: Vec<u64> = std::env::args().skip(1).filter_map(|x| x.parse().ok()).collect();
    let n = *a.first().unwrap_or(&60) as usize;
    let years = *a.get(1).unwrap_or(&20);
    let log_key = SigningKey::generate(Suite::Ed25519).unwrap();
    let wit = ks(Suite::Ed25519, 4);
    let wpol = WitnessPolicy {
        origin: ORIGIN.into(),
        log_key: log_key.public_key().clone(),
        witnesses: wit.iter().map(|w| w.public_key().clone()).collect(),
        quorum: 3,
        required: vec![],
        external: Default::default(),
    };
    let mut log = LogState::new(ORIGIN);
    let mut owners: Vec<Owner> = (0..n)
        .map(|i| {
            let domain = format!("site{i}.sim.keywitness.test");
            let ctrl = ks(Suite::Ed25519, 3);
            let g = genesis(&domain, &ctrl, T0, None);
            let id = g.event.hash();
            log.append(g).unwrap();
            Owner { domain, id, ctrl, op: None, pending: None }
        })
        .collect();

    println!("# KeyWitness long-term simulation\n");
    println!("{n} identities, {years} years, weekly op-key rotation (authorize + revoke), yearly controller");
    println!("rotation, controllers migrate Ed25519 -> hybrid Ed25519+ML-DSA-65 at year {}, 2%/year domain", years / 2);
    println!("transfers (30-day delay). Weekly checkpoint, 4 Ed25519 witnesses. All signatures real.\n");
    println!("| year | log entries | log MB | avg event B | max state B | evidence B | state proof len | consistency proof (1y) len | checkpoint ms | client verify ms | transfers |");
    println!("|---|---|---|---|---|---|---|---|---|---|---|");

    let mut rng: u64 = 0x9e3779b97f4a7c15;
    let mut rand = move || {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        rng
    };
    let mut log_bytes: u64 = log.entries.iter().map(|e| e.encode().len() as u64).sum();
    let mut transfers = 0u64;
    let mut prev_year_size = log.size();
    let started = Instant::now();
    for week in 1..=years * YEAR_WEEKS {
        let t = T0 + week * WEEK;
        let year = week / YEAR_WEEKS;
        let year_start = week % YEAR_WEEKS == 0;
        let migrate = year_start && year == years / 2;
        for o in owners.iter_mut() {
            let mut push = |se: SignedEvent, log: &mut LogState| {
                log_bytes += se.encode().len() as u64;
                log.append(se).expect("valid");
            };
            // Finalize a due transfer: the new owner takes over this slot.
            if let Some((_, due)) = &o.pending {
                if t >= *due {
                    let (new, _) = o.pending.take().unwrap();
                    let rec = log.records[&new.id].clone();
                    push(ev(&rec, t, EventBody::BindFinalize, &[&new.ctrl[0], &new.ctrl[1]]), &mut log);
                    *o = *new;
                    transfers += 1;
                }
            }
            // Yearly controller rotation (and the algorithm migration).
            if year_start {
                let suite = if year >= years / 2 { Suite::HybridEd25519MlDsa65 } else { Suite::Ed25519 };
                let _ = migrate;
                let new = ks(suite, 3);
                let rec = log.records[&o.id].clone();
                let mut se = build::event(
                    &rec,
                    t,
                    EventBody::RotateControllers { controllers: new.iter().map(|k| k.public_key().clone()).collect(), threshold: 2 },
                );
                for k in o.ctrl.iter().take(2).chain(new.iter()) {
                    se.approve(k).unwrap();
                }
                push(se, &mut log);
                o.ctrl = new;
                // Start a transfer for ~2% of domains per year.
                if o.pending.is_none() && rand() % 100 < 2 {
                    let ctrl = ks(Suite::Ed25519, 3);
                    let g = genesis(&o.domain, &ctrl, t, Some(o.id));
                    let id = g.event.hash();
                    push(g, &mut log);
                    o.pending = Some((Box::new(Owner { domain: o.domain.clone(), id, ctrl, op: None, pending: None }), t + TRANSFER_DELAY_SECS));
                }
            }
            // Weekly operational key rotation.
            let k = SigningKey::generate(Suite::Ed25519).unwrap();
            let rec = log.records[&o.id].clone();
            let key = OperationalKey { spki_der: k.spki_der().unwrap(), not_before: t, not_after: t + WEEK };
            push(ev(&rec, t, EventBody::AuthorizeKey { key }, &[&o.ctrl[0], &o.ctrl[1]]), &mut log);
            if let Some(old) = o.op.replace(k) {
                let rec = log.records[&o.id].clone();
                let h = keywitness_crypto::sha256(&old.spki_der().unwrap());
                // The old key may already have expired and been pruned.
                if rec.state.op_keys.iter().any(|x| x.spki_hash == h) {
                    push(ev(&rec, t, EventBody::RevokeKey { spki_hash: h, reason: 0 }, &[&o.ctrl[0], &o.ctrl[1]]), &mut log);
                }
            }
        }
        if week % YEAR_WEEKS != 0 && week != years * YEAR_WEEKS {
            continue;
        }
        // Yearly report: one checkpoint, evidence for one identity, one client verification.
        let c0 = Instant::now();
        let cp = log.checkpoint(t);
        let ck_ms = c0.elapsed().as_secs_f64() * 1e3;
        let sc = SignedCheckpoint {
            log_signature: sign_checkpoint(&log_key, &cp),
            cosignatures: wit.iter().map(|w| cosign(w, &cp, t)).collect(),
            checkpoint: cp,
            external: vec![],
        };
        let o = &owners[0];
        let bundle = log.evidence(&o.id, &sc).unwrap();
        let bytes = bundle.encode();
        let mut pins = BTreeMap::new();
        pins.insert(DnsName::new(&o.domain).unwrap(), o.id);
        let pol = ClientPolicy {
            witness: wpol.clone(),
            max_checkpoint_age: 600,
            max_clock_skew: 60,
            pins,
            bootstrap: Bootstrap::DomainValidated,
            accept_transfers: true,
            first_contact_requires_webpki: false,
        };
        let st = Mutex::new(SeenStore::default());
        let v0 = Instant::now();
        let spki = o.op.as_ref().unwrap().spki_der().unwrap();
        verify_evidence(&pol, &st, &o.domain, &spki, &bytes, t + 1).expect("client verifies");
        let v_ms = v0.elapsed().as_secs_f64() * 1e3;
        let max_state = log.records.values().map(|r| r.state.encode().len()).max().unwrap();
        let cons = log.consistency_proof(prev_year_size).len();
        prev_year_size = log.size();
        println!(
            "| {} | {} | {:.1} | {} | {} | {} | {} | {} | {:.2} | {:.2} | {} |",
            year,
            log.size(),
            log_bytes as f64 / 1e6,
            log_bytes / log.size(),
            max_state,
            bytes.len(),
            bundle.state_proof.len(),
            cons,
            ck_ms,
            v_ms,
            transfers
        );
    }
    let per_id_year = log_bytes as f64 / (n as f64 * years as f64);
    println!("\nSimulated in {:.0} s. Log growth: {:.0} KB per identity-year.", started.elapsed().as_secs_f64(), per_id_year / 1e3);
    println!("Extrapolation (linear, same event mix): 10M domains -> {:.1} TB/year of log; with", per_id_year * 1e7 / 1e12);
    println!("daily rotation x7. State (one leaf per identity) does not grow with time, only with domains.\n");

    // Part 2: checkpoint/evidence cost vs number of identities (state tree is rebuilt per checkpoint).
    println!("## Scaling with identities (full state-tree rebuild per checkpoint, R-SCALE-1)\n");
    println!("| identities | checkpoint ms | evidence ms | state proof len |");
    println!("|---|---|---|---|");
    let mut big = LogState::new(ORIGIN);
    let ctrl = ks(Suite::Ed25519, 1);
    let mut i = 0u64;
    for target in [1_000u64, 10_000, 100_000] {
        while i < target {
            let mut g = build::genesis_event(&format!("d{i}.scale.keywitness.test"), vec![ctrl[0].public_key().clone()], 1, [0; 32], IdentityPolicy::default(), T0);
            g.approve(&ctrl[0]).unwrap();
            big.append(g).unwrap();
            i += 1;
        }
        let c0 = Instant::now();
        let cp = big.checkpoint(T0);
        let ck = c0.elapsed().as_secs_f64() * 1e3;
        let sc = SignedCheckpoint { log_signature: sign_checkpoint(&log_key, &cp), cosignatures: vec![], external: vec![], checkpoint: cp };
        let id = *big.records.keys().next().unwrap();
        let e0 = Instant::now();
        let b = big.evidence(&id, &sc).unwrap();
        let em = e0.elapsed().as_secs_f64() * 1e3;
        println!("| {} | {:.1} | {:.1} | {} |", target, ck, em, b.state_proof.len());
    }
}
