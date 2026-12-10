//! RFC 9162 (Certificate Transparency v2) Merkle tree hashing, inclusion and
//! consistency proofs. Implemented directly from the definitions in RFC 9162
//! sections 2.1.1-2.1.4.

use keywitness_crypto::{sha256, sha256_parts, Digest32};

pub fn leaf_hash(data: &[u8]) -> Digest32 {
    sha256_parts(&[&[0x00], data])
}

pub fn node_hash(l: &Digest32, r: &Digest32) -> Digest32 {
    sha256_parts(&[&[0x01], l, r])
}

pub fn empty_root() -> Digest32 {
    sha256(&[])
}

/// Largest power of two strictly smaller than n (n >= 2).
fn split(n: usize) -> usize {
    debug_assert!(n >= 2);
    let mut k = 1;
    while k << 1 < n {
        k <<= 1;
    }
    k
}

/// MTH over a slice of leaf hashes.
pub fn root(leaves: &[Digest32]) -> Digest32 {
    match leaves.len() {
        0 => empty_root(),
        1 => leaves[0],
        n => {
            let k = split(n);
            node_hash(&root(&leaves[..k]), &root(&leaves[k..]))
        }
    }
}

/// PATH(m, D[n]) from RFC 9162 2.1.3.1.
pub fn inclusion_proof(leaves: &[Digest32], m: usize) -> Vec<Digest32> {
    assert!(m < leaves.len());
    let n = leaves.len();
    if n == 1 {
        return vec![];
    }
    let k = split(n);
    if m < k {
        let mut p = inclusion_proof(&leaves[..k], m);
        p.push(root(&leaves[k..]));
        p
    } else {
        let mut p = inclusion_proof(&leaves[k..], m - k);
        p.push(root(&leaves[..k]));
        p
    }
}

/// Verify an inclusion proof (RFC 9162 2.1.3.2).
pub fn verify_inclusion(leaf: &Digest32, index: u64, size: u64, proof: &[Digest32], expected_root: &Digest32) -> bool {
    if index >= size {
        return false;
    }
    let (mut f_n, mut s_n) = (index, size - 1);
    let mut r = *leaf;
    for p in proof {
        if s_n == 0 {
            return false;
        }
        if f_n & 1 == 1 || f_n == s_n {
            r = node_hash(p, &r);
            if f_n & 1 == 0 {
                while f_n & 1 == 0 && f_n != 0 {
                    f_n >>= 1;
                    s_n >>= 1;
                }
            }
        } else {
            r = node_hash(&r, p);
        }
        f_n >>= 1;
        s_n >>= 1;
    }
    s_n == 0 && keywitness_crypto::ct_eq(&r, expected_root)
}

/// SUBPROOF(m, D[n], b) from RFC 9162 2.1.4.1.
fn subproof(m: usize, leaves: &[Digest32], b: bool) -> Vec<Digest32> {
    let n = leaves.len();
    if m == n {
        return if b { vec![] } else { vec![root(leaves)] };
    }
    let k = split(n);
    if m <= k {
        let mut p = subproof(m, &leaves[..k], b);
        p.push(root(&leaves[k..]));
        p
    } else {
        let mut p = subproof(m - k, &leaves[k..], false);
        p.push(root(&leaves[..k]));
        p
    }
}

/// Consistency proof between the first `m` leaves and all `leaves`.
pub fn consistency_proof(leaves: &[Digest32], m: usize) -> Vec<Digest32> {
    assert!(m > 0 && m <= leaves.len());
    subproof(m, leaves, true)
}

/// Verify a consistency proof (RFC 9162 2.1.4.2).
pub fn verify_consistency(
    first: u64,
    second: u64,
    first_root: &Digest32,
    second_root: &Digest32,
    proof: &[Digest32],
) -> bool {
    use keywitness_crypto::ct_eq;
    if first == 0 || first > second {
        return false;
    }
    if first == second {
        return proof.is_empty() && ct_eq(first_root, second_root);
    }
    let mut proof: Vec<Digest32> = proof.to_vec();
    if first.is_power_of_two() {
        proof.insert(0, *first_root);
    }
    if proof.is_empty() {
        return false;
    }
    let (mut f_n, mut s_n) = (first - 1, second - 1);
    while f_n & 1 == 1 {
        f_n >>= 1;
        s_n >>= 1;
    }
    let mut fr = proof[0];
    let mut sr = proof[0];
    for c in &proof[1..] {
        if s_n == 0 {
            return false;
        }
        if f_n & 1 == 1 || f_n == s_n {
            fr = node_hash(c, &fr);
            sr = node_hash(c, &sr);
            if f_n & 1 == 0 {
                while f_n & 1 == 0 && f_n != 0 {
                    f_n >>= 1;
                    s_n >>= 1;
                }
            }
        } else {
            sr = node_hash(&sr, c);
        }
        f_n >>= 1;
        s_n >>= 1;
    }
    s_n == 0 && ct_eq(&fr, first_root) && ct_eq(&sr, second_root)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn leaves(n: usize) -> Vec<Digest32> {
        (0..n).map(|i| leaf_hash(&(i as u64).to_be_bytes())).collect()
    }

    #[test]
    fn rfc_empty_root() {
        assert_eq!(hex::encode(empty_root()), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    }

    #[test]
    fn all_inclusion_and_consistency_small() {
        for n in 1..=40 {
            let l = leaves(n);
            let r = root(&l);
            for m in 0..n {
                let p = inclusion_proof(&l, m);
                assert!(verify_inclusion(&l[m], m as u64, n as u64, &p, &r), "n={n} m={m}");
                // wrong index / wrong size must fail
                if n > 1 {
                    assert!(!verify_inclusion(&l[m], ((m + 1) % n) as u64, n as u64, &p, &r));
                }
                // NOTE: a proof is only meaningful relative to an authenticated (size, root)
                // pair: e.g. for n=3, m=0 the same proof also verifies against size 4 and the
                // same root. KeyWitness always takes size and root from a signed checkpoint.
                // What must fail is the same proof against the root of a different tree:
                let other = root(&leaves(n + 1));
                assert!(!verify_inclusion(&l[m], m as u64, n as u64 + 1, &p, &other), "n={n} m={m}");
            }
            for m in 1..=n {
                let p = consistency_proof(&l, m);
                let r1 = root(&l[..m]);
                assert!(verify_consistency(m as u64, n as u64, &r1, &r, &p), "n={n} m={m}");
                let bad = leaf_hash(b"x");
                if m < n {
                    assert!(!verify_consistency(m as u64, n as u64, &bad, &r, &p));
                }
            }
        }
    }

    proptest! {
        #[test]
        fn tampered_proof_fails(n in 2usize..200, m_seed: usize, pos_seed: usize, bit in 0u8..8) {
            let l = leaves(n);
            let r = root(&l);
            let m = m_seed % n;
            let mut p = inclusion_proof(&l, m);
            prop_assume!(!p.is_empty());
            let i = pos_seed % p.len();
            p[i][(pos_seed / 7) % 32] ^= 1 << bit;
            prop_assert!(!verify_inclusion(&l[m], m as u64, n as u64, &p, &r));
        }
    }
}

/// All levels of the RFC 9162 tree over `leaves`, bottom-up. Pairing adjacent nodes and
/// promoting an odd last node unchanged yields exactly the MTH of RFC 9162 (the left
/// subtree at every split is a perfect tree of the largest power of two < n).
pub fn levels(leaves: Vec<Digest32>) -> Vec<Vec<Digest32>> {
    let mut lv = vec![leaves];
    while lv.last().unwrap().len() > 1 {
        let cur = lv.last().unwrap();
        let next = cur.chunks(2).map(|c| if c.len() == 2 { node_hash(&c[0], &c[1]) } else { c[0] }).collect();
        lv.push(next);
    }
    lv
}

pub fn levels_root(lv: &[Vec<Digest32>]) -> Digest32 {
    match lv.last() {
        Some(top) if !top.is_empty() => top[0],
        _ => empty_root(),
    }
}

/// O(log n) inclusion proof from cached levels; identical to `inclusion_proof`.
pub fn levels_inclusion_proof(lv: &[Vec<Digest32>], mut m: usize) -> Vec<Digest32> {
    let mut proof = vec![];
    for level in &lv[..lv.len().saturating_sub(1)] {
        let sib = m ^ 1;
        if sib < level.len() {
            proof.push(level[sib]);
        }
        m /= 2;
    }
    proof
}

/// Append-only frontier (perfect-subtree roots, left to right) for O(log n) roots.
#[derive(Clone, Default, Debug)]
pub struct Frontier(Vec<(u32, Digest32)>);
impl Frontier {
    pub fn push(&mut self, leaf: Digest32) {
        let mut cur = (0u32, leaf);
        while let Some(&(h, l)) = self.0.last() {
            if h != cur.0 {
                break;
            }
            self.0.pop();
            cur = (h + 1, node_hash(&l, &cur.1));
        }
        self.0.push(cur);
    }
    pub fn root(&self) -> Digest32 {
        let mut it = self.0.iter().rev();
        let Some(&(_, mut acc)) = it.next() else { return empty_root() };
        for &(_, l) in it {
            acc = node_hash(&l, &acc);
        }
        acc
    }
}

#[cfg(test)]
mod incremental_tests {
    use super::*;
    #[test]
    fn levels_and_frontier_match_rfc9162() {
        for n in 0..70usize {
            let leaves: Vec<Digest32> = (0..n).map(|i| leaf_hash(&(i as u64).to_be_bytes())).collect();
            let lv = levels(leaves.clone());
            assert_eq!(levels_root(&lv), root(&leaves), "root n={n}");
            let mut f = Frontier::default();
            leaves.iter().for_each(|l| f.push(*l));
            assert_eq!(f.root(), root(&leaves), "frontier n={n}");
            for m in 0..n {
                assert_eq!(levels_inclusion_proof(&lv, m), inclusion_proof(&leaves, m), "proof n={n} m={m}");
            }
        }
    }
}
