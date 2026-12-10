# Independent KeyWitness verifier (Python)

A second implementation of the certificate-key verification algorithm (draft-grima-tls-keywitness-01,
Section 9.4), written from the draft and the test vectors alone. It was produced on 2026-12-10 by an AI
agent that was not allowed to read the reference implementation (Rust, `crates/`), to test whether the
draft is enough to build an interoperable verifier. Its reports led to the clarifications in -01.
It is not an outside implementation; those are still the goal (ROADMAP G5).

    pip install cryptography          # the only dependency (Ed25519)
    python3 -I interop/python/run_vectors.py        # 34/34 expected

Ed25519 log/witness keys only (the test network's suites); ML-DSA and hybrid keys are reported as a
configuration error. Not for production use.

## 2026-12-10, external witnesses

Added Section 6 `external`, Section 8.1 and 9.4 step 5b, and the Section 11 fields `external_witnesses`,
`external_quorum` and `max_external_age_secs`, again from the draft, the vectors and the C2SP specs only. 32/32 pass.
The following points in the draft were ambiguous, underspecified or wrong. Where the code had to pick an answer, it says so.

1. **Signature length (9.4 step 5b compared with 8.1).** Step 5b says the signature "MUST be 72 bytes", but 8.1 defines it as
   `key_id(4) || timestamp(8) || signature(64)`, which is 76 bytes, and the vectors use 76. The code checks 76.
   Step 5b should say 76.
2. **Note text encoding (8.1).** `size` is not stated to be decimal, and `base64(log_root)` does not name an
   alphabet or padding. The code follows tlog-checkpoint: ASCII decimal, standard base64 with padding.
   The `origin` comes from the bundle, which step 5 has already shown equals the configured one.
3. **Signature shorter than 4 bytes (5b).** If the signature is shorter than 4 bytes, the `key_id` does not exist.
   The code treats such an entry as matching no configured witness and ignores it. Whether it should instead
   be `BadExternalCosignature` is not stated.
4. **Order of the checks within an entry (5b).** The draft does not order the duplicate, length and signature checks.
   All three give the same code, so the order does not change the verdict.
5. **Duplicates (5b).** "MUST NOT appear twice" does not say what counts as the same witness. The code takes
   (name, key_id), counts every matching entry, and checks for duplicates before it verifies the signature.
   A configuration that lists the same verifier key twice is not addressed. The code accepts it, and only one entry can match per bundle.
6. **Stale and future cosignatures (5b).** A signature that verifies but fails the time window does not count and is
   not an error (vector 29 confirms this). The draft does not say whether the window is checked before the
   signature, which would let an invalid but stale signature through. The code verifies the signature first,
   so a bad signature is always `BadExternalCosignature`.
7. **5b skipped (5b, 6).** When `external_quorum` is 0, the `external` entries are decoded (strict decoding, step 4)
   but never verified. That follows from "only if", but it means a broken external cosignature passes silently.
8. **Result `witnesses` (9.4).** External cosignatures are not added to it. The draft says "counted in step 5", and
   vector 26 expects 4, but the draft never says so outright, and the result does not report the external count.
9. **Trust configuration checks (11).**
   - It is not said whether `external_quorum` greater than the number of `external_witnesses`, or a negative or
     non-integer quorum, is a configuration error. The code does not reject either (the same is true of `quorum`).
   - A well-formed verifier key of another type (0x01, or 0x06 ML-DSA) is not clearly addressed. The comment says
     "type 0x04" and the text says "not a verifier key". The code rejects any type other than 0x04 as a configuration error.
   - Name rules for a verifier key (signed-note forbids empty names, `+` and whitespace) are not restated. The code
     only rejects an empty name. Splitting on the first two `+` already rules out `+` in the name.
   - Whether `hex(key_id)` must be lowercase is not stated. The code requires 8 lowercase hex digits.
10. **Matching names (5b).** The draft does not say whether the entry's `name` must equal the configured name
    byte for byte, or whether any normalisation applies. The code compares the raw bytes with the UTF-8 name.
11. **Decoding `external` (6).** Its limits are not stated: the 4096-element list cap and the `opaque8` name are
    taken from the general rules, and no character set or name rules are applied to `name`. Leftover bytes that
    do not form a complete list are reported as `MalformedEvidence`. The code gives it the sub-reason
    `Truncated` or `TrailingBytes`; these sub-reason names are informative and were chosen by this implementation.
12. **Clock skew in 5b.** The cosignature time window uses `max_clock_skew_secs`, the same setting as step 6. The draft implies this
    but does not state it as a separate parameter. The window boundaries are inclusive (`<=`), as written.

## 2026-12-10, required witnesses

Added the Section 11 field `required_witnesses` and the last sentence of 9.4 step 5 (`Checkpoint.RequiredWitness`),
from the draft and the vectors only. 34/34 pass. Ambiguities:

1. **What "in `witnesses`" means (11).** Hex strings could differ in case while naming the same key. The code parses
   each entry and compares keys by KeyId, the same identity step 5 uses for cosignatures.
2. **Duplicate entries (11).** The field is a list but described as a subset. The code treats it as a set, so a
   repeated entry is accepted and counted once.
3. **Wording (11).** "an `required_witnesses` entry" should read "a `required_witnesses` entry".

The order within step 5 is clear ("Then"): a bundle below quorum is `Checkpoint.Quorum` even if a required witness is missing.
