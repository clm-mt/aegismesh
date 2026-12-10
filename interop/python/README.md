# Independent KeyWitness verifier (Python)

A second implementation of the certificate-key verification algorithm (draft-grima-tls-keywitness-01,
Section 9.4), written from the draft and the test vectors alone. It was produced on 2026-12-10 by an AI
agent that was not allowed to read the reference implementation (Rust, `crates/`), to test whether the
draft is enough to build an interoperable verifier. Its reports led to the clarifications in -01.
It is not an outside implementation; those are still the goal (ROADMAP G5).

    pip install cryptography          # the only dependency (Ed25519)
    python3 -I interop/python/run_vectors.py        # 28/28 expected

Ed25519 log/witness keys only (the test network's suites); ML-DSA and hybrid keys are reported as a
configuration error. Not for production use.
