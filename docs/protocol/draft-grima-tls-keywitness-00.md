---
title: "KeyWitness: Transparency-Anchored Persistent Domain Identities for TLS 1.3 Server Authentication"
docname: draft-grima-tls-keywitness-00
category: exp
status: INTERNAL WORKING COPY — NOT SUBMITTED (requires approval before any external publication)
date: 2026-12-09
---

# Abstract

This document specifies KeyWitness, an experimental mechanism by which a TLS 1.3 server
authenticates with a short-lived raw public key (RFC 7250) that is authorised by a
persistent, self-certifying domain identity. Identity state transitions require a
quorum of controller signatures, are recorded in an append-only Merkle log, and are
committed by checkpoints cosigned by a quorum of validating witnesses. The server
supplies the resulting evidence inside its TLS `Certificate` message, so clients need no
additional lookups. X.509 certificates and certification authorities are not used.

# 1. Introduction

Web PKI ties authentication to CA-issued certificates with expiry dates. KeyWitness
separates three things that X.509 merges: the *permanent identity* of a domain
(an identifier that never changes), *authority* over that identity (rotatable controller
and recovery keys), and *operational keys* used in handshakes (hours to days).
Consistency is enforced by transparency and witness quorums rather than by trusted issuers.

This draft describes wire version 0 as implemented by the CLM Labs prototype.
Identities are bound to domains by witness-quorum DNS validation (Section 10); this gives
first-contact authentication equivalent to multi-perspective domain validation, not more.

# 2. Conventions and Terminology

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT",
"RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be
interpreted as described in BCP 14 (RFC 2119, RFC 8174) when, and only when, they appear in
all capitals.

- **Identity**: the hash-chained sequence of events of one domain, named by `identity_id`.
- **Controller**: holder of a key in the identity's controller set.
- **Operational key**: a TLS signing key, conveyed as an RFC 7250 SubjectPublicKeyInfo.
- **Log**: an append-only RFC 9162-style Merkle tree of signed identity events.
- **Witness**: a party that replays every log entry, validates it, and cosigns checkpoints.
- **Checkpoint**: a log-signed commitment to the log and to the latest state of every identity.
- **Evidence bundle**: identity state + state inclusion proof + cosigned checkpoint.
- **Pin**: a client's binding `domain → identity_id`.

# 3. Design Objectives and Non-Objectives

Objectives: no CA and no expiry of the identity; automated rotation of operational keys;
no single compromised controller, witness, log operator or CA can impersonate a domain;
recovery after compromise without an unrestricted backdoor; algorithm agility including
post-quantum; no client-side lookups during handshakes; reuse of TLS 1.3 unchanged.

Non-objectives: confidentiality of which domains use KeyWitness; protection against a
fully compromised origin host; solving first-contact authentication (Section 10);
replacing TLS key exchange.

# 4. Trust Model

A client is configured with: one or more log keys and origins; a witness set `W` with
quorum `q`; freshness parameters; and pins. Security holds if at most `f` witnesses are
Byzantine with `2q − |W| > f`, at most `t − 1` controllers and at most `r − 1` recovery keys are
compromised, and the pin was obtained securely. The log operator is trusted only for
availability. RECOMMENDED initial parameters: 3 controllers, `t = 2`; 3 recovery keys,
`r = 2`; `|W| = 4`, `q = 3`.

# 5. Cryptographic Requirements

## 5.1 Hashing
`H(tag, data) = SHA-256("KeyWitness-v0/" || tag || 0x00 || data)`. Merkle hashing follows
RFC 9162 Section 2.1 exactly (leaf prefix 0x00, node prefix 0x01, plain SHA-256).

## 5.2 Signature suites
| Code | Suite | Public key | Signature |
|---|---|---|---|
| 0x0001 | Ed25519 (RFC 8032) | 32 | 64 |
| 0x0002 | ML-DSA-65 (FIPS 204) | 1952 | 3309 |
| 0x0003 | Ed25519 AND ML-DSA-65 | 32‖1952 | 64‖3309 |

Every signature is computed over
`"KeyWitness-v0/sig" || 0x00 || suite(uint16) || uint8(len(ctx)) || ctx || message`.
For suite 0x0003 both components sign this same input and BOTH MUST verify. Binding the
suite code prevents component stripping. Contexts: `identity-event`, `log-checkpoint`,
`witness-cosignature`. `KeyId = H("key-id", suite || public_key)`.

Controller and recovery keys SHOULD use a post-quantum or hybrid suite. Operational keys
MUST be usable in TLS 1.3 (`ed25519` 0x0807 or `mldsa65` 0x0905) and MUST be conveyed as
DER SubjectPublicKeyInfo.

# 6. Wire Format

Presentation language: integers are big-endian fixed width; `opaque8/16/32<>` carry a
length prefix of that width; `list<T>` is a `uint16` element count followed by elements;
`fixed32` is 32 bytes. Decoders MUST reject trailing bytes, non-minimal or unknown values,
and lists longer than 4096. Exactly one encoding exists per value.

```
struct { uint16 suite; opaque16 bytes; } PublicKey;
struct { opaque8 name; } DnsName;   /* lowercase LDH, >= 2 labels, no trailing dot */
struct { opaque16 spki_der; uint64 not_before; uint64 not_after; } OperationalKey;
struct { list<PublicKey> keys; uint8 threshold; uint64 delay_secs; fixed32 salt; } RecoveryPolicy;
struct { uint64 max_op_key_lifetime; uint8 max_op_keys; list<uint16> allowed_op_suites; } IdentityPolicy;

enum { genesis(1), authorize_key(2), revoke_key(3), rotate_controllers(4),
       update_policy(5), update_recovery(6), recovery_initiate(7),
       recovery_contest(8), recovery_finalize(9), joint_resolve(10),
       bind_finalize(11) } EventType;

struct {
  uint8 version = 0; fixed32 identity; uint64 seq; fixed32 prev; uint64 timestamp;
  uint8 type; select (type) {
    case genesis: DnsName domain; list<PublicKey> controllers; uint8 threshold;
                  fixed32 recovery_commitment; IdentityPolicy policy; fixed32 nonce;
                  fixed32 supersedes; /* 0^32, or the identity this one replaces */
    case authorize_key: OperationalKey key;
    case revoke_key: fixed32 spki_hash; uint8 reason;
    case rotate_controllers: list<PublicKey> controllers; uint8 threshold;
    case update_policy: IdentityPolicy policy;
    case update_recovery: RecoveryPolicy reveal; fixed32 new_recovery_commitment;
    case recovery_initiate: RecoveryPolicy reveal; list<PublicKey> new_controllers;
                            uint8 new_threshold; fixed32 new_recovery_commitment;
    case recovery_contest, recovery_finalize, bind_finalize: struct {};
    case joint_resolve: RecoveryPolicy reveal; list<PublicKey> controllers;
                        uint8 threshold; fixed32 new_recovery_commitment;
  };
} Event;
struct { fixed32 key_id; opaque16 signature; } Approval;
struct { fixed32 witness_key_id; uint64 timestamp; opaque16 signature; } DomainAttestation;
struct { Event event; list<Approval> approvals; /* strictly ascending key_id */
         list<DomainAttestation> dcv; /* genesis, bind_finalize only; ascending */ } SignedEvent;
```
`event_hash = H("event", Event)`. Approvals sign `event_hash` with context `identity-event`.
`identity_id = event_hash(genesis)`. Genesis has `identity = prev = 0^32`, `seq = 0`.
`recovery_commitment = H("recovery-commitment", RecoveryPolicy)`. A DomainAttestation signs
`DnsName domain || fixed32 identity_id || uint64 timestamp` with context
`witness-domain-attestation`; it is not covered by approvals.

```
struct { fixed32 spki_hash; uint16 suite; uint64 not_before; uint64 not_after; } OpKeyState;
struct { uint8 status; /* 0 active, 1 recovery_pending */
         select (status) { case 1: uint64 effective_at; uint8 contested;
            list<fixed32> new_controllers; uint8 new_threshold; fixed32 new_recovery_commitment; }; } Status;
struct {
  fixed32 identity_id; DnsName domain; uint64 seq; fixed32 head; uint64 last_timestamp;
  list<fixed32> controllers /* sorted key ids */; uint8 threshold; fixed32 recovery_commitment;
  fixed32 authority_head; IdentityPolicy policy; list<OpKeyState> op_keys /* sorted */; Status status;
  fixed32 supersedes;
  uint8 binding; /* 0 bound, 1 pending (then uint64 effective_at), 2 superseded */
} IdentityState;
struct { opaque8 origin; uint64 size; fixed32 log_root; uint64 state_count;
         fixed32 state_root; uint64 timestamp; } Checkpoint;
struct { fixed32 witness_key_id; uint64 timestamp; opaque16 signature; } Cosignature;
struct { Checkpoint checkpoint; opaque16 log_signature; list<Cosignature> cosignatures; } SignedCheckpoint;
struct { uint32 magic = "AEGM"; uint8 version = 0; IdentityState state;
         uint64 state_index; list<fixed32> state_proof; SignedCheckpoint checkpoint; } EvidenceBundle;
```
`spki_hash = SHA-256(spki_der)`. The cosignature covers `Checkpoint || uint64 timestamp`.
State-tree leaves are `identity_id || uint64 seq || H("identity-state", IdentityState)`,
sorted by `identity_id`, hashed per RFC 9162.

# 7. State Transitions

Implementations MUST apply exactly these rules; any violation rejects the event.
Common: `version = 0`; `identity` equals the identity; `seq = state.seq + 1`;
`prev = state.head`; `timestamp >= state.last_timestamp`. Before applying, operational
keys with `not_after <= timestamp` are removed. Every approval MUST come from a key entitled
for the event and MUST verify; each role below MUST reach its count.

| Event | Allowed status | Required approvals | Effect |
|---|---|---|---|
| genesis | — | all listed controllers | create; `1 <= threshold <= n <= 16` |
| authorize_key | active | `threshold` controllers | add key if suite allowed, `not_before < not_after`, lifetime ≤ policy, not expired, not back-dated > 300 s, not more than lifetime in the future, count < max |
| revoke_key | any | `threshold` controllers, or (if pending) new-controller threshold | remove key |
| rotate_controllers | active | old `threshold` AND all new keys | replace set |
| update_policy | active | `threshold` controllers | replace policy |
| update_recovery | active | `threshold` controllers AND recovery threshold of revealed policy (`H(reveal)` = commitment) | new commitment |
| recovery_initiate | active | recovery threshold of revealed policy AND all new controllers | status pending, `effective_at = timestamp + delay` (delay ∈ [3600 s, 30 d]) |
| recovery_contest | pending, not contested | `threshold` current controllers | `contested = 1`, `effective_at += 30 d` |
| recovery_finalize | pending, `timestamp >= effective_at` | new-controller threshold | install pending set and commitment; remove all operational keys; active |
| joint_resolve | any | current `threshold` AND recovery threshold AND all new keys | replace controllers and commitment; active |
| bind_finalize | active, binding pending, `timestamp >= effective_at` | `threshold` controllers | binding = bound |

A genesis with `supersedes = 0^32` is bound immediately; otherwise binding is pending with
`effective_at = timestamp + 30 d`. A superseded identity accepts no further events.

Events in `{genesis, rotate_controllers, update_recovery, recovery_*, joint_resolve}` set
`authority_head = head`.

# 8. Log and Witness Behaviour

A log MUST validate each submitted event against its replica (Section 7), MUST accept at
most one event per `(identity, seq)`, and MUST NOT accept a genesis whose domain is already
bound. A superseding genesis MUST name the identity currently bound to the domain and
MUST be refused while another transfer is pending (unless that one is older than
`effective_at + 7 d`). Accepting bind_finalize makes the previous identity superseded.

Genesis and bind_finalize MUST carry domain attestations from at least `q` distinct witnesses
of `W`, each within [event.timestamp − 300 s, event.timestamp + 3600 s]; an invalid or duplicate
attestation from a member of `W` invalidates the event. A witness issues an attestation only
after observing `_keywitness.<domain> TXT "keywitness1 id=<hex identity_id>"` from its own
resolver. Attestations are collected at submission; checkpoint validation verifies them
offline and MUST NOT query DNS, so DNS changes cannot cause witnesses to diverge.
A witness MUST cosign a checkpoint only if: the log signature verifies; the request
extends exactly the witness's replica; every new entry validates; the resulting log root,
state root and counts equal the checkpoint; `|checkpoint.timestamp − now| <= skew`; and
the timestamp does not regress. A witness MUST persist its replica before releasing a
cosignature. Two cosigned checkpoints with equal origin and size but different roots are
proof of witness misbehaviour.

# 9. TLS 1.3 Integration

The client MUST offer `server_certificate_type = RawPublicKey` only, for pinned domains,
and MUST NOT fall back to X.509 for them. The server's `Certificate` message contains one
`CertificateEntry` with the operational SPKI and an `keywitness_evidence` extension
(codepoint TBD, Section 13; the prototype uses private-use value 0xFF4B) carrying an
`EvidenceBundle`. The client MUST send an empty `keywitness_evidence` extension in its ClientHello;
the server MUST NOT send the entry extension otherwise.

The client MUST, before accepting `CertificateVerify`:
1. look up the pin for the SNI (configured, or learned below); if none, reject unless the
   client's policy allows domain-validated first contact;
2. decode the bundle strictly;
3. verify the log signature and at least `q` distinct valid cosignatures from `W`;
   reject if a cosignature from a key in `W` is invalid or duplicated; ignore unknown keys;
4. reject if `checkpoint.timestamp > now + skew` or `now − checkpoint.timestamp > max_age`;
5. verify the state inclusion proof against `state_root` and `state_count`;
6. require `state.domain` = SNI and `binding` = bound; require `state.identity_id` = pin,
   or, if the client follows transfers, accept a different bound identity (the quorum has
   committed a completed transfer). Learned pins record `(identity_id, checkpoint.size)` and
   evidence with a smaller `checkpoint.size` for the domain is rejected;
7. require `SHA-256(spki)` ∈ `state.op_keys` with matching suite, `not_before <= now + skew`,
   `now < not_after`;
8. reject if `state.seq` or `checkpoint.size` is lower than previously accepted for the identity;
   otherwise record them;
9. verify `CertificateVerify` with the same SPKI (TLS 1.3 rules).
Failure at any step MUST abort the handshake with `bad_certificate`. TLS 1.2 MUST NOT be
used. Session resumption and 0-RTT MUST NOT outlive the evidence's validity (v0: disabled).

# 10. Domain Identity Bootstrap and Transfer

Binding. An identity is bound to a domain when its genesis carries `q` witness domain
attestations (Section 8). Because the log binds one identity per domain and a quorum of
witnesses commits each checkpoint, a client without a pin MAY accept the identity that
verified evidence shows as bound to the SNI, then pin it. This is as strong as
multi-perspective DNS validation at registration time, and strictly stronger afterwards:
later DNS or registrar compromise cannot mint a new identity instantly.

Transfer. A new registrant publishes the TXT record for a new identity and submits a
superseding genesis. The new identity is pending and unusable for 30 days, while the
current one keeps working and its owner (or monitors) can see the transfer in the log.
bind_finalize requires fresh attestations, so the TXT record must still be present after
the delay; restoring DNS defeats a hijack. Clients reject non-bound identities.

Limits. A hijacker who holds DNS for the full delay unnoticed wins, as with any DNS-based
validation. DNSSEC is not required by this version; witnesses SHOULD use independent
resolvers and network locations. Preload lists and registrar attestations remain
complementary.

# 11. Key Management, Revocation and Recovery

Operational keys SHOULD live ≤ 24 h in deployment and MUST NOT exceed policy. Servers
SHOULD rotate at half-life and revoke the predecessor. Revocation takes effect for every
client once its evidence is older than `max_age`; clients that have seen newer state
reject immediately. Recovery keys SHOULD be offline, held by distinct people.

# 12. Security and Privacy Considerations

See docs/threat-model/THREAT_MODEL.md. Highlights: freshness bounds the revocation window;
`f >= 2q − |W|` colluding witnesses can split views (detectable, not preventable); first
contact is only as strong as witness-quorum DNS validation at registration; a sustained
(30-day) DNS hijack can transfer a domain; contest can delay recovery by 30 days.
Privacy: clients make no lookups; the log publishes domain names and rotation timing.

# 13. IANA Considerations (potential)

A TLS ExtensionType `keywitness_evidence` (CertificateEntry, TLS 1.3); a registry of
KeyWitness signature suites; a registry of event types.

# 14. Deployment Considerations

Incremental path: (1) dual authentication — Web PKI certificate plus KeyWitness evidence,
clients that understand KeyWitness verify both; (2) authenticated opt-in commitment recorded in
the log and cached by clients (HSTS-like, but recoverable via Section 7, avoiding HPKP's
bricking failure mode); (3) KeyWitness-only for committed domains. Witness sets would be
governed like CT log lists; operators could reuse the cosigner ecosystem being built for
Merkle Tree Certificates.

# 15. References

RFC 8446 (TLS 1.3), RFC 7250 (raw public keys), RFC 9162 (CT v2), RFC 8032 (EdDSA),
FIPS 204 (ML-DSA), RFC 2119/8174, draft-ietf-plants-merkle-tree-certs, KERI
(draft-ssmith-keri). Full cited survey: docs/research/RESEARCH.md.
