---
title: "KeyWitness: Witness-Confirmed Persistent Domain Identities for TLS Server Keys"
docname: draft-grima-tls-keywitness-01
category: exp
author: Marco Grima (CLM Labs)
status: INTERNAL WORKING COPY — NOT SUBMITTED (submission to the IETF needs the author's decision)
date: 2026-12-10
---

# Abstract

KeyWitness lets a domain hold a persistent, self-certifying identity whose state is recorded in
an append-only transparency log and confirmed by a quorum of independent witnesses. The identity
authorises the keys that the domain's TLS servers use. A client accepts a server key only if the
identity currently bound to the server's name authorises it; the opinion of any certification
authority is not needed after the first visit. The main mode works with ordinary X.509
certificates and unmodified TLS stacks: the server publishes a self-authenticating proof at
`/.well-known/keywitness` and the client checks the key of the certificate it received. An
optional mode carries the proof inside the TLS 1.3 handshake with RFC 7250 raw public keys.

# 1. Introduction

Web PKI lets any of roughly 150 certification authorities vouch for any domain. KeyWitness
replaces that authority in phases (Section 15) by separating three things X.509 merges:

- the **identity** of a domain, a permanent identifier (`identity_id`);
- **authority** over the identity: controller keys (quorum `t` of `n`) and offline recovery keys;
- **operational keys** used by TLS servers, authorised and revoked by the controllers.

Every change to an identity is an event signed by a controller quorum, appended to a log, and
validated and cosigned by a witness quorum. Clients need the log key, the witness keys and the
quorum (a "witness set", the analogue of a root store) and a fresh *evidence bundle* proving the
current state of the identity.

This document describes wire version 0 as implemented by the CLM Labs prototype
(https://github.com/clm-mt/keywitness). Test vectors: Section 13.

## 1.1 Changes from -00

- Certificate-key mode (Section 9) is the main mode; the raw-public-key mode is Section 10.
- Exact client verification algorithm with ordered steps and stable error codes (Section 9.4, 9.5).
- Operational key kinds for ordinary certificate keys: ECDSA P-256/P-384 and RSA (Section 5.3).
- First contact needs both witness-quorum domain validation and ordinary Web PKI validation (9.4).
- Discovery: `KeyWitness` HTTP response header and `_keywitness` DNS TXT record (9.2).
- Trust configuration format (Section 11), log HTTP interface (Section 12), test vectors (13).
- Labels renamed: `KeyWitness-v0`, evidence magic `KWIT`, extension 0xFF4B (private use).
- Required witnesses (step 5, Section 11): e.g. a site owner's own witness must always cosign.
- External C2SP witnesses (Section 8.1): an optional trailing list of `cosignature/v1`
  cosignatures, so witnesses outside the project protect against a split view (step 5b).

# 2. Conventions and Terminology

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT",
"RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be
interpreted as described in BCP 14 (RFC 2119, RFC 8174) when, and only when, they appear in
all capitals.

- **Identity**: the hash-chained sequence of events of one domain, named by `identity_id`.
- **Controller**: holder of a key in the identity's controller set.
- **Operational key**: a TLS server key, identified by its DER SubjectPublicKeyInfo (SPKI).
- **Log**: an append-only RFC 9162 Merkle tree of signed identity events.
- **Witness**: a party that replays every log entry, validates it, and cosigns checkpoints.
- **Checkpoint**: a log-signed commitment to the log and to the latest state of every identity.
- **Evidence bundle**: identity state + state inclusion proof + cosigned checkpoint.
- **Pin**: a client's binding `domain → identity_id`, configured or learned.
- **Witness set**: log origin, log key, witness keys `W` and quorum `q`, shipped with a client.

# 3. Design Objectives and Non-Objectives

Objectives: no single controller, witness, log operator or CA can make a client accept a key
for a domain; every change is public; operational keys rotate automatically; recovery after
compromise without an unrestricted backdoor; post-quantum agility; no client lookups beyond
fetching one static file; deployable with unmodified web servers and TLS stacks.

Non-objectives: hiding which domains use KeyWitness; protecting a fully compromised origin
server; replacing TLS key exchange.

# 4. Trust Model

A client is configured with a witness set and freshness parameters (Section 11). Security holds
if at most `f` witnesses are Byzantine with `2q − |W| > f`, fewer than `t` controllers and fewer
than `r` recovery keys are compromised, and first contact was not hijacked (Section 9.4). The
log operator is trusted only for availability. RECOMMENDED initial parameters: 3 controllers,
`t = 2`; 3 recovery keys, `r = 2`; `|W| = 4`, `q = 3`.

# 5. Cryptographic Requirements

## 5.1 Hashing

`H(tag, data) = SHA-256("KeyWitness-v0/" || tag || 0x00 || data)`, where `tag` is ASCII.
Merkle trees follow RFC 9162 Section 2.1 exactly (leaf prefix 0x00, node prefix 0x01, plain
SHA-256), including its inclusion-proof verification algorithm (RFC 9162 Section 2.1.3.2).

## 5.2 Signature suites (controllers, recovery keys, log, witnesses)

| Code | Suite | Public key bytes | Signature bytes |
|---|---|---|---|
| 0x0001 | Ed25519 (RFC 8032) | 32 | 64 |
| 0x0002 | ML-DSA-65 (FIPS 204) | 1952 | 3309 |
| 0x0003 | Ed25519 AND ML-DSA-65 | 32 ‖ 1952 | 64 ‖ 3309 |

Every signature is computed over

    "KeyWitness-v0/sig" || 0x00 || uint16 suite || uint8 len(context) || context || message

For suite 0x0003 both components sign this same input and BOTH MUST verify; binding the suite
code prevents component stripping. A signature of the wrong length is invalid. Contexts:
`identity-event`, `log-checkpoint`, `witness-cosignature`, `witness-domain-attestation`.
`KeyId = H("key-id", uint16 suite || public_key_bytes)`, where `public_key_bytes` are the raw key
bytes (no length prefix). A verifier that cannot verify a suite used in its own trust configuration
MUST reject that configuration (this is a configuration error, not a verification verdict).

## 5.3 Operational key kinds

| Code | Kind | Recognised SPKI (DER, byte-exact) |
|---|---|---|
| 0x0001 | Ed25519 | `30 2a 30 05 06 03 2b 65 70 03 21 00` + 32-byte key (44 bytes) |
| 0x0002 | ML-DSA-65 | 1974 bytes starting `30 82 07 b2 30 0b 06 09 60 86 48 01 65 03 04 03 12 03 82 07 a1 00` |
| 0x0101 | ECDSA P-256 | 91 bytes starting `30 59 30 13 06 07 2a 86 48 ce 3d 02 01 06 08 2a 86 48 ce 3d 03 01 07 03 42 00 04` |
| 0x0102 | ECDSA P-384 | 120 bytes starting `30 76 30 10 06 07 2a 86 48 ce 3d 02 01 06 05 2b 81 04 00 22 03 62 00 04` |
| 0x0103 | RSA | `30 82 LL LL` (length = total − 4), then `30 0d 06 09 2a 86 48 86 f7 0d 01 01 01 05 00`; total 294..2200 bytes |

Any other SPKI is not an operational key. `spki_hash = SHA-256(spki_der)` (plain SHA-256).

# 6. Wire Format

Integers are big-endian, fixed width. `opaque8/16/32` carry a length prefix of that width.
`list<T>` is a `uint16` element count followed by the elements; decoders MUST reject lists of
more than 4096 elements. `fixed32` is 32 bytes. Decoders MUST reject trailing bytes, a bad magic or
version, unknown values of `version`, `type`, `Status.status`, `Binding.binding` and `PublicKey.suite`,
`contested` other than 0 or 1, public keys of the wrong length for their suite, non-canonical
DnsNames, and Approval or DomainAttestation lists that are not strictly ascending by key id.
`OpKeyState.suite` and `allowed_op_suites` are plain `uint16` values (not checked by decoders).
The sorted order of `controllers` and `op_keys` in IdentityState is produced by the log and
committed by the state hash; decoders need not check it.

DnsName: 1 to 253 octets; at least two labels separated by `.`; each label 1–63 octets of
`a-z`, `0-9` and `-`, not starting or ending with `-`; no trailing dot. Host names from TLS or URLs
are compared after ASCII lowercasing and removing one trailing dot.

```
struct { uint16 suite; opaque16 bytes; } PublicKey;     /* length must match the suite */
struct { opaque8 name; } DnsName;   /* lowercase LDH labels, >= 2 labels, no trailing dot;
                                       a non-canonical encoding MUST be rejected */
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
struct { Event event; list<Approval> approvals;          /* strictly ascending key_id */
         list<DomainAttestation> dcv; } SignedEvent;     /* genesis, bind_finalize only */
```

`event_hash = H("event", Event)`. Approvals sign `event_hash` with context `identity-event`.
`identity_id = event_hash(genesis)`; a genesis has `identity = prev = 0^32` and `seq = 0`.
`recovery_commitment = H("recovery-commitment", RecoveryPolicy)`. A DomainAttestation signs
`DnsName domain || fixed32 identity_id || uint64 timestamp` with context
`witness-domain-attestation`; it is not covered by approvals.

```
struct { fixed32 spki_hash; uint16 suite; uint64 not_before; uint64 not_after; } OpKeyState;
struct { uint8 status; /* 0 active, 1 recovery_pending */
         select (status) { case 1: uint64 effective_at; uint8 contested;
            list<fixed32> new_controllers; uint8 new_threshold; fixed32 new_recovery_commitment; }; } Status;
struct { uint8 binding; /* 0 bound, 1 pending, 2 superseded */
         select (binding) { case 1: uint64 effective_at; }; } Binding;
struct {
  fixed32 identity_id; DnsName domain; uint64 seq; fixed32 head; uint64 last_timestamp;
  list<fixed32> controllers /* sorted key ids */; uint8 threshold; fixed32 recovery_commitment;
  fixed32 authority_head; IdentityPolicy policy; list<OpKeyState> op_keys /* sorted */;
  Status status; fixed32 supersedes; Binding binding;
} IdentityState;
struct { opaque8 origin; uint64 size; fixed32 log_root; uint64 state_count;
         fixed32 state_root; uint64 timestamp; } Checkpoint;
struct { fixed32 witness_key_id; uint64 timestamp; opaque16 signature; } Cosignature;
struct { opaque8 name; opaque16 signature; } ExternalCosignature;  /* Section 8.1 */
struct { Checkpoint checkpoint; opaque16 log_signature; list<Cosignature> cosignatures;
         optional list<ExternalCosignature> external; } SignedCheckpoint;
struct { uint32 magic = 0x4B574954 /* "KWIT" */; uint8 version = 0; IdentityState state;
         uint64 state_index; list<fixed32> state_proof; SignedCheckpoint checkpoint; } EvidenceBundle;
```

`external` is a trailing optional field: it is absent when there are no external cosignatures
(the encoding is then unchanged from earlier versions), and when present the list MUST NOT be
empty (`MalformedEvidence` otherwise). Because it is optional, `SignedCheckpoint` MUST remain the
last field of any structure that contains it.

The log signature signs `Checkpoint` with context `log-checkpoint`. A cosignature signs
`Checkpoint || uint64 timestamp` (its own timestamp) with context `witness-cosignature`.
The state tree has one leaf per identity, sorted by `identity_id`; leaf data is
`fixed32 identity_id || uint64 seq || H("identity-state", IdentityState)`; it is hashed per RFC 9162
with `state_count` leaves and root `state_root`.

# 7. State Transitions

Implementations MUST apply exactly these rules; any violation rejects the event.
Common: `version = 0`; `identity` equals the identity; `seq = state.seq + 1`;
`prev = state.head`; `timestamp >= state.last_timestamp`. Before applying, operational
keys with `not_after <= timestamp` are removed. Every approval MUST come from a key entitled
for the event and MUST verify; each role below MUST reach its count.

| Event | Allowed status | Required approvals | Effect |
|---|---|---|---|
| genesis | — | all listed controllers | create; `1 <= threshold <= n <= 16` |
| authorize_key | active | `threshold` controllers | add key if kind allowed by policy, `not_before < not_after`, lifetime ≤ policy, not expired, not back-dated > 300 s, not more than one lifetime in the future, count < max |
| revoke_key | any | `threshold` controllers, or (if pending) new-controller threshold | remove key |
| rotate_controllers | active | old `threshold` AND all new keys | replace set |
| update_policy | active | `threshold` controllers | replace policy |
| update_recovery | active | `threshold` controllers AND recovery threshold of revealed policy (`H(reveal)` = commitment) | new commitment |
| recovery_initiate | active | recovery threshold of revealed policy AND all new controllers | status pending, `effective_at = timestamp + delay` (delay ∈ [3600 s, 30 d]) |
| recovery_contest | pending, not contested | `threshold` current controllers | `contested = 1`, `effective_at += 30 d` |
| recovery_finalize | pending, `timestamp >= effective_at` | new-controller threshold | install pending set and commitment; remove all operational keys; active |
| joint_resolve | any | current `threshold` AND recovery threshold AND all new keys | replace controllers and commitment; active |
| bind_finalize | active, binding pending, `timestamp >= effective_at` | `threshold` controllers | binding = bound |

An operational key's `suite` in `OpKeyState` is its kind (Section 5.3), derived from `spki_der`.
A genesis with `supersedes = 0^32` is bound immediately; otherwise binding is pending with
`effective_at = timestamp + 30 d`. A superseded identity accepts no further events. Events in
`{genesis, rotate_controllers, update_recovery, recovery_*, joint_resolve}` set `authority_head = head`.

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
resolver, for an event whose timestamp is within its clock skew and at most 3600 s old.
Attestations are collected at submission; checkpoint validation verifies them offline and MUST
NOT query DNS, so DNS changes cannot make witnesses diverge.

A witness MUST cosign a checkpoint only if: the log signature verifies; the request extends
exactly the witness's replica; every new entry validates (including its attestations); the
resulting log root, state root and counts equal the checkpoint; `|checkpoint.timestamp − now|`
is within its skew; and the timestamp does not regress. A witness MUST persist its replica
before releasing a cosignature. Two cosigned checkpoints with equal origin and size but
different roots are a transferable proof of witness misbehaviour.

## 8.1 External witnesses (C2SP)

The witnesses above replay every entry, so they can be operated only by parties who run this
protocol. Any witness of the public C2SP ecosystem can add protection against a split view:

- The log signs the checkpoint note text `origin "\n" decimal(size) "\n" base64(log_root) "\n"`
  (decimal without leading zeros; standard base64 with `=` padding, RFC 4648 §4)
  (c2sp.org/tlog-checkpoint, no extension lines) as a c2sp.org/signed-note with an Ed25519 key
  (signature type 0x01, key name = origin) that is distinct from its `log_key`, and obtains
  cosignatures with c2sp.org/tlog-witness `add-checkpoint` (RFC 9162 consistency proofs).
- An external cosignature is a c2sp.org/tlog-cosignature Ed25519 checkpoint cosignature
  (`cosignature/v1`, signature type 0x04) over that note text. In `ExternalCosignature`, `name`
  is the cosigner name and `signature` is exactly the decoded note signature:
  `key_id(4) || timestamp(8, big-endian) || Ed25519 signature(64)`, where
  `key_id = SHA-256(name || 0x0A || 0x04 || public key)[:4]` and the signed message is
  `"cosignature/v1\ntime " decimal(timestamp) "\n"` followed by the note text.
- It states only that the cosigner saw this tree consistent with every earlier tree it saw for
  the origin. It does not validate entries. Because `state_root` is a deterministic function of
  the entries, a log that equivocates on the state root without a split view is detected by any
  monitor (Section 12); KeyWitness witnesses (above) prevent it.
- The log SHOULD publish the note with its signatures at `GET /v0/checkpoint.note` so standard
  C2SP tools can monitor it. ML-DSA-44 cosignatures (type 0x06) are not used by this version and
  are ignored like unknown keys.

# 9. Certificate-Key Mode (HTTPS with ordinary certificates)

## 9.1 Server

The server keeps its X.509 certificate (from any CA, or self-signed) and TLS stack. The
identity authorises the certificate's SPKI as an operational key (authorize_key), with
`not_after` no later than the certificate's. When the certificate is renewed with a new key,
the new key is authorised and the old one revoked.

The server MUST serve the current EvidenceBundle at `https://<domain>/.well-known/keywitness`
(media type `application/octet-stream`, `Cache-Control: no-store`) and SHOULD refresh it well within
the clients' `max_checkpoint_age` (RECOMMENDED every 30 s). The bundle is self-authenticating;
how the client fetches it does not affect security.

## 9.2 Discovery

A client decides that a host uses KeyWitness if any of these holds:
1. the host is in the client's pins or learned pins (sticky, like HSTS);
2. the host is on a preload list shipped with the client;
3. an HTTPS response from the host carried the header `KeyWitness: v=1`;
4. `_keywitness.<host>` has a TXT record starting with `keywitness1 `.

Clients SHOULD prefer 1–3, which leak no lookups. Discovery only decides whether to check; it
never makes a key acceptable. Stripping the signals on a first visit leaves the client with
ordinary Web PKI behaviour (Section 14).

## 9.3 Inputs

For a KeyWitness host the client has: the SNI host name; the leaf certificate (DER) of the TLS
connection; the evidence bytes from 9.1; `now`; whether the client's ordinary Web PKI
validation of this connection succeeded (`webpki_ok`); its trust configuration (Section 11);
and its stored state: learned pins `domain → (identity_id, checkpoint_size)` and, per identity,
the highest `(seq, checkpoint_size)` accepted. Storage is implementation-specific; the test
vectors use this JSON (empty string = nothing stored):

```
{ "seen": { "<hex identity_id>": {"seq": 3, "checkpoint_size": 12, "checkpoint_timestamp": 1900000000} },
  "pins": { "<domain>": {"identity_id": "<hex>", "checkpoint_size": 12} } }
```

## 9.4 Verification algorithm

The client MUST perform these steps in this order and stop at the first failure with the error
code shown (codes are used by the test vectors, Section 13):

1. Parse the leaf certificate as DER: the outer Certificate SEQUENCE MUST span the whole input;
   inside tbsCertificate read an optional `[0]` version, serialNumber, signature, issuer, validity,
   subject and subjectPublicKeyInfo, and take the SPKI TLV byte-exact. Lengths use at most 3
   long-form octets. Both validity times MUST parse: UTCTime `YYMMDDHHMMSSZ` (YY ≥ 50 → 19YY,
   else 20YY) or GeneralizedTime `YYYYMMDDHHMMSSZ`. The rest of the certificate (extensions,
   signatureAlgorithm, signatureValue) is not examined: the handshake proves possession of the
   key, and the CA's signature matters only for `webpki_ok`. Failure: `BadServerKey`.
   Implementations SHOULD apply strict DER (minimal lengths, expected tags, valid dates); the
   test vectors do not depend on how lenient a parser is beyond the rules above.
2. First contact: if `first_contact_requires_webpki` is set and `webpki_ok` is false: the host
   MUST be a valid DnsName (`BadServerName`), and if it has neither a configured nor a learned
   pin: `FirstContactNeedsWebPki`.
3. The host MUST be a valid DnsName: else `BadServerName`. Let `pin` be the learned pin's
   identity if any, else the configured pin. If there is no pin and `bootstrap` is
   `pinned-only`: `UnknownIdentity`.
4. Empty evidence: `NoEvidence`. Decode the EvidenceBundle strictly (Section 6): failure
   `MalformedEvidence` (implementations MAY add an informative sub-reason such as
   `MalformedEvidence.Truncated`; conformance compares only `MalformedEvidence`).
5. Checkpoint: `origin` must equal the configured origin (`Checkpoint.Origin`); the log
   signature must verify (`Checkpoint.LogSignature`); for each cosignature whose
   `witness_key_id` is the KeyId of a configured witness, the signature MUST verify and the
   witness MUST NOT appear twice (`Checkpoint.BadCosignature`); cosignatures from unknown keys
   are ignored; at least `q` distinct valid cosignatures are required (`Checkpoint.Quorum`).
   Then every witness in `required_witnesses` (Section 11) MUST be among the counted
   cosigners (`Checkpoint.RequiredWitness`).
   Each cosignature signs its own `timestamp`, which need not equal the checkpoint's and is
   not otherwise checked; freshness is judged on `checkpoint.timestamp` (step 6).

   5b. External witnesses, only if `external_quorum > 0` (Section 11; otherwise `external` is
   decoded but not examined). Build the note text of Section 8.1 from the checkpoint. Process
   the entries of `external` in order. An entry whose `signature` is shorter than 5 bytes, or
   whose `name` (compared byte for byte) and `key_id` (first 4 bytes of `signature`) do not both
   equal those of a configured external witness, is ignored. For a matching entry: if that
   witness (same name and key_id) already appeared, `Checkpoint.BadExternalCosignature`; the
   `signature` field MUST be exactly 76 bytes (`key_id(4) || timestamp(8) || sig(64)`) and the
   Ed25519 signature MUST verify (`Checkpoint.BadExternalCosignature` otherwise). Only then is
   the time checked: a verified cosignature counts if `timestamp <= now + max_clock_skew` and
   `now − timestamp <= max_external_age` (inclusive); otherwise it is ignored. Fewer than
   `external_quorum` counted: `Checkpoint.ExternalQuorum`. External cosignatures are not
   included in the result's `witnesses` count.
6. Freshness: `checkpoint.timestamp > now + max_clock_skew`: `FutureCheckpoint`;
   `now − checkpoint.timestamp > max_checkpoint_age`: `StaleCheckpoint`.
7. The state's leaf (Section 6) MUST verify against `state_root` with `state_index`,
   `state_count` and `state_proof` (RFC 9162 inclusion): else `StateNotCommitted`.
8. `state.domain` MUST equal the host: `DomainMismatch`. `state.binding` MUST be bound:
   `NotBound`. With a learned pin, `checkpoint.size` below the learned `checkpoint_size`:
   `DomainRollback`.
9. Trust basis: pin equals `state.identity_id` → "learned" (if learned) or "pinned"; a
   different pin → "transfer" if `accept_transfers` is set (the quorum committed a completed,
   delayed, DNS re-validated transfer), else `IdentityMismatch`; no pin → "first-contact".
10. The SPKI MUST be an operational key kind (5.3): `BadServerKey`. `SHA-256(spki)` MUST be in
    `state.op_keys` with the same kind: `UnauthorisedKey`. `now + max_clock_skew < not_before`
    or `now >= not_after`: `KeyNotValidNow`.
11. Rollback: if `state.seq` or `checkpoint.size` is below the stored values for the identity:
    `Rollback`. Otherwise store the new values (they are never lower, so this keeps the maximum)
    and, unless the basis is "pinned", learn `host → (identity_id, checkpoint.size)`.
    (`checkpoint_timestamp` in the stored state is informative; no step reads it.)

On success the result is: `identity` (hex `identity_id`), `witnesses` (the number of distinct
valid cosignatures from configured witnesses counted in step 5) and `trust_basis` (step 9).
The connection is authenticated as the identity; the CA's opinion is not consulted again for
this host. The certificate's own validity period and chain are not used by this
algorithm. A refused first contact MUST NOT learn anything.

## 9.5 Enforcement

A client MUST NOT show or process content from a KeyWitness host whose verification failed,
and SHOULD verify before sending the request (inside the TLS handshake, e.g. a certificate
verification callback). Clients that can only check after the response arrives (some
browser extension APIs) MUST at least block the response and SHOULD say so to users.

# 10. Raw-Public-Key Mode (optional, TLS 1.3)

The client offers `server_certificate_type = RawPublicKey` (RFC 7250) for KeyWitness hosts and
an empty `keywitness_evidence` extension in its ClientHello (prototype codepoint 0xFF4B,
private use; Section 16). The server's `Certificate` message contains one `CertificateEntry`
with the operational SPKI and a `keywitness_evidence` extension carrying the EvidenceBundle;
the server MUST NOT send that extension unless asked. A server MAY serve X.509 to clients that do
not offer raw public keys on the same port. The client runs steps 3–11 of 9.4 with the SPKI from
the handshake, before accepting `CertificateVerify`; if the extension is absent it MAY use the
bundle from `/.well-known/keywitness`. Failure aborts with `bad_certificate`. TLS 1.2 MUST NOT
be used; session resumption and 0-RTT MUST NOT outlive the evidence's validity.

# 11. Trust Configuration

Clients are provisioned with (JSON form used by the prototype and the test vectors):

```
{ "origin": "clm.mt/keywitness/log/0",          // log origin string
  "log_key": "<hex PublicKey encoding>",         // Section 6 PublicKey, hex
  "witnesses": ["<hex PublicKey>", ...],         // W
  "quorum": 3,                                   // q
  "max_checkpoint_age_secs": 120, "max_clock_skew_secs": 60,
  "pins": [{"domain": "example.org", "identity_id": "<hex>"}],
  "bootstrap": "domain-validated" | "pinned-only",
  "accept_transfers": true, "first_contact_requires_webpki": true,
  "required_witnesses": ["<hex PublicKey>", ...],     // subset of W that must always cosign
  "external_witnesses": ["<C2SP verifier key>", ...],  // Section 8.1, type 0x04
  "external_quorum": 0, "max_external_age_secs": 3600 }
```

Defaults when a field is absent: `max_checkpoint_age_secs` 3600, `max_clock_skew_secs` 60,
`required_witnesses` empty, `external_witnesses` empty, `external_quorum` 0 (step 5b skipped), `max_external_age_secs` 3600,
`bootstrap` pinned-only (the conservative default for configurations with explicit pins),
`accept_transfers` and `first_contact_requires_webpki` true. Browsers SHOULD set
`bootstrap` to domain-validated and keep `first_contact_requires_webpki`. A key in `log_key` or
`witnesses` that does not parse makes the whole configuration invalid; so does a
`required_witnesses` entry that is not also in `witnesses` (compared as parsed keys, i.e. by KeyId; repeated entries count once), or an `external_witnesses` entry that is not a verifier key (c2sp.org/signed-note:
`name "+" hex(key_id) "+" base64(0x04 || 32-byte Ed25519 key)` with signature type 0x04 only,
lowercase 8-digit hex, canonical base64 and a matching key_id; the base64 part may itself
contain `+`, so split on the first two `+` only; `name` is 1–255 bytes of UTF-8 with no
whitespace, `+` or control characters). `external_quorum` is an integer 0–255; a value larger
than the number of `external_witnesses` is not an error but can never be met. `pins[].domain` values
are normalised like host names (Section 6).

# 12. Log Interface (HTTP)

So that anyone can monitor a log and sites can register without an account, a log SHOULD
offer, under a base URL:

| Request | Response |
|---|---|
| `GET /v0/checkpoint` | latest SignedCheckpoint with a witness quorum |
| `GET /v0/checkpoint.note` | the same checkpoint as a C2SP signed note (Section 8.1) |
| `GET /v0/entries?from=N` | `list<opaque32 SignedEvent>` from index N (a page; repeat until empty) |
| `GET /v0/evidence/<hex identity_id>` | EvidenceBundle at the latest checkpoint |
| `GET /v0/state/<hex identity_id>` | JSON summary of the identity's current state |
| `GET /v0/history/<hex identity_id>` | `list<opaque32 SignedEvent>` of the identity |
| `POST /v0/submit` | body: SignedEvent; the log collects domain attestations itself |

A monitor verifies the checkpoint against its witness set, replays all entries up to
`checkpoint.size` with Section 7 and the attestation rule of Section 8, compares the resulting
roots, and remembers `(size, log_root)` to detect a rewritten or shrunken log.

# 13. Test Vectors

`test-vectors/v0/vectors.json` in the prototype repository holds 34 verification cases for
Section 9.4, covering every error code. Each input has `host`, `cert` (base64 DER), `evidence`
(base64; both base64 fields are decoded before step 1, and malformed base64 in either is
`MalformedEvidence`), `now`, `webpki_ok`, `trust_json`
(Section 11) and `state` (Section 9.3). A conforming verifier reaches the same `ok`; on success the
same `identity`, `witnesses` and `trust_basis`; on refusal the same error code.

An independent verifier (Python, about 300 lines, `interop/python/` in the repository) was
written from draft -01 and the vectors alone, without access to the reference implementation.
It agreed on all 12 cases of the first vector set (first run) and, after the spec was clarified
from its report, on all 28 cases of the set before Section 8.1 was added (2026-12-10). It was written by an AI agent
working in isolation, not by an outside party; outside implementations remain the goal.

# 14. Security and Privacy Considerations

- Freshness bounds the revocation window to `max_checkpoint_age` (plus any verdict caching).
- `f >= 2q − |W|` colluding witnesses with the log can show different views to different
  clients; detectable by comparing checkpoints (monitors, gossip), not preventable.
- First contact requires a witness quorum's DNS validation at registration AND ordinary Web PKI
  validation of the connection, so a DNS hijacker must also obtain a CT-logged certificate.
  Stripping discovery signals on a first visit downgrades to Web PKI alone; preload lists close this.
- A sustained (30-day) DNS hijack can transfer a domain; the pending transfer is public.
- Controllers held on the web server (for unattended renewal) can be used by whoever controls
  the server; every use is public and recovery keys take the identity back after a delay.
- The certificate's private key lives as long as the certificate; revocation via the identity
  takes effect within the freshness window.
- Privacy: fetching `/.well-known/keywitness` goes to the site itself; the log publishes domain
  names and key rotation timing.

# 15. Deployment: Replacing CA Authority in Phases

| Phase | Server | First contact | Later visits |
|---|---|---|---|
| A. Coexist | CA certificate + agent | CA and witness quorum must agree | identity only |
| B. CA-optional | raw key for KeyWitness clients, certificate for others | witness quorum | identity only |
| C. CA-free | raw key only | witness quorum (or preload) | identity only |

Browsers would ship a witness set instead of a root store, governed like CT log lists.
Cosignatures could reuse the C2SP `tlog-cosignature` ecosystem (future work).

# 16. IANA Considerations (potential)

- TLS ExtensionType `keywitness_evidence` (CertificateEntry, ClientHello; TLS 1.3).
- Well-known URI `keywitness` (RFC 8615).
- HTTP response header field `KeyWitness`.
- Underscored DNS node name `_keywitness` (RFC 8552), TXT.
- Registries: KeyWitness signature suites, operational key kinds, event types.

# 17. References

RFC 8446 (TLS 1.3), RFC 7250 (raw public keys), RFC 9162 (CT v2), RFC 8032 (EdDSA),
FIPS 204 (ML-DSA), RFC 5280 (X.509), RFC 8615, RFC 8552, RFC 2119/8174,
draft-ietf-plants-merkle-tree-certs, C2SP tlog-checkpoint / tlog-cosignature, KERI.
