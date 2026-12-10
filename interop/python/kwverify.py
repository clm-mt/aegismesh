"""Independent verifier for draft-grima-tls-keywitness-01, Section 9.4 (certificate-key mode).

Written from the draft text and vectors.json only. Inferences are marked "INFERRED".
MalformedEvidence failures carry a sub-reason in "detail"; error_code is just "MalformedEvidence" (9.4 step 4).
"""
import base64, calendar, hashlib, json, re, time
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.exceptions import InvalidSignature


class Fail(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


class ConfigError(Exception):
    """5.2 / 11: an unusable trust configuration is a configuration error, not a verdict."""


# ---------- Section 5 ----------
def H(tag, data):
    return hashlib.sha256(b"KeyWitness-v0/" + tag.encode() + b"\x00" + data).digest()


def key_id(suite, pk):
    # 5.2: H("key-id", uint16 suite || public_key_bytes) -- raw key bytes, no opaque16 length.
    return H("key-id", suite.to_bytes(2, "big") + pk)


class Unsupported(Exception):
    pass


def sig_verify(suite, pk, context, msg, sig):
    """5.2 signature check. Returns bool; raises Unsupported for ML-DSA suites."""
    if suite != 0x0001:
        raise Unsupported("suite 0x%04x not supported by this verifier" % suite)
    if len(pk) != 32 or len(sig) != 64:
        return False
    c = context.encode()
    data = b"KeyWitness-v0/sig\x00" + suite.to_bytes(2, "big") + bytes([len(c)]) + c + msg
    try:
        Ed25519PublicKey.from_public_bytes(pk).verify(sig, data)
        return True
    except (InvalidSignature, ValueError):
        return False


SUITE_PK_LEN = {0x0001: 32, 0x0002: 1952, 0x0003: 32 + 1952}


def merkle_leaf(d):
    return hashlib.sha256(b"\x00" + d).digest()


def merkle_node(l, r):
    return hashlib.sha256(b"\x01" + l + r).digest()


def merkle_inclusion_ok(index, size, leaf_hash, path, root):
    # RFC 9162 Section 2.1.3.2
    if index >= size:
        return False
    fn, sn, r = index, size - 1, leaf_hash
    for p in path:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            r = merkle_node(p, r)
            if not fn & 1:
                while not fn & 1 and fn != 0:
                    fn >>= 1
                    sn >>= 1
        else:
            r = merkle_node(r, p)
        fn >>= 1
        sn >>= 1
    return sn == 0 and r == root


# ---------- Section 5.3 operational key kinds ----------
P256 = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d030107034200 04".replace(" ", ""))
P384 = bytes.fromhex("3076301006072a8648ce3d020106052b81040022036200 04".replace(" ", ""))
ED = bytes.fromhex("302a300506032b6570032100")
MLDSA = bytes.fromhex("308207b2300b0609608648016503040312038207a100")
RSA_ALG = bytes.fromhex("300d06092a864886f70d0101010500")


def op_key_kind(spki):
    n = len(spki)
    if n == 44 and spki.startswith(ED):
        return 0x0001
    if n == 1974 and spki.startswith(MLDSA):
        return 0x0002
    if n == 91 and spki.startswith(P256):
        return 0x0101
    if n == 120 and spki.startswith(P384):
        return 0x0102
    if 294 <= n <= 2200 and spki[:2] == b"\x30\x82" and int.from_bytes(spki[2:4], "big") == n - 4 \
            and spki[4:19] == RSA_ALG:
        return 0x0103
    return None


# ---------- Section 6 wire decoding ----------
class Reader:
    def __init__(self, b):
        self.b, self.i = b, 0

    def take(self, n):
        if self.i + n > len(self.b):
            raise Fail("MalformedEvidence.Truncated")
        v = self.b[self.i:self.i + n]
        self.i += n
        return v

    def u(self, w):
        return int.from_bytes(self.take(w), "big")

    def opaque(self, w):
        return self.take(self.u(w))

    def fixed32(self):
        return self.take(32)

    def lst(self, fn):
        n = self.u(2)
        if n > 4096:
            raise Fail("MalformedEvidence.ListTooLong")
        return [fn() for _ in range(n)]


LABEL = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")


def valid_dns_name(s):
    # Section 6 DnsName rules.
    if not isinstance(s, str) or not s or len(s) > 253 or s.endswith("."):
        return False
    labels = s.split(".")
    return len(labels) >= 2 and all(LABEL.match(l) for l in labels)


def read_dns(r):
    raw = r.opaque(1)
    try:
        s = raw.decode("ascii")
    except UnicodeDecodeError:
        raise Fail("MalformedEvidence.BadDnsName")
    if not valid_dns_name(s):
        raise Fail("MalformedEvidence.BadDnsName")
    return s


def enum(v, allowed):
    if v not in allowed:
        raise Fail("MalformedEvidence.BadEnum")
    return v


def decode_bundle(b):
    r = Reader(b)
    if r.u(4) != 0x4B574954:
        raise Fail("MalformedEvidence.BadMagic")  # INFERRED reason name
    if r.u(1) != 0:
        raise Fail("MalformedEvidence.BadVersion")  # INFERRED reason name
    s0 = r.i
    st = {}
    st["identity_id"] = r.fixed32()
    st["domain"] = read_dns(r)
    st["seq"] = r.u(8)
    st["head"] = r.fixed32()
    st["last_timestamp"] = r.u(8)
    st["controllers"] = r.lst(r.fixed32)
    st["threshold"] = r.u(1)
    st["recovery_commitment"] = r.fixed32()
    st["authority_head"] = r.fixed32()
    st["policy"] = (r.u(8), r.u(1), r.lst(lambda: r.u(2)))
    st["op_keys"] = r.lst(lambda: {"spki_hash": r.fixed32(), "suite": r.u(2),
                                   "not_before": r.u(8), "not_after": r.u(8)})
    status = enum(r.u(1), (0, 1))
    if status == 1:
        r.u(8); enum(r.u(1), (0, 1)); r.lst(r.fixed32); r.u(1); r.fixed32()
    st["status"] = status
    st["supersedes"] = r.fixed32()
    st["binding"] = enum(r.u(1), (0, 1, 2))
    if st["binding"] == 1:
        r.u(8)
    state_bytes = r.b[s0:r.i]
    state_index = r.u(8)
    proof = r.lst(r.fixed32)
    c0 = r.i
    cp = {"origin": r.opaque(1), "size": r.u(8), "log_root": r.fixed32(),
          "state_count": r.u(8), "state_root": r.fixed32(), "timestamp": r.u(8)}
    cp_bytes = r.b[c0:r.i]
    log_sig = r.opaque(2)
    cosigs = r.lst(lambda: (r.fixed32(), r.u(8), r.opaque(2)))
    external = []
    if r.i != len(b):  # Section 6: optional trailing list<ExternalCosignature>, non-empty if present
        external = r.lst(lambda: (r.opaque(1), r.opaque(2)))
        if not external:
            raise Fail("MalformedEvidence.EmptyExternal")
    if r.i != len(b):
        raise Fail("MalformedEvidence.TrailingBytes")  # INFERRED reason name
    return dict(state=st, state_bytes=state_bytes, state_index=state_index, proof=proof,
                cp=cp, cp_bytes=cp_bytes, log_sig=log_sig, cosigs=cosigs, external=external)


def parse_pubkey_hex(h):
    b = bytes.fromhex(h)
    if len(b) < 4:
        raise ValueError("short PublicKey")
    suite, n = int.from_bytes(b[:2], "big"), int.from_bytes(b[2:4], "big")
    pk = b[4:]
    if len(pk) != n or SUITE_PK_LEN.get(suite) != n:
        raise ValueError("bad PublicKey")
    return suite, pk


def parse_c2sp_vkey(v):
    """Section 11: name "+" hex(key_id) "+" base64(0x04 || Ed25519 key); split on the first two "+"."""
    name, kid, b = v.split("+", 2)
    raw = base64.b64decode(b, validate=True)
    if base64.b64encode(raw).decode() != b:
        raise ValueError("non-canonical base64")
    if not name or len(raw) != 33 or raw[0] != 0x04 or not re.fullmatch(r"[0-9a-f]{8}", kid):
        raise ValueError("not a cosignature/v1 Ed25519 verifier key")
    n = name.encode()
    if hashlib.sha256(n + b"\n" + raw).digest()[:4] != bytes.fromhex(kid):
        raise ValueError("key_id mismatch")
    return n, bytes.fromhex(kid), raw[1:]


# ---------- Step 1: minimal DER walk ----------
def der_tlv(b, i):
    """Return (tag, content_start, end). Strict DER definite lengths."""
    if i + 2 > len(b):
        raise ValueError
    tag = b[i]
    if tag & 0x1F == 0x1F:
        raise ValueError("high tag")
    l = b[i + 1]
    j = i + 2
    if l & 0x80:
        n = l & 0x7F
        if n == 0 or n > 3 or j + n > len(b):  # 9.4 step 1: at most 3 long-form octets
            raise ValueError
        l = int.from_bytes(b[j:j + n], "big")
        if l < 0x80 or b[j] == 0:
            raise ValueError("non-minimal length")
        j += n
    if j + l > len(b):
        raise ValueError
    return tag, j, j + l


def parse_time(tag, s):
    s = s.decode("ascii")
    if tag == 0x17 and re.fullmatch(r"\d{12}Z", s):
        yy = int(s[:2]); s = ("19" if yy >= 50 else "20") + s
    elif not (tag == 0x18 and re.fullmatch(r"\d{14}Z", s)):
        raise ValueError("time")
    calendar.timegm(time.strptime(s, "%Y%m%d%H%M%SZ"))


def cert_spki(der):
    try:
        t, cs, ce = der_tlv(der, 0)
        if t != 0x30 or ce != len(der):
            raise ValueError
        t, ts, te = der_tlv(der, cs)                      # tbsCertificate
        if t != 0x30:
            raise ValueError
        i = ts
        t, s, e = der_tlv(der, i)
        if t == 0xA0:                                    # [0] version
            i = e
            t, s, e = der_tlv(der, i)
        if t != 0x02: raise ValueError                   # serialNumber
        i = e
        for want in (0x30, 0x30):                        # signature, issuer
            t, s, e = der_tlv(der, i)
            if t != want: raise ValueError
            i = e
        t, vs, ve = der_tlv(der, i)                      # validity
        if t != 0x30: raise ValueError
        j = vs
        for _ in range(2):
            t, s, e = der_tlv(der, j)
            parse_time(t, der[s:e])
            j = e
        if j != ve: raise ValueError
        i = ve
        t, s, e = der_tlv(der, i)                        # subject
        if t != 0x30: raise ValueError
        i = e
        t, s, e = der_tlv(der, i)                        # subjectPublicKeyInfo
        if t != 0x30 or e > te: raise ValueError
        return der[i:e]
    except (ValueError, IndexError, UnicodeDecodeError, OverflowError):
        raise Fail("BadServerKey")


# ---------- Section 9.4 ----------
def verify(inp, store=None):
    """inp: vector input dict. store: optional mutable client state (9.3 JSON form, parsed).
    Raises ConfigError for an unusable trust configuration."""
    try:
        return _verify(inp, store)
    except Fail as f:
        if f.code.startswith("MalformedEvidence."):
            return {"ok": False, "error_code": "MalformedEvidence", "detail": f.code}
        return {"ok": False, "error_code": f.code}


def load_state(s):
    # 9.3: {"seen": {id: {seq, checkpoint_size, checkpoint_timestamp}}, "pins": {domain: {...}}}
    if isinstance(s, dict):
        return s
    d = json.loads(s) if s else {}
    return {"seen": d.get("seen", {}), "pins": d.get("pins", {})}


def norm_host(h):
    # Section 6: ASCII lowercase, remove one trailing dot.
    h = h.lower() if h.isascii() else h
    return h[:-1] if h.endswith(".") else h


def load_trust(tj):
    t = json.loads(tj) if isinstance(tj, str) else tj
    try:
        log_key = parse_pubkey_hex(t["log_key"])
        wit = {}
        for h in t["witnesses"]:
            s, pk = parse_pubkey_hex(h)
            wit[key_id(s, pk)] = (s, pk)
        req = set()
        for h in t.get("required_witnesses", []):
            s, pk = parse_pubkey_hex(h)
            req.add(key_id(s, pk))
        ext = [parse_c2sp_vkey(v) for v in t.get("external_witnesses", [])]
    except (KeyError, ValueError, TypeError, AttributeError) as e:
        raise ConfigError("unparsable key in trust configuration: %s" % e)
    for s, _ in [log_key, *wit.values()]:
        if s != 0x0001:
            raise ConfigError("suite 0x%04x not supported by this verifier" % s)
    if not req <= wit.keys():  # Section 11: required_witnesses must be a subset of witnesses
        raise ConfigError("required witness not in witnesses")
    return {
        "origin": t["origin"].encode(), "log_key": log_key, "wit": wit, "req": req, "quorum": t["quorum"],
        "max_age": t.get("max_checkpoint_age_secs", 3600), "skew": t.get("max_clock_skew_secs", 60),
        "bootstrap": t.get("bootstrap", "pinned-only"),
        "accept_transfers": t.get("accept_transfers", True),
        "fc_webpki": t.get("first_contact_requires_webpki", True),
        # INFERRED: configured pin domains are normalised like host names.
        "ext": ext, "ext_quorum": t.get("external_quorum", 0),
        "max_ext_age": t.get("max_external_age_secs", 3600),
        "pins": {norm_host(p["domain"]): bytes.fromhex(p["identity_id"]) for p in t.get("pins", [])},
    }


def b64(x):
    try:
        return base64.b64decode(x, validate=True)
    except Exception:
        raise Fail("MalformedEvidence.Base64")  # Section 13: bad base64 in cert or evidence


def check_external(trust, cp, external, now):
    """9.4 step 5b with the Section 8.1 note text and cosignature/v1 message."""
    note = b"%s\n%d\n%s\n" % (cp["origin"], cp["size"], base64.b64encode(cp["log_root"]))
    seen, counted = set(), 0
    for name, sig in external:
        w = next((w for w in trust["ext"] if w[0] == name and w[1] == sig[:4]), None)
        if w is None:
            continue  # other keys (and ML-DSA type 0x06) are ignored
        # 9.4 step 5b says "72 bytes", but 8.1 layout 4+8+64 (and the vectors) give 76.
        if w in seen or len(sig) != 76:
            raise Fail("Checkpoint.BadExternalCosignature")
        seen.add(w)
        ts = int.from_bytes(sig[4:12], "big")
        try:
            Ed25519PublicKey.from_public_bytes(w[2]).verify(
                sig[12:], b"cosignature/v1\ntime %d\n" % ts + note)
        except InvalidSignature:
            raise Fail("Checkpoint.BadExternalCosignature")
        if ts <= now + trust["skew"] and now - ts <= trust["max_ext_age"]:
            counted += 1
    if counted < trust["ext_quorum"]:
        raise Fail("Checkpoint.ExternalQuorum")


def _verify(inp, store):
    trust = load_trust(inp["trust_json"])
    store = store if store is not None else load_state(inp.get("state", ""))
    host, now = norm_host(inp["host"]), int(inp["now"])
    skew, pins = trust["skew"], trust["pins"]
    # INFERRED: base64 of both inputs is decoded before step 1 (spec does not place it).
    cert, ev = b64(inp["cert"]), b64(inp["evidence"])

    # 1
    spki = cert_spki(cert)
    # 2
    learned = store["pins"].get(host)
    if trust["fc_webpki"] and not inp["webpki_ok"]:
        if not valid_dns_name(host):
            raise Fail("BadServerName")
        if host not in pins and learned is None:
            raise Fail("FirstContactNeedsWebPki")
    # 3
    if not valid_dns_name(host):
        raise Fail("BadServerName")
    pin = bytes.fromhex(learned["identity_id"]) if learned else pins.get(host)
    if pin is None and trust["bootstrap"] == "pinned-only":
        raise Fail("UnknownIdentity")
    # 4
    if not ev:
        raise Fail("NoEvidence")
    b = decode_bundle(ev)
    st, cp = b["state"], b["cp"]
    # 5
    if cp["origin"] != trust["origin"]:
        raise Fail("Checkpoint.Origin")
    ls, lk = trust["log_key"]
    if not sig_verify(ls, lk, "log-checkpoint", b["cp_bytes"], b["log_sig"]):
        raise Fail("Checkpoint.LogSignature")
    wit, good = trust["wit"], set()
    for kid, ts, sig in b["cosigs"]:
        if kid not in wit:
            continue
        if kid in good:
            raise Fail("Checkpoint.BadCosignature")
        s, pk = wit[kid]
        if not sig_verify(s, pk, "witness-cosignature", b["cp_bytes"] + ts.to_bytes(8, "big"), sig):
            raise Fail("Checkpoint.BadCosignature")
        good.add(kid)
    if len(good) < trust["quorum"]:
        raise Fail("Checkpoint.Quorum")
    if not trust["req"] <= good:
        raise Fail("Checkpoint.RequiredWitness")
    # 5b
    if trust["ext_quorum"] > 0:
        check_external(trust, cp, b["external"], now)
    # 6
    if cp["timestamp"] > now + skew:
        raise Fail("FutureCheckpoint")
    if now - cp["timestamp"] > trust["max_age"]:
        raise Fail("StaleCheckpoint")
    # 7
    leaf = st["identity_id"] + st["seq"].to_bytes(8, "big") + H("identity-state", b["state_bytes"])
    if not merkle_inclusion_ok(b["state_index"], cp["state_count"], merkle_leaf(leaf),
                               b["proof"], cp["state_root"]):
        raise Fail("StateNotCommitted")
    # 8
    if st["domain"] != host:
        raise Fail("DomainMismatch")
    if st["binding"] != 0:
        raise Fail("NotBound")
    if learned and cp["size"] < learned["checkpoint_size"]:
        raise Fail("DomainRollback")
    # 9
    iid = st["identity_id"]
    if pin == iid:
        basis = "learned" if learned else "pinned"
    elif pin is not None:
        if not trust["accept_transfers"]:
            raise Fail("IdentityMismatch")
        basis = "transfer"
    else:
        basis = "first-contact"
    # 10
    kind = op_key_kind(spki)
    if kind is None:
        raise Fail("BadServerKey")
    h = hashlib.sha256(spki).digest()
    k = next((k for k in st["op_keys"] if k["spki_hash"] == h and k["suite"] == kind), None)
    if k is None:
        raise Fail("UnauthorisedKey")
    if now + skew < k["not_before"] or now >= k["not_after"]:
        raise Fail("KeyNotValidNow")
    # 11
    seen = store["seen"].get(iid.hex())
    if seen and (st["seq"] < seen["seq"] or cp["size"] < seen["checkpoint_size"]):
        raise Fail("Rollback")
    store["seen"][iid.hex()] = {"seq": st["seq"], "checkpoint_size": cp["size"],
                                "checkpoint_timestamp": cp["timestamp"]}
    if basis != "pinned":
        store["pins"][host] = {"identity_id": iid.hex(), "checkpoint_size": cp["size"]}
    return {"ok": True, "identity": iid.hex(), "witnesses": len(good), "trust_basis": basis}
