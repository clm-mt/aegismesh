# KeyWitness: Prior-Art Survey for Non-CA Server Authentication in Browsers

| | |
|---|---|
| Project | KeyWitness (CLM Labs, experimental) |
| Document | Prior-art survey and analysis |
| Status | Research draft v0.1 |
| Date | 2026-12-09 |
| Scope | Server authentication for browser-to-web TLS: the X.509 / Web PKI CA model and alternatives to it |

**How to read this document.** Bracketed numbers such as [14] refer to the reference list at the end. Paragraphs marked *Analysis:* are our own reasoning and not claims made by a source. Where we could not verify a fact against a primary or reputable secondary source, the text says **(unverified)**. Library and draft status was checked on 2026-12-09. IETF drafts and library APIs change quickly, so re-check them before relying on them.

---

## 0. Executive summary

1. **Every building block of the KeyWitness concept already exists somewhere.** These are self-certifying identifiers with pre-rotation (KERI [85]), witness-cosigned append-only logs (C2SP tlog-witness/cosignature [58][59], CoSi [90]), a signing key that authorises the TLS key and is presented in the handshake (TACK [74], libp2p TLS [116], Delegated Credentials [3]), raw-public-key TLS (RFC 7250 [14]), transparency for domain-key bindings (CT [32], AKI/ARPKI [67][68], Sovereign Keys [70]), and hybrid PQ signatures (RFC 10073 [99]). Any novelty lies in combining them for browser server authentication, and in the specific failure-handling and governance choices.
2. **The industry has already chosen a PQ Web PKI path: Merkle Tree Certificates (MTC).** The IETF PLANTS WG adopted MTCs (draft-ietf-plants-merkle-tree-certs-09, 2026-12-02 [40]). Chrome and Cloudflare served MTCs to 50% of Chrome Beta 146 users; landmark MTCs were about 9% faster at the median [44][45]. Chrome plans a Quantum-resistant Root Store that accepts only MTCs, with Phase 3 targeted for Q3 2027 [43]. Chromium HEAD already contains MTC verification code with a mirroring-cosigner policy [50][51]. KeyWitness competes with this or must build on it.
3. **RFC 7250 raw public keys are well supported in server and client libraries but absent from every browser.** rustls added RPK in **0.23.16** [15]. OpenSSL added it in **3.2** [22]. GnuTLS added it in **3.6.6** [25]. BoringSSL HEAD exposes `SSL_CREDENTIAL_new_raw_public_key` [24]. NSS has no `server_certificate_type` extension [26]. Chromium's client socket only consumes X.509 chains [49]. We found no browser that accepts RFC 7250 server keys.
4. **ML-DSA in TLS is close to done.** draft-ietf-tls-mldsa-06 is in the RFC Editor queue with codepoints 0x0904/0x0905/0x0906 [98]. rustls 0.23.44 enabled ML-DSA by default in its aws-lc-rs provider, and rustls 0.23.48 prefers X25519MLKEM768 by default [21]. Composite ML-DSA for X.509 is RFC 10073 (Nov 2026) [99]. TLS codepoints for composite signatures (e.g. `mldsa65_ed25519_sha512`) are still TBD in draft-ietf-tls-composite-mldsa-00 [100].
5. **Browser objections are predictable and documented.** Past proposals ran into extra DNS or network lookups that middleboxes break [31], fail-open designs that an attacker can downgrade [31], footguns that let a site brick itself (HPKP, removed in Chrome 72 [76][77]), and missing CT-style accountability [31]. A design that adds no round trip, staples everything, fails closed only on opt-in, and logs every identity event addresses most of these. It still faces the governance question of who runs the witnesses and who decides which ones browsers trust.

---

## 1. Problem framing

Today a browser authenticates `example.com` as follows. The server sends an X.509 chain in the TLS 1.3 `Certificate` message and proves possession with `CertificateVerify` [1]. The browser builds a path to a root in its root store, checks name, validity, revocation, and CT SCTs [34], and accepts. Its trust rests on roughly any one of the CAs in the root store, each of which can issue for any name. CT turns this into "any CA can issue, but everyone can see it" [32].

KeyWitness is exploring a different model. A domain has a **persistent self-certifying identity**, with keys under 2-of-3 controller multisig and pre-rotation. Identity events are recorded in a **witness-cosigned transparency log** (3-of-4). Short-lived **operational TLS raw public keys** are authorised by the identity and **stapled** into the handshake. Identity signatures are **hybrid Ed25519 + ML-DSA**. The survey below asks what already exists for each of these parts.

---

## 2. Survey

### 2.1 TLS 1.3 authentication machinery (RFC 8446, RFC 9261, RFC 9345)

**What.** TLS 1.3 server authentication consists of `Certificate` (a list of `CertificateEntry`, each carrying `cert_data` plus a per-entry `extensions` block) followed by `CertificateVerify`, a signature over the transcript hash [1]. RFC 8446 defines `status_request` (OCSP) and `signed_certificate_timestamp` as CertificateEntry extensions, so stapling arbitrary per-certificate evidence is a built-in protocol pattern [1]. **Exported Authenticators** (RFC 9261) let an endpoint send additional `Certificate`/`CertificateVerify`/`Finished` messages after the handshake, bound to the connection's exporter secret [2]. **Delegated Credentials** (RFC 9345) let a certificate holder sign a short-lived credential (maximum validity 7 days [3]) containing a new public key. The TLS endpoint then signs `CertificateVerify` with that delegated key [3]. Firefox enabled DCs by default around Firefox 89 [4] (Chrome status **unverified**).

**What it solves.** These are the transport-level hooks: proof of possession, transcript binding, a slot for stapled evidence, and (via DCs) the pattern of a long-term key authorising a short-lived handshake key.

**Trust assumptions.** TLS itself is agnostic. Whatever validates the `Certificate` payload defines the trust model.

**Adoption.** TLS 1.3 is universal in browsers. DCs are deployed by some CDNs but remain X.509-anchored.

**Reuse / avoid.** *Analysis:* Reuse `CertificateVerify` unchanged and carry KeyWitness evidence as a CertificateEntry extension. The DC structure is the closest standardised analogue to "identity authorises operational key", and its 7-day cap and `dc_cert_verify_algorithm` binding [3] are good precedents to copy. Exported authenticators add a post-handshake step and should be avoided for first-paint authentication.

### 2.2 X.509 Web PKI, CA/B Forum, ACME, short-lived certificates, CA compromises

**What.** The Web PKI is a set of root programs (e.g. the Chrome Root Program [109]) plus the CA/Browser Forum Baseline Requirements. ACME (RFC 8555) automates domain validation and issuance [5].

**Trend to short lifetimes.** CA/B Forum Ballot SC-081v3 passed in April 2025, with issuers voting 25 yes, 0 no, 5 abstain and all four consumers (Apple, Google, Microsoft, Mozilla) voting yes. It reduces maximum validity from 398 to 47 days and SAN validation-data reuse from 398 to 10 days between March 2026 and March 2029 [6]. Secondary sources give the intermediate steps as 200 days (15 Mar 2026), 100 days (15 Mar 2027), and 47 days (15 Mar 2029) [7][127]. Let's Encrypt made 160-hour ("6-day") certificates generally available as an opt-in `shortlived` profile in January 2026 [8], and turned off OCSP on 6 August 2025 [9].

**CA compromise history.** In March 2011 a Comodo registration authority was compromised and certificates were issued for major domains [12]. In 2011 DigiNotar was fully compromised and a fraudulent `*.google.com` certificate was used for MITM in Iran [10][11]. In 2017 Chrome announced a staged distrust of Symantec's PKI after repeated misissuance [13].

**What it solves.** Scalable, automated binding of DNS names to keys with near-universal client support.

**Trust assumptions.** Any trusted CA can issue for any name. Domain validation trusts DNS, routing, and the CA's vantage points. Revocation is weak in practice, which is why the industry is moving to short lifetimes instead.

**Adoption.** Ubiquitous, and the baseline any alternative must interoperate with.

**Reuse / avoid.** *Analysis:* ACME's domain-validation step is the most practical **bootstrap** for a new identity. The proposed `dns-persist-01` challenge (draft-ietf-acme-dns-persist, WG-adopted, -02 September 2026; Let's Encrypt announced implementation [119][120]) shows the ecosystem accepting a *persistent* DNS-published authorisation. That is conceptually close to "DNS points to a persistent identity". The short-lifetime trend also undermines the argument that we need a new system merely to get short-lived keys.

### 2.3 RFC 7250 raw public keys and current library support

**What.** RFC 7250 (Standards Track, June 2014) adds `client_certificate_type` and `server_certificate_type` extensions. When `RawPublicKey` is negotiated, `cert_data` carries only a DER `SubjectPublicKeyInfo` [14]. Binding that key to an identity is left entirely to an out-of-band mechanism.

**Library support (verified 2026-12-09):**

| Library | RPK support | API facts |
|---|---|---|
| **rustls** | Added in **0.23.16** ("Add support for RFC 7250 raw public keys", PR #2062) [15]. We confirmed by diffing the published crates: none of the symbols below exist in 0.23.15 and all exist in 0.23.16. Current release is 0.23.48 (3 Dec) [21]. TLS 1.3 only ("RFC7250 raw public keys for TLS1.3", `src/manual/features.rs`). | **Client verifying server:** implement `rustls::client::danger::ServerCertVerifier` and return `true` from `fn requires_raw_public_keys(&self) -> bool` (default `false`) [16]. `verify_server_cert` receives the SPKI as `end_entity`. In `verify_tls13_signature`, call `rustls::crypto::verify_tls13_signature_with_raw_key(msg: &[u8], spki: &SubjectPublicKeyInfoDer<'_>, dss: &DigitallySignedStruct, supported_schemes: &WebPkiSupportedAlgorithms) -> Result<HandshakeSignatureValid, Error>` [18]. **Server:** `rustls::server::AlwaysResolvesServerRawPublicKeys::new(Arc<CertifiedKey>)` [17], which implements `ResolvesServerCert::only_raw_public_keys() -> true`. Client-auth mirror types are `AlwaysResolvesClientRawPublicKeys` and `ClientCertVerifier::requires_raw_public_keys`. `ClientHello::server_cert_types()` is exposed, so a server using the `Acceptor` API can choose an RPK or X.509 config per client [19]. |
| **OpenSSL** | Added in **3.2** [22]. A 3.5.8 note fixed an RPK server sigalg-selection bug [23]. | `SSL_set1_server_cert_type` / `SSL_set1_client_cert_type` (and `SSL_CTX_` variants), `SSL_add_expected_rpk` (pins via DANE-style matching), `SSL_get0_peer_rpk` [22]. |
| **BoringSSL** | Present at HEAD [24]. We did not determine when it landed (BoringSSL is consumed by commit, not by numbered release). | `SSL_CREDENTIAL_new_raw_public_key(const EVP_PKEY*)`, `SSL_CREDENTIAL_new_raw_public_key_custom`, `SSL_CTX_set1_accepted_peer_cert_types`, `TLSEXT_cert_type_rpk = 0x02`, `SSL_get0_peer_rpk`. Verification requires `SSL_CTX_set_custom_verify`. Without it, RPKs "will be rejected by default" [24]. |
| **GnuTLS** | Since **3.6.6** [25]. | `gnutls_certificate_set_rawpk_key_mem/file`, `gnutls_pcert_import_rawpk_raw` [25]. |
| **NSS** | **None found.** `sslt.h` enumerates no `client_certificate_type` (19) or `server_certificate_type` (20) extension [26]. | n/a |

**rustls details that matter for KeyWitness** (from reading the 0.23.48 source, *Analysis*, not tested):
- When `requires_raw_public_keys()` is true, the client advertises `server_certificate_type = [RawPublicKey]` **only**, so one rustls ClientHello cannot offer "RPK, else X.509". Falling back requires a second connection or a fork.
- The server negotiation matrix in `server/hs.rs` aborts with `HandshakeFailure` if an RPK-only resolver meets a client that did not offer RPK.
- `CertifiedKey` has an opaque `ocsp: Option<Vec<u8>>` [20]. The server sends it as a CertificateEntry `status_request` extension, also for RPK. The client always requests OCSP and passes the bytes to `verify_server_cert(.., ocsp_response, ..)`. This is a fork-free prototype channel for a stapled KeyWitness proof. It abuses OCSP semantics, so it is acceptable only for experiments, and a standard would need its own extension codepoint.
- rustls has no public API for arbitrary CertificateEntry or EncryptedExtensions extensions.

**Other RPK users.** pkarr builds rustls server configs with `AlwaysResolvesServerRawPublicKeys` for self-certifying keys [118]. libp2p uses a different trick: a self-signed X.509 certificate carrying an extension (OID 1.3.6.1.4.1.53594.1.1) in which the long-term host key signs `"libp2p-tls-handshake:" ‖ certificate-SPKI` [116]. Structurally this is "persistent identity authorises an ephemeral TLS key, stapled in the handshake".

**Browser support.** We found **no** browser that accepts RFC 7250 server keys. Chromium's `SSLClientSocketImpl::VerifyCert` builds an `X509Certificate` from `SSL_get0_peer_certificates` and treats parse failure as `ERR_SSL_SERVER_CERT_BAD_FORMAT` [49]. NSS lacks the extensions [26]. Apple's public APIs are SecTrust-based (X.509) [113][114], and we found no RPK API (**unverified** for private Network.framework internals). The closest browser feature is WebTransport `serverCertificateHashes`, which accepts a hash-pinned **X.509** certificate with total validity of at most two weeks [117]. It shows browsers will accept a non-CA authentication path when an application opts in explicitly.

**Reuse / avoid.** *Analysis:* RPK is the right wire format for the operational key: it is small and carries no misleading X.509 semantics. Because of the all-or-nothing negotiation in rustls, the client must decide before the ClientHello whether a site is KeyWitness-enabled, for example from HSTS-like preload, a DNS HTTPS/SVCB parameter, or a cached identity.

### 2.4 DANE / DNSSEC (RFC 6698, RFC 7671, RFC 9102)

**What.** DANE publishes TLSA records (certificate or SPKI hashes) in DNSSEC-signed zones [27]. RFC 7671 updates operational guidance [28]. RFC 9102 (Experimental, **Independent Submission**, August 2021) defines a TLS extension that staples the full DNSSEC chain for the TLSA record, so the client needs no DNS lookups [29]. It began as a TLS WG draft (draft-ietf-tls-dnssec-chain-extension) that the WG did not publish; it appeared via the Independent stream instead. The RFC itself records WG concerns that its pinning technique "would complicate deployability" [29].

**Chrome history.** In 2011 Chrome experimentally accepted self-signed certificates carrying an embedded DNSSEC chain [30]. The post now notes it "has been removed from Chrome due to lack of use" [30]. In "Why not DANE in browsers" (2015) Adam Langley argues [31]:
- Mandatory DANE lookups are "nearly implausible". Chrome measured roughly 4–5% of users who could not resolve an existing TXT record.
- If lookups can fail open, an attacker simply blocks them.
- Each extra lookup, all the way up the DNSKEY chain, adds latency and timeout risk.
- DNSSEC is "littered with 1024-bit RSA".
- DANE-issued keys bypass CT.
- The earlier stapled implementation was removed because it was parsing code outside the sandbox, was unused, and conflicted with the 1024-bit and CT plans.

**What it solves.** Authenticated name-to-key binding without a CA, where the registry, registrar, and zone operator are the trust roots.

**Trust assumptions.** DNSSEC root, TLD operators, registrars, and DNS hosting. These parties are a de facto CA hierarchy that cannot be distrusted or logged.

**Adoption.** Significant use for SMTP between MTAs. Zero browsers support it.

**Reuse / avoid.** *Analysis:* Keep RFC 9102's **stapling** idea, which avoids client-side lookups. Avoid relying on DNSSEC as the only root, because of its coverage, key sizes, and lack of transparency. DNS should **point to** an identity (bootstrap and discovery), not **be** the identity.

### 2.5 Certificate Transparency (RFC 6962, RFC 9162, static-ct-api)

**What.** CT logs are append-only Merkle trees of certificates. Logs return Signed Certificate Timestamps (SCTs), which are promises to include a certificate within the Maximum Merge Delay [32]. RFC 9162 (CT v2, Experimental, Dec 2021) is the successor format but is little deployed [33].

**Policies.** Chrome requires embedded SCTs from 2 distinct logs for certificates of at most 180 days and 3 for longer ones, from at least two distinct operators [34]. Since 1 April 2025 Chrome also admits logs implementing C2SP **static-ct-api** (tiled logs, at most 1-minute MMD) [35][38]. Apple's policy requires 2 or 3 SCTs depending on lifetime, at least one from an RFC 6962 log [36]. Firefox has enforced CT on desktop since version 135 (Feb 2025) [37]. Sunlight is a tiled CT log implementation [39].

**What it solves.** Detection of misissuance, not prevention. A browser accepts a certificate with valid SCTs even if it was misissued, and monitors catch it later.

**Trust assumptions.** Logs may lie, which is mitigated by multiple operators. SCTs are promises rather than inclusion proofs. Split views are possible unless clients gossip or rely on witnesses (§2.8). Domain owners must monitor.

**Adoption.** Successful because it **required nothing from servers** beyond what CAs embed, was enforced by browsers unilaterally, and added no round trips.

**Reuse / avoid.** *Analysis:* CT's deployment recipe is the model to copy: stapled evidence, browser-enforced policy, multiple independent operators. Its weaknesses to fix are promises rather than proofs, weak split-view defence, and the burden of per-domain monitoring.

### 2.6 Merkle Tree Certificates, PLANTS, Trust Anchor IDs / Trust Expressions

**What.** MTCs began as draft-davidben-tls-merkle-tree-certs (first version 2023, exact date **unverified**). It was replaced by the WG document **draft-ietf-plants-merkle-tree-certs-09** (2 Dec 2026; authors Benjamin, O'Brien, Westerbaan, Valenta, Valsorda) in the **PLANTS** ("PKI, Logs, And Tree Signatures") WG [40][42]. The CA "certifies information by logging it" and then gets the log **cosigned** by external cosigners. Log entries hold hashes of public keys, so entries do not grow with PQ key sizes [40]. There are two forms:
- **Standalone certificates** carry cosignatures and need no predistributed state.
- **Landmark-relative certificates** carry only an inclusion proof to a periodically predistributed landmark subtree. They are "usable with up-to-date relying parties" [40].

PLANTS also has a deployment use-cases draft and a landmark-distribution draft [41].

**Status as of December 2026.**
- Chrome's Feb 2026 plan [43] has three phases. Phase 1 is a Cloudflare feasibility study, with each MTC connection backed by an X.509 fallback. Phase 2 (Q1 2027) invites CT log operators to bootstrap public MTCs. Phase 3 (Q3 2027) launches a **Chrome Quantum-resistant Root Store** that accepts only MTCs, with opt-in downgrade protection. Chrome has "no immediate plan" to add PQ X.509 certificates to the Chrome Root Store [43].
- Cloudflare served billions of MTCs to 50% of Chrome Beta 146 users. Landmark MTCs were 9% faster at the median, mostly from eliding intermediates. The common-case proof is under 1 kB. The experiment wound down in August 2026, and Cloudflare targets early 2027 for its MTC CA to join Chrome's new store [44]. IETF 125 slides report 105 ms vs 116 ms median and 0.5–1.5% landmark staleness [45].
- Chrome's draft policy requires at least two cosignatures: the CA's, and one from a Chrome-recognised **mirroring cosigner** run by a distinct organisation [44].
- Chromium HEAD contains `net/cert/mtc_config.proto` (`MtcConfig { SignerSet signer_set; bool disable_mtc_mirroring_requirements; }`) and MTC cosigner-policy hooks in `cert_verify_proc_builtin.cc`, including `kCqrpMaxMtcLogNumber` and `IsMtcCosignerPolicySatisfied` [50][51].

**Trust Anchor IDs.** draft-ietf-tls-trust-anchor-ids-08 (2 Dec 2026, Standards Track, TLS WG) lets the client advertise compactly which trust anchors it holds, so the server can choose a matching credential [46]. It superseded Trust Expressions (draft-davidben-tls-trust-expr, last revision -04, expired) [47]. Chrome posted an Intent to Prototype in May 2025 [48], and Chromium HEAD sends `SSL_set1_requested_trust_anchors` and logs received IDs [49]. BoringSSL implements `SSL_CREDENTIAL_set1_trust_anchor_id` [24].

**Trust assumptions.** The CA is still the authority, and the relying party trusts a configured set of cosigners. Transparency is inherent because there is no certificate without a log entry. Landmark freshness depends on a browser update channel.

**Reuse / avoid.** *Analysis:* MTC is the most important prior art and the incumbent future. It already provides "issuance requires public logging + external cosigners + small PQ-friendly proofs + negotiation via TAI". **Reuse:** the C2SP cosignature and subtree formats, TAI-based negotiation (an KeyWitness identity log could be a trust anchor ID), and the standalone/landmark duality. **Differentiate on:** MTC binds a key to a name **per issuance by a CA**. KeyWitness binds a name to a **persistent identity controlled by the domain**, with CA-independent rotation and recovery.

### 2.7 Key Transparency (CONIKS, Google KT, WhatsApp, Apple, IETF KEYTRANS)

**What.** KT systems publish a verifiable map from user identifiers to public keys so that clients can detect a server presenting different keys to different users.
- CONIKS (USENIX Security 2015) introduced privacy-preserving, VRF-indexed directories with client self-monitoring [52].
- Google's Key Transparency repository was archived in October 2024 [53].
- WhatsApp deployed the Auditable Key Directory in 2023 [54], with Cloudflare acting as an auditor.
- Apple's iMessage Contact Key Verification (2023) uses a KT map with Signed Mutation Timestamps [55].
- The IETF **KEYTRANS** WG has draft-ietf-keytrans-architecture-13 (with the IESG / RFC Editor) and draft-ietf-keytrans-protocol-06 (Nov 2026) [56].

**What it solves.** Accountability for a **service-run directory**: detecting equivocation and giving owners the ability to monitor their own key history.

**Trust assumptions.** The directory operator is untrusted for integrity, but the system depends on auditors or witnesses and on owners monitoring.

**Reuse / avoid.** *Analysis:* KT's main idea is that owners monitor their own entries and every client checks consistency, which matches KeyWitness. KEYTRANS's privacy-preserving lookups (VRF labels) matter less for public domain names, which are not secret. Its **monitoring** model and "contact-key-verification" UX lessons are relevant.

### 2.8 Transparency logs and witnesses (C2SP, Armored Witness, Rekor, Go sumdb, gossip)

**What.**
- C2SP specs define `tlog-checkpoint`, `tlog-cosignature`, `tlog-witness`, `tlog-tiles`, `signed-note`, `tlog-mirror`, and `mtc-tlog` [57]–[60].
- A **witness** accepts `POST add-checkpoint` with a consistency proof from the last size it cosigned. It rejects mismatches (409) and invalid proofs (422) and must persist the new checkpoint atomically before cosigning [59].
- Cosignatures assert that the tree is consistent with everything the cosigner has seen and is the largest such tree, and they never regress. The spec says "ML-DSA-44 SHOULD be used for new deployments". Ed25519 is supported for checkpoint cosignatures only [58].
- Armored Witness is open hardware (USB Armory Mk II based) and firmware meant to bootstrap a cross-ecosystem witness network [61][62]. A transparency.dev post reports 15 devices with custodians [62]; the date of that count is **unverified**.
- Sigstore **Rekor v2** moved to a tile-backed log [63].
- The Go checksum database (sum.golang.org) is an earlier deployed example of a transparent log with client-side proof checking [64].
- Split-view defences were studied as gossip protocols (draft-ietf-trans-gossip [66]; Chuat et al. 2015 [65]). Client gossip was never deployed in browsers (**unverified** as a universal statement). Witness cosigning is the approach the ecosystem converged on instead.

**Reuse / avoid.** *Analysis:* KeyWitness should **not** invent a log or witness protocol. Use C2SP `tlog-tiles` for the identity-event log and `tlog-witness`/`tlog-cosignature` for the 3-of-4 quorum, with ML-DSA-44 cosignatures, which already matches our PQ goal. The open question is **governance**: whose four witnesses, and who decides. That is the same question Chrome answers for MTC with "Chrome-recognised mirroring cosigners".

### 2.9 Research alternatives: AKI, ARPKI, PoliCert, Sovereign Keys, Perspectives, Convergence, TACK, HPKP, HSTS preload, Expect-CT

| System | Core idea | Trust assumptions | Fate | Lesson |
|---|---|---|---|---|
| **AKI** (Kim et al., WWW 2013) [67] | Domain-defined policy (which CAs, threshold) and logged certificates. Integrity log maintainers are checked by validators. | Domain's own policy plus multiple CAs, logs, and validators. | Research only. | Domain-chosen policy and recovery via policy are good. Many new roles make it complex. |
| **ARPKI** (Basin et al., CCS 2014) [68] | Each certificate operation involves n ≥ 3 trusted entities (CAs and integrity log servers). Core security property **verified in Tamarin**. | Compromising n−1 trusted signing and verifying entities is insufficient to impersonate (per paper). | Research only. | Use formal methods from day one, and keep quorum properties small and checkable. |
| **PoliCert** (Szalachowski et al., CCS 2014) [69] | Separate "subject certificate policies" are logged, distinct from certificates. | Logs plus CAs. | Research only. | A domain-controlled policy object, distinct from keys, maps to an KeyWitness "identity policy". |
| **Sovereign Keys** (EFF, 2011) [70][71] | Domains register a long-lived key in an append-only, semi-centralised timeline (proof via CA certificate or DNSSEC). Mirrors serve clients. Compromised servers are ignored if suspicious entries appear [71]. | Timeline servers and mirrors, with CA or DNSSEC for registration. | Remained a "draft"/"experimental" proposal [71]. | **Very close in spirit** to KeyWitness: a persistent domain key in an append-only log, bootstrapped from existing validation. It died from lack of browser buy-in and an unclear key-loss story (**unverified** reason). |
| **Perspectives** (Wendlandt et al., USENIX ATC 2008) [72] | Network notaries observe a server's key over time from many vantage points. | Notaries and path diversity. | Firefox add-on only. | Multi-vantage observation helps TOFU. Privacy cost and latency of lookups. |
| **Convergence** (Marlinspike, 2011) [73] | User-selected notaries ("trust agility"). | User-chosen notaries. | Abandoned. | Users cannot manage trust. Defaults decide. |
| **TACK** (draft-perrin-tls-tack, expired 2013) [74] | Server pins to a **self-chosen signing key** that signs the TLS key. Clients require that signature on later visits. | TOFU plus the site's TACK key. | Never shipped. | **Directly analogous** to "identity key authorises the TLS key". It failed for lack of a first-visit answer and of browser interest (**unverified** reason). |
| **HPKP** (RFC 7469) [75] | Header pins SPKI hashes for a max-age. | TOFU. | Chrome deprecated it in 67 and removed it in 72 for "very low adoption" and risk of "denial of service and hostile pinning" [76][77]. | **Footgun warning:** never let a single mistake or a one-time attacker brick a domain for long. |
| **HSTS / preload** (RFC 6797) [78][79] | Force HTTPS. The preload list ships in browsers. | Browser vendor curates the list. | Highly successful. | A preload list is a deployable, low-risk opt-in channel for "this domain requires KeyWitness". |
| **Expect-CT** (RFC 9163) [80] | Opt-in CT enforcement header. | n/a | Deprecated in Chrome 107 once CT became mandatory [81]. | Opt-in headers are temporary scaffolding. The end state is browser-default policy. |

### 2.10 TOFU, SSH host keys, SSHFP

SSH authenticates servers with host keys that clients store on first contact (trust on first use) [82]. SSHFP publishes host-key fingerprints in DNS, which is meaningful only with DNSSEC [83]. *Analysis:* SSH shows that raw keys plus continuity work well for expert users. The first-contact problem and the "host key changed" UX are unsolved for the general web. KeyWitness's identity log converts **key change** from a scary event into an expected, logged, pre-committed **rotation**. Pre-rotation thus targets TOFU's weakest point.

### 2.11 SPKI/SDSI (RFC 2693)

SPKI (1999, Experimental) proposed that "the key is the principal": authorisation certificates bind permissions to keys, local names are scoped to keys, and no global naming authority is required [84]. *Analysis:* This is the philosophical ancestor of self-certifying identifiers. Its lesson for browsers is negative: without a global namespace binding, users cannot type an identifier. KeyWitness must still bind to DNS names (§3.4).

### 2.12 KERI: Key Event Receipt Infrastructure

**What.** KERI (Samuel M. Smith; arXiv 1907.02143 [86]; ToIP KERI specification, page status "v1.1" [85]; individual IETF draft draft-ssmith-keri [87]) defines **Autonomic Identifiers (AIDs)**. These are self-certifying identifiers derived from inception data, usually as a digest of the inception event, so that any change to that data yields a different identifier [85].
- **Key Event Log (KEL):** inception, rotation, interaction, and delegated events, each signed by the current key set under a threshold `kt`. Thresholds may be M-of-N or fractionally weighted [85].
- **Pre-rotation:** inception commits to *digests* of the next keys (`n`) with a next threshold (`nt`). A rotation event must reveal the pre-rotated public keys. An empty `n` makes the AID non-transferable or abandoned [85]. The spec argues an attacker "cannot forge and sign a Verifiable Rotation operation without first unblinding the pre-rotated keys" [85]. Its post-quantum annex argues that hash-based next-key commitments keep their strength post-quantum [85].
- **Witnesses and KAWA:** witnesses sign receipts. A backer threshold `bt` defines sufficiency. The agreement algorithm (KAWA) chooses a threshold M < N such that "at most one sufficient agreement occurs or none at all", tolerating F* = N−M unavailable witnesses and F < M duplicitous ones [85].
- **Watchers and duplicity:** watchers apply "first seen, always seen, never unseen". Two fully signed and witnessed versions of an event are provable duplicity, and a validator "MUST NOT trust when there is any evidence of duplicity" [85]. Jurors, juries, and judges are defined roles.
- **Delegation** (`dip`/`drt`) supports hierarchical identifiers [85].
- **did:webs** (ToIP, spec status v0.9.x) publishes KERI AIDs over web hosting, explicitly so that trust is "not rooted in DNS, webmasters, X509, and certificate authorities" [88].

**What it solves.** Persistent, CA-free identity with recoverable key compromise (pre-rotation), multisig control, witness-based accountability, and duplicity detection. **These are most of KeyWitness's identity layer.**

**Trust assumptions.** Controller key hygiene, and the honesty of a threshold of the **controller-chosen** witnesses. Validators choose their own watchers. There is no global log and no global consistency, only per-identifier KELs.

**Adoption.** Used in GLEIF's vLEI ecosystem (per GLEIF technical requirements) and in decentralised-identity circles. There is no browser or TLS server-authentication deployment that we could find.

**Why it has not reached the web.** *Analysis:* KERI has no TLS or browser integration path. CESR encoding and the KEL model are foreign to browser stacks. Witnesses are chosen per controller, so a browser cannot apply a uniform, auditable policy. There is no global append-only log a browser can gossip about. did:webs still needs DNS/HTTPS to fetch the KEL (one extra fetch). Spec complexity is high, as the ToIP did:webs task force itself remarked when comparing it with did:tdw [88].

**Reuse / avoid.** *Analysis:* Reuse KERI's **event semantics**: inception that commits to next-key digests, M-of-N weighted thresholds, rotation revealing pre-committed keys, "first seen" duplicity rules, and abandonment. Do **not** reuse controller-chosen witnesses for browsers. Browsers need a **small, browser-recognised witness set and a global log**, as in MTC/CT. Do not adopt CESR as a wire format inside TLS. Precise mapping to KERI terms is still worthwhile so that formal results and the vLEI experience transfer.

### 2.13 Threshold signatures vs multisignature; BFT quorums; CoSi

- **FROST** (RFC 9591, Informational, June 2024) is a two-round Schnorr threshold signature producing a single Ed25519- or secp256k1-compatible signature. A verifier cannot tell which t-of-n signed [89].
- **Plain multisig** means listing n public keys and requiring t individual signatures. It is larger but **accountable**: the verifier sees exactly who signed. That property is useful for incident forensics and for duplicity evidence.
- **BFT quorum intersection:** with n replicas of which f are Byzantine, agreement needs n ≥ 3f+1 [91]. For witnesses the requirement is weaker, because they only need to never sign two inconsistent views. A t-of-n witness policy guarantees that two conflicting checkpoints both reaching quorum implies at least 2t−n witnesses equivocated (*Analysis*). With 3-of-4, two conflicting quorums imply at least 2 equivocators, and liveness survives 1 unavailable witness. That is the classic n = 3f+1, f = 1 configuration.
- **CoSi** (Syta et al., IEEE S&P 2016) proposed scalable collective Schnorr cosigning by hundreds of witnesses so that an authority's statements are "honest or bust" [90].

*Analysis:* For **controllers** (2-of-3), accountable multisig fits better than FROST. No ML-DSA threshold scheme is standardised, so a hybrid Ed25519+ML-DSA threshold signature does not exist off the shelf, and the multisig overhead is acceptable for rare identity events. For **witnesses**, use independent C2SP cosignatures, as MTC does, rather than CoSi aggregation. Aggregation complicates PQ migration and accountability.

### 2.14 Forward-secure / key-evolving signatures

Bellare–Miner (CRYPTO 1999) defined forward-secure signatures: the key evolves each period, and compromise at period i does not allow forging for periods before i [92]. *Analysis:* The value for KeyWitness is limited. Our identity keys sign rarely, and the transparency log already timestamps events, which provides "no back-dating" against honest witnesses. Short-lived operational keys deliver forward-security-like containment more simply. Key-evolving schemes also lack PQ standardisation and TLS integration. **Not recommended** beyond a note in the threat model.

### 2.15 Post-quantum signatures and TLS

- **Standards:** FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), and FIPS 205 (SLH-DSA) were published 13 Aug 2024 [93][94][95]. FIPS 204 sizes: ML-DSA-44 public key 1,312 B and signature 2,420 B; ML-DSA-65 1,952 B / 3,309 B; ML-DSA-87 2,592 B / 4,627 B [94]. Ed25519 is 32 B / 64 B.
- **Hybrid KEX:** RFC 10024 (Aug 2026) standardises X25519MLKEM768, SecP256r1MLKEM768, and SecP384r1MLKEM1024 [96]. Chrome switched from Kyber to ML-KEM (codepoint 0x11EC) in Chrome 131 [97]. OpenSSL 3.5 (8 Apr 2025) offers X25519MLKEM768 + X25519 keyshares by default [23]. rustls 0.23.48's aws-lc-rs provider prefers X25519MLKEM768 [21].
- **ML-DSA in TLS 1.3:** draft-ietf-tls-mldsa-06 (Hollebeek, Schmieg, Westerbaan) is in the RFC Editor queue with codepoints mldsa44 0x0904, mldsa65 0x0905, mldsa87 0x0906, usable in `CertificateVerify` [98]. It does not discuss RPK. *Analysis:* Nothing in it prevents ML-DSA with RFC 7250, since the SPKI simply carries an ML-DSA key.
- **Composite / hybrid signatures:** RFC 10073 (Nov 2026) defines composite ML-DSA for X.509, including `id-MLDSA65-Ed25519-SHA512` [99]. For TLS, draft-ietf-tls-composite-mldsa-00 (Oct/Nov 2026) defines `mldsa65_ed25519_sha512` with codepoint **TBD** [100].
- **Library support (late 2026):**
  - rustls 0.23.44 enabled ML-DSA certificate support by default in the aws-lc-rs provider [21]. The 0.23.48 source maps `SignatureScheme::ML_DSA_44/65/87` to webpki algorithms and includes a `PqdsaSigner` for ML-DSA-44/65/87 private keys (from source).
  - aws-lc-rs 1.19.0 exposes `signature::ML_DSA_65` in its stable API [126].
  - We found no composite signature support in rustls (from source).
  - OpenSSL 3.5 ships ML-DSA/SLH-DSA algorithms [23]. Whether OpenSSL negotiates ML-DSA TLS signatures by default is **unverified**.
  - BoringSSL defines `SSL_SIGN_ML_DSA_44/65/87` [24].
- **Size problem:** a classical chain (leaf + intermediate + SCTs) is a few kB. Moving each signature and key to ML-DSA-44 adds about 2.4 kB per signature and 1.3 kB per key, which is why Chrome favours MTCs over PQ X.509 [43][44].

*Analysis for KeyWitness:*
- **Identity signatures** can be hybrid Ed25519+ML-DSA-65 because they are verified rarely and can be cached.
- The **operational TLS key** should be a single algorithm per handshake: Ed25519 today, ML-DSA-44 when browsers support it. A hybrid there needs the TBD composite codepoint.
- The **stapled proof** must be small. A per-handshake bundle of identity event + operational-key authorisation + 3 witness cosignatures in hybrid form could exceed 10 kB if done naively (2 controllers × (64 + 3,309) + 3 × 2,420 for ML-DSA-44 cosignatures ≈ 14 kB; *rough estimate*). That would face the same objection MTC was designed to answer. Landmark-style caching or predistribution of identity heads is therefore important.

### 2.16 Hardware-backed trust anchors

HSMs (FIPS 140-validated modules), TPM 2.0 [101], Apple Secure Enclave [102], cloud KMS, and the Armored Witness [61] all provide non-exportable keys. *Analysis:* Hardware matters most for **witness keys**, whose compromise enables split views, and for **controller keys**, where one could be a YubiKey/HSM, one an offline cold key, and one a recovery custodian. Operational TLS keys should be **cheap and ephemeral**. Hardware helps but cannot be required, since most web servers have no TPM access. Avoid designs that need remote attestation for validity, because attestation ecosystems are vendor-controlled.

### 2.17 Formal verification

- ARPKI's security properties were verified in **Tamarin** [68].
- TLS 1.3 drafts were analysed symbolically in Tamarin (Cremers et al., CCS 2017) [103] and in ProVerif/CryptoVerif (Bhargavan et al., S&P 2017) [104].
- Tamarin [105] and TLA+ [106] are mature tools.

*Analysis:* Plan two models. The first is a **Tamarin** model of the handshake binding: operational-key authorisation, identity rotation, and compromise of current keys versus pre-rotated keys. The second is a **TLA+** model of log/witness safety: no two conflicting identity states each obtain a 3-of-4 quorum unless at least 2 witnesses equivocate, plus liveness with one witness down.

### 2.18 Browser integration points

**Chromium.**
- `net::CertVerifier::Verify(const RequestParams&, ...)` [107] is backed by `net::CertVerifyProc` (`VerifyInternal(X509Certificate*, ...)`, `CreateBuiltinWithChromeRootStore`) [108].
- `cert_verify_proc_builtin.cc` uses BoringSSL's `pki/` path builder [123] and now contains MTC cosigner logic [50].
- Trust is held in `net/cert/internal/trust_store_chrome.h` [124]. CT is enforced in `components/certificate_transparency/chrome_ct_policy_enforcer.h` [125].
- In a normal build, verification runs out of process via `services/cert_verifier/` and `services/network/public/mojom/cert_verifier_service.mojom` (paths verified to exist).
- The TLS hook is `SSLClientSocketImpl::VerifyCertCallback` → `VerifyCert()`, registered with `SSL_CTX_set_custom_verify` [49]. It assumes `SSL_get0_peer_certificates` is an X.509 chain.

*Analysis:* The minimal patch for an RPK path would:
1. Configure `SSL_set1_accepted_peer_cert_types` (BoringSSL already supports it [24]).
2. Branch in `VerifyCert()` on `SSL_get_peer_cert_type`.
3. Pass `SSL_get0_peer_rpk` plus the stapled proof into a new verifier interface in parallel with `CertVerifier`.
4. Extend `SSLInfo`/`X509Certificate`-centric UI, DevTools, and net-error plumbing, which assume a certificate everywhere.

The X.509 type is threaded through many layers, including page info UI, HSTS/pinning state, enterprise policy, and the Mojo `CertVerifierService`. This, rather than cryptography, is the main engineering cost.

**Firefox.**
- NSS's auth-certificate hook calls `AuthCertificateHook` in `security/manager/ssl/SSLServerCertVerification.cpp`. That code dispatches an `SSLServerCertVerificationJob` to a thread pool, which calls `CertVerifier::VerifySSLServerCert` [110][111].
- Path building uses mozilla::pkix (`security/nss/lib/mozpkix`) [112], and CT is enforced via `CTPolicyEnforcer` [111].
- A non-X.509 path would first need RFC 7250 in NSS's libssl, which has no cert-type extensions [26].
- `netwerk/protocol/http/WebTransportCertificateVerifier.cpp` is an existing precedent for an alternative verifier [122].

**WebKit / Safari.** TLS and trust evaluation happen in Apple's closed Network.framework/CFNetwork and Security.framework. WebKit handles `NSURLAuthenticationMethodServerTrust` challenges in `Source/WebKit/NetworkProcess/cocoa/NetworkSessionCocoa.mm` [115]. Public APIs are `SecTrustEvaluateWithError` [113] and `sec_protocol_options_set_verify_block` [114], both X.509-trust-shaped. *Analysis:* A WebKit-only patch cannot add RPK, because Apple must change the platform TLS stack.

**RFC 7250 in browsers:** none found (§2.3).

---

## 3. Analysis

### 3.1 Which existing technologies already solve parts of the problem?

| Sub-problem | Existing solution(s) |
|---|---|
| Proof of possession in handshake | TLS 1.3 `CertificateVerify` [1] |
| Non-X.509 key on the wire | RFC 7250 RPK [14]. rustls ≥ 0.23.16, OpenSSL ≥ 3.2, GnuTLS ≥ 3.6.6, BoringSSL [15][22][24][25] |
| Long-term key authorises short-lived TLS key | Delegated Credentials [3], TACK [74], libp2p TLS extension [116] |
| Stapled evidence, no extra RTT | CertificateEntry extensions (OCSP/SCT) [1], RFC 9102 [29], MTC [40] |
| Persistent self-certifying identity, pre-rotation, multisig | KERI [85] |
| Witness agreement / duplicity | KERI KAWA and watchers [85], C2SP tlog-witness [59], CoSi [90] |
| Public append-only log of bindings | CT [32], static-ct-api/tiles [38][60], MTC [40], Sovereign Keys [70] |
| Owner monitoring | CT monitors, KT self-monitoring [52][56] |
| PQ signatures and hybrids | FIPS 204 [94], draft-ietf-tls-mldsa [98], RFC 10073 [99] |
| Negotiating which trust root to use | Trust Anchor IDs [46] |
| Opt-in "this site requires X" | HSTS preload [79], Expect-CT (historical) [80] |
| Domain-control bootstrap | ACME [5], dns-persist-01 [119], CAA [121] |

### 3.2 Why did previous Web PKI alternatives fail to achieve adoption?

*Analysis, grounded in the sources cited:*
1. **Extra lookups break or slow connections.** DANE needed DNS fetches that roughly 4–5% of users could not complete [31]. Perspectives and Convergence needed notary queries [72][73].
2. **Fail-open makes them useless and fail-closed makes them dangerous.** If a lookup can fail open, attackers block it [31]. HPKP failed closed and created self-DoS and hostile pinning [77].
3. **No answer for first contact.** TACK, HPKP, and SSH-style TOFU protect only repeat visits [74][75].
4. **No accountability.** DANE keys bypass CT [31]. Notary systems had no audit trail.
5. **Burden on site operators without benefit to them.** HPKP had "very low adoption" [77]. Chrome removed DNSSEC-stapled certificates "due to lack of use" [30].
6. **Governance vacuum.** Sovereign Keys, AKI, and ARPKI defined new operator roles (timeline servers, ILS, validators) but no organisation committed to run them, and browsers did not adopt them [67][68][70]. The adoption failure is documented. The causal reason for the research systems is our inference (**unverified**).
7. **What succeeded did so unilaterally and invisibly.** CT, HSTS preload, short-lived certificates, and now MTC are driven by browser root programs, cost the site nothing or close to it, add no RTT, and roll out with an X.509 fallback [34][43].

### 3.3 Which architectural assumptions can be removed?

- **"The authenticating key must be in an X.509 certificate."** RPK removes this at the TLS layer [14]. MTC already shrinks X.509 to a log-entry-plus-proof shape [40].
- **"Any of the root CAs may authorise any name."** A persistent identity scopes authority to the name's own controllers. CAs or DNS are needed only for the **initial binding** and for **recovery**, not for every key rotation.
- **"Revocation is a separate online service."** With ≤ 7-day operational keys (cf. DC cap [3], LE 6-day certs [8]) and logged identity events, revocation becomes "stop authorising" plus "rotate identity". OCSP is already gone at Let's Encrypt [9].
- **"Clients must trust the log operator."** Witness cosigning removes this [58][59].
- **"Each handshake needs signatures from a third party."** With landmark-style or cached identity heads, steady-state handshakes can carry only a domain-signed authorisation plus an inclusion proof [40].

### 3.4 Which trust assumptions are unavoidable?

- **Initial domain-ownership bootstrap rests on the DNS hierarchy: registry, registrar, and DNS operator.** The name is the user-facing identifier, and its legitimate owner is defined by registration. Every alternative surveyed (DANE, Sovereign Keys, ACME, did:webs fetching from a host) ultimately starts there [27][70][5][88]. A persistent identity can make **later** changes independent of DNS, but it cannot prevent a registrar or court from transferring the name. The system must therefore define how a legitimate change of domain ownership overrides the old identity, for example after a waiting period with public visibility. Otherwise domain expiry or sale bricks the name, which is the HPKP footgun at a larger scale.
- **Browsers trust the browser vendor**, who ships the code, the witness list, and policy. MTC makes this explicit with "Chrome-recognised" cosigners [44].
- **Witness non-collusion under a threshold.** With 3-of-4, safety needs fewer than 2 equivocating witnesses, and liveness needs at least 3 available.
- **Controller key hygiene.** Pre-rotation narrows but does not remove this risk. KERI notes the remaining exposure is side-channel attacks on the key store and the window before an event is first seen [85].
- **Client clock and update freshness**, for expiry of operational keys and landmark freshness [45].

### 3.5 What can a new design genuinely improve upon?

*Analysis:*
1. **Domain-controlled rotation and recovery without CA reissuance.** MTC still requires a CA per key. KERI-style pre-rotation lets a domain recover from operational or current-key compromise on its own, with public evidence.
2. **Scoped authority.** A compromised CA cannot impersonate an identity-bound domain once the identity is established and pinned by policy. Today CT only *detects* this after the fact.
3. **Accountable multi-party control.** 2-of-3 controller multisig with per-signer attribution in the log. Neither the Web PKI nor MTC exposes *who inside the domain* authorised a key.
4. **Global, witnessed identity log** instead of KERI's per-controller witnesses. This makes duplicity detection a browser-enforceable property rather than a watcher-dependent one.
5. **Crypto agility at the identity layer.** Hybrid identity signatures plus single-algorithm operational keys keep handshakes small while protecting the long-lived root against harvest-now-forge-later. *Caution:* harvest-now-decrypt-later is a KEX concern already addressed by ML-KEM [96]. For signatures, PQ risk applies to long-lived keys, which is exactly the identity layer.

### 3.6 What would browser vendors object to?

| Concern | Precedent | Mitigation direction (*Analysis*) |
|---|---|---|
| Extra round trips / lookups | DANE [31] | Staple everything (identity head, authorisation, inclusion proof, cosignatures). Never fetch on the critical path. |
| Privacy of lookups | OCSP retirement [9], Perspectives [72] | No per-site online queries. Bulk or landmark distribution via browser update channels [40]. |
| Handshake size | PQ chain size motivated MTC [43] | Single-algorithm operational key. Cached identity heads. Hybrid signatures only on rarely sent identity events. |
| Fail-open vs fail-closed | DANE fail-open [31], HPKP fail-closed bricking [77] | Fail closed **only** for domains on a preload/policy list, with a defined escape hatch (registrar-anchored ownership change with a public waiting period). |
| Footguns / hostile pinning | HPKP [76] | Identity establishment requires validation equal to or stronger than ACME and is logged. Recovery path via pre-rotated keys. Bounded pin durations. |
| Governance | Root programs [109], MTC cosigner policy [44] | Use existing root-program style governance. Reuse CT/MTC operators as witnesses. |
| Ecosystem fragmentation | Chrome is committing to MTC [43] | Present KeyWitness as an **MTC profile/extension** or a TAI-negotiated trust anchor, not a competing PKI. |
| Code complexity in the network stack | DNSSEC stapling removed partly as unsandboxed parsing code [31] | Minimal parsers. Reuse C2SP formats and BoringSSL primitives. Verify out of process as Chromium already does. |
| UI and enterprise | X.509 assumptions throughout UI and policy (§2.18) | Provide an X.509-compatible facade for UI or dual-present during transition. |

### 3.7 Can it be deployed incrementally?

*Analysis:* Yes, if it follows the CT/MTC pattern.
1. **Shadow mode.** Servers present X.509 as today and staple KeyWitness evidence in an extension. Browsers and extensions log mismatches, so there is no user-facing effect.
2. **Dual credentials.** Servers keep an X.509 fallback. Clients that signal support via a TAI trust-anchor ID [46] or a new cert-type receive an RPK with stapled identity proof. This is the same pattern as Chrome's MTC Phase 1 [43]. rustls servers can pick the config per ClientHello via `ClientHello::server_cert_types()` [19]. rustls *clients* cannot offer RPK-or-X.509 in one ClientHello without modification (§2.3).
3. **Opt-in enforcement.** Preload-listed domains fail closed, like HSTS preload [79].
4. **Non-browser first.** Service meshes, IoT, and native apps using rustls/OpenSSL can run KeyWitness end-to-end today, since every needed library primitive exists [15][22].

### 3.8 Can existing TLS mechanisms be reused instead of a new transport?

*Analysis:* Yes, and no new transport is justified.
- **Wire key:** RFC 7250 `RawPublicKey` [14].
- **Evidence:** a new CertificateEntry extension, by analogy with `status_request`/`signed_certificate_timestamp` [1]. For prototyping in rustls only, the opaque OCSP staple slot (§2.3).
- **Proof of possession:** unchanged `CertificateVerify` with Ed25519 or ML-DSA [98].
- **Negotiation:** `server_certificate_type` plus Trust Anchor IDs [46].
- **Alternative wrapping:** for maximum compatibility, the libp2p trick of a self-signed X.509 certificate carrying an identity-signed extension [116] works with stacks that lack RPK (NSS, Apple). It costs X.509 parsing and confusing semantics.
- **Post-handshake re-authentication:** exported authenticators [2], if needed.

---

## 4. Novelty assessment

*This section is our analysis.* For each element of the proposed design we list the closest prior art and what (if anything) differs.

| Design element | Closest prior art | Already present? | Difference in KeyWitness |
|---|---|---|---|
| Self-certifying persistent domain identity | KERI AIDs [85], did:webs [88], SPKI [84], Sovereign Keys [70] | **Yes** (KERI, SK) | Bound to a DNS name for browser server auth. KERI/did:webs do this only for DID resolution, not TLS. |
| Pre-rotation | KERI next-key digest commitments [85] | **Yes, fully** | None in mechanism. Copy KERI semantics. |
| 2-of-3 controller multisig | KERI `kt` thresholds [85], ARPKI/AKI multi-party policies [67][68] | **Yes** | Hybrid (Ed25519+ML-DSA) per-signer signatures. KERI claims crypto agility but we found no specific hybrid profile. |
| 3-of-4 witness-cosigned log of identity events | KERI witnesses/KAWA [85], C2SP tlog-witness [59], MTC cosigners [40], CoSi [90] | **Yes** | A **global** browser-recognised log of domain identity events rather than per-controller KERI witnesses or per-certificate MTC logs. Closest is Sovereign Keys' timeline with modern witnessing. |
| Short-lived operational TLS key authorised by identity | Delegated Credentials [3], TACK [74], libp2p [116] | **Yes** | Authoriser is a persistent identity rather than a CA-issued certificate (DC) or a TOFU-pinned key (TACK). |
| Raw public key on the wire | RFC 7250 [14], pkarr [118] | **Yes** | Applied to browser server authentication, where it is unprecedented in shipping browsers. |
| Authorisation + proofs stapled in handshake | CT SCTs [32], RFC 9102 [29], MTC [40] | **Yes** | Stapled object is an identity-log inclusion proof plus authorisation, not a CA-issued artefact. |
| Hybrid Ed25519+ML-DSA identity signatures | RFC 10073 composites [99], draft-ietf-tls-composite-mldsa [100] | **Yes** (as primitives) | Applied to identity events rather than X.509 certificates. |
| Formal verification | ARPKI in Tamarin [68] | **Yes** (as practice) | New model required. |

**Verdict.** No single element is new. The **combination** has no exact precedent among the systems we surveyed: a KERI-style pre-rotated, multisig domain identity, recorded in a global browser-governed witnessed log (CT/MTC style), authorising RFC 7250 operational keys stapled in TLS 1.3. The nearest neighbours are:
- **Sovereign Keys + modern witnessing + KERI pre-rotation**, which was never built.
- **KERI did:webs + TLS binding**, which was not specified for TLS.
- **MTC with a domain-held intermediate-like key**, which MTC deliberately does not offer, because the CA remains the authority.

Any publication should present the contribution as a **systems integration and policy design** whose main novel content is:
- ownership-transfer and recovery semantics for domain identities under registrar authority;
- the browser policy for global witness governance and fail-closed opt-in;
- a size-bounded stapling format compatible with MTC/TAI negotiation;
- formal proofs of the combined properties.

Claims of a new cryptographic primitive or a new transparency mechanism would not survive review.

---

## 5. Recommendations for KeyWitness

1. **Position as complementary to MTC.** Make the identity log a TAI-identifiable trust anchor and reuse C2SP cosignature formats (ML-DSA-44 for witnesses [58]).
2. **Adopt KERI event semantics** (inception, rotation, abandonment, next-key digests, weighted thresholds, first-seen duplicity) and document an explicit mapping. Do not adopt CESR or controller-chosen witnesses for the browser path.
3. **Specify the ownership-transfer escape hatch first.** It is the HPKP lesson and the main browser objection.
4. **Prototype on rustls ≥ 0.23.16.** Use `requires_raw_public_keys` + `verify_tls13_signature_with_raw_key` on the client, `AlwaysResolvesServerRawPublicKeys` on the server, the `Acceptor` + `server_cert_types()` for dual-mode servers, and the OCSP staple slot as a throw-away evidence channel. Budget for a rustls patch to add a proper CertificateEntry extension.
5. **Budget handshake bytes explicitly** (target: no larger than a classical chain with SCTs) and measure against Cloudflare's MTC numbers [44][45].
6. **Model early:** Tamarin for the authentication protocol, TLA+ for log/witness safety and liveness.

---

## 6. Claims we could not verify

- The exact date of draft-davidben-tls-merkle-tree-certs-00 (2023 assumed).
- Chrome's support for Delegated Credentials. Firefox's default-on in v89 rests on Mozilla bug 1700233 [4].
- Whether any browser gossip protocol for CT was ever deployed. We believe none was.
- The causes of adoption failure for Sovereign Keys, TACK, AKI, ARPKI, and PoliCert. Their non-adoption is documented, but the reasons given are our inference.
- The date of the Armored Witness deployment count (15 devices) [62].
- Whether OpenSSL 3.5+ negotiates ML-DSA TLS signatures by default.
- Whether Apple's private Network.framework supports RFC 7250. No public API was found.
- Intermediate dates of the SC-081 schedule (200/100/47 days on 15 March 2026/2027/2029) come from CA and vendor secondary sources [7][127]. The Forum page gives only endpoints [6].
- GLEIF vLEI usage of KERI was seen in search results (GLEIF technical requirements PDF) but not read in full.
- The handshake-size estimate in §2.15 is our rough arithmetic, not a measurement.

---

## References

1. RFC 8446, *The Transport Layer Security (TLS) Protocol Version 1.3*. https://www.rfc-editor.org/rfc/rfc8446
2. RFC 9261, *Exported Authenticators in TLS* (July 2022). https://www.rfc-editor.org/rfc/rfc9261
3. RFC 9345, *Delegated Credentials for TLS and DTLS* (July 2023). https://www.rfc-editor.org/rfc/rfc9345
4. Mozilla Bugzilla 1700233 (enable delegated credentials by default). https://bugzilla.mozilla.org/show_bug.cgi?id=1700233
5. RFC 8555, *Automatic Certificate Management Environment (ACME)*. https://www.rfc-editor.org/rfc/rfc8555
6. CA/Browser Forum, *Ballot SC-081v3: Introduce Schedule of Reducing Validity and Data Reuse Periods* (Apr 2025). https://cabforum.org/2025/04/11/ballot-sc081v3-introduce-schedule-of-reducing-validity-and-data-reuse-periods/
7. Sectigo, *Understanding the Risk Scale: 6-month SSL/TLS Validity Starts March 15, 2026* (secondary). https://www.sectigo.com/blog/200-day-ssl-certificate-expiration-risk
8. Let's Encrypt, *6-day and IP address certificates generally available* (15 Jan 2026). https://letsencrypt.org/2026/01/15/6day-and-ip-general-availability.html
9. Let's Encrypt, *OCSP service has reached end of life* (6 Aug 2025). https://letsencrypt.org/2025/08/06/ocsp-service-has-reached-end-of-life.html
10. Google Security Blog, *An update on attempted man-in-the-middle attacks* (Aug 2011). https://security.googleblog.com/2011/08/update-on-attempted-man-in-middle.html
11. Fox-IT, *Black Tulip: Report of the investigation into the DigiNotar Certificate Authority breach* (2012). https://www.rijksoverheid.nl/documenten/rapporten/2012/08/13/black-tulip-update
12. Comodo, *Comodo Report of Incident* (Mar 2011). https://www.comodo.com/Comodo-Fraud-Incident-2011-03-23.html
13. Google Security Blog, *Chrome's Plan to Distrust Symantec Certificates* (Sep 2017). https://security.googleblog.com/2017/09/chromes-plan-to-distrust-symantec.html
14. RFC 7250, *Using Raw Public Keys in TLS and DTLS* (June 2014). https://www.rfc-editor.org/rfc/rfc7250
15. rustls release v0.23.16 ("Add support for RFC 7250 raw public keys", PR #2062). https://github.com/rustls/rustls/releases/tag/v%2F0.23.16
16. rustls 0.23.48 docs, `client::danger::ServerCertVerifier`. https://docs.rs/rustls/0.23.48/rustls/client/danger/trait.ServerCertVerifier.html
17. rustls 0.23.48 docs, `server::AlwaysResolvesServerRawPublicKeys`. https://docs.rs/rustls/0.23.48/rustls/server/struct.AlwaysResolvesServerRawPublicKeys.html
18. rustls 0.23.48 docs, `crypto::verify_tls13_signature_with_raw_key`. https://docs.rs/rustls/0.23.48/rustls/crypto/fn.verify_tls13_signature_with_raw_key.html
19. rustls 0.23.48 docs, `server::ClientHello` (`server_cert_types`). https://docs.rs/rustls/0.23.48/rustls/server/struct.ClientHello.html
20. rustls 0.23.48 docs, `sign::CertifiedKey`. https://docs.rs/rustls/0.23.48/rustls/sign/struct.CertifiedKey.html
21. rustls GitHub releases (0.23.44 ML-DSA default; 0.23.48 X25519MLKEM768 preferred). https://github.com/rustls/rustls/releases
22. OpenSSL, `SSL_set1_server_cert_type(3)` (added in 3.2). https://docs.openssl.org/3.6/man3/SSL_set1_server_cert_type/
23. OpenSSL 3.5 Series Release Notes. https://openssl-library.org/news/openssl-3.5-notes
24. BoringSSL `include/openssl/ssl.h` (HEAD, read 2026-12-09). https://boringssl.googlesource.com/boringssl/+/HEAD/include/openssl/ssl.h
25. GnuTLS manual, *Raw public-key credentials*. https://gnutls.org/manual/html_node/Raw-public_002dkey-credentials.html
26. NSS `lib/ssl/sslt.h` (Firefox tree). https://github.com/mozilla-firefox/firefox/blob/main/security/nss/lib/ssl/sslt.h
27. RFC 6698, *DANE TLSA*. https://www.rfc-editor.org/rfc/rfc6698
28. RFC 7671, *The DANE Protocol: Updates and Operational Guidance*. https://www.rfc-editor.org/rfc/rfc7671
29. RFC 9102, *TLS DNSSEC Chain Extension* (Experimental, Independent, Aug 2021). https://www.rfc-editor.org/rfc/rfc9102
30. A. Langley, *DNSSEC authenticated HTTPS in Chrome* (16 Jun 2011, with removal note). https://www.imperialviolet.org/2011/06/16/dnssecchrome.html
31. A. Langley, *Why not DANE in browsers* (17 Jan 2015). https://imperialviolet.org/2015/01/17/notdane.html
32. RFC 6962, *Certificate Transparency*. https://www.rfc-editor.org/rfc/rfc6962
33. RFC 9162, *Certificate Transparency Version 2.0* (Experimental, Dec 2021). https://www.rfc-editor.org/rfc/rfc9162
34. Chrome Certificate Transparency Policy. https://googlechrome.github.io/CertificateTransparency/ct_policy.html
35. Chrome CT Log Policy (static-ct-api acceptance from 1 Apr 2025). https://googlechrome.github.io/CertificateTransparency/log_policy.html
36. Apple, *Apple's Certificate Transparency policy*. https://support.apple.com/en-us/103214
37. Mozilla dev-security-policy, *Certificate Transparency is now enforced in Firefox on desktop platforms starting with version 135*. https://groups.google.com/a/mozilla.org/g/dev-security-policy/c/OagRKpVirsA
38. C2SP, *static-ct-api*. https://c2sp.org/static-ct-api
39. Sunlight CT log. https://sunlight.dev/
40. draft-ietf-plants-merkle-tree-certs-09, *Merkle Tree Certificates* (2 Dec 2026). https://datatracker.ietf.org/doc/draft-ietf-plants-merkle-tree-certs/
41. IETF PLANTS WG documents. https://datatracker.ietf.org/wg/plants/documents/
42. draft-davidben-tls-merkle-tree-certs (replaced). https://datatracker.ietf.org/doc/draft-davidben-tls-merkle-tree-certs/
43. Chrome Secure Web Networking Team, *Cultivating a robust and efficient quantum-safe HTTPS* (27 Feb 2026). https://blog.google/security/cultivating-a-robust-and-efficient-quantum-safe-https/
44. Cloudflare, *Building a post-quantum certificate authority with Merkle Tree Certificates* (29 Sep 2026). https://blog.cloudflare.com/pq-ca-with-mtcs/
45. L. Valenta, *MTC experiment early results*, IETF 125 PLANTS slides. https://datatracker.ietf.org/meeting/125/materials/slides-125-plants-mtc-experiment-early-results-01
46. draft-ietf-tls-trust-anchor-ids-08, *TLS Trust Anchor Identifiers* (2 Dec 2026). https://datatracker.ietf.org/doc/draft-ietf-tls-trust-anchor-ids/
47. draft-davidben-tls-trust-expr, *TLS Trust Expressions* (expired). https://datatracker.ietf.org/doc/draft-davidben-tls-trust-expr/
48. blink-dev, *Intent to Prototype: Trust Anchor Identifiers (TAI)* (May 2025). https://groups.google.com/a/chromium.org/g/blink-dev/c/sTWw9chnhBo
49. Chromium `net/socket/ssl_client_socket_impl.cc` (HEAD). https://chromium.googlesource.com/chromium/src/+/HEAD/net/socket/ssl_client_socket_impl.cc
50. Chromium `net/cert/cert_verify_proc_builtin.cc` (HEAD). https://chromium.googlesource.com/chromium/src/+/HEAD/net/cert/cert_verify_proc_builtin.cc
51. Chromium `net/cert/mtc_config.proto` (HEAD). https://chromium.googlesource.com/chromium/src/+/HEAD/net/cert/mtc_config.proto
52. M. Melara et al., *CONIKS: Bringing Key Transparency to End Users*, USENIX Security 2015. https://www.usenix.org/conference/usenixsecurity15/technical-sessions/presentation/melara
53. google/keytransparency (archived 11 Oct 2024). https://github.com/google/keytransparency
54. Meta Engineering, *Deploying key transparency at WhatsApp* (13 Apr 2023). https://engineering.fb.com/2023/04/13/security/whatsapp-key-transparency/
55. Apple Security Research, *Advancing iMessage security: iMessage Contact Key Verification*. https://security.apple.com/blog/imessage-contact-key-verification/
56. IETF KEYTRANS WG documents. https://datatracker.ietf.org/wg/keytrans/documents/
57. C2SP, *tlog-checkpoint*. https://c2sp.org/tlog-checkpoint
58. C2SP, *tlog-cosignature*. https://c2sp.org/tlog-cosignature
59. C2SP, *tlog-witness*. https://c2sp.org/tlog-witness
60. C2SP, *tlog-tiles*. https://c2sp.org/tlog-tiles
61. transparency-dev/armored-witness. https://github.com/transparency-dev/armored-witness
62. transparency.dev blog, *Can I get a witness network?* https://blog.transparency.dev/can-i-get-a-witness-network
63. Sigstore blog, *Rekor v2 GA*. https://blog.sigstore.dev/rekor-v2-ga/
64. Go proposal 25530, *Secure the Public Go Module Ecosystem* (checksum database). https://go.googlesource.com/proposal/+/master/design/25530-sumdb.md
65. L. Chuat et al., *Efficient Gossip Protocols for Verifying the Consistency of Certificate Logs* (2015). https://arxiv.org/abs/1511.01514
66. draft-ietf-trans-gossip. https://datatracker.ietf.org/doc/draft-ietf-trans-gossip/
67. T. H.-J. Kim, L.-S. Huang, A. Perrig, C. Jackson, V. Gligor, *Accountable Key Infrastructure (AKI)*, WWW 2013. https://doi.org/10.1145/2488388.2488448
68. D. Basin, C. Cremers, T. H.-J. Kim, A. Perrig, R. Sasse, P. Szalachowski, *ARPKI: Attack Resilient Public-Key Infrastructure*, ACM CCS 2014. https://doi.org/10.1145/2660267.2660298
69. P. Szalachowski, S. Matsumoto, A. Perrig, *PoliCert*, ACM CCS 2014. https://doi.org/10.1145/2660267.2660355
70. EFF, *The Sovereign Keys Project*. https://www.eff.org/sovereign-keys
71. P. Eckersley, *Sovereign Keys: A Proposal to Make HTTPS and Email More Secure*, EFF Deeplinks (Nov 2011). https://www.eff.org/deeplinks/2011/11/sovereign-keys-proposal-make-https-and-email-more-secure
72. D. Wendlandt, D. Andersen, A. Perrig, *Perspectives: Improving SSH-style Host Authentication with Multi-Path Probing*, USENIX ATC 2008. https://www.usenix.org/legacy/event/usenix08/tech/full_papers/wendlandt/wendlandt.pdf
73. M. Marlinspike, *SSL And The Future Of Authenticity* (Apr 2011). https://moxie.org/2011/04/11/ssl-and-the-future-of-authenticity.html
74. draft-perrin-tls-tack, *Trust Assertions for Certificate Keys* (expired). https://datatracker.ietf.org/doc/draft-perrin-tls-tack/
75. RFC 7469, *Public Key Pinning Extension for HTTP*. https://www.rfc-editor.org/rfc/rfc7469
76. blink-dev, *Intent To Deprecate And Remove: Public Key Pinning*. https://groups.google.com/a/chromium.org/g/blink-dev/c/he9tr7p3rZ8
77. Chrome Developers, *Deprecations and removals in Chrome 72*. https://developer.chrome.com/blog/chrome-72-deps-rems
78. RFC 6797, *HTTP Strict Transport Security*. https://www.rfc-editor.org/rfc/rfc6797
79. HSTS Preload List. https://hstspreload.org/
80. RFC 9163, *Expect-CT Extension for HTTP*. https://www.rfc-editor.org/rfc/rfc9163
81. blink-dev, *Intent to Deprecate and Remove: Expect-CT*. https://groups.google.com/a/chromium.org/g/blink-dev/c/bGLVLwSKNJY
82. RFC 4251, *The Secure Shell (SSH) Protocol Architecture*. https://www.rfc-editor.org/rfc/rfc4251
83. RFC 4255, *Using DNS to Securely Publish SSH Key Fingerprints*. https://www.rfc-editor.org/rfc/rfc4255
84. RFC 2693, *SPKI Certificate Theory*. https://www.rfc-editor.org/rfc/rfc2693
85. Trust Over IP, *Key Event Receipt Infrastructure (KERI) Specification* (status v1.1). https://trustoverip.github.io/kswg-keri-specification/
86. S. M. Smith, *Key Event Receipt Infrastructure (KERI)*, arXiv:1907.02143. https://arxiv.org/abs/1907.02143
87. draft-ssmith-keri. https://datatracker.ietf.org/doc/draft-ssmith-keri/
88. Trust Over IP, *did:webs Method Specification*. https://trustoverip.github.io/kswg-did-method-webs-specification
89. RFC 9591, *The Flexible Round-Optimized Schnorr Threshold (FROST) Protocol* (June 2024). https://www.rfc-editor.org/rfc/rfc9591
90. E. Syta et al., *Keeping Authorities "Honest or Bust" with Decentralized Witness Cosigning*, IEEE S&P 2016. https://doi.org/10.1109/SP.2016.38 (preprint https://arxiv.org/abs/1503.08768)
91. L. Lamport, R. Shostak, M. Pease, *The Byzantine Generals Problem*, ACM TOPLAS 1982. https://doi.org/10.1145/357172.357176
92. M. Bellare, S. Miner, *A Forward-Secure Digital Signature Scheme*, CRYPTO 1999. https://doi.org/10.1007/3-540-48405-1_28
93. NIST FIPS 203, *ML-KEM* (Aug 2024). https://doi.org/10.6028/NIST.FIPS.203
94. NIST FIPS 204, *ML-DSA* (Aug 2024). https://doi.org/10.6028/NIST.FIPS.204
95. NIST FIPS 205, *SLH-DSA* (Aug 2024). https://doi.org/10.6028/NIST.FIPS.205
96. RFC 10024, *Post-Quantum Traditional (PQ/T) Hybrid Key Agreement Mechanisms for TLS 1.3* (Aug 2026). https://www.rfc-editor.org/rfc/rfc10024
97. Google Security Blog, *A new path for Kyber on the web* (13 Sep 2024). https://security.googleblog.com/2024/09/a-new-path-for-kyber-on-web.html
98. draft-ietf-tls-mldsa-06, *Use of ML-DSA in TLS 1.3*. https://datatracker.ietf.org/doc/draft-ietf-tls-mldsa/
99. RFC 10073, *Composite ML-DSA for Use in X.509 PKI* (Nov 2026). https://www.rfc-editor.org/rfc/rfc10073
100. draft-ietf-tls-composite-mldsa, *Use of Composite ML-DSA in TLS 1.3*. https://datatracker.ietf.org/doc/draft-ietf-tls-composite-mldsa/
101. Trusted Computing Group, *TPM 2.0 Library Specification*. https://trustedcomputinggroup.org/resource/tpm-library-specification/
102. Apple Platform Security, *The Secure Enclave*. https://support.apple.com/guide/security/the-secure-enclave-sec59b0b31ff/web
103. C. Cremers, M. Horvat, J. Hoyland, S. Scott, T. van der Merwe, *A Comprehensive Symbolic Analysis of TLS 1.3*, ACM CCS 2017. https://doi.org/10.1145/3133956.3134063
104. K. Bhargavan, B. Blanchet, N. Kobeissi, *Verified Models and Reference Implementations for the TLS 1.3 Standard Candidate*, IEEE S&P 2017. https://doi.org/10.1109/SP.2017.26
105. Tamarin Prover. https://tamarin-prover.com/
106. L. Lamport, *The TLA+ Home Page*. https://lamport.azurewebsites.net/tla/tla.html
107. Chromium `net/cert/cert_verifier.h`. https://chromium.googlesource.com/chromium/src/+/HEAD/net/cert/cert_verifier.h
108. Chromium `net/cert/cert_verify_proc.h`. https://chromium.googlesource.com/chromium/src/+/HEAD/net/cert/cert_verify_proc.h
109. Chrome Root Program Policy. https://www.chromium.org/Home/chromium-security/root-ca-policy/
110. Firefox `security/manager/ssl/SSLServerCertVerification.cpp`. https://github.com/mozilla-firefox/firefox/blob/main/security/manager/ssl/SSLServerCertVerification.cpp
111. Firefox `security/certverifier/CertVerifier.h`. https://github.com/mozilla-firefox/firefox/blob/main/security/certverifier/CertVerifier.h
112. mozilla::pkix, `security/nss/lib/mozpkix`. https://github.com/mozilla-firefox/firefox/tree/main/security/nss/lib/mozpkix
113. Apple Developer, `SecTrustEvaluateWithError`. https://developer.apple.com/documentation/security/sectrustevaluatewitherror(_:_:)
114. Apple Developer, `sec_protocol_options_set_verify_block`. https://developer.apple.com/documentation/security/sec_protocol_options_set_verify_block(_:_:_:)
115. WebKit `Source/WebKit/NetworkProcess/cocoa/NetworkSessionCocoa.mm`. https://github.com/WebKit/WebKit/blob/main/Source/WebKit/NetworkProcess/cocoa/NetworkSessionCocoa.mm
116. libp2p, *TLS Handshake* specification. https://github.com/libp2p/specs/blob/master/tls/tls.md
117. MDN, *WebTransport() constructor* (`serverCertificateHashes`). https://developer.mozilla.org/en-US/docs/Web/API/WebTransport/WebTransport
118. pkarr `extra/tls.rs` (3.7.1). https://docs.rs/pkarr/3.7.1/src/pkarr/extra/tls.rs.html
119. draft-ietf-acme-dns-persist, *ACME Persistent DNS Challenge*. https://datatracker.ietf.org/doc/draft-ietf-acme-dns-persist/
120. Let's Encrypt, *dns-persist-01* (18 Feb 2026). https://letsencrypt.org/2026/02/18/dns-persist-01
121. RFC 8659, *DNS Certification Authority Authorization (CAA)*. https://www.rfc-editor.org/rfc/rfc8659
122. Firefox `netwerk/protocol/http/WebTransportCertificateVerifier.cpp`. https://github.com/mozilla-firefox/firefox/blob/main/netwerk/protocol/http/WebTransportCertificateVerifier.cpp
123. BoringSSL `pki/verify_certificate_chain.h`. https://boringssl.googlesource.com/boringssl/+/HEAD/pki/verify_certificate_chain.h
124. Chromium `net/cert/internal/trust_store_chrome.h`. https://chromium.googlesource.com/chromium/src/+/HEAD/net/cert/internal/trust_store_chrome.h
125. Chromium `components/certificate_transparency/chrome_ct_policy_enforcer.h`. https://chromium.googlesource.com/chromium/src/+/HEAD/components/certificate_transparency/chrome_ct_policy_enforcer.h
126. aws-lc-rs 1.19.0 docs, `signature::ML_DSA_65`. https://docs.rs/aws-lc-rs/1.19.0/aws_lc_rs/signature/constant.ML_DSA_65.html
127. SSL.com, *SSL Certificate Validity Changes: What You Need to Know* (secondary). https://www.ssl.com/article/ssl-certificate-validity-changes-what-you-need-to-know/
