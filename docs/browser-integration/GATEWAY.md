# KeyWitness in a browser today: assessment and the gateway

> **Superseded for browsers by [certificate-key mode](CERTIFICATE-KEY-MODE.md) (ADR-0011).** The gateway below remains a lab tool for raw-key-only sites.

Date: 2026-12-10. Status: built and tested in the lab (`make browser-demo`).

## 1. Assessment (recon)

| Option | Works with unmodified browsers today? | Verdict |
|---|---|---|
| Native browser support (Chromium + BoringSSL RPK + evidence verifier) | No. No browser accepts RFC 7250 server keys. Chromium rejects non-X.509 peers (`ERR_SSL_SERVER_CERT_BAD_FORMAT`), and NSS lacks the extension (RESEARCH.md §2.3). | The end goal. Needs a Chromium patch, which this 2-vCPU host cannot build; see PLAN.md. |
| Browser extension | No. Extensions cannot take over TLS server authentication in Chrome or Firefox. | Can only show status; it cannot authenticate. |
| WebTransport `serverCertificateHashes` | Partly. Pins a self-signed **X.509** cert (≤14 days) by hash, but only for JS connections from an already-loaded page. | A useful future transport for a JS verifier; does not load sites. |
| Local CA + MITM proxy | Yes. | Rejected: installing a CA that can sign anything is the opposite of the goal. |
| **Local KeyWitness gateway on `*.localhost`** | **Yes. Zero browser configuration.** | **Built.** Gives real people a working experience now. |
| Merkle Tree Certificates (Chrome plans) | Future | The adoption path for the transparency part; KeyWitness stays complementary (ADR-0002). |

Why `*.localhost`: browsers resolve every `*.localhost` name to the loopback interface without
DNS (RFC 6761, WHATWG URL / Chromium and Firefox behaviour) and treat it as a *secure context*.
So `http://shop.keywitness.test.localhost:7777/` needs no certificate, no proxy setting and no
hosts-file edit, and secure-context APIs keep working. We verified this with an unmodified
Chromium 159 (Chrome for Testing).

## 2. What a visitor does

1. Run the gateway (one binary or container): `keywitness-gateway --trust trust.json`.
   `trust.json` holds the log key, witness keys and quorum, like a browser's root store.
   It ships with the software and contains no per-site pins.
2. Open `http://<domain>.localhost:7777/`.

This is easier than installing a certificate: there is nothing to import and nothing to trust per site.
On first visit the gateway accepts the identity that ≥3 of 4 witnesses bound to the domain
after checking its DNS (`first-contact`). It then remembers it (`learned`) and follows only
delayed, publicly logged transfers.
Proxy mode also works: configure the gateway as an HTTP proxy (or PAC) and browse `http://<domain>/`.

## 3. What a site owner does

1. Create the identity: one command prints the DNS record to add,
   `_keywitness.<domain> TXT "keywitness1 id=<hex>"`. In the lab, `keywitness-recovery lab-init` does this.
2. Add that TXT record.
3. Run `keywitness-server` in front of any plain-HTTP app with `DOMAIN=<domain>` and `UPSTREAM=host:port`.
   It terminates TLS 1.3 with a raw public key, staples evidence, and rotates its key hourly
   through the controller quorum.

Compared with today's certificate setup there are no CSRs, chain files or renewal cron jobs,
and no expiry outages. The lab's site is an untouched `nginx:1.27-alpine`.

## 4. Demonstrated (reports/browser/)

| Check | Result |
|---|---|
| Chromium loads `shop.keywitness.test` through the gateway, page shows verification bar + identity | PASS (1-verified.png) |
| Visitor's DNS hijacked to the impostor (gateway on :7778) → refusal page, no impostor content, no bypass | PASS (2-hijacked.png) |
| Gateway status: recent verifications, learned identities | PASS (3-status.png) |

To try it from your own browser: `ssh -L 7777:127.0.0.1:7777 -L 7778:127.0.0.1:7778 <lab-host>`,
then open http://shop.keywitness.test.localhost:7777/ and http://shop.keywitness.test.localhost:7778/.
The gateways listen only on the lab host's 127.0.0.1; nothing is exposed publicly.

## 5. Honest limits

- **The gateway authenticates, not the browser.** The browser-to-gateway hop is plaintext
  over loopback. Malware on the user's machine can tamper with it, but such malware can also
  tamper with a browser.
- The browser's address bar shows `http://…localhost` and the browser's own lock icon is absent.
  The verification bar is injected into the page, so a site could imitate it on a non-gateway
  page. The gateway status page and the `x-keywitness-*` headers are the reliable indicators.
- Other local pages can send requests to the gateway (as with any localhost service). They cannot
  read responses because of CORS, and the gateway only issues verified requests to KeyWitness sites.
- Every request opens a new, freshly verified handshake (no pooling). That is simple and strict,
  but slower for asset-heavy pages.
- Cookies are scoped to `<domain>.localhost`, not `<domain>`. Sites with absolute `https://` links
  leave the gateway when followed.
- Real fix: native browser support (PLAN.md) or a browser-embedded verifier.
