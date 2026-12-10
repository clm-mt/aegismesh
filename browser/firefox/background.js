// KeyWitness for Firefox. For hosts with an KeyWitness identity (built-in list, learned, or announced by
// the "KeyWitness" response header (legacy "KeyWitness" too)), the server's certificate key must be one the identity authorises.
// Every other site is untouched.
"use strict";
const PRELOAD = ["keywitness.clm.mt"];  // built-in KeyWitness sites
const PROOF_TTL = 20000, VERDICT_TTL = 20000;
let verify, trustJson, state = "";
const proofs = new Map();    // host -> {at, b64}
const verdicts = new Map();  // host|certSha256 -> {at, v}
const tabState = new Map();  // tabId -> {host, v}

const ready = (async () => {
  const [wasm, trust, saved] = await Promise.all([
    fetch(browser.runtime.getURL("keywitness_verify.wasm")).then(r => r.arrayBuffer()),
    fetch(browser.runtime.getURL("trust.json")).then(r => r.text()),
    browser.storage.local.get("state"),
  ]);
  verify = await loadKeyWitnessVerifier(wasm);
  trustJson = trust;
  state = saved.state || "";
})();

function learnedHosts() {
  try { return Object.keys(JSON.parse(state).pins || {}); } catch { return []; }
}
const isKeyWitnessHost = h => PRELOAD.includes(h) || learnedHosts().includes(h);

function b64(bytes) {
  let s = ""; const u = new Uint8Array(bytes);
  for (let i = 0; i < u.length; i += 0x8000) s += String.fromCharCode.apply(null, u.subarray(i, i + 0x8000));
  return btoa(s);
}

async function proof(host) {
  const c = proofs.get(host);
  if (c && Date.now() - c.at < PROOF_TTL) return c.b64;
  // The proof is self-authenticating (witness signatures), so how it is fetched does not matter.
  let r = await fetch(`https://${host}/.well-known/keywitness`, { cache: "no-store", credentials: "omit" });
  if (r.status === 404) r = await fetch(`https://${host}/.well-known/keywitness`, { cache: "no-store", credentials: "omit" });  // legacy path
  const buf = r.ok ? await r.arrayBuffer() : new ArrayBuffer(0);
  const b = b64(buf.byteLength <= 262144 ? buf : new ArrayBuffer(0));
  proofs.set(host, { at: Date.now(), b64: b });
  return b;
}

async function check(host, sec) {
  const leaf = sec.certificates && sec.certificates[0];
  if (!leaf || !leaf.rawDER) return { ok: false, error: "NoCertificate", explain: "The site sent no certificate to check." };
  const key = host + "|" + leaf.fingerprint.sha256;
  const c = verdicts.get(key);
  if (c && Date.now() - c.at < VERDICT_TTL) return c.v;
  let evidence = "";
  try { evidence = await proof(host); } catch (e) { /* verifier reports NoEvidence */ }
  const v = verify({
    host, cert: b64(leaf.rawDER), evidence, trust_json: trustJson, state,
    webpki_ok: sec.state === "secure" && !sec.isUntrusted && !sec.isDomainMismatch && !sec.isNotValidAtThisTime,
  });
  if (typeof v.state === "string") {
    if (v.state !== state) { state = v.state; browser.storage.local.set({ state }); }
    delete v.state;
  }
  verdicts.set(key, { at: Date.now(), v });
  return v;
}

function show(tabId, host, v) {
  if (tabId < 0) return;
  tabState.set(tabId, { host, v });
  paint(tabId, host, v);
}

function paint(tabId, host, v) {
  const icon = v ? (v.ok ? "verified" : "refused") : "idle";
  browser.browserAction.setIcon({ tabId, path: `icons/${icon}.svg` });
  browser.browserAction.setTitle({ tabId, title: !v ? "KeyWitness: not a KeyWitness site"
    : v.ok ? `KeyWitness: ${host} verified (${v.witnesses} witnesses)` : `KeyWitness: ${host} refused` });
}

browser.webRequest.onHeadersReceived.addListener(async (d) => {
  if (d.originUrl && d.originUrl.startsWith(browser.runtime.getURL(""))) return {};  // our own proof fetches
  const url = new URL(d.url);
  if (url.protocol !== "https:" || ["/.well-known/keywitness", "/.well-known/keywitness"].includes(url.pathname)) return {};
  await ready;
  const host = url.hostname.toLowerCase();
  const announced = (d.responseHeaders || []).some(h => ["keywitness", "keywitness"].includes(h.name.toLowerCase()));
  if (!isKeyWitnessHost(host) && !announced) {
    if (d.type === "main_frame") show(d.tabId, host, null);
    return {};
  }
  let v;
  try {
    const sec = await browser.webRequest.getSecurityInfo(d.requestId, { certificateChain: false, rawDER: true });
    v = await check(host, sec);
  } catch (e) {
    // Fail closed: a KeyWitness host is never shown unverified.
    v = { ok: false, error: "InternalError", explain: "The KeyWitness check could not run: " + e };
  }
  if (d.type === "main_frame") show(d.tabId, host, v);
  if (v.ok) return {};
  if (d.type === "main_frame") {
    const q = new URLSearchParams({ host: url.host, why: v.explain || v.error || "", code: v.error || "" });
    return { redirectUrl: browser.runtime.getURL("refused.html?" + q) };
  }
  return { cancel: true };
}, { urls: ["https://*/*"] }, ["blocking", "responseHeaders"]);

// Firefox resets per-tab button state when a navigation commits (after our check ran): paint again.
browser.tabs.onUpdated.addListener((tabId, change, tab) => {
  const s = tabState.get(tabId);
  if (!s || !tab.url) return;
  let host = "";
  try { host = new URL(tab.url).hostname; } catch { /* about: pages */ }
  if (host === s.host || tab.url.startsWith(browser.runtime.getURL("refused.html"))) paint(tabId, s.host, s.v);
  else if (change.url) { tabState.delete(tabId); paint(tabId, "", null); }
});
browser.tabs.onRemoved.addListener(id => tabState.delete(id));
browser.runtime.onMessage.addListener((m) => m && m.kind === "tab" ? Promise.resolve(tabState.get(m.tabId) || null) : undefined);
