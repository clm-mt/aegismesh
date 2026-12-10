"use strict";
const basis = { "first-contact": "First visit: the witnesses and the ordinary certificate system both agreed.",
  learned: "Remembered identity. Certificate authorities are not consulted for this site.",
  pinned: "Built-in identity. Certificate authorities are not consulted for this site." };
(async () => {
  const tabId = (await browser.tabs.query({ active: true, currentWindow: true }))[0].id;
  const s = await browser.runtime.sendMessage({ kind: "tab", tabId });
  const out = document.getElementById("out");
  const el = (t, c, txt) => { const e = document.createElement(t); if (c) e.className = c; e.textContent = txt; return e; };
  out.textContent = "";
  if (!s || !s.v) { out.append(el("h1", "", "Not an AegisMesh site"), el("p", "", "Ordinary certificate checks apply.")); return; }
  const v = s.v;
  if (!v.ok) { out.append(el("h1", "bad", `${s.host} was refused`), el("p", "", v.explain || v.error)); return; }
  out.append(el("h1", "ok", `${s.host} verified`), el("p", "", "This site's key is the one its public, witness-confirmed identity authorises. A different key is refused, even if a certificate authority vouches for it."));
  const dl = document.createElement("dl");
  for (const [k, val] of [["Identity", v.identity], ["Witnesses", `${v.witnesses} independent signatures`], ["Key", v.key_kind], ["Proof age", `${v.evidence_age} s`], ["Basis", basis[v.trust_basis] || v.trust_basis]])
    dl.append(el("dt", "", k), el("dd", "", val));
  out.append(dl);
})();
