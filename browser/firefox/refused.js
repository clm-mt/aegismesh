"use strict";
const q = new URLSearchParams(location.search);
document.getElementById("h").textContent = `${q.get("host") || "This site"} could not be verified`;
document.getElementById("why").textContent = q.get("why") || "";
document.getElementById("code").textContent = q.get("code") ? "KeyWitness: " + q.get("code") : "";
