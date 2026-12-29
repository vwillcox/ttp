// ttp dashboard: progressive enhancement only. Every page works without
// this script. It talks to this server alone (CSP connect-src 'self').
"use strict";

(() => {
  const value = document.getElementById("tunnel-status");
  if (!value) return;
  const sub = document.getElementById("tunnel-sub");

  const show = (state, label, detail) => {
    value.dataset.state = state;
    const link = document.createElement("a");
    link.href = "/cloudflare";
    link.textContent = label;
    value.replaceChildren(link);
    if (sub && detail) sub.textContent = detail;
  };

  value.textContent = "checking…";
  fetch("/api/tunnel", { headers: { Accept: "application/json" }, credentials: "same-origin" })
    .then((r) => (r.ok ? r.json() : Promise.reject(new Error(String(r.status)))))
    .then((s) => show(String(s.state), String(s.label), String(s.detail || "")))
    .catch(() => show("none", "unavailable", ""));
})();
