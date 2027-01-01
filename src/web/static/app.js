// ttp web UI. Read-only pages work without this script; passkey sign-in,
// passkey confirmation for DNS changes and live job logs need it. It talks
// to this server alone (CSP connect-src 'self').
"use strict";

(() => {
  const csrf = () => {
    const m = document.querySelector('meta[name="csrf-token"]');
    return m ? m.content : "";
  };

  // --- base64url <-> ArrayBuffer (WebAuthn JSON uses unpadded base64url)
  const b64uToBuf = (s) => {
    const b64 = s.replace(/-/g, "+").replace(/_/g, "/");
    const bin = atob(b64 + "===".slice((b64.length + 3) % 4));
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out.buffer;
  };
  const bufToB64u = (buf) => {
    const bytes = new Uint8Array(buf);
    let bin = "";
    for (const b of bytes) bin += String.fromCharCode(b);
    return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  };

  const postJson = async (url, body) => {
    const r = await fetch(url, {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json", Accept: "application/json", "X-CSRF-Token": csrf() },
      body: JSON.stringify(body || {}),
    });
    let data = {};
    try {
      data = await r.json();
    } catch (_) {
      data = {};
    }
    if (!r.ok) throw new Error(data.error || "the server said " + r.status);
    return data;
  };

  const creationOptions = (o) => {
    const pk = o.publicKey;
    pk.challenge = b64uToBuf(pk.challenge);
    pk.user.id = b64uToBuf(pk.user.id);
    (pk.excludeCredentials || []).forEach((c) => (c.id = b64uToBuf(c.id)));
    return o;
  };
  const requestOptions = (o) => {
    const pk = o.publicKey;
    pk.challenge = b64uToBuf(pk.challenge);
    (pk.allowCredentials || []).forEach((c) => (c.id = b64uToBuf(c.id)));
    return o;
  };
  const registrationJson = (cred) => ({
    id: cred.id,
    rawId: bufToB64u(cred.rawId),
    type: cred.type,
    response: {
      attestationObject: bufToB64u(cred.response.attestationObject),
      clientDataJSON: bufToB64u(cred.response.clientDataJSON),
      transports: cred.response.getTransports ? cred.response.getTransports() : undefined,
    },
    extensions: cred.getClientExtensionResults ? cred.getClientExtensionResults() : {},
  });
  const assertionJson = (cred) => ({
    id: cred.id,
    rawId: bufToB64u(cred.rawId),
    type: cred.type,
    response: {
      authenticatorData: bufToB64u(cred.response.authenticatorData),
      clientDataJSON: bufToB64u(cred.response.clientDataJSON),
      signature: bufToB64u(cred.response.signature),
      userHandle: cred.response.userHandle ? bufToB64u(cred.response.userHandle) : null,
    },
    extensions: cred.getClientExtensionResults ? cred.getClientExtensionResults() : {},
  });

  const supported = () => window.PublicKeyCredential && navigator.credentials;
  const say = (el, text, bad) => {
    if (!el) return;
    el.textContent = text;
    el.dataset.state = bad ? "bad" : "";
  };

  // An assertion against /<start>, finished at /<finish>.
  const assert = async (start, finish, extra) => {
    const { flow, options } = await postJson(start);
    const cred = await navigator.credentials.get(requestOptions(options));
    if (!cred) throw new Error("no passkey was used");
    return postJson(finish, Object.assign({ flow, credential: assertionJson(cred) }, extra || {}));
  };

  // --- sign in
  const loginBtn = document.getElementById("login");
  if (loginBtn) {
    const status = document.getElementById("login-status");
    const box = document.getElementById("login-box");
    loginBtn.addEventListener("click", async () => {
      if (!supported()) return say(status, "This browser can't use passkeys.", true);
      loginBtn.disabled = true;
      say(status, "Waiting for your passkey…");
      try {
        const r = await assert("/auth/login/start", "/auth/login/finish", { next: box.dataset.next || "/" });
        window.location.assign(r.next || "/");
      } catch (e) {
        say(status, e.name === "NotAllowedError" ? "Cancelled." : String(e.message || e), true);
        loginBtn.disabled = false;
      }
    });
  }

  // --- enrol
  const enrolForm = document.getElementById("enrol-form");
  if (enrolForm) {
    const status = document.getElementById("enrol-status");
    enrolForm.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      if (!supported()) return say(status, "This browser can't use passkeys.", true);
      const button = enrolForm.querySelector("button");
      button.disabled = true;
      say(status, "Checking the code…");
      try {
        const code = document.getElementById("enrol-code").value;
        const { flow, options } = await postJson("/enroll/start", { code });
        say(status, "Create the passkey when your browser asks…");
        const cred = await navigator.credentials.create(creationOptions(options));
        if (!cred) throw new Error("no passkey was made");
        const r = await postJson("/enroll/finish", { flow, credential: registrationJson(cred) });
        window.location.assign(r.next || "/");
      } catch (e) {
        say(status, e.name === "NotAllowedError" ? "Cancelled." : String(e.message || e), true);
        button.disabled = false;
      }
    });
  }

  // --- passkey confirmation before every change. The server checks it
  // regardless; the page only skips asking while a recent one is still
  // good for another half minute.
  const loadedAt = Date.now();
  const stepUpMeta = document.querySelector('meta[name="step-up-left"]');
  const stepUpLeft = () =>
    stepUpMeta ? Number(stepUpMeta.content || 0) - (Date.now() - loadedAt) / 1000 : 0;

  document.querySelectorAll("form[data-step-up]").forEach((form) => {
    form.addEventListener("submit", async (ev) => {
      if (form.dataset.confirmed === "1" || stepUpLeft() > 30) return;
      ev.preventDefault();
      ev.stopImmediatePropagation();
      const button = form.querySelector('button[type="submit"]');
      if (!supported()) {
        window.alert("Confirming with a passkey needs a browser that supports passkeys.");
        return;
      }
      if (button) button.disabled = true;
      try {
        await assert("/auth/step-up/start", "/auth/step-up/finish");
        form.dataset.confirmed = "1";
        if (button) button.disabled = false;
        form.requestSubmit ? form.requestSubmit(button || undefined) : form.submit();
      } catch (e) {
        if (button) button.disabled = false;
        if (e.name !== "NotAllowedError") window.alert("Not confirmed: " + String(e.message || e));
      }
    });
  });

  // --- one submit per click: a double click doesn't post twice
  document.querySelectorAll('form[method="post"]').forEach((form) => {
    form.addEventListener("submit", (ev) => {
      if (ev.defaultPrevented) return;
      if (form.dataset.sent === "1") {
        ev.preventDefault();
        return;
      }
      form.dataset.sent = "1";
      // Allow a retry if the page is still here a while later (e.g. a download).
      window.setTimeout(() => delete form.dataset.sent, 4000);
    });
  });

  // --- live job log
  const log = document.getElementById("job-log");
  if (log && log.dataset.running === "1" && window.EventSource) {
    log.textContent = "";
    const src = new EventSource("/jobs/" + encodeURIComponent(log.dataset.job) + "/events");
    src.addEventListener("line", (e) => {
      const atEnd = log.scrollTop + log.clientHeight >= log.scrollHeight - 8;
      log.append(e.data + "\n");
      if (atEnd) log.scrollTop = log.scrollHeight;
    });
    src.addEventListener("done", (e) => {
      src.close();
      let d = {};
      try {
        d = JSON.parse(e.data);
      } catch (_) {
        d = {};
      }
      const state = document.getElementById("job-state");
      if (state) {
        const badge = document.createElement("span");
        badge.className = "badge " + (d.ok ? "ok" : "bad");
        badge.textContent = d.ok ? "done" : "failed";
        state.replaceChildren(badge);
      }
      const summary = document.getElementById("job-summary");
      if (summary) summary.textContent = d.summary || "";
    });
    // A reconnect would replay the whole log: reload the page instead.
    src.onerror = () => {
      src.close();
      window.setTimeout(() => window.location.reload(), 3000);
    };
  }

  // --- site form: force_https/HSTS are applied by the hub's proxy only, so
  // they're disabled (and not posted) when the site is on a connector. The
  // server ignores them for connector sites either way.
  document.querySelectorAll("select[data-hub-switch]").forEach((sel) => {
    const form = sel.form;
    if (!form) return;
    const sync = () => {
      const onHub = sel.value === "hub";
      form.querySelectorAll("input[data-hub-only]").forEach((box) => {
        box.disabled = !onHub;
      });
      form.querySelectorAll("[data-hub-only-note]").forEach((note) => {
        note.hidden = onHub;
      });
    };
    sel.addEventListener("change", sync);
  });

  // --- tunnel status on the dashboard
  const value = document.getElementById("tunnel-status");
  if (value) {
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
  }

  // --- traffic: the browser's timezone, country names and chart tooltips
  const tz = String(-new Date().getTimezoneOffset());
  document.cookie = "ttp_tz=" + tz + "; Path=/; SameSite=Strict";
  const drawn = document.querySelector("[data-tz]");
  if (drawn && drawn.dataset.tz !== tz && sessionStorage.getItem("ttp-tz") !== tz) {
    // Drawn for another timezone: once is enough, even if cookies are off.
    sessionStorage.setItem("ttp-tz", tz);
    window.location.reload();
  }
  if (window.Intl && Intl.DisplayNames) {
    const names = new Intl.DisplayNames(["en"], { type: "region" });
    document.querySelectorAll("[data-country]").forEach((el) => {
      try {
        el.textContent = names.of(el.dataset.country);
      } catch (_) {
        // Not a region code: leave it as it is.
      }
    });
  }
  document.querySelectorAll("svg.chart").forEach((svg) => {
    const tip = document.createElement("div");
    tip.className = "tip";
    tip.hidden = true;
    document.body.append(tip);
    svg.addEventListener("pointermove", (ev) => {
      const col = ev.target.closest("[data-tip]");
      tip.hidden = !col;
      if (!col) return;
      tip.textContent = col.dataset.tip;
      tip.style.left = Math.max(4, Math.min(ev.clientX + 12, window.innerWidth - tip.offsetWidth - 8)) + "px";
      tip.style.top = Math.max(4, ev.clientY - 38) + "px";
    });
    svg.addEventListener("pointerleave", () => (tip.hidden = true));
  });
})();
