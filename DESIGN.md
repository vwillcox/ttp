# ttp design

ttp replaces a reverse proxy manager such as Nginx Proxy Manager (NPM). It
publishes apps running on home machines with no inbound ports open at home,
post-quantum key exchange on every hop it controls, and certificates that
issue and renew themselves.

Status:
- Phases 0 and 1 are in production use: the Cloudflare client, ACME
  issuance and renewal, the cloudflared supervisor, connectors and
  `ttp service`.
- Most of phase 2 is built and in use: the write-capable web UI, with
  passkeys, Access token checks, live jobs and hot reload.
- Still to come in phase 2: the Mythic Beasts DNS provider and LAN split
  DNS.

## Goals

- Set up a site end to end from one place: DNS record, tunnel route, optional
  login screen, proxy route and certificate, through provider APIs
  (Cloudflare now, Mythic Beasts and others later).
- No open inbound ports at home. Every path to the internet is dialled out
  from home.
- Post-quantum key exchange (X25519MLKEM768) wherever either end is ours.
- Automatic Let's Encrypt issuance and renewal that keeps working as
  certificate lifetimes shrink.
- Carry over everything an NPM proxy host does (see the settings mapping).
- One Rust binary that runs on macOS, Linux and a Raspberry Pi.

## Non-goals

- Reimplementing Cloudflare's tunnel protocol (see below).
- Caching. Cloudflare caches at its edge; NPM's caching option is not carried over.
- A general WAF. Cloudflare's managed rules cover NPM's "block common exploits".
- NPM's TCP/UDP streams, redirection hosts, 404 hosts and access lists.
  Access lists are replaced by Cloudflare Access. Redirection hosts aren't
  imported, but a redirect site (see "Architecture") does their job.

## Architecture

One always-on machine is the **hub**. It runs:

- **ttp**: one Rust binary containing the TLS proxy, certificate store, ACME
  client, provider API clients, CLI and web UI.
- **cloudflared**: started and supervised by ttp.

On macOS, ttp runs as a LaunchAgent in the logged-in session; on Linux, as a
systemd user unit (`ttp service install`). See "Privilege split and the
macOS Keychain".

Other machines optionally run a **connector**: a cloudflared that ttp sets up
(`ttp connector bundle`, as a Docker container or a systemd unit), so their
apps stay on localhost instead of crossing the LAN as plain HTTP. A
connector's sites never pass through the hub: its cloudflared goes straight
to the local app, and Cloudflare's edge certificate covers the public side.
In phase 4 a connector can also run ttp in agent mode.

Every site picks one of three exposure modes:

**cloudflare**: public through Cloudflare Tunnel. Cloudflare terminates the outer TLS.

```
browser ──TLS (PQ)──▶ Cloudflare edge ══QUIC tunnel (PQ, dialled out)══▶ cloudflared ──TLS (loopback)──▶ ttp ──▶ app
                                       ╚══ or to a connector: cloudflared on another machine ──loopback──▶ app there
```

**vps** (phase 3): public through a small VPS that never sees plaintext.

```
browser ──TLS (PQ), end to end────────────────────────────────────────────────▶ ttp (decrypts here) ──▶ app
            carried by: VPS :443 (reads SNI only) ══QUIC tunnel (PQ, dialled out from home)══▶ ttp
```

**lan**: LAN only, nothing public. This is the default for imported sites.

```
LAN device ──TLS (PQ)──▶ ttp on a LAN address (local DNS points the name at the hub) ──▶ app
```

A hub site normally forwards to its `upstream`. A **redirect site** has a
`[site.redirect]` table instead, and the proxy answers every request itself,
which replaces an old site's `.htaccess` map once the site is deleted. Rules
are Rust `regex` patterns (linear time, so no ReDoS), tried in order against
the raw request path and optionally the query string. The first match's `to`
URL, with path captures expanded, goes out with the rule's or the site's
status (301 by default); with no match, the `default` target, or 404. The
query string is never carried over, like Apache's `QSD`. A target must be an
absolute http(s) URL that names its host itself, with captures only after
it, so a request can't choose where visitors are sent, and a capture group
the pattern lacks fails at load time rather than producing a wrong URL. Only
the hub's proxy can answer, so a redirect site must be on connector `hub`
and has no upstream. Otherwise it is an ordinary hub site (certificate,
`force_https`, HSTS, tunnel ingress, DNS). The web UI's Redirects page lists
a redirect site's rules, tests URLs against them and edits them. Each form
carries a fingerprint of the redirect section it was drawn from, and a
change is refused with 409 if the section differs in the config the hub
applies it to, since rule numbers shift on every add, move and delete.

### Why cloudflared stays a separate binary

The tunnel protocol (QUIC plus Cap'n Proto RPC, edge discovery, registration)
is Cloudflare's own, has no stable public spec, and changes with cloudflared
releases. A Rust reimplementation would break silently and miss the
post-quantum work Cloudflare ships in cloudflared. ttp supervises it instead:

- runs it with post-quantum and QUIC enforced (`--post-quantum`, `--protocol quic`), so a downgrade fails instead of quietly going classical;
- passes the tunnel token in the `TUNNEL_TOKEN` environment variable, never on the command line where `ps` shows it;
- restarts it on failure (backoff 1 s to 60 s) and checks its health from the metrics endpoint.

Verified against cloudflared's docs and source (2026.12.2):

- PQ key exchange is the default, with a classical fallback. `--post-quantum` removes the fallback and only works over QUIC.
- `--protocol auto` (the default) falls back to HTTP/2 when UDP is blocked, and HTTP/2 can't do PQ. ttp passes `--protocol quic` explicitly.
- `--token` reads `TUNNEL_TOKEN`. `--token-file` exists since 2025.4 (used by the connector's systemd unit).
- `--metrics` serves `/ready`: 200 with `readyConnections` above 0, otherwise 503.

The QUIC tunnel needs outbound UDP to Cloudflare on port 7844. If that's
blocked, strict PQ means the tunnel fails rather than silently downgrading.
That's by design.

## Post-quantum coverage

"PQ" here means the hybrid X25519MLKEM768 key exchange. It protects against
recording traffic now and decrypting it later with a quantum computer.
Certificate signatures are still classical everywhere in the public web PKI:
Let's Encrypt doesn't issue ML-DSA certificates, so no public hop has
post-quantum authentication yet.

| Hop | Key exchange | Authentication | Notes |
|---|---|---|---|
| Browser → Cloudflare edge | PQ when the browser supports it (current Chrome, Firefox, Safari). Cloudflare enables it by default. | Classical (Cloudflare's certificate) | Not under our control. |
| Cloudflare edge → cloudflared | PQ over QUIC. Strict, with no classical fallback, because ttp passes `--post-quantum --protocol quic`. | Classical | HTTP/2 transport can't do PQ; QUIC is required. |
| cloudflared → ttp | PQ: cloudflared (Go 1.24+) offers it by default and ttp prefers it. Confirmed in production; ttp logs the negotiated group per handshake at debug level. | Classical (Let's Encrypt ECDSA) | Loopback, never leaves the machine. |
| LAN client → ttp | PQ preferred with classical fallback. Set `pq = "require"` to refuse classical. | Classical (Let's Encrypt) | |
| ttp → backend | PQ preferred for `https://` upstreams if the backend supports it | Classical, or a private CA (mutual TLS) | Most backends are plain HTTP on loopback. Connectors keep those hops on loopback too. |
| Hub ↔ VPS relay (phase 3) | PQ over QUIC (quinn + rustls) | Pinned keys | The browser's TLS to home passes through untouched; the VPS sees only ciphertext. |

Plain WireGuard is not post-quantum unless a preshared key is added
(Rosenpass can rotate one). That's why the relay plan uses QUIC with rustls
instead.

Where we control both ends (a private CA for backends, the relay link), we
can go fully post-quantum with ML-DSA certificates: rustls 0.23.49 already
verifies ML-DSA signatures. This is an option for later.

The group order is pinned in `tls::provider()` rather than left to crate
defaults, so a dependency update can't silently drop the PQ preference.
`ttp pq-check host[:port]` shows what any TLS server actually negotiates.

## Security model

Implemented now:

- **No default certificate.** Certificates are chosen by SNI only; an unknown name fails the handshake instead of revealing which hostnames ttp serves.
- **421 on SNI/Host mismatch.** A request whose Host belongs to a different site than its TLS server name gets 421 Misdirected Request, so one site's connection can't reach another.
- **Cloudflare headers trusted only from loopback.** `cf-*` and `true-client-ip` are accepted only from `trusted_proxies` (cloudflared on loopback) and stripped from anyone else. The client IP comes from `CF-Connecting-IP` only when the peer is trusted.
- **Forwarding headers always rewritten.** `X-Forwarded-For/-Proto/-Host`, `X-Real-IP` and `Forwarded` are set by ttp, never passed through from clients. (Backends that check "the last X-Forwarded-For hop is a Cloudflare address" need changing to trust ttp instead, for example by its client certificate.)
- **Upstream TLS always verified.** There is deliberately no "skip verification" option. Use `upstream_tls.ca` for self-signed backends.
- **TLS 1.3 only by default. 0-RTT off** (early data can be replayed).
- CONNECT rejected. Hop-by-hop headers stripped both ways. Timeouts on the TLS handshake (10 s), request headers (30 s) and upstream connect (10 s).
- **Plain-HTTP visitors redirected.** When a site has `force_https` and a trusted peer (cloudflared) reports `CF-Visitor: {"scheme":"http"}`, ttp answers 308 to `https://`. Cloudflare's "Always Use HTTPS" zone setting isn't needed, so the API token needs no zone settings permission. This and HSTS apply to hub sites only: a connector's cloudflared goes straight to its upstream, so for connector sites they're zone settings in Cloudflare (`ttp check` and the web UI warn when a connector site sets them).
- **One bad certificate doesn't stop every site.** A site whose certificate is missing or can't be loaded is logged and skipped.
- **Only the hub's own sites are routed and certified by the hub.** Sites on another connector get no hub route and no ACME certificate.
- **API token in the OS keychain** (macOS Keychain, Secret Service on Linux), set with `ttp secret set`, never printed. ACME account keys are 0600 files under the data dir, one account per ACME directory.
- The config file is written atomically with mode 0600. It holds no secrets.
- **Web UI** (see the next section).

Planned:

- CAA records restricting issuance to Let's Encrypt (plus Cloudflare's CAs on proxied zones). DNSSEC on all zones.

### Web UI

The web UI can change DNS, Access, certificates and the config, so it gets
the strictest rules in ttp.

- **Where it listens.** On loopback (`127.0.0.1:7080`). The config refuses
  a non-loopback `ui.listen` unless `ui.allow_non_loopback` is set. To
  reach it remotely, publish it with `ui.public_host` through the hub's own
  tunnel.
- **Published only behind Cloudflare Access.** The config refuses
  `public_host` without `ui.access` (team domain and AUD tag). It also
  needs an enabled hub site for that host with `access = true` and upstream
  `ui.listen`.
  - ttp checks the `Cf-Access-Jwt-Assertion` token on every request for
    that host: RS256 against the team's published keys, issuer, audience,
    expiry and not-before.
  - The keys are cached for an hour. An unknown key id triggers a refetch,
    at most once a minute.
  - Access is the first gate, and the passkey session is the second.
- **Host allow-list against DNS rebinding.** It answers only to
  `localhost:<port>` and `127.0.0.1:<port>` on its own port (or on
  `ui.loopback_ports`), and to exactly `ui.public_host`.
- **Passkeys only** (WebAuthn, user verification required, via
  webauthn-rs). There are no passwords.
  - The first passkey, and every later one, is enrolled with a one-time
    code from `ttp ui enroll`. Only the code's SHA-256 is stored. It is
    valid for 10 minutes and one passkey, and five wrong tries void it.
  - Passkeys are bound to the address they were made on.
  - Sign-in and enrolment starts are rate-limited.
- **Sessions.** Cookies are `HttpOnly` and `SameSite=Strict`:
  `__Host-ttp` (`Secure`) on the public host, and `ttp_session_<port>` on
  loopback. They expire after 30 minutes idle (15 on loopback) or 12 hours.
- **Step-up.** Every state change needs a passkey confirmation from the
  last 5 minutes. That covers config saves, certificates, apply, move,
  remove, rollback and connector bundles.
  - Changes run one at a time, and a double submit shows the job already
    running. At most 8 jobs run at once.
- **Request checks.** Every POST needs the session's CSRF token and an
  `Origin` equal to the UI's own origin. Sign-in posts must be JSON.
  Cross-site subresource requests are refused (Fetch Metadata).
- **Self-protection.** The UI never edits `[ui]` or the site that
  publishes it. A user can't lock themselves out from the browser, or
  loosen the UI's own protection there.
- **Responses.** A strict Content-Security-Policy, nothing loaded from
  elsewhere, and no secret ever rendered. A connector bundle, which holds a
  tunnel token, is a one-time `no-store` download.
- **Audit log.** Sign-ins, enrolments, every change and every refusal go to
  `<data dir>/ttp/audit.jsonl`. It is 0600, rotated at 5 MB, and keeps
  three old files. The Activity page shows it.
- **Config writes.** A change is applied to a copy of the running config
  and validated, then its routes and certificates are built. Only then is
  it saved, atomically with mode 0600, and swapped in.
  - The previous file is kept in `config-history/` (the last 50).
  - `[server]` and `[ui]` changes take effect at the next restart.
  - SIGHUP reloads the file from disk.

### Least-privilege API credentials

Cloudflare API token (one token, scoped):

| Permission | Scope |
|---|---|
| Account › Cloudflare Tunnel › Edit | your account |
| Account › Access: Apps and Policies › Edit | your account |
| Zone › DNS › Edit | only the zones ttp manages |
| Zone › Zone › Read | the same zones |
| Zone › Analytics › Read | the same zones (optional: the web UI's Traffic pages) |

Never the Global API Key. Zone settings aren't needed: ttp redirects
plain-HTTP visitors and adds HSTS itself. Set an expiry and an IP filter
(your home IP) when creating it; if Cloudflare later rejects the token,
check first whether your home IP has changed. A token restricted to zones
can't list accounts, so ttp takes the account ID from the zones; it can also
be set as `cloudflare.account_id`.

Mythic Beasts (planned): a DNS API key restricted to the `_acme-challenge`
records of its domains, so a leaked key can't repoint them.

### Privilege split and the macOS Keychain

- The long-running hub (`ttp serve`) holds only the tunnel's run token, a 0600 file at `<data dir>/ttp/tunnels/<tunnel>.token`, plus the certificate keys. A run token can run that one tunnel and nothing else.
- The account-wide Cloudflare API token stays in the OS keychain. Management commands (`cloudflare apply`, `cert issue`) and certificate renewal use it. If `serve` finds no API token, it serves normally and logs that renewal is off.
- On macOS, SSH sessions can't use the login Keychain ("User interaction is not allowed"). So `ttp secret set cloudflare` must be run in Terminal on the Mac itself, and ttp runs as a LaunchAgent in the logged-in GUI session, where the Keychain is unlocked.
- A LaunchAgent starts only after a login. Without auto-login, nothing is served after a reboot until someone logs in.
- Management commands can run from another machine whose keyring holds the token (and which matches the token's IP filter); certificates and the tunnel token are then copied to the hub.

## Certificates

- **DNS-01, not HTTP-01.** With no inbound port 80, Let's Encrypt can't reach us over HTTP. DNS-01 also works for LAN-only names and wildcards.
- **ARI (RFC 9773).** ttp asks Let's Encrypt when to renew and falls back to renewing at two thirds of the lifetime.
- **Shrinking lifetimes.** Let's Encrypt moves to 64-day certificates on 10 Feb 2027 and 45-day certificates on 16 Feb 2028. Authorization reuse also shrinks (10 days, then 7 hours in 2028), so a DNS-01 challenge runs on almost every renewal. The DNS APIs must be reliable, and failures must alert. ttp uses the 45-day `tlsserver` profile by default.
- **DNS-PERSIST-01** (a standing TXT record, no DNS write access needed at renewal) would remove DNS credentials from the box after setup. It wasn't in production at Let's Encrypt as of mid-2026. Designed for, not depended on.
- ECDSA P-256 keys, a fresh one per certificate. Test against Let's Encrypt staging first: `ttp cert issue <site> --staging` writes to `<cert_dir>/staging/`, so it never replaces a real certificate.
- **Verified live (Dec 2026):** the `tlsserver` profile issues 45-day ECDSA certificates. Issuance takes about 40 s, most of it the 30 s propagation wait; several sites can be issued in parallel. The challenge TXT records are removed afterwards, including on failure.
- ACME accounts live per directory under `<data dir>/ttp/acme/<directory host>/account.json` (0600), so staging and production stay apart.
- Renewal: a random time inside the ARI window, re-checked at most every 6 hours, with backoff from 5 minutes up to 6 hours on failure.
- Store layout: `<cert_dir>/<first host>/fullchain.pem` and `key.pem`. The resolver is hot-swappable, so renewals take effect without a restart.
- On the cloudflare path, visitors see Cloudflare's edge certificate. ttp's Let's Encrypt certificates cover the cloudflared → ttp hop and direct LAN clients. On the vps path, visitors see ttp's certificate.
- A site that must stay out of Certificate Transparency logs (for example one using a Cloudflare Origin CA certificate) should use `cert = { source = "files", … }` instead of ACME.

## Cloudflare caveats

- Cloudflare decrypts traffic at its edge. For sites where that's unacceptable, use the vps path.
- Cloudflare's CDN terms restrict serving video and large files through its proxy, and the free plan caps request bodies at 100 MB. That rules out media streaming and large photo or file uploads on the cloudflare path. Decide per app.
- Tunnel hostnames need the zone's nameservers on Cloudflare. Domains on other DNS providers need the vps path, or their DNS moved to Cloudflare.
- After a DNS change, Cloudflare's edge takes 5–15 s before it uses the tunnel. Test after that.

## Migrating from another proxy

Move one low-risk site first (a canary), then the rest one at a time:

1. Issue the site's certificate via DNS-01, against staging first, then production.
2. `ttp cloudflare apply --host <a temporary test name>`: creates the tunnel and ingress and points only the test name at it, while the live record stays on the old proxy.
3. Run `ttp serve` on the hub and test the whole path through the test name: the page, `ttp pq-check`, and the request appearing in ttp's access log.
4. Show the exact DNS change and get approval. Then `ttp cloudflare apply --host <the real name>`: the old record is saved to a rollback file before it's replaced with a proxied CNAME to the tunnel.
5. Keep the old proxy's entry until you're happy, so `ttp cloudflare rollback <file>` restores the old path instantly.
6. Remove the temporary name. Until the planner deletes stale CNAMEs itself, roll back the test name's (empty) rollback file to delete its record.

For many sites: set the ingress for all of them first (tunnel-wide change only), test each one locally on the hub (`curl --resolve host:8443:127.0.0.1 https://host:8443/`), then move the DNS names one at a time, checking each with a tagged request that must show up in the access log.

## NPM settings and where they go

| NPM setting | In ttp |
|---|---|
| WebSockets support | `websockets = true` |
| Force SSL | `force_https`: ttp redirects plain-HTTP visitors itself (from `CF-Visitor`) |
| HSTS, HSTS subdomains | `hsts`, `hsts_subdomains` (2-year max-age, as NPM uses; hub sites only) |
| `proxy_buffering off` | Always the behaviour: ttp streams |
| `proxy_ssl_*` in custom config | `[site.upstream_tls]` (CA, client certificate and key, server name, SNI, minimum TLS) |
| Block common exploits | Cloudflare WAF managed rules |
| Cache assets | Cloudflare edge cache |
| Access lists | Cloudflare Access (`access = true`) |

`ttp import-npm` reads NPM's `database.sqlite` read-only and writes a config
with every site as `lan`; change each site's exposure as you move it.

## Phases

- **0 (done)**: config schema, post-quantum TLS proxy core (routing, streaming, WebSockets, upstream mutual TLS), NPM importer, `pq-check`.
- **1 (done, in production)**:
  - The Cloudflare API client: tunnels, tunnel ingress config, DNS records,
    Access apps and policies.
  - A read-only planner, and apply with rollback files.
  - ACME DNS-01 through Cloudflare DNS, with ARI.
  - The cloudflared supervisor and connector bundles (Docker or systemd).
  - `ttp service install|uninstall|status`.
  - A read-only web dashboard.
- **2 (mostly done)**: the web UI's write actions.
  - Done:
    - Passkey (WebAuthn) sign-in, with passkeys enrolled from one-time
      codes printed by the CLI.
    - `SameSite=Strict` session cookies, CSRF tokens and exact-Origin
      checks, a 5-minute passkey step-up for every change, and an audit
      log.
    - Publishing on its own hostname through the hub tunnel, with
      Cloudflare Access in front. ttp checks the Access JWT as well as the
      passkey session.
    - Site flows that mirror the CLI: add, edit, enable or disable,
      remove, and move. Move goes: certificate, plan, confirm, apply
      (rollback file first), then verify with a tagged request. Each
      rollback file gets a Roll back button.
    - Live job logs over server-sent events.
    - Config saves from the UI: validated, atomic, versioned, and
      hot-reloaded without a restart. SIGHUP reloads the file.
    - Connector setup from the UI, with the bundle as a one-time download.
    - The planner deletes the tunnel CNAMEs of removed hosts, with
      rollback files.
    - `cloudflare apply --tunnel-only`.
  - Still to do: the Mythic Beasts DNS provider, and LAN split-DNS
    management.
- **3**: VPS relay in the same binary (`ttp relay`): QUIC with X25519MLKEM768 via quinn and rustls, SNI passthrough, PROXY protocol v2 for client addresses. Media apps that should be public.
- **4**: ttp agent mode on connectors, hub failover, DNS-PERSIST-01.

## Code map

| File | What it does |
|---|---|
| `src/config.rs` | TOML schema and safe defaults (`exposure = "lan"`, TLS 1.3, loopback listener), `[acme]`, `[cloudflare]`, `[ui]` and `[[connector]]` sections, validation, atomic 0600 save |
| `src/tls.rs` | Crypto provider with the pinned PQ group order, server and upstream TLS configs, certificate store and hot-swappable SNI resolver, the `pq-check` probe |
| `src/proxy.rs` | Listener, host routing, request forwarding, WebSocket tunnelling, header policy, plain-HTTP redirect; `build()`, `start()` and `run()` |
| `src/redirect.rs` | Redirect sites: compiles and checks `[site.redirect]` rules and picks each request's target |
| `src/import_npm.rs` | Reads NPM's `database.sqlite` read-only (routing columns only, never credential fields) and maps proxy hosts to sites |
| `src/secrets.rs` | Credentials in the OS keychain; a `Secret` type whose Debug output is redacted |
| `src/dns.rs` | The `Dns01` trait every DNS provider implements for ACME challenges |
| `src/acme.rs` | Let's Encrypt via instant-acme: accounts, profiles, DNS-01, ARI, certificate files, the renewal loop |
| `src/cloudflare/mod.rs` | Cloudflare API client: accounts, zones, tunnels, ingress, DNS records, Access apps; implements `Dns01` |
| `src/cloudflare/plan.rs` | Read-only live state and the planner that turns the config into changes |
| `src/cloudflare/analytics.rs` | Requests per hostname, hour, country and status from the GraphQL Analytics API |
| `src/cloudflare/apply.rs` | Applies changes in a safe order, writes rollback files before any DNS replacement, and rolls back |
| `src/tunnel.rs` | Finds and supervises cloudflared, tunnel token files, connector bundles (docker compose, systemd) |
| `src/service.rs` | LaunchAgent and systemd unit generation, install, uninstall and status |
| `src/hub.rs` | The running hub: current config (validate, save with history, hot reload, SIGHUP), cloudflared status, jobs, the access-log tap |
| `src/visits.rs` | Requests per site, hour and country: ttp's own lasting counts (SQLite), Cloudflare's, and the totals drawn from either |
| `src/jobs.rs` | Background jobs with a live, replayable log for the UI |
| `src/verify.rs` | Tagged-request checks that a hostname reaches the right machine through its tunnel, post-quantum |
| `src/ops.rs` | Operations shared by the CLI and the web UI: serve, issue, plan, apply, rollback, move, remove, host filters, tunnel tokens, connector bundles |
| `src/web/mod.rs` | The web UI (axum + maud): router, host/Origin/CSRF/Fetch-Metadata middleware, security headers |
| `src/web/access.rs` | Cloudflare Access JWT verification with cached, refreshed team keys |
| `src/web/auth.rs`, `login.rs` | Passkeys (webauthn-rs), enrolment codes, sessions, step-up; the sign-in and enrolment endpoints |
| `src/web/handlers.rs`, `forms.rs`, `pages.rs`, `view.rs` | Pages and forms: sites, Cloudflare plan, rollback, connectors, jobs, activity |
| `src/web/traffic.rs` | The Traffic pages and their server-drawn SVG charts |
| `src/web/backend.rs`, `hub_backend.rs` | What the UI may ask of the hub (config edits, jobs), and its implementation over `Hub` |
| `src/web/audit.rs`, `limit.rs`, `store.rs`, `tar.rs` | Audit log, rate limits, owner-only state files, the bundle `.tar` |
| `src/main.rs` | CLI |

CLI (global `--config <file>`, default `<platform config dir>/ttp/ttp.toml`):

| Command | Purpose |
|---|---|
| `ttp serve` | Run the hub: proxy, cloudflared for the hub tunnel, certificate renewal, web UI |
| `ttp ui [--listen ADDR]` | Run only the web UI, read-only |
| `ttp ui enroll [--name LABEL]` | Print a one-time code for enrolling a passkey |
| `ttp service install\|uninstall\|status` | Run `ttp serve` as a LaunchAgent (macOS) or systemd user unit (Linux) |
| `ttp check` | Validate the config, load certificates and build upstream TLS without serving |
| `ttp sites` | List sites |
| `ttp import-npm <db> [--npm-data DIR] [--force]` | Import NPM proxy hosts; every site starts as `lan` |
| `ttp pq-check <host[:port]> [--sni NAME] [--ca FILE] [--require-pq]` | Show the negotiated key exchange; exits 2 if it isn't post-quantum |
| `ttp secret set\|check\|delete <cloudflare\|mythic-beasts>` | Manage credentials in the OS keychain; `set` checks a Cloudflare token before saving it |
| `ttp cert issue <site> [--staging]` | Issue a site's certificate now via DNS-01 |
| `ttp cloudflare status` | Account, zones, tunnels and ttp's Access apps (read-only) |
| `ttp cloudflare traffic` | Requests per site over the last 7 days, from Cloudflare's analytics (read-only) |
| `ttp cloudflare plan [--connector NAME]` | Show what `apply` would change (read-only) |
| `ttp cloudflare apply [--connector NAME] [--host H]... [--tunnel-only] [--yes]` | Make the changes; `--host` limits DNS/Access changes to those names, `--tunnel-only` skips them |
| `ttp cloudflare rollback <file> [--yes]` | Restore DNS records from a rollback file |
| `ttp cloudflare tunnel-token [--connector NAME] [--out FILE]` | Save a tunnel's run token to a 0600 file |
| `ttp connector bundle <name> --out DIR` | Write a connector bundle for another machine |

`examples/ttp.example.toml` is a commented example config.

## Open questions

1. **Media apps:** per app, vps, VPN-only (Tailscale or WireGuard) or Cloudflare anyway?
2. **Domains on other DNS providers:** move their DNS to Cloudflare, or wait for the vps path?
3. **VPS provider for phase 3.**
4. **LAN split DNS:** which resolver ttp should manage (router, Pi-hole, others), and how to keep IPv6 answers local.
5. **Hub reboots on macOS:** a LaunchAgent needs a login. Recommend auto-login, or support a LaunchDaemon with a secret store that doesn't need the login Keychain?
6. **More than one UI user:** roles (view-only, sites-only), or keep one user with several passkeys?
7. **Pinning upstream client certificates:** when a backend trusts ttp by its client certificate, match by subject (survives re-issue) or by fingerprint?
