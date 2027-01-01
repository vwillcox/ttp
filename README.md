# ttp

**A tunnel-first, post-quantum reverse proxy manager.** ttp publishes the
web apps you run at home without opening a single inbound port. It is meant
to replace Nginx Proxy Manager. It is one Rust binary that:

- creates and supervises **Cloudflare Tunnels**: cloudflared dials out from
  your machines, so the router needs no port forwards;
- keeps **Cloudflare DNS** and **Cloudflare Access** in step with a single
  TOML file. It shows a plan first and saves a rollback file before every
  DNS replacement;
- gets **Let's Encrypt** certificates by DNS-01 (no port 80) and renews them
  on time using ARI;
- runs a **TLS 1.3 reverse proxy** that prefers the post-quantum key
  exchange **X25519MLKEM768**, picks certificates by SNI only, and verifies
  every upstream TLS connection;
- keeps API tokens in the **OS keychain**, never in config files;
- has a **web UI** for adding, moving and removing sites. It signs you in
  with passkeys, and can be published on its own hostname behind
  Cloudflare Access.

> Status: early but in daily use. The CLI and the web UI are complete for
> Cloudflare. See [Limitations and roadmap](#limitations-and-roadmap).

## How it works

```
browser ──TLS (PQ)──▶ Cloudflare edge ──tunnel, QUIC (PQ, strict)──▶ cloudflared ──TLS 1.3 (PQ)──▶ ttp ──▶ app
                                                                     (on the hub)                 127.0.0.1:8443
```

- **The hub** is the machine running `ttp serve`. It runs the proxy, a
  supervised cloudflared for the hub's tunnel, certificate renewal and the
  web UI. Apps on the hub are reached over loopback.
- **Connectors** are other machines, such as a NAS or a Raspberry Pi. They
  run only cloudflared, from a bundle that ttp generates. Their tunnel goes
  straight to the local app, and Cloudflare's edge certificate covers those
  hostnames.
- **Exposure is set per site.** `cloudflare` publishes the site through a
  tunnel. `lan` serves it on the hub's listen addresses only. `vps` is
  planned.

### Which hops are post-quantum

| Hop | Key exchange | Notes |
|---|---|---|
| Browser → Cloudflare | X25519MLKEM768 when the browser supports it | Recent Chrome, Firefox, Edge and Safari do. |
| Cloudflare → cloudflared | X25519MLKEM768, **strict** | ttp runs cloudflared with `--post-quantum --protocol quic`. There is no classical fallback. |
| cloudflared → ttp | X25519MLKEM768 | ttp offers it first. `pq = "require"` refuses anything else. |
| ttp → app | Whatever the app supports | Usually loopback or a private CA. Check with `ttp pq-check`. |

Certificate *signatures* are still classical (ECDSA). The public web PKI has
no post-quantum certificates yet. What ttp protects against is
"record now, decrypt later".

## Security model

- **No inbound ports.** Tunnels dial out. The proxy listens on
  `127.0.0.1:8443` by default.
- **SNI-only certificates.** There is no default certificate, so a
  handshake for an unknown name fails. A request whose `Host` doesn't match
  the SNI gets **421**.
- **Header hygiene.** `CF-*` headers are trusted only from
  `trusted_proxies` (loopback by default, i.e. cloudflared) and stripped
  from everyone else. `X-Forwarded-For`, `X-Forwarded-Proto`,
  `X-Forwarded-Host` and `X-Real-IP` are always rewritten, never passed
  through.
- **Verified upstream TLS.** HTTPS upstreams are checked against the public
  roots or a private CA you name. ttp can present a client certificate
  (mutual TLS) and verify a fixed server name.
- **TLS 1.3 only** by default, with 0-RTT off. Handshakes time out after
  10 s and request headers after 30 s.
- **Least privilege at runtime.** The long-running `serve` process needs
  only the tunnel's run token, kept in a 0600 file. The account-wide API
  token stays in the keychain, for management commands and renewal.
- **Rollback before change.** Before any DNS record is replaced, the old
  record is written to a rollback file (0600).
  `ttp cloudflare rollback <file>` restores it.
- **Web UI.** It listens on loopback only, unless you set
  `ui.allow_non_loopback`. To reach it from elsewhere, publish it on its own
  hostname behind Cloudflare Access (see [Web UI](#web-ui)). Its protections:
  - It answers only to its own `localhost` and `127.0.0.1` port and to
    `ui.public_host`, which blocks DNS rebinding.
  - On the public hostname it checks the Cloudflare Access token itself on
    every request: RS256 signature, issuer, audience and expiry.
  - Sign-in is by passkey, with user verification required. There are no
    passwords.
  - Every change needs a passkey confirmation from the last 5 minutes, and
    changes run one at a time.
  - Every POST must carry the session's CSRF token and come from the UI's
    exact origin.
  - Cookies are `HttpOnly` and `SameSite=Strict`, with a `__Host-` prefix on
    the public hostname.
  - Responses carry a strict CSP, and nothing is loaded from other sites.
  - No secret is ever shown.
  - Every change and sign-in is written to an audit log
    (`<data dir>/ttp/audit.jsonl`, 0600).

## Requirements

- **A recent stable Rust** (1.88 or later, edition 2024), from [rustup.rs](https://rustup.rs).
- **cloudflared 2025.4 or later** on the hub (`brew install cloudflared`, or
  [Cloudflare's packages](https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/downloads/)).
  ttp looks in `$TTP_CLOUDFLARED`, then `PATH`, then the usual Homebrew and
  system locations. Connectors can use the Docker image instead.
- **A Cloudflare account** with your zones on it. The free plan works.
- **A Cloudflare API token** with exactly these permissions:

  | Scope | Permission |
  |---|---|
  | Account | Cloudflare Tunnel · Edit |
  | Account | Access: Apps and Policies · Edit |
  | Zone (only the zones ttp manages) | DNS · Edit |
  | Zone (the same zones) | Zone · Read |
  | Zone (the same zones) | Analytics · Read (optional, for the [Traffic pages](#web-ui)) |

  Create it at *My Profile → API Tokens → Create Custom Token*. Give it an
  **expiry date**. If your home IP is stable, add a **client IP address
  filter** for it too. The token can't change zone settings, so ttp itself
  redirects plain-HTTP visitors to HTTPS.

## Install

```sh
git clone https://github.com/vwillcox/ttp.git
cd ttp
cargo install --path .        # installs ~/.cargo/bin/ttp
# or: cargo build --release && cp target/release/ttp ~/.local/bin/
```

The config lives at `<config dir>/ttp/ttp.toml`. That's `~/.config/ttp/ttp.toml`
on Linux and `~/Library/Application Support/ttp/ttp.toml` on macOS. Pass
`--config <file>` to use another file. ttp keeps its state under
`<data dir>/ttp/`: `certs/`, `acme/` (ACME accounts), `rollback/` and
`tunnels/` (tunnel token files).

## Quick start

**1. Store the API token in the keychain.** You type it yourself; it is
never written to disk or shown again.

```sh
ttp secret set cloudflare      # hidden prompt; checks the token with Cloudflare first
ttp secret check cloudflare    # shows the token's status and expiry, never its value
```

On a hub nobody watches, you can keep it in an owner-only file instead
(`ttp secret set cloudflare --file`, or `ttp secret move-to-file cloudflare`
to move an existing one). It goes in `<data dir>/ttp/secrets/` (0600). When
the file exists it is used instead of the keychain. The trade-off: any
process running as your user can read it.

**2. Write the config.** A complete example:

```toml
[server]
listen = ["127.0.0.1:8443"]   # cloudflared connects here; nothing listens publicly
pq = "prefer"                 # or "require": X25519MLKEM768 only
min_tls = "1.3"

[acme]
directory = "production"      # "staging" while testing, or an ACME directory URL
profile = "tlsserver"         # Let's Encrypt's 45-day profile (the default)
contact = ["mailto:admin@example.com"]

[cloudflare]
account_id = "0123456789abcdef0123456789abcdef"  # optional; found from your zones if omitted
tunnel_prefix = "ttp"                            # tunnels are named <prefix>-<connector>
access_emails = ["you@example.com"]              # who may log in to sites with access = true

[ui]
listen = "127.0.0.1:7080"

# Another machine that runs only cloudflared (see "Connectors").
[[connector]]
name = "nas"
description = "Storage box in the cupboard"

# An app on the hub itself, reached over loopback.
[[site]]
name = "wiki"
hosts = ["wiki.example.com"]
upstream = "http://127.0.0.1:3000"
exposure = "cloudflare"
websockets = true
hsts = true

# An app published by the "nas" connector. The upstream is written from the
# connector's point of view; the hub never sees this traffic.
[[site]]
name = "photos"
hosts = ["photos.example.com"]
upstream = "http://127.0.0.1:2342"
exposure = "cloudflare"
connector = "nas"
access = true                 # Cloudflare Access login in front of it

# LAN only: served by the hub on server.listen, nothing published.
[[site]]
name = "printer"
hosts = ["printer.example.net"]
upstream = "http://192.0.2.20:80"
exposure = "lan"
enabled = false
```

Site options:
- `connector` (default `"hub"`), `enabled` (default true), `websockets` and
  `force_https` (default true; redirects visitors who used plain HTTP).
- `hsts` and `hsts_subdomains`.
- `force_https`, `hsts` and `hsts_subdomains` are applied by the hub's proxy,
  so they have no effect on a connector site (cloudflared there goes straight
  to the upstream). Use Cloudflare's Always Use HTTPS and HSTS zone settings
  for those; `ttp check` and the web UI warn when they're set. Saving a
  connector site in the web UI turns them off, which clears the warning.
- `access` (needs `cloudflare.access_emails`).
- `notes`, a list of free text.
- `[site.redirect]`, which makes the site answer with redirects instead of
  proxying. See [Redirect sites](#redirect-sites).

An HTTPS upstream with a private CA and a client certificate, and a site
that uses certificate files you manage yourself:

```toml
[[site]]
name = "shop"
hosts = ["shop.example.com", "www.shop.example.com"]
upstream = "https://127.0.0.1:9443"
exposure = "cloudflare"

[site.upstream_tls]
ca = "/etc/ttp/shop/origin-ca.pem"          # trust only this CA for the upstream
client_cert = "/etc/ttp/shop/client.pem"    # and show this certificate to it
client_key = "/etc/ttp/shop/client.key"
server_name = "origin.shop.internal"        # name to verify, if not the upstream host
sni = false                                  # don't send SNI (nginx's default for upstreams)
min_tls = "1.3"

[[site]]
name = "files"
hosts = ["files.example.com"]
upstream = "http://127.0.0.1:8090"
exposure = "lan"
cert = { source = "files", cert = "/etc/ttp/files/fullchain.pem", key = "/etc/ttp/files/key.pem" }
```

**3. Check it.**

```sh
ttp check     # validates the config, certificates and upstream TLS files
ttp sites     # one line per site
```

**4. Get certificates.** Try staging first. Its certificates are untrusted
and kept apart under `<cert_dir>/staging/`, so they never replace a real one.

```sh
ttp cert issue wiki --staging
ttp cert issue wiki
```

Using ttp's ACME account means accepting the CA's subscriber agreement.
Only the hub's own sites need certificates. A connector's sites are covered
by Cloudflare's edge certificate, and `cert issue` will say so.

**5. Plan, then apply.** `plan` is read-only. `apply` asks before it
changes anything, unless you pass `--yes`.

```sh
ttp cloudflare status                     # account, zones, tunnels, ttp's Access apps
ttp cloudflare plan                       # the hub's tunnel, ingress, DNS and Access changes
ttp cloudflare apply --host wiki.example.com
```

`--host` can be repeated. It limits the DNS and Access changes to those
hostnames; tunnel and ingress changes are always made. When an existing
record is replaced, the old one is saved first, and the path is printed:

```
done: wiki.example.com → <tunnel-id>.cfargotunnel.com (rollback: ~/.local/share/ttp/rollback/20270101T120000Z-wiki.example.com.json)
```

**6. Run the hub.**

```sh
ttp cloudflare tunnel-token    # saves the hub tunnel's token where serve looks (0600)
ttp serve                      # proxy + cloudflared + renewal + web UI
```

`serve` starts cloudflared when a hub site uses `exposure = "cloudflare"`. It
reads the token file first, and falls back to fetching the token with the
API token. Renewal runs only if the API token is in this session's keychain;
otherwise ttp logs a warning and keeps serving. To run it in the
background, install it as a service with the binary and config you want it
to use:

```sh
ttp service install    # macOS: LaunchAgent local.ttp.hub, Linux: systemd user unit ttp.service
ttp service status
ttp service uninstall
```

On macOS, run `ttp service install` in the logged-in desktop session (e.g.
Terminal), once the certificates and tunnel token are in place: a
LaunchAgent can read the login Keychain, and starts at login. Logs go to
`~/Library/Logs/ttp/ttp.log` (macOS) or the journal (`journalctl --user -u ttp`).

**7. Open the web UI.** `serve` runs it on `127.0.0.1:7080`. Enrol a
passkey with a one-time code; run this yourself, on the hub:

```sh
ttp ui enroll --name laptop    # prints a code for one passkey, valid 10 minutes
# on a remote hub, forward the port first:
ssh -L 7080:127.0.0.1:7080 hub.example.net    # then open http://localhost:7080/enroll
```

From then on you can add and move sites in the browser. See [Web UI](#web-ui).

## Web UI

The UI inside `ttp serve` covers everyday work, so you need the CLI only
for setup: the API token, the first passkey and the service.

- **Sites.** Add, edit, enable, disable and remove sites. The form checks
  the same rules as `ttp check`. Each save keeps the previous config in
  `<data dir>/ttp/config-history/` (the last 50) and reloads routes and
  certificates without a restart.
- **Redirects.** A [redirect site](#redirect-sites)'s **Edit rules** button
  opens its Redirects page. It lists every rule with its note, and its
  tester says which rule a URL matches and where it goes. In `serve` you
  can add, edit, move and delete rules there, and change the default
  target and status. Each change is checked and saved like any other edit.
  A change from a page that is out of date is refused, because rule numbers
  may have moved: the rules changed in another tab or in the file since it
  was opened.
- **Traffic.** A panel for every site with its requests over the last 24
  hours or 7 days, the countries they came from and any server errors. Each
  site's own page adds requests per hour, the time of day, kinds of answer
  the server
  errors (what was requested, and whether the app, ttp or Cloudflare failed)
  and, for hub sites, the latest requests. There are two sources:
  - *Cloudflare's analytics*, used for sites published through Cloudflare
    when the API token has **Analytics · Read**. They cover connector sites
    and what Cloudflare's edge answers itself. Busy zones are estimated from
    a sample. They're fetched at most every 5 minutes.
  - *ttp's own counts*, for every request the hub's proxy answers. They
    start when you first run a version with this page, and are kept for 90
    days in `<data dir>/ttp/traffic.sqlite` (0600): counts per site, hour,
    country and kind of answer, with no addresses. For server errors only,
    the path is kept too, without its query string (the last 5,000). The latest
    requests do show addresses, and are kept in memory only.

  Countries are Cloudflare's estimate. Times follow your browser's timezone.
- **Certificates.** Issue or re-issue a site's certificate, with a live
  log.
- **Move to tunnel.** This is the canary flow, in one job:
  1. It shows the plan first.
  2. It issues the certificate if needed, then sets the tunnel and its
     ingress.
  3. It checks the site through ttp, then switches DNS, saving rollback
     files first.
  4. It sends tagged requests until one appears in the hub's access log,
     and checks the visitor-side key exchange is post-quantum.
- **Remove.** Takes the site out of the config and the tunnel's ingress,
  and deletes its tunnel CNAMEs and Access login. Rollback files are saved
  first.
- **Cloudflare.** The live plan. You can apply it for every host, for
  chosen hosts, or for the tunnel only.
- **Rollback.** A Roll back button for every rollback file.
- **Connectors.** Add a connector, then download its bundle as a `.tar`.
  The bundle holds the tunnel token, so the download needs a fresh passkey
  confirmation and is never cached.
- **Jobs.** Long jobs stream their log live. The Activity page shows the
  audit log.

`ttp ui` on its own serves the same pages read-only, for when `serve`
isn't running. Edits to `[server]` or `[ui]` take effect on the next
restart, and the UI says when one is due.

**If you edit the config file by hand while `serve` runs,** make `serve`
reload it before you save anything in the UI. The UI writes the config it
is running, so its next save would replace your edit. The replaced file is
kept in `config-history/`. To reload:

```sh
launchctl kill SIGHUP gui/$(id -u)/local.ttp.hub    # macOS LaunchAgent
systemctl --user kill -s HUP ttp                    # Linux user unit
```

### Passkeys

There are no passwords. Each passkey is enrolled with a one-time code,
printed by the CLI on the hub:

```sh
ttp ui enroll --name phone
```

Open `/enroll` on the address the passkey is for, enter the code, and let
the browser create the passkey. The code is valid for 10 minutes and for one
passkey. Five wrong tries void it.

A passkey works only on the address it was made on. Enrol one for
`localhost` and another for the public hostname, if you publish the UI.
Sessions end after 30 minutes idle (15 on localhost), or 12 hours in all.

### Publishing the UI on its own hostname

To use the UI from anywhere, publish it through the hub's tunnel behind
Cloudflare Access. ttp then checks Access's token on every request, as well
as your passkey session. You need a Zero Trust team domain: Zero Trust →
Settings → Team name, e.g. `example.cloudflareaccess.com`.

1. Add a site for the UI:

   ```toml
   [[site]]
   name = "ttp-ui"
   hosts = ["ttp.example.com"]
   upstream = "http://127.0.0.1:7080"   # must be ui.listen
   exposure = "cloudflare"
   access = true                         # needs cloudflare.access_emails
   hsts = true
   ```

2. Issue its certificate and apply:

   ```sh
   ttp cert issue ttp-ui
   ttp cloudflare apply --host ttp.example.com
   ```

   This creates the Access application, the CNAME and the ingress rule.
3. Run `ttp cloudflare status`. It prints the Access application's `aud=`
   tag. Add it to `[ui]`:

   ```toml
   [ui]
   public_host = "ttp.example.com"
   access = { team_domain = "example.cloudflareaccess.com", aud = "<aud from cloudflare status>" }
   ```

4. Restart `serve`, then run `ttp ui enroll` again. Open
   `https://ttp.example.com/enroll`, sign in to Access with an address from
   `cloudflare.access_emails`, and enrol a passkey for that hostname.

The Access allow-list is separate from your Cloudflare account. Any address
on it that can receive the one-time PIN works.

The config refuses to load if `public_host` is set without `access`. It also
refuses unless `public_host` is served by an enabled hub site with
`access = true` and upstream `ui.listen`. The UI never edits `[ui]` or that
site, so it can't cut itself off or loosen its own protection.

## Status feed

A small read-only feed of how every site is doing, for a dashboard elsewhere
in the house. [HomeCanvas](https://gethomecanvas.com)'s ttp widget reads it.
It is off until you add a section with this machine's address on your
network:

```toml
[status]
listen = "192.168.1.10:7443"   # a private address or loopback; anything else is refused
check_every = 60               # seconds between checks (the default)
```

Restart `serve`, then print the connection code and paste it into the
dashboard:

```sh
ttp status code          # the address, the feed's certificate fingerprint and a token
ttp status code --new    # the same with a new token; older codes stop working at once
```

`GET /v1/status`, with the token as a bearer token, answers with JSON. For
each site it gives:
- whether it's up, and if not, why: its app doesn't answer, it answers with
  an error, the hub's tunnel is down, or its certificate is no good;
- how long its last check took, and since when it has been up or down;
- the days left on its certificate;
- its requests and server errors in the last hour and day.

ttp asks a hub site's app for `/` directly, and a connector's site by its
public name. A site that fails is asked again 5 seconds later before it's
called down. Any answer below 500 counts as up. Some connector sites can't be
checked from the hub, and are given as `unknown`: ones that aren't published
through Cloudflare, ones with only wildcard names, and ones behind Access,
whose login answers even when the app is gone. Requests are counted in
memory from when `serve` starts, and only for the hub's own sites: a
connector's visitors never pass through ttp.

The feed is separate from the web UI and can change nothing. It uses TLS 1.3
with a certificate of its own, and says nothing about visitors or about where
the apps are. The code lets whoever has it read the feed, so treat it like a
password. A ttp from before the feed refuses a config with a `[status]`
section: take it out before going back to one.

## Migrating from Nginx Proxy Manager

Import NPM's sites from a **copy** of its database. ttp opens it read-only
and writes the result to the config file (`--force` overwrites an existing one):

```sh
ttp import-npm ./database.sqlite --npm-data ./npm-data-copy
```

Every imported site starts as `exposure = "lan"`, so nothing is published
until you choose. Settings that need a human decision are written as
`notes`. NPM's `proxy_ssl_*` custom settings become `upstream_tls`.

Then move one site at a time, starting with a **canary** that only you use:

1. Add a temporary second hostname to the site, e.g.
   `ttp-test.example.com`, and issue its certificate.
2. `ttp cloudflare apply --host ttp-test.example.com` creates the tunnel,
   its ingress and only the test record. The live record is untouched.
3. Start `ttp serve` and test the whole path on the test name. Run
   `ttp pq-check ttp-test.example.com`, `curl` it, and watch ttp's access log.
4. Read `ttp cloudflare plan`, which shows the exact replacement, e.g.
   `REPLACE A 203.0.113.10 (proxied) with proxied CNAME → tunnel ttp-hub`.
   Then `ttp cloudflare apply --host wiki.example.com`.
5. **Keep the old NPM entry** until you're happy. If anything is wrong,
   `ttp cloudflare rollback <file> --yes` puts the old record back in
   seconds.
6. Remove the test hostname from the config and run
   `ttp cloudflare apply --host ttp-test.example.com`. The plan deletes the
   test CNAME, since no site uses it any more, and saves a rollback file
   first.

In the web UI, **Move to tunnel** does steps 2 to 4 for a site in one job.
It shows the plan first, and asks for your passkey before changing
anything.

## Connectors

A connector is a machine that runs only cloudflared, with a tunnel named
`<prefix>-<connector>`. Declare it with `[[connector]]`, point sites at it
with `connector = "<name>"`, and write upstreams as that machine sees them.

```sh
# create the tunnel and its ingress, but no DNS or Access changes yet
ttp cloudflare apply --connector nas --tunnel-only
ttp connector bundle nas --out ./nas-bundle    # or download it from the web UI's Connectors page
```

The bundle contains:
- `docker-compose.yml`, with host networking so `127.0.0.1` upstreams work,
  plus `.env` (0600) holding the token;
- `ttp-connector-<name>.service`, a systemd unit that loads the token as a
  credential from `/etc/ttp/connector-<name>.token`;
- a `README.md`.

Both run cloudflared with `--post-quantum --protocol quic`. **The bundle
contains the tunnel token:** copy it over SSH and keep it private. Once
cloudflared reports ready on the connector, run
`ttp cloudflare apply --connector nas` to switch DNS.

## Redirect sites

A site can answer every request with a redirect instead of proxying. Use
one to keep an old site's URLs working after you delete it, in place of its
`.htaccess` rewrite map. This one sends an old WordPress blog's permalinks
to a new blog:

```toml
[[site]]
name = "old-blog"
hosts = ["example.org", "www.example.org"]
exposure = "cloudflare"                  # no upstream; the connector stays "hub"

[site.redirect]
default = "https://blog.example.org/"    # where unmatched requests go; without it, 404
status = 301                             # the default; 302, 303, 307 and 308 also work

# /2019/05/17/hello-world/, and its /amp/ page, go to /post/hello-world
[[site.redirect.rule]]
path = '^/\d{4}/\d{2}/\d{2}/([a-z0-9-]+)(?:/.*)?$'
to = "https://blog.example.org/post/$1"

# the short link /?p=123
[[site.redirect.rule]]
path = '^/$'
query = '(?:^|&)p=123(?:&|$)'
to = "https://blog.example.org/post/hello-world"
note = "the old short link"
```

How the rules work:
- They are tried in order, and the first match wins.
- `path` is a regular expression in the Rust `regex` crate's syntax. It runs
  in linear time, so no pattern can be made to hang (no ReDoS). It is
  matched against the raw request path, with the leading `/` and
  percent-encoding as the client sent it. Anchor it with `^...$` unless you
  mean a partial match. Put patterns in single quotes (TOML literal
  strings), so backslashes stay as written.
- `query` is optional. It must also match, against the query string without
  the `?`. A request with no query counts as an empty one.
- The query string is never copied to the target, like Apache's `QSD` flag.
  `/?p=123&utm_source=x` goes to `https://blog.example.org/post/hello-world`.
- `to` is an absolute `http://` or `https://` URL. `$1`, `${1}` and
  `${name}` insert the path's captures, but only after the host, so the host
  can never come from the request. `$$` is a literal `$`. `$1a` means the
  group named `1a`; write `${1}a` instead. A reference to a group the pattern
  doesn't have is refused when the config loads.
- `status` can also be set per rule.
- `note` is optional free text saying what the rule is for. The web UI shows
  it next to the rule.

Otherwise a redirect site works like any hub site. It must stay on
connector `"hub"`, since only the hub's proxy answers redirects, and it has
no `upstream` or `upstream_tls`. It needs its certificate
(`ttp cert issue old-blog`); `force_https` and `hsts` apply; and
`ttp cloudflare apply` or the web UI's **Move to tunnel** sets its tunnel
ingress and DNS.

`ttp sites` and the web UI show a summary, e.g. "redirects: 2 rules,
otherwise https://blog.example.org/". In the web UI, the site's **Edit
rules** button opens its Redirects page (see [Web UI](#web-ui)). There you
can look through the rules, test a URL against them, and add, edit, move
and delete rules. Its settings change the default target (blank for 404)
and the status. The site's **Edit** form covers its hostnames, exposure and
other settings. It has no upstream or connector fields, and saving it keeps
the rules. Move to tunnel, Disable and Remove work as for any site. The UI's
**Add site** makes proxy sites only, so make a new redirect site in the
config file.

Before switching DNS, check a few old URLs through the hub:

```sh
curl -sS -o /dev/null -w '%{http_code} %{redirect_url}\n' \
  --resolve www.example.org:8443:127.0.0.1 https://www.example.org:8443/2019/05/17/hello-world/amp/
# 301 https://blog.example.org/post/hello-world
```

## macOS notes

- **The Keychain isn't available over SSH.** SSH sessions get "User
  interaction is not allowed". Run `ttp secret set cloudflare` in
  Terminal on the Mac itself.
- **Every update asks for Keychain access again.** macOS ties a Keychain
  item to the exact build allowed to read it, unless the binary is signed
  with an Apple-issued certificate; a self-signed one doesn't help. ttp
  waits for the "Always Allow" click (the web UI says so) and renewals
  pause meanwhile. On a hub you update often, run
  `ttp secret move-to-file cloudflare` once to stop the prompts.
- **Run `serve` as a LaunchAgent** in your logged-in session, so it can
  read the login Keychain for renewal. Put `/opt/homebrew/bin` on its
  `PATH` so it finds cloudflared.
- **LaunchAgents start only after you log in.** If auto-login is off,
  nothing is served after a reboot until someone logs in.

## Command reference

`-c, --config <file>` works with every command.

| Command | What it does |
|---|---|
| `ttp serve` | Run the hub: proxy, cloudflared for the hub tunnel, renewal and the web UI |
| `ttp ui [--listen <addr>]` | Run only the web UI, read-only (default `127.0.0.1:7080`) |
| `ttp ui enroll [--name <label>]` | Print a one-time code (valid 10 minutes) for enrolling one passkey |
| `ttp check` | Validate config, certificates and upstream TLS settings without serving |
| `ttp sites` | List configured sites |
| `ttp cert issue <site> [--staging]` | Issue or re-issue a site's certificate now (DNS-01) |
| `ttp cloudflare status` | Account, zones, tunnels and ttp's Access apps (read-only) |
| `ttp cloudflare traffic` | Requests per site over the last 7 days, from Cloudflare's analytics (read-only) |
| `ttp cloudflare plan [--connector <name>]` | What `apply` would change; default connector `hub` (read-only) |
| `ttp cloudflare apply [--connector <name>] [--host <host>]... [--tunnel-only] [--yes]` | Make the planned changes; DNS replacements and deletions saved for rollback first. `--tunnel-only`: tunnel and ingress only, no DNS or Access |
| `ttp cloudflare rollback <file> [--yes]` | Put back the DNS records saved in a rollback file |
| `ttp cloudflare tunnel-token [--connector <name>] [--out <file>]` | Save a tunnel's run token to a 0600 file (default: where `serve` looks) |
| `ttp connector bundle <name> --out <dir>` | Write the Docker / systemd bundle for a connector machine |
| `ttp import-npm <db> [--npm-data <dir>] [--force]` | Import proxy hosts from NPM's `database.sqlite` |
| `ttp secret set\|check\|delete <cloudflare\|mythic-beasts> [--no-verify]` | Manage credentials in the OS keychain (`--no-verify` is for `set`) |
| `ttp pq-check <host[:port]> [--sni <name>] [--ca <file>] [--require-pq]` | Show whether a TLS server negotiates a post-quantum key exchange |
| `ttp service install\|uninstall\|status` | Run `serve` in the background as a LaunchAgent (macOS) or systemd user unit (Linux) |

Logs use `RUST_LOG`; the default is `ttp=info`. Each request is logged at
info level under the `ttp::access` target. `RUST_LOG=ttp=info,ttp::proxy=debug`
also logs the key exchange negotiated on each connection.

## Use with Claude Code

This repository is also a Claude Code plugin. Its `ttp` skill teaches
Claude to install and operate ttp safely:
- it always plans first and shows you the exact DNS change;
- it applies only after your yes, starting with a canary;
- it never asks for or handles your tokens.

```
/plugin marketplace add vwillcox/ttp
/plugin install ttp@ttp
```

Without the plugin system, copy the skill into place:

```sh
mkdir -p ~/.claude/skills && cp -r skills/ttp ~/.claude/skills/ttp
```

## Limitations and roadmap

- **The Mythic Beasts DNS provider isn't built yet.** The `mythic-beasts`
  secret name is reserved for it. Today only Cloudflare zones can get
  certificates and tunnel records.
- **`exposure = "vps"` isn't built yet.** That's for sites that must not
  pass through Cloudflare, e.g. large video streams that Cloudflare's
  terms restrict.
- **Some settings need a restart.** Site changes take effect live: those
  made in the web UI, and those made in the file once `serve` gets a
  SIGHUP. Changes to
  `[server]` (listen addresses, TLS policy, trusted proxies) and `[ui]`
  take effect on the next restart. Renewed certificates are swapped in
  without one.
- **One user.** The UI has no roles. Everyone with an enrolled passkey can
  change everything.
- **LAN split DNS isn't managed yet.** For `exposure = "lan"` sites, you
  point the names at the hub in your own resolver.

See [DESIGN.md](DESIGN.md) for the design and the reasoning behind it.

## Licence

Licensed under either of [Apache License 2.0](LICENSE-APACHE) or
[MIT](LICENSE-MIT), at your option. Contributions are accepted under the
same terms.
