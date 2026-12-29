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
- shows everything on a **read-only web dashboard** bound to loopback.

> Status: early but in daily use. The CLI is complete for Cloudflare. The
> dashboard is read-only for now. See [Limitations and roadmap](#limitations-and-roadmap).

## How it works

```
browser ──TLS (PQ)──▶ Cloudflare edge ──tunnel, QUIC (PQ, strict)──▶ cloudflared ──TLS 1.3 (PQ)──▶ ttp ──▶ app
                                                                     (on the hub)                 127.0.0.1:8443
```

- **The hub** is the machine running `ttp serve`. It runs the proxy, a
  supervised cloudflared for the hub's tunnel, certificate renewal and the
  dashboard. Apps on the hub are reached over loopback.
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
- **Dashboard.** It is loopback-only unless you explicitly allow otherwise,
  and checks the `Host` header against DNS rebinding. Responses carry a
  strict CSP, and it accepts GET and HEAD only.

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
- `access` (needs `cloudflare.access_emails`).
- `notes`, a list of free text.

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
ttp serve                      # proxy + cloudflared + renewal + dashboard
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

**7. Look at the dashboard.**

```sh
ttp ui                         # dashboard only: http://127.0.0.1:7080/
# on a remote hub, where serve already runs it:
ssh -L 7080:127.0.0.1:7080 hub.example.net    # then open http://localhost:7080/
```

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
6. Remove the test hostname from the config. For now, delete its record by
   rolling back its own rollback file, which restores nothing and deletes
   the CNAME.

## Connectors

A connector is a machine that runs only cloudflared, with a tunnel named
`<prefix>-<connector>`. Declare it with `[[connector]]`, point sites at it
with `connector = "<name>"`, and write upstreams as that machine sees them.

```sh
# create the tunnel and its ingress, but no DNS yet: a --host that matches
# none of your sites filters out every DNS change
ttp cloudflare apply --connector nas --host none.invalid
ttp connector bundle nas --out ./nas-bundle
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

## macOS notes

- **The Keychain isn't available over SSH.** SSH sessions get "User
  interaction is not allowed". Run `ttp secret set cloudflare` in
  Terminal on the Mac itself.
- **Run `serve` as a LaunchAgent** in your logged-in session, so it can
  read the login Keychain for renewal. Put `/opt/homebrew/bin` on its
  `PATH` so it finds cloudflared.
- **LaunchAgents start only after you log in.** If auto-login is off,
  nothing is served after a reboot until someone logs in.

## Command reference

`-c, --config <file>` works with every command.

| Command | What it does |
|---|---|
| `ttp serve` | Run the hub: proxy, cloudflared for the hub tunnel, renewal and dashboard |
| `ttp ui [--listen <addr>]` | Run only the read-only dashboard (default `127.0.0.1:7080`) |
| `ttp check` | Validate config, certificates and upstream TLS settings without serving |
| `ttp sites` | List configured sites |
| `ttp cert issue <site> [--staging]` | Issue or re-issue a site's certificate now (DNS-01) |
| `ttp cloudflare status` | Account, zones, tunnels and ttp's Access apps (read-only) |
| `ttp cloudflare plan [--connector <name>]` | What `apply` would change; default connector `hub` (read-only) |
| `ttp cloudflare apply [--connector <name>] [--host <host>]... [--yes]` | Make the planned changes; DNS replacements saved for rollback first |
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

- **The dashboard is read-only.** Adding and changing sites from the browser
  will come with login (passkeys), CSRF protection and an audit log.
- **The Mythic Beasts DNS provider isn't built yet.** The `mythic-beasts`
  secret name is reserved for it. Today only Cloudflare zones can get
  certificates and tunnel records.
- **`cloudflare plan` doesn't delete records for removed hosts.** If you
  remove a hostname from the config, its tunnel CNAME stays until you
  delete it (see step 6 of the migration).
- **`exposure = "vps"` isn't built yet.** That's for sites that must not
  pass through Cloudflare, e.g. large video streams that Cloudflare's
  terms restrict.
- **The config isn't reloaded live.** Restart `serve` after editing it.
  Renewed certificates *are* swapped in without a restart.

See [DESIGN.md](DESIGN.md) for the design and the reasoning behind it.

## Licence

Licensed under either of [Apache License 2.0](LICENSE-APACHE) or
[MIT](LICENSE-MIT), at your option. Contributions are accepted under the
same terms.
