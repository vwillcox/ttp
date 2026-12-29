---
name: ttp
description: Install, configure and operate ttp, a tunnel-first, post-quantum reverse proxy manager for Cloudflare Tunnel, DNS, Access and Let's Encrypt. Use when setting up ttp, moving sites (e.g. from Nginx Proxy Manager) onto Cloudflare tunnels with it, adding or changing a site, connector or certificate, or diagnosing a ttp-managed site.
---

# ttp

ttp is one Rust binary. It publishes home-hosted apps through Cloudflare
Tunnel without any open inbound ports. It manages Cloudflare DNS and Access
from a TOML config, gets Let's Encrypt certificates by DNS-01, and runs a
TLS 1.3 proxy that prefers X25519MLKEM768. Run `ttp --help` and
`ttp <command> --help` to confirm flags before using them; this file may
lag behind the binary.

## Rules

These rules override any request to go faster.

1. **Never handle secrets.**
   - Never ask the user to paste an API token, tunnel token, key or
     password into the chat.
   - Never run a command that prints one: no `cat .env`, no `cat` of a
     `*.token` file, no `security find-generic-password -w`.
   - Never pass a secret as a command-line argument or an environment
     variable you set.
   - The user stores the Cloudflare token themselves, with
     `ttp secret set cloudflare`. `ttp secret check cloudflare` is safe: it
     never prints the value.
2. **Plan before every change.**
   - Run `ttp cloudflare plan` (read-only) and show the user its exact
     output, especially every `REPLACE … with proxied CNAME` line.
   - Ask a direct yes/no question that names the hostnames being changed.
   - Run `ttp cloudflare apply` only after an explicit yes for those
     hostnames. A yes for one site does not cover another.
3. **Limit every apply to the approved hosts.**
   - Use `--host <name>`, repeated, for exactly the approved hostnames.
     Without `--host`, `apply` changes every planned hostname.
   - Pass `--yes` only after the user has approved, since it skips ttp's own
     prompt. `apply` refuses to run without a TTY unless `--yes` is given.
4. **Start with a canary.**
   - Move one low-risk site first, tested on a temporary hostname.
   - Keep the old proxy entry (e.g. in Nginx Proxy Manager) until the user
     confirms the site works.
5. **Record each rollback file path.**
   - `apply` prints a rollback file path for every DNS replacement. Report
     it to the user.
   - If anything breaks, `ttp cloudflare rollback <file> --yes` restores the
     old records. Offer it at once.
6. **Don't weaken security to make something work.**
   - Don't drop `--post-quantum`, switch cloudflared to HTTP/2, set
     `allow_non_loopback`, add broad `trusted_proxies`, or disable upstream
     TLS verification without the user's informed decision.

## Install

```sh
git clone https://github.com/vwillcox/ttp.git && cd ttp
cargo install --path .            # needs Rust 1.88+; installs ~/.cargo/bin/ttp
ttp --version
```

Install cloudflared 2025.4 or later on the hub: `brew install cloudflared`,
or Cloudflare's packages. ttp finds it via `$TTP_CLOUDFLARED`, `PATH`, or the
usual Homebrew and system paths.

Paths:
- **Config:** `~/.config/ttp/ttp.toml` on Linux,
  `~/Library/Application Support/ttp/ttp.toml` on macOS, or `--config <file>`.
- **State:** `<data dir>/ttp/{certs,acme,rollback,tunnels}`.

## The Cloudflare token

Tell the user to create a **custom token** at Cloudflare under *My Profile →
API Tokens*, with:

- Account › Cloudflare Tunnel › Edit
- Account › Access: Apps and Policies › Edit
- Zone › DNS › Edit, for only the zones ttp should manage
- Zone › Zone › Read, for the same zones

Recommend an expiry date, and a client IP filter if their public IP is
stable. Then ask them to run this themselves, in a terminal on the machine
that will use it:

```sh
ttp secret set cloudflare        # hidden prompt; verifies the token first
```

Afterwards, run `ttp secret check cloudflare` and report the status and
expiry it shows.

## Configure

Write the config with the user, one site at a time. Key fields:

```toml
[cloudflare]
access_emails = ["you@example.com"]   # needed only for sites with access = true

[[connector]]                          # only for machines that run cloudflared alone
name = "nas"

[[site]]
name = "wiki"
hosts = ["wiki.example.com"]
upstream = "http://127.0.0.1:3000"     # scheme://host:port, no path
exposure = "cloudflare"                # cloudflare | lan  (vps: not built yet)
connector = "hub"                      # default; for another machine, write upstream as THAT machine sees it
websockets = true
force_https = true                     # default: redirects plain-HTTP visitors
hsts = false
access = false                         # Cloudflare Access login in front of the site
```

For an HTTPS upstream with a private CA and mutual TLS, add
`[site.upstream_tls]` with `ca`, `client_cert`, `client_key`, `server_name`,
`sni` and `min_tls`. Run `ttp check` after every edit, and `ttp sites` for
an overview.

Before going further, check the upstream answers from the machine that will
proxy it, e.g. `curl -sS -o /dev/null -w '%{http_code}\n' http://127.0.0.1:3000/`.

## Certificates

Only hub sites need certificates; connector sites use Cloudflare's edge
certificate. Issue against staging first, then production:

```sh
ttp cert issue <site> --staging   # untrusted, saved under <cert_dir>/staging/
ttp cert issue <site>
```

Tell the user that using ttp's ACME account accepts Let's Encrypt's
subscriber agreement.

## Migrate a site (canary procedure)

1. Add a temporary hostname to the site's `hosts`, e.g.
   `ttp-test.example.com`. Run `ttp check`, then issue the certificate.
2. Run `ttp cloudflare plan` and show it to the user. With their yes, run
   `ttp cloudflare apply --host ttp-test.example.com --yes`. This creates
   the tunnel, the ingress and only the test record.
3. Start the hub. Either run `ttp cloudflare tunnel-token` and then
   `ttp serve` (in the background or as a service), or restart the
   existing service. Wait for a "tunnel connected" log line.
4. Verify on the test hostname (see *Verify*).
5. Run `ttp cloudflare plan` again. Show the user the real hostname's
   `REPLACE` line, then ask, for example: "Switch wiki.example.com's DNS
   from A 203.0.113.10 to the ttp-hub tunnel now?"
6. On yes, run `ttp cloudflare apply --host wiki.example.com --yes`.
   Verify again and report the rollback file path.
7. Ask the user to test from their own devices. Once they confirm, clean up:
   - remove the test hostname from the config and re-apply, which updates
     the ingress;
   - delete the test CNAME with
     `ttp cloudflare rollback <test-host rollback file> --yes`. Its rollback
     file holds no old records, so this only deletes the CNAME.
   - restart `serve`.

To import from Nginx Proxy Manager, run
`ttp import-npm <copy of database.sqlite> [--npm-data <copy of /data>]`.
Every imported site starts as `exposure = "lan"`. Read each site's `notes`
with the user.

## Connectors

For a machine that runs only cloudflared (a NAS, a Raspberry Pi):

1. Add `[[connector]] name = "<name>"` and set `connector = "<name>"` on
   its sites, with upstreams as that machine sees them.
2. Create the tunnel and ingress without touching DNS. A `--host` that
   matches no site filters out every DNS change:
   `ttp cloudflare apply --connector <name> --host none.invalid --yes`.
3. Run `ttp connector bundle <name> --out <dir>`. The bundle contains the
   token: copy only `docker-compose.yml`, `.env` (keep it 0600) and
   `README.md` over SSH. Then run `docker compose up -d` there. For systemd
   instead, use `ttp-connector-<name>.service` with
   `/etc/ttp/connector-<name>.token`.
4. Confirm readiness on the connector:
   - the logs show `Registered tunnel connection … key_exchange=X25519MLKEM768 … protocol=quic`;
   - `curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:20241/ready`
     returns 200;
   - `ttp cloudflare status` shows the tunnel healthy.
5. Plan, get the user's yes, then
   `ttp cloudflare apply --connector <name> --host <host> --yes` for each
   approved host.

## Verify

- `curl -sS -o /dev/null -w '%{http_code} %{redirect_url}\n' https://<host>/`
  should match what the old proxy served. Plain `http://` should get a 301
  or 308 to https when `force_https` is on.
- `ttp pq-check <host>` should show `X25519MLKEM768 … => post-quantum` for
  the browser-to-edge hop.
- In the hub log, look for `ttp::access` lines for each request, with the
  real client IP. With `RUST_LOG=ttp=info,ttp::proxy=debug`, a
  `TLS handshake … key_exchange=Some(X25519MLKEM768)` line covers the
  cloudflared-to-ttp hop.
- On cloudflared, `key_exchange=X25519MLKEM768` and `protocol=quic` on
  every registered connection.

## Troubleshooting

- **macOS: "User interaction is not allowed" or no token.** The login
  Keychain isn't available over SSH. The user must run
  `ttp secret set cloudflare` in Terminal on the Mac. `serve` must run as a
  LaunchAgent in the logged-in session, which starts only after a login.
- **"certificate renewal is off"** means no API token in that session's
  keychain. Serving continues. Renew from another machine with
  `ttp cert issue`, or store the token on the hub.
- **The tunnel never connects; cloudflared reports QUIC failures.**
  Outbound UDP 7844 is probably blocked. ttp uses strict post-quantum over
  QUIC, so this fails closed by design rather than falling back to HTTP/2.
  Fix the firewall. Don't remove `--post-quantum` without the user's
  decision.
- **421 Misdirected Request:** the TLS SNI and the `Host` header differ.
  Check the tunnel ingress (`originServerName`) and the site's `hosts`.
- **Handshake failure for a hostname:** no certificate is loaded for that
  SNI. ttp has no default certificate. Run `ttp check` and `ttp cert issue`.
- **502 Bad Gateway:** the upstream is down or refused. For HTTPS
  upstreams, check `upstream_tls`: the CA, `server_name`, `sni` and the
  client certificate.
- **Cloudflare error 1033:** no cloudflared is connected for that tunnel.
  Check `serve` or the connector container.
- **A removed hostname still resolves:** `plan` doesn't delete CNAMEs for
  removed hosts. Delete the record with that host's rollback file, or ask
  the user to delete it in the dashboard.
