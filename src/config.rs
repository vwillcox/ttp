//! The ttp configuration file: listeners, TLS policy and sites.
//!
//! The file is TOML so it stays readable, diffable and easy to back up.
//! Secrets (API tokens, private keys) never live in it: keys are referenced
//! by path, and provider tokens will live in the OS keychain.

use std::collections::HashSet;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use http::Uri;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub server: Server,
    #[serde(default)]
    pub acme: Acme,
    #[serde(default)]
    pub cloudflare: CloudflareCfg,
    #[serde(default)]
    pub ui: Ui,
    /// The read-only status feed, for a dashboard elsewhere in the house. Off
    /// unless this section is there.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<StatusCfg>,
    /// Machines other than the hub that run a tunnel connector.
    #[serde(default, rename = "connector", skip_serializing_if = "Vec::is_empty")]
    pub connectors: Vec<Connector>,
    #[serde(default, rename = "site")]
    pub sites: Vec<Site>,
}

/// Certificate issuance.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Acme {
    /// "production", "staging", or a directory URL.
    #[serde(default = "default_directory")]
    pub directory: String,
    /// ACME profile. Let's Encrypt's "tlsserver" issues 45-day certificates.
    #[serde(default = "default_profile", skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    /// Optional contact URIs such as "mailto:you@example.com". Let's
    /// Encrypt no longer sends expiry emails, so this can stay empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub contact: Vec<String>,
}

impl Default for Acme {
    fn default() -> Self {
        Acme { directory: default_directory(), profile: default_profile(), contact: Vec::new() }
    }
}

fn default_directory() -> String {
    "production".into()
}

fn default_profile() -> Option<String> {
    Some("tlsserver".into())
}

impl Acme {
    pub const LE_PRODUCTION: &'static str = "https://acme-v02.api.letsencrypt.org/directory";
    pub const LE_STAGING: &'static str = "https://acme-staging-v02.api.letsencrypt.org/directory";

    pub fn directory_url(&self) -> &str {
        match self.directory.as_str() {
            "production" => Self::LE_PRODUCTION,
            "staging" => Self::LE_STAGING,
            url => url,
        }
    }
}

/// The web UI. Sign-in is by passkey; it listens on loopback and can also be
/// published on its own hostname behind Cloudflare Access.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ui {
    #[serde(default = "yes")]
    pub enabled: bool,
    /// Where the web UI listens. Loopback only, unless
    /// `allow_non_loopback` is set.
    #[serde(default = "default_ui_listen")]
    pub listen: SocketAddr,
    #[serde(default)]
    pub allow_non_loopback: bool,
    /// A public hostname for the UI, e.g. "ttp.example.com", served through
    /// the hub's tunnel by a site with `access = true`. Requests for it must
    /// carry a valid Cloudflare Access token; `access` must be set too.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_host: Option<String>,
    /// The Cloudflare Access application protecting `public_host`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access: Option<UiAccess>,
    /// Extra local ports the UI may be opened on (`http://localhost:<port>`),
    /// for SSH forwards that don't reuse `listen`'s port.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub loopback_ports: Vec<u16>,
}

impl Default for Ui {
    fn default() -> Self {
        Ui {
            enabled: true,
            listen: default_ui_listen(),
            allow_non_loopback: false,
            public_host: None,
            access: None,
            loopback_ports: Vec::new(),
        }
    }
}

/// How the UI checks the Cloudflare Access token on `public_host` requests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UiAccess {
    /// Your Zero Trust team domain, e.g. "example.cloudflareaccess.com".
    pub team_domain: String,
    /// The Access application's AUD tag (Access → Applications → the app → Overview).
    pub aud: String,
}

fn default_ui_listen() -> SocketAddr {
    "127.0.0.1:7080".parse().unwrap()
}

/// The status feed: how each site is doing, as JSON over TLS, for whoever has
/// the token (see [`crate::status`]). It can change nothing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StatusCfg {
    /// This machine's address on the home network, e.g. "192.168.1.10:7443".
    /// Loopback and private addresses only.
    pub listen: SocketAddr,
    /// Seconds between checks of every site.
    #[serde(default = "default_check_every")]
    pub check_every: u64,
}

fn default_check_every() -> u64 {
    60
}

/// Loopback, or an address that only exists inside a private network.
fn private_ip(ip: std::net::IpAddr) -> bool {
    match ip.to_canonical() {
        std::net::IpAddr::V4(a) => a.is_loopback() || a.is_private(),
        std::net::IpAddr::V6(a) => a.is_loopback() || a.is_unique_local(),
    }
}

/// Cloudflare account settings. The API token lives in the OS keychain.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CloudflareCfg {
    /// Account ID. Optional when the token can see exactly one account.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_id: Option<String>,
    /// Tunnels are named "<prefix>-<connector>", e.g. "ttp-hub", "ttp-pi".
    #[serde(default = "default_tunnel_prefix")]
    pub tunnel_prefix: String,
    /// Who may sign in to sites with `access = true` (Cloudflare Access,
    /// one-time PIN by email).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub access_emails: Vec<String>,
}

impl Default for CloudflareCfg {
    fn default() -> Self {
        CloudflareCfg { account_id: None, tunnel_prefix: default_tunnel_prefix(), access_emails: Vec::new() }
    }
}

fn default_tunnel_prefix() -> String {
    "ttp".into()
}

impl CloudflareCfg {
    pub fn tunnel_name(&self, connector: &str) -> String {
        format!("{}-{connector}", self.tunnel_prefix)
    }
}

/// A machine other than the hub running cloudflared for its own local apps.
/// Sites on it give `upstream` from that machine's point of view.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Connector {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

pub const HUB: &str = "hub";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Server {
    /// Addresses the TLS proxy listens on. Keep a loopback address for
    /// cloudflared; add a LAN address to serve LAN clients directly.
    #[serde(default = "default_listen")]
    pub listen: Vec<SocketAddr>,
    /// Post-quantum policy for incoming TLS handshakes.
    #[serde(default)]
    pub pq: PqPolicy,
    /// Lowest TLS version accepted from clients.
    #[serde(default)]
    pub min_tls: TlsVersion,
    /// Peers allowed to tell us the real client address through the
    /// CF-Connecting-IP header (cloudflared on the same machine). Anyone else
    /// who sends it has it stripped.
    #[serde(default = "default_trusted")]
    pub trusted_proxies: Vec<IpNet>,
    /// Certificate store: `<cert_dir>/<first host>/fullchain.pem` and `key.pem`.
    /// Defaults to the platform data directory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_dir: Option<PathBuf>,
}

impl Default for Server {
    fn default() -> Self {
        Server {
            listen: default_listen(),
            pq: PqPolicy::default(),
            min_tls: TlsVersion::default(),
            trusted_proxies: default_trusted(),
            cert_dir: None,
        }
    }
}

fn default_listen() -> Vec<SocketAddr> {
    vec!["127.0.0.1:8443".parse().unwrap()]
}

fn default_trusted() -> Vec<IpNet> {
    vec!["127.0.0.1/32".parse().unwrap(), "::1/128".parse().unwrap()]
}

/// How hard to insist on post-quantum key exchange.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PqPolicy {
    /// Offer X25519MLKEM768 first; fall back to classical groups for clients
    /// that don't support it.
    #[default]
    Prefer,
    /// Only X25519MLKEM768: clients without it fail the handshake.
    Require,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum TlsVersion {
    #[serde(rename = "1.2")]
    V1_2,
    #[default]
    #[serde(rename = "1.3")]
    V1_3,
}

/// Where a site is reachable from.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Exposure {
    /// Public through Cloudflare Tunnel (Cloudflare terminates the outer TLS).
    Cloudflare,
    /// Public through the VPS relay; TLS is decrypted only at home.
    Vps,
    /// LAN only. Nothing public. The safe default for imported sites.
    #[default]
    Lan,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Site {
    /// Unique, stable name.
    pub name: String,
    /// Hostnames served. `*.example.com` matches exactly one extra label.
    pub hosts: Vec<String>,
    /// Backend base URL: `scheme://host:port`, no path. Empty for a
    /// redirect site.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub upstream: String,
    #[serde(default)]
    pub exposure: Exposure,
    /// Which machine's tunnel connector serves the site. "hub" is the machine
    /// running ttp; other names are connectors such as "pi".
    #[serde(default = "default_connector")]
    pub connector: String,
    #[serde(default = "yes")]
    pub enabled: bool,
    #[serde(default)]
    pub websockets: bool,
    /// Redirect plain HTTP to HTTPS. Applied by the hub's proxy (from
    /// cloudflared's `CF-Visitor`), so it has no effect on connector sites.
    #[serde(default = "yes")]
    pub force_https: bool,
    /// Send `Strict-Transport-Security`. Hub sites only, like `force_https`.
    #[serde(default)]
    pub hsts: bool,
    #[serde(default)]
    pub hsts_subdomains: bool,
    /// Require a Cloudflare Access login in front of the site.
    #[serde(default)]
    pub access: bool,
    #[serde(default)]
    pub cert: CertSource,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream_tls: Option<UpstreamTls>,
    /// Answer with redirects instead of proxying to an upstream.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redirect: Option<Redirect>,
    /// Free-form notes, e.g. things the importer couldn't carry over.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

fn default_connector() -> String {
    "hub".into()
}

impl Site {
    /// Served through the hub's own proxy (as opposed to a connector's
    /// cloudflared going straight to the upstream).
    pub fn on_hub(&self) -> bool {
        self.connector == HUB
    }

    /// The options only the hub's proxy applies (`force_https`, `hsts`,
    /// `hsts_subdomains`) that are set on this site, by config key.
    pub fn proxy_only_options(&self) -> Vec<&'static str> {
        [("force_https", self.force_https), ("hsts", self.hsts), ("hsts_subdomains", self.hsts_subdomains)]
            .into_iter()
            .filter_map(|(k, on)| on.then_some(k))
            .collect()
    }

    /// What the site serves, for listings: its upstream, or a summary of its
    /// redirects.
    pub fn serves(&self) -> String {
        let Some(r) = &self.redirect else { return self.upstream.clone() };
        let rules = if r.rules.len() == 1 { "1 rule".to_owned() } else { format!("{} rules", r.rules.len()) };
        match &r.default {
            Some(d) => format!("redirects: {rules}, otherwise {d}"),
            None => format!("redirects: {rules}, otherwise 404"),
        }
    }

    /// Proxy-only options set on a connector site, where they do nothing.
    pub fn inert_options(&self) -> Vec<&'static str> {
        if self.on_hub() { Vec::new() } else { self.proxy_only_options() }
    }
}

fn yes() -> bool {
    true
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "source", rename_all = "lowercase", deny_unknown_fields)]
pub enum CertSource {
    /// Issued and renewed automatically by ttp's ACME client.
    #[default]
    Acme,
    /// Certificate and key files managed outside ttp.
    Files { cert: PathBuf, key: PathBuf },
}

/// A redirect site's rules: tried in order against the request path, the
/// first match wins. Requests no rule matches go to `default`, or get a 404
/// without one. The query string is matched by `query` patterns but never
/// copied to the target.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Redirect {
    /// Where requests no rule matches go.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default: Option<String>,
    /// For the default and for rules without their own: 301 (the default),
    /// 302, 303, 307 or 308.
    #[serde(default = "default_redirect_status")]
    pub status: u16,
    #[serde(default, rename = "rule", skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<RedirectRule>,
}

fn default_redirect_status() -> u16 {
    301
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RedirectRule {
    /// Regular expression for the request path: leading `/`, percent-encoding
    /// as sent. Anchor it (`^...$`) unless a partial match is meant.
    pub path: String,
    /// Regular expression the query string (without `?`) must also match. No
    /// query counts as an empty one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub query: Option<String>,
    /// Absolute target URL. `$1` or `${name}` put in the path's captures,
    /// after the host; `$$` is a literal `$`.
    pub to: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    /// Free text saying what the rule is for, shown in the web UI.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// TLS settings for talking to an `https://` upstream.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpstreamTls {
    /// CA bundle to verify the upstream against, instead of the public roots.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca: Option<PathBuf>,
    /// Client certificate for mutual TLS.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_cert: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_key: Option<PathBuf>,
    /// Name to verify the upstream certificate against, instead of the URL host.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_name: Option<String>,
    /// Send SNI to the upstream.
    #[serde(default = "yes")]
    pub sni: bool,
    #[serde(default = "default_upstream_min_tls")]
    pub min_tls: TlsVersion,
}

fn default_upstream_min_tls() -> TlsVersion {
    TlsVersion::V1_2
}

impl Default for UpstreamTls {
    fn default() -> Self {
        UpstreamTls {
            ca: None,
            client_cert: None,
            client_key: None,
            server_name: None,
            sni: true,
            min_tls: default_upstream_min_tls(),
        }
    }
}

impl Config {
    pub fn default_path() -> PathBuf {
        dirs::config_dir().unwrap_or_else(|| PathBuf::from(".")).join("ttp").join("ttp.toml")
    }

    pub fn load(path: &Path) -> Result<Config> {
        let text = std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        let mut cfg: Config = toml::from_str(&text).with_context(|| format!("parsing {}", path.display()))?;
        cfg.normalize();
        cfg.validate()?;
        Ok(cfg)
    }

    /// Write the config atomically, readable only by the owner.
    pub fn save(&self, path: &Path) -> Result<()> {
        let text = toml::to_string_pretty(self)?;
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let tmp = path.with_extension("toml.tmp");
        // Created 0600 from the start (a stale temp file is replaced, not
        // reused, so it can't keep wider permissions).
        let _ = std::fs::remove_file(&tmp);
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp).with_context(|| format!("creating {}", tmp.display()))?;
        std::io::Write::write_all(&mut file, text.as_bytes())?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&tmp, path)?;
        Ok(())
    }

    pub fn cert_dir(&self) -> PathBuf {
        self.server
            .cert_dir
            .clone()
            .unwrap_or_else(|| dirs::data_dir().unwrap_or_else(|| PathBuf::from(".")).join("ttp").join("certs"))
    }

    pub fn normalize(&mut self) {
        for site in &mut self.sites {
            for h in &mut site.hosts {
                *h = normalize_host(h);
            }
        }
    }

    pub fn validate(&self) -> Result<()> {
        if self.server.listen.is_empty() {
            bail!("server.listen is empty");
        }
        let mut connectors = HashSet::from([HUB]);
        for c in &self.connectors {
            if !valid_label(&c.name) {
                bail!("connector name {:?} must be lowercase letters, digits and dashes", c.name);
            }
            if !connectors.insert(c.name.as_str()) {
                bail!("duplicate connector {:?} (\"hub\" is built in)", c.name);
            }
        }
        if !self.ui.listen.ip().is_loopback() && !self.ui.allow_non_loopback {
            bail!(
                "ui.listen {} is not a loopback address; publish the UI with ui.public_host behind Cloudflare Access instead, or set ui.allow_non_loopback = true only if you really mean it",
                self.ui.listen
            );
        }
        self.validate_ui_public()?;
        if let Some(s) = &self.status {
            if !private_ip(s.listen.ip()) {
                bail!(
                    "status.listen {} must be this machine's own private address (such as 192.168.1.10:7443) or loopback",
                    s.listen
                );
            }
            if !(15..=3600).contains(&s.check_every) {
                bail!("status.check_every must be between 15 and 3600 seconds");
            }
        }
        if !valid_label(&self.cloudflare.tunnel_prefix) {
            bail!("cloudflare.tunnel_prefix must be lowercase letters, digits and dashes");
        }
        if !self.acme.directory_url().starts_with("https://") {
            bail!("acme.directory must be \"production\", \"staging\" or an https:// URL");
        }
        let mut names = HashSet::new();
        let mut hosts = HashSet::new();
        for site in &self.sites {
            let ctx = || format!("site {:?}", site.name);
            if site.name.trim().is_empty() {
                bail!("a site has an empty name");
            }
            if !names.insert(site.name.as_str()) {
                bail!("duplicate site name {:?}", site.name);
            }
            if site.hosts.is_empty() {
                bail!("{}: no hosts", ctx());
            }
            for h in &site.hosts {
                if !valid_host_pattern(h) {
                    bail!("{}: invalid hostname {h:?}", ctx());
                }
                if !hosts.insert(h.as_str()) {
                    bail!("{}: host {h:?} is already used by another site", ctx());
                }
            }
            if let Some(r) = &site.redirect {
                if !site.upstream.is_empty() || site.upstream_tls.is_some() {
                    bail!("{}: a redirect site has no upstream or upstream_tls", ctx());
                }
                if !site.on_hub() {
                    bail!(
                        "{}: redirects are answered by the hub's proxy, so the site must be on connector \"hub\"",
                        ctx()
                    );
                }
                crate::redirect::Redirector::new(r).with_context(ctx)?;
            } else {
                if site.upstream.is_empty() {
                    bail!("{}: no upstream (set upstream, or a [site.redirect] section)", ctx());
                }
                let uri = parse_upstream(&site.upstream).with_context(ctx)?;
                let https = uri.scheme_str() == Some("https");
                if let Some(t) = &site.upstream_tls {
                    if !https {
                        bail!("{}: upstream_tls is set but the upstream is not https", ctx());
                    }
                    if t.client_cert.is_some() != t.client_key.is_some() {
                        bail!("{}: client_cert and client_key must be set together", ctx());
                    }
                }
            }
            if !connectors.contains(site.connector.as_str()) {
                bail!("{}: connector {:?} is not declared in a [[connector]] block", ctx(), site.connector);
            }
            if site.access && self.cloudflare.access_emails.is_empty() {
                bail!("{}: access = true needs cloudflare.access_emails, or nobody could sign in", ctx());
            }
            if site.hsts_subdomains && !site.hsts {
                bail!("{}: hsts_subdomains needs hsts", ctx());
            }
        }
        Ok(())
    }
}

impl Config {
    /// Settings that load fine but have no effect, one line per site. They
    /// are warnings, not errors, so existing configs keep working.
    pub fn warnings(&self) -> Vec<String> {
        self.sites
            .iter()
            .filter_map(|site| {
                let keys = site.inert_options();
                (!keys.is_empty()).then(|| {
                    format!(
                        "site {:?} (connector {:?}): {} {} no effect: only the hub's proxy applies {}. \
                         Use Cloudflare's Always Use HTTPS and HSTS settings for the zone, or set {} to false.",
                        site.name,
                        site.connector,
                        keys.join(", "),
                        if keys.len() == 1 { "has" } else { "have" },
                        if keys.len() == 1 { "it" } else { "them" },
                        if keys.len() == 1 { "it" } else { "them" },
                    )
                })
            })
            .collect()
    }
}

impl Config {
    /// The UI may only be public behind Cloudflare Access: at the edge (a site
    /// with `access = true` serves the hostname) and in the UI itself (the
    /// Access token is checked on every request).
    /// The site that serves the web UI at `ui.public_host`, if any.
    pub fn ui_site(&self) -> Option<&Site> {
        let host = self.ui.public_host.as_deref()?;
        self.sites.iter().find(|s| s.hosts.iter().any(|h| h == host))
    }

    fn validate_ui_public(&self) -> Result<()> {
        if self.ui.loopback_ports.contains(&0) {
            bail!("ui.loopback_ports can't contain 0");
        }
        if let Some(a) = &self.ui.access {
            let team = a.team_domain.as_str();
            if team.contains("://") || !valid_host_pattern(team) || team.starts_with("*.") {
                bail!("ui.access.team_domain must be a hostname like \"example.cloudflareaccess.com\", not {team:?}");
            }
            if a.aud.len() < 16 || !a.aud.bytes().all(|b| b.is_ascii_alphanumeric()) {
                bail!("ui.access.aud must be the Access application's AUD tag (a long hex string)");
            }
        }
        let Some(host) = &self.ui.public_host else {
            return Ok(());
        };
        if host.starts_with("*.") || !valid_host_pattern(host) || *host != normalize_host(host) {
            bail!("ui.public_host {host:?} must be a lowercase hostname such as \"ttp.example.com\"");
        }
        if self.ui.access.is_none() {
            bail!(
                "ui.public_host is set but ui.access isn't: the UI is never published without Cloudflare Access (set ui.access.team_domain and ui.access.aud)"
            );
        }
        let upstream = format!("http://{}", self.ui.listen);
        let ok = self.ui_site().is_some_and(|s| {
            s.enabled && s.access && s.connector == HUB && s.upstream.trim_end_matches('/') == upstream
        });
        if !ok {
            bail!(
                "ui.public_host {host:?} must be served by an enabled site on the hub with access = true and upstream {upstream:?}"
            );
        }
        Ok(())
    }
}

/// Parse and check an upstream URL: http(s), a host, a port optional, no path.
pub fn parse_upstream(s: &str) -> Result<Uri> {
    let uri: Uri = s.parse().with_context(|| format!("invalid upstream URL {s:?}"))?;
    match uri.scheme_str() {
        Some("http") | Some("https") => {}
        _ => bail!("upstream {s:?} must start with http:// or https://"),
    }
    if uri.host().is_none() {
        bail!("upstream {s:?} has no host");
    }
    if !matches!(uri.path(), "" | "/") || uri.query().is_some() {
        bail!("upstream {s:?} must not have a path or query");
    }
    Ok(uri)
}

pub fn normalize_host(h: &str) -> String {
    h.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn valid_label(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 32
        && !s.starts_with('-')
        && !s.ends_with('-')
        && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// A DNS name of LDH labels, optionally with a single leading `*.` label.
pub fn valid_host_pattern(h: &str) -> bool {
    let name = h.strip_prefix("*.").unwrap_or(h);
    !name.is_empty()
        && name.len() <= 253
        && name.contains('.')
        && name.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn site(name: &str, host: &str, upstream: &str) -> Site {
        toml::from_str(&format!("name = {name:?}\nhosts = [{host:?}]\nupstream = {upstream:?}")).unwrap()
    }

    #[test]
    fn proxy_only_options_on_a_connector_site_are_warnings_not_errors() {
        let mut hub = site("app", "app.example.com", "http://127.0.0.1:3000");
        hub.hsts = true;
        let mut pi = site("blog", "blog.example.com", "http://127.0.0.1:2368");
        pi.connector = "pi".into();
        pi.hsts = true;
        pi.hsts_subdomains = true;
        let mut quiet = site("wiki", "wiki.example.com", "http://127.0.0.1:3001");
        quiet.connector = "pi".into();
        quiet.force_https = false;
        let mut cfg = Config { sites: vec![hub, pi, quiet], ..Default::default() };
        cfg.connectors.push(Connector { name: "pi".into(), description: None });
        cfg.validate().expect("still a valid config");
        let w = cfg.warnings();
        assert_eq!(w.len(), 1, "{w:?}");
        assert!(
            w[0].contains("\"blog\"") && w[0].contains("force_https, hsts, hsts_subdomains have no effect"),
            "{}",
            w[0]
        );
        assert!(cfg.sites[0].inert_options().is_empty(), "hub sites apply them");
    }

    #[test]
    fn defaults_are_safe() {
        let s = site("a", "a.example.com", "http://10.0.0.1:80");
        assert_eq!(s.exposure, Exposure::Lan);
        assert_eq!(s.cert, CertSource::Acme);
        assert!(s.force_https && s.enabled && !s.access);
        let server = Server::default();
        assert_eq!(server.pq, PqPolicy::Prefer);
        assert_eq!(server.min_tls, TlsVersion::V1_3);
        assert!(server.listen.iter().all(|a| a.ip().is_loopback()));
    }

    #[test]
    fn rejects_duplicate_hosts_and_bad_upstreams() {
        let mut cfg = Config {
            sites: vec![
                site("a", "x.example.com", "http://10.0.0.1:80"),
                site("b", "X.Example.com.", "http://10.0.0.1:81"),
            ],
            ..Default::default()
        };
        cfg.normalize();
        assert!(cfg.validate().unwrap_err().to_string().contains("already used"));

        for bad in ["ftp://h:1", "http://h:1/path", "http://h:1/?q=1", "h:1"] {
            assert!(parse_upstream(bad).is_err(), "{bad} should be rejected");
        }
        assert!(parse_upstream("https://[fd00::1]:8443").is_ok());
    }

    #[test]
    fn connectors_and_access_are_checked() {
        let mut s = site("blog", "blog.example.com", "http://127.0.0.1:8081");
        s.connector = "pi".into();
        let mut cfg = Config { sites: vec![s], ..Default::default() };
        assert!(cfg.validate().unwrap_err().to_string().contains("not declared"));
        cfg.connectors.push(Connector { name: "pi".into(), description: None });
        cfg.validate().unwrap();
        cfg.sites[0].access = true;
        assert!(cfg.validate().unwrap_err().to_string().contains("access_emails"));
        cfg.cloudflare.access_emails.push("me@example.com".into());
        cfg.validate().unwrap();
        cfg.connectors.push(Connector { name: "hub".into(), description: None });
        assert!(cfg.validate().is_err(), "hub is reserved");
    }

    #[test]
    fn ui_stays_on_loopback_unless_allowed() {
        let mut cfg = Config::default();
        assert!(cfg.ui.listen.ip().is_loopback() && cfg.ui.enabled);
        cfg.ui.listen = "0.0.0.0:7080".parse().unwrap();
        assert!(cfg.validate().unwrap_err().to_string().contains("loopback"));
        cfg.ui.allow_non_loopback = true;
        cfg.validate().unwrap();
    }

    #[test]
    fn a_public_ui_needs_cloudflare_access() {
        let mut cfg: Config = toml::from_str(
            r#"
            [cloudflare]
            access_emails = ["you@example.com"]
            [ui]
            public_host = "ttp.example.com"
            [[site]]
            name = "ttp-ui"
            hosts = ["ttp.example.com"]
            upstream = "http://127.0.0.1:7080"
            exposure = "cloudflare"
            "#,
        )
        .unwrap();
        assert!(cfg.validate().unwrap_err().to_string().contains("never published without Cloudflare Access"));
        cfg.ui.access =
            Some(UiAccess { team_domain: "example.cloudflareaccess.com".into(), aud: "0123456789abcdef0123".into() });
        assert!(cfg.validate().unwrap_err().to_string().contains("access = true"), "the edge must require Access too");
        cfg.sites[0].access = true;
        cfg.validate().unwrap();
        assert_eq!(cfg.ui_site().map(|s| s.name.as_str()), Some("ttp-ui"));
        // The UI's site must point at the UI itself, on the hub.
        cfg.sites[0].upstream = "http://127.0.0.1:7081".into();
        assert!(cfg.validate().unwrap_err().to_string().contains("http://127.0.0.1:7080"));
        cfg.sites[0].upstream = "http://127.0.0.1:7080".into();
        cfg.connectors = vec![Connector { name: "pi".into(), description: None }];
        cfg.sites[0].connector = "pi".into();
        assert!(cfg.validate().unwrap_err().to_string().contains("on the hub"));
        cfg.sites[0].connector = HUB.into();
        cfg.ui.loopback_ports = vec![0];
        assert!(cfg.validate().unwrap_err().to_string().contains("loopback_ports"));
        cfg.ui.loopback_ports = vec![17080];
        cfg.validate().unwrap();
        cfg.ui.public_host = Some("TTP.example.com".into());
        assert!(cfg.validate().is_err(), "hostnames are lowercase");
        cfg.ui.public_host = Some("ttp.example.com".into());
        cfg.ui.access.as_mut().unwrap().team_domain = "https://example.cloudflareaccess.com".into();
        assert!(cfg.validate().unwrap_err().to_string().contains("team_domain"));
        cfg.ui.access.as_mut().unwrap().team_domain = "example.cloudflareaccess.com".into();
        cfg.ui.access.as_mut().unwrap().aud = "short".into();
        assert!(cfg.validate().unwrap_err().to_string().contains("aud"));
    }

    #[test]
    fn acme_defaults_to_the_45_day_profile() {
        let a = Acme::default();
        assert_eq!(a.directory_url(), Acme::LE_PRODUCTION);
        assert_eq!(a.profile.as_deref(), Some("tlsserver"));
        assert_eq!(CloudflareCfg::default().tunnel_name("pi"), "ttp-pi");
    }

    #[test]
    fn host_patterns() {
        for ok in ["a.b", "*.example.com", "mta-sts.example.com"] {
            assert!(valid_host_pattern(ok), "{ok}");
        }
        for bad in ["localhost", "*.", "a..b", "-a.b", "a_b.c", "*.*.a.b", "a.b/c"] {
            assert!(!valid_host_pattern(bad), "{bad}");
        }
    }

    #[test]
    fn round_trips_through_toml() {
        let mut s = site("r", "r.example.com", "https://10.0.0.2:8783");
        s.cert = CertSource::Files { cert: "/c.pem".into(), key: "/k.pem".into() };
        s.upstream_tls = Some(UpstreamTls { sni: false, ..Default::default() });
        let cfg = Config { sites: vec![s], ..Default::default() };
        let text = toml::to_string_pretty(&cfg).unwrap();
        let back: Config = toml::from_str(&text).unwrap();
        back.validate().unwrap();
        assert_eq!(back.sites[0].cert, cfg.sites[0].cert);
        assert!(!back.sites[0].upstream_tls.as_ref().unwrap().sni);
    }

    /// An old site's hostnames, redirected to its new home.
    const REDIRECT_SITE: &str = r#"
        [[site]]
        name = "old-blog"
        hosts = ["example.com", "www.example.com"]
        exposure = "cloudflare"
        hsts = true
        notes = ["was WordPress"]
        [site.redirect]
        default = "https://blog.example.com/"
        [[site.redirect.rule]]
        path = '^/(\d{4})/\d{2}/\d{2}/(?P<slug>[a-z0-9-]+)/?$'
        to = "https://blog.example.com/post/${slug}?year=$1"
        [[site.redirect.rule]]
        path = "^/$"
        query = '(?:^|&)p=42(?:&|$)'
        to = "https://blog.example.com/post/archiving"
        status = 302
        note = "the old short link to the archiving post"
    "#;

    fn redirect_cfg() -> Config {
        toml::from_str(REDIRECT_SITE).unwrap()
    }

    #[test]
    fn a_redirect_site_parses_and_validates() {
        let cfg = redirect_cfg();
        cfg.validate().unwrap();
        let s = &cfg.sites[0];
        assert!(s.upstream.is_empty() && s.upstream_tls.is_none(), "a redirect site needs no upstream");
        assert!(s.on_hub(), "sites default to the hub");
        let r = s.redirect.as_ref().unwrap();
        assert_eq!(r.default.as_deref(), Some("https://blog.example.com/"));
        assert_eq!(r.status, 301, "the default status");
        assert_eq!(r.rules.len(), 2);
        assert_eq!(r.rules[0].path, r"^/(\d{4})/\d{2}/\d{2}/(?P<slug>[a-z0-9-]+)/?$");
        assert_eq!(r.rules[0].to, "https://blog.example.com/post/${slug}?year=$1");
        assert_eq!((r.rules[0].query.as_deref(), r.rules[0].status), (None, None));
        assert_eq!(r.rules[1].query.as_deref(), Some("(?:^|&)p=42(?:&|$)"));
        assert_eq!(r.rules[1].status, Some(302));
        assert_eq!(r.rules[0].note, None);
        assert_eq!(r.rules[1].note.as_deref(), Some("the old short link to the archiving post"));

        // Unknown keys are refused, in the section and in a rule.
        let typo = REDIRECT_SITE.replace("status = 302", "code = 302");
        assert!(toml::from_str::<Config>(&typo).is_err(), "unknown rule key");
        let typo = REDIRECT_SITE.replace("default = ", "fallback = ");
        assert!(toml::from_str::<Config>(&typo).is_err(), "unknown redirect key");
    }

    #[test]
    fn a_redirect_site_round_trips_through_toml() {
        let mut cfg = redirect_cfg();
        cfg.sites[0].redirect.as_mut().unwrap().status = 308;
        let text = toml::to_string_pretty(&cfg).unwrap();
        assert!(
            !text.lines().any(|l| l.trim_start().starts_with("upstream")),
            "no empty upstream (or upstream_tls) is written:\n{text}"
        );
        let back: Config = toml::from_str(&text).unwrap();
        back.validate().unwrap();
        assert!(back.sites[0].upstream.is_empty());
        assert_eq!(back.sites[0].notes, ["was WordPress"], "a value after the redirect table is kept");
        assert!(back.sites[0].hsts);
        let (a, b) = (cfg.sites[0].redirect.as_ref().unwrap(), back.sites[0].redirect.as_ref().unwrap());
        assert_eq!(b.default, a.default);
        assert_eq!(b.status, 308);
        assert_eq!(b.rules.len(), 2);
        for (x, y) in a.rules.iter().zip(&b.rules) {
            assert_eq!((&y.path, &y.query, &y.to, y.status, &y.note), (&x.path, &x.query, &x.to, x.status, &x.note));
        }

        // Without a default, none is written, and it still loads.
        let mut cfg = redirect_cfg();
        let r = cfg.sites[0].redirect.as_mut().unwrap();
        r.default = None;
        r.rules.truncate(1);
        let text = toml::to_string_pretty(&cfg).unwrap();
        assert!(!text.contains("default = \""), "{text}");
        assert!(!text.contains("note ="), "no empty note is written: {text}");
        let back: Config = toml::from_str(&text).unwrap();
        back.validate().unwrap();
        assert!(back.sites[0].redirect.as_ref().unwrap().default.is_none());
    }

    #[test]
    fn redirect_sites_are_checked() {
        let err = |cfg: &Config| format!("{:#}", cfg.validate().unwrap_err());

        let mut cfg = redirect_cfg();
        cfg.sites[0].upstream = "http://127.0.0.1:8080".into();
        let e = err(&cfg);
        assert!(e.contains("site \"old-blog\"") && e.contains("no upstream or upstream_tls"), "{e}");

        let mut cfg = redirect_cfg();
        cfg.sites[0].upstream_tls = Some(UpstreamTls::default());
        assert!(err(&cfg).contains("no upstream or upstream_tls"), "{}", err(&cfg));

        // Only the hub's proxy answers redirects; cloudflared can't.
        let mut cfg = redirect_cfg();
        cfg.connectors.push(Connector { name: "pi".into(), description: None });
        cfg.sites[0].connector = "pi".into();
        let e = err(&cfg);
        assert!(e.contains("site \"old-blog\"") && e.contains("connector \"hub\""), "{e}");

        // Neither an upstream nor a redirect.
        let mut cfg = redirect_cfg();
        cfg.sites[0].redirect = None;
        let e = err(&cfg);
        assert!(e.contains("site \"old-blog\"") && e.contains("no upstream"), "{e}");
        let parsed: Config = toml::from_str("[[site]]\nname = \"bare\"\nhosts = [\"bare.example.com\"]\n")
            .expect("upstream may be left out");
        let e = err(&parsed);
        assert!(e.contains("site \"bare\"") && e.contains("[site.redirect]"), "{e}");

        // The rules are compiled, and a bad one names the site and the rule.
        let mut cfg = redirect_cfg();
        cfg.sites[0].redirect.as_mut().unwrap().rules[1].path = "^/(unclosed$".into();
        let e = err(&cfg);
        assert!(e.contains("site \"old-blog\"") && e.contains("redirect rule 2"), "{e}");
        let mut cfg = redirect_cfg();
        cfg.sites[0].redirect.as_mut().unwrap().rules[0].query = Some("(".into());
        let e = err(&cfg);
        assert!(e.contains("site \"old-blog\"") && e.contains("redirect rule 1"), "{e}");
        let mut cfg = redirect_cfg();
        cfg.sites[0].redirect.as_mut().unwrap().status = 200;
        assert!(err(&cfg).contains("site \"old-blog\""), "{}", err(&cfg));
    }

    #[test]
    fn serves_says_what_a_site_serves() {
        assert_eq!(site("app", "app.example.com", "http://127.0.0.1:3000").serves(), "http://127.0.0.1:3000");
        let mut cfg = redirect_cfg();
        let s = &mut cfg.sites[0];
        assert_eq!(s.serves(), "redirects: 2 rules, otherwise https://blog.example.com/");
        let r = s.redirect.as_mut().unwrap();
        r.rules.truncate(1);
        r.default = None;
        assert_eq!(s.serves(), "redirects: 1 rule, otherwise 404");
        let r = s.redirect.as_mut().unwrap();
        r.rules.clear();
        r.default = Some("https://example.org/".into());
        assert_eq!(s.serves(), "redirects: 0 rules, otherwise https://example.org/");
    }
}
