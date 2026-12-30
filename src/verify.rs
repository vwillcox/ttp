//! Prove that a hostname is served the way the config says: send a tagged
//! request through the public name and look for it in the hub's access tap.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use serde::Serialize;

use crate::config::{CertSource, Config, HUB, PqPolicy, Site};
use crate::hub::Hub;
use crate::jobs::JobCtx;
use crate::tls;

/// How often a tagged request is sent while waiting for the edge to switch.
const RETRY: Duration = Duration::from_secs(2);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Verified {
    pub host: String,
    /// HTTP status of the last answer (redirects are not followed).
    pub status: u16,
    /// Requests sent.
    pub attempts: u32,
    /// The tagged request showed up in this hub's access log. Always false
    /// for sites on another connector, which the hub never sees.
    pub seen_on_hub: bool,
    /// Whether the site is served by this hub (so `seen_on_hub` can be checked).
    pub on_hub: bool,
    /// The visitor-facing TLS handshake used a post-quantum key exchange.
    pub pq: bool,
    pub key_exchange: String,
}

impl Verified {
    /// Reached the right machine (where that can be checked) and didn't get
    /// a server error.
    pub fn ok(&self) -> bool {
        self.status < 500 && (self.seen_on_hub || !self.on_hub)
    }
}

/// The enabled site that has `host`.
pub fn site_for_host<'a>(cfg: &'a Config, host: &str) -> Option<&'a Site> {
    let host = crate::config::normalize_host(host);
    cfg.sites.iter().find(|s| s.enabled && s.hosts.contains(&host))
}

/// A random tag for one verification, e.g. "ttp-verify=3f9a…".
pub fn new_tag() -> String {
    let mut buf = [0u8; 12];
    rustls::crypto::aws_lc_rs::default_provider().secure_random.fill(&mut buf).expect("system randomness");
    let hex: String = buf.iter().map(|b| format!("{b:02x}")).collect();
    format!("ttp-verify={hex}")
}

fn say(ctx: Option<&JobCtx>, line: String) {
    match ctx {
        Some(c) => c.log(line),
        None => tracing::info!("{line}"),
    }
}

/// A client with ttp's TLS policy that doesn't follow redirects.
fn client(resolve: Option<(&str, SocketAddr)>) -> Result<reqwest::Client> {
    let mut tls = tls::upstream_client_config(tls::provider(PqPolicy::Prefer), None)?;
    tls.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let mut b = reqwest::Client::builder()
        .tls_backend_preconfigured(tls)
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(REQUEST_TIMEOUT)
        .user_agent(concat!("ttp-verify/", env!("CARGO_PKG_VERSION")));
    if let Some((host, addr)) = resolve {
        b = b.resolve(host, addr);
    }
    b.build().context("building the HTTP client")
}

/// One request for `https://<host>/` by its public name, for a site the hub
/// doesn't serve itself. Redirects aren't followed.
pub async fn check_public(host: &str, timeout: Duration) -> Result<u16> {
    let resp = client(None)?.get(format!("https://{host}/")).timeout(timeout).send().await?;
    Ok(resp.status().as_u16())
}

/// Send tagged requests to `https://<host>/` until the hub's access tap
/// shows one (hub sites) or one is answered (connector sites), or `timeout`
/// passes. Cloudflare's edge can take several seconds to follow a DNS
/// change, so early requests may still reach the old server. Also checks
/// that the visitor-facing handshake is post-quantum.
pub async fn through_hostname(hub: &Hub, host: &str, timeout: Duration, ctx: Option<&JobCtx>) -> Result<Verified> {
    let host = crate::config::normalize_host(host);
    let cfg = hub.config();
    let on_hub = site_for_host(&cfg, &host).is_some_and(|s| s.connector == HUB);
    let http = client(None)?;
    let tag = new_tag();
    let deadline = Instant::now() + timeout;
    let mut attempts = 0u32;
    let mut status = None;
    let mut seen = false;
    let mut last_err = None;
    loop {
        attempts += 1;
        let url = format!("https://{host}/?{tag}&n={attempts}");
        match http.get(&url).send().await {
            Ok(resp) => status = Some(resp.status().as_u16()),
            Err(e) => last_err = Some(format!("{e:#}")),
        }
        if on_hub && status.is_some() {
            // The access log entry is written once the upstream has answered.
            tokio::time::sleep(Duration::from_millis(300)).await;
            seen = hub.access_tap().find(&tag).is_some();
        }
        let done = if on_hub { seen } else { status.is_some() };
        if done || Instant::now() + RETRY > deadline {
            break;
        }
        if attempts == 1 || attempts.is_multiple_of(5) {
            let what = if on_hub { "waiting for requests to reach this hub" } else { "waiting for an answer" };
            say(ctx, format!("{host}: {what} (attempt {attempts})"));
        }
        tokio::time::sleep(RETRY).await;
    }
    let Some(status) = status else {
        bail!("{host} didn't answer within {}s: {}", timeout.as_secs(), last_err.unwrap_or_default());
    };
    let (pq, key_exchange) = match tls::probe(&format!("{host}:443"), &host, None, PqPolicy::Prefer).await {
        Ok(h) => (h.is_post_quantum(), h.key_exchange),
        Err(e) => (false, format!("handshake failed: {e:#}")),
    };
    let v = Verified { host: host.clone(), status, attempts, seen_on_hub: seen, on_hub, pq, key_exchange };
    say(
        ctx,
        format!(
            "{host}: HTTP {status} after {attempts} request(s){}; key exchange {}",
            if on_hub { if seen { ", seen on this hub" } else { ", NOT seen on this hub yet" } } else { "" },
            v.key_exchange
        ),
    );
    Ok(v)
}

/// Before any DNS change: ask ttp itself (on its loopback listener) for the
/// site, so a broken upstream is caught while the old server still answers.
/// Only for hub sites with a publicly trusted (ACME) certificate; returns
/// `None` when the check doesn't apply.
pub async fn through_local_listener(cfg: &Config, host: &str) -> Result<Option<u16>> {
    let host = crate::config::normalize_host(host);
    let Some(site) = site_for_host(cfg, &host) else { bail!("no enabled site has {host}") };
    if site.connector != HUB || !matches!(site.cert, CertSource::Acme) {
        return Ok(None);
    }
    let addr =
        *cfg.server.listen.iter().find(|a| a.ip().is_loopback()).context("server.listen has no loopback address")?;
    let http = client(Some((&host, addr)))?;
    let url = format!("https://{host}:{}/?{}", addr.port(), new_tag());
    let resp = http.get(&url).send().await.with_context(|| format!("asking ttp for {host} on {addr}"))?;
    Ok(Some(resp.status().as_u16()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tags_are_random_and_url_safe() {
        let (a, b) = (new_tag(), new_tag());
        assert_ne!(a, b);
        assert!(a.starts_with("ttp-verify=") && a.len() == "ttp-verify=".len() + 24);
        assert!(a.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'=' || c == b'-'));
    }

    #[test]
    fn ok_needs_the_hub_to_see_hub_sites() {
        let v = Verified {
            host: "app.example.com".into(),
            status: 200,
            attempts: 1,
            seen_on_hub: false,
            on_hub: true,
            pq: true,
            key_exchange: "X25519MLKEM768".into(),
        };
        assert!(!v.ok(), "an answer from the old server doesn't count");
        assert!(Verified { seen_on_hub: true, ..v.clone() }.ok());
        assert!(Verified { on_hub: false, ..v.clone() }.ok(), "connector sites: an answer is enough");
        assert!(!Verified { on_hub: false, status: 502, ..v }.ok());
    }

    #[test]
    fn hosts_map_to_enabled_sites_only() {
        let mut off: Site = toml::from_str(
            "name = \"off\"\nhosts = [\"off.example.com\"]\nupstream = \"http://127.0.0.1:2\"\nenabled = false",
        )
        .unwrap();
        off.enabled = false;
        let on: Site =
            toml::from_str("name = \"on\"\nhosts = [\"on.example.com\"]\nupstream = \"http://127.0.0.1:1\"").unwrap();
        let cfg = Config { sites: vec![on, off], ..Default::default() };
        assert_eq!(site_for_host(&cfg, "ON.example.com.").map(|s| s.name.as_str()), Some("on"));
        assert!(site_for_host(&cfg, "off.example.com").is_none());
    }
}
