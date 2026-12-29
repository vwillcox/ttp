//! High-level operations, shared by the CLI and (later) the web UI.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use tracing::{info, warn};

use crate::acme::{self, Issued};
use crate::cloudflare::{self, Change, Client, LiveState};
use crate::config::{Config, Exposure, HUB};
use crate::dns::Dns01;
use crate::secrets::Secret;
use crate::{proxy, tunnel};

/// Run everything the hub needs: the proxy, cloudflared for the hub's
/// tunnel (if any site uses it), and certificate renewal.
pub async fn serve(cfg: Config) -> Result<()> {
    let built = proxy::start(&cfg).await?;
    crate::web::spawn(&cfg).await;
    let api = Client::from_keychain();

    let needs_tunnel = cfg.sites.iter().any(|s| s.enabled && s.exposure == Exposure::Cloudflare && s.connector == HUB);
    let supervisor = if needs_tunnel {
        let name = cfg.cloudflare.tunnel_name(HUB);
        let path = tunnel::token_file(&name);
        let token = match tunnel::read_token_file(&path)? {
            Some(token) => token,
            None => {
                let client = api.as_ref().map_err(|e| {
                    anyhow!("no tunnel token at {} and no Cloudflare API token to fetch one: {e:#}", path.display())
                })?;
                fetch_tunnel_token(client, &cfg, HUB).await?
            }
        };
        let opts = tunnel::Options::new(tunnel::find_cloudflared(None)?)?;
        let sup = tunnel::Supervisor::spawn(name.clone(), token, opts);
        match sup.ready(Duration::from_secs(60)).await {
            Ok(s) => info!(tunnel = %name, connections = s.ready_connections, "tunnel connected"),
            Err(e) => {
                warn!(tunnel = %name, error = %format!("{e:#}"), "tunnel not ready yet; cloudflared keeps retrying")
            }
        }
        Some(sup)
    } else {
        None
    };

    match api {
        Ok(client) => {
            let providers: Vec<Arc<dyn Dns01>> = vec![Arc::new(client)];
            tokio::spawn(acme::renewal_loop(cfg.clone(), providers, built.resolver.clone()));
        }
        Err(e) => warn!(
            error = %format!("{e:#}"),
            "certificate renewal is off: no Cloudflare API token in this session's keychain"
        ),
    }

    proxy::shutdown_signal().await;
    info!("shutting down");
    if let Some(sup) = supervisor {
        sup.stop().await?;
    }
    Ok(())
}

/// Issue one site's certificate now. Staging certificates go to
/// `<cert_dir>/staging/` so they never replace a real one.
pub async fn cert_issue(cfg: &Config, site_name: &str, staging: bool) -> Result<Issued> {
    let mut cfg = cfg.clone();
    if staging {
        cfg.acme.directory = "staging".into();
        cfg.server.cert_dir = Some(cfg.cert_dir().join("staging"));
    }
    let site =
        cfg.sites.iter().find(|s| s.name == site_name).with_context(|| format!("no site named {site_name:?}"))?.clone();
    let providers: Vec<Arc<dyn Dns01>> = vec![Arc::new(Client::from_keychain()?)];
    acme::issue_site(&cfg, &site, &providers).await
}

/// Fetch live state and plan the changes for one connector. Read-only.
pub async fn cloudflare_plan(cfg: &Config, connector: &str) -> Result<(Client, LiveState, Vec<Change>)> {
    let client = Client::from_keychain()?;
    let live = LiveState::fetch(&client, cfg, connector).await?;
    let changes = cloudflare::plan(cfg, connector, &live)?;
    Ok((client, live, changes))
}

/// The hostname a change is about, if it's about one.
pub fn change_host(change: &Change) -> Option<&str> {
    match change {
        Change::CreateTunnel { .. } | Change::SetIngress { .. } => None,
        Change::CreateAccessApp { host, .. }
        | Change::UpdateAccessApp { host, .. }
        | Change::RemoveAccessApp { host, .. }
        | Change::CreateCname { host, .. }
        | Change::ReplaceWithCname { host, .. } => Some(host),
    }
}

/// Keep tunnel-wide changes, and per-host changes only for `hosts` (all of
/// them if `hosts` is empty). Ingress may mention other hosts; that is
/// harmless until their DNS points at the tunnel.
pub fn only_hosts(changes: Vec<Change>, hosts: &[String]) -> Vec<Change> {
    if hosts.is_empty() {
        return changes;
    }
    changes
        .into_iter()
        .filter(|c| change_host(c).is_none_or(|h| hosts.iter().any(|x| x.eq_ignore_ascii_case(h))))
        .collect()
}

pub async fn fetch_tunnel_token(client: &Client, cfg: &Config, connector: &str) -> Result<Secret> {
    let name = cfg.cloudflare.tunnel_name(connector);
    let account = client.account_id(&cfg.cloudflare).await?;
    let tunnel = client
        .find_tunnel(&account, &name)
        .await?
        .with_context(|| format!("tunnel {name} doesn't exist yet; run `ttp cloudflare apply` first"))?;
    client.tunnel_token(&account, &tunnel.id).await
}

/// Save a connector's tunnel token to a 0600 file (for the hub's `serve`).
pub async fn save_tunnel_token(cfg: &Config, connector: &str, out: &Path) -> Result<()> {
    let client = Client::from_keychain()?;
    let token = fetch_tunnel_token(&client, cfg, connector).await?;
    tunnel::write_token_file(out, &token)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_filter_keeps_tunnel_wide_changes() {
        let changes = vec![
            Change::CreateTunnel { name: "ttp-hub".into() },
            Change::SetIngress { tunnel: "ttp-hub".into(), rules: vec![] },
            Change::CreateCname { zone_id: "z".into(), host: "ttp-test.example.com".into(), tunnel: "ttp-hub".into() },
            Change::ReplaceWithCname {
                zone_id: "z".into(),
                host: "app.example.com".into(),
                tunnel: "ttp-hub".into(),
                old: vec![],
            },
        ];
        let kept = only_hosts(changes.clone(), &["TTP-TEST.example.com".into()]);
        assert_eq!(kept.len(), 3);
        assert!(kept.iter().all(|c| change_host(c) != Some("app.example.com")));
        assert_eq!(only_hosts(changes, &[]).len(), 4);
    }
}
