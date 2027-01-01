//! High-level operations, shared by the CLI and the web UI.
//!
//! The functions taking a [`Hub`] are for the web UI: run them inside
//! `hub.jobs().spawn(..)` and pass the job's [`JobCtx`] for progress lines.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use tracing::info;

use crate::acme::{self, Issued, IssuingGuard};
use crate::cloudflare::{self, Change, Client, LiveState};
use crate::config::{CertSource, Config, Exposure, HUB};
use crate::dns::Dns01;
use crate::hub::Hub;
use crate::jobs::JobCtx;
use crate::secrets::Secret;
use crate::tunnel;
use crate::verify::{self, Verified};

/// Run everything the hub needs: the proxy, cloudflared for the hub's
/// tunnel (if any site uses it), certificate renewal and the dashboard.
pub async fn serve(config_path: PathBuf, cfg: Config) -> Result<()> {
    let hub = Hub::start(config_path, cfg).await?;
    crate::web::spawn_hub(hub.clone()).await;
    crate::status::spawn(&hub);
    crate::proxy::shutdown_signal().await;
    info!("shutting down");
    hub.shutdown().await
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
        | Change::ReplaceWithCname { host, .. }
        | Change::DeleteCname { host, .. } => Some(host),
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

/// Only the tunnel-wide changes (create the tunnel, set its ingress): no
/// DNS or Access change for any host.
pub fn only_tunnel(changes: Vec<Change>) -> Vec<Change> {
    changes.into_iter().filter(|c| change_host(c).is_none()).collect()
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

// ---------------------------------------------------------------- with a Hub

fn say(ctx: Option<&JobCtx>, line: impl Into<String>) {
    let line = line.into();
    match ctx {
        Some(c) => c.log(line),
        None => info!("{line}"),
    }
}

fn actor(ctx: Option<&JobCtx>) -> String {
    ctx.map(|c| c.actor().to_owned()).unwrap_or_else(|| "cli".into())
}

fn check_connector(cfg: &Config, connector: &str) -> Result<()> {
    if connector != HUB && !cfg.connectors.iter().any(|c| c.name == connector) {
        bail!("no connector named {connector:?}");
    }
    Ok(())
}

/// Issue (or re-issue) a hub site's certificate now and start serving it.
/// Staging certificates go to `<cert_dir>/staging/` and are never served.
pub async fn issue_cert(hub: &Hub, site_name: &str, staging: bool, ctx: Option<&JobCtx>) -> Result<Issued> {
    let mut cfg = (*hub.config()).clone();
    if staging {
        cfg.acme.directory = "staging".into();
        cfg.server.cert_dir = Some(cfg.cert_dir().join("staging"));
    }
    let site =
        cfg.sites.iter().find(|s| s.name == site_name).with_context(|| format!("no site named {site_name:?}"))?.clone();
    let _guard = IssuingGuard::try_acquire(site_name)
        .with_context(|| format!("a certificate for {site_name:?} is being issued right now"))?;
    let client = hub.api().await?;
    let ca = if staging { "Let's Encrypt staging" } else { "Let's Encrypt" };
    say(ctx, format!("requesting a certificate for {} from {ca} (DNS-01 via Cloudflare)", site.hosts.join(", ")));
    let providers: Vec<Arc<dyn Dns01>> = vec![Arc::new(client)];
    let issued = acme::issue_site(&cfg, &site, &providers).await?;
    say(ctx, format!("issued {} (expires {})", issued.fullchain.display(), acme::fmt_time(issued.not_after)));
    if !staging {
        hub.reload_certs()?;
        say(ctx, format!("serving the new certificate for {site_name}"));
    }
    Ok(issued)
}

/// What `apply` would change for a connector. Read-only.
pub async fn plan(hub: &Hub, connector: &str) -> Result<Vec<Change>> {
    let cfg = hub.config();
    check_connector(&cfg, connector)?;
    let client = hub.api().await?;
    let live = LiveState::fetch(&client, &cfg, connector).await?;
    cloudflare::plan(&cfg, connector, &live)
}

/// Make the planned changes for a connector: only the tunnel-wide ones with
/// `tunnel_only`, otherwise tunnel-wide ones plus DNS/Access for `hosts`
/// (all hosts if empty). Rollback files are written before DNS changes.
pub async fn apply(
    hub: &Hub,
    connector: &str,
    hosts: &[String],
    tunnel_only: bool,
    ctx: Option<&JobCtx>,
) -> Result<Vec<String>> {
    if tunnel_only && !hosts.is_empty() {
        bail!("tunnel-only changes can't be limited to hosts");
    }
    let cfg = hub.config();
    check_connector(&cfg, connector)?;
    let client = hub.api().await?;
    let live = LiveState::fetch(&client, &cfg, connector).await?;
    let changes = cloudflare::plan(&cfg, connector, &live)?;
    let changes = if tunnel_only { only_tunnel(changes) } else { only_hosts(changes, hosts) };
    if changes.is_empty() {
        say(ctx, format!("{connector}: nothing to change at Cloudflare"));
        return Ok(Vec::new());
    }
    for c in &changes {
        say(ctx, format!("planned: {c}"));
    }
    let on_step = |line: &str| say(ctx, format!("done: {line}"));
    let lines = cloudflare::apply::apply_with(
        &client,
        &cfg,
        &live.account_id,
        &changes,
        &cloudflare::apply::default_rollback_dir(),
        &on_step,
    )
    .await?;
    if connector == HUB
        && let Err(e) = hub.ensure_tunnel().await
    {
        say(ctx, format!("the hub tunnel isn't running: {e:#}"));
    }
    Ok(lines)
}

/// Put back the DNS records saved in a rollback file.
pub async fn rollback(hub: &Hub, file: &Path, ctx: Option<&JobCtx>) -> Result<Vec<String>> {
    let client = hub.api().await?;
    say(ctx, format!("rolling back {}", file.display()));
    let lines = cloudflare::rollback(&client, file).await?;
    for l in &lines {
        say(ctx, format!("done: {l}"));
    }
    Ok(lines)
}

/// The canary flow for one site: make sure a hub site has its certificate,
/// set up the tunnel and its ingress, check the site through ttp itself
/// (hub sites), switch DNS for the site's hosts (rollback files first), then
/// prove each host reaches the right machine. On a failed check after the
/// switch it returns an error; the rollback files are in the job's log.
pub async fn move_site(hub: &Hub, site_name: &str, ctx: Option<&JobCtx>) -> Result<Vec<Verified>> {
    let cfg = hub.config();
    let site =
        cfg.sites.iter().find(|s| s.name == site_name).with_context(|| format!("no site named {site_name:?}"))?.clone();
    if !site.enabled {
        bail!("site {site_name:?} is disabled; enable it first");
    }
    if site.exposure != Exposure::Cloudflare {
        bail!("site {site_name:?} isn't exposed through Cloudflare (exposure = {:?})", site.exposure);
    }
    let on_hub = site.connector == HUB;

    if on_hub && matches!(site.cert, CertSource::Acme) {
        let (fullchain, key) = acme::cert_paths(&cfg, &site);
        if !fullchain.exists() || !key.exists() {
            say(ctx, format!("{site_name} has no certificate yet: issuing one"));
            issue_cert(hub, site_name, false, ctx).await?;
        }
    }

    say(ctx, format!("setting up tunnel {} and its ingress", cfg.cloudflare.tunnel_name(&site.connector)));
    apply(hub, &site.connector, &[], true, ctx).await?;

    if on_hub {
        hub.ensure_tunnel().await?;
        let n = hub.wait_tunnel_ready(Duration::from_secs(60)).await?;
        say(ctx, format!("hub tunnel has {n} edge connection(s)"));
        for host in &site.hosts {
            match verify::through_local_listener(&cfg, host).await? {
                Some(status) if status >= 500 => {
                    bail!("{host} answers HTTP {status} through ttp: fix the upstream before switching DNS")
                }
                Some(status) => say(ctx, format!("{host}: HTTP {status} through ttp on this machine")),
                None => say(ctx, format!("{host}: no local check (certificate isn't publicly trusted)")),
            }
        }
    }

    say(ctx, format!("switching DNS for {}", site.hosts.join(", ")));
    apply(hub, &site.connector, &site.hosts, false, ctx).await?;

    let mut results = Vec::new();
    for host in &site.hosts {
        results.push(verify::through_hostname(hub, host, Duration::from_secs(90), ctx).await?);
    }
    let failed: Vec<String> =
        results.iter().filter(|v| !v.ok()).map(|v| format!("{} (HTTP {})", v.host, v.status)).collect();
    if !failed.is_empty() {
        bail!(
            "not confirmed after the DNS switch: {}. Roll back with the rollback files listed above if it stays this way",
            failed.join(", ")
        );
    }
    say(ctx, format!("{site_name} moved"));
    Ok(results)
}

/// Take a site out of the config, then remove it from its tunnel's ingress
/// and delete its tunnel CNAMEs and ttp's Access logins for its hosts
/// (rollback files first). Its certificate files are left on disk.
pub async fn remove_site(hub: &Hub, site_name: &str, ctx: Option<&JobCtx>) -> Result<Vec<String>> {
    let cfg = hub.config();
    let site =
        cfg.sites.iter().find(|s| s.name == site_name).with_context(|| format!("no site named {site_name:?}"))?.clone();
    let name = site_name.to_owned();
    hub.update_config(&actor(ctx), &format!("remove site {site_name}"), move |c| {
        c.sites.retain(|s| s.name != name);
        Ok(())
    })
    .await?;
    say(ctx, format!("removed {site_name} from the config"));
    if site.exposure != Exposure::Cloudflare {
        return Ok(Vec::new());
    }
    apply(hub, &site.connector, &site.hosts, false, ctx).await
}

/// The files a connector machine needs to run its tunnel, in memory, for a
/// one-time download: `(relative path, contents)`. They contain the
/// tunnel's run token.
pub async fn connector_bundle(hub: &Hub, name: &str) -> Result<Vec<(String, Vec<u8>)>> {
    let cfg = hub.config();
    if name == HUB || !cfg.connectors.iter().any(|c| c.name == name) {
        bail!("no connector named {name:?}");
    }
    let client = hub.api().await?;
    let token = fetch_tunnel_token(&client, &cfg, name).await?;
    let base = dirs::data_dir().unwrap_or_else(|| PathBuf::from(".")).join("ttp").join("tmp");
    std::fs::create_dir_all(&base)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700))?;
    }
    let dir = base.join(format!("bundle-{}", verify::new_tag().trim_start_matches("ttp-verify=")));
    let read = || -> Result<Vec<(String, Vec<u8>)>> {
        let bundle = tunnel::write_connector_bundle(&dir, name, &token)?;
        let mut files = Vec::new();
        for path in &bundle.files {
            let rel = path.strip_prefix(&dir).unwrap_or(path).to_string_lossy().into_owned();
            files.push((rel, std::fs::read(path).with_context(|| format!("reading {}", path.display()))?));
        }
        Ok(files)
    };
    let result = read();
    let _ = std::fs::remove_dir_all(&dir);
    result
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
        assert_eq!(only_hosts(changes.clone(), &[]).len(), 4);
        let tunnel_wide = only_tunnel(changes);
        assert_eq!(tunnel_wide.len(), 2);
        assert!(tunnel_wide.iter().all(|c| change_host(c).is_none()));
    }
}
