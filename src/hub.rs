//! The running hub: config, proxy, cloudflared, certificate renewal and
//! background jobs, shared by `ttp serve` and the web UI as an `Arc<Hub>`.
//!
//! # API for the web UI
//!
//! ```text
//! Hub::start(config_path, cfg) -> Result<Arc<Hub>>     // serve: listeners + cloudflared + renewal
//! Hub::offline(config_path, cfg, history_dir) -> Result<Arc<Hub>>  // tests/tools: serves nothing
//! hub.config() -> Arc<Config>
//! hub.config_path() -> &Path
//! hub.update_config(actor, what, |cfg| { ...; Ok(()) }).await -> Result<Arc<Config>>
//! hub.reload_from_disk().await -> Result<Arc<Config>>  // also on SIGHUP
//! hub.restart_needed() -> Option<String>               // [server]/[ui] edits need a restart
//! hub.jobs() -> &Jobs                                  // spawn / get / list / subscribe
//! hub.access_tap() -> &AccessTap                       // recent(n) / find(needle)
//! hub.api().await -> Result<cloudflare::Client>        // keychain token, read once (bounded wait)
//! hub.tunnel_status() -> TunnelStatus
//! hub.ensure_tunnel().await, hub.wait_tunnel_ready(timeout).await
//! hub.reload_certs() -> Result<Vec<String>>            // returns sites still without a certificate
//! hub.wake_renewal()
//! ```
//!
//! Long operations live in [`crate::ops`] (issue_cert, plan, apply,
//! rollback, move_site, remove_site, connector_bundle) and
//! [`crate::verify::through_hostname`]; run them inside `hub.jobs().spawn(..)`.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow};
use arc_swap::ArcSwap;
use serde::Serialize;
use tokio::sync::Notify;
use tracing::{info, warn};

use crate::cloudflare::{Client, TokenLoader};
use crate::config::{Config, Exposure, HUB, PqPolicy};
use crate::dns::Dns01;
use crate::proxy::{self, Proxy, RouteTable};
use crate::tunnel::{self, Supervisor};
use crate::visits::{self, Recorder};
use crate::{acme, tls};

pub use crate::jobs::{JobCtx, JobEvent, JobId, JobSnapshot, JobState, Jobs};
pub use crate::proxy::{AccessEntry, AccessTap};

/// Config history files kept.
pub const KEEP_HISTORY: usize = 50;
/// How often cloudflared's readiness is checked for [`Hub::tunnel_status`].
const TUNNEL_POLL: Duration = Duration::from_secs(10);

/// The hub's own tunnel, as last seen.
#[derive(Debug, Clone, Default, Serialize)]
pub struct TunnelStatus {
    /// e.g. "ttp-hub".
    pub tunnel: String,
    /// Some enabled hub site is exposed through Cloudflare.
    pub needed: bool,
    /// cloudflared is being supervised.
    pub running: bool,
    pub ready_connections: u32,
    pub restarts: u32,
    pub checked: Option<SystemTime>,
    /// Why it isn't running, if it should be.
    pub error: Option<String>,
}

pub struct Hub {
    config_path: PathBuf,
    cfg: Arc<ArcSwap<Config>>,
    /// Serialises config edits.
    edit: tokio::sync::Mutex<()>,
    proxy: Arc<Proxy>,
    resolver: Arc<tls::Resolver>,
    jobs: Jobs,
    renew_wake: Arc<Notify>,
    tunnel: tokio::sync::Mutex<Option<Supervisor>>,
    status: Mutex<TunnelStatus>,
    history_dir: PathBuf,
    restart_needed: Mutex<Option<String>>,
    /// The config file's bytes as ttp last read or wrote them. An edit that
    /// finds different bytes on disk (a hand edit) reloads the file first, so
    /// the hand edit isn't overwritten.
    on_disk: Mutex<Option<Vec<u8>>>,
    visits: Arc<Recorder>,
}

/// Routes and certificates built from a config, before it's installed.
struct Prepared {
    routes: RouteTable,
    store: tls::CertStore,
    missing: Vec<String>,
}

pub fn default_history_dir() -> PathBuf {
    dirs::data_dir().unwrap_or_else(|| PathBuf::from(".")).join("ttp").join("config-history")
}

fn needs_hub_tunnel(cfg: &Config) -> bool {
    cfg.sites.iter().any(|s| s.enabled && s.exposure == Exposure::Cloudflare && s.connector == HUB)
}

fn prepare(cfg: &Config) -> Result<Prepared> {
    // Upstream connections prefer post-quantum but never require it.
    let routes = RouteTable::from_config(cfg, tls::provider(PqPolicy::Prefer))?;
    let (store, missing) = tls::CertStore::from_config(cfg, &tls::provider(cfg.server.pq))?;
    Ok(Prepared { routes, store, missing })
}

impl Hub {
    fn assemble(
        config_path: PathBuf,
        cfg: Config,
        built: proxy::Built,
        history_dir: PathBuf,
        visits: Recorder,
    ) -> Arc<Hub> {
        let visits = Arc::new(visits);
        built.proxy.record_visits(visits.clone());
        let name = cfg.cloudflare.tunnel_name(HUB);
        let needed = needs_hub_tunnel(&cfg);
        Arc::new(Hub {
            cfg: Arc::new(ArcSwap::from_pointee(cfg)),
            edit: tokio::sync::Mutex::new(()),
            proxy: built.proxy,
            resolver: built.resolver,
            jobs: Jobs::new(),
            renew_wake: Arc::new(Notify::new()),
            tunnel: tokio::sync::Mutex::new(None),
            status: Mutex::new(TunnelStatus { tunnel: name, needed, ..Default::default() }),
            on_disk: Mutex::new(std::fs::read(&config_path).ok()),
            config_path,
            history_dir,
            restart_needed: Mutex::new(None),
            visits,
        })
    }

    /// Start serving: listeners, cloudflared for the hub tunnel (if a hub
    /// site needs it), certificate renewal, config reload on SIGHUP. A tunnel
    /// that can't start is reported in [`Hub::tunnel_status`], not fatal, so
    /// the web UI stays reachable to fix it.
    pub async fn start(config_path: PathBuf, cfg: Config) -> Result<Arc<Hub>> {
        let built = proxy::start(&cfg).await?;
        // Serving matters more than counting: without the file, count in memory.
        let visits = Recorder::open(&visits::default_path()).or_else(|e| {
            warn!(error = %format!("{e:#}"), "traffic counts won't survive a restart");
            Recorder::in_memory()
        })?;
        let hub = Hub::assemble(config_path, cfg, built, default_history_dir(), visits);

        if let Err(e) = hub.ensure_tunnel().await {
            warn!(error = %format!("{e:#}"), "the hub tunnel isn't running");
        }

        let providers: acme::ProviderSource = Arc::new(|| {
            Box::pin(async { Ok(vec![Arc::new(TokenLoader::keychain().client().await?) as Arc<dyn Dns01>]) })
        });
        tokio::spawn(acme::renewal_loop(hub.cfg.clone(), providers, hub.resolver.clone(), hub.renew_wake.clone()));

        tokio::spawn(save_visits(Arc::downgrade(&hub)));
        tokio::spawn(poll_tunnel(Arc::downgrade(&hub)));
        #[cfg(unix)]
        tokio::spawn(reload_on_sighup(Arc::downgrade(&hub)));
        Ok(hub)
    }

    /// A hub that serves nothing: no listeners, no cloudflared, no renewal.
    /// Config edits, jobs and the access tap work. For tests and tools.
    pub fn offline(config_path: PathBuf, cfg: Config, history_dir: PathBuf) -> Result<Arc<Hub>> {
        let built = proxy::build(&cfg)?;
        Ok(Hub::assemble(config_path, cfg, built, history_dir, Recorder::in_memory()?))
    }

    pub fn config(&self) -> Arc<Config> {
        self.cfg.load_full()
    }

    pub fn config_path(&self) -> &Path {
        &self.config_path
    }

    pub fn jobs(&self) -> &Jobs {
        &self.jobs
    }

    pub fn access_tap(&self) -> &AccessTap {
        self.proxy.access_tap()
    }

    /// Requests per site since ttp started.
    pub fn traffic(&self) -> &crate::traffic::Traffic {
        self.proxy.traffic()
    }

    /// Requests per site, hour and country, kept across restarts.
    pub fn visits(&self) -> &Arc<Recorder> {
        &self.visits
    }

    /// A Cloudflare client with the API token from the keychain of this
    /// session. The token is read once and kept (forgotten on SIGHUP); a
    /// keychain that doesn't answer (a prompt on the hub's screen) gives an
    /// error after a bounded wait instead of blocking.
    pub async fn api(&self) -> Result<Client> {
        TokenLoader::keychain().client().await
    }

    /// Edit the config: `f` changes a copy, which is validated and its routes
    /// and certificates built; only then is it saved (atomically, 0600, the
    /// previous file kept in the history directory) and swapped in. On any
    /// error nothing is written and the running config is unchanged. Open
    /// connections keep their old routes; new ones get the new config.
    pub async fn update_config(
        &self,
        actor: &str,
        what: &str,
        f: impl FnOnce(&mut Config) -> Result<()> + Send,
    ) -> Result<Arc<Config>> {
        let (outcome, reloaded) = {
            let _edit = self.edit.lock().await;
            let (mut new, reloaded) = match self.changed_on_disk() {
                Some(_) => {
                    warn!(path = %self.config_path.display(), "the config file was edited by hand; reloading it before this change");
                    let disk = Config::load(&self.config_path)
                        .context("the config file was edited by hand and doesn't load; fix it first")?;
                    // Apply the hand edit now, as a reload would: if `f` then
                    // refuses the change (say, because the page it came from
                    // was drawn from the old config), the next page is drawn
                    // from what's in the file instead of failing the same way.
                    let prepared = prepare(&disk)?;
                    self.remember_disk();
                    let disk = Arc::new(disk);
                    self.install(disk.clone(), prepared);
                    ((*disk).clone(), true)
                }
                None => ((*self.cfg.load_full()).clone(), false),
            };
            let outcome = (move || -> Result<Arc<Config>> {
                f(&mut new)?;
                new.normalize();
                new.validate()?;
                let prepared = prepare(&new)?;
                self.save_with_history(&new)?;
                self.remember_disk();
                let new = Arc::new(new);
                self.install(new.clone(), prepared);
                Ok(new)
            })();
            (outcome, reloaded)
        };
        if outcome.is_ok() {
            info!(target: "ttp::audit", actor, what, path = %self.config_path.display(), "config changed");
        }
        if (outcome.is_ok() || reloaded)
            && let Err(e) = self.ensure_tunnel().await
        {
            warn!(error = %format!("{e:#}"), "the hub tunnel isn't running");
        }
        outcome
    }

    /// Read the config file again (after a hand edit) and apply it.
    pub async fn reload_from_disk(&self) -> Result<Arc<Config>> {
        let new = {
            let _edit = self.edit.lock().await;
            let new = Config::load(&self.config_path)?;
            let prepared = prepare(&new)?;
            self.remember_disk();
            let new = Arc::new(new);
            self.install(new.clone(), prepared);
            new
        };
        info!(path = %self.config_path.display(), "reloaded the config");
        if let Err(e) = self.ensure_tunnel().await {
            warn!(error = %format!("{e:#}"), "the hub tunnel isn't running");
        }
        Ok(new)
    }

    fn install(&self, new: Arc<Config>, prepared: Prepared) {
        let old = self.cfg.load_full();
        let section = |c: &Config| (toml::to_string(&c.server).ok(), toml::to_string(&c.ui).ok(), c.status.clone());
        if section(&old) != section(&new) {
            let msg = "listen addresses, TLS policy, trusted proxies, the dashboard and the status feed change on the next restart";
            warn!("{msg}");
            *self.restart_needed.lock().expect("restart lock") = Some(msg.into());
        }
        for site in &prepared.missing {
            warn!(site, "no certificate yet; the site can't be served until one is issued");
        }
        self.proxy.replace_routes(prepared.routes);
        self.resolver.replace(prepared.store);
        {
            let mut st = self.status.lock().expect("status lock");
            st.needed = needs_hub_tunnel(&new);
        }
        self.cfg.store(new);
    }

    /// The file's bytes, if they differ from what ttp last read or wrote.
    fn changed_on_disk(&self) -> Option<Vec<u8>> {
        let now = std::fs::read(&self.config_path).ok()?;
        let known = self.on_disk.lock().expect("on_disk lock");
        (known.as_deref() != Some(now.as_slice())).then_some(now)
    }

    fn remember_disk(&self) {
        *self.on_disk.lock().expect("on_disk lock") = std::fs::read(&self.config_path).ok();
    }

    fn save_with_history(&self, new: &Config) -> Result<()> {
        if self.config_path.exists() {
            let old = std::fs::read(&self.config_path)
                .with_context(|| format!("reading {} to keep a copy", self.config_path.display()))?;
            write_history(&self.history_dir, &old)?;
        }
        new.save(&self.config_path).with_context(|| format!("saving {}", self.config_path.display()))
    }

    /// Set after an edit to a part of the config that is only read at start-up.
    pub fn restart_needed(&self) -> Option<String> {
        self.restart_needed.lock().expect("restart lock").clone()
    }

    /// Load every hub site's certificate again (after issuing one).
    pub fn reload_certs(&self) -> Result<Vec<String>> {
        let cfg = self.config();
        let (store, missing) = tls::CertStore::from_config(&cfg, &tls::provider(cfg.server.pq))?;
        self.resolver.replace(store);
        Ok(missing)
    }

    /// Start a renewal check now.
    pub fn wake_renewal(&self) {
        self.renew_wake.notify_one();
    }

    pub fn tunnel_status(&self) -> TunnelStatus {
        self.status.lock().expect("status lock").clone()
    }

    /// Start cloudflared for the hub tunnel if a hub site needs it and it
    /// isn't running. The run token comes from the token file, or from the
    /// API (and is then saved to the token file, 0600).
    pub async fn ensure_tunnel(&self) -> Result<()> {
        let cfg = self.config();
        let name = cfg.cloudflare.tunnel_name(HUB);
        if !needs_hub_tunnel(&cfg) {
            self.status.lock().expect("status lock").needed = false;
            return Ok(());
        }
        let mut sup = self.tunnel.lock().await;
        if sup.is_some() {
            return Ok(());
        }
        let started = async {
            let path = tunnel::token_file(&name);
            let token = match tunnel::read_token_file(&path)? {
                Some(token) => token,
                None => {
                    let client = self.api().await.map_err(|e| {
                        anyhow!("no tunnel token at {} and no Cloudflare API token to fetch one: {e:#}", path.display())
                    })?;
                    let token = crate::ops::fetch_tunnel_token(&client, &cfg, HUB).await?;
                    tunnel::write_token_file(&path, &token)?;
                    info!(path = %path.display(), "saved the hub tunnel's token");
                    token
                }
            };
            let opts = tunnel::Options::new(tunnel::find_cloudflared(None)?)?;
            Ok::<_, anyhow::Error>(Supervisor::spawn(name.clone(), token, opts))
        }
        .await;
        let mut st = self.status.lock().expect("status lock");
        st.tunnel = name;
        st.needed = true;
        match started {
            Ok(s) => {
                *sup = Some(s);
                st.running = true;
                st.error = None;
                Ok(())
            }
            Err(e) => {
                st.running = false;
                st.error = Some(format!("{e:#}"));
                Err(e)
            }
        }
    }

    /// Wait until the hub tunnel has an edge connection. Returns how many.
    pub async fn wait_tunnel_ready(&self, timeout: Duration) -> Result<u32> {
        let sup = self.tunnel.lock().await;
        let sup = sup.as_ref().context("the hub tunnel isn't running")?;
        Ok(sup.ready(timeout).await?.ready_connections)
    }

    /// Save the traffic counts and stop cloudflared (on shutdown).
    pub async fn shutdown(&self) -> Result<()> {
        if let Err(e) = self.visits.flush() {
            warn!(error = %format!("{e:#}"), "the last traffic counts weren't saved");
        }
        if let Some(sup) = self.tunnel.lock().await.take() {
            sup.stop().await?;
        }
        Ok(())
    }
}

/// Keep a copy of the previous config file, 0600, and prune old copies.
fn write_history(dir: &Path, contents: &[u8]) -> Result<PathBuf> {
    std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    let stamp = crate::cloudflare::apply::timestamp(
        SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0),
    );
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut n = 0;
    let (path, mut file) = loop {
        let name = if n == 0 { format!("{stamp}-ttp.toml") } else { format!("{stamp}-{n}-ttp.toml") };
        let path = dir.join(name);
        match opts.open(&path) {
            Ok(f) => break (path, f),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && n < 100 => n += 1,
            Err(e) => return Err(e).with_context(|| format!("creating {}", path.display())),
        }
    };
    std::io::Write::write_all(&mut file, contents)?;
    file.sync_all()?;

    let mut copies: Vec<PathBuf> = std::fs::read_dir(dir)?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.ends_with("-ttp.toml")))
        .collect();
    copies.sort();
    let excess = copies.len().saturating_sub(KEEP_HISTORY);
    for old in &copies[..excess] {
        let _ = std::fs::remove_file(old);
    }
    Ok(path)
}

async fn save_visits(hub: Weak<Hub>) {
    loop {
        tokio::time::sleep(visits::FLUSH_EVERY).await;
        let Some(visits) = hub.upgrade().map(|h| h.visits.clone()) else { return };
        if let Ok(Err(e)) = tokio::task::spawn_blocking(move || visits.flush()).await {
            warn!(error = %format!("{e:#}"), "traffic counts not saved; trying again in a minute");
        }
    }
}

async fn poll_tunnel(hub: Weak<Hub>) {
    let mut was_ready = false;
    loop {
        tokio::time::sleep(TUNNEL_POLL).await;
        let Some(hub) = hub.upgrade() else { return };
        let (running, ready, restarts) = {
            let sup = hub.tunnel.lock().await;
            match sup.as_ref() {
                Some(s) => {
                    let ready = s.ready(Duration::from_secs(3)).await.map(|r| r.ready_connections).unwrap_or(0);
                    (true, ready, s.restarts())
                }
                None => (false, 0, 0),
            }
        };
        if running && (ready > 0) != was_ready {
            if ready > 0 {
                info!(connections = ready, "hub tunnel connected");
            } else {
                warn!("hub tunnel has no edge connections; cloudflared keeps retrying");
            }
            was_ready = ready > 0;
        }
        let mut st = hub.status.lock().expect("status lock");
        st.running = running;
        st.ready_connections = ready;
        st.restarts = restarts;
        st.checked = Some(SystemTime::now());
    }
}

#[cfg(unix)]
async fn reload_on_sighup(hub: Weak<Hub>) {
    use tokio::signal::unix::{SignalKind, signal};
    let Ok(mut hup) = signal(SignalKind::hangup()) else { return };
    while hup.recv().await.is_some() {
        let Some(hub) = hub.upgrade() else { return };
        // Pick up a token changed with `ttp secret set cloudflare` too.
        TokenLoader::keychain().forget();
        if let Err(e) = hub.reload_from_disk().await {
            warn!(error = %format!("{e:#}"), "SIGHUP: the config wasn't reloaded");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Site;

    fn site(name: &str, host: &str, upstream: &str) -> Site {
        toml::from_str(&format!("name = {name:?}\nhosts = [{host:?}]\nupstream = {upstream:?}")).unwrap()
    }

    fn setup() -> (tempfile::TempDir, Arc<Hub>) {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg =
            Config { sites: vec![site("app", "app.example.com", "http://127.0.0.1:3000")], ..Default::default() };
        cfg.server.cert_dir = Some(dir.path().join("certs"));
        cfg.validate().unwrap();
        let path = dir.path().join("ttp.toml");
        cfg.save(&path).unwrap();
        let hub = Hub::offline(path, cfg, dir.path().join("history")).unwrap();
        (dir, hub)
    }

    #[tokio::test]
    async fn a_rejected_edit_changes_nothing() {
        let (dir, hub) = setup();
        let before = std::fs::read_to_string(hub.config_path()).unwrap();
        let err = hub
            .update_config("tester", "add a duplicate host", |c| {
                c.sites.push(site("dup", "app.example.com", "http://127.0.0.1:3001"));
                Ok(())
            })
            .await
            .unwrap_err();
        assert!(format!("{err:#}").contains("app.example.com"), "{err:#}");
        let err = hub.update_config("tester", "refused by the closure", |_| anyhow::bail!("no thanks")).await;
        assert!(err.is_err());
        assert_eq!(std::fs::read_to_string(hub.config_path()).unwrap(), before, "file untouched");
        assert!(!dir.path().join("history").exists(), "no history written");
        assert_eq!(hub.config().sites.len(), 1, "running config untouched");
    }

    #[tokio::test]
    async fn a_hand_edit_is_kept_by_the_next_edit() {
        let (_dir, hub) = setup();
        let mut by_hand = Config::load(hub.config_path()).unwrap();
        by_hand.sites.push(site("hand", "hand.example.com", "http://127.0.0.1:3002"));
        by_hand.save(hub.config_path()).unwrap();
        let new = hub
            .update_config("tester", "add wiki", |c| {
                c.sites.push(site("wiki", "wiki.example.com", "http://127.0.0.1:3001"));
                Ok(())
            })
            .await
            .unwrap();
        let names: Vec<_> = new.sites.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(names, ["app", "hand", "wiki"]);
        let on_disk = Config::load(hub.config_path()).unwrap();
        assert_eq!(on_disk.sites.len(), 3, "the hand edit survives on disk");
    }

    #[tokio::test]
    async fn a_hand_edit_is_applied_even_when_the_next_edit_is_refused() {
        let (_dir, hub) = setup();
        let mut by_hand = Config::load(hub.config_path()).unwrap();
        by_hand.sites.push(site("hand", "hand.example.com", "http://127.0.0.1:3002"));
        by_hand.save(hub.config_path()).unwrap();
        let err = hub.update_config("tester", "drawn from the old config", |_| anyhow::bail!("stale page")).await;
        assert!(err.is_err());
        let names: Vec<_> = hub.config().sites.iter().map(|s| s.name.clone()).collect();
        assert_eq!(names, ["app", "hand"], "the running config now matches the file, so a fresh page can succeed");
        hub.update_config("tester", "from a fresh page", |c| {
            assert!(c.sites.iter().any(|s| s.name == "hand"));
            Ok(())
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn an_edit_is_saved_with_history_and_applied() {
        let (dir, hub) = setup();
        let before = std::fs::read_to_string(hub.config_path()).unwrap();
        let new = hub
            .update_config("tester", "add wiki", |c| {
                c.sites.push(site("wiki", "Wiki.Example.com", "http://127.0.0.1:3001"));
                Ok(())
            })
            .await
            .unwrap();
        assert_eq!(new.sites.len(), 2);
        assert_eq!(new.sites[1].hosts, vec!["wiki.example.com"], "hosts are normalised");
        assert_eq!(hub.config().sites.len(), 2);
        let on_disk = Config::load(hub.config_path()).unwrap();
        assert_eq!(on_disk.sites.len(), 2);
        let history: Vec<_> =
            std::fs::read_dir(dir.path().join("history")).unwrap().map(|e| e.unwrap().path()).collect();
        assert_eq!(history.len(), 1);
        assert_eq!(std::fs::read_to_string(&history[0]).unwrap(), before, "the previous file is kept");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&history[0]).unwrap().permissions().mode() & 0o777, 0o600);
            assert_eq!(std::fs::metadata(hub.config_path()).unwrap().permissions().mode() & 0o777, 0o600);
        }
        assert!(hub.restart_needed().is_none(), "sites change live");

        hub.update_config("tester", "move the listener", |c| {
            c.server.listen = vec!["127.0.0.1:9443".parse().unwrap()];
            Ok(())
        })
        .await
        .unwrap();
        assert!(hub.restart_needed().is_some(), "listen addresses need a restart");
    }

    #[tokio::test]
    async fn reload_from_disk_picks_up_a_hand_edit() {
        let (_dir, hub) = setup();
        let mut cfg = (*hub.config()).clone();
        cfg.sites[0].upstream = "http://127.0.0.1:4000".into();
        cfg.save(hub.config_path()).unwrap();
        let new = hub.reload_from_disk().await.unwrap();
        assert_eq!(new.sites[0].upstream, "http://127.0.0.1:4000");
        std::fs::write(hub.config_path(), "this is not toml [").unwrap();
        assert!(hub.reload_from_disk().await.is_err());
        assert_eq!(hub.config().sites[0].upstream, "http://127.0.0.1:4000", "a bad file changes nothing");
    }

    #[test]
    fn history_is_pruned_to_the_newest_copies() {
        let dir = tempfile::tempdir().unwrap();
        for i in 0..KEEP_HISTORY + 5 {
            std::fs::write(dir.path().join(format!("2026010{}T000000Z-{i:03}-ttp.toml", i % 10)), "x").unwrap();
        }
        write_history(dir.path(), b"new").unwrap();
        let n = std::fs::read_dir(dir.path()).unwrap().count();
        assert_eq!(n, KEEP_HISTORY);
    }
}
