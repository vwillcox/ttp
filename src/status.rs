//! The status feed: how each site is doing, for a dashboard elsewhere in the
//! house. Off unless the config has a `[status]` section.
//!
//! It is a listener of its own, apart from the web UI, because it is made to
//! be reached over the home network by something that can't use a passkey:
//! - it answers one thing, `GET /v1/status`, and can change nothing;
//! - it speaks only TLS 1.3, with a certificate it makes for itself once. The
//!   dashboard is given that certificate's SHA-256 and trusts nothing else;
//! - every request needs the token. Both come in one connection code, from
//!   `ttp status code`;
//! - it says nothing about visitors (addresses, paths) or about where the
//!   sites' apps are.

use std::collections::HashMap;
use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use bytes::Bytes;
use futures_util::future::join_all;
use http::header::{self, HeaderMap, HeaderValue};
use http::{Method, Request, Response, StatusCode};
use http_body_util::Full;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use rustls::ServerConfig;
use serde::Serialize;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tracing::{debug, info, warn};

use crate::config::{Config, Exposure, PqPolicy, Site};
use crate::hub::{Hub, TunnelStatus};
use crate::traffic::{Counts, Traffic};
use crate::web::store;
use crate::web::view::{self, CertState};
use crate::{proxy, tls, verify};

const CHECK_TIMEOUT: Duration = Duration::from_secs(10);
/// A site that fails is asked once more before it's called down.
const SECOND_TRY: Duration = Duration::from_secs(5);
/// The address may not exist yet just after start-up.
const BIND_RETRY: Duration = Duration::from_secs(30);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
/// Each connection carries one request, and is closed after this.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_CONNECTIONS: usize = 32;
/// So that one machine can't take every place.
const MAX_PER_ADDRESS: usize = 8;

/// Where the feed keeps its certificate and token.
pub fn default_dir() -> PathBuf {
    store::default_data_dir().join("status")
}

// ------------------------------------------------------- certificate and token

/// The feed's own certificate and key, in one file, made the first time it's
/// needed. `ttp status code` and `serve` may both get here first: only one
/// file can be put in place, and the other then uses that one.
fn identity(dir: &Path) -> Result<PathBuf> {
    let path = dir.join("identity.pem");
    if !path.exists() {
        let key = rcgen::KeyPair::generate()?;
        let cert = rcgen::CertificateParams::new(vec!["ttp-status".to_owned()])?.self_signed(&key)?;
        let mine = dir.join(format!("identity-{}.new", store::random_hex(8)));
        store::write_private(&mine, format!("{}{}", cert.pem(), key.serialize_pem()).as_bytes())?;
        let placed = std::fs::hard_link(&mine, &path);
        let _ = std::fs::remove_file(&mine);
        if let Err(e) = placed
            && !path.exists()
        {
            return Err(e).with_context(|| format!("couldn't create {}", path.display()));
        }
    }
    Ok(path)
}

fn token_path(dir: &Path) -> PathBuf {
    dir.join("token")
}

fn read_token(dir: &Path) -> Option<String> {
    let t = std::fs::read_to_string(token_path(dir)).ok()?.trim().to_owned();
    (t.len() >= 32).then_some(t)
}

/// The connection code: `ttp-status:<address>/<certificate SHA-256>/<token>`.
/// Makes the certificate and token if there are none yet.
pub fn code(dir: &Path, listen: SocketAddr, new_token: bool) -> Result<String> {
    let id = identity(dir)?;
    let leaf = tls::load_certs(&id)?.remove(0);
    let token = match read_token(dir) {
        Some(t) if !new_token => t,
        _ => {
            let t = store::random_hex(32);
            store::write_private(&token_path(dir), t.as_bytes())?;
            t
        }
    };
    Ok(format!("ttp-status:{listen}/{}/{token}", store::sha256_hex(&leaf)))
}

fn acceptor(dir: &Path) -> Result<TlsAcceptor> {
    let id = identity(dir)?;
    let mut cfg = ServerConfig::builder_with_provider(tls::provider(PqPolicy::Prefer))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(tls::load_certs(&id)?, tls::load_key(&id)?)
        .context("the status feed's certificate")?;
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(TlsAcceptor::from(Arc::new(cfg)))
}

// ---------------------------------------------------------------- what it says

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum State {
    Up,
    Down,
    /// Turned off in the config.
    Off,
    /// Not checked yet.
    Checking,
    /// ttp has no way to tell: a connector's site that isn't on Cloudflare or
    /// has only wildcard names, or one whose Access login answers for it.
    Unknown,
}

/// Why a site is down.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Problem {
    /// Its app doesn't answer.
    App,
    /// It answers with a server error.
    Error,
    /// The hub's tunnel has no connection to Cloudflare.
    Tunnel,
    /// Its certificate is missing, unreadable or out of date.
    Certificate,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Cert {
    /// `valid`, `expiring`, `expired`, `missing` or `unreadable`.
    pub state: &'static str,
    pub days: Option<u64>,
}

#[derive(Debug, Serialize)]
pub struct SiteStatus {
    pub name: String,
    pub host: String,
    pub connector: String,
    pub exposure: &'static str,
    /// Behind a Cloudflare Access login.
    pub access: bool,
    /// Answers with redirects; there is no app behind it.
    pub redirect: bool,
    pub state: State,
    pub problem: Option<Problem>,
    /// The HTTP status of the last check.
    pub http: Option<u16>,
    /// How long the last check took.
    pub ms: Option<u64>,
    /// When its app last came up or went down (seconds since the epoch).
    pub since: Option<u64>,
    /// None where ttp keeps no certificate: Cloudflare's covers the site.
    pub cert: Option<Cert>,
    /// None for a connector's site, whose visitors ttp never sees.
    pub traffic: Option<Counts>,
}

#[derive(Debug, Serialize)]
pub struct Feed {
    /// Goes up if a field ever changes its meaning.
    pub version: u32,
    pub ttp: &'static str,
    pub time: u64,
    /// When ttp started, and began counting.
    pub since: u64,
    /// `ok`, `warn`, `bad` or `none`.
    pub tunnel: &'static str,
    pub connections: u32,
    /// Requests in each of the last 24 hours, oldest first.
    pub hourly: Vec<u64>,
    pub sites: Vec<SiteStatus>,
}

/// The last check of one site.
#[derive(Debug, Clone)]
struct Checked {
    /// False if there was no way to ask the site itself.
    known: bool,
    http: Option<u16>,
    ms: u64,
    since: u64,
    cert: Option<Cert>,
}

impl Checked {
    fn problem(&self) -> Option<Problem> {
        match self.http {
            _ if !self.known => None,
            None => Some(Problem::App),
            Some(s) if s >= 500 => Some(Problem::Error),
            Some(_) => None,
        }
    }
}

type Checks = Arc<Mutex<HashMap<String, Checked>>>;

fn cert(cfg: &Config, site: &Site) -> Option<Cert> {
    let (state, days) = match view::cert_state(cfg, site) {
        CertState::Edge { .. } => return None,
        CertState::Valid { days, .. } => ("valid", Some(days)),
        CertState::Expiring { days, .. } => ("expiring", Some(days)),
        CertState::Expired { .. } => ("expired", Some(0)),
        CertState::Missing => ("missing", None),
        CertState::Unreadable(_) => ("unreadable", None),
    };
    Some(Cert { state, days })
}

fn unix(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn feed(
    cfg: &Config,
    tunnel: &TunnelStatus,
    traffic: &Traffic,
    checks: &HashMap<String, Checked>,
    now: SystemTime,
) -> Feed {
    let tunnel_state = view::local_tunnel_status(tunnel).0;
    // Just started: whether it has connections isn't known yet.
    let tunnel_starting = tunnel.running && tunnel.checked.is_none();
    let sites = cfg
        .sites
        .iter()
        .map(|site| {
            let through_tunnel = site.on_hub() && site.exposure == Exposure::Cloudflare;
            let c = checks.get(&site.name).filter(|_| site.enabled && !(through_tunnel && tunnel_starting));
            let cert = c.and_then(|c| c.cert.clone());
            let bad_cert = cert.as_ref().is_some_and(|c| !matches!(c.state, "valid" | "expiring"));
            // The nearest cause first: with no tunnel, nothing else matters.
            let problem = match c {
                None => None,
                Some(_) if through_tunnel && tunnel_state != "ok" => Some(Problem::Tunnel),
                Some(_) if bad_cert => Some(Problem::Certificate),
                Some(_) if site.redirect.is_some() => None,
                Some(c) => c.problem(),
            };
            let state = match (site.enabled, c, problem) {
                (false, ..) => State::Off,
                (_, None, _) => State::Checking,
                (_, _, Some(_)) => State::Down,
                (_, Some(c), _) if !c.known => State::Unknown,
                _ => State::Up,
            };
            let asked = c.filter(|c| c.known && site.redirect.is_none());
            SiteStatus {
                name: site.name.clone(),
                host: site.hosts.first().cloned().unwrap_or_default(),
                connector: site.connector.clone(),
                exposure: view::exposure_label(site.exposure),
                access: site.access,
                redirect: site.redirect.is_some(),
                state,
                problem,
                http: asked.and_then(|c| c.http),
                ms: asked.filter(|c| c.http.is_some()).map(|c| c.ms),
                since: asked.map(|c| c.since),
                cert,
                traffic: site.on_hub().then(|| traffic.counts(&site.name, now)),
            }
        })
        .collect();
    Feed {
        version: 1,
        ttp: env!("CARGO_PKG_VERSION"),
        time: unix(now),
        since: traffic.since(),
        tunnel: tunnel_state,
        connections: tunnel.ready_connections,
        hourly: traffic.hourly(cfg.sites.iter().map(|s| s.name.as_str()), now),
        sites,
    }
}

// -------------------------------------------------------------------- checking

/// What asking a site once came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Answer {
    Http(u16),
    Nothing,
    /// Nobody asked, or something in front of the site answered for it.
    Unknown,
}

/// The public name to ask a connector's site by, if there is one that works.
fn public_host(site: &Site) -> Option<&str> {
    let host = site.hosts.iter().find(|h| !h.starts_with('*'))?;
    (site.exposure == Exposure::Cloudflare).then_some(host)
}

/// Access answers for a site whether or not its app is there. Only an error
/// says something about the app.
fn read_public(access: bool, status: u16) -> Answer {
    if access && status < 500 { Answer::Unknown } else { Answer::Http(status) }
}

/// Ask a site once: its app directly if the hub serves it, or its public name
/// if a connector does.
async fn ask(site: &Site) -> Answer {
    let answer = if site.on_hub() {
        proxy::check_upstream(site, CHECK_TIMEOUT).await.map(|s| Answer::Http(s.as_u16()))
    } else {
        let Some(host) = public_host(site) else { return Answer::Unknown };
        verify::check_public(host, CHECK_TIMEOUT).await.map(|s| read_public(site.access, s))
    };
    answer.unwrap_or_else(|e| {
        debug!(site = %site.name, error = %format!("{e:#}"), "status check failed");
        Answer::Nothing
    })
}

async fn check(cfg: &Config, site: &Site, second_try: Duration) -> Checked {
    let mut started = Instant::now();
    let answer = if site.redirect.is_some() {
        Answer::Http(200)
    } else {
        match ask(site).await {
            Answer::Nothing | Answer::Http(500..) => {
                tokio::time::sleep(second_try).await;
                started = Instant::now();
                ask(site).await
            }
            fine => fine,
        }
    };
    Checked {
        known: answer != Answer::Unknown,
        http: if let Answer::Http(s) = answer { Some(s) } else { None },
        ms: started.elapsed().as_millis() as u64,
        since: unix(SystemTime::now()),
        cert: cert(cfg, site),
    }
}

/// Check every enabled site, all at once, and note which ones changed.
async fn check_all(cfg: &Config, checks: &Checks, second_try: Duration) {
    let enabled: Vec<&Site> = cfg.sites.iter().filter(|s| s.enabled).collect();
    let results = join_all(enabled.iter().map(|s| check(cfg, s, second_try))).await;
    let mut map = checks.lock().expect("status checks lock");
    map.retain(|name, _| enabled.iter().any(|s| s.name == *name));
    for (site, mut new) in enabled.iter().zip(results) {
        if let Some(old) = map.get(&site.name) {
            if old.problem().is_some() == new.problem().is_some() {
                new.since = old.since;
            } else if new.problem().is_some() {
                warn!(site = %site.name, http = new.http, "site is down");
            } else {
                info!(site = %site.name, "site is up again");
            }
        }
        map.insert(site.name.clone(), new);
    }
}

// --------------------------------------------------------------------- serving

fn answer(status: StatusCode, content_type: &'static str, body: impl Into<Bytes>) -> Response<Full<Bytes>> {
    let mut r = Response::new(Full::new(body.into()));
    *r.status_mut() = status;
    let h = r.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    r
}

fn plain(status: StatusCode, msg: &'static str) -> Response<Full<Bytes>> {
    answer(status, "text/plain; charset=utf-8", msg)
}

/// The token is read each time, so `ttp status code --new` takes effect at once.
fn authorized(headers: &HeaderMap, dir: &Path) -> bool {
    let given =
        headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).and_then(|v| v.strip_prefix("Bearer "));
    match (given, read_token(dir)) {
        (Some(g), Some(t)) => store::ct_eq(g.trim().as_bytes(), t.as_bytes()),
        _ => false,
    }
}

fn respond<B>(req: &Request<B>, dir: &Path, feed: impl FnOnce() -> Feed) -> Response<Full<Bytes>> {
    if !authorized(req.headers(), dir) {
        return plain(StatusCode::UNAUTHORIZED, "wrong or missing token\n");
    }
    if req.uri().path() != "/v1/status" {
        return plain(StatusCode::NOT_FOUND, "not found\n");
    }
    if req.method() != Method::GET {
        return plain(StatusCode::METHOD_NOT_ALLOWED, "GET only\n");
    }
    match serde_json::to_vec(&feed()) {
        Ok(body) => answer(StatusCode::OK, "application/json", body),
        Err(_) => plain(StatusCode::INTERNAL_SERVER_ERROR, "couldn't write the status\n"),
    }
}

/// Connections open from each address.
type Open = Arc<Mutex<HashMap<IpAddr, usize>>>;

/// One connection's place, given up when it is dropped.
struct Place {
    open: Open,
    ip: IpAddr,
}

impl Place {
    /// None if there are too many connections, in all or from this address.
    fn take(open: &Open, ip: IpAddr) -> Option<Place> {
        let mut map = open.lock().expect("status connections lock");
        if map.values().sum::<usize>() >= MAX_CONNECTIONS || map.get(&ip).is_some_and(|n| *n >= MAX_PER_ADDRESS) {
            return None;
        }
        *map.entry(ip).or_default() += 1;
        Some(Place { open: open.clone(), ip })
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let mut map = self.open.lock().expect("status connections lock");
        if let Some(n) = map.get_mut(&self.ip) {
            *n -= 1;
            if *n == 0 {
                map.remove(&self.ip);
            }
        }
    }
}

async fn serve(listener: TcpListener, acceptor: TlsAcceptor, dir: PathBuf, feed: Arc<dyn Fn() -> Feed + Send + Sync>) {
    let open = Open::default();
    loop {
        let (tcp, peer) = match listener.accept().await {
            Ok(c) => c,
            Err(e) => {
                warn!(error = %e, "status feed: accept failed");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let Some(place) = Place::take(&open, peer.ip()) else {
            debug!(%peer, "status feed: too many connections");
            continue;
        };
        let (acceptor, dir, feed) = (acceptor.clone(), dir.clone(), feed.clone());
        tokio::spawn(async move {
            let _place = place;
            let Ok(Ok(tls)) = tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(tcp)).await else {
                return debug!(%peer, "status feed: TLS handshake failed");
            };
            let service = service_fn(move |req| {
                let resp = respond(&req, &dir, || feed());
                async move { Ok::<_, Infallible>(resp) }
            });
            let conn = hyper::server::conn::http1::Builder::new()
                .keep_alive(false)
                .serve_connection(TokioIo::new(tls), service);
            let _ = tokio::time::timeout(REQUEST_TIMEOUT, conn).await;
        });
    }
}

/// Start the feed in the background, if the config asks for it. A failure is
/// logged, not fatal: the proxy matters more.
pub fn spawn(hub: &Arc<Hub>) {
    let Some(cfg) = hub.config().status.clone() else { return };
    let dir = default_dir();
    let acceptor = match acceptor(&dir) {
        Ok(a) => a,
        Err(e) => return warn!(error = %format!("{e:#}"), "status feed not started"),
    };
    let checks = Checks::default();

    let (h, c) = (hub.clone(), checks.clone());
    tokio::spawn(async move {
        loop {
            check_all(&h.config(), &c, SECOND_TRY).await;
            tokio::time::sleep(Duration::from_secs(cfg.check_every)).await;
        }
    });

    let h = hub.clone();
    let make: Arc<dyn Fn() -> Feed + Send + Sync> = Arc::new(move || {
        let checks = checks.lock().expect("status checks lock").clone();
        feed(&h.config(), &h.tunnel_status(), h.traffic(), &checks, SystemTime::now())
    });
    tokio::spawn(async move {
        let mut said = false;
        let listener = loop {
            match TcpListener::bind(cfg.listen).await {
                Ok(l) => break l,
                Err(e) if !said => {
                    warn!(listen = %cfg.listen, error = %e, "status feed: can't listen yet; trying again every 30 s");
                    said = true;
                }
                Err(_) => {}
            }
            tokio::time::sleep(BIND_RETRY).await;
        };
        info!(listen = %cfg.listen, "status feed listening");
        serve(listener, acceptor, dir, make).await;
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const SITES: &str = r#"
        [status]
        listen = "127.0.0.1:7443"
        [[connector]]
        name = "pi"
        [[site]]
        name = "app"
        hosts = ["app.example.com"]
        upstream = "http://127.0.0.1:1"
        exposure = "cloudflare"
        [[site]]
        name = "blog"
        hosts = ["blog.example.com"]
        upstream = "http://127.0.0.1:2"
        exposure = "cloudflare"
        connector = "pi"
        [[site]]
        name = "old"
        hosts = ["old.example.com"]
        exposure = "lan"
        redirect = { default = "https://app.example.com/" }
        [[site]]
        name = "off"
        hosts = ["off.example.com"]
        upstream = "http://127.0.0.1:3"
        enabled = false
    "#;

    fn cfg(text: &str) -> Config {
        let c: Config = toml::from_str(text).unwrap();
        c.validate().unwrap();
        c
    }

    fn checked(http: Option<u16>, cert: Option<&'static str>) -> Checked {
        Checked { known: true, http, ms: 12, since: 5, cert: cert.map(|state| Cert { state, days: Some(40) }) }
    }

    fn tunnel(connections: u32) -> TunnelStatus {
        TunnelStatus {
            tunnel: "ttp-hub".into(),
            needed: true,
            running: true,
            ready_connections: connections,
            checked: Some(SystemTime::now()),
            ..Default::default()
        }
    }

    fn states(f: &Feed) -> Vec<(State, Option<Problem>)> {
        f.sites.iter().map(|s| (s.state, s.problem)).collect()
    }

    #[test]
    fn says_what_is_wrong_nearest_cause_first() {
        let cfg = cfg(SITES);
        let t = Traffic::default();
        let now = SystemTime::now();
        let f = feed(&cfg, &tunnel(4), &t, &HashMap::new(), now);
        assert_eq!(f.sites[0].state, State::Checking);
        assert_eq!(f.sites[3].state, State::Off);

        let mut c = HashMap::from([
            ("app".to_owned(), checked(Some(404), Some("valid"))),
            ("blog".to_owned(), checked(Some(530), None)),
            ("old".to_owned(), checked(Some(200), Some("expiring"))),
        ]);
        let up = (State::Up, None);
        let off = (State::Off, None);
        let error = (State::Down, Some(Problem::Error));
        let f = feed(&cfg, &tunnel(4), &t, &c, now);
        assert_eq!(states(&f), vec![up, error, up, off], "a 404 is an answer; 530 is Cloudflare with no tunnel");
        assert_eq!((f.sites[0].ms, f.sites[2].ms), (Some(12), None), "a redirect site has no app to time");
        assert!(f.sites[1].traffic.is_none() && f.sites[1].cert.is_none());

        // The hub's tunnel takes down only what the hub publishes through it.
        let f = feed(&cfg, &tunnel(0), &t, &c, now);
        assert_eq!(states(&f), vec![(State::Down, Some(Problem::Tunnel)), error, up, off]);

        c.insert("app".into(), checked(None, Some("valid")));
        c.insert("old".into(), checked(Some(200), Some("expired")));
        let f = feed(&cfg, &tunnel(4), &t, &c, now);
        assert_eq!(
            states(&f),
            vec![(State::Down, Some(Problem::App)), error, (State::Down, Some(Problem::Certificate)), off]
        );
    }

    #[test]
    fn says_so_when_it_cannot_know() {
        let cfg = cfg(SITES);
        let t = Traffic::default();
        let mut c = HashMap::from([
            ("app".to_owned(), checked(Some(200), Some("valid"))),
            ("blog".to_owned(), Checked { known: false, ..checked(None, None) }),
        ]);
        let f = feed(&cfg, &tunnel(4), &t, &c, SystemTime::now());
        assert_eq!((f.sites[1].state, f.sites[1].problem, f.sites[1].ms), (State::Unknown, None, None));

        // Just after a start the tunnel hasn't been looked at yet.
        let starting = TunnelStatus { checked: None, ..tunnel(0) };
        assert_eq!(feed(&cfg, &starting, &t, &c, SystemTime::now()).sites[0].state, State::Checking);
        c.clear();

        let mut site = cfg.sites[1].clone();
        assert_eq!(public_host(&site), Some("blog.example.com"));
        site.hosts = vec!["*.example.com".into()];
        assert_eq!(public_host(&site), None);
        site.hosts.push("blog.example.com".into());
        site.exposure = Exposure::Lan;
        assert_eq!(public_host(&site), None, "its name may lead to some other machine");
        // Access's login answers even with the site's machine turned off.
        assert_eq!(read_public(true, 302), Answer::Unknown);
        assert_eq!(read_public(true, 530), Answer::Http(530));
        assert_eq!(read_public(false, 302), Answer::Http(302));
    }

    #[test]
    fn one_address_cannot_take_every_place() {
        let open = Open::default();
        let ip = |n: u8| IpAddr::from([10, 0, 0, n]);
        let mut held: Vec<Place> = (0..MAX_PER_ADDRESS).map(|_| Place::take(&open, ip(1)).unwrap()).collect();
        assert!(Place::take(&open, ip(1)).is_none());
        assert!(Place::take(&open, ip(2)).is_some(), "another machine still gets in");
        held.pop();
        assert!(Place::take(&open, ip(1)).is_some());
        held.clear();
        assert!(open.lock().unwrap().is_empty());
    }

    #[test]
    fn everyone_who_makes_the_certificate_at_once_gets_the_same_one() {
        let d = tempfile::tempdir().unwrap();
        let pins: Vec<_> = std::thread::scope(|s| {
            let all: Vec<_> =
                (0..8).map(|_| s.spawn(|| tls::load_certs(&identity(d.path()).unwrap()).unwrap().remove(0))).collect();
            all.into_iter().map(|t| t.join().unwrap()).collect()
        });
        assert!(pins.iter().all(|p| *p == pins[0]));
        acceptor(d.path()).unwrap();
        assert_eq!(std::fs::read_dir(d.path()).unwrap().count(), 1, "nothing left lying about");
    }

    #[test]
    fn says_nothing_about_visitors_or_where_the_apps_are() {
        let t = Traffic::default();
        t.record("app", 200, SystemTime::now());
        let f = feed(&cfg(SITES), &tunnel(4), &t, &HashMap::new(), SystemTime::now());
        let json = serde_json::to_string(&f).unwrap();
        assert!(!json.contains("127.0.0.1") && !json.contains("upstream"), "{json}");
        assert!(json.contains(r#""hour":1"#), "{json}");
    }

    #[test]
    fn listens_only_on_a_private_address() {
        let with = |listen: &str| {
            toml::from_str::<Config>(&format!("[status]\nlisten = \"{listen}\"")).unwrap().validate().is_ok()
        };
        for ok in ["127.0.0.1:7443", "192.168.1.10:7443", "10.0.0.5:1", "[fd00::1]:7443"] {
            assert!(with(ok), "{ok}");
        }
        for no in ["0.0.0.0:7443", "[::]:7443", "203.0.113.9:7443", "[2001:db8::1]:7443"] {
            assert!(!with(no), "{no}");
        }
    }

    #[test]
    fn the_code_is_stable_until_a_new_token_is_asked_for() {
        let d = tempfile::tempdir().unwrap();
        let listen = "192.168.1.10:7443".parse().unwrap();
        let first = code(d.path(), listen, false).unwrap();
        assert_eq!(first, code(d.path(), listen, false).unwrap());
        let parts: Vec<&str> = first.strip_prefix("ttp-status:").unwrap().split('/').collect();
        assert_eq!((parts[0], parts[1].len(), parts[2].len()), ("192.168.1.10:7443", 64, 64));
        let second = code(d.path(), listen, true).unwrap();
        assert_ne!(first, second);
        assert!(second.contains(parts[1]), "the certificate stays");
        #[cfg(unix)]
        for f in ["identity.pem", "token"] {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(d.path().join(f)).unwrap().permissions().mode() & 0o777, 0o600);
        }
    }

    /// A tiny app: answers every connection with `status`.
    async fn app(status: &'static str) -> SocketAddr {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                let mut buf = [0u8; 2048];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let asked = String::from_utf8_lossy(&buf[..n]).to_lowercase();
                assert!(asked.contains("host: app.example.com"), "asks by the site's own name: {asked}");
                let _ = s.write_all(format!("HTTP/1.1 {status}\r\ncontent-length: 0\r\n\r\n").as_bytes()).await;
            }
        });
        addr
    }

    #[tokio::test]
    async fn checks_the_app_and_remembers_since_when() {
        let one = |addr: SocketAddr| {
            cfg(&format!("[[site]]\nname = \"app\"\nhosts = [\"app.example.com\"]\nupstream = \"http://{addr}\""))
        };
        let checks = Checks::default();
        let get = || checks.lock().unwrap()["app"].clone();
        let quick = Duration::from_millis(1);

        check_all(&one(app("302 Found").await), &checks, quick).await;
        assert_eq!((get().http, get().problem()), (Some(302), None));
        assert_eq!(get().cert, Some(Cert { state: "missing", days: None }));

        checks.lock().unwrap().get_mut("app").unwrap().since = 7;
        check_all(&one(app("200 OK").await), &checks, quick).await;
        assert_eq!(get().since, 7, "still up, so since the same moment");

        check_all(&one(app("503 Service Unavailable").await), &checks, quick).await;
        assert_eq!(get().problem(), Some(Problem::Error));
        assert_ne!(get().since, 7);

        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed = l.local_addr().unwrap();
        drop(l);
        check_all(&one(closed), &checks, quick).await;
        assert_eq!(get().problem(), Some(Problem::App));

        check_all(&Config::default(), &checks, quick).await;
        assert!(checks.lock().unwrap().is_empty(), "a removed site is forgotten");
    }

    /// The whole feed over real TLS, trusting only the certificate in the code.
    #[tokio::test]
    async fn answers_over_tls_only_with_the_token() {
        let d = tempfile::tempdir().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let token = code(d.path(), addr, false).unwrap().rsplit('/').next().unwrap().to_owned();
        let make: Arc<dyn Fn() -> Feed + Send + Sync> =
            Arc::new(|| feed(&cfg(SITES), &tunnel(4), &Traffic::default(), &HashMap::new(), SystemTime::now()));
        tokio::spawn(serve(listener, acceptor(d.path()).unwrap(), d.path().to_owned(), make));

        let pem = std::fs::read(d.path().join("identity.pem")).unwrap();
        let client = reqwest::Client::builder()
            .tls_certs_only([reqwest::Certificate::from_pem(&pem).unwrap()])
            .resolve("ttp-status", addr)
            .build()
            .unwrap();
        let url = |p: &str| format!("https://ttp-status:{}{p}", addr.port());
        let get = |p: &str, t: &str| client.get(url(p)).bearer_auth(t).send();

        let r = get("/v1/status", &token).await.unwrap();
        assert_eq!(r.status(), 200);
        assert_eq!(r.headers()["cache-control"], "no-store");
        let v: serde_json::Value = r.json().await.unwrap();
        assert_eq!((v["version"].as_u64(), v["sites"].as_array().unwrap().len()), (Some(1), 4));

        assert_eq!(client.get(url("/v1/status")).send().await.unwrap().status(), 401);
        assert_eq!(get("/v1/status", "wrong").await.unwrap().status(), 401);
        assert_eq!(get("/", &token).await.unwrap().status(), 404);
        assert_eq!(client.post(url("/v1/status")).bearer_auth(&token).send().await.unwrap().status(), 405);

        code(d.path(), addr, true).unwrap();
        assert_eq!(get("/v1/status", &token).await.unwrap().status(), 401, "an old code stops working at once");
    }
}
