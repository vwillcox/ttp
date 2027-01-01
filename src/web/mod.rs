//! The web UI: sites, certificates, Cloudflare state, rollback files and,
//! when it runs inside `ttp serve`, the forms that change them.
//!
//! Safety rules:
//! - every page needs a session from a passkey sign-in (see [`auth`]);
//!   every change needs a passkey confirmation from the last 5 minutes as
//!   well;
//! - it listens on loopback unless `ui.allow_non_loopback` is set;
//! - it answers only to `localhost:<port>` and `127.0.0.1:<port>` on its own
//!   port (or `ui.loopback_ports`), or exactly `ui.public_host`, so a
//!   DNS-rebinding page can't reach it; requests for `ui.public_host` must
//!   carry a valid Cloudflare Access token (see [`access`]);
//! - it never changes `[ui]` or the site that publishes it;
//! - every POST must come from the UI's own origin (Origin header) and carry
//!   the session's CSRF token; sign-in posts must be JSON;
//! - it refuses cross-site subresource requests (Fetch Metadata);
//! - every page carries a strict Content-Security-Policy and loads nothing
//!   from anywhere else;
//! - no secret value is ever rendered, and every change is written to the
//!   audit log (see [`audit`]).

pub mod access;
pub mod audit;
pub mod auth;
pub mod backend;
mod forms;
mod handlers;
pub mod hub_backend;
mod limit;
mod login;
pub mod pages;
mod redirects;
pub mod store;
mod tar;
mod traffic;
pub mod view;

use std::future::Future;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use axum::Router;
use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use tracing::{info, warn};

use crate::config::{Config, UiAccess};
use crate::visits::CfTraffic;
use access::{AccessVerifier, KeyFetcher};
use auth::{Auth, Rp, Session};
use backend::Backend;
use view::CfView;

/// Loads the Cloudflare page's data. Replaced in tests.
pub type Fetcher = Arc<dyn Fn(Arc<Config>) -> Pin<Box<dyn Future<Output = CfView> + Send>> + Send + Sync>;

/// Loads Cloudflare's traffic counts. Replaced in tests.
pub type TrafficFetcher = Arc<dyn Fn(Arc<Config>) -> Pin<Box<dyn Future<Output = CfTraffic> + Send>> + Send + Sync>;

/// Traffic counts are cached this long: they lag by a few minutes anyway,
/// and each fetch is a query per zone and day.
const TRAFFIC_TTL: Duration = Duration::from_secs(300);

/// Cloudflare data is cached this long, so page views don't hammer the API.
pub const CACHE_TTL: Duration = Duration::from_secs(60);
/// `?refresh` is honoured only once the cache is at least this old. A
/// failed fetch is kept only this long, so a fix shows up soon.
const MIN_REFRESH: Duration = Duration::from_secs(10);
/// The whole Cloudflare fetch (keychain, then API calls) gives up after this.
pub const FETCH_TIMEOUT: Duration = Duration::from_secs(30);
/// Largest request body accepted (forms and passkey responses are small).
const MAX_BODY: usize = 256 * 1024;

pub const CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; \
                   connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";

const STYLE: &str = include_str!("static/style.css");
const APP_JS: &str = include_str!("static/app.js");
const ICON: &str = include_str!("static/icon.svg");

/// Cookie names: on the public hostname (HTTPS) the strict `__Host-` form;
/// on loopback plain HTTP, where browsers differ on `Secure`, a plain name
/// with the port in it (`ttp_session_7080`).
///
/// Browsers don't keep cookies apart by port, so any program serving
/// another port on localhost could read the loopback cookie if a page of
/// its own were opened in the same browser. The loopback UI is therefore
/// only for a trusted, single-user machine; its sessions idle out after 15
/// minutes, and every change needs a fresh passkey confirmation anyway.
pub const COOKIE_PUBLIC: &str = "__Host-ttp";
pub const COOKIE_LOOPBACK_PREFIX: &str = "ttp_session_";

pub fn loopback_cookie(port: u16) -> String {
    format!("{COOKIE_LOOPBACK_PREFIX}{port}")
}

/// The Access verifier for the `ui.access` it was built from.
type AccessSlot = Arc<std::sync::Mutex<Option<(UiAccess, Arc<AccessVerifier>)>>>;
type TrafficCache = Arc<Mutex<Option<(Instant, Arc<CfTraffic>)>>>;
type CfCache = Arc<Mutex<Option<(Instant, Arc<CfView>)>>>;

#[derive(Clone)]
pub struct AppState {
    cfg: Arc<Config>,
    backend: Option<Arc<dyn Backend>>,
    rollback_dir: PathBuf,
    fetcher: Fetcher,
    fetch_timeout: Duration,
    cache: CfCache,
    traffic_fetcher: TrafficFetcher,
    traffic_cache: TrafficCache,
    auth: Arc<Auth>,
    audit: audit::Audit,
    access: AccessSlot,
    access_fetcher: Option<KeyFetcher>,
    /// Held while deciding whether a job may start and starting it, and
    /// for the whole of every config edit.
    job_gate: Arc<Mutex<()>>,
    limits: Arc<limit::RateLimits>,
}

impl AppState {
    /// A read-only UI over a fixed config (`ttp ui`).
    pub fn new(cfg: Config) -> Self {
        let data = store::default_data_dir();
        AppState {
            cfg: Arc::new(cfg),
            backend: None,
            rollback_dir: crate::cloudflare::apply::default_rollback_dir(),
            fetcher: Arc::new(|cfg: Arc<Config>| Box::pin(async move { view::fetch_cloudflare(&cfg).await })),
            fetch_timeout: FETCH_TIMEOUT,
            cache: Arc::default(),
            traffic_fetcher: Arc::new(|cfg: Arc<Config>| Box::pin(async move { traffic::fetch(&cfg).await })),
            traffic_cache: Arc::default(),
            auth: Arc::new(Auth::new(&data)),
            audit: audit::Audit::new(&data),
            access: Arc::default(),
            access_fetcher: None,
            job_gate: Arc::default(),
            limits: Arc::default(),
        }
    }

    /// The full UI over a running hub: forms and jobs.
    pub fn with_backend(mut self, backend: Arc<dyn Backend>) -> Self {
        self.cfg = backend.config();
        self.backend = Some(backend);
        self
    }

    pub fn with_fetcher(mut self, fetcher: Fetcher) -> Self {
        self.fetcher = fetcher;
        self
    }

    pub fn with_traffic_fetcher(mut self, fetcher: TrafficFetcher) -> Self {
        self.traffic_fetcher = fetcher;
        self
    }

    /// Give up on a Cloudflare fetch after `t` (tests).
    pub fn with_fetch_timeout(mut self, t: Duration) -> Self {
        self.fetch_timeout = t;
        self
    }

    pub fn with_rollback_dir(mut self, dir: PathBuf) -> Self {
        self.rollback_dir = dir;
        self
    }

    /// Keep passkeys, the enrolment code and the audit log under `dir`.
    pub fn with_data_dir(mut self, dir: &Path) -> Self {
        self.auth = Arc::new(Auth::new(dir));
        self.audit = audit::Audit::new(dir);
        self
    }

    /// Fetch Cloudflare Access keys with `f` instead of over HTTPS (tests).
    pub fn with_access_keys(mut self, f: KeyFetcher) -> Self {
        self.access_fetcher = Some(f);
        self
    }

    /// The config in force now (it changes as the UI edits it).
    pub fn config(&self) -> Arc<Config> {
        match &self.backend {
            Some(b) => b.config(),
            None => self.cfg.clone(),
        }
    }

    pub fn writable(&self) -> bool {
        self.backend.is_some()
    }

    pub fn auth(&self) -> &Auth {
        &self.auth
    }

    /// Cached Cloudflare data. Concurrent requests share one fetch, which
    /// gives up after `fetch_timeout`, so nobody waits longer than that.
    async fn cloudflare(&self, refresh: bool) -> Arc<CfView> {
        let mut cache = self.cache.lock().await;
        if let Some((at, view)) = cache.as_ref() {
            let age = at.elapsed();
            let ttl = if matches!(**view, CfView::Ready(_)) { CACHE_TTL } else { MIN_REFRESH };
            if age < ttl && !(refresh && age >= MIN_REFRESH) {
                return view.clone();
            }
        }
        let fetch = (self.fetcher)(self.config());
        let view = Arc::new(match tokio::time::timeout(self.fetch_timeout, fetch).await {
            Ok(view) => view,
            Err(_) => CfView::Error(format!(
                "Cloudflare data didn't arrive within {} s; try Refresh in a moment",
                self.fetch_timeout.as_secs()
            )),
        });
        *cache = Some((Instant::now(), view.clone()));
        view
    }

    /// Cloudflare's traffic counts, fetched and cached like [`Self::cloudflare`].
    async fn cloudflare_traffic(&self) -> Arc<CfTraffic> {
        let mut cache = self.traffic_cache.lock().await;
        if let Some((at, t)) = cache.as_ref()
            && at.elapsed() < if t.errors.is_empty() { TRAFFIC_TTL } else { MIN_REFRESH }
        {
            return t.clone();
        }
        let fetch = (self.traffic_fetcher)(self.config());
        let t = Arc::new(match tokio::time::timeout(self.fetch_timeout, fetch).await {
            Ok(t) => t,
            Err(_) => CfTraffic {
                errors: vec![format!("no answer within {} s", self.fetch_timeout.as_secs())],
                ..Default::default()
            },
        });
        *cache = Some((Instant::now(), t.clone()));
        t
    }

    /// Cloudflare data already fetched and still fresh, without waiting for
    /// a fetch in progress.
    fn cached_cloudflare(&self) -> Option<Arc<CfView>> {
        let cache = self.cache.try_lock().ok()?;
        cache.as_ref().filter(|(at, _)| at.elapsed() < CACHE_TTL).map(|(_, v)| v.clone())
    }

    /// Forget cached Cloudflare data after a change.
    async fn invalidate_cloudflare(&self) {
        *self.cache.lock().await = None;
    }

    /// The Access verifier for the current `ui.access`, rebuilt if it changed.
    fn access_verifier(&self, cfg: &UiAccess) -> Arc<AccessVerifier> {
        let mut slot = self.access.lock().unwrap();
        if let Some((c, v)) = slot.as_ref()
            && c == cfg
        {
            return v.clone();
        }
        let v = Arc::new(match &self.access_fetcher {
            Some(f) => AccessVerifier::with_fetcher(cfg, f.clone()),
            None => AccessVerifier::new(cfg),
        });
        *slot = Some((cfg.clone(), v.clone()));
        v
    }
}

/// How a request reached the UI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Via {
    /// `localhost` or `127.0.0.1`: an SSH tunnel or the machine itself.
    Loopback,
    /// `ui.public_host`, through Cloudflare Access.
    Public,
}

/// Facts about the request, worked out by the guard for every handler.
#[derive(Clone)]
pub struct Ctx {
    pub via: Via,
    /// The origin the browser uses: `http://localhost:7080`, `https://ttp.example.com`.
    pub origin: String,
    /// The passkey relying party, or None on an IP address (passkeys need a hostname).
    pub rp: Option<Rp>,
    pub access_email: Option<String>,
    pub session: Option<Session>,
    /// The session cookie's name for this origin.
    pub cookie: String,
}

impl Ctx {
    pub fn cookie_name(&self) -> &str {
        &self.cookie
    }

    /// A `Set-Cookie` value for a new session.
    pub fn session_cookie(&self, id: &str) -> String {
        let secure = if self.via == Via::Public { "; Secure" } else { "" };
        format!("{}={id}; Path=/; HttpOnly; SameSite=Strict{secure}", self.cookie_name())
    }

    pub fn clear_cookie(&self) -> String {
        let secure = if self.via == Via::Public { "; Secure" } else { "" };
        format!("{}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0{secure}", self.cookie_name())
    }

    /// "laptop via web (you@example.com)": who to name in jobs and the audit log.
    pub fn actor(&self) -> String {
        let name = self.session.as_ref().map(|s| s.passkey.as_str()).unwrap_or("-");
        match &self.access_email {
            Some(e) => format!("{name} via web ({e})"),
            None => format!("{name} via web"),
        }
    }
}

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/", get(handlers::dashboard))
        .route("/cloudflare", get(handlers::cloudflare_page))
        .route("/cloudflare/apply", post(handlers::apply))
        .route("/rollback", get(handlers::rollback_page))
        .route("/rollback/restore", post(handlers::restore))
        .route("/pq", get(handlers::pq_page))
        .route("/api/tunnel", get(handlers::api_tunnel))
        .route("/sites", post(handlers::create_site))
        .route("/sites/new", get(handlers::new_site))
        .route("/sites/{name}", post(handlers::update_site))
        .route("/sites/{name}/edit", get(handlers::edit_site))
        .route("/sites/{name}/toggle", post(handlers::toggle_site))
        .route("/sites/{name}/cert", post(handlers::issue_cert))
        .route("/sites/{name}/verify", post(handlers::verify_site))
        .route("/sites/{name}/move", get(handlers::move_page).post(handlers::move_site))
        .route("/sites/{name}/remove", get(handlers::remove_page).post(handlers::remove_site))
        .route("/sites/{name}/redirects", get(handlers::redirects_page).post(handlers::add_rule))
        .route("/sites/{name}/redirects/settings", post(handlers::redirect_settings))
        .route("/sites/{name}/redirects/{n}", post(handlers::update_rule))
        .route("/sites/{name}/redirects/{n}/edit", get(handlers::edit_rule_page))
        .route("/sites/{name}/redirects/{n}/move", post(handlers::move_rule))
        .route("/sites/{name}/redirects/{n}/delete", get(handlers::delete_rule_page).post(handlers::delete_rule))
        .route("/traffic", get(traffic::overview))
        .route("/sites/{name}/traffic", get(traffic::site_page))
        .route("/connectors", get(handlers::connectors_page).post(handlers::add_connector))
        .route("/connectors/{name}/bundle", post(handlers::connector_bundle))
        .route("/jobs", get(handlers::jobs_page))
        .route("/jobs/{id}", get(handlers::job_page))
        .route("/jobs/{id}/events", get(handlers::job_events))
        .route("/activity", get(handlers::activity_page))
        .route("/login", get(login::login_page))
        .route("/enroll", get(login::enrol_page))
        .route("/auth/login/start", post(login::login_start))
        .route("/auth/login/finish", post(login::login_finish))
        .route("/enroll/start", post(login::enrol_start))
        .route("/enroll/finish", post(login::enrol_finish))
        .route("/auth/step-up/start", post(login::step_up_start))
        .route("/auth/step-up/finish", post(login::step_up_finish))
        .route("/logout", post(login::logout))
        .route("/healthz", get(|| async { "ok\n" }))
        .route("/static/style.css", get(|| async { asset("text/css; charset=utf-8", STYLE) }))
        .route("/static/app.js", get(|| async { asset("text/javascript; charset=utf-8", APP_JS) }))
        .route("/static/icon.svg", get(|| async { asset("image/svg+xml", ICON) }))
        .fallback(handlers::not_found)
        .layer(middleware::from_fn_with_state(state.clone(), guard))
        .with_state(state)
        .layer(middleware::from_fn(security_headers))
}

/// Bind the UI's listener, refusing a non-loopback address unless the
/// config allows it.
pub async fn bind(cfg: &Config, listen: SocketAddr) -> Result<TcpListener> {
    if !listen.ip().is_loopback() && !cfg.ui.allow_non_loopback {
        bail!(
            "{listen} is not a loopback address; publish the UI with ui.public_host behind Cloudflare Access instead (or set ui.allow_non_loopback)"
        );
    }
    TcpListener::bind(listen).await.with_context(|| format!("binding the web UI to {listen}"))
}

/// Serve until `shutdown` completes.
pub async fn serve(
    listener: TcpListener,
    state: AppState,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> Result<()> {
    axum::serve(listener, router(state)).with_graceful_shutdown(shutdown).await.context("serving the web UI")
}

/// Start a read-only UI in the background, if it's enabled.
pub async fn spawn(cfg: &Config) -> Option<SocketAddr> {
    spawn_state(cfg, AppState::new(cfg.clone())).await
}

/// Start the full UI over a running hub in the background, if it's enabled.
/// A failure to bind is logged, not fatal: the proxy matters more.
pub async fn spawn_with(backend: Arc<dyn Backend>) -> Option<SocketAddr> {
    let cfg = backend.config();
    spawn_state(&cfg, AppState::new((*cfg).clone()).with_backend(backend)).await
}

/// Start the full UI over `ttp serve`'s hub.
pub async fn spawn_hub(hub: Arc<crate::hub::Hub>) -> Option<SocketAddr> {
    spawn_with(Arc::new(hub_backend::HubBackend(hub))).await
}

async fn spawn_state(cfg: &Config, state: AppState) -> Option<SocketAddr> {
    if !cfg.ui.enabled {
        return None;
    }
    let listener = match bind(cfg, cfg.ui.listen).await {
        Ok(l) => l,
        Err(e) => {
            warn!(error = %format!("{e:#}"), "web UI not started");
            return None;
        }
    };
    let addr = listener.local_addr().ok()?;
    let app = router(state);
    tokio::spawn(async move {
        if let Err(e) = axum::serve(listener, app).await {
            warn!(error = %e, "web UI stopped");
        }
    });
    info!(url = %format!("http://localhost:{}/", addr.port()), "web UI listening");
    Some(addr)
}

fn asset(content_type: &'static str, body: &'static str) -> Response {
    ([(header::CONTENT_TYPE, content_type), (header::CACHE_CONTROL, "no-cache")], body).into_response()
}

/// Paths reachable without a session.
fn public_path(path: &str) -> bool {
    matches!(
        path,
        "/login"
            | "/enroll"
            | "/auth/login/start"
            | "/auth/login/finish"
            | "/enroll/start"
            | "/enroll/finish"
            | "/healthz"
    ) || path.starts_with("/static/")
}

/// Sign-in POSTs: JSON, no session yet (the passkey or the code is the proof).
fn json_only_path(path: &str) -> bool {
    matches!(path, "/auth/login/start" | "/auth/login/finish" | "/enroll/start" | "/enroll/finish")
}

fn refuse(status: StatusCode, msg: &str) -> Response {
    (status, [(header::CONTENT_TYPE, "text/plain; charset=utf-8")], format!("{msg}\n")).into_response()
}

async fn guard(State(state): State<AppState>, req: Request, next: Next) -> Response {
    let method = req.method().clone();
    if method != Method::GET && method != Method::HEAD && method != Method::POST {
        return (StatusCode::METHOD_NOT_ALLOWED, [(header::ALLOW, "GET, HEAD, POST")], "Not allowed.\n")
            .into_response();
    }
    let cfg = state.config();
    let host = req
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .or_else(|| req.uri().authority().map(|a| a.as_str()))
        .unwrap_or("")
        .to_ascii_lowercase();
    let mut ctx = if let Some(port) = loopback_port(&cfg.ui, &host) {
        let name = host_name(&host);
        let origin = format!("http://{host}");
        let rp = (name == "localhost").then(|| Rp { id: "localhost".into(), origin: origin.clone() });
        Ctx { via: Via::Loopback, origin, rp, access_email: None, session: None, cookie: loopback_cookie(port) }
    } else if cfg.ui.public_host.as_deref() == Some(host.as_str()) {
        // ui.validate() guarantees access is set whenever public_host is.
        let Some(access_cfg) = cfg.ui.access.as_ref() else {
            return refuse(StatusCode::FORBIDDEN, "The public hostname needs ui.access.");
        };
        let token = req.headers().get(access::HEADER).and_then(|v| v.to_str().ok()).unwrap_or("");
        if token.is_empty() {
            return refuse(StatusCode::FORBIDDEN, "Sign in through Cloudflare Access first.");
        }
        let identity = match state.access_verifier(access_cfg).verify(token).await {
            Ok(id) => id,
            Err(e) => {
                warn!(error = %format!("{e:#}"), "refused a request with a bad Cloudflare Access token");
                return refuse(StatusCode::FORBIDDEN, "The Cloudflare Access token is not valid.");
            }
        };
        let origin = format!("https://{host}");
        let rp = Some(Rp { id: host.clone(), origin: origin.clone() });
        Ctx {
            via: Via::Public,
            origin,
            rp,
            access_email: Some(identity.email),
            session: None,
            cookie: COOKIE_PUBLIC.into(),
        }
    } else {
        return refuse(
            StatusCode::FORBIDDEN,
            "The web UI answers only to localhost or 127.0.0.1 on its own port, or to its public hostname.",
        );
    };
    if cross_site_subresource(req.headers()) {
        return refuse(StatusCode::FORBIDDEN, "Cross-site request refused.");
    }

    if let Some(id) = cookie(req.headers(), ctx.cookie_name()) {
        ctx.session = state.auth.session(&id, &ctx.origin, ctx.access_email.as_deref());
    }
    let path = req.uri().path().to_owned();
    if !public_path(&path) && ctx.session.is_none() {
        if method == Method::POST || path.starts_with("/api/") || path.ends_with("/events") {
            return refuse(StatusCode::UNAUTHORIZED, "Sign in first.");
        }
        let next_url = req.uri().path_and_query().map(|p| p.as_str()).unwrap_or("/");
        let target =
            format!("/login?next={}", form_urlencoded::byte_serialize(next_url.as_bytes()).collect::<String>());
        return Redirect::to(&target).into_response();
    }

    let mut req = req;
    if method == Method::POST {
        let origin_ok = req.headers().get(header::ORIGIN).and_then(|v| v.to_str().ok()) == Some(ctx.origin.as_str());
        if !origin_ok {
            return refuse(StatusCode::FORBIDDEN, "Cross-origin request refused.");
        }
        let content_type =
            req.headers().get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or("").to_ascii_lowercase();
        if json_only_path(&path) {
            if !content_type.starts_with("application/json") {
                return refuse(StatusCode::UNSUPPORTED_MEDIA_TYPE, "Send JSON.");
            }
        } else {
            let (parts, body) = req.into_parts();
            let bytes = match axum::body::to_bytes(body, MAX_BODY).await {
                Ok(b) => b,
                Err(_) => return refuse(StatusCode::PAYLOAD_TOO_LARGE, "Request too large."),
            };
            let from_header = parts.headers.get("x-csrf-token").and_then(|v| v.to_str().ok()).map(str::to_owned);
            let from_form = content_type
                .starts_with("application/x-www-form-urlencoded")
                .then(|| form_urlencoded::parse(&bytes).find(|(k, _)| k == "_csrf").map(|(_, v)| v.into_owned()))
                .flatten();
            let expected = ctx.session.as_ref().map(|s| s.csrf.as_str()).unwrap_or("");
            let given = from_header.or(from_form).unwrap_or_default();
            if expected.is_empty() || !store::ct_eq(given.as_bytes(), expected.as_bytes()) {
                return refuse(StatusCode::FORBIDDEN, "Missing or wrong CSRF token: reload the page and try again.");
            }
            req = Request::from_parts(parts, Body::from(bytes));
        }
    }
    req.extensions_mut().insert(ctx);
    next.run(req).await
}

fn cookie(h: &HeaderMap, name: &str) -> Option<String> {
    h.get_all(header::COOKIE).iter().filter_map(|v| v.to_str().ok()).flat_map(|v| v.split(';')).find_map(|pair| {
        let (k, v) = pair.trim().split_once('=')?;
        (k == name && !v.is_empty()).then(|| v.to_owned())
    })
}

/// The host without its port.
fn host_name(host: &str) -> &str {
    if host.starts_with('[') {
        return host.split_once(']').map(|(h, _)| &h[1..]).unwrap_or(host);
    }
    host.rsplit_once(':').map(|(n, _)| n).unwrap_or(host)
}

/// `localhost` or an IP literal, any port. A DNS-rebinding attack needs a
/// hostname the attacker controls, so it can never match.
/// The port of a loopback `Host` the UI answers to: `localhost:<port>` or
/// `127.0.0.1:<port>` (lower case, port explicit), where the port is
/// `ui.listen`'s or one of `ui.loopback_ports`. Passkeys then expect
/// exactly that origin.
pub fn loopback_port(ui: &crate::config::Ui, host: &str) -> Option<u16> {
    let (name, port) = host.rsplit_once(':')?;
    if !matches!(name, "localhost" | "127.0.0.1") || !valid_port(&format!(":{port}")) {
        return None;
    }
    let port: u16 = port.parse().ok()?;
    (port == ui.listen.port() || ui.loopback_ports.contains(&port)).then_some(port)
}

fn valid_port(s: &str) -> bool {
    s.strip_prefix(':').is_some_and(|p| !p.is_empty() && p.len() <= 5 && p.bytes().all(|b| b.is_ascii_digit()))
}

/// Fetch Metadata resource isolation: another site may link to the UI, but
/// not load it as an image, script, frame or fetch.
fn cross_site_subresource(h: &HeaderMap) -> bool {
    let get = |name: &str| h.get(name).and_then(|v| v.to_str().ok()).unwrap_or("");
    get("sec-fetch-site") == "cross-site"
        && !(get("sec-fetch-mode") == "navigate" && get("sec-fetch-dest") == "document")
}

pub(crate) const REFERRER_POLICY: &str = "same-origin";

async fn security_headers(req: Request, next: Next) -> Response {
    let mut res = next.run(req).await;
    let h = res.headers_mut();
    h.insert(header::CONTENT_SECURITY_POLICY, HeaderValue::from_static(CSP));
    h.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    // Not "no-referrer": with that policy browsers send `Origin: null` on
    // plain form posts (Fetch spec, non-CORS requests), and the Origin check
    // refuses every form. "same-origin" still sends nothing to other sites.
    h.insert(header::REFERRER_POLICY, HeaderValue::from_static(REFERRER_POLICY));
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert("cross-origin-opener-policy", HeaderValue::from_static("same-origin"));
    h.insert("cross-origin-resource-policy", HeaderValue::from_static("same-origin"));
    h.insert(
        "permissions-policy",
        HeaderValue::from_static("camera=(), microphone=(), geolocation=(), usb=(), publickey-credentials-get=(self), publickey-credentials-create=(self)"),
    );
    h.entry(header::CACHE_CONTROL).or_insert(HeaderValue::from_static("no-store"));
    res
}

/// Render a page, or a plain error.
fn html(page: maud::Html) -> Response {
    Html(page.into_string()).into_response()
}

#[cfg(test)]
mod tests;
