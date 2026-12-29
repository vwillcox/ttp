//! The read-only web dashboard. It shows sites, certificates, Cloudflare state
//! and rollback files.
//!
//! Safety rules, because it has no login:
//! - it listens on loopback unless `ui.allow_non_loopback` is set;
//! - it answers only to `localhost` or an IP address in the Host header, so a
//!   DNS-rebinding page can't read it;
//! - it refuses cross-site subresource requests (Fetch Metadata);
//! - it accepts GET and HEAD only and changes nothing;
//! - every page carries a strict Content-Security-Policy and loads nothing
//!   from anywhere else;
//! - no secret value is ever rendered.

pub mod pages;
pub mod view;

use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use axum::extract::{Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde::Deserialize;
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use tracing::{info, warn};

use crate::config::Config;
use view::CfView;

/// Loads the Cloudflare page's data. Replaced in tests.
pub type Fetcher = Arc<dyn Fn(Arc<Config>) -> Pin<Box<dyn Future<Output = CfView> + Send>> + Send + Sync>;

/// Cloudflare data is cached this long, so page views don't hammer the API.
pub const CACHE_TTL: Duration = Duration::from_secs(60);
/// `?refresh` is honoured only once the cache is at least this old.
const MIN_REFRESH: Duration = Duration::from_secs(10);

const CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; \
                   connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

const STYLE: &str = include_str!("static/style.css");
const APP_JS: &str = include_str!("static/app.js");
const ICON: &str = include_str!("static/icon.svg");

type CfCache = Arc<Mutex<Option<(Instant, Arc<CfView>)>>>;

#[derive(Clone)]
pub struct AppState {
    cfg: Arc<Config>,
    rollback_dir: PathBuf,
    fetcher: Fetcher,
    cache: CfCache,
}

impl AppState {
    pub fn new(cfg: Config) -> Self {
        AppState {
            cfg: Arc::new(cfg),
            rollback_dir: crate::cloudflare::apply::default_rollback_dir(),
            fetcher: Arc::new(|cfg: Arc<Config>| Box::pin(async move { view::fetch_cloudflare(&cfg).await })),
            cache: Arc::default(),
        }
    }

    pub fn with_fetcher(mut self, fetcher: Fetcher) -> Self {
        self.fetcher = fetcher;
        self
    }

    pub fn with_rollback_dir(mut self, dir: PathBuf) -> Self {
        self.rollback_dir = dir;
        self
    }

    /// Cached Cloudflare data. Concurrent requests share one fetch.
    async fn cloudflare(&self, refresh: bool) -> Arc<CfView> {
        let mut cache = self.cache.lock().await;
        if let Some((at, view)) = cache.as_ref() {
            let age = at.elapsed();
            if age < CACHE_TTL && !(refresh && age >= MIN_REFRESH) {
                return view.clone();
            }
        }
        let view = Arc::new((self.fetcher)(self.cfg.clone()).await);
        *cache = Some((Instant::now(), view.clone()));
        view
    }
}

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/", get(dashboard))
        .route("/cloudflare", get(cloudflare_page))
        .route("/rollback", get(rollback_page))
        .route("/pq", get(pq_page))
        .route("/api/tunnel", get(api_tunnel))
        .route("/healthz", get(|| async { "ok\n" }))
        .route("/static/style.css", get(|| async { asset("text/css; charset=utf-8", STYLE) }))
        .route("/static/app.js", get(|| async { asset("text/javascript; charset=utf-8", APP_JS) }))
        .route("/static/icon.svg", get(|| async { asset("image/svg+xml", ICON) }))
        .fallback(not_found)
        .with_state(state)
        .layer(middleware::from_fn(guard))
        .layer(middleware::from_fn(security_headers))
}

/// Bind the dashboard's listener, refusing a non-loopback address unless the
/// config allows it.
pub async fn bind(cfg: &Config, listen: SocketAddr) -> Result<TcpListener> {
    if !listen.ip().is_loopback() && !cfg.ui.allow_non_loopback {
        bail!("{listen} is not a loopback address; the dashboard has no login (set ui.allow_non_loopback to override)");
    }
    TcpListener::bind(listen).await.with_context(|| format!("binding the dashboard to {listen}"))
}

/// Serve until `shutdown` completes.
pub async fn serve(
    listener: TcpListener,
    state: AppState,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> Result<()> {
    axum::serve(listener, router(state)).with_graceful_shutdown(shutdown).await.context("serving the dashboard")
}

/// Start the dashboard in the background for `ttp serve`, if it's enabled.
/// A failure to bind is logged, not fatal: the proxy matters more.
pub async fn spawn(cfg: &Config) -> Option<SocketAddr> {
    if !cfg.ui.enabled {
        return None;
    }
    let listener = match bind(cfg, cfg.ui.listen).await {
        Ok(l) => l,
        Err(e) => {
            warn!(error = %format!("{e:#}"), "dashboard not started");
            return None;
        }
    };
    let addr = listener.local_addr().ok()?;
    let app = router(AppState::new(cfg.clone()));
    tokio::spawn(async move {
        if let Err(e) = axum::serve(listener, app).await {
            warn!(error = %e, "dashboard stopped");
        }
    });
    info!(url = %format!("http://{addr}/"), "dashboard listening");
    Some(addr)
}

fn asset(content_type: &'static str, body: &'static str) -> Response {
    ([(header::CONTENT_TYPE, content_type), (header::CACHE_CONTROL, "no-cache")], body).into_response()
}

async fn dashboard(State(s): State<AppState>) -> Html<String> {
    let certs: Vec<_> = s.cfg.sites.iter().map(|site| view::cert_state(&s.cfg, site)).collect();
    let summary = view::summary(&s.cfg, &certs);
    Html(pages::dashboard(&s.cfg, &certs, &summary).into_string())
}

#[derive(Deserialize)]
struct RefreshQuery {
    #[serde(default)]
    refresh: Option<String>,
}

async fn cloudflare_page(State(s): State<AppState>, Query(q): Query<RefreshQuery>) -> Html<String> {
    let view = s.cloudflare(q.refresh.is_some()).await;
    Html(pages::cloudflare(&view, CACHE_TTL.as_secs()).into_string())
}

async fn rollback_page(State(s): State<AppState>) -> Html<String> {
    let dir = s.rollback_dir.clone();
    let entries = tokio::task::spawn_blocking(move || view::rollbacks(&dir)).await.unwrap_or_default();
    Html(pages::rollback(&entries, &s.rollback_dir).into_string())
}

async fn pq_page(State(s): State<AppState>) -> Html<String> {
    Html(pages::post_quantum(&s.cfg).into_string())
}

async fn api_tunnel(State(s): State<AppState>) -> Json<serde_json::Value> {
    let view = s.cloudflare(false).await;
    let (state, label, detail) = view.tunnel_status(&s.cfg);
    Json(serde_json::json!({ "state": state, "label": label, "detail": detail }))
}

async fn not_found() -> Response {
    (StatusCode::NOT_FOUND, Html(pages::not_found().into_string())).into_response()
}

async fn guard(req: Request, next: Next) -> Response {
    if req.method() != Method::GET && req.method() != Method::HEAD {
        return (StatusCode::METHOD_NOT_ALLOWED, [(header::ALLOW, "GET, HEAD")], "The dashboard is read-only.\n")
            .into_response();
    }
    let host = req
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .or_else(|| req.uri().authority().map(|a| a.as_str()));
    if !host.is_some_and(host_allowed) {
        return (
            StatusCode::FORBIDDEN,
            "The dashboard answers only to localhost or an IP address in the Host header.\n",
        )
            .into_response();
    }
    if cross_site_subresource(req.headers()) {
        return (StatusCode::FORBIDDEN, "Cross-site request refused.\n").into_response();
    }
    next.run(req).await
}

/// `localhost` or an IP literal, any port. A DNS-rebinding attack needs a
/// hostname the attacker controls, so it can never match.
pub fn host_allowed(host: &str) -> bool {
    let name = if let Some(rest) = host.strip_prefix('[') {
        match rest.split_once(']') {
            Some((inner, tail)) if tail.is_empty() || valid_port(tail) => {
                return inner.parse::<std::net::Ipv6Addr>().is_ok();
            }
            _ => return false,
        }
    } else {
        match host.rsplit_once(':') {
            Some((name, port)) if valid_port(&format!(":{port}")) => name,
            Some(_) => return false,
            None => host,
        }
    };
    name.eq_ignore_ascii_case("localhost") || name.parse::<IpAddr>().is_ok_and(|ip| ip.is_ipv4())
}

fn valid_port(s: &str) -> bool {
    s.strip_prefix(':').is_some_and(|p| !p.is_empty() && p.len() <= 5 && p.bytes().all(|b| b.is_ascii_digit()))
}

/// Fetch Metadata resource isolation: another site may link to the
/// dashboard, but not load it as an image, script, frame or fetch.
fn cross_site_subresource(h: &HeaderMap) -> bool {
    let get = |name: &str| h.get(name).and_then(|v| v.to_str().ok()).unwrap_or("");
    get("sec-fetch-site") == "cross-site"
        && !(get("sec-fetch-mode") == "navigate" && get("sec-fetch-dest") == "document")
}

async fn security_headers(req: Request, next: Next) -> Response {
    let mut res = next.run(req).await;
    let h = res.headers_mut();
    h.insert(header::CONTENT_SECURITY_POLICY, HeaderValue::from_static(CSP));
    h.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    h.insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert("cross-origin-opener-policy", HeaderValue::from_static("same-origin"));
    h.insert("cross-origin-resource-policy", HeaderValue::from_static("same-origin"));
    h.insert("permissions-policy", HeaderValue::from_static("camera=(), microphone=(), geolocation=(), usb=()"));
    h.entry(header::CACHE_CONTROL).or_insert(HeaderValue::from_static("no-store"));
    res
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cloudflare::{DnsRecord, RollbackFile, Tunnel};
    use crate::config::{Exposure, Site};
    use axum::body::{Body, to_bytes};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::SystemTime;
    use tower::ServiceExt;

    fn site(name: &str, host: &str) -> Site {
        let s: Site = toml::from_str(&format!(
            "name = {name:?}\nhosts = [{host:?}]\nupstream = \"http://127.0.0.1:3100\"\nexposure = \"cloudflare\""
        ))
        .unwrap();
        assert_eq!(s.exposure, Exposure::Cloudflare);
        s
    }

    fn cfg(sites: Vec<Site>) -> Config {
        let dir = std::env::temp_dir().join("ttp-web-tests-no-certs");
        let mut cfg = Config { sites, ..Default::default() };
        cfg.server.cert_dir = Some(dir);
        cfg.validate().unwrap();
        cfg
    }

    fn fixed(view: fn() -> CfView) -> Fetcher {
        Arc::new(move |_| Box::pin(async move { view() }))
    }

    fn no_token() -> CfView {
        CfView::NoToken("no entry in the keychain".into())
    }

    fn state(cfg: Config) -> AppState {
        AppState::new(cfg)
            .with_fetcher(fixed(no_token))
            .with_rollback_dir(std::env::temp_dir().join("ttp-web-tests-none"))
    }

    async fn send(app: Router, req: axum::http::Request<Body>) -> (StatusCode, HeaderMap, String) {
        let res = app.oneshot(req).await.unwrap();
        let status = res.status();
        let headers = res.headers().clone();
        let body = to_bytes(res.into_body(), 1 << 20).await.unwrap();
        (status, headers, String::from_utf8(body.to_vec()).unwrap())
    }

    fn get(path: &str) -> axum::http::request::Builder {
        axum::http::Request::get(path).header("host", "127.0.0.1:7080")
    }

    async fn page(app: Router, path: &str) -> (StatusCode, HeaderMap, String) {
        send(app, get(path).body(Body::empty()).unwrap()).await
    }

    #[tokio::test]
    async fn dashboard_lists_sites_with_strict_headers() {
        let app = router(state(cfg(vec![site("app", "app.example.com")])));
        let (status, h, body) = page(app, "/").await;
        assert_eq!(status, StatusCode::OK);
        assert!(body.contains("app.example.com") && body.contains("Not issued yet"), "{body}");
        assert!(body.contains("check status"), "the hub tunnel tile is shown for a hub cloudflare site");
        assert_eq!(h[header::CONTENT_SECURITY_POLICY], CSP);
        assert_eq!(h[header::X_FRAME_OPTIONS], "DENY");
        assert_eq!(h[header::CACHE_CONTROL], "no-store");
        assert!(!body.contains("http://") || !body.contains("<script src=\"http"), "nothing external");
    }

    #[tokio::test]
    async fn every_page_loads_only_local_resources() {
        for path in ["/", "/cloudflare", "/rollback", "/pq", "/nope"] {
            let app = router(state(cfg(vec![site("app", "app.example.com")])));
            let (_, _, body) = page(app, path).await;
            for attr in ["src=\"", "href=\""] {
                for part in body.split(attr).skip(1) {
                    let url = part.split('"').next().unwrap();
                    assert!(url.starts_with('/') || url.starts_with('#'), "{path}: external {attr}{url}");
                }
            }
            assert!(!body.contains("style=\""), "{path}: inline styles break the CSP");
            assert!(!body.contains("<script>"), "{path}: inline scripts break the CSP");
        }
    }

    #[tokio::test]
    async fn sites_on_other_connectors_need_no_certificate() {
        let mut pi = site("media", "media.example.com");
        pi.connector = "pi".into();
        let mut c = cfg(vec![site("app", "app.example.com")]);
        c.connectors = vec![crate::config::Connector { name: "pi".into(), description: None }];
        c.sites.push(pi);
        c.validate().unwrap();
        let (_, _, body) = page(router(state(c)), "/").await;
        assert!(body.contains("Edge (Cloudflare)"), "{body}");
        assert!(body.contains("0/1 valid"), "only the hub site counts: {body}");
        assert!(body.contains("1 not issued") && body.contains("1 on Cloudflare"), "{body}");
    }

    #[tokio::test]
    async fn config_text_is_escaped() {
        let mut s = site("app", "app.example.com");
        s.notes = vec!["<script>alert(1)</script>".into()];
        let (_, _, body) = page(router(state(cfg(vec![s]))), "/").await;
        assert!(body.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(!body.contains("<script>alert"));
    }

    #[tokio::test]
    async fn refuses_other_host_names() {
        for host in ["evil.example", "evil.example:7080", "127.0.0.1.nip.io:7080", "localhost.evil.example"] {
            let req = axum::http::Request::get("/").header("host", host).body(Body::empty()).unwrap();
            let (status, h, _) = send(router(state(cfg(vec![]))), req).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{host}");
            assert_eq!(h[header::CONTENT_SECURITY_POLICY], CSP, "refusals get the headers too");
        }
    }

    #[test]
    fn host_rules() {
        for ok in [
            "localhost",
            "localhost:7080",
            "LOCALHOST:9000",
            "127.0.0.1",
            "127.0.0.1:7080",
            "[::1]:7080",
            "[::1]",
            "192.0.2.20:7080",
        ] {
            assert!(host_allowed(ok), "{ok}");
        }
        for bad in [
            "",
            "evil.example",
            "localhost:",
            "localhost:abc",
            "[::1]x",
            "[evil]:80",
            "user@localhost",
            "localhost.",
            "::1",
        ] {
            assert!(!host_allowed(bad), "{bad}");
        }
    }

    #[tokio::test]
    async fn read_only() {
        for method in ["POST", "PUT", "DELETE", "PATCH"] {
            let req = axum::http::Request::builder()
                .method(method)
                .uri("/")
                .header("host", "localhost:7080")
                .body(Body::empty())
                .unwrap();
            let (status, h, _) = send(router(state(cfg(vec![]))), req).await;
            assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED, "{method}");
            assert_eq!(h[header::ALLOW], "GET, HEAD");
        }
    }

    #[tokio::test]
    async fn refuses_cross_site_subresources_but_allows_links() {
        let req = get("/api/tunnel")
            .header("sec-fetch-site", "cross-site")
            .header("sec-fetch-mode", "no-cors")
            .header("sec-fetch-dest", "image")
            .body(Body::empty())
            .unwrap();
        assert_eq!(send(router(state(cfg(vec![]))), req).await.0, StatusCode::FORBIDDEN);
        let req = get("/")
            .header("sec-fetch-site", "cross-site")
            .header("sec-fetch-mode", "navigate")
            .header("sec-fetch-dest", "document")
            .body(Body::empty())
            .unwrap();
        assert_eq!(send(router(state(cfg(vec![]))), req).await.0, StatusCode::OK);
    }

    #[tokio::test]
    async fn cloudflare_page_explains_a_missing_token() {
        let (status, _, body) = page(router(state(cfg(vec![]))), "/cloudflare").await;
        assert_eq!(status, StatusCode::OK);
        assert!(body.contains("ttp secret set cloudflare"), "{body}");
    }

    fn ready() -> CfView {
        CfView::Ready(view::CfData {
            account: "acct".into(),
            zones: vec![("example.com".into(), "zone1".into())],
            tunnels: vec![Tunnel { id: "t1".into(), name: "ttp-hub".into(), status: Some("healthy".into()) }],
            access_apps: vec![],
            plans: vec![view::ConnectorPlan { connector: "hub".into(), result: Ok(vec![]) }],
            fetched_at: SystemTime::now(),
        })
    }

    #[tokio::test]
    async fn cloudflare_data_is_cached() {
        static CALLS: AtomicUsize = AtomicUsize::new(0);
        let fetcher: Fetcher = Arc::new(|_| {
            CALLS.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { ready() })
        });
        let s = AppState::new(cfg(vec![site("app", "app.example.com")])).with_fetcher(fetcher);
        let (_, _, body) = page(router(s.clone()), "/cloudflare").await;
        assert!(body.contains("ttp-hub") && body.contains("healthy") && body.contains("In sync"), "{body}");
        let (_, _, json) = page(router(s.clone()), "/api/tunnel").await;
        let v: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(v["state"], "ok");
        assert_eq!(v["label"], "healthy");
        // A refresh straight away is ignored: the cache is younger than MIN_REFRESH.
        page(router(s), "/cloudflare?refresh=1").await;
        assert_eq!(CALLS.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn rollback_page_lists_saved_records() {
        let dir = tempfile::tempdir().unwrap();
        let rb = RollbackFile {
            version: 1,
            created: "20261229T143000Z".into(),
            zone_id: "zone1".into(),
            host: "app.example.com".into(),
            tunnel: "ttp-hub".into(),
            tunnel_cname: "t1.cfargotunnel.com".into(),
            old_records: vec![DnsRecord {
                id: "r1".into(),
                name: "app.example.com".into(),
                record_type: "A".into(),
                content: "192.0.2.10".into(),
                proxied: Some(true),
                ttl: 1,
                comment: None,
            }],
        };
        std::fs::write(dir.path().join("20261229T143000Z-app.example.com.json"), serde_json::to_vec(&rb).unwrap())
            .unwrap();
        std::fs::write(dir.path().join("broken.json"), b"{").unwrap();
        let s = state(cfg(vec![])).with_rollback_dir(dir.path().to_owned());
        let (status, _, body) = page(router(s), "/rollback").await;
        assert_eq!(status, StatusCode::OK);
        assert!(body.contains("192.0.2.10") && body.contains("t1.cfargotunnel.com") && body.contains("auto"), "{body}");
        assert!(body.contains("broken.json"), "an unreadable file is listed with its error");
    }

    #[tokio::test]
    async fn assets_and_errors() {
        let (status, h, _) = page(router(state(cfg(vec![]))), "/static/style.css").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(h[header::CONTENT_TYPE], "text/css; charset=utf-8");
        let (_, h, _) = page(router(state(cfg(vec![]))), "/static/app.js").await;
        assert_eq!(h[header::CONTENT_TYPE], "text/javascript; charset=utf-8");
        let (status, _, body) = page(router(state(cfg(vec![]))), "/no/such/page").await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert!(body.contains("Back to sites"));
        let (status, _, body) = page(router(state(cfg(vec![]))), "/pq").await;
        assert_eq!(status, StatusCode::OK);
        assert!(body.contains("X25519MLKEM768"));
    }

    #[tokio::test]
    async fn refuses_to_bind_off_loopback_by_default() {
        let c = cfg(vec![]);
        let err = bind(&c, "0.0.0.0:0".parse().unwrap()).await.unwrap_err();
        assert!(err.to_string().contains("loopback"));
        assert!(bind(&c, "127.0.0.1:0".parse().unwrap()).await.is_ok());
    }
}
