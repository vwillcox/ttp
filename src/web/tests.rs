//! Web UI tests: every request goes through the real router and guard.

use std::path::Path;
use std::sync::Mutex as StdMutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime};

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{HeaderMap, Request, StatusCode, header};
use tokio::sync::broadcast;
use tower::ServiceExt;

use super::access::testing as jwt;
use super::backend::{Action, Backend, ConfigEdit, JobEvent, JobInfo, JobState};
use super::*;
use crate::cloudflare::{DnsRecord, RollbackFile, Tunnel};
use crate::config::{Exposure, Site, UiAccess};

const HOST: &str = "127.0.0.1:7080";
const ORIGIN: &str = "http://127.0.0.1:7080";
const PUBLIC: &str = "ui.example.com";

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

/// A config that publishes the UI at [`PUBLIC`] behind Cloudflare Access.
fn public_cfg() -> Config {
    let mut ui_site = site("ui", PUBLIC);
    ui_site.upstream = "http://127.0.0.1:7080".into();
    ui_site.access = true;
    let mut c = cfg(vec![]);
    c.sites.push(ui_site);
    c.cloudflare.access_emails = vec!["me@example.com".into()];
    c.ui.public_host = Some(PUBLIC.into());
    c.ui.access = Some(UiAccess { team_domain: jwt::TEAM.into(), aud: jwt::AUD.into() });
    c.validate().unwrap();
    c
}

fn fixed(view: fn() -> CfView) -> Fetcher {
    Arc::new(move |_| Box::pin(async move { view() }))
}

fn no_token() -> CfView {
    CfView::NoToken("no entry in the keychain".into())
}

/// A read-only state whose files live in `dir`.
fn state_in(cfg: Config, dir: &Path) -> AppState {
    AppState::new(cfg)
        .with_data_dir(dir)
        .with_fetcher(fixed(no_token))
        .with_traffic_fetcher(Arc::new(|_| Box::pin(async { CfTraffic::default() })))
        .with_rollback_dir(dir.join("rollback"))
        .with_access_keys(jwt::fetcher())
}

/// A backend that records what it was asked to do. Jobs finish at once
/// unless `hold` is set, when they stay running.
struct Fake {
    cfg: StdMutex<Arc<Config>>,
    started: StdMutex<Vec<Action>>,
    jobs: StdMutex<Vec<JobInfo>>,
    hold: std::sync::atomic::AtomicBool,
    /// What happened, in order: "edit:begin", "edit:end", "start:<kind>".
    events: StdMutex<Vec<String>>,
    /// How long a config edit takes.
    edit_delay: StdMutex<Duration>,
    /// What the hub knows about its tunnel.
    tunnel: StdMutex<Option<crate::hub::TunnelStatus>>,
    visits: StdMutex<Vec<crate::visits::Row>>,
    recent: StdMutex<Vec<crate::hub::AccessEntry>>,
    errors: StdMutex<Vec<crate::visits::ErrorRow>>,
}

impl Fake {
    fn new(cfg: Config) -> Arc<Fake> {
        Arc::new(Fake {
            cfg: StdMutex::new(Arc::new(cfg)),
            started: StdMutex::default(),
            jobs: StdMutex::default(),
            hold: Default::default(),
            events: StdMutex::default(),
            edit_delay: StdMutex::default(),
            tunnel: StdMutex::default(),
            visits: StdMutex::default(),
            recent: StdMutex::default(),
            errors: StdMutex::default(),
        })
    }

    fn started(&self) -> Vec<String> {
        self.started.lock().unwrap().iter().map(|a| format!("{} {}", a.kind(), a.target())).collect()
    }

    fn hold(&self, on: bool) {
        self.hold.store(on, Ordering::SeqCst);
    }

    /// A job started earlier (by anyone), `age_secs` ago.
    fn seed(&self, kind: &str, target: &str, state: JobState, age_secs: u64) -> String {
        let mut jobs = self.jobs.lock().unwrap();
        let id = (jobs.len() + 100).to_string();
        jobs.push(JobInfo {
            id: id.clone(),
            kind: kind.into(),
            target: target.into(),
            actor: "earlier".into(),
            state,
            started: SystemTime::now() - Duration::from_secs(age_secs),
            finished: None,
            lines: Vec::new(),
            summary: None,
        });
        id
    }
}

#[async_trait::async_trait]
impl Backend for Fake {
    fn config(&self) -> Arc<Config> {
        self.cfg.lock().unwrap().clone()
    }

    async fn update_config(&self, _actor: &str, _what: &str, edit: ConfigEdit) -> anyhow::Result<Arc<Config>> {
        self.events.lock().unwrap().push("edit:begin".into());
        let delay = *self.edit_delay.lock().unwrap();
        tokio::time::sleep(delay).await;
        self.events.lock().unwrap().push("edit:end".into());
        let mut next = (*self.config()).clone();
        edit(&mut next)?;
        next.validate()?;
        let next = Arc::new(next);
        *self.cfg.lock().unwrap() = next.clone();
        Ok(next)
    }

    fn start(&self, action: Action, actor: &str) -> anyhow::Result<String> {
        self.events.lock().unwrap().push(format!("start:{}", action.kind()));
        let mut started = self.started.lock().unwrap();
        let id = (started.len() + 1).to_string();
        let held = self.hold.load(Ordering::SeqCst);
        self.jobs.lock().unwrap().push(JobInfo {
            id: id.clone(),
            kind: action.kind().into(),
            target: action.target(),
            actor: actor.into(),
            state: if held { JobState::Running } else { JobState::Succeeded },
            started: SystemTime::now(),
            finished: (!held).then(SystemTime::now),
            lines: vec!["first line".into(), "<b>not markup</b>".into()],
            summary: (!held).then(|| "all good".into()),
        });
        started.push(action);
        Ok(id)
    }

    fn job(&self, id: &str) -> Option<JobInfo> {
        self.jobs.lock().unwrap().iter().find(|j| j.id == id).cloned()
    }

    fn jobs(&self) -> Vec<JobInfo> {
        self.jobs.lock().unwrap().iter().rev().cloned().collect()
    }

    fn subscribe(&self, _id: &str) -> Option<broadcast::Receiver<JobEvent>> {
        None
    }

    async fn connector_bundle(&self, name: &str) -> anyhow::Result<Vec<(String, Vec<u8>)>> {
        Ok(vec![
            ("compose.yaml".into(), b"services: {}\n".to_vec()),
            (".env".into(), format!("NAME={name}\n").into_bytes()),
        ])
    }

    fn tunnel(&self) -> Option<crate::hub::TunnelStatus> {
        self.tunnel.lock().unwrap().clone()
    }

    fn visits(&self, since: u64) -> anyhow::Result<Vec<crate::visits::Row>> {
        Ok(self.visits.lock().unwrap().iter().filter(|r| r.hour >= since).cloned().collect())
    }

    fn server_errors(&self, site: &str, _since: u64) -> anyhow::Result<Vec<crate::visits::ErrorRow>> {
        Ok(self.errors.lock().unwrap().iter().filter(|e| e.site == site).cloned().collect())
    }

    fn recent_requests(&self, site: &str, n: usize) -> Vec<crate::hub::AccessEntry> {
        self.recent.lock().unwrap().iter().filter(|e| e.site == site).take(n).cloned().collect()
    }
}

/// A writable state over `fake`, files in `dir`.
fn writable(fake: &Arc<Fake>, dir: &Path) -> AppState {
    state_in((*fake.config()).clone(), dir).with_backend(fake.clone())
}

/// A signed-in browser.
#[derive(Clone)]
struct Browser {
    cookie: String,
    csrf: String,
    id: String,
}

fn sign_in(s: &AppState) -> Browser {
    let session = s.auth().create_session(ORIGIN, "test", None);
    Browser { cookie: format!("{}={}", loopback_cookie(7080), session.id), csrf: session.csrf, id: session.id }
}

async fn send(app: Router, req: Request<Body>) -> (StatusCode, HeaderMap, String) {
    let res = app.oneshot(req).await.unwrap();
    let status = res.status();
    let headers = res.headers().clone();
    let body = to_bytes(res.into_body(), 1 << 20).await.unwrap();
    (status, headers, String::from_utf8_lossy(&body).into_owned())
}

fn get(path: &str) -> axum::http::request::Builder {
    Request::get(path).header("host", HOST)
}

async fn page(s: &AppState, b: &Browser, path: &str) -> (StatusCode, HeaderMap, String) {
    send(router(s.clone()), get(path).header("cookie", &b.cookie).body(Body::empty()).unwrap()).await
}

/// A form POST with the session's cookie, origin and CSRF token.
async fn post(s: &AppState, b: &Browser, path: &str, form: &str) -> (StatusCode, HeaderMap, String) {
    let body = if form.is_empty() { format!("_csrf={}", b.csrf) } else { format!("_csrf={}&{form}", b.csrf) };
    let req = Request::post(path)
        .header("host", HOST)
        .header("origin", ORIGIN)
        .header("cookie", &b.cookie)
        .header("content-type", "application/x-www-form-urlencoded")
        .body(Body::from(body))
        .unwrap();
    send(router(s.clone()), req).await
}

fn audit_lines(dir: &Path) -> String {
    std::fs::read_to_string(dir.join("audit.jsonl")).unwrap_or_default()
}

// ------------------------------------------------------------ read-only pages

#[tokio::test]
async fn dashboard_lists_sites_with_strict_headers() {
    let dir = tempfile::tempdir().unwrap();
    let s = state_in(cfg(vec![site("app", "app.example.com")]), dir.path());
    let b = sign_in(&s);
    let (status, h, body) = page(&s, &b, "/").await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("app.example.com") && body.contains("Not issued yet"), "{body}");
    assert!(body.contains("check status"), "the hub tunnel tile is shown for a hub cloudflare site");
    assert!(body.contains("Read-only") && !body.contains("Add site"), "ttp ui hides the write buttons");
    assert!(body.contains(&b.csrf), "the CSRF token is in the page for forms");
    assert_eq!(h[header::CONTENT_SECURITY_POLICY], CSP);
    assert_eq!(h[header::X_FRAME_OPTIONS], "DENY");
    assert_eq!(h[header::CACHE_CONTROL], "no-store");
    // "no-referrer" would make browsers send `Origin: null` on form posts,
    // which the Origin check refuses: every form in the UI would fail.
    assert_eq!(h[header::REFERRER_POLICY], "same-origin");
    assert!(body.contains(r#"<meta name="referrer" content="same-origin">"#), "the meta tag agrees");
}

#[tokio::test]
async fn every_page_loads_only_local_resources() {
    let dir = tempfile::tempdir().unwrap();
    let fake = Fake::new(redirect_cfg());
    let s = writable(&fake, dir.path());
    let b = sign_in(&s);
    for path in [
        "/",
        "/cloudflare",
        "/rollback",
        "/pq",
        "/nope",
        "/sites/new",
        "/sites/app/edit",
        "/sites/app/move",
        "/sites/app/remove",
        "/sites/old/edit",
        "/sites/old/redirects",
        "/sites/old/redirects?test=%2Fold%2Fx",
        "/sites/old/redirects/1/edit",
        "/sites/old/redirects/1/delete",
        "/connectors",
        "/jobs",
        "/jobs/1",
        "/activity",
        "/login",
        "/enroll",
    ] {
        let (_, _, body) = page(&s, &b, path).await;
        for attr in ["src=\"", "href=\"", "action=\""] {
            for part in body.split(attr).skip(1) {
                let url = part.split('"').next().unwrap();
                assert!(
                    url.starts_with('/') || url.starts_with('#') || url.starts_with("http://localhost"),
                    "{path}: external {attr}{url}"
                );
            }
        }
        assert!(!body.contains("style=\""), "{path}: inline styles break the CSP");
        assert!(!body.contains("<script>"), "{path}: inline scripts break the CSP");
        assert!(!body.contains(" on") || !body.contains("onclick="), "{path}: inline handlers break the CSP");
    }
}

#[tokio::test]
async fn sites_on_other_connectors_need_no_certificate() {
    let dir = tempfile::tempdir().unwrap();
    let mut pi = site("media", "media.example.com");
    pi.connector = "pi".into();
    let mut c = cfg(vec![site("app", "app.example.com")]);
    c.connectors = vec![crate::config::Connector { name: "pi".into(), description: None }];
    c.sites.push(pi);
    c.validate().unwrap();
    let s = state_in(c, dir.path());
    let (_, _, body) = page(&s, &sign_in(&s), "/").await;
    assert!(body.contains("Edge (Cloudflare)"), "{body}");
    assert!(body.contains("0/1 valid"), "only the hub site counts: {body}");
    assert!(body.contains("1 not issued") && body.contains("1 on Cloudflare"), "{body}");
}

#[tokio::test]
async fn config_text_is_escaped() {
    let dir = tempfile::tempdir().unwrap();
    let mut site = site("app", "app.example.com");
    site.notes = vec!["<script>alert(1)</script>".into()];
    let s = state_in(cfg(vec![site]), dir.path());
    let (_, _, body) = page(&s, &sign_in(&s), "/").await;
    assert!(body.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
    assert!(!body.contains("<script>alert"));
}

#[tokio::test]
async fn refuses_other_host_names() {
    let dir = tempfile::tempdir().unwrap();
    for host in ["evil.example", "evil.example:7080", "127.0.0.1.nip.io:7080", "localhost.evil.example", PUBLIC] {
        let req = Request::get("/").header("host", host).body(Body::empty()).unwrap();
        let (status, h, _) = send(router(state_in(cfg(vec![]), dir.path())), req).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{host}: no public_host configured");
        assert_eq!(h[header::CONTENT_SECURITY_POLICY], CSP, "refusals get the headers too");
    }
}

#[test]
fn loopback_host_rules() {
    let mut ui = crate::config::Ui::default();
    assert_eq!(loopback_port(&ui, "localhost:7080"), Some(7080));
    assert_eq!(loopback_port(&ui, "127.0.0.1:7080"), Some(7080));
    for bad in [
        "",
        "localhost",
        "127.0.0.1",
        "localhost:9000",
        "localhost:",
        "localhost:abc",
        "localhost:+7080",
        "localhost:07080x",
        "[::1]:7080",
        "192.0.2.20:7080",
        "0.0.0.0:7080",
        "evil.example:7080",
        "user@localhost:7080",
        "localhost.:7080",
        "LOCALHOST:7080",
    ] {
        assert_eq!(loopback_port(&ui, bad), None, "{bad}");
    }
    ui.loopback_ports = vec![17080];
    assert_eq!(loopback_port(&ui, "localhost:17080"), Some(17080), "an SSH forward on another port");
    assert_eq!(loopback_port(&ui, "localhost:9000"), None);
}

#[tokio::test]
async fn only_get_head_and_post() {
    let dir = tempfile::tempdir().unwrap();
    for method in ["PUT", "DELETE", "PATCH"] {
        let req = Request::builder().method(method).uri("/").header("host", HOST).body(Body::empty()).unwrap();
        let (status, h, _) = send(router(state_in(cfg(vec![]), dir.path())), req).await;
        assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED, "{method}");
        assert_eq!(h[header::ALLOW], "GET, HEAD, POST");
    }
}

#[tokio::test]
async fn refuses_cross_site_subresources_but_allows_links() {
    let dir = tempfile::tempdir().unwrap();
    let s = state_in(cfg(vec![]), dir.path());
    let b = sign_in(&s);
    let req = get("/api/tunnel")
        .header("cookie", &b.cookie)
        .header("sec-fetch-site", "cross-site")
        .header("sec-fetch-mode", "no-cors")
        .header("sec-fetch-dest", "image")
        .body(Body::empty())
        .unwrap();
    assert_eq!(send(router(s.clone()), req).await.0, StatusCode::FORBIDDEN);
    let req = get("/")
        .header("cookie", &b.cookie)
        .header("sec-fetch-site", "cross-site")
        .header("sec-fetch-mode", "navigate")
        .header("sec-fetch-dest", "document")
        .body(Body::empty())
        .unwrap();
    assert_eq!(send(router(s), req).await.0, StatusCode::OK);
}

#[tokio::test]
async fn cloudflare_page_explains_a_missing_token() {
    let dir = tempfile::tempdir().unwrap();
    let s = state_in(cfg(vec![]), dir.path());
    let (status, _, body) = page(&s, &sign_in(&s), "/cloudflare").await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("ttp secret set cloudflare"), "{body}");
}

fn ready() -> CfView {
    CfView::Ready(view::CfData {
        account: "acct".into(),
        zones: vec![("example.com".into(), "zone1".into())],
        tunnels: vec![Tunnel { id: "t1".into(), name: "ttp-hub".into(), status: Some("healthy".into()) }],
        access_apps: vec![],
        plans: vec![view::ConnectorPlan {
            connector: "hub".into(),
            result: Ok(vec![
                view::PlanLine { kind: view::PlanKind::Change, text: "set ingress".into(), host: None },
                view::PlanLine {
                    kind: view::PlanKind::Add,
                    text: "CNAME app.example.com".into(),
                    host: Some("app.example.com".into()),
                },
            ]),
        }],
        fetched_at: SystemTime::now(),
    })
}

#[tokio::test]
async fn cloudflare_data_is_cached() {
    static CALLS: AtomicUsize = AtomicUsize::new(0);
    let dir = tempfile::tempdir().unwrap();
    let fetcher: Fetcher = Arc::new(|_| {
        CALLS.fetch_add(1, Ordering::SeqCst);
        Box::pin(async { ready() })
    });
    let s = state_in(cfg(vec![site("app", "app.example.com")]), dir.path()).with_fetcher(fetcher);
    let b = sign_in(&s);
    let (_, _, body) = page(&s, &b, "/cloudflare").await;
    assert!(body.contains("ttp-hub") && body.contains("healthy"), "{body}");
    assert!(!body.contains("/cloudflare/apply"), "no apply form in read-only mode");
    let (_, _, json) = page(&s, &b, "/api/tunnel").await;
    let v: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(v["state"], "ok");
    assert_eq!(v["label"], "healthy");
    // A refresh straight away is ignored: the cache is younger than MIN_REFRESH.
    page(&s, &b, "/cloudflare?refresh=1").await;
    assert_eq!(CALLS.load(Ordering::SeqCst), 1);
}

/// A fetcher that never finishes, like a keychain prompt nobody answers.
fn stuck() -> Fetcher {
    Arc::new(|_| Box::pin(std::future::pending::<CfView>()))
}

#[tokio::test]
async fn a_stuck_cloudflare_fetch_gives_an_error_in_time_and_does_not_block_the_next_request() {
    let dir = tempfile::tempdir().unwrap();
    let s = state_in(cfg(vec![]), dir.path()).with_fetcher(stuck()).with_fetch_timeout(Duration::from_millis(200));
    let b = sign_in(&s);
    let (status, _, body) = tokio::time::timeout(Duration::from_secs(5), page(&s, &b, "/cloudflare"))
        .await
        .expect("the page answers within the fetch timeout");
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("didn&#39;t arrive within") || body.contains("didn't arrive within"), "{body}");
    // The failure is kept briefly, so the next view answers at once.
    let started = std::time::Instant::now();
    let (status, _, _) =
        tokio::time::timeout(Duration::from_secs(5), page(&s, &b, "/cloudflare")).await.expect("no hang");
    assert_eq!(status, StatusCode::OK);
    assert!(started.elapsed() < Duration::from_millis(150), "served from the cached failure");
}

#[tokio::test]
async fn the_tunnel_panel_answers_from_the_hub_while_cloudflare_is_stuck() {
    let dir = tempfile::tempdir().unwrap();
    let fake = Fake::new(cfg(vec![site("app", "app.example.com")]));
    *fake.tunnel.lock().unwrap() = Some(crate::hub::TunnelStatus {
        tunnel: "ttp-hub".into(),
        needed: true,
        running: true,
        ready_connections: 4,
        checked: Some(SystemTime::now()),
        ..Default::default()
    });
    let s = writable(&fake, dir.path()).with_fetcher(stuck()).with_fetch_timeout(Duration::from_secs(30));
    let b = sign_in(&s);
    // A Cloudflare page view holds the fetch open in the background.
    let (s2, b2) = (s.clone(), b.clone());
    let pending = tokio::spawn(async move { page(&s2, &b2, "/cloudflare").await });
    tokio::time::sleep(Duration::from_millis(50)).await;
    let (status, _, json) = tokio::time::timeout(Duration::from_secs(2), page(&s, &b, "/api/tunnel"))
        .await
        .expect("the tunnel panel doesn't wait for Cloudflare");
    assert_eq!(status, StatusCode::OK);
    let v: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(v["state"], "ok", "{v}");
    assert_eq!(v["label"], "connected", "{v}");
    assert!(v["detail"].as_str().unwrap().contains("4 edge connections"), "{v}");
    pending.abort();

    // With Cloudflare data cached, its view is added to the detail.
    let s = writable(&fake, dir.path()).with_fetcher(fixed(ready));
    let b = sign_in(&s);
    page(&s, &b, "/cloudflare").await;
    let (_, _, json) = page(&s, &b, "/api/tunnel").await;
    let v: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert!(v["detail"].as_str().unwrap().contains("Cloudflare reports healthy"), "{v}");
}

#[test]
fn local_tunnel_states() {
    use crate::hub::TunnelStatus;
    let base = TunnelStatus { tunnel: "ttp-hub".into(), needed: true, ..Default::default() };
    let down = TunnelStatus { error: Some("cloudflared not found".into()), ..base.clone() };
    assert_eq!(view::local_tunnel_status(&down).0, "bad");
    assert!(view::local_tunnel_status(&down).2.contains("cloudflared not found"));
    let starting = TunnelStatus { running: true, ..base.clone() };
    assert_eq!(view::local_tunnel_status(&starting).1, "starting");
    let retrying = TunnelStatus { running: true, checked: Some(SystemTime::now()), ..base.clone() };
    assert_eq!(view::local_tunnel_status(&retrying).0, "warn");
    let unused = TunnelStatus { needed: false, ..base };
    assert_eq!(view::local_tunnel_status(&unused).1, "not used");
}

#[tokio::test]
async fn rollback_page_lists_saved_records() {
    let dir = tempfile::tempdir().unwrap();
    let rb_dir = dir.path().join("rollback");
    std::fs::create_dir_all(&rb_dir).unwrap();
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
    std::fs::write(rb_dir.join("20261229T143000Z-app.example.com.json"), serde_json::to_vec(&rb).unwrap()).unwrap();
    std::fs::write(rb_dir.join("broken.json"), b"{").unwrap();
    let s = state_in(cfg(vec![]), dir.path());
    let (status, _, body) = page(&s, &sign_in(&s), "/rollback").await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("192.0.2.10") && body.contains("t1.cfargotunnel.com") && body.contains("auto"), "{body}");
    assert!(body.contains("broken.json"), "an unreadable file is listed with its error");
}

#[tokio::test]
async fn assets_and_errors() {
    let dir = tempfile::tempdir().unwrap();
    let s = state_in(cfg(vec![]), dir.path());
    let b = sign_in(&s);
    let (status, h, _) = page(&s, &b, "/static/style.css").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(h[header::CONTENT_TYPE], "text/css; charset=utf-8");
    let (_, h, _) = page(&s, &b, "/static/app.js").await;
    assert_eq!(h[header::CONTENT_TYPE], "text/javascript; charset=utf-8");
    let (status, _, body) = page(&s, &b, "/no/such/page").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(body.contains("Back to sites"));
    let (status, _, body) = page(&s, &b, "/pq").await;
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

// ------------------------------------------------------------ sign-in

#[tokio::test]
async fn login_is_required_everywhere() {
    let dir = tempfile::tempdir().unwrap();
    let fake = Fake::new(cfg(vec![site("app", "app.example.com")]));
    let s = writable(&fake, dir.path());
    for path in [
        "/",
        "/cloudflare",
        "/rollback",
        "/pq",
        "/jobs",
        "/jobs/1",
        "/activity",
        "/connectors",
        "/sites/new",
        "/sites/app/edit",
        "/sites/app/move",
        "/sites/app/redirects",
        "/sites/app/redirects/1/edit",
        "/nope",
    ] {
        let (status, h, _) = send(router(s.clone()), get(path).body(Body::empty()).unwrap()).await;
        assert_eq!(status, StatusCode::SEE_OTHER, "{path}");
        assert!(h[header::LOCATION].to_str().unwrap().starts_with("/login?next=%2F"), "{path}");
    }
    for path in ["/api/tunnel", "/jobs/1/events"] {
        let (status, _, _) = send(router(s.clone()), get(path).body(Body::empty()).unwrap()).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{path}");
    }
    for path in [
        "/sites",
        "/sites/app/toggle",
        "/sites/app/move",
        "/sites/app/redirects",
        "/sites/app/redirects/1/delete",
        "/cloudflare/apply",
        "/logout",
        "/auth/step-up/start",
    ] {
        let req = Request::post(path)
            .header("host", HOST)
            .header("origin", ORIGIN)
            .header("content-type", "application/x-www-form-urlencoded")
            .body(Body::from("_csrf=x"))
            .unwrap();
        assert_eq!(send(router(s.clone()), req).await.0, StatusCode::UNAUTHORIZED, "{path}");
    }
    for path in ["/login", "/enroll", "/static/app.js", "/static/style.css", "/healthz"] {
        let (status, _, _) = send(router(s.clone()), get(path).body(Body::empty()).unwrap()).await;
        assert_eq!(status, StatusCode::OK, "{path} is public");
    }
    // A made-up or expired session is no session.
    let req = get("/").header("cookie", format!("{}=00ff", loopback_cookie(7080))).body(Body::empty()).unwrap();
    assert_eq!(send(router(s), req).await.0, StatusCode::SEE_OTHER);
    assert!(fake.started().is_empty());
}

#[tokio::test]
async fn login_page_explains_what_is_needed() {
    let dir = tempfile::tempdir().unwrap();
    let s = state_in(cfg(vec![]), dir.path());
    let (_, _, body) = send(router(s.clone()), get("/login").body(Body::empty()).unwrap()).await;
    assert!(body.contains("Passkeys need a hostname") && body.contains("http://localhost:7080/login"), "{body}");
    let req = Request::get("/login").header("host", "localhost:7080").body(Body::empty()).unwrap();
    let (_, _, body) = send(router(s.clone()), req).await;
    assert!(body.contains("ttp ui enroll"), "{body}");
    // Starting a sign-in without an enrolled passkey says so.
    let req = Request::post("/auth/login/start")
        .header("host", "localhost:7080")
        .header("origin", "http://localhost:7080")
        .header("content-type", "application/json")
        .body(Body::from("{}"))
        .unwrap();
    let (status, _, body) = send(router(s), req).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert!(body.contains("\"error\""), "{body}");
}

#[tokio::test]
async fn logout_ends_the_session() {
    let dir = tempfile::tempdir().unwrap();
    let s = state_in(cfg(vec![]), dir.path());
    let b = sign_in(&s);
    let (status, h, _) = post(&s, &b, "/logout", "").await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(h[header::LOCATION], "/login");
    assert!(h[header::SET_COOKIE].to_str().unwrap().contains("Max-Age=0"));
    assert_eq!(page(&s, &b, "/").await.0, StatusCode::SEE_OTHER);
    assert!(audit_lines(dir.path()).contains("\"logout\""));
}

// ------------------------------------------------------------ enrolment

async fn enrol_start(s: &AppState, code: &str) -> (StatusCode, String) {
    let req = Request::post("/enroll/start")
        .header("host", "localhost:7080")
        .header("origin", "http://localhost:7080")
        .header("content-type", "application/json")
        .body(Body::from(serde_json::json!({ "code": code }).to_string()))
        .unwrap();
    let (status, _, body) = send(router(s.clone()), req).await;
    (status, body)
}

#[tokio::test]
async fn enrolment_codes_are_checked() {
    let dir = tempfile::tempdir().unwrap();
    let s = state_in(cfg(vec![]), dir.path());
    let code = auth::create_enrolment(dir.path(), "laptop").unwrap();
    let file = dir.path().join("ui").join("enroll.json");
    let stored = std::fs::read_to_string(&file).unwrap();
    assert!(!stored.contains(&code) && !stored.contains(&code.replace('-', "")), "only a hash is stored");

    let (status, body) = enrol_start(&s, "AAAA-BBBB-CCCC-DDDD").await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    let (status, body) = enrol_start(&s, &code).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert!(v["flow"].is_string() && v["options"]["publicKey"]["challenge"].is_string(), "{body}");
    assert_eq!(v["options"]["publicKey"]["rp"]["id"], "localhost");
    assert_eq!(v["options"]["publicKey"]["authenticatorSelection"]["userVerification"], "required");

    // Expired: refused, and the code is gone.
    let mut e: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&file).unwrap()).unwrap();
    e["expires"] = 1.into();
    std::fs::write(&file, e.to_string()).unwrap();
    let (status, body) = enrol_start(&s, &code).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body.contains("expired"), "{body}");
    assert!(!file.exists());
    assert!(audit_lines(dir.path()).contains("passkey.enrol"), "refusals are audited");

    // Five wrong tries cancel a code.
    let code = auth::create_enrolment(dir.path(), "phone").unwrap();
    for _ in 0..5 {
        enrol_start(&s, "AAAA-BBBB-CCCC-DDDD").await;
    }
    assert_eq!(enrol_start(&s, &code).await.0, StatusCode::BAD_REQUEST);

    // Passkeys can't be made on an IP address.
    let req = Request::post("/enroll/start")
        .header("host", HOST)
        .header("origin", ORIGIN)
        .header("content-type", "application/json")
        .body(Body::from(r#"{"code":"x"}"#))
        .unwrap();
    assert_eq!(send(router(s.clone()), req).await.0, StatusCode::BAD_REQUEST);
    // JSON endpoints refuse forms (which a cross-site page could send).
    let req = Request::post("/enroll/start")
        .header("host", "localhost:7080")
        .header("origin", "http://localhost:7080")
        .header("content-type", "application/x-www-form-urlencoded")
        .body(Body::from("code=x"))
        .unwrap();
    assert_eq!(send(router(s), req).await.0, StatusCode::UNSUPPORTED_MEDIA_TYPE);
}

// ------------------------------------------------------------ CSRF and origin

#[tokio::test]
async fn posts_need_the_csrf_token() {
    let dir = tempfile::tempdir().unwrap();
    let fake = Fake::new(cfg(vec![site("app", "app.example.com")]));
    let s = writable(&fake, dir.path());
    let b = sign_in(&s);
    let raw = |body: &'static str, extra: Option<(&'static str, String)>| {
        let mut r = Request::post("/sites/app/toggle")
            .header("host", HOST)
            .header("origin", ORIGIN)
            .header("cookie", &b.cookie)
            .header("content-type", "application/x-www-form-urlencoded");
        if let Some((k, v)) = extra {
            r = r.header(k, v);
        }
        r.body(Body::from(body)).unwrap()
    };
    let (status, _, body) = send(router(s.clone()), raw("enabled=0", None)).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "missing token");
    assert!(body.contains("CSRF"));
    assert_eq!(
        send(router(s.clone()), raw("_csrf=wrong&enabled=0", None)).await.0,
        StatusCode::FORBIDDEN,
        "wrong token"
    );
    assert_eq!(
        send(router(s.clone()), raw("enabled=0", Some(("x-csrf-token", "wrong".into())))).await.0,
        StatusCode::FORBIDDEN
    );
    // Another session's token doesn't work either.
    let other = sign_in(&s);
    let body = format!("_csrf={}&enabled=0", other.csrf);
    let req = Request::post("/sites/app/toggle")
        .header("host", HOST)
        .header("origin", ORIGIN)
        .header("cookie", &b.cookie)
        .header("content-type", "application/x-www-form-urlencoded")
        .body(Body::from(body))
        .unwrap();
    assert_eq!(send(router(s.clone()), req).await.0, StatusCode::FORBIDDEN);
    assert!(fake.config().sites[0].enabled, "nothing changed");

    // The header works as well as the form field.
    let (status, _, _) = send(router(s.clone()), raw("enabled=0", Some(("x-csrf-token", b.csrf.clone())))).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert!(!fake.config().sites[0].enabled);
    let (status, h, _) = post(&s, &b, "/sites/app/toggle", "enabled=1").await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(h[header::LOCATION], "/#site-app");
    assert!(fake.config().sites[0].enabled);
}

#[tokio::test]
async fn posts_need_their_own_origin() {
    let dir = tempfile::tempdir().unwrap();
    let fake = Fake::new(cfg(vec![site("app", "app.example.com")]));
    let s = writable(&fake, dir.path());
    let b = sign_in(&s);
    for origin in [
        None,
        Some("https://evil.example"),
        Some("null"),
        Some("http://localhost:7080"),
        Some("https://127.0.0.1:7080"),
    ] {
        let mut r = Request::post("/sites/app/toggle")
            .header("host", HOST)
            .header("cookie", &b.cookie)
            .header("content-type", "application/x-www-form-urlencoded");
        if let Some(o) = origin {
            r = r.header("origin", o);
        }
        let req = r.body(Body::from(format!("_csrf={}", b.csrf))).unwrap();
        assert_eq!(send(router(s.clone()), req).await.0, StatusCode::FORBIDDEN, "{origin:?}");
    }
    assert!(fake.config().sites[0].enabled, "nothing changed");
}

#[tokio::test]
async fn sessions_are_bound_to_their_origin() {
    let dir = tempfile::tempdir().unwrap();
    let s = state_in(cfg(vec![]), dir.path());
    let b = sign_in(&s);
    let req =
        Request::get("/").header("host", "localhost:7080").header("cookie", &b.cookie).body(Body::empty()).unwrap();
    assert_eq!(
        send(router(s.clone()), req).await.0,
        StatusCode::SEE_OTHER,
        "a 127.0.0.1 session isn't valid on localhost"
    );
    s.auth().age_session(&b.id, Duration::from_secs(31 * 60));
    assert_eq!(page(&s, &b, "/").await.0, StatusCode::SEE_OTHER, "idle sessions expire");
}

// ------------------------------------------------------------ public hostname

fn public_get(path: &str, token: Option<&str>, cookie: Option<&str>) -> Request<Body> {
    let mut r = Request::get(path).header("host", PUBLIC);
    if let Some(t) = token {
        r = r.header(access::HEADER, t);
    }
    if let Some(c) = cookie {
        r = r.header("cookie", c);
    }
    r.body(Body::empty()).unwrap()
}

#[tokio::test]
async fn the_public_hostname_needs_a_valid_access_token() {
    let dir = tempfile::tempdir().unwrap();
    let s = state_in(public_cfg(), dir.path());
    let iss = format!("https://{}", jwt::TEAM);
    for (why, token) in [
        ("none", None),
        ("garbage", Some("not.a.jwt".to_owned())),
        ("wrong audience", Some(jwt::token(Some("me@example.com"), "ffffffffffffffffffffffffffffffff", &iss, 300))),
        ("wrong issuer", Some(jwt::token(Some("me@example.com"), jwt::AUD, "https://evil.example", 300))),
        ("expired", Some(jwt::token(Some("me@example.com"), jwt::AUD, &iss, -3600))),
        ("no email", Some(jwt::token(None, jwt::AUD, &iss, 300))),
    ] {
        for path in ["/", "/login", "/static/app.js"] {
            let (status, _, _) = send(router(s.clone()), public_get(path, token.as_deref(), None)).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{why}: {path}");
        }
    }

    // A good token reaches the sign-in page, which shows the Access identity.
    let good = jwt::good("me@example.com");
    let (status, h, _) = send(router(s.clone()), public_get("/", Some(&good), None)).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert!(h[header::LOCATION].to_str().unwrap().starts_with("/login"));
    let (status, _, body) = send(router(s.clone()), public_get("/login", Some(&good), None)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("me@example.com") && body.contains("ui.example.com"), "{body}");

    // Signed in: the header shows the passkey and the Access email; the
    // cookie is __Host- and Secure.
    let session = s.auth().create_session("https://ui.example.com", "laptop", Some("me@example.com"));
    let cookie = format!("{COOKIE_PUBLIC}={}", session.id);
    let (status, _, body) = send(router(s.clone()), public_get("/", Some(&good), Some(&cookie))).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("laptop") && body.contains("me@example.com"), "{body}");
    assert!(body.contains("through Cloudflare Access"));

    // The same session with another Access identity, or without a token, is refused.
    let other = jwt::good("someone@example.com");
    let (status, _, _) = send(router(s.clone()), public_get("/", Some(&other), Some(&cookie))).await;
    assert_eq!(status, StatusCode::SEE_OTHER, "session is bound to the Access email");
    let (status, _, _) = send(router(s.clone()), public_get("/", None, Some(&cookie))).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // The loopback cookie name isn't accepted on the public host.
    let ctx = Ctx {
        via: Via::Public,
        origin: "https://ui.example.com".into(),
        rp: None,
        access_email: None,
        session: None,
        cookie: COOKIE_PUBLIC.into(),
    };
    let set = ctx.session_cookie("abc");
    assert!(set.starts_with("__Host-ttp=abc") && set.contains("Secure") && set.contains("HttpOnly"), "{set}");
    assert!(set.contains("SameSite=Strict") && set.contains("Path=/") && !set.contains("Domain"), "{set}");
}

// ------------------------------------------------------------ writes

#[tokio::test]
async fn every_change_needs_a_recent_passkey_confirmation() {
    let dir = tempfile::tempdir().unwrap();
    let fake = Fake::new(cfg(vec![site("app", "app.example.com")]));
    let s = writable(&fake, dir.path());
    let b = sign_in(&s);
    std::fs::create_dir_all(dir.path().join("rollback")).unwrap();
    std::fs::write(dir.path().join("rollback").join("20261229T143000Z-app.example.com.json"), b"{}").unwrap();
    s.auth().age_session(&b.id, Duration::from_secs(6 * 60));
    let new_site = "name=wiki&hosts=wiki.example.com&upstream=http%3A%2F%2F127.0.0.1%3A3000&exposure=lan&connector=hub";
    let edit = "hosts=app.example.com&upstream=http%3A%2F%2F127.0.0.1%3A3101&exposure=lan&connector=hub";
    for (path, form) in [
        ("/sites", new_site),
        ("/sites/app", edit),
        ("/sites/app/toggle", "enabled=0"),
        ("/connectors", "name=pi"),
        ("/sites/app/cert", "staging=1"),
        ("/sites/app/cert", ""),
        ("/cloudflare/apply", "connector=hub&tunnel_only=1"),
        ("/cloudflare/apply", "connector=hub&host=app.example.com"),
        ("/sites/app/move", ""),
        ("/sites/app/remove", ""),
        ("/rollback/restore", "file=20261229T143000Z-app.example.com.json"),
        ("/connectors/pi/bundle", ""),
    ] {
        let (status, _, body) = post(&s, &b, path, form).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{path} {form}");
        assert!(body.contains("Confirm with your passkey"), "{path}: {body}");
    }
    assert!(fake.started().is_empty());
    assert_eq!(fake.config().sites.len(), 1);
    assert!(fake.config().sites[0].enabled && fake.config().connectors.is_empty());

    // A check changes nothing, so it doesn't need one.
    let (status, h, _) = post(&s, &b, "/sites/app/verify", "").await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(h[header::LOCATION], "/jobs/1");

    // A fresh session (signing in is a passkey assertion) may change things.
    let fresh = sign_in(&s);
    for (path, form) in [
        ("/sites/app/cert", "staging=1"),
        ("/cloudflare/apply", "connector=hub&tunnel_only=1"),
        ("/sites/app/move", ""),
        ("/rollback/restore", "file=20261229T143000Z-app.example.com.json"),
    ] {
        let (status, _, body) = post(&s, &fresh, path, form).await;
        assert_eq!(status, StatusCode::SEE_OTHER, "{path}: {body}");
    }
    assert_eq!(
        fake.started(),
        [
            "verify app.example.com",
            "issue-cert app (staging)",
            "apply hub (tunnel only)",
            "move-site app",
            "rollback 20261229T143000Z-app.example.com.json"
        ]
    );
    // The page knows how long the confirmation lasts, to skip asking again.
    let (_, _, body) = page(&s, &fresh, "/").await;
    assert!(body.contains("name=\"step-up-left\" content=\"29"), "{body}");
    let (_, _, body) = page(&s, &b, "/").await;
    assert!(body.contains("name=\"step-up-left\" content=\"0\""), "{body}");
    assert!(body.contains("data-step-up"), "change forms ask for a passkey");
}

#[tokio::test]
async fn changes_run_one_at_a_time() {
    let dir = tempfile::tempdir().unwrap();
    let fake = Fake::new(cfg(vec![site("app", "app.example.com")]));
    let s = writable(&fake, dir.path());
    let b = sign_in(&s);
    fake.hold(true);
    let (status, h, _) = post(&s, &b, "/sites/app/move", "").await;
    assert_eq!((status, h[header::LOCATION].to_str().unwrap()), (StatusCode::SEE_OTHER, "/jobs/1"));

    // Pressing the button again shows the same job.
    let (status, h, _) = post(&s, &b, "/sites/app/move", "").await;
    assert_eq!((status, h[header::LOCATION].to_str().unwrap()), (StatusCode::SEE_OTHER, "/jobs/1"));
    assert_eq!(fake.started().len(), 1);

    // Another change waits, with a link to the running one; a check doesn't.
    for (path, form) in
        [("/cloudflare/apply", "connector=hub&tunnel_only=1"), ("/sites/app/cert", ""), ("/sites/app/remove", "")]
    {
        let (status, _, body) = post(&s, &b, path, form).await;
        assert_eq!(status, StatusCode::CONFLICT, "{path}");
        assert!(body.contains("another change is running") && body.contains("href=\"/jobs/1\""), "{body}");
    }
    assert_eq!(post(&s, &b, "/sites/app/verify", "").await.0, StatusCode::SEE_OTHER);
    assert_eq!(fake.started(), ["move-site app", "verify app.example.com"]);
    assert!(audit_lines(dir.path()).contains("refused: another change is running"));

    // At most 8 jobs run at once.
    let fake = Fake::new(cfg(vec![site("app", "app.example.com")]));
    let s = writable(&fake, dir.path());
    let b = sign_in(&s);
    for i in 0..8 {
        fake.seed("verify", &format!("h{i}.example.com"), JobState::Running, 60);
    }
    let (status, _, body) = post(&s, &b, "/sites/app/verify", "").await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{body}");
    assert!(fake.started().is_empty());

    // A change started elsewhere (e.g. by another session) blocks too.
    let fake = Fake::new(cfg(vec![site("app", "app.example.com")]));
    let s = writable(&fake, dir.path());
    let b = sign_in(&s);
    let id = fake.seed("apply", "hub (all hosts)", JobState::Running, 5);
    let (status, _, body) = post(&s, &b, "/sites/app/cert", "").await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(body.contains(&format!("/jobs/{id}")), "{body}");
}

#[tokio::test]
async fn proxy_only_options_on_a_connector_site_are_shown_inert_and_cleared_on_save() {
    let dir = tempfile::tempdir().unwrap();
    let mut blog = site("blog", "blog.example.com");
    blog.connector = "pi".into();
    blog.force_https = false;
    blog.hsts = true;
    let mut c = cfg(vec![site("app", "app.example.com")]);
    c.connectors.push(crate::config::Connector { name: "pi".into(), description: None });
    c.sites.push(blog);
    c.validate().unwrap();
    let fake = Fake::new(c);
    let s = writable(&fake, dir.path());
    let b = sign_in(&s);

    let (_, _, body) = page(&s, &b, "/").await;
    assert!(body.contains("not applied (connector site)"), "the card says so");
    assert!(body.contains("Settings with no effect") && body.contains("site &quot;blog&quot;"), "the dashboard warns");

    let (_, _, form) = page(&s, &b, "/sites/blog/edit").await;
    assert!(form.contains("Always Use HTTPS"), "the form explains why the boxes are off");

    let (status, _, body) = post(
        &s,
        &b,
        "/sites/blog",
        "name=blog&hosts=blog.example.com&upstream=http%3A%2F%2F127.0.0.1%3A3100&exposure=cloudflare&connector=pi&force_https=on&hsts_subdomains=on",
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER, "{body}");
    let saved = fake.config();
    let blog = saved.sites.iter().find(|x| x.name == "blog").unwrap();
    assert!(!blog.force_https && !blog.hsts && !blog.hsts_subdomains, "saving turns them all off");
    let (_, _, body) = page(&s, &b, "/").await;
    assert!(!body.contains("Settings with no effect"), "and the warning goes");
}

#[tokio::test]
async fn double_submits_are_harmless() {
    let dir = tempfile::tempdir().unwrap();
    let fake = Fake::new(cfg(vec![site("app", "app.example.com")]));
    let s = writable(&fake, dir.path());
    let b = sign_in(&s);
    // A job that finished at once isn't started again by a second click.
    post(&s, &b, "/sites/app/cert", "staging=1").await;
    let (_, h, _) = post(&s, &b, "/sites/app/cert", "staging=1").await;
    assert_eq!(h[header::LOCATION], "/jobs/1");
    assert_eq!(fake.started().len(), 1);
    // Disable twice: still disabled, not flipped back.
    for _ in 0..2 {
        assert_eq!(post(&s, &b, "/sites/app/toggle", "enabled=0").await.0, StatusCode::SEE_OTHER);
        assert!(!fake.config().sites[0].enabled);
    }
    assert_eq!(post(&s, &b, "/sites/app/toggle", "").await.0, StatusCode::BAD_REQUEST, "the state must be given");
    // Adding the same connector twice is fine.
    for _ in 0..2 {
        let (status, h, _) = post(&s, &b, "/connectors", "name=pi").await;
        assert_eq!((status, h[header::LOCATION].to_str().unwrap()), (StatusCode::SEE_OTHER, "/connectors"));
    }
    assert_eq!(fake.config().connectors.len(), 1);
}

#[tokio::test]
async fn the_ui_never_changes_its_own_site_or_ui_section() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = public_cfg();
    c.sites.push(site("app", "app.example.com"));
    c.validate().unwrap();
    let fake = Fake::new(c);
    let s = writable(&fake, dir.path());
    let b = sign_in(&s);
    let before = (*fake.config()).clone();
    for path in ["/sites/ui/edit", "/sites/ui/remove"] {
        let (status, _, body) = page(&s, &b, path).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{path}");
        assert!(body.contains("publishes the web UI"), "{path}: {body}");
    }
    for (path, form) in [
        ("/sites/ui", "hosts=ui.example.com&upstream=http%3A%2F%2F127.0.0.1%3A9&exposure=cloudflare&connector=hub"),
        ("/sites/ui/toggle", "enabled=0"),
        ("/sites/ui/remove", ""),
    ] {
        let (status, _, body) = post(&s, &b, path, form).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{path}: {body}");
    }
    assert!(fake.started().is_empty());
    assert_eq!(fake.config().sites.len(), 2);
    assert_eq!(fake.config().ui, before.ui);

    // The dashboard shows a notice instead of its edit buttons.
    let (_, _, body) = page(&s, &b, "/").await;
    assert!(body.contains("This site publishes the web UI"), "{body}");
    assert!(!body.contains("/sites/ui/edit") && !body.contains("/sites/ui/toggle"), "{body}");
    assert!(body.contains("/sites/app/edit"), "other sites keep their buttons");

    // Any edit that would touch [ui] or the UI's site is refused.
    let mut cfg = (*fake.config()).clone();
    let edit = handlers::guarded(|c: &mut Config| {
        c.ui.loopback_ports.push(9000);
        Ok(())
    });
    assert!(edit(&mut cfg).unwrap_err().to_string().contains("[ui]"));
    let mut cfg = (*fake.config()).clone();
    let edit = handlers::guarded(|c: &mut Config| {
        c.sites[0].access = false;
        Ok(())
    });
    assert!(edit(&mut cfg).unwrap_err().to_string().contains("publishes it"));
    let mut cfg = (*fake.config()).clone();
    let edit = handlers::guarded(|c: &mut Config| {
        c.sites[1].upstream = "http://127.0.0.1:3101".into();
        Ok(())
    });
    edit(&mut cfg).unwrap();
}

/// A redirect site, as the config file has it.
fn redirect_site(name: &str, host: &str) -> Site {
    let s: Site = toml::from_str(&format!(
        r#"
        name = {name:?}
        hosts = [{host:?}]
        exposure = "cloudflare"
        [redirect]
        default = "https://blog.example.com/"
        [[redirect.rule]]
        path = "^/old/(.*)$"
        to = "https://blog.example.com/new/$1"
        [[redirect.rule]]
        path = "^/$"
        query = '(?:^|&)p=42(?:&|$)'
        to = "https://blog.example.com/post/archiving"
        status = 302
        note = "the short link"
        [[redirect.rule]]
        path = '^/tag/([a-z-]+)/?$'
        to = "https://blog.example.com/tag/$1"
        "#
    ))
    .unwrap();
    assert!(s.redirect.is_some() && s.upstream.is_empty());
    s
}

/// A config with a proxy site, `app`, and a redirect site, `old`.
fn redirect_cfg() -> Config {
    cfg(vec![site("app", "app.example.com"), redirect_site("old", "old.example.com")])
}

fn redirect_of(fake: &Fake, name: &str) -> crate::config::Redirect {
    fake.config().sites.iter().find(|x| x.name == name).and_then(|x| x.redirect.clone()).unwrap()
}

/// A redirect site's rule paths, as saved.
fn rule_paths(fake: &Fake, name: &str) -> Vec<String> {
    redirect_of(fake, name).rules.into_iter().map(|r| r.path).collect()
}

/// The fingerprint of the rules as saved now.
fn fp_now(fake: &Fake, name: &str) -> String {
    redirects::fingerprint(&redirect_of(fake, name))
}

/// The fingerprint a page's forms carry.
fn page_fp(body: &str) -> String {
    body.split("name=\"fp\" value=\"")
        .nth(1)
        .and_then(|x| x.split('"').next())
        .expect("a form with the fingerprint")
        .into()
}

/// Change the stored config as a hand edit of the file would.
fn hand_edit(fake: &Fake, f: impl FnOnce(&mut Config)) {
    let mut next = (*fake.config()).clone();
    f(&mut next);
    next.validate().unwrap();
    *fake.cfg.lock().unwrap() = Arc::new(next);
}

#[tokio::test]
async fn redirect_sites_get_a_rules_page_and_keep_their_other_actions() {
    let dir = tempfile::tempdir().unwrap();
    let fake = Fake::new(redirect_cfg());
    let s = writable(&fake, dir.path());
    let b = sign_in(&s);
    let before = toml::to_string(&*fake.config()).unwrap();

    // The card says where it redirects, links to the rules, and has both
    // Edit buttons.
    let (status, _, body) = page(&s, &b, "/").await;
    assert_eq!(status, StatusCode::OK);
    let card = body.split("id=\"site-old\"").nth(1).and_then(|c| c.split("</article>").next()).expect("old's card");
    assert!(card.contains("<dt>Redirects</dt>"), "{card}");
    assert!(card.contains("3 rules, otherwise https://blog.example.com/"), "{card}");
    assert!(!card.contains("<dt>Upstream</dt>"), "{card}");
    assert!(!card.contains("config file"), "no note sends you to the config file: {card}");
    assert!(card.contains("href=\"/sites/old/edit\"") && card.contains(">Edit rules<"), "{card}");
    assert_eq!(card.matches("href=\"/sites/old/redirects\"").count(), 2, "the summary and the button: {card}");
    assert!(card.contains("/sites/old/toggle") && card.contains("/sites/old/remove"), "{card}");
    let app = body.split("id=\"site-app\"").nth(1).and_then(|c| c.split("</article>").next()).unwrap();
    assert!(!app.contains("/redirects") && !app.contains("Edit rules"), "a proxy site has no rules: {app}");

    // It can still be disabled and enabled again, keeping its rules...
    let (status, _, body) = post(&s, &b, "/sites/old/toggle", "enabled=0").await;
    assert_eq!(status, StatusCode::SEE_OTHER, "{body}");
    let old = fake.config().sites.iter().find(|x| x.name == "old").cloned().unwrap();
    assert!(!old.enabled && old.redirect.as_ref().is_some_and(|r| r.rules.len() == 3), "{old:?}");
    assert_eq!(post(&s, &b, "/sites/old/toggle", "enabled=1").await.0, StatusCode::SEE_OTHER);
    assert_eq!(toml::to_string(&*fake.config()).unwrap(), before, "back as it was");

    // ...moved and removed.
    let (status, _, body) = page(&s, &b, "/sites/old/move").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.contains("<dt>Redirects</dt>") && !body.contains("<dt>Upstream</dt>"), "{body}");
    assert_eq!(post(&s, &b, "/sites/old/move", "").await.0, StatusCode::SEE_OTHER);
    assert_eq!(post(&s, &b, "/sites/old/remove", "").await.0, StatusCode::SEE_OTHER);
    assert_eq!(fake.started(), ["move-site old", "remove-site old"]);

    // The form can't make a site with no upstream, now that the config
    // allows one for redirect sites, nor a redirect site.
    for form in [
        "name=bare&hosts=bare.example.com&upstream=&exposure=cloudflare&connector=hub",
        "name=bare&hosts=bare.example.com&upstream=&exposure=cloudflare&connector=hub&kind=redirect",
    ] {
        let (status, _, body) = post(&s, &b, "/sites", form).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        assert!(body.contains("Not saved") && body.contains("name=\"upstream\""), "a proxy site's form: {body}");
    }
    assert!(fake.config().sites.iter().all(|x| x.name != "bare"));
}

#[tokio::test]
async fn the_rules_page_lists_every_rule() {
    let dir = tempfile::tempdir().unwrap();
    let fake = Fake::new(redirect_cfg());
    let s = writable(&fake, dir.path());
    let b = sign_in(&s);
    let (status, _, body) = page(&s, &b, "/sites/old/redirects").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.contains("<code>old.example.com</code>"), "the hosts: {body}");
    assert!(body.contains("<code class=\"wrap\">https://blog.example.com/</code>"), "the default: {body}");
    assert!(body.contains("301 Moved Permanently"), "the status: {body}");
    assert!(body.contains("Rules (3)"), "{body}");
    for want in [
        "^/old/(.*)$",
        "https://blog.example.com/new/$1",
        "(?:^|&amp;)p=42(?:&amp;|$)",
        "https://blog.example.com/post/archiving",
        "the short link",
        "^/tag/([a-z-]+)/?$",
    ] {
        assert!(body.contains(want), "{want}: {body}");
    }
    let row = |n: usize| body.split(&format!("id=\"rule-{n}\"")).nth(1).and_then(|r| r.split("</tr>").next()).unwrap();
    assert!(row(2).contains("<td><span title=\"302 Found\">302</span></td>"), "a rule's own status: {}", row(2));
    assert!(row(1).contains("class=\"muted\""), "the site's status, muted: {}", row(1));

    // Each row has its buttons; every change asks for a passkey and carries
    // the fingerprint.
    let fp = fp_now(&fake, "old");
    assert_eq!(page_fp(&body), fp);
    assert!(
        body.contains("href=\"/sites/old/redirects/1/edit\"")
            && body.contains("href=\"/sites/old/redirects/3/delete\"")
    );
    assert_eq!(body.matches("action=\"/sites/old/redirects/1/move\"").count(), 1, "rule 1 only moves down");
    assert_eq!(body.matches("action=\"/sites/old/redirects/2/move\"").count(), 2);
    assert_eq!(body.matches("action=\"/sites/old/redirects/3/move\"").count(), 1, "rule 3 only moves up");
    assert!(body.contains("action=\"/sites/old/redirects\" data-step-up=\"1\""), "the add form: {body}");
    assert!(body.contains("action=\"/sites/old/redirects/settings\" data-step-up=\"1\""), "the settings form");
    assert!(body.contains("<option value=\"3\">Before rule 3</option>"), "the position choice");
    assert!(body.contains("href=\"/sites/old/edit\""), "the site form");
    assert_eq!(body.matches(&format!("name=\"fp\" value=\"{fp}\"")).count(), 4 + 2, "four moves, add, settings");

    // Not for a proxy site, or a missing one.
    for path in ["/sites/app/redirects", "/sites/nope/redirects", "/sites/app/redirects/1/edit"] {
        let (status, _, body) = page(&s, &b, path).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{path}");
        assert!(body.contains("No such redirect site"), "{path}: {body}");
    }
    for path in ["/sites/old/redirects/0/edit", "/sites/old/redirects/4/edit", "/sites/old/redirects/x/delete"] {
        let (status, _, body) = page(&s, &b, path).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{path}");
        assert!(body.contains("No such rule"), "{path}: {body}");
    }

    // A hundred rules are all there, each with its anchor.
    let mut big = redirect_site("big", "big.example.com");
    let r = big.redirect.as_mut().unwrap();
    r.rules = (1..=100)
        .map(|i| crate::config::RedirectRule {
            path: format!(r"^/{i}/(\d+)/?$"),
            query: None,
            to: format!("https://blog.example.com/{i}/$1"),
            status: None,
            note: Some(format!("post {i}")),
        })
        .collect();
    let s = writable(&Fake::new(cfg(vec![big])), dir.path());
    let (status, _, body) = page(&s, &sign_in(&s), "/sites/big/redirects?test=%2F73%2F9").await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("Rules (100)") && body.contains("id=\"rule-100\"") && body.contains("post 100"));
    assert!(body.contains("Rule 73 matches") && body.contains("<tr id=\"rule-73\" class=\"hit\">"), "{body}");
}

#[tokio::test]
async fn the_rule_tester_names_the_rule_the_default_or_a_404() {
    let dir = tempfile::tempdir().unwrap();
    let mut nodef = redirect_site("nodef", "nodef.example.com");
    nodef.redirect.as_mut().unwrap().default = None;
    let mut c = redirect_cfg();
    c.sites.push(nodef);
    c.validate().unwrap();
    let fake = Fake::new(c);
    let s = writable(&fake, dir.path());
    let b = sign_in(&s);
    let test = |path: &'static str, url: &str| {
        let (s, b) = (s.clone(), b.clone());
        let q = forms::urlencode(url);
        async move { page(&s, &b, &format!("{path}?test={q}")).await }
    };

    // A full URL: the first rule, with its capture.
    let (status, _, body) = test("/sites/old/redirects", "https://old.example.com/old/hello?utm=x#top").await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("Rule 1 matches") && body.contains("href=\"#rule-1\""), "{body}");
    assert!(
        body.contains("301 Moved Permanently to <code class=\"wrap\">https://blog.example.com/new/hello</code>"),
        "{body}"
    );
    assert!(body.contains("<tr id=\"rule-1\" class=\"hit\">"), "the row is highlighted: {body}");
    assert_eq!(body.matches("class=\"hit\"").count(), 1);
    assert!(body.contains("value=\"https://old.example.com/old/hello?utm=x#top\""), "the input is kept");
    assert!(
        body.contains("<code class=\"wrap\">/old/hello</code> with the query <code class=\"wrap\">utm=x</code>"),
        "{body}"
    );
    assert!(!body.contains("so the proxy wouldn"), "one of the site's hosts");

    // A path with a query: the rule that matches the query too.
    let (_, _, body) = test("/sites/old/redirects", "/?utm=x&p=42").await;
    assert!(body.contains("Rule 2 matches") && body.contains("302 Found to"), "{body}");
    assert!(body.contains("<tr id=\"rule-2\" class=\"hit\">"), "{body}");

    // Nothing matches: the default, and no row is highlighted.
    let (_, _, body) = test("/sites/old/redirects", "/?p=43").await;
    assert!(body.contains("No rule matched: the default"), "{body}");
    assert!(body.contains("301 Moved Permanently to <code class=\"wrap\">https://blog.example.com/</code>"), "{body}");
    assert!(!body.contains("class=\"hit\""), "{body}");

    // Without a default, a 404.
    let (_, _, body) = test("/sites/nodef/redirects", "/nothing/here").await;
    assert!(body.contains("no default: 404"), "{body}");
    assert!(!body.contains("class=\"hit\""), "{body}");

    // Another site's URL is still tested, with a word of warning.
    let (_, _, body) = test("/sites/old/redirects", "https://elsewhere.example.net/tag/rust/").await;
    assert!(body.contains("Rule 3 matches") && body.contains("so the proxy wouldn"), "{body}");

    // No test, no result.
    let (_, _, body) = page(&s, &b, "/sites/old/redirects?test=").await;
    assert!(!body.contains("class=\"callout ok\"") && !body.contains("No rule matched"), "{body}");
}

#[tokio::test]
async fn rules_are_added_edited_moved_and_deleted() {
    let dir = tempfile::tempdir().unwrap();
    let fake = Fake::new(redirect_cfg());
    let s = writable(&fake, dir.path());
    let b = sign_in(&s);
    let fp = |fake: &Fake| fp_now(fake, "old");
    let (_, _, body) = page(&s, &b, "/sites/old/redirects").await;

    // Add at the end, with the fingerprint from the page.
    let (status, h, body) = post(
        &s,
        &b,
        "/sites/old/redirects",
        &format!(
            "fp={}&path=%5E%2Fnew%24&query=&to=https%3A%2F%2Fblog.example.com%2Ffresh&status=&note=added+here&before=",
            page_fp(&body)
        ),
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER, "{body}");
    assert_eq!(h[header::LOCATION], "/sites/old/redirects#rule-4");
    assert_eq!(rule_paths(&fake, "old"), ["^/old/(.*)$", "^/$", "^/tag/([a-z-]+)/?$", "^/new$"]);
    let added = &redirect_of(&fake, "old").rules[3];
    assert_eq!(
        (added.to.as_str(), added.status, added.note.as_deref()),
        ("https://blog.example.com/fresh", None, Some("added here"))
    );
    assert_eq!(added.query, None, "a blank query is none");

    // Add before rule 1.
    let (status, h, body) = post(
        &s,
        &b,
        "/sites/old/redirects",
        &format!("fp={}&path=%5E%2Ffirst%24&to=https%3A%2F%2Fblog.example.com%2F1&status=308&before=1", fp(&fake)),
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER, "{body}");
    assert_eq!(h[header::LOCATION], "/sites/old/redirects#rule-1");
    assert_eq!(rule_paths(&fake, "old"), ["^/first$", "^/old/(.*)$", "^/$", "^/tag/([a-z-]+)/?$", "^/new$"]);
    assert_eq!(redirect_of(&fake, "old").rules[0].status, Some(308));

    // Edit rule 3: its form shows it as it is, and saving replaces it.
    let (status, _, body) = page(&s, &b, "/sites/old/redirects/3/edit").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.contains("action=\"/sites/old/redirects/3\"") && body.contains("value=\"the short link\""), "{body}");
    assert!(body.contains("<option value=\"302\" selected>302 Found</option>"), "{body}");
    assert!(!body.contains("name=\"before\""), "no position when editing");
    let (status, h, body) = post(
        &s,
        &b,
        "/sites/old/redirects/3",
        &format!("fp={}&path=%5E%2F%24&query=%28%3F%3A%5E%7C%26%29p%3D7&to=https%3A%2F%2Fblog.example.com%2Fseven&status=&note=", page_fp(&body)),
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER, "{body}");
    assert_eq!(h[header::LOCATION], "/sites/old/redirects#rule-3");
    let edited = &redirect_of(&fake, "old").rules[2];
    assert_eq!(edited.query.as_deref(), Some("(?:^|&)p=7"));
    assert_eq!(
        (edited.to.as_str(), edited.status, edited.note.as_deref()),
        ("https://blog.example.com/seven", None, None)
    );

    // Move rule 3 up, then rule 1 down.
    let (status, h, _) = post(&s, &b, "/sites/old/redirects/3/move", &format!("fp={}&dir=up", fp(&fake))).await;
    assert_eq!((status, h[header::LOCATION].to_str().unwrap()), (StatusCode::SEE_OTHER, "/sites/old/redirects#rule-2"));
    assert_eq!(rule_paths(&fake, "old"), ["^/first$", "^/$", "^/old/(.*)$", "^/tag/([a-z-]+)/?$", "^/new$"]);
    let (status, h, _) = post(&s, &b, "/sites/old/redirects/1/move", &format!("fp={}&dir=down", fp(&fake))).await;
    assert_eq!((status, h[header::LOCATION].to_str().unwrap()), (StatusCode::SEE_OTHER, "/sites/old/redirects#rule-2"));
    assert_eq!(rule_paths(&fake, "old"), ["^/$", "^/first$", "^/old/(.*)$", "^/tag/([a-z-]+)/?$", "^/new$"]);
    // Not past either end.
    let (status, _, body) = post(&s, &b, "/sites/old/redirects/1/move", &format!("fp={}&dir=up", fp(&fake))).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert!(body.contains("already first"), "{body}");

    // Delete rule 5, after a confirmation page that shows it.
    let (status, _, body) = page(&s, &b, "/sites/old/redirects/5/delete").await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("Delete rule 5 of old?") && body.contains("https://blog.example.com/fresh"), "{body}");
    assert!(body.contains("action=\"/sites/old/redirects/5/delete\" class=\"inline\" data-step-up=\"1\""), "{body}");
    let (status, h, body) = post(&s, &b, "/sites/old/redirects/5/delete", &format!("fp={}", page_fp(&body))).await;
    assert_eq!(status, StatusCode::SEE_OTHER, "{body}");
    assert_eq!(h[header::LOCATION], "/sites/old/redirects");
    assert_eq!(rule_paths(&fake, "old"), ["^/$", "^/first$", "^/old/(.*)$", "^/tag/([a-z-]+)/?$"]);

    // Settings: no default (404), and another status.
    let (status, _, body) =
        post(&s, &b, "/sites/old/redirects/settings", &format!("fp={}&default=&status=308", fp(&fake))).await;
    assert_eq!(status, StatusCode::SEE_OTHER, "{body}");
    let r = redirect_of(&fake, "old");
    assert_eq!((r.default, r.status, r.rules.len()), (None, 308, 4));
    let (status, _, body) = post(
        &s,
        &b,
        "/sites/old/redirects/settings",
        &format!("fp={}&default=https%3A%2F%2Fblog.example.com%2Fhome&status=301", fp(&fake)),
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER, "{body}");
    assert_eq!(redirect_of(&fake, "old").default.as_deref(), Some("https://blog.example.com/home"));

    // Each change is in the audit log, and the rest of the site is as it was.
    let log = audit_lines(dir.path());
    let entries: Vec<serde_json::Value> = log.lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    let done: Vec<(&str, &str, &str)> = entries
        .iter()
        .map(|e| (e["action"].as_str().unwrap(), e["target"].as_str().unwrap(), e["outcome"].as_str().unwrap()))
        .collect();
    assert_eq!(
        done,
        [
            ("redirect.add", "old at the end", "ok"),
            ("redirect.add", "old before rule 1", "ok"),
            ("redirect.update", "old rule 3", "ok"),
            ("redirect.move-up", "old rule 3", "ok"),
            ("redirect.move-down", "old rule 1", "ok"),
            ("redirect.delete", "old rule 5", "ok"),
            ("redirect.settings", "old", "ok"),
            ("redirect.settings", "old", "ok"),
        ],
        "{log}"
    );
    assert!(entries.iter().all(|e| e["passkey"] == "test"));
    let old = fake.config().sites.iter().find(|x| x.name == "old").cloned().unwrap();
    assert_eq!((old.hosts, old.upstream, old.enabled), (vec!["old.example.com".to_owned()], String::new(), true));
}

#[tokio::test]
async fn a_bad_rule_is_shown_again_with_its_error_and_not_saved() {
    let dir = tempfile::tempdir().unwrap();
    let fake = Fake::new(redirect_cfg());
    let s = writable(&fake, dir.path());
    let b = sign_in(&s);
    let before = toml::to_string(&*fake.config()).unwrap();
    let fp = fp_now(&fake, "old");

    // An invalid regex, from the add form: the config's own message, with
    // what was typed.
    let (status, _, body) = post(
        &s,
        &b,
        "/sites/old/redirects",
        &format!(
            "fp={fp}&path=%5E%2F%28unclosed%24&to=https%3A%2F%2Fblog.example.com%2F&status=&note=keep+me&before=2"
        ),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert!(
        body.contains("Not saved") && body.contains("redirect rule 2") && body.contains("unclosed group"),
        "{body}"
    );
    assert!(body.contains("value=\"^/(unclosed$\"") && body.contains("value=\"keep me\""), "the input is kept: {body}");
    assert!(body.contains("<option value=\"2\" selected>Before rule 2</option>"), "and the position: {body}");
    assert!(body.contains(&format!("name=\"fp\" value=\"{fp}\"")), "with the fingerprint it was posted with");

    // A target using a group the pattern lacks, from the edit form.
    let (status, _, body) = post(
        &s,
        &b,
        "/sites/old/redirects/1",
        &format!("fp={fp}&path=%5E%2Fold%2F%28.*%29%24&to=https%3A%2F%2Fblog.example.com%2Fnew%2F%241&status=200"),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert!(body.contains("Edit rule 1 of old") && body.contains("action=\"/sites/old/redirects/1\""), "{body}");
    assert!(body.contains("must be one of 301"), "{body}");
    let (status, _, body) = post(
        &s,
        &b,
        "/sites/old/redirects/1",
        &format!("fp={fp}&path=%5E%2Fold%2F%28.*%29%24&to=https%3A%2F%2Fblog.example.com%2F%242"),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert!(body.contains("which the path pattern"), "{body}");
    assert!(body.contains("value=\"https://blog.example.com/$2\""), "{body}");

    // A form missing what a rule needs.
    let (status, _, body) = post(&s, &b, "/sites/old/redirects", &format!("fp={fp}&path=&to=")).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert!(body.contains("needs a path pattern"), "{body}");

    // Bad settings.
    let (status, _, body) = post(
        &s,
        &b,
        "/sites/old/redirects/settings",
        &format!("fp={fp}&default=ftp%3A%2F%2Fexample.com%2F&status=301"),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert!(body.contains("must start with https://") && body.contains("value=\"ftp://example.com/\""), "{body}");

    assert_eq!(toml::to_string(&*fake.config()).unwrap(), before, "nothing changed");

    // Deleting the last rule of a site with no default leaves it nothing to do.
    hand_edit(&fake, |c| {
        let r = c.sites.iter_mut().find(|x| x.name == "old").unwrap().redirect.as_mut().unwrap();
        r.default = None;
        r.rules.truncate(1);
    });
    let before = toml::to_string(&*fake.config()).unwrap();
    let (status, _, body) =
        post(&s, &b, "/sites/old/redirects/1/delete", &format!("fp={}", fp_now(&fake, "old"))).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert!(body.contains("Delete rule 1 of old?") && body.contains("needs rules, a default, or both"), "{body}");
    assert_eq!(toml::to_string(&*fake.config()).unwrap(), before, "nothing changed");
    assert!(!audit_lines(dir.path()).contains("redirect."), "nothing was tried");
}

#[tokio::test]
async fn a_change_from_a_stale_rules_page_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let fake = Fake::new(redirect_cfg());
    let s = writable(&fake, dir.path());
    let b = sign_in(&s);
    let (_, _, body) = page(&s, &b, "/sites/old/redirects").await;
    let old_fp = page_fp(&body);

    // Another tab moves rule 2 up...
    let (status, _, _) = post(&s, &b, "/sites/old/redirects/2/move", &format!("fp={old_fp}&dir=up")).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let after = toml::to_string(&*fake.config()).unwrap();

    // ...so this page's rule numbers are wrong now, and every change from it
    // is refused.
    for (path, form) in [
        ("/sites/old/redirects/1/delete", String::new()),
        ("/sites/old/redirects/1/move", "dir=down".to_owned()),
        ("/sites/old/redirects/1", "path=%5E%2Fx%24&to=https%3A%2F%2Fblog.example.com%2F".to_owned()),
        ("/sites/old/redirects", "path=%5E%2Fx%24&to=https%3A%2F%2Fblog.example.com%2F&before=1".to_owned()),
        ("/sites/old/redirects/settings", "default=&status=302".to_owned()),
    ] {
        let (status, _, body) = post(&s, &b, path, &format!("fp={old_fp}&{form}")).await;
        assert_eq!(status, StatusCode::CONFLICT, "{path}: {body}");
        assert!(body.contains("rules changed since you opened this page"), "{path}: {body}");
        assert!(body.contains("href=\"/sites/old/redirects\""), "a link to open them again: {body}");
    }
    // No fingerprint at all is refused the same way.
    assert_eq!(post(&s, &b, "/sites/old/redirects/1/delete", "").await.0, StatusCode::CONFLICT);
    assert_eq!(toml::to_string(&*fake.config()).unwrap(), after, "nothing changed");

    // A hand edit of the file counts too.
    let fp = fp_now(&fake, "old");
    hand_edit(&fake, |c| {
        let r = c.sites.iter_mut().find(|x| x.name == "old").unwrap().redirect.as_mut().unwrap();
        r.rules[0].note = Some("edited by hand".into());
    });
    let (status, _, _) = post(&s, &b, "/sites/old/redirects/1/delete", &format!("fp={fp}")).await;
    assert_eq!(status, StatusCode::CONFLICT);

    // And it's checked against the config the edit is applied to, not just
    // the one the request started with: here the file changes while the
    // change waits to be saved.
    let fp = fp_now(&fake, "old");
    *fake.edit_delay.lock().unwrap() = Duration::from_millis(150);
    let (s1, b1, f1) = (s.clone(), b.clone(), fp.clone());
    let pending =
        tokio::spawn(async move { post(&s1, &b1, "/sites/old/redirects/1/delete", &format!("fp={f1}")).await });
    tokio::time::sleep(Duration::from_millis(50)).await;
    hand_edit(&fake, |c| {
        let r = c.sites.iter_mut().find(|x| x.name == "old").unwrap().redirect.as_mut().unwrap();
        r.rules.swap(0, 1);
    });
    let edited = toml::to_string(&*fake.config()).unwrap();
    let (status, _, body) = pending.await.unwrap();
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert!(body.contains("rules changed since you opened this page"), "{body}");
    assert_eq!(toml::to_string(&*fake.config()).unwrap(), edited, "the hand edit stands, nothing deleted");
    assert!(audit_lines(dir.path()).contains("refused: The rules changed"), "the refusal is audited");
}

#[tokio::test]
async fn the_read_only_rules_page_has_no_forms_and_changes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let s = state_in(redirect_cfg(), dir.path());
    let b = sign_in(&s);
    let (status, _, body) = page(&s, &b, "/sites/old/redirects?test=%2Fold%2Fx").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.contains("^/old/(.*)$") && body.contains("the short link"), "the rules are listed: {body}");
    assert!(body.contains("Rule 1 matches") && body.contains("class=\"hit\""), "the tester works: {body}");
    assert!(body.contains("method=\"get\" action=\"/sites/old/redirects\""), "its form is a GET");
    for absent in
        ["name=\"fp\"", "data-step-up", "/sites/old/redirects/1/", "Add a rule", "/sites/old/edit", "Edit site"]
    {
        assert!(!body.contains(absent), "{absent}: {body}");
    }
    let (_, _, body) = page(&s, &b, "/").await;
    assert!(body.contains("href=\"/sites/old/redirects\""), "the card still links to the rules: {body}");
    assert!(!body.contains("Edit rules"), "{body}");

    for path in ["/sites/old/redirects/1/edit", "/sites/old/redirects/1/delete"] {
        let (status, _, body) = page(&s, &b, path).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{path}");
        assert!(body.contains("Read-only"), "{path}: {body}");
    }
    let fp = redirects::fingerprint(s.config().sites[1].redirect.as_ref().unwrap());
    for path in [
        "/sites/old/redirects",
        "/sites/old/redirects/1",
        "/sites/old/redirects/1/move",
        "/sites/old/redirects/1/delete",
        "/sites/old/redirects/settings",
    ] {
        let form = format!("fp={fp}&dir=up&path=%5E%2Fx%24&to=https%3A%2F%2Fblog.example.com%2F&status=301");
        let (status, _, body) = post(&s, &b, path, &form).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{path}");
        assert!(body.contains("Read-only"), "{path}: {body}");
    }
    assert!(audit_lines(dir.path()).is_empty());
}

#[tokio::test]
async fn rule_changes_need_a_recent_passkey_confirmation() {
    let dir = tempfile::tempdir().unwrap();
    let fake = Fake::new(redirect_cfg());
    let s = writable(&fake, dir.path());
    let b = sign_in(&s);
    s.auth().age_session(&b.id, Duration::from_secs(6 * 60));
    let before = toml::to_string(&*fake.config()).unwrap();
    let fp = fp_now(&fake, "old");
    let rule = "path=%5E%2Fx%24&to=https%3A%2F%2Fblog.example.com%2F";
    for (path, form) in [
        ("/sites/old/redirects", rule.to_owned()),
        ("/sites/old/redirects/1", rule.to_owned()),
        ("/sites/old/redirects/2/move", "dir=up".to_owned()),
        ("/sites/old/redirects/1/delete", String::new()),
        ("/sites/old/redirects/settings", "default=&status=302".to_owned()),
        ("/sites/old", "kind=redirect&hosts=old.example.com&exposure=lan".to_owned()),
    ] {
        let (status, _, body) = post(&s, &b, path, &format!("fp={fp}&{form}")).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{path}");
        assert!(body.contains("Confirm with your passkey"), "{path}: {body}");
    }
    assert_eq!(toml::to_string(&*fake.config()).unwrap(), before, "nothing changed");

    // The pages still show, and their forms ask for the passkey.
    let (status, _, body) = page(&s, &b, "/sites/old/redirects/1/edit").await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("data-step-up=\"1\""), "{body}");

    // A fresh confirmation lets the same change through.
    let fresh = sign_in(&s);
    let (status, _, body) = post(&s, &fresh, "/sites/old/redirects/2/move", &format!("fp={fp}&dir=up")).await;
    assert_eq!(status, StatusCode::SEE_OTHER, "{body}");
    assert_eq!(rule_paths(&fake, "old")[0], "^/$");
}

#[tokio::test]
async fn the_site_form_edits_a_redirect_site_and_keeps_its_rules() {
    let dir = tempfile::tempdir().unwrap();
    let fake = Fake::new(redirect_cfg());
    let s = writable(&fake, dir.path());
    let b = sign_in(&s);
    let rules = fp_now(&fake, "old");

    let (status, _, body) = page(&s, &b, "/sites/old/edit").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.contains("name=\"kind\" value=\"redirect\""), "{body}");
    assert!(body.contains("href=\"/sites/old/redirects\""), "a link to the rules: {body}");
    for absent in ["name=\"upstream\"", "name=\"connector\"", "name=\"websockets\"", "name=\"tls_custom\""] {
        assert!(!body.contains(absent), "{absent}: {body}");
    }
    assert!(body.contains("name=\"hsts\"") && body.contains("name=\"hosts\""), "{body}");
    let (_, _, app) = page(&s, &b, "/sites/app/edit").await;
    assert!(app.contains("name=\"kind\" value=\"proxy\"") && app.contains("name=\"upstream\""), "{app}");

    // Saving it changes what the form shows and keeps the rules; proxy
    // fields slipped into the post are ignored.
    let (status, h, body) = post(
        &s,
        &b,
        "/sites/old",
        "kind=redirect&hosts=old.example.com%0D%0Awww.old.example.com&exposure=cloudflare&force_https=on&hsts=on&notes=kept&upstream=http%3A%2F%2F127.0.0.1%3A1&connector=pi&websockets=on&tls_custom=on",
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER, "{body}");
    assert_eq!(h[header::LOCATION], "/#site-old");
    let old = fake.config().sites.iter().find(|x| x.name == "old").cloned().unwrap();
    assert_eq!(old.hosts, ["old.example.com", "www.old.example.com"]);
    assert!(old.hsts && old.force_https && !old.websockets && old.upstream_tls.is_none(), "{old:?}");
    assert_eq!(
        (old.upstream.as_str(), old.connector.as_str(), old.notes.clone()),
        ("", "hub", vec!["kept".to_owned()])
    );
    assert_eq!(redirects::fingerprint(old.redirect.as_ref().unwrap()), rules, "the rules are untouched");
    assert!(audit_lines(dir.path()).contains("site.update"));

    // The rules kept are those in the config the edit is applied to, not
    // those when the form was opened.
    *fake.edit_delay.lock().unwrap() = Duration::from_millis(150);
    let (s1, b1) = (s.clone(), b.clone());
    let pending = tokio::spawn(async move {
        post(&s1, &b1, "/sites/old", "kind=redirect&hosts=old.example.com&exposure=lan&force_https=on").await
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    hand_edit(&fake, |c| {
        let r = c.sites.iter_mut().find(|x| x.name == "old").unwrap().redirect.as_mut().unwrap();
        r.rules.truncate(1);
    });
    assert_eq!(pending.await.unwrap().0, StatusCode::SEE_OTHER);
    let old = fake.config().sites.iter().find(|x| x.name == "old").cloned().unwrap();
    assert_eq!((old.exposure, old.redirect.unwrap().rules.len()), (Exposure::Lan, 1));
}

#[tokio::test]
async fn a_site_form_for_the_wrong_kind_of_site_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let fake = Fake::new(redirect_cfg());
    let s = writable(&fake, dir.path());
    let b = sign_in(&s);
    let before = toml::to_string(&*fake.config()).unwrap();

    // A redirect site's form posted for a proxy site, and a proxy site's
    // form (or one from before forms said) for a redirect site.
    for (path, form, why) in [
        ("/sites/app", "kind=redirect&hosts=app.example.com&exposure=cloudflare", "no longer a redirect site"),
        (
            "/sites/old",
            "kind=proxy&hosts=old.example.com&upstream=http%3A%2F%2F127.0.0.1%3A3100&exposure=cloudflare&connector=hub",
            "has become a redirect site",
        ),
        (
            "/sites/old",
            "hosts=old.example.com&upstream=http%3A%2F%2F127.0.0.1%3A3100&exposure=cloudflare&connector=hub",
            "has become a redirect site",
        ),
    ] {
        let (status, _, body) = post(&s, &b, path, form).await;
        assert_eq!(status, StatusCode::CONFLICT, "{path} {form}: {body}");
        assert!(body.contains(why) && body.contains(&format!("href=\"{path}/edit\"")), "{body}");
    }
    assert_eq!(toml::to_string(&*fake.config()).unwrap(), before, "nothing changed");

    // The same when the file changes while the save waits: the check is
    // made on the config the edit is applied to.
    *fake.edit_delay.lock().unwrap() = Duration::from_millis(150);
    let (s1, b1) = (s.clone(), b.clone());
    let pending = tokio::spawn(async move {
        post(
            &s1,
            &b1,
            "/sites/app",
            "kind=proxy&hosts=app.example.com&upstream=http%3A%2F%2F127.0.0.1%3A3101&exposure=cloudflare&connector=hub",
        )
        .await
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    let made = redirect_site("app", "app.example.com");
    hand_edit(&fake, |c| *c.sites.iter_mut().find(|x| x.name == "app").unwrap() = made);
    let edited = toml::to_string(&*fake.config()).unwrap();
    let (status, _, body) = pending.await.unwrap();
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert!(body.contains("has become a redirect site"), "{body}");
    assert_eq!(toml::to_string(&*fake.config()).unwrap(), edited, "its rules stay");
}

#[tokio::test]
async fn rollback_restore_takes_only_a_file_name() {
    let dir = tempfile::tempdir().unwrap();
    let fake = Fake::new(cfg(vec![]));
    let s = writable(&fake, dir.path());
    let b = sign_in(&s);
    std::fs::write(dir.path().join("outside.json"), b"{}").unwrap();
    for file in ["../outside.json", "/etc/passwd", "..%2Foutside.json", ".hidden.json", ""] {
        let (status, _, _) = post(&s, &b, "/rollback/restore", &format!("file={file}")).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{file}");
    }
    assert!(fake.started().is_empty());
}

#[tokio::test]
async fn changes_are_audited() {
    let dir = tempfile::tempdir().unwrap();
    let fake = Fake::new(cfg(vec![site("app", "app.example.com")]));
    let s = writable(&fake, dir.path());
    let b = sign_in(&s);
    post(&s, &b, "/sites/app/toggle", "enabled=0").await;
    post(&s, &b, "/sites/app/move", "").await;
    let (status, h, body) = post(&s, &b, "/connectors", "name=pi&description=Shelf").await;
    assert_eq!(status, StatusCode::SEE_OTHER, "{body}");
    assert_eq!(h[header::LOCATION], "/connectors");
    let (status, h, tar) = post(&s, &b, "/connectors/pi/bundle", "").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(h[header::CONTENT_TYPE], "application/x-tar");
    assert_eq!(h[header::CONTENT_DISPOSITION], "attachment; filename=\"ttp-connector-pi.tar\"");
    assert_eq!(h[header::CACHE_CONTROL], "no-store");
    assert!(tar.contains("ttp-connector-pi/.env"));

    let log = audit_lines(dir.path());
    let entries: Vec<serde_json::Value> = log.lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    let actions: Vec<&str> = entries.iter().map(|e| e["action"].as_str().unwrap()).collect();
    assert_eq!(actions, ["site.disable", "job: move-site", "connector.add", "connector.bundle"], "{log}");
    assert!(entries.iter().all(|e| e["passkey"] == "test" && e["time"].as_u64().unwrap() > 0));
    assert_eq!(entries[1]["job"], "1");
    assert_eq!(entries[1]["target"], "app");
    assert_eq!(entries[3]["outcome"], "downloaded");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(dir.path().join("audit.jsonl")).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    // The Activity page shows them.
    let (_, _, body) = page(&s, &b, "/activity").await;
    assert!(body.contains("connector.bundle") && body.contains("site.disable"), "{body}");
}

#[tokio::test]
async fn bad_site_forms_are_shown_again_without_saving() {
    let dir = tempfile::tempdir().unwrap();
    let fake = Fake::new(cfg(vec![site("app", "app.example.com")]));
    let s = writable(&fake, dir.path());
    let b = sign_in(&s);
    let (status, _, body) = post(
        &s,
        &b,
        "/sites",
        "name=wiki&hosts=not_a_host%0D%0Awiki.example.com&upstream=http%3A%2F%2F127.0.0.1%3A3000&exposure=cloudflare&connector=hub&notes=kept",
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(body.contains("Not saved") && body.contains("not_a_host"), "{body}");
    assert!(body.contains("value=\"wiki\"") && body.contains("kept"), "the posted values are kept: {body}");
    assert_eq!(fake.config().sites.len(), 1);

    // A duplicate hostname is caught by the config's own validation.
    let (status, _, body) = post(
        &s,
        &b,
        "/sites",
        "name=wiki&hosts=app.example.com&upstream=http%3A%2F%2F127.0.0.1%3A3000&exposure=cloudflare&connector=hub",
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(fake.config().sites.len(), 1);
    assert!(!audit_lines(dir.path()).contains("site.add"));

    // A good one is saved, and editing keeps the name.
    let (status, h, _) = post(
        &s,
        &b,
        "/sites",
        "name=wiki&hosts=Wiki.Example.com&upstream=http%3A%2F%2F127.0.0.1%3A3000&exposure=cloudflare&connector=hub&force_https=on",
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(h[header::LOCATION], "/#site-wiki");
    assert_eq!(fake.config().sites[1].hosts, ["wiki.example.com"]);
    let (status, _, _) = post(
        &s,
        &b,
        "/sites/wiki",
        "name=renamed&hosts=wiki.example.com&upstream=http%3A%2F%2F127.0.0.1%3A4000&exposure=lan&connector=hub",
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let w = &fake.config().sites[1];
    assert_eq!((w.name.as_str(), w.upstream.as_str(), w.exposure), ("wiki", "http://127.0.0.1:4000", Exposure::Lan));
    assert!(audit_lines(dir.path()).contains("site.update"));
}

#[tokio::test]
async fn read_only_mode_changes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let s = state_in(cfg(vec![site("app", "app.example.com")]), dir.path());
    let b = sign_in(&s);
    for path in ["/sites/app/toggle", "/sites/app/move", "/sites", "/connectors"] {
        let (status, _, body) = post(&s, &b, path, "name=x").await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{path}");
        assert!(body.contains("Read-only"), "{path}");
    }
    let (status, _, _) = page(&s, &b, "/sites/new").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn job_pages_and_events() {
    let dir = tempfile::tempdir().unwrap();
    let fake = Fake::new(cfg(vec![site("app", "app.example.com")]));
    let s = writable(&fake, dir.path());
    let b = sign_in(&s);
    post(&s, &b, "/sites/app/verify", "").await;
    let (status, _, body) = page(&s, &b, "/jobs/1").await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("first line") && body.contains("&lt;b&gt;not markup") && body.contains("all good"), "{body}");
    let (status, _, body) = page(&s, &b, "/jobs").await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("/jobs/1"));
    assert_eq!(page(&s, &b, "/jobs/2").await.0, StatusCode::NOT_FOUND);

    let (status, h, body) = page(&s, &b, "/jobs/1/events").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(h[header::CONTENT_TYPE], "text/event-stream");
    assert!(body.contains("event: line\ndata: first line\n"), "{body}");
    assert!(body.contains("event: done\ndata: {\"ok\":true,\"summary\":\"all good\"}"), "{body}");
}

// ------------------------------------------------------------ loopback origins

#[tokio::test]
async fn loopback_answers_only_on_its_own_ports() {
    let dir = tempfile::tempdir().unwrap();
    let s = state_in(cfg(vec![]), dir.path());
    for host in ["localhost:9999", "127.0.0.1:9999", "[::1]:7080", "localhost", "192.0.2.20:7080"] {
        let req = Request::get("/login").header("host", host).body(Body::empty()).unwrap();
        assert_eq!(send(router(s.clone()), req).await.0, StatusCode::FORBIDDEN, "{host}");
    }

    // An SSH forward on another local port, once listed.
    let mut c = cfg(vec![]);
    c.ui.loopback_ports = vec![9999];
    let s = state_in(c, dir.path());
    let req = Request::get("/login").header("host", "localhost:9999").body(Body::empty()).unwrap();
    assert_eq!(send(router(s.clone()), req).await.0, StatusCode::OK);

    // Sessions and cookies are per origin: the cookie name carries the port.
    let session = s.auth().create_session("http://localhost:9999", "laptop", None);
    assert_eq!(loopback_cookie(9999), "ttp_session_9999");
    let get9999 = |cookie: String| {
        Request::get("/").header("host", "localhost:9999").header("cookie", cookie).body(Body::empty()).unwrap()
    };
    assert_eq!(send(router(s.clone()), get9999(format!("ttp_session_9999={}", session.id))).await.0, StatusCode::OK);
    assert_eq!(
        send(router(s.clone()), get9999(format!("ttp_session_7080={}", session.id))).await.0,
        StatusCode::SEE_OTHER,
        "another port's cookie name"
    );
    let req = Request::get("/")
        .header("host", "localhost:7080")
        .header("cookie", format!("ttp_session_7080={}", session.id))
        .body(Body::empty())
        .unwrap();
    assert_eq!(send(router(s.clone()), req).await.0, StatusCode::SEE_OTHER, "the session is bound to :9999");
    let req = get9999(format!("ttp_session_9999={}", session.id));
    assert_eq!(send(router(s.clone()), req).await.0, StatusCode::SEE_OTHER, "and that misuse ended it");

    // A post from the other local port's origin is refused.
    let session = s.auth().create_session("http://localhost:9999", "laptop", None);
    let req = Request::post("/logout")
        .header("host", "localhost:9999")
        .header("origin", "http://localhost:7080")
        .header("cookie", format!("ttp_session_9999={}", session.id))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(Body::from(format!("_csrf={}", session.csrf)))
        .unwrap();
    assert_eq!(send(router(s.clone()), req).await.0, StatusCode::FORBIDDEN);

    // Signing in sets the port-specific cookie; passkeys expect that origin.
    let req = Request::post("/auth/login/start")
        .header("host", "localhost:9999")
        .header("origin", "http://localhost:9999")
        .header("content-type", "application/json")
        .body(Body::from("{}"))
        .unwrap();
    let (status, _, body) = send(router(s.clone()), req).await;
    assert_eq!(status, StatusCode::CONFLICT, "no passkey yet: {body}");
    let (status, h, _) = post_as(&s, "localhost:9999", &session, "/logout").await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert!(h[header::SET_COOKIE].to_str().unwrap().starts_with("ttp_session_9999=;"));
}

async fn post_as(s: &AppState, host: &str, session: &auth::Session, path: &str) -> (StatusCode, HeaderMap, String) {
    let req = Request::post(path)
        .header("host", host)
        .header("origin", format!("http://{host}"))
        .header("cookie", format!("ttp_session_{}={}", host.rsplit_once(':').unwrap().1, session.id))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(Body::from(format!("_csrf={}", session.csrf)))
        .unwrap();
    send(router(s.clone()), req).await
}

#[tokio::test]
async fn sign_in_redirects_stay_on_the_ui() {
    let dir = tempfile::tempdir().unwrap();
    let s = state_in(cfg(vec![]), dir.path());
    let b = sign_in(&s);
    for (query, want) in [
        ("next=/%09/evil.example", "/"),
        ("next=/%5Cevil.example", "/"),
        ("next=%2F%2Fevil.example", "/"),
        ("next=/%0A/evil.example", "/"),
        ("next=/cloudflare%3Frefresh%3D1", "/cloudflare?refresh=1"),
    ] {
        let (status, h, _) = page(&s, &b, &format!("/login?{query}")).await;
        assert_eq!(status, StatusCode::SEE_OTHER, "{query}");
        assert_eq!(h[header::LOCATION], want, "{query}");
    }
    // The sign-in page carries only a safe target to its script.
    let req =
        Request::get("/login?next=/%09/evil.example").header("host", "localhost:7080").body(Body::empty()).unwrap();
    let (_, _, body) = send(router(s), req).await;
    assert!(!body.contains("evil.example"), "{body}");
}

#[tokio::test]
async fn sign_in_endpoints_are_rate_limited() {
    let dir = tempfile::tempdir().unwrap();
    let s = state_in(cfg(vec![]), dir.path());
    let start = || {
        Request::post("/auth/login/start")
            .header("host", "localhost:7080")
            .header("origin", "http://localhost:7080")
            .header("content-type", "application/json")
            .body(Body::from("{}"))
            .unwrap()
    };
    let mut codes = Vec::new();
    for _ in 0..32 {
        codes.push(send(router(s.clone()), start()).await.0);
    }
    assert!(codes[..30].iter().all(|c| *c == StatusCode::CONFLICT), "{codes:?}");
    assert_eq!(codes[30..], [StatusCode::TOO_MANY_REQUESTS; 2]);

    let code = auth::create_enrolment(dir.path(), "laptop").unwrap();
    let s = state_in(cfg(vec![]), dir.path());
    for i in 0..10 {
        let (status, _) = enrol_start(&s, if i < 4 { "AAAA-BBBB-CCCC-DDDD" } else { &code }).await;
        assert_ne!(status, StatusCode::TOO_MANY_REQUESTS, "attempt {i}");
    }
    let (status, body) = enrol_start(&s, &code).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{body}");
    assert!(audit_lines(dir.path()).contains("rate limited"));
}

// ------------------------------------------------------------ edits vs jobs

#[tokio::test]
async fn config_edits_wait_for_running_changes() {
    let dir = tempfile::tempdir().unwrap();
    let fake = Fake::new(cfg(vec![site("app", "app.example.com")]));
    let s = writable(&fake, dir.path());
    let b = sign_in(&s);
    fake.hold(true);
    assert_eq!(post(&s, &b, "/sites/app/move", "").await.0, StatusCode::SEE_OTHER);

    // Disabling the site mid-move would make the move delete its DNS.
    let (status, _, body) = post(&s, &b, "/sites/app/toggle", "enabled=0").await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert!(body.contains("another change is running") && body.contains("href=\"/jobs/1\""), "{body}");
    assert!(fake.config().sites[0].enabled, "not disabled");
    let edit = "hosts=app.example.com&upstream=http%3A%2F%2F127.0.0.1%3A3101&exposure=cloudflare&connector=hub";
    let add = "name=wiki&hosts=wiki.example.com&upstream=http%3A%2F%2F127.0.0.1%3A3000&exposure=lan&connector=hub";
    for (path, form) in [("/sites/app", edit), ("/sites", add), ("/connectors", "name=pi")] {
        assert_eq!(post(&s, &b, path, form).await.0, StatusCode::CONFLICT, "{path}");
    }
    assert_eq!(fake.config().sites.len(), 1);
    assert_eq!(fake.config().sites[0].upstream, "http://127.0.0.1:3100");
    assert!(fake.config().connectors.is_empty());
    assert!(!fake.events.lock().unwrap().iter().any(|e| e.starts_with("edit")), "no edit even began");
    assert!(audit_lines(dir.path()).contains("refused: another change is running (job 1)"));

    // A check running alongside doesn't block edits.
    let fake = Fake::new(cfg(vec![site("app", "app.example.com")]));
    let s = writable(&fake, dir.path());
    let b = sign_in(&s);
    fake.hold(true);
    post(&s, &b, "/sites/app/verify", "").await;
    assert_eq!(post(&s, &b, "/sites/app/toggle", "enabled=0").await.0, StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn no_job_starts_mid_edit() {
    let dir = tempfile::tempdir().unwrap();
    let fake = Fake::new(cfg(vec![site("app", "app.example.com")]));
    let s = writable(&fake, dir.path());
    let b = sign_in(&s);
    *fake.edit_delay.lock().unwrap() = Duration::from_millis(150);
    let (s1, b1) = (s.clone(), b.clone());
    let edit = tokio::spawn(async move { post(&s1, &b1, "/sites/app/toggle", "enabled=0").await.0 });
    tokio::time::sleep(Duration::from_millis(30)).await;
    let (status, _, _) = post(&s, &b, "/sites/app/cert", "").await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(edit.await.unwrap(), StatusCode::SEE_OTHER);
    assert_eq!(*fake.events.lock().unwrap(), ["edit:begin", "edit:end", "start:issue-cert"]);
}

// ------------------------------------------------------------ audit flooding

#[tokio::test]
async fn a_sign_in_flood_adds_only_a_few_audit_lines() {
    let dir = tempfile::tempdir().unwrap();
    let s = state_in(cfg(vec![]), dir.path());
    let json = |path: &str, body: String| {
        Request::post(path)
            .header("host", "localhost:7080")
            .header("origin", "http://localhost:7080")
            .header("content-type", "application/json")
            .body(Body::from(body))
            .unwrap()
    };
    let assertion = |flow: usize| {
        format!(
            r#"{{"flow":"bogus-{flow}","credential":{{"id":"AAAA","rawId":"AAAA","type":"public-key","response":{{"authenticatorData":"AAAA","clientDataJSON":"AAAA","signature":"AAAA","userHandle":null}},"extensions":{{}}}}}}"#
        )
    };
    let registration = |flow: usize| {
        format!(
            r#"{{"flow":"bogus-{flow}","credential":{{"id":"AAAA","rawId":"AAAA","type":"public-key","response":{{"attestationObject":"AAAA","clientDataJSON":"AAAA"}},"extensions":{{}}}}}}"#
        )
    };
    let mut codes = Vec::new();
    for i in 0..100 {
        codes.push(send(router(s.clone()), json("/auth/login/finish", assertion(i))).await.0);
        codes.push(send(router(s.clone()), json("/enroll/finish", registration(i))).await.0);
        codes.push(send(router(s.clone()), json("/enroll/start", r#"{"code":"AAAA-BBBB-CCCC-DDDD"}"#.into())).await.0);
    }
    assert!(
        codes.contains(&StatusCode::UNAUTHORIZED) && codes.contains(&StatusCode::BAD_REQUEST),
        "the handlers ran: {codes:?}"
    );
    assert!(codes.iter().filter(|c| **c == StatusCode::TOO_MANY_REQUESTS).count() > 200);
    let log = audit_lines(dir.path());
    let lines = log.lines().count();
    // At most: 10 refused enrolment codes, one "rate limited" per limit.
    assert!(lines <= 12, "{lines} lines:\n{log}");
    assert!(!log.contains("bogus"), "unknown challenges aren't logged:\n{log}");
    assert_eq!(log.matches("rate limited").count(), 2, "{log}");
    assert_eq!(s.limits.unknown_flows.load(std::sync::atomic::Ordering::Relaxed), 30);
}

// ------------------------------------------------------------ the UI's own host

#[tokio::test]
async fn the_ui_cant_move_remove_or_roll_back_its_own_host() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = public_cfg();
    c.sites.push(site("app", "app.example.com"));
    c.validate().unwrap();
    let fake = Fake::new(c);
    let s = writable(&fake, dir.path());
    let b = sign_in(&s);
    let rb_dir = dir.path().join("rollback");
    std::fs::create_dir_all(&rb_dir).unwrap();
    for host in [PUBLIC, "app.example.com"] {
        let rb = RollbackFile {
            version: 1,
            created: "20261229T143000Z".into(),
            zone_id: "zone1".into(),
            host: host.into(),
            tunnel: "ttp-hub".into(),
            tunnel_cname: "t1.cfargotunnel.com".into(),
            old_records: vec![],
        };
        std::fs::write(rb_dir.join(format!("20261229T143000Z-{host}.json")), serde_json::to_vec(&rb).unwrap()).unwrap();
    }

    let (status, _, body) = page(&s, &b, "/sites/ui/move").await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(body.contains("ttp cloudflare apply --host ui.example.com"), "{body}");
    for (path, form) in [
        ("/sites/ui/move", String::new()),
        ("/sites/ui/remove", String::new()),
        ("/rollback/restore", format!("file=20261229T143000Z-{PUBLIC}.json")),
    ] {
        let (status, _, body) = post(&s, &b, path, &form).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{path}");
        assert!(body.contains("on the hub instead"), "{path}: {body}");
    }
    let (_, _, body) = post(&s, &b, "/rollback/restore", &format!("file=20261229T143000Z-{PUBLIC}.json")).await;
    assert!(body.contains("ttp cloudflare rollback"), "{body}");
    assert!(fake.started().is_empty());

    // Other hosts still can.
    let (status, _, _) = post(&s, &b, "/rollback/restore", "file=20261229T143000Z-app.example.com.json").await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(post(&s, &b, "/sites/app/move", "").await.0, StatusCode::SEE_OTHER);

    // The pages offer no button for it, and say why.
    let (_, _, body) = page(&s, &b, "/rollback").await;
    assert!(body.contains("the web UI's own hostname"), "{body}");
    assert_eq!(body.matches("Restore these records").count(), 1, "only the app host's");
    let (_, _, body) = page(&s, &b, "/").await;
    assert!(!body.contains("/sites/ui/move") && body.contains("/sites/app/move"), "{body}");
}

// --------------------------------------------------------------- traffic

fn visit(site: &str, hours_ago: u64, country: &str, class: u8, count: u64) -> crate::visits::Row {
    use crate::visits::{HOUR, now_unix};
    let hour = (now_unix() / HOUR - hours_ago) * HOUR;
    crate::visits::Row { site: site.into(), hour, country: country.into(), class, count }
}

/// "app" and "lan" on the hub, "pi" on a connector.
fn traffic_cfg() -> Config {
    let mut c =
        cfg(vec![site("app", "app.example.com"), site("lan", "lan.example.com"), site("blog", "blog.example.com")]);
    c.sites[1].exposure = Exposure::Lan;
    c.connectors = vec![crate::config::Connector { name: "pi".into(), description: None }];
    c.sites[2].connector = "pi".into();
    c.validate().unwrap();
    c
}

#[tokio::test]
async fn traffic_prefers_cloudflare_and_falls_back_to_ttps_log() {
    let dir = tempfile::tempdir().unwrap();
    let fake = Fake::new(traffic_cfg());
    *fake.visits.lock().unwrap() =
        vec![visit("app", 1, "GB", 2, 11), visit("app", 100, "FR", 2, 4000), visit("lan", 0, "LAN", 2, 7)];
    *fake.recent.lock().unwrap() = vec![crate::hub::AccessEntry {
        time: SystemTime::now(),
        site: "app".into(),
        host: "app.example.com".into(),
        client_ip: "203.0.113.9".parse().unwrap(),
        country: "GB".into(),
        method: "GET".into(),
        path: "/<b>?token=hunter2".into(),
        status: 200,
    }];
    let cloudflare = CfTraffic {
        rows: vec![visit("app", 1, "GB", 2, 1500), visit("app", 2, "US", 5, 34), visit("blog", 3, "DE", 2, 321)],
        covered: ["app".to_owned(), "blog".to_owned()].into(),
        ..Default::default()
    };
    let fetches = Arc::new(AtomicUsize::new(0));
    let n = fetches.clone();
    let s = writable(&fake, dir.path()).with_traffic_fetcher(Arc::new(move |_| {
        n.fetch_add(1, Ordering::SeqCst);
        let t = cloudflare.clone();
        Box::pin(async move { t })
    }));
    let b = sign_in(&s);

    let (status, _, all) = page(&s, &b, "/traffic").await;
    assert_eq!(status, StatusCode::OK);
    assert!(all.contains("1,534") && all.contains("321"), "Cloudflare's counts for app and blog");
    assert!(all.contains("Home network"), "the LAN site's own count");
    assert!(all.contains("34 server errors") && !all.contains("can't read analytics"));
    assert!(!all.contains("style=\""), "inline styles would break the CSP");

    let (_, _, app) = page(&s, &b, "/sites/app/traffic").await;
    assert!(app.contains("1,534") && app.contains("11 reached ttp"));
    assert!(app.contains("203.0.113.9") && app.contains("/&lt;b&gt;"));
    assert!(!app.contains("hunter2"), "query strings can carry secrets");
    assert!(!app.contains("id=\"day-h\""));
    let (_, _, own) = page(&s, &b, "/sites/app/traffic?range=7d&source=ttp").await;
    assert!(own.contains("4,011") && own.contains("1,534 at Cloudflare") && own.contains("id=\"day-h\""));
    let (_, _, blog) = page(&s, &b, "/sites/blog/traffic").await;
    assert!(blog.contains("321") && !blog.contains("Latest requests"));
    assert_eq!(fetches.load(Ordering::SeqCst), 1, "one fetch serves every page");

    assert_eq!(page(&s, &b, "/sites/nope/traffic").await.0, StatusCode::NOT_FOUND);
    let (status, ..) = send(router(s.clone()), get("/traffic").body(Body::empty()).unwrap()).await;
    assert_eq!(status, StatusCode::SEE_OTHER, "sign in first");
}

#[tokio::test]
async fn traffic_says_which_permission_is_missing() {
    let dir = tempfile::tempdir().unwrap();
    let fake = Fake::new(traffic_cfg());
    *fake.visits.lock().unwrap() = vec![visit("app", 1, "GB", 2, 11)];
    let s = writable(&fake, dir.path()).with_traffic_fetcher(Arc::new(|_| {
        Box::pin(async {
            CfTraffic { errors: vec!["denied for actor 123".into()], needs_permission: true, ..Default::default() }
        })
    }));
    let b = sign_in(&s);
    let (_, _, all) = page(&s, &b, "/traffic").await;
    assert!(all.contains("Zone · Analytics · Read") && !all.contains("actor 123"));
    assert!(all.contains("ttp's log") && all.contains("on connector pi"));
}

#[tokio::test]
async fn server_errors_say_what_failed() {
    use crate::visits::{Cause, ErrorRow, now_unix};
    let dir = tempfile::tempdir().unwrap();
    let fake = Fake::new(traffic_cfg());
    let now = now_unix();
    let error = |site: &str, ago: u64, path: &str, cause| ErrorRow {
        site: site.into(),
        time: now - ago,
        status: 502,
        method: "GET".into(),
        path: path.into(),
        cause,
        count: 1,
    };
    // ttp's record of the newer request, a second apart from Cloudflare's.
    *fake.errors.lock().unwrap() = vec![error("app", 11, "/down", Cause::NoAnswer("connection refused".into()))];
    let t = CfTraffic {
        rows: vec![visit("app", 0, "GB", 5, 4)],
        server_errors: vec![
            error("app", 10, "/down", Cause::Origin),
            error("app", 20, "/avatar.jpg", Cause::Origin),
            error("app", 30, "/avatar.jpg", Cause::Origin),
            error("app", 40, "/edge", Cause::Edge),
            error("blog", 10, "/not-this-site", Cause::Edge),
        ],
        covered: ["app".to_owned(), "blog".to_owned()].into(),
        ..Default::default()
    };
    let s = writable(&fake, dir.path()).with_traffic_fetcher(Arc::new(move |_| {
        let t = t.clone();
        Box::pin(async move { t })
    }));
    let b = sign_in(&s);
    let (_, _, all) = page(&s, &b, "/traffic").await;
    assert!(all.contains("/sites/app/traffic?range=24h#errors"));
    let (_, _, app) = page(&s, &b, "/sites/app/traffic").await;
    assert!(app.contains("connection refused"), "ttp's own record explains it");
    assert!(app.contains("nothing came back through the tunnel") && app.contains("bad gateway"));
    assert_eq!(app.matches("/avatar.jpg").count(), 1, "the same error is one line");
    assert!(!app.contains("/not-this-site"));
    let (_, _, blog) = page(&s, &b, "/sites/blog/traffic?range=24h").await;
    assert!(blog.contains("/not-this-site"));
}
