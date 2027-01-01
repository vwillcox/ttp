//! The reverse proxy: TLS listener, host routing and request forwarding.
//!
//! Responses and request bodies stream straight through (nginx's
//! `proxy_buffering off` is how this always behaves), and WebSocket upgrades
//! are tunnelled for sites that allow them.

use std::collections::{HashMap, VecDeque};
use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime};

use anyhow::{Context, Result};
use arc_swap::ArcSwap;
use bytes::Bytes;
use http::header::{self, HeaderMap, HeaderName, HeaderValue};
use http::uri::{Authority, Scheme};
use http::{Method, Request, Response, StatusCode, Uri, Version};
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::{BodyExt, Empty, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_rustls::{FixedServerNameResolver, HttpsConnector, HttpsConnectorBuilder};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto;
use ipnet::IpNet;
use rustls::crypto::CryptoProvider;
use rustls_pki_types::ServerName;
use serde::Serialize;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tracing::{debug, info, warn};

use crate::config::{self, Config, Site};
use crate::redirect::Redirector;
use crate::tls;
use crate::traffic::Traffic;
use crate::visits::{self, Recorder};

pub type Body = UnsyncBoxBody<Bytes, hyper::Error>;
type UpstreamClient<B = Incoming> = Client<HttpsConnector<HttpConnector>, B>;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(30);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Two years, as Nginx Proxy Manager uses.
const HSTS_MAX_AGE: &str = "max-age=63072000";

/// Headers that describe one connection and must not be forwarded (RFC 9110 §7.6.1).
const HOP_BY_HOP: [&str; 9] = [
    "connection",
    "keep-alive",
    "proxy-connection",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

/// Forwarding headers ttp always sets itself, so clients can't forge them.
const FORWARDING: [&str; 5] = ["forwarded", "x-forwarded-for", "x-forwarded-host", "x-forwarded-proto", "x-real-ip"];

/// One site, ready to serve: forwarded to its upstream, or answered with
/// redirects.
pub struct Route {
    pub site: String,
    target: Target,
    force_https: bool,
    hsts: Option<HeaderValue>,
}

enum Target {
    Upstream(Box<Upstream>),
    Redirect(Redirector),
}

struct Upstream {
    scheme: Scheme,
    authority: Authority,
    client: UpstreamClient,
    websockets: bool,
}

#[derive(Default)]
pub struct RouteTable {
    by_host: HashMap<String, Arc<Route>>,
}

impl RouteTable {
    pub fn from_config(cfg: &Config, provider: Arc<CryptoProvider>) -> Result<RouteTable> {
        let mut table = RouteTable::default();
        // Sites on other connectors never pass through the hub: their
        // connector's cloudflared goes straight to the upstream.
        for site in cfg.sites.iter().filter(|s| s.enabled && s.connector == crate::config::HUB) {
            let route = Arc::new(build_route(site, provider.clone()).with_context(|| format!("site {:?}", site.name))?);
            for h in &site.hosts {
                table.by_host.insert(h.clone(), route.clone());
            }
        }
        Ok(table)
    }

    /// Exact host first, then a `*.parent` wildcard.
    pub fn get(&self, host: &str) -> Option<Arc<Route>> {
        if let Some(r) = self.by_host.get(host) {
            return Some(r.clone());
        }
        let (_, parent) = host.split_once('.')?;
        self.by_host.get(&format!("*.{parent}")).cloned()
    }
}

fn build_route(site: &Site, provider: Arc<CryptoProvider>) -> Result<Route> {
    let target = match &site.redirect {
        Some(r) => Target::Redirect(Redirector::new(r)?),
        None => Target::Upstream(Box::new(build_upstream(site, provider)?)),
    };
    let hsts = site.hsts.then(|| {
        if site.hsts_subdomains {
            HeaderValue::from_static("max-age=63072000; includeSubDomains")
        } else {
            HeaderValue::from_static(HSTS_MAX_AGE)
        }
    });
    Ok(Route { site: site.name.clone(), target, force_https: site.force_https, hsts })
}

fn build_upstream(site: &Site, provider: Arc<CryptoProvider>) -> Result<Upstream> {
    let (scheme, authority, client) = upstream_client(site, provider)?;
    Ok(Upstream { scheme, authority, client, websockets: site.websockets })
}

fn upstream_client<B>(site: &Site, provider: Arc<CryptoProvider>) -> Result<(Scheme, Authority, UpstreamClient<B>)>
where
    B: hyper::body::Body + Send,
    B::Data: Send,
{
    let parts = config::parse_upstream(&site.upstream)?.into_parts();
    let (scheme, authority) = (parts.scheme.unwrap(), parts.authority.unwrap());

    let mut http = HttpConnector::new();
    http.enforce_http(false);
    http.set_nodelay(true);
    http.set_connect_timeout(Some(CONNECT_TIMEOUT));

    let tls_cfg = tls::upstream_client_config(provider, site.upstream_tls.as_ref())?;
    let builder = HttpsConnectorBuilder::new().with_tls_config(tls_cfg).https_or_http();
    let builder = match site.upstream_tls.as_ref().and_then(|t| t.server_name.clone()) {
        Some(name) => {
            let name =
                ServerName::try_from(name.clone()).with_context(|| format!("invalid upstream server_name {name:?}"))?;
            builder.with_server_name_resolver(FixedServerNameResolver::new(name))
        }
        None => builder,
    };
    let connector = builder.enable_http1().wrap_connector(http);
    let client = Client::builder(TokioExecutor::new()).pool_idle_timeout(Duration::from_secs(90)).build(connector);
    Ok((scheme, authority, client))
}

/// Ask a hub site's upstream for its front page, over a new connection made
/// the way the proxy makes them (its CA, client certificate and server name).
/// Returns the HTTP status; the page itself isn't read. Never logged or
/// counted as a visit.
pub async fn check_upstream(site: &Site, timeout: Duration) -> Result<StatusCode> {
    let (scheme, authority, client) = upstream_client::<Empty<Bytes>>(site, tls::provider(config::PqPolicy::Prefer))?;
    // A wildcard has no name of its own to ask for.
    let host = site.hosts.iter().find(|h| !h.starts_with('*')).map_or(authority.as_str(), |h| h.as_str());
    let req = Request::builder()
        .uri(Uri::builder().scheme(scheme).authority(authority.clone()).path_and_query("/").build()?)
        .header(header::HOST, host)
        .header(header::USER_AGENT, concat!("ttp-status/", env!("CARGO_PKG_VERSION")))
        .header("x-forwarded-host", host)
        .header("x-forwarded-proto", "https")
        .header("x-forwarded-for", "127.0.0.1")
        .header("x-real-ip", "127.0.0.1")
        .body(Empty::new())?;
    let resp = tokio::time::timeout(timeout, client.request(req)).await.context("no answer in time")??;
    Ok(resp.status())
}

pub struct Proxy {
    routes: ArcSwap<RouteTable>,
    trusted: Vec<IpNet>,
    tap: Arc<AccessTap>,
    traffic: Traffic,
    /// The lasting counts behind the web UI's Traffic pages, once the hub
    /// has opened them.
    visits: OnceLock<Arc<Recorder>>,
}

/// Who a request came from.
#[derive(Debug, Clone)]
struct Visitor {
    ip: IpAddr,
    country: String,
}

/// Entries the access tap keeps.
pub const TAP_CAPACITY: usize = 2000;

/// One proxied request, as the access log records it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AccessEntry {
    pub time: SystemTime,
    pub site: String,
    pub host: String,
    pub client_ip: IpAddr,
    /// See [`visits::country`].
    pub country: String,
    pub method: String,
    /// Path and query string.
    pub path: String,
    pub status: u16,
}

/// The most recent requests, in memory: for the dashboard, and to prove a
/// request really reached this machine after a DNS change.
#[derive(Debug, Default)]
pub struct AccessTap {
    entries: Mutex<VecDeque<AccessEntry>>,
}

impl AccessTap {
    pub fn record(&self, entry: AccessEntry) {
        let mut e = self.entries.lock().expect("access tap lock");
        if e.len() >= TAP_CAPACITY {
            e.pop_front();
        }
        e.push_back(entry);
    }

    /// Up to `n` entries, newest first.
    pub fn recent(&self, n: usize) -> Vec<AccessEntry> {
        self.entries.lock().expect("access tap lock").iter().rev().take(n).cloned().collect()
    }

    /// Up to `n` entries for one site, newest first.
    pub fn recent_for(&self, site: &str, n: usize) -> Vec<AccessEntry> {
        let entries = self.entries.lock().expect("access tap lock");
        entries.iter().rev().filter(|e| e.site == site).take(n).cloned().collect()
    }

    /// The newest entry whose path or host contains `needle`.
    pub fn find(&self, needle: &str) -> Option<AccessEntry> {
        self.entries
            .lock()
            .expect("access tap lock")
            .iter()
            .rev()
            .find(|e| e.path.contains(needle) || e.host.contains(needle))
            .cloned()
    }
}

/// Everything needed to start serving one config.
pub struct Built {
    pub proxy: Arc<Proxy>,
    pub acceptor: TlsAcceptor,
    pub resolver: Arc<tls::Resolver>,
    /// Sites whose ACME certificate hasn't been issued yet.
    pub missing_certs: Vec<String>,
}

pub fn build(cfg: &Config) -> Result<Built> {
    let provider = tls::provider(cfg.server.pq);
    let (store, missing_certs) = tls::CertStore::from_config(cfg, &provider)?;
    let resolver = Arc::new(tls::Resolver::new(store));
    let server_cfg = tls::server_config(provider.clone(), cfg.server.min_tls, resolver.clone())?;
    // Upstream connections prefer post-quantum but never require it: most
    // backends don't support it yet.
    let routes = RouteTable::from_config(cfg, tls::provider(config::PqPolicy::Prefer))?;
    Ok(Built {
        proxy: Proxy::new(routes, cfg.server.trusted_proxies.clone()),
        acceptor: TlsAcceptor::from(Arc::new(server_cfg)),
        resolver,
        missing_certs,
    })
}

/// Serve a config on all its listen addresses until Ctrl-C or SIGTERM.
pub async fn run(cfg: Config) -> Result<()> {
    start(&cfg).await?;
    shutdown_signal().await;
    info!("shutting down");
    Ok(())
}

/// Build the proxy and start listening on every address. Returns once the
/// listeners are bound; they keep running in the background.
pub async fn start(cfg: &Config) -> Result<Built> {
    let built = build(cfg)?;
    for site in &built.missing_certs {
        warn!(site, "no certificate yet; the site can't be served until one is issued");
    }
    for addr in &cfg.server.listen {
        let listener = TcpListener::bind(addr).await.with_context(|| format!("listening on {addr}"))?;
        if !addr.ip().is_loopback() {
            info!(%addr, "listening on a non-loopback address: LAN clients can connect");
        } else {
            info!(%addr, "listening");
        }
        tokio::spawn(built.proxy.clone().serve(listener, built.acceptor.clone()));
    }
    Ok(built)
}

pub async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut term = signal(SignalKind::terminate()).expect("installing SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = term.recv() => {}
        }
    }
    #[cfg(not(unix))]
    let _ = tokio::signal::ctrl_c().await;
}

impl Proxy {
    pub fn new(routes: RouteTable, trusted: Vec<IpNet>) -> Arc<Proxy> {
        Arc::new(Proxy {
            routes: ArcSwap::from_pointee(routes),
            trusted,
            tap: Arc::default(),
            traffic: Traffic::default(),
            visits: OnceLock::new(),
        })
    }

    /// Recent requests through this proxy.
    pub fn access_tap(&self) -> &Arc<AccessTap> {
        &self.tap
    }

    /// Requests per site since the proxy started.
    pub fn traffic(&self) -> &Traffic {
        &self.traffic
    }

    /// Count requests in `recorder` too, from now on.
    pub fn record_visits(&self, recorder: Arc<Recorder>) {
        let _ = self.visits.set(recorder);
    }

    fn tap(&self, route: &Route, host: &str, visitor: &Visitor, method: &Method, path: &str, status: StatusCode) {
        let time = SystemTime::now();
        self.traffic.record(&route.site, status.as_u16(), time);
        if let Some(v) = self.visits.get() {
            v.record(&route.site, time, &visitor.country, status.as_u16());
        }
        self.tap.record(AccessEntry {
            time,
            site: route.site.clone(),
            host: host.to_owned(),
            client_ip: visitor.ip,
            country: visitor.country.clone(),
            method: method.to_string(),
            path: path.to_owned(),
            status: status.as_u16(),
        });
    }

    /// Keep what a server error was about, for the Traffic pages.
    fn server_error(&self, route: &Route, method: &Method, path: &str, status: StatusCode, no_answer: Option<String>) {
        if let Some(v) = self.visits.get() {
            v.record_error(&route.site, SystemTime::now(), status.as_u16(), method.as_str(), path, no_answer);
        }
    }

    /// A redirect site's answer: the first matching rule's target, the
    /// default, or a 404.
    fn answer_redirect<B>(
        &self,
        route: &Route,
        redirector: &Redirector,
        host: &str,
        visitor: &Visitor,
        req: &Request<B>,
    ) -> Response<Body> {
        let client_ip = visitor.ip;
        let mut resp = match redirector.target(req.uri().path(), req.uri().query()) {
            Some((status, to)) => match HeaderValue::from_str(&to) {
                Ok(location) => {
                    let mut resp = plain(status, "moved");
                    resp.headers_mut().insert(header::LOCATION, location);
                    resp
                }
                Err(_) => plain(StatusCode::BAD_REQUEST, "invalid redirect target"),
            },
            None => plain(StatusCode::NOT_FOUND, "not found"),
        };
        if let Some(hsts) = &route.hsts {
            resp.headers_mut().insert(header::STRICT_TRANSPORT_SECURITY, hsts.clone());
        }
        let path = req.uri().path_and_query().map(|p| p.as_str()).unwrap_or("/");
        let (method, status) = (req.method(), resp.status());
        info!(target: "ttp::access", site = %route.site, %client_ip, %method, %path, status = status.as_u16());
        self.tap(route, host, visitor, method, path, status);
        resp
    }

    /// Swap in a new route table; connections already open keep the old one.
    pub fn replace_routes(&self, routes: RouteTable) {
        self.routes.store(Arc::new(routes));
    }

    pub async fn serve(self: Arc<Self>, listener: TcpListener, acceptor: TlsAcceptor) {
        loop {
            let (tcp, peer) = match listener.accept().await {
                Ok(conn) => conn,
                Err(e) => {
                    // Usually out of file descriptors; back off instead of spinning.
                    warn!(error = %e, "accept failed");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            };
            let this = self.clone();
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let _ = tcp.set_nodelay(true);
                let tls = match tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(tcp)).await {
                    Ok(Ok(stream)) => stream,
                    Ok(Err(e)) => return debug!(%peer, error = %e, "TLS handshake failed"),
                    Err(_) => return debug!(%peer, "TLS handshake timed out"),
                };
                let conn = tls.get_ref().1;
                let sni: Option<Arc<str>> = conn.server_name().map(Arc::from);
                debug!(
                    %peer,
                    sni = sni.as_deref().unwrap_or("-"),
                    key_exchange = ?conn.negotiated_key_exchange_group().map(|g| g.name()),
                    "TLS handshake"
                );
                let svc = service_fn(move |req| this.clone().handle(req, peer, sni.clone()));
                let mut builder = auto::Builder::new(TokioExecutor::new());
                builder.http1().timer(TokioTimer::new()).header_read_timeout(HEADER_READ_TIMEOUT);
                builder.http2().timer(TokioTimer::new()).keep_alive_interval(Some(Duration::from_secs(30)));
                if let Err(e) = builder.serve_connection_with_upgrades(TokioIo::new(tls), svc).await {
                    debug!(%peer, error = %e, "connection closed with error");
                }
            });
        }
    }

    async fn handle(
        self: Arc<Self>,
        mut req: Request<Incoming>,
        peer: SocketAddr,
        sni: Option<Arc<str>>,
    ) -> Result<Response<Body>, Infallible> {
        if req.method() == Method::CONNECT {
            return Ok(plain(StatusCode::METHOD_NOT_ALLOWED, "CONNECT is not supported"));
        }
        let Some(host) = request_host(&req) else {
            return Ok(plain(StatusCode::BAD_REQUEST, "missing or invalid Host"));
        };
        let routes = self.routes.load();
        let Some(route) = routes.get(&host) else {
            return Ok(plain(StatusCode::NOT_FOUND, "unknown host"));
        };
        // The certificate was picked by SNI; the Host header must belong to
        // the same site, or one site's connection could reach another site.
        match sni.as_deref().map(config::normalize_host).and_then(|s| routes.get(&s)) {
            Some(r) if Arc::ptr_eq(&r, &route) => {}
            _ => return Ok(plain(StatusCode::MISDIRECTED_REQUEST, "Host does not match TLS server name")),
        }

        let peer_ip = peer.ip().to_canonical();
        let trusted = self.trusted.iter().any(|n| n.contains(&peer_ip));
        let client_ip = if trusted { header_ip(req.headers(), "cf-connecting-ip").unwrap_or(peer_ip) } else { peer_ip };
        let country = req.headers().get("cf-ipcountry").filter(|_| trusted).and_then(|v| v.to_str().ok());
        let visitor = Visitor { ip: client_ip, country: visits::country(country, client_ip) };

        // Cloudflare tells cloudflared which scheme the visitor used. Plain
        // HTTP between the visitor and the edge gets redirected, so the
        // site works without Cloudflare's "Always Use HTTPS" setting.
        if route.force_https && trusted && visitor_used_http(req.headers()) {
            let target = format!("https://{host}{}", req.uri().path_and_query().map(|p| p.as_str()).unwrap_or("/"));
            if let Ok(location) = HeaderValue::from_str(&target) {
                let path = req.uri().path_and_query().map(|p| p.as_str()).unwrap_or("/");
                self.tap(&route, &host, &visitor, req.method(), path, StatusCode::PERMANENT_REDIRECT);
                let mut resp = plain(StatusCode::PERMANENT_REDIRECT, "use https");
                resp.headers_mut().insert(header::LOCATION, location);
                return Ok(resp);
            }
        }

        let upstream = match &route.target {
            Target::Upstream(u) => u,
            Target::Redirect(r) => return Ok(self.answer_redirect(&route, r, &host, &visitor, &req)),
        };
        let upgrade = upstream.websockets && req.version() == Version::HTTP_11 && is_upgrade(req.headers());
        let downstream_upgrade = upgrade.then(|| hyper::upgrade::on(&mut req));
        let method = req.method().clone();
        let path = req.uri().path_and_query().map(|p| p.as_str().to_owned()).unwrap_or_else(|| "/".into());

        let (mut parts, body) = req.into_parts();
        let upgrade_proto = upgrade.then(|| parts.headers.get(header::UPGRADE).cloned()).flatten();
        strip_hop_by_hop(&mut parts.headers);
        if !trusted {
            strip_cloudflare_headers(&mut parts.headers);
        }
        for name in FORWARDING {
            parts.headers.remove(name);
        }
        let Ok(host_value) = HeaderValue::from_str(&host) else {
            return Ok(plain(StatusCode::BAD_REQUEST, "invalid Host"));
        };
        let ip_value = HeaderValue::from_str(&client_ip.to_string()).expect("IP is a valid header");
        parts.headers.insert(header::HOST, host_value.clone());
        parts.headers.insert("x-forwarded-host", host_value);
        parts.headers.insert("x-forwarded-for", ip_value.clone());
        parts.headers.insert("x-real-ip", ip_value);
        parts.headers.insert("x-forwarded-proto", HeaderValue::from_static("https"));
        if let Some(proto) = upgrade_proto {
            parts.headers.insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
            parts.headers.insert(header::UPGRADE, proto);
        }
        parts.uri = match Uri::builder()
            .scheme(upstream.scheme.clone())
            .authority(upstream.authority.clone())
            .path_and_query(path.as_str())
            .build()
        {
            Ok(uri) => uri,
            Err(_) => return Ok(plain(StatusCode::BAD_REQUEST, "invalid request target")),
        };
        parts.version = Version::HTTP_11;

        let mut resp = match upstream.client.request(Request::from_parts(parts, body)).await {
            Ok(resp) => resp,
            Err(e) => {
                let why = error_chain(&e);
                warn!(site = %route.site, error = %why, "upstream request failed");
                info!(target: "ttp::access", site = %route.site, %client_ip, %method, %path, status = 502u16);
                self.tap(&route, &host, &visitor, &method, &path, StatusCode::BAD_GATEWAY);
                self.server_error(&route, &method, &path, StatusCode::BAD_GATEWAY, Some(why));
                return Ok(plain(StatusCode::BAD_GATEWAY, "upstream unavailable"));
            }
        };
        info!(target: "ttp::access", site = %route.site, %client_ip, %method, %path, status = resp.status().as_u16());
        self.tap(&route, &host, &visitor, &method, &path, resp.status());
        if resp.status().is_server_error() {
            self.server_error(&route, &method, &path, resp.status(), None);
        }

        if resp.status() == StatusCode::SWITCHING_PROTOCOLS {
            let Some(downstream) = downstream_upgrade else {
                warn!(site = %route.site, "upstream switched protocols without being asked");
                return Ok(plain(StatusCode::BAD_GATEWAY, "unexpected protocol switch"));
            };
            let upstream = hyper::upgrade::on(&mut resp);
            let site = route.site.clone();
            tokio::spawn(async move {
                match tokio::try_join!(downstream, upstream) {
                    Ok((down, up)) => {
                        let (mut down, mut up) = (TokioIo::new(down), TokioIo::new(up));
                        if let Err(e) = tokio::io::copy_bidirectional(&mut down, &mut up).await {
                            debug!(%site, error = %e, "upgraded connection closed with error");
                        }
                    }
                    Err(e) => debug!(%site, error = %e, "upgrade failed"),
                }
            });
            let (parts, _) = resp.into_parts();
            return Ok(Response::from_parts(parts, empty()));
        }

        strip_hop_by_hop(resp.headers_mut());
        if let Some(hsts) = &route.hsts {
            resp.headers_mut().entry(header::STRICT_TRANSPORT_SECURITY).or_insert_with(|| hsts.clone());
        }
        Ok(resp.map(|b| b.boxed_unsync()))
    }
}

/// The request's host, from the HTTP/2 `:authority` or the HTTP/1.1 Host
/// header, without port, lowercased.
fn request_host<B>(req: &Request<B>) -> Option<String> {
    let host = match req.uri().authority() {
        Some(a) => a.host().to_owned(),
        None => {
            let raw = req.headers().get(header::HOST)?.to_str().ok()?;
            raw.parse::<Authority>().ok()?.host().to_owned()
        }
    };
    let host = config::normalize_host(&host);
    (!host.is_empty()).then_some(host)
}

fn header_ip(headers: &HeaderMap, name: &str) -> Option<IpAddr> {
    headers.get(name)?.to_str().ok()?.trim().parse::<IpAddr>().ok().map(|ip| ip.to_canonical())
}

/// True when Cloudflare's `CF-Visitor` header says the visitor connected over plain HTTP.
fn visitor_used_http(headers: &HeaderMap) -> bool {
    headers
        .get("cf-visitor")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| serde_json::from_str::<serde_json::Value>(v).ok())
        .is_some_and(|v| v.get("scheme").and_then(|s| s.as_str()) == Some("http"))
}

fn is_upgrade(headers: &HeaderMap) -> bool {
    headers.contains_key(header::UPGRADE)
        && headers
            .get_all(header::CONNECTION)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|v| v.split(','))
            .any(|t| t.trim().eq_ignore_ascii_case("upgrade"))
}

fn strip_hop_by_hop(headers: &mut HeaderMap) {
    let listed: Vec<HeaderName> = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .filter_map(|t| HeaderName::from_bytes(t.trim().as_bytes()).ok())
        .collect();
    for name in listed {
        headers.remove(name);
    }
    for name in HOP_BY_HOP {
        headers.remove(name);
    }
}

/// Only cloudflared may vouch for Cloudflare's headers (client IP, Access
/// identity, country). From anyone else they are forgeries.
fn strip_cloudflare_headers(headers: &mut HeaderMap) {
    let forged: Vec<HeaderName> =
        headers.keys().filter(|n| n.as_str().starts_with("cf-") || n.as_str() == "true-client-ip").cloned().collect();
    for name in forged {
        headers.remove(name);
    }
}

fn error_chain(e: &dyn std::error::Error) -> String {
    let mut s = e.to_string();
    let mut source = e.source();
    while let Some(inner) = source {
        s.push_str(": ");
        s.push_str(&inner.to_string());
        source = inner.source();
    }
    s
}

fn plain(status: StatusCode, msg: &'static str) -> Response<Body> {
    let mut resp = Response::new(Full::new(Bytes::from_static(msg.as_bytes())).map_err(|e| match e {}).boxed_unsync());
    *resp.status_mut() = status;
    resp.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("text/plain; charset=utf-8"));
    resp
}

fn empty() -> Body {
    Empty::new().map_err(|e| match e {}).boxed_unsync()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_hop_by_hop_and_connection_listed_headers() {
        let mut h = HeaderMap::new();
        h.insert("connection", "keep-alive, x-secret".parse().unwrap());
        h.insert("x-secret", "1".parse().unwrap());
        h.insert("keep-alive", "timeout=5".parse().unwrap());
        h.insert("te", "trailers".parse().unwrap());
        h.insert("accept", "*/*".parse().unwrap());
        strip_hop_by_hop(&mut h);
        assert_eq!(h.len(), 1);
        assert!(h.contains_key("accept"));
    }

    #[test]
    fn detects_upgrade_requests() {
        let mut h = HeaderMap::new();
        h.insert("upgrade", "websocket".parse().unwrap());
        assert!(!is_upgrade(&h), "needs Connection: upgrade too");
        h.insert("connection", "keep-alive, Upgrade".parse().unwrap());
        assert!(is_upgrade(&h));
    }

    #[test]
    fn strips_only_cloudflare_headers() {
        let mut h = HeaderMap::new();
        h.insert("cf-connecting-ip", "1.2.3.4".parse().unwrap());
        h.insert("cf-access-jwt-assertion", "x".parse().unwrap());
        h.insert("true-client-ip", "1.2.3.4".parse().unwrap());
        h.insert("cookie", "a=b".parse().unwrap());
        strip_cloudflare_headers(&mut h);
        assert_eq!(h.len(), 1);
    }

    #[test]
    fn host_comes_from_authority_or_header() {
        let req = Request::builder().uri("https://App.Example.com:8443/x").body(()).unwrap();
        assert_eq!(request_host(&req).as_deref(), Some("app.example.com"));
        let req = Request::builder().uri("/x").header("host", "a.example.com.:443").body(()).unwrap();
        assert_eq!(request_host(&req).as_deref(), Some("a.example.com"));
        let req = Request::builder().uri("/x").body(()).unwrap();
        assert_eq!(request_host(&req), None);
    }

    #[test]
    fn connector_sites_are_not_routed_by_the_hub() {
        let cfg: Config = toml::from_str(
            r#"
            [[connector]]
            name = "pi"
            [[site]]
            name = "mac"
            hosts = ["mac.example.com"]
            upstream = "http://127.0.0.1:1"
            [[site]]
            name = "blog"
            hosts = ["blog.example.com"]
            upstream = "http://127.0.0.1:2"
            exposure = "cloudflare"
            connector = "pi"
            "#,
        )
        .unwrap();
        cfg.validate().unwrap();
        let provider = crate::tls::provider(cfg.server.pq);
        let table = RouteTable::from_config(&cfg, provider.clone()).unwrap();
        assert!(table.by_host.contains_key("mac.example.com"));
        assert!(!table.by_host.contains_key("blog.example.com"));
        let (_, missing) = crate::tls::CertStore::from_config(&cfg, &provider).unwrap();
        assert_eq!(missing, vec!["mac".to_string()]);
    }

    #[test]
    fn access_tap_keeps_the_newest_entries() {
        let tap = AccessTap::default();
        let entry = |i: usize| AccessEntry {
            time: SystemTime::now(),
            site: "app".into(),
            host: "app.example.com".into(),
            client_ip: "192.0.2.1".parse().unwrap(),
            country: "GB".into(),
            method: "GET".into(),
            path: format!("/?n={i}"),
            status: 200,
        };
        for i in 0..TAP_CAPACITY + 5 {
            tap.record(entry(i));
        }
        let recent = tap.recent(3);
        assert_eq!(recent.iter().map(|e| e.path.as_str()).collect::<Vec<_>>(), {
            let n = TAP_CAPACITY + 5;
            vec![format!("/?n={}", n - 1), format!("/?n={}", n - 2), format!("/?n={}", n - 3)]
        });
        assert_eq!(tap.recent(usize::MAX).len(), TAP_CAPACITY);
        assert!(tap.recent(usize::MAX).iter().all(|e| e.path != "/?n=4"), "the oldest entries are gone");
        assert_eq!(tap.find(&format!("n={}", TAP_CAPACITY)).unwrap().status, 200);
        assert!(tap.find("app.example.com").is_some());
    }

    #[test]
    fn reads_the_visitor_scheme() {
        let mut h = HeaderMap::new();
        assert!(!visitor_used_http(&h));
        h.insert("cf-visitor", r#"{"scheme":"http"}"#.parse().unwrap());
        assert!(visitor_used_http(&h));
        h.insert("cf-visitor", r#"{"scheme":"https"}"#.parse().unwrap());
        assert!(!visitor_used_http(&h));
        h.insert("cf-visitor", "garbage".parse().unwrap());
        assert!(!visitor_used_http(&h));
    }

    #[test]
    fn ipv4_mapped_addresses_are_canonical() {
        let mut h = HeaderMap::new();
        h.insert("cf-connecting-ip", "::ffff:203.0.113.9".parse().unwrap());
        assert_eq!(header_ip(&h, "cf-connecting-ip"), Some("203.0.113.9".parse().unwrap()));
    }
}
