//! End-to-end tests: a real TLS client talks to the real proxy, which
//! forwards to a real upstream server. Everything binds to 127.0.0.1:0.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use bytes::Bytes;
use http::{HeaderMap, Request, Response, StatusCode};
use http_body_util::{BodyExt, Empty, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use ipnet::IpNet;
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair, KeyUsagePurpose};
use rustls::RootCertStore;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, ServerName};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

use ttp::config::{CertSource, Config, Exposure, PqPolicy, Redirect, Server, Site};

const HOSTS: [&str; 7] = ["app.test", "other.test", "ws.test", "hsts.test", "down.test", "old.test", "gone.test"];

// ---------------------------------------------------------------- certificates

struct Certs {
    _dir: TempDir,
    roots: RootCertStore,
    cert: PathBuf,
    key: PathBuf,
}

/// A throwaway CA and one leaf certificate covering every test host.
fn make_certs() -> Certs {
    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let issuer = Issuer::new(ca_params, ca_key);

    let leaf_key = KeyPair::generate().unwrap();
    let leaf_params = CertificateParams::new(HOSTS.iter().map(|h| h.to_string()).collect::<Vec<_>>()).unwrap();
    let leaf = leaf_params.signed_by(&leaf_key, &issuer).unwrap();

    let dir = TempDir::new().unwrap();
    let cert = dir.path().join("fullchain.pem");
    let key = dir.path().join("key.pem");
    std::fs::write(&cert, leaf.pem()).unwrap();
    std::fs::write(&key, leaf_key.serialize_pem()).unwrap();

    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from_pem_slice(ca_cert.pem().as_bytes()).unwrap()).unwrap();
    Certs { _dir: dir, roots, cert, key }
}

// ---------------------------------------------------------------- upstream

/// Echoes the request headers it received, one `name: value` per line.
/// On /ws with an Upgrade header it switches protocols and echoes raw bytes.
async fn upstream_handler(mut req: Request<Incoming>) -> Result<Response<Full<Bytes>>, Infallible> {
    if req.uri().path() == "/ws" && req.headers().contains_key("upgrade") {
        let on_upgrade = hyper::upgrade::on(&mut req);
        tokio::spawn(async move {
            let Ok(upgraded) = on_upgrade.await else { return };
            let mut io = TokioIo::new(upgraded);
            let mut buf = [0u8; 1024];
            loop {
                match io.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if io.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                }
            }
        });
        return Ok(Response::builder()
            .status(StatusCode::SWITCHING_PROTOCOLS)
            .header("connection", "upgrade")
            .header("upgrade", "websocket")
            .body(Full::default())
            .unwrap());
    }
    let mut out = format!("path: {}\n", req.uri().path());
    for (name, value) in req.headers() {
        out.push_str(&format!("{}: {}\n", name, value.to_str().unwrap_or("?")));
    }
    Ok(Response::new(Full::new(Bytes::from(out))))
}

async fn start_upstream() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else { return };
            tokio::spawn(async move {
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(tcp), service_fn(upstream_handler))
                    .with_upgrades()
                    .await;
            });
        }
    });
    addr
}

/// A port nothing listens on: bind, note the port, close.
async fn closed_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    l.local_addr().unwrap().port()
}

// ---------------------------------------------------------------- proxy

struct Harness {
    proxy: SocketAddr,
    certs: Certs,
    /// The running proxy, for its access tap.
    served: Arc<ttp::proxy::Proxy>,
}

fn site(name: &str, host: &str, upstream: String, certs: &Certs) -> Site {
    Site {
        name: name.into(),
        hosts: vec![host.into()],
        upstream,
        exposure: Exposure::Lan,
        connector: "hub".into(),
        enabled: true,
        websockets: false,
        force_https: true,
        hsts: false,
        hsts_subdomains: false,
        access: false,
        cert: CertSource::Files { cert: certs.cert.clone(), key: certs.key.clone() },
        upstream_tls: None,
        redirect: None,
        notes: vec![],
    }
}

/// A `[site.redirect]` section, written as TOML.
fn redirect(text: &str) -> Redirect {
    toml::from_str(text).unwrap()
}

/// Start an upstream and a proxy serving all test hosts. `trusted` replaces
/// the default trusted-proxy list when given.
async fn start(trusted: Option<Vec<IpNet>>) -> Harness {
    let certs = make_certs();
    let up = format!("http://{}", start_upstream().await);
    let mut ws = site("ws", "ws.test", up.clone(), &certs);
    ws.websockets = true;
    let mut hsts = site("hsts", "hsts.test", up.clone(), &certs);
    hsts.hsts = true;
    let down = site("down", "down.test", format!("http://127.0.0.1:{}", closed_port().await), &certs);
    // An old site's URLs, redirected to its new home.
    let mut old = site("old", "old.test", String::new(), &certs);
    old.hsts = true;
    old.redirect = Some(redirect(
        r#"
        default = "https://blog.example.com/"
        [[rule]]
        path = '^/(\d{4})/(\d{2})/\d{2}/(?P<slug>[a-z0-9-]+)/?$'
        to = "https://blog.example.com/${1}/${2}/${slug}"
        [[rule]]
        path = "^/$"
        query = '(?:^|&)p=42(?:&|$)'
        to = "https://blog.example.com/post/archiving"
        status = 302
        "#,
    ));
    // Rules but no default: anything else is a 404.
    let mut gone = site("gone", "gone.test", String::new(), &certs);
    gone.force_https = false;
    gone.redirect = Some(redirect(
        r#"
        status = 308
        [[rule]]
        path = "^/kept$"
        to = "https://example.com/kept"
        "#,
    ));

    let mut server = Server::default();
    if let Some(t) = trusted {
        server.trusted_proxies = t;
    }
    let mut cfg = Config {
        server,
        sites: vec![
            site("app", "app.test", up.clone(), &certs),
            site("other", "other.test", up.clone(), &certs),
            ws,
            hsts,
            down,
            old,
            gone,
        ],
        ..Default::default()
    };
    cfg.normalize();
    cfg.validate().unwrap();

    let built = ttp::proxy::build(&cfg).unwrap();
    assert!(built.missing_certs.is_empty());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy = listener.local_addr().unwrap();
    tokio::spawn(built.proxy.clone().serve(listener, built.acceptor.clone()));
    Harness { proxy, certs, served: built.proxy.clone() }
}

impl Harness {
    /// TLS connect offering only X25519MLKEM768, trusting the test CA.
    async fn connect(&self, sni: &str, alpn: &[&[u8]]) -> std::io::Result<TlsStream<TcpStream>> {
        let mut cfg = rustls::ClientConfig::builder_with_provider(ttp::tls::provider(PqPolicy::Require))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(self.certs.roots.clone())
            .with_no_client_auth();
        cfg.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
        let tcp = TcpStream::connect(self.proxy).await?;
        TlsConnector::from(Arc::new(cfg)).connect(ServerName::try_from(sni.to_string()).unwrap(), tcp).await
    }

    /// One HTTP/1.1 GET with the given SNI and Host.
    async fn get(&self, sni: &str, host: &str, path: &str, extra: &[(&str, &str)]) -> Reply {
        let stream = self.connect(sni, &[b"http/1.1"]).await.expect("TLS handshake");
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream)).await.unwrap();
        tokio::spawn(conn);
        let mut req = Request::get(path).header("host", host);
        for (k, v) in extra {
            req = req.header(*k, *v);
        }
        let resp = sender.send_request(req.body(Empty::<Bytes>::new()).unwrap()).await.unwrap();
        Reply::read(resp).await
    }
}

struct Reply {
    status: StatusCode,
    headers: HeaderMap,
    body: String,
}

impl Reply {
    async fn read(resp: Response<Incoming>) -> Reply {
        let status = resp.status();
        let headers = resp.headers().clone();
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        Reply { status, headers, body: String::from_utf8_lossy(&body).into_owned() }
    }

    /// Values of a header as the upstream saw it (from the echo body).
    fn echoed(&self, name: &str) -> Vec<&str> {
        self.body
            .lines()
            .filter_map(|l| l.split_once(": "))
            .filter(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v)
            .collect()
    }

    fn echoed_one(&self, name: &str) -> Option<&str> {
        let v = self.echoed(name);
        assert!(v.len() <= 1, "{name} echoed more than once: {v:?}");
        v.first().copied()
    }
}

// ---------------------------------------------------------------- tests

#[tokio::test]
async fn post_quantum_handshake_and_proxied_get() {
    let h = start(None).await;
    let stream = h.connect("app.test", &[b"http/1.1"]).await.unwrap();
    let conn = stream.get_ref().1;
    let group = conn.negotiated_key_exchange_group().expect("key exchange group");
    assert_eq!(format!("{:?}", group.name()), "X25519MLKEM768");
    assert_eq!(conn.protocol_version(), Some(rustls::ProtocolVersion::TLSv1_3));
    drop(stream);

    let r = h.get("app.test", "app.test", "/hello?x=1", &[]).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(r.echoed_one("path"), Some("/hello"));
    assert_eq!(r.echoed_one("host"), Some("app.test"));
    assert_eq!(r.echoed_one("x-forwarded-proto"), Some("https"));
    assert_eq!(r.echoed_one("x-forwarded-host"), Some("app.test"));
    assert_eq!(r.echoed_one("x-forwarded-for"), Some("127.0.0.1"));
    assert_eq!(r.echoed_one("x-real-ip"), Some("127.0.0.1"));
    assert!(r.headers.get("strict-transport-security").is_none());
}

#[tokio::test]
async fn host_that_does_not_match_sni_is_misdirected() {
    let h = start(None).await;
    let r = h.get("app.test", "other.test", "/", &[]).await;
    assert_eq!(r.status, StatusCode::MISDIRECTED_REQUEST);
    assert!(r.echoed("host").is_empty(), "request must not reach the upstream");
}

#[tokio::test]
async fn unknown_sni_fails_the_handshake() {
    let h = start(None).await;
    assert!(h.connect("unknown.test", &[b"http/1.1"]).await.is_err());
}

#[tokio::test]
async fn forged_forwarding_headers_are_replaced_from_untrusted_peers() {
    let h = start(Some(vec![])).await;
    let r = h
        .get(
            "app.test",
            "app.test",
            "/",
            &[
                ("cf-connecting-ip", "203.0.113.9"),
                ("cf-access-authenticated-user-email", "admin@example.com"),
                ("true-client-ip", "203.0.113.9"),
                ("x-forwarded-for", "198.51.100.7"),
                ("x-real-ip", "198.51.100.7"),
                ("forwarded", "for=198.51.100.7"),
            ],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.echoed_one("x-forwarded-for"), Some("127.0.0.1"));
    assert_eq!(r.echoed_one("x-real-ip"), Some("127.0.0.1"));
    assert!(r.echoed("forwarded").is_empty());
    assert!(r.echoed("true-client-ip").is_empty());
    assert!(!r.body.lines().any(|l| l.starts_with("cf-")), "cf-* headers leaked:\n{}", r.body);
}

#[tokio::test]
async fn trusted_peer_supplies_the_client_address() {
    let h = start(None).await; // default trusts 127.0.0.1
    let r = h
        .get("app.test", "app.test", "/", &[("cf-connecting-ip", "203.0.113.9"), ("x-forwarded-for", "198.51.100.7")])
        .await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.echoed_one("x-forwarded-for"), Some("203.0.113.9"));
    assert_eq!(r.echoed_one("x-real-ip"), Some("203.0.113.9"));
    assert_eq!(r.echoed_one("cf-connecting-ip"), Some("203.0.113.9"));
}

#[tokio::test]
async fn websocket_upgrade_is_tunnelled() {
    let h = start(None).await;
    let stream = h.connect("ws.test", &[b"http/1.1"]).await.unwrap();
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream)).await.unwrap();
    tokio::spawn(conn.with_upgrades());
    let req = Request::get("/ws")
        .header("host", "ws.test")
        .header("connection", "Upgrade")
        .header("upgrade", "websocket")
        .body(Empty::<Bytes>::new())
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::SWITCHING_PROTOCOLS);
    assert_eq!(resp.headers().get("upgrade").unwrap(), "websocket");

    let mut io = TokioIo::new(hyper::upgrade::on(resp).await.unwrap());
    for msg in [&b"ping"[..], &b"second message"[..]] {
        io.write_all(msg).await.unwrap();
        let mut buf = vec![0u8; msg.len()];
        io.read_exact(&mut buf).await.unwrap();
        assert_eq!(buf, msg);
    }
}

#[tokio::test]
async fn upgrade_is_refused_when_websockets_are_off() {
    let h = start(None).await;
    let r = h.get("app.test", "app.test", "/ws", &[("connection", "Upgrade"), ("upgrade", "websocket")]).await;
    assert_ne!(r.status, StatusCode::SWITCHING_PROTOCOLS);
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.echoed("upgrade").is_empty(), "Upgrade must not reach the upstream");
}

#[tokio::test]
async fn upstream_down_is_bad_gateway() {
    let h = start(None).await;
    let r = h.get("down.test", "down.test", "/", &[]).await;
    assert_eq!(r.status, StatusCode::BAD_GATEWAY);
}

#[tokio::test]
async fn hsts_is_added_when_enabled() {
    let h = start(None).await;
    let r = h.get("hsts.test", "hsts.test", "/", &[]).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.headers.get("strict-transport-security").unwrap(), "max-age=63072000");
}

#[tokio::test]
async fn http2_clients_are_proxied() {
    let h = start(None).await;
    let stream = h.connect("app.test", &[b"h2"]).await.unwrap();
    assert_eq!(stream.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));
    let (mut sender, conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(stream)).await.unwrap();
    tokio::spawn(conn);
    let req = Request::get("https://app.test/h2").body(Empty::<Bytes>::new()).unwrap();
    let r = Reply::read(sender.send_request(req).await.unwrap()).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(r.echoed_one("path"), Some("/h2"));
    assert_eq!(r.echoed_one("host"), Some("app.test"));
    assert_eq!(r.echoed_one("x-forwarded-proto"), Some("https"));
}

// ---------------------------------------------------------------- redirect sites

#[tokio::test]
async fn a_redirect_rule_answers_with_its_target_and_captures() {
    let h = start(None).await;
    let r = h.get("old.test", "old.test", "/2018/09/30/a-fresh-start/?utm_source=x", &[]).await;
    assert_eq!(r.status, StatusCode::MOVED_PERMANENTLY, "{}", r.body);
    assert_eq!(r.headers["location"], "https://blog.example.com/2018/09/a-fresh-start", "the query is not copied");
    assert!(r.echoed("host").is_empty(), "nothing is proxied: {}", r.body);

    // The same over HTTP/2, where the path comes from :path.
    let stream = h.connect("old.test", &[b"h2"]).await.unwrap();
    let (mut sender, conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(stream)).await.unwrap();
    tokio::spawn(conn);
    let req = Request::get("https://old.test/2019/01/02/other").body(Empty::<Bytes>::new()).unwrap();
    let r = Reply::read(sender.send_request(req).await.unwrap()).await;
    assert_eq!(r.status, StatusCode::MOVED_PERMANENTLY, "{}", r.body);
    assert_eq!(r.headers["location"], "https://blog.example.com/2019/01/other");
}

#[tokio::test]
async fn a_redirect_rule_can_need_a_query() {
    let h = start(None).await;
    let r = h.get("old.test", "old.test", "/?utm=x&p=42", &[]).await;
    assert_eq!(r.status, StatusCode::FOUND, "the rule's own status");
    assert_eq!(r.headers["location"], "https://blog.example.com/post/archiving");
    // Another id, or none, falls through to the default.
    for path in ["/?p=421", "/"] {
        let r = h.get("old.test", "old.test", path, &[]).await;
        assert_eq!(r.status, StatusCode::MOVED_PERMANENTLY, "{path}");
        assert_eq!(r.headers["location"], "https://blog.example.com/", "{path}");
    }
}

#[tokio::test]
async fn unmatched_paths_go_to_the_default_or_get_a_404() {
    let h = start(None).await;
    let r = h.get("old.test", "old.test", "/about-me/", &[]).await;
    assert_eq!(r.status, StatusCode::MOVED_PERMANENTLY);
    assert_eq!(r.headers["location"], "https://blog.example.com/");

    let r = h.get("gone.test", "gone.test", "/kept", &[]).await;
    assert_eq!(r.status, StatusCode::PERMANENT_REDIRECT, "the site's status");
    assert_eq!(r.headers["location"], "https://example.com/kept");
    let r = h.get("gone.test", "gone.test", "/elsewhere", &[]).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    assert!(r.headers.get("location").is_none());
    assert_eq!(r.body, "not found");
}

#[tokio::test]
async fn redirect_sites_add_hsts_when_enabled() {
    let h = start(None).await;
    let r = h.get("old.test", "old.test", "/anything", &[]).await;
    assert_eq!(r.status, StatusCode::MOVED_PERMANENTLY);
    assert_eq!(r.headers["strict-transport-security"], "max-age=63072000");
    for path in ["/kept", "/elsewhere"] {
        let r = h.get("gone.test", "gone.test", path, &[]).await;
        assert!(r.headers.get("strict-transport-security").is_none(), "{path}: hsts is off");
    }
}

#[tokio::test]
async fn a_plain_http_visitor_is_sent_to_https_before_any_redirect_rule() {
    let visitor = [("cf-visitor", r#"{"scheme":"http"}"#)];
    let h = start(None).await; // default trusts 127.0.0.1
    let r = h.get("old.test", "old.test", "/2018/09/30/a-fresh-start/?x=1", &visitor).await;
    assert_eq!(r.status, StatusCode::PERMANENT_REDIRECT, "{}", r.body);
    assert_eq!(r.headers["location"], "https://old.test/2018/09/30/a-fresh-start/?x=1");
    // With force_https off, the rules answer at once.
    let r = h.get("gone.test", "gone.test", "/kept", &visitor).await;
    assert_eq!(r.headers["location"], "https://example.com/kept");

    // From an untrusted peer the header means nothing.
    let h = start(Some(vec![])).await;
    let r = h.get("old.test", "old.test", "/2018/09/30/a-fresh-start/", &visitor).await;
    assert_eq!(r.status, StatusCode::MOVED_PERMANENTLY);
    assert_eq!(r.headers["location"], "https://blog.example.com/2018/09/a-fresh-start");
}

#[tokio::test]
async fn redirect_answers_are_in_the_access_tap_so_verify_sees_them() {
    let h = start(None).await;
    let tag = ttp::verify::new_tag();
    let r = h.get("old.test", "old.test", &format!("/?{tag}&n=1"), &[]).await;
    assert_eq!(r.status, StatusCode::MOVED_PERMANENTLY);
    let e = h.served.access_tap().find(&tag).expect("the tagged request is recorded");
    assert_eq!((e.site.as_str(), e.host.as_str(), e.status), ("old", "old.test", 301));
    assert_eq!(e.path, format!("/?{tag}&n=1"));

    let r = h.get("gone.test", "gone.test", &format!("/elsewhere?{tag}&n=2"), &[]).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    let e = h.served.access_tap().find(&tag).unwrap();
    assert_eq!((e.site.as_str(), e.status), ("gone", 404), "a 404 is recorded too");
}

#[tokio::test]
async fn visits_are_counted_with_the_country_only_from_trusted_peers() {
    for (trusted, country) in [(None, "FR"), (Some(vec![]), ttp::visits::LAN)] {
        let h = start(trusted).await;
        let recorder = Arc::new(ttp::visits::Recorder::in_memory().unwrap());
        h.served.record_visits(recorder.clone());
        let visitor = [("cf-ipcountry", "FR"), ("cf-connecting-ip", "203.0.113.9")];
        h.get("app.test", "app.test", "/", &visitor).await;
        h.get("app.test", "app.test", "/again", &visitor).await;
        h.get("down.test", "down.test", "/", &visitor).await;
        let mut rows = recorder.rows(0).unwrap();
        rows.sort_by(|a, b| a.site.cmp(&b.site));
        let got: Vec<_> = rows.iter().map(|r| (r.site.as_str(), r.country.as_str(), r.class, r.count)).collect();
        assert_eq!(got, [("app", country, 2, 2), ("down", country, 5, 1)]);
        assert_eq!(h.served.access_tap().recent_for("app", 10).len(), 2);
        let errors = recorder.errors("down", 0).unwrap();
        assert!(matches!(&errors[..], [e] if matches!(&e.cause, ttp::visits::Cause::NoAnswer(w) if !w.is_empty())));
        assert!(recorder.errors("app", 0).unwrap().is_empty());
    }
}
