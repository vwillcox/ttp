//! TLS policy: one place that decides key exchange groups and protocol
//! versions, for both the listener and upstream connections.

use std::collections::HashMap;
use std::fmt;
use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use arc_swap::ArcSwap;
use rustls::crypto::CryptoProvider;
use rustls::crypto::aws_lc_rs::{self, kx_group};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::{ClientConfig, RootCertStore, ServerConfig, SupportedProtocolVersion};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};

use crate::config::{CertSource, Config, PqPolicy, TlsVersion, UpstreamTls};

/// The crypto provider for every TLS connection ttp makes or accepts.
///
/// The group list is pinned here rather than left to crate defaults, so the
/// post-quantum preference can't silently change with a dependency update.
pub fn provider(pq: PqPolicy) -> Arc<CryptoProvider> {
    let mut p = aws_lc_rs::default_provider();
    p.kx_groups = match pq {
        PqPolicy::Prefer => vec![kx_group::X25519MLKEM768, kx_group::X25519, kx_group::SECP256R1, kx_group::SECP384R1],
        PqPolicy::Require => vec![kx_group::X25519MLKEM768],
    };
    Arc::new(p)
}

fn versions(min: TlsVersion) -> &'static [&'static SupportedProtocolVersion] {
    static V13: &[&SupportedProtocolVersion] = &[&rustls::version::TLS13];
    static V12: &[&SupportedProtocolVersion] = &[&rustls::version::TLS13, &rustls::version::TLS12];
    match min {
        TlsVersion::V1_3 => V13,
        TlsVersion::V1_2 => V12,
    }
}

pub fn server_config(
    provider: Arc<CryptoProvider>,
    min_tls: TlsVersion,
    resolver: Arc<dyn ResolvesServerCert>,
) -> Result<ServerConfig> {
    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(versions(min_tls))?
        .with_no_client_auth()
        .with_cert_resolver(resolver);
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    // 0-RTT stays off (the rustls default): early data can be replayed.
    Ok(cfg)
}

/// Client config for an upstream: public roots unless a CA is given, plus an
/// optional client certificate for mutual TLS. Certificates are always verified.
pub fn upstream_client_config(provider: Arc<CryptoProvider>, tls: Option<&UpstreamTls>) -> Result<ClientConfig> {
    let default = UpstreamTls::default();
    let tls = tls.unwrap_or(&default);
    let roots = match &tls.ca {
        Some(ca) => load_roots(ca)?,
        None => RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned()),
    };
    let builder = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(versions(tls.min_tls))?
        .with_root_certificates(roots);
    let mut cfg = match (&tls.client_cert, &tls.client_key) {
        (Some(cert), Some(key)) => builder
            .with_client_auth_cert(load_certs(cert)?, load_key(key)?)
            .context("loading upstream client certificate")?,
        _ => builder.with_no_client_auth(),
    };
    cfg.enable_sni = tls.sni;
    Ok(cfg)
}

pub fn load_certs(path: &Path) -> Result<Vec<CertificateDer<'static>>> {
    let certs = CertificateDer::pem_file_iter(path)
        .with_context(|| format!("reading {}", path.display()))?
        .collect::<Result<Vec<_>, _>>()
        .with_context(|| format!("parsing {}", path.display()))?;
    if certs.is_empty() {
        bail!("no certificates in {}", path.display());
    }
    Ok(certs)
}

pub fn load_key(path: &Path) -> Result<PrivateKeyDer<'static>> {
    PrivateKeyDer::from_pem_file(path).with_context(|| format!("reading key {}", path.display()))
}

fn load_roots(path: &Path) -> Result<RootCertStore> {
    let mut roots = RootCertStore::empty();
    for cert in load_certs(path)? {
        roots.add(cert).with_context(|| format!("adding CA from {}", path.display()))?;
    }
    Ok(roots)
}

pub fn load_certified_key(provider: &CryptoProvider, cert: &Path, key: &Path) -> Result<CertifiedKey> {
    CertifiedKey::from_der(load_certs(cert)?, load_key(key)?, provider)
        .with_context(|| format!("{} does not match {}", key.display(), cert.display()))
}

/// Certificates by hostname. Lookups try the exact name, then a wildcard for
/// the parent domain.
#[derive(Default)]
pub struct CertStore {
    by_host: HashMap<String, Arc<CertifiedKey>>,
}

impl CertStore {
    pub fn insert(&mut self, host: &str, key: Arc<CertifiedKey>) {
        self.by_host.insert(host.to_ascii_lowercase(), key);
    }

    pub fn get(&self, host: &str) -> Option<Arc<CertifiedKey>> {
        let host = host.to_ascii_lowercase();
        if let Some(k) = self.by_host.get(&host) {
            return Some(k.clone());
        }
        let (_, parent) = host.split_once('.')?;
        self.by_host.get(&format!("*.{parent}")).cloned()
    }

    pub fn len(&self) -> usize {
        self.by_host.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_host.is_empty()
    }

    /// Load certificates for every enabled site. A site whose certificate
    /// is missing or can't be loaded is reported (and logged), not fatal.
    pub fn from_config(cfg: &Config, provider: &CryptoProvider) -> Result<(CertStore, Vec<String>)> {
        let mut store = CertStore::default();
        let mut missing = Vec::new();
        let cert_dir = cfg.cert_dir();
        // Only the hub's own sites need certificates here; a connector's
        // sites are served by Cloudflare's edge certificate.
        for site in cfg.sites.iter().filter(|s| s.enabled && s.connector == crate::config::HUB) {
            let (cert, key) = match &site.cert {
                CertSource::Files { cert, key } => (cert.clone(), key.clone()),
                CertSource::Acme => {
                    let dir = cert_dir.join(&site.hosts[0]);
                    let (c, k) = (dir.join("fullchain.pem"), dir.join("key.pem"));
                    if !c.exists() || !k.exists() {
                        missing.push(site.name.clone());
                        continue;
                    }
                    (c, k)
                }
            };
            let ck = match load_certified_key(provider, &cert, &key) {
                Ok(ck) => Arc::new(ck),
                Err(e) => {
                    // One damaged certificate must not take every site down.
                    tracing::warn!(site = %site.name, error = %format!("{e:#}"), "skipping site: certificate can't be loaded");
                    missing.push(site.name.clone());
                    continue;
                }
            };
            for h in &site.hosts {
                store.insert(h, ck.clone());
            }
        }
        Ok((store, missing))
    }
}

/// SNI certificate resolver whose store can be swapped at runtime (renewals).
/// Unknown names get no certificate, so the handshake fails instead of a
/// default certificate leaking which hostnames this proxy serves.
pub struct Resolver {
    store: ArcSwap<CertStore>,
}

impl Resolver {
    pub fn new(store: CertStore) -> Self {
        Resolver { store: ArcSwap::from_pointee(store) }
    }

    pub fn replace(&self, store: CertStore) {
        self.store.store(Arc::new(store));
    }
}

impl fmt::Debug for Resolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Resolver({} hosts)", self.store.load().len())
    }
}

impl ResolvesServerCert for Resolver {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.store.load().get(hello.server_name()?)
    }
}

/// What a TLS handshake negotiated, for `ttp pq-check`.
#[derive(Debug)]
pub struct Handshake {
    pub version: String,
    pub cipher_suite: String,
    pub key_exchange: String,
    pub alpn: Option<String>,
}

impl Handshake {
    pub fn is_post_quantum(&self) -> bool {
        self.key_exchange.contains("MLKEM")
    }
}

/// Connect to `addr` and report the negotiated key exchange group.
pub async fn probe(addr: &str, server_name: &str, ca: Option<&Path>, pq: PqPolicy) -> Result<Handshake> {
    use tokio::net::TcpStream;
    use tokio_rustls::TlsConnector;

    let tls = UpstreamTls { ca: ca.map(Into::into), ..Default::default() };
    let mut cfg = upstream_client_config(provider(pq), Some(&tls))?;
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let name = rustls_pki_types::ServerName::try_from(server_name.to_string())
        .with_context(|| format!("invalid server name {server_name:?}"))?;
    let tcp = TcpStream::connect(addr).await.with_context(|| format!("connecting to {addr}"))?;
    let stream = TlsConnector::from(Arc::new(cfg)).connect(name, tcp).await.context("TLS handshake failed")?;
    let conn = stream.get_ref().1;
    Ok(Handshake {
        version: conn.protocol_version().map(|v| format!("{v:?}")).unwrap_or_default(),
        cipher_suite: conn.negotiated_cipher_suite().map(|c| format!("{:?}", c.suite())).unwrap_or_default(),
        key_exchange: conn.negotiated_key_exchange_group().map(|g| format!("{:?}", g.name())).unwrap_or_default(),
        alpn: conn.alpn_protocol().map(|p| String::from_utf8_lossy(p).into_owned()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn post_quantum_group_comes_first() {
        let prefer = provider(PqPolicy::Prefer);
        assert_eq!(format!("{:?}", prefer.kx_groups[0].name()), "X25519MLKEM768");
        assert!(prefer.kx_groups.len() > 1, "prefer keeps classical fallbacks");
        let require = provider(PqPolicy::Require);
        assert_eq!(require.kx_groups.len(), 1);
        assert_eq!(format!("{:?}", require.kx_groups[0].name()), "X25519MLKEM768");
    }

    #[test]
    fn wildcard_lookup_matches_one_label() {
        let p = provider(PqPolicy::Prefer);
        let key = rcgen::generate_simple_self_signed(vec!["*.example.com".into()]).unwrap();
        let ck = CertifiedKey::from_der(
            vec![key.cert.der().clone()],
            PrivateKeyDer::try_from(key.signing_key.serialize_der()).unwrap(),
            &p,
        )
        .unwrap();
        let mut store = CertStore::default();
        store.insert("*.example.com", Arc::new(ck));
        assert!(store.get("App.Example.com").is_some());
        assert!(store.get("a.b.example.com").is_none());
        assert!(store.get("example.com").is_none());
    }
}
