//! What the dashboard shows, gathered from the config, certificate files,
//! rollback files and (cached) Cloudflare API calls. Nothing here holds or
//! returns a secret value.

use std::path::{Path, PathBuf};
use std::time::SystemTime;

use crate::acme;
use crate::cloudflare::{self, Change, Client, LiveState, Tunnel};
use crate::config::{CertSource, Config, Exposure, HUB, Site};

/// A certificate's state, as the dashboard shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CertState {
    Valid {
        expires: String,
        days: u64,
    },
    Expiring {
        expires: String,
        days: u64,
    },
    Expired {
        expires: String,
    },
    Missing,
    Unreadable(String),
    /// The site is on another connector: its cloudflared goes straight to
    /// the upstream, so ttp issues no certificate. Public visitors see
    /// Cloudflare's edge certificate when the site is exposed through it.
    Edge {
        connector: String,
        cloudflare: bool,
    },
}

/// Certificates expiring within this many days are flagged.
pub const EXPIRY_WARNING_DAYS: u64 = 14;

pub fn cert_state(cfg: &Config, site: &Site) -> CertState {
    if site.connector != HUB {
        return CertState::Edge {
            connector: site.connector.clone(),
            cloudflare: site.exposure == Exposure::Cloudflare,
        };
    }
    let path = match &site.cert {
        CertSource::Acme => acme::cert_paths(cfg, site).0,
        CertSource::Files { cert, .. } => cert.clone(),
    };
    if !path.exists() {
        return CertState::Missing;
    }
    match acme::read_leaf(&path).and_then(|c| acme::cert_info(&c)) {
        Ok(info) => {
            let expires = date_only(&acme::fmt_time(info.not_after));
            match info.not_after.duration_since(SystemTime::now()) {
                Ok(left) => {
                    let days = left.as_secs() / 86_400;
                    if days < EXPIRY_WARNING_DAYS {
                        CertState::Expiring { expires, days }
                    } else {
                        CertState::Valid { expires, days }
                    }
                }
                Err(_) => CertState::Expired { expires },
            }
        }
        Err(e) => CertState::Unreadable(format!("{e:#}")),
    }
}

fn date_only(s: &str) -> String {
    s.get(..10).unwrap_or(s).to_owned()
}

pub fn exposure_label(e: Exposure) -> &'static str {
    match e {
        Exposure::Cloudflare => "cloudflare",
        Exposure::Vps => "vps",
        Exposure::Lan => "lan",
    }
}

/// Totals for the dashboard header.
pub struct Summary {
    pub sites: usize,
    pub enabled: usize,
    pub cloudflare: usize,
    pub vps: usize,
    pub lan: usize,
    /// Certificates ttp is responsible for: enabled sites on the hub.
    pub certs_total: usize,
    pub certs_ok: usize,
    pub certs_expiring: usize,
    pub certs_bad: usize,
    pub certs_missing: usize,
    /// Enabled sites on other connectors, which need no ttp certificate.
    pub certs_edge: usize,
    pub uses_hub_tunnel: bool,
}

pub fn summary(cfg: &Config, certs: &[CertState]) -> Summary {
    let count = |e| cfg.sites.iter().filter(|s| s.exposure == e).count();
    let mut s = Summary {
        sites: cfg.sites.len(),
        enabled: cfg.sites.iter().filter(|s| s.enabled).count(),
        cloudflare: count(Exposure::Cloudflare),
        vps: count(Exposure::Vps),
        lan: count(Exposure::Lan),
        certs_total: 0,
        certs_ok: 0,
        certs_expiring: 0,
        certs_bad: 0,
        certs_missing: 0,
        certs_edge: 0,
        uses_hub_tunnel: cfg
            .sites
            .iter()
            .any(|s| s.enabled && s.exposure == Exposure::Cloudflare && s.connector == HUB),
    };
    for (site, c) in cfg.sites.iter().zip(certs) {
        if !site.enabled {
            continue;
        }
        if !matches!(c, CertState::Edge { .. }) {
            s.certs_total += 1;
        }
        match c {
            CertState::Edge { .. } => s.certs_edge += 1,
            CertState::Valid { .. } => s.certs_ok += 1,
            CertState::Expiring { .. } => s.certs_expiring += 1,
            CertState::Expired { .. } | CertState::Unreadable(_) => s.certs_bad += 1,
            CertState::Missing => s.certs_missing += 1,
        }
    }
    s
}

/// How a plan line reads in the diff-style list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlanKind {
    Add,
    Change,
    Remove,
}

#[derive(Debug, Clone)]
pub struct PlanLine {
    pub kind: PlanKind,
    pub text: String,
    /// The hostname a DNS or Access change is about (None: tunnel-wide).
    pub host: Option<String>,
}

pub fn plan_line(c: &Change) -> PlanLine {
    let kind = match c {
        Change::CreateTunnel { .. } | Change::CreateAccessApp { .. } | Change::CreateCname { .. } => PlanKind::Add,
        Change::RemoveAccessApp { .. } | Change::DeleteCname { .. } => PlanKind::Remove,
        _ => PlanKind::Change,
    };
    PlanLine { kind, text: c.to_string(), host: crate::ops::change_host(c).map(str::to_owned) }
}

pub struct AccessAppView {
    pub name: String,
    pub domain: String,
    pub emails: Vec<String>,
}

pub struct ConnectorPlan {
    pub connector: String,
    pub result: Result<Vec<PlanLine>, String>,
}

pub struct CfData {
    pub account: String,
    pub zones: Vec<(String, String)>,
    pub tunnels: Vec<Tunnel>,
    pub access_apps: Vec<AccessAppView>,
    pub plans: Vec<ConnectorPlan>,
    pub fetched_at: SystemTime,
}

/// The Cloudflare page's data, or why there isn't any.
pub enum CfView {
    NoToken(String),
    Error(String),
    Ready(CfData),
}

impl CfView {
    /// The hub tunnel's status for the dashboard header: (state, label, detail).
    /// state is one of ok, warn, bad, none.
    pub fn tunnel_status(&self, cfg: &Config) -> (&'static str, String, String) {
        let name = cfg.cloudflare.tunnel_name(HUB);
        match self {
            CfView::NoToken(_) => ("none", "no API token".into(), "add one with ttp secret set cloudflare".into()),
            CfView::Error(e) => ("bad", "can't reach Cloudflare".into(), e.clone()),
            CfView::Ready(d) => match d.tunnels.iter().find(|t| t.name == name) {
                None => ("none", "not created".into(), name),
                Some(t) => {
                    let status = t.status.clone().unwrap_or_else(|| "unknown".into());
                    let state = match status.as_str() {
                        "healthy" => "ok",
                        "degraded" => "warn",
                        "inactive" => "none",
                        _ => "bad",
                    };
                    (state, status, name)
                }
            },
        }
    }
}

/// The hub tunnel for the dashboard header, from what this machine knows:
/// (state, label, detail), state one of ok, warn, bad, none.
pub fn local_tunnel_status(t: &crate::hub::TunnelStatus) -> (&'static str, String, String) {
    let name = t.tunnel.clone();
    if !t.needed && !t.running {
        return ("none", "not used".into(), format!("{name}: no hub site is published through it"));
    }
    if !t.running {
        let why = t.error.clone().unwrap_or_else(|| "cloudflared isn't running".into());
        return ("bad", "not running".into(), format!("{name}: {why}"));
    }
    match (t.checked, t.ready_connections) {
        (None, _) => ("warn", "starting".into(), format!("{name}: cloudflared is starting")),
        (Some(_), 0) => {
            ("warn", "no connections".into(), format!("{name}: no edge connections yet; cloudflared keeps retrying"))
        }
        (Some(_), n) => ("ok", "connected".into(), format!("{name}: {n} edge connections")),
    }
}

/// Fetch everything the Cloudflare page shows. GET requests only.
pub async fn fetch_cloudflare(cfg: &Config) -> CfView {
    // The token is read once; a keychain prompt nobody has answered gives an
    // error after a bounded wait instead of hanging the page.
    let client = match crate::cloudflare::TokenLoader::keychain().client().await {
        Ok(c) => c,
        Err(e) => {
            return match e.downcast_ref::<crate::cloudflare::TokenError>() {
                Some(crate::cloudflare::TokenError::Failed(msg)) => CfView::NoToken(msg.clone()),
                _ => CfView::Error(format!("{e:#}")),
            };
        }
    };
    match fetch_with(&client, cfg).await {
        Ok(d) => CfView::Ready(d),
        Err(e) => CfView::Error(format!("{e:#}")),
    }
}

async fn fetch_with(client: &Client, cfg: &Config) -> anyhow::Result<CfData> {
    let account = client.account_id(&cfg.cloudflare).await?;
    let zones = client.zones().await?.iter().map(|z| (z.name.clone(), z.id.clone())).collect();
    let tunnels = client.tunnels(&account).await?;
    let access_apps = client
        .access_apps(&account)
        .await?
        .into_iter()
        .filter(|a| a.name.starts_with("ttp: "))
        .map(|a| AccessAppView {
            emails: a.allowed_emails(),
            domain: a.domain.clone().unwrap_or_default(),
            name: a.name,
        })
        .collect();
    let mut plans = Vec::new();
    let connectors = std::iter::once(HUB.to_owned()).chain(cfg.connectors.iter().map(|c| c.name.clone()));
    for connector in connectors {
        let result = match LiveState::fetch(client, cfg, &connector).await {
            Ok(live) => cloudflare::plan(cfg, &connector, &live)
                .map(|changes| changes.iter().map(plan_line).collect())
                .map_err(|e| format!("{e:#}")),
            Err(e) => Err(format!("{e:#}")),
        };
        plans.push(ConnectorPlan { connector, result });
    }
    Ok(CfData { account, zones, tunnels, access_apps, plans, fetched_at: SystemTime::now() })
}

pub struct RollbackEntry {
    pub path: PathBuf,
    pub file: String,
    pub result: Result<cloudflare::RollbackFile, String>,
}

/// Rollback files, newest first.
pub fn rollbacks(dir: &Path) -> Vec<RollbackEntry> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out: Vec<RollbackEntry> = entries
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "json"))
        .map(|path| RollbackEntry {
            file: path.file_name().map(|f| f.to_string_lossy().into_owned()).unwrap_or_default(),
            result: cloudflare::apply::read_rollback(&path).map_err(|e| format!("{e:#}")),
            path,
        })
        .collect();
    out.sort_by(|a, b| b.file.cmp(&a.file));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_cert(dir: &Path, host: &str, days_left: i64) {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params = rcgen::CertificateParams::new(vec![host.to_owned()]).unwrap();
        let now = time::OffsetDateTime::now_utc();
        params.not_before = now - time::Duration::days(30);
        params.not_after = now + time::Duration::days(days_left) + time::Duration::hours(1);
        let cert = params.self_signed(&key).unwrap();
        let d = dir.join(host);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("fullchain.pem"), cert.pem()).unwrap();
        std::fs::write(d.join("key.pem"), key.serialize_pem()).unwrap();
    }

    fn cfg(dir: &Path, hosts: &[&str]) -> Config {
        let sites = hosts
            .iter()
            .map(|h| {
                toml::from_str(&format!(
                    "name = {:?}\nhosts = [{h:?}]\nupstream = \"http://127.0.0.1:1\"",
                    h.replace('.', "-")
                ))
                .unwrap()
            })
            .collect();
        let mut cfg = Config { sites, ..Default::default() };
        cfg.server.cert_dir = Some(dir.to_owned());
        cfg
    }

    #[test]
    fn classifies_certificates() {
        let dir = tempfile::tempdir().unwrap();
        write_cert(dir.path(), "ok.example", 40);
        write_cert(dir.path(), "soon.example", 5);
        write_cert(dir.path(), "old.example", -2);
        std::fs::create_dir_all(dir.path().join("junk.example")).unwrap();
        std::fs::write(dir.path().join("junk.example/fullchain.pem"), b"not a cert").unwrap();
        let mut c = cfg(
            dir.path(),
            &["ok.example", "soon.example", "old.example", "junk.example", "none.example", "pi.example", "off.example"],
        );
        c.connectors = vec![crate::config::Connector { name: "pi".into(), description: None }];
        c.sites[5].connector = "pi".into();
        c.sites[5].exposure = Exposure::Cloudflare;
        c.sites[6].enabled = false;
        c.validate().unwrap();
        let states: Vec<_> = c.sites.iter().map(|s| cert_state(&c, s)).collect();
        assert!(matches!(states[0], CertState::Valid { days: 40, .. }), "{:?}", states[0]);
        assert!(matches!(states[1], CertState::Expiring { days: 5, .. }), "{:?}", states[1]);
        assert!(matches!(states[2], CertState::Expired { .. }), "{:?}", states[2]);
        assert!(matches!(states[3], CertState::Unreadable(_)), "{:?}", states[3]);
        assert_eq!(states[4], CertState::Missing);
        assert_eq!(states[5], CertState::Edge { connector: "pi".into(), cloudflare: true });
        assert_eq!(states[6], CertState::Missing);
        let s = summary(&c, &states);
        // The pi site and the disabled site count in neither total.
        assert_eq!((s.certs_total, s.certs_ok, s.certs_expiring, s.certs_bad, s.certs_missing), (5, 1, 1, 2, 1));
        assert_eq!(s.certs_edge, 1);
        assert_eq!((s.sites, s.enabled, s.lan, s.cloudflare), (7, 6, 6, 1));
        assert!(!s.uses_hub_tunnel);
    }

    #[test]
    fn missing_rollback_dir_is_empty() {
        assert!(rollbacks(Path::new("/nonexistent/ttp/rollback")).is_empty());
    }
}
