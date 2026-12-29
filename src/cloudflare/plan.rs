//! Work out what has to change at Cloudflare for one connector's tunnel,
//! from the config and the live state. Pure: no API calls happen here.

use std::collections::{BTreeMap, HashSet};
use std::fmt;

use anyhow::{Context, Result, bail};

use super::{AccessApp, Client, DnsRecord, IngressRule, Tunnel, Zone, access_app_name, zone_for_host};
use crate::config::{Config, Exposure, HUB, Site};

/// What Cloudflare looks like now, for the hosts a plan cares about.
#[derive(Debug, Clone, Default)]
pub struct LiveState {
    pub account_id: String,
    pub zones: Vec<Zone>,
    /// The connector's tunnel, if it exists.
    pub tunnel: Option<Tunnel>,
    /// Its current ingress rules (without the catch-all).
    pub ingress: Vec<IngressRule>,
    /// Records at each planned host's exact name.
    pub records: BTreeMap<String, Vec<DnsRecord>>,
    pub access_apps: Vec<AccessApp>,
    /// Every CNAME, in any zone, that points at the tunnel: (zone ID, record).
    /// Used to find records left behind by removed sites.
    pub tunnel_cnames: Vec<(String, DnsRecord)>,
}

impl LiveState {
    /// Fetch everything [`plan`] needs. Read-only.
    pub async fn fetch(client: &Client, cfg: &Config, connector: &str) -> Result<LiveState> {
        let account_id = client.account_id(&cfg.cloudflare).await?;
        let zones = client.zones().await?.to_vec();
        let tunnel = client.find_tunnel(&account_id, &cfg.cloudflare.tunnel_name(connector)).await?;
        let ingress = match &tunnel {
            Some(t) => client.tunnel_ingress(&account_id, &t.id).await?,
            None => Vec::new(),
        };
        let sites = planned_sites(cfg, connector);
        let mut records = BTreeMap::new();
        for host in sites.iter().flat_map(|s| s.hosts.iter()) {
            // Hosts outside every zone are left out; plan() reports them.
            if let Some(zone) = zone_for_host(&zones, host) {
                records.insert(host.clone(), client.dns_records(&zone.id, host).await?);
            }
        }
        let access_apps = match client.access_apps(&account_id).await {
            Ok(apps) => apps,
            Err(e) if !sites.iter().any(|s| s.access) => {
                tracing::warn!(error = %format!("{e:#}"), "couldn't list Access apps; no site needs one");
                Vec::new()
            }
            Err(e) => return Err(e.context("listing Access applications")),
        };
        let mut tunnel_cnames = Vec::new();
        if let Some(t) = &tunnel {
            let target = t.cname_target();
            for zone in &zones {
                for r in client.cnames_to(&zone.id, &target).await? {
                    tunnel_cnames.push((zone.id.clone(), r));
                }
            }
        }
        Ok(LiveState { account_id, zones, tunnel, ingress, records, access_apps, tunnel_cnames })
    }
}

/// One change to make at Cloudflare. DNS changes name the tunnel rather than
/// its CNAME target, because a tunnel created by the same plan has no ID yet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change {
    CreateTunnel {
        name: String,
    },
    SetIngress {
        tunnel: String,
        rules: Vec<IngressRule>,
    },
    CreateAccessApp {
        host: String,
        emails: Vec<String>,
    },
    UpdateAccessApp {
        app_id: String,
        host: String,
        emails: Vec<String>,
    },
    RemoveAccessApp {
        app_id: String,
        host: String,
    },
    /// No address or CNAME record exists yet: add a proxied CNAME.
    CreateCname {
        zone_id: String,
        host: String,
        tunnel: String,
    },
    /// The cutover: existing records are saved for rollback, then replaced
    /// by a proxied CNAME to the tunnel.
    ReplaceWithCname {
        zone_id: String,
        host: String,
        tunnel: String,
        old: Vec<DnsRecord>,
    },
    /// A proxied CNAME to this tunnel whose host no enabled site uses any
    /// more. Saved for rollback, then deleted. Nothing else is ever deleted.
    DeleteCname {
        zone_id: String,
        host: String,
        tunnel: String,
        record: DnsRecord,
    },
}

impl Change {
    /// Execution order: tunnel, ingress, Access (so a login is in place
    /// before traffic arrives), DNS last.
    pub fn stage(&self) -> u8 {
        match self {
            Change::CreateTunnel { .. } => 0,
            Change::SetIngress { .. } => 1,
            Change::CreateAccessApp { .. } | Change::UpdateAccessApp { .. } => 2,
            Change::CreateCname { .. } | Change::ReplaceWithCname { .. } | Change::DeleteCname { .. } => 3,
            // Removing a login only once traffic no longer depends on it is
            // not knowable here; do it last.
            Change::RemoveAccessApp { .. } => 4,
        }
    }

    pub fn is_dns(&self) -> bool {
        matches!(self, Change::CreateCname { .. } | Change::ReplaceWithCname { .. } | Change::DeleteCname { .. })
    }
}

impl fmt::Display for Change {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Change::CreateTunnel { name } => write!(f, "create tunnel {name} (remotely managed)"),
            Change::SetIngress { tunnel, rules } => {
                write!(f, "set tunnel {tunnel} ingress: ")?;
                if rules.is_empty() {
                    f.write_str("(no sites)")?;
                }
                for (i, r) in rules.iter().enumerate() {
                    write!(f, "{}{r}", if i > 0 { "; " } else { "" })?;
                }
                f.write_str("; everything else → 404")
            }
            Change::CreateAccessApp { host, emails } => {
                write!(f, "create Access login for {host} (email one-time PIN; allows {})", emails.join(", "))
            }
            Change::UpdateAccessApp { host, emails, .. } => {
                write!(f, "update Access login for {host} to allow {}", emails.join(", "))
            }
            Change::RemoveAccessApp { host, .. } => write!(f, "remove ttp's Access login for {host}"),
            Change::CreateCname { host, tunnel, .. } => {
                write!(f, "DNS {host}: create proxied CNAME → tunnel {tunnel}")
            }
            Change::ReplaceWithCname { host, tunnel, old, .. } => {
                let old: Vec<String> = old.iter().map(|r| r.to_string()).collect();
                write!(
                    f,
                    "DNS {host}: REPLACE {} with proxied CNAME → tunnel {tunnel} (old records saved for rollback first)",
                    old.join(", ")
                )
            }
            Change::DeleteCname { host, tunnel, .. } => write!(
                f,
                "DNS {host}: DELETE proxied CNAME → tunnel {tunnel} (no enabled site uses it; saved for rollback first)"
            ),
        }
    }
}

/// Enabled sites with exposure = cloudflare served by this connector.
fn planned_sites<'a>(cfg: &'a Config, connector: &str) -> Vec<&'a Site> {
    cfg.sites.iter().filter(|s| s.enabled && s.exposure == Exposure::Cloudflare && s.connector == connector).collect()
}

/// Where cloudflared sends a site's traffic.
fn ingress_for(cfg: &Config, site: &Site, host: &str) -> Result<IngressRule> {
    if site.connector == HUB {
        let addr = cfg
            .server
            .listen
            .iter()
            .find(|a| a.ip().is_loopback())
            .context("server.listen has no loopback address for cloudflared to reach ttp on")?;
        return Ok(IngressRule {
            hostname: host.to_owned(),
            service: format!("https://{addr}"),
            origin_server_name: Some(host.to_owned()),
        });
    }
    if let Some(t) = &site.upstream_tls
        && (t.client_cert.is_some() || t.ca.is_some())
    {
        bail!(
            "site {:?}: cloudflared on connector {:?} can't use upstream_tls certificates; \
             serve it from the hub instead",
            site.name,
            site.connector
        );
    }
    Ok(IngressRule {
        hostname: host.to_owned(),
        service: site.upstream.clone(),
        origin_server_name: site.upstream_tls.as_ref().and_then(|t| t.server_name.clone()),
    })
}

/// The changes that bring Cloudflare in line with the config for one
/// connector. Only hosts of the planned sites are looked at; records of any
/// other name are never touched.
pub fn plan(cfg: &Config, connector: &str, live: &LiveState) -> Result<Vec<Change>> {
    let sites = planned_sites(cfg, connector);
    let tunnel_name = cfg.cloudflare.tunnel_name(connector);
    if let Some(t) = &live.tunnel
        && t.name != tunnel_name
    {
        bail!("live tunnel is {:?}, expected {tunnel_name:?}", t.name);
    }
    let mut changes = Vec::new();

    let mut rules = Vec::new();
    for site in &sites {
        for host in &site.hosts {
            rules.push(ingress_for(cfg, site, host)?);
        }
    }
    if live.tunnel.is_none() {
        if rules.is_empty() {
            return Ok(changes);
        }
        changes.push(Change::CreateTunnel { name: tunnel_name.clone() });
    }
    if live.tunnel.is_none() || live.ingress != rules {
        changes.push(Change::SetIngress { tunnel: tunnel_name.clone(), rules });
    }

    let mut emails = cfg.cloudflare.access_emails.clone();
    emails.sort();
    emails.dedup();
    for site in &sites {
        for host in &site.hosts {
            let ours = live
                .access_apps
                .iter()
                .find(|a| a.owned_by_ttp() && (a.domain.as_deref() == Some(host) || a.name == access_app_name(host)));
            match (site.access, ours) {
                (true, None) => changes.push(Change::CreateAccessApp { host: host.clone(), emails: emails.clone() }),
                (true, Some(app)) if app.allowed_emails() != emails => changes.push(Change::UpdateAccessApp {
                    app_id: app.id.clone(),
                    host: host.clone(),
                    emails: emails.clone(),
                }),
                (false, Some(app)) => {
                    changes.push(Change::RemoveAccessApp { app_id: app.id.clone(), host: host.clone() })
                }
                _ => {}
            }
        }
    }
    // ttp's own logins for hosts that no enabled site has any more.
    let enabled_hosts: HashSet<&str> =
        cfg.sites.iter().filter(|s| s.enabled).flat_map(|s| s.hosts.iter().map(String::as_str)).collect();
    for app in live.access_apps.iter().filter(|a| a.owned_by_ttp()) {
        let host = app.domain.clone().unwrap_or_else(|| app.name.trim_start_matches("ttp: ").to_owned());
        if !enabled_hosts.contains(host.as_str()) {
            changes.push(Change::RemoveAccessApp { app_id: app.id.clone(), host });
        }
    }

    let target = live.tunnel.as_ref().map(Tunnel::cname_target);
    for site in &sites {
        for host in &site.hosts {
            let zone = zone_for_host(&live.zones, host).with_context(|| {
                format!("site {:?}: no Cloudflare zone this token can edit contains {host}", site.name)
            })?;
            let existing = live.records.get(host).map(Vec::as_slice).unwrap_or_default();
            let apex = host == &zone.name;
            if !apex && let Some(other) = existing.iter().find(|r| !r.is_address_or_cname()) {
                bail!(
                    "{host} also has a {} record; a CNAME can't share its name. Move or remove it first",
                    other.record_type
                );
            }
            let addr: Vec<DnsRecord> = existing.iter().filter(|r| r.is_address_or_cname()).cloned().collect();
            let already = matches!(addr.as_slice(), [r] if r.record_type == "CNAME"
                && Some(&r.content) == target.as_ref()
                && r.proxied == Some(true));
            if already {
                continue;
            }
            let (zone_id, host, tunnel) = (zone.id.clone(), host.clone(), tunnel_name.clone());
            changes.push(if addr.is_empty() {
                Change::CreateCname { zone_id, host, tunnel }
            } else {
                Change::ReplaceWithCname { zone_id, host, tunnel, old: addr }
            });
        }
    }

    // CNAMEs to this tunnel that no enabled site of this connector uses.
    // A host now served by another connector is left alone: that
    // connector's plan replaces the record, without a gap.
    if let Some(target) = &target {
        let planned: HashSet<&str> = sites.iter().flat_map(|s| s.hosts.iter().map(String::as_str)).collect();
        let elsewhere: HashSet<&str> = cfg
            .sites
            .iter()
            .filter(|s| s.enabled && s.exposure == Exposure::Cloudflare && s.connector != connector)
            .flat_map(|s| s.hosts.iter().map(String::as_str))
            .collect();
        for (zone_id, r) in &live.tunnel_cnames {
            let ours = r.record_type == "CNAME" && r.content.eq_ignore_ascii_case(target) && r.proxied == Some(true);
            let name = r.name.to_ascii_lowercase();
            if ours && !planned.contains(name.as_str()) && !elsewhere.contains(name.as_str()) {
                changes.push(Change::DeleteCname {
                    zone_id: zone_id.clone(),
                    host: name,
                    tunnel: tunnel_name.clone(),
                    record: r.clone(),
                });
            }
        }
    }

    changes.sort_by_key(Change::stage);
    Ok(changes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Connector, UpstreamTls};

    fn site(name: &str, hosts: &[&str], upstream: &str, connector: &str) -> Site {
        let hosts: Vec<String> = hosts.iter().map(|h| format!("{h:?}")).collect();
        toml::from_str(&format!(
            "name = {name:?}\nhosts = [{}]\nupstream = {upstream:?}\nexposure = \"cloudflare\"\nconnector = {connector:?}",
            hosts.join(", ")
        ))
        .unwrap()
    }

    fn cfg(sites: Vec<Site>) -> Config {
        let cfg = Config {
            sites,
            connectors: vec![Connector { name: "pi".into(), description: None }],
            ..Default::default()
        };
        cfg.validate().unwrap();
        cfg
    }

    fn rec(id: &str, name: &str, t: &str, content: &str, proxied: bool) -> DnsRecord {
        DnsRecord {
            id: id.into(),
            name: name.into(),
            record_type: t.into(),
            content: content.into(),
            proxied: Some(proxied),
            ttl: 1,
            comment: None,
        }
    }

    fn live(records: &[(&str, Vec<DnsRecord>)]) -> LiveState {
        LiveState {
            account_id: "acc".into(),
            zones: vec![Zone { id: "z1".into(), name: "example.com".into(), status: None, account: None }],
            records: records.iter().map(|(h, r)| (h.to_string(), r.clone())).collect(),
            ..Default::default()
        }
    }

    fn tunnel() -> Tunnel {
        Tunnel { id: "t-123".into(), name: "ttp-hub".into(), status: None }
    }

    #[test]
    fn new_tunnel_and_fresh_host() {
        let cfg = cfg(vec![site("app", &["app.example.com"], "http://127.0.0.1:3100", "hub")]);
        let changes = plan(&cfg, HUB, &live(&[("app.example.com", vec![])])).unwrap();
        assert_eq!(changes.len(), 3, "{changes:#?}");
        assert_eq!(changes[0], Change::CreateTunnel { name: "ttp-hub".into() });
        let Change::SetIngress { rules, .. } = &changes[1] else { panic!() };
        assert_eq!(rules[0].service, "https://127.0.0.1:8443");
        assert_eq!(rules[0].origin_server_name.as_deref(), Some("app.example.com"));
        assert!(matches!(&changes[2], Change::CreateCname { host, zone_id, .. }
            if host == "app.example.com" && zone_id == "z1"));
    }

    #[test]
    fn existing_records_are_replaced_and_kept_for_rollback() {
        let cfg = cfg(vec![site("app", &["app.example.com"], "http://127.0.0.1:3100", "hub")]);
        let old = vec![
            rec("r1", "app.example.com", "A", "203.0.113.9", true),
            rec("r2", "app.example.com", "AAAA", "2001:db8::9", true),
        ];
        let mut state = live(&[("app.example.com", old.clone())]);
        state.tunnel = Some(tunnel());
        let changes = plan(&cfg, HUB, &state).unwrap();
        let dns: Vec<&Change> = changes.iter().filter(|c| c.is_dns()).collect();
        assert_eq!(dns.len(), 1);
        assert_eq!(
            dns[0],
            &Change::ReplaceWithCname {
                zone_id: "z1".into(),
                host: "app.example.com".into(),
                tunnel: "ttp-hub".into(),
                old,
            }
        );
        assert!(dns[0].to_string().contains("REPLACE A 203.0.113.9 (proxied), AAAA 2001:db8::9 (proxied)"));
    }

    #[test]
    fn nothing_to_do_when_already_in_place() {
        let cfg = cfg(vec![site("app", &["app.example.com"], "http://127.0.0.1:3100", "hub")]);
        let mut state =
            live(&[("app.example.com", vec![rec("r1", "app.example.com", "CNAME", "t-123.cfargotunnel.com", true)])]);
        state.tunnel = Some(tunnel());
        state.ingress = vec![IngressRule {
            hostname: "app.example.com".into(),
            service: "https://127.0.0.1:8443".into(),
            origin_server_name: Some("app.example.com".into()),
        }];
        assert!(plan(&cfg, HUB, &state).unwrap().is_empty());

        // An unproxied CNAME to the right tunnel still needs replacing.
        state.records.get_mut("app.example.com").unwrap()[0].proxied = Some(false);
        assert_eq!(plan(&cfg, HUB, &state).unwrap().len(), 1);
    }

    #[test]
    fn only_planned_sites_are_touched() {
        let mut lan = site("lan", &["lan.example.com"], "http://10.0.0.5:80", "hub");
        lan.exposure = Exposure::Lan;
        let mut off = site("off", &["off.example.com"], "http://10.0.0.5:81", "hub");
        off.enabled = false;
        let pi = site("blog", &["blog.example.com"], "http://127.0.0.1:8081", "pi");
        let cfg = cfg(vec![lan, off, pi]);
        let changes = plan(&cfg, HUB, &live(&[])).unwrap();
        assert!(changes.is_empty(), "no hub sites means no hub tunnel: {changes:#?}");

        let changes = plan(&cfg, "pi", &live(&[])).unwrap();
        let hosts: Vec<String> = changes
            .iter()
            .filter_map(|c| match c {
                Change::CreateCname { host, .. } => Some(host.clone()),
                _ => None,
            })
            .collect();
        assert_eq!(hosts, vec!["blog.example.com"]);
        let Change::SetIngress { tunnel, rules } = &changes[1] else { panic!() };
        assert_eq!(tunnel, "ttp-pi");
        assert_eq!(rules[0].service, "http://127.0.0.1:8081", "connector sites go straight to the upstream");
        assert_eq!(rules[0].origin_server_name, None);
    }

    #[test]
    fn cnames_of_removed_hosts_are_deleted_and_nothing_else() {
        let pi = site("blog", &["blog.example.com"], "http://127.0.0.1:8081", "pi");
        let mut off = site("old", &["old.example.com"], "http://127.0.0.1:2", "hub");
        off.enabled = false;
        let cfg = cfg(vec![site("app", &["app.example.com"], "http://127.0.0.1:3100", "hub"), off, pi]);
        let to_tunnel = |id: &str, name: &str| rec(id, name, "CNAME", "t-123.cfargotunnel.com", true);
        let mut state = live(&[("app.example.com", vec![to_tunnel("r1", "app.example.com")])]);
        state.tunnel = Some(tunnel());
        state.ingress = vec![IngressRule {
            hostname: "app.example.com".into(),
            service: "https://127.0.0.1:8443".into(),
            origin_server_name: Some("app.example.com".into()),
        }];
        state.tunnel_cnames = vec![
            ("z1".into(), to_tunnel("r1", "app.example.com")),  // still in use
            ("z1".into(), to_tunnel("r2", "gone.example.com")), // removed from the config
            ("z1".into(), to_tunnel("r3", "old.example.com")),  // site disabled
            ("z1".into(), to_tunnel("r4", "blog.example.com")), // moving to the pi: its plan replaces it
            ("z1".into(), rec("r5", "dns-only.example.com", "CNAME", "t-123.cfargotunnel.com", false)),
            ("z1".into(), rec("r6", "other.example.com", "CNAME", "t-999.cfargotunnel.com", true)),
        ];
        let changes = plan(&cfg, HUB, &state).unwrap();
        let deleted: Vec<&str> = changes
            .iter()
            .filter_map(|c| match c {
                Change::DeleteCname { host, record, zone_id, tunnel } => {
                    assert_eq!((zone_id.as_str(), tunnel.as_str()), ("z1", "ttp-hub"));
                    assert_eq!(&record.name, host);
                    Some(host.as_str())
                }
                _ => None,
            })
            .collect();
        assert_eq!(deleted, vec!["gone.example.com", "old.example.com"], "{changes:#?}");
        let gone = changes.iter().find(|c| matches!(c, Change::DeleteCname { .. })).unwrap();
        assert!(gone.is_dns() && gone.stage() == 3);
        assert!(gone.to_string().starts_with("DNS gone.example.com: DELETE proxied CNAME → tunnel ttp-hub"));
    }

    #[test]
    fn ttps_logins_for_removed_hosts_are_removed() {
        let cfg = cfg(vec![site("app", &["app.example.com"], "http://127.0.0.1:3100", "hub")]);
        let app = |id: &str, name: &str, domain: &str| AccessApp {
            id: id.into(),
            name: name.into(),
            domain: Some(domain.into()),
            app_type: Some("self_hosted".into()),
            aud: None,
            policies: vec![],
        };
        let mut state = live(&[("app.example.com", vec![])]);
        state.access_apps = vec![
            app("a1", "ttp: gone.example.com", "gone.example.com"),
            app("a2", "Someone else's", "elsewhere.example.com"),
        ];
        let changes = plan(&cfg, HUB, &state).unwrap();
        let removed: Vec<&Change> = changes.iter().filter(|c| matches!(c, Change::RemoveAccessApp { .. })).collect();
        assert_eq!(removed, vec![&Change::RemoveAccessApp { app_id: "a1".into(), host: "gone.example.com".into() }]);
    }

    #[test]
    fn connector_sites_cannot_use_client_certificates() {
        let mut s = site("rob", &["rob.example.com"], "https://127.0.0.1:8783", "pi");
        s.upstream_tls = Some(UpstreamTls {
            client_cert: Some("/c.pem".into()),
            client_key: Some("/k.pem".into()),
            ..Default::default()
        });
        let cfg = cfg(vec![s]);
        let err = plan(&cfg, "pi", &live(&[])).unwrap_err().to_string();
        assert!(err.contains("serve it from the hub"), "{err}");
    }

    #[test]
    fn cname_conflicts_are_refused_except_at_the_apex() {
        let cfg1 = cfg(vec![site("a", &["a.example.com"], "http://127.0.0.1:1", "hub")]);
        let state = live(&[("a.example.com", vec![rec("r1", "a.example.com", "TXT", "\"v=spf1 -all\"", false)])]);
        assert!(plan(&cfg1, HUB, &state).unwrap_err().to_string().contains("TXT record"));

        let cfg2 = cfg(vec![site("apex", &["example.com"], "http://127.0.0.1:1", "hub")]);
        let state = live(&[(
            "example.com",
            vec![
                rec("r1", "example.com", "A", "203.0.113.9", true),
                rec("r2", "example.com", "MX", "mail.example.net", false),
            ],
        )]);
        let changes = plan(&cfg2, HUB, &state).unwrap();
        let Some(Change::ReplaceWithCname { old, .. }) = changes.iter().find(|c| c.is_dns()) else { panic!() };
        assert_eq!(old.len(), 1, "the MX record is left alone");
    }

    #[test]
    fn hosts_outside_every_zone_are_an_error() {
        let cfg = cfg(vec![site("x", &["x.other.org"], "http://127.0.0.1:1", "hub")]);
        assert!(plan(&cfg, HUB, &live(&[])).unwrap_err().to_string().contains("no Cloudflare zone"));
    }

    #[test]
    fn access_apps_are_created_updated_and_removed() {
        let mut a = site("a", &["a.example.com"], "http://127.0.0.1:1", "hub");
        a.access = true;
        let b = site("b", &["b.example.com"], "http://127.0.0.1:2", "hub");
        let mut config = Config { sites: vec![a, b], ..Default::default() };
        config.cloudflare.access_emails = vec!["me@x.com".into()];
        config.validate().unwrap();

        let app = |id: &str, host: &str, email: &str, name: &str| AccessApp {
            id: id.into(),
            name: name.into(),
            domain: Some(host.into()),
            app_type: Some("self_hosted".into()),
            aud: None,
            policies: vec![super::super::AccessPolicy {
                id: Some("p".into()),
                decision: Some("allow".into()),
                include: vec![serde_json::json!({ "email": { "email": email } })],
            }],
        };

        let mut state = live(&[]);
        let changes = plan(&config, HUB, &state).unwrap();
        assert!(
            changes
                .contains(&Change::CreateAccessApp { host: "a.example.com".into(), emails: vec!["me@x.com".into()] })
        );
        let access_at = changes.iter().position(|c| matches!(c, Change::CreateAccessApp { .. })).unwrap();
        let first_dns = changes.iter().position(Change::is_dns).unwrap();
        assert!(access_at < first_dns, "the login is in place before DNS points at the tunnel");

        state.access_apps = vec![
            app("app-a", "a.example.com", "old@x.com", "ttp: a.example.com"),
            app("app-b", "b.example.com", "me@x.com", "ttp: b.example.com"),
        ];
        let changes = plan(&config, HUB, &state).unwrap();
        assert!(changes.contains(&Change::UpdateAccessApp {
            app_id: "app-a".into(),
            host: "a.example.com".into(),
            emails: vec!["me@x.com".into()]
        }));
        assert!(changes.contains(&Change::RemoveAccessApp { app_id: "app-b".into(), host: "b.example.com".into() }));

        // Someone else's app on the same host is never touched.
        state.access_apps = vec![app("theirs", "b.example.com", "x@y.com", "Family photos")];
        let changes = plan(&config, HUB, &state).unwrap();
        assert!(!changes.iter().any(|c| matches!(c, Change::RemoveAccessApp { .. })));
    }
}
