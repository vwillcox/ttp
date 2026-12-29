//! Import Nginx Proxy Manager proxy hosts from its `database.sqlite`.
//!
//! Only routing columns are read. Certificate and proxy-host `meta` columns
//! are never selected (they can hold DNS API credentials), and neither are
//! the user or auth tables.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use rusqlite::{Connection, OpenFlags};

use crate::config::{CertSource, Exposure, Site, TlsVersion, UpstreamTls, normalize_host};

struct Row {
    id: i64,
    domain_names: String,
    forward_scheme: String,
    forward_host: String,
    forward_port: i64,
    certificate_id: i64,
    ssl_forced: bool,
    hsts_enabled: bool,
    hsts_subdomains: bool,
    block_exploits: bool,
    caching_enabled: bool,
    allow_websocket_upgrade: bool,
    access_list_id: i64,
    enabled: bool,
    advanced_config: String,
    locations: Option<String>,
}

struct Cert {
    provider: String,
    nice_name: String,
}

/// Read proxy hosts from NPM's `database.sqlite`. `npm_data` maps NPM's
/// container path `/data` to a directory on this machine.
pub fn import(db: &Path, npm_data: Option<&Path>) -> Result<Vec<Site>> {
    let conn = Connection::open_with_flags(db, OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX)
        .with_context(|| format!("opening {} read-only", db.display()))?;

    let certs: HashMap<i64, Cert> = conn
        .prepare("SELECT id, provider, nice_name FROM certificate WHERE is_deleted = 0")?
        .query_map([], |r| Ok((r.get(0)?, Cert { provider: r.get(1)?, nice_name: r.get(2)? })))?
        .collect::<rusqlite::Result<_>>()
        .context("reading NPM certificates")?;

    let rows: Vec<Row> = conn
        .prepare(
            "SELECT id, domain_names, forward_scheme, forward_host, forward_port, certificate_id,
                    ssl_forced, hsts_enabled, hsts_subdomains, block_exploits, caching_enabled,
                    allow_websocket_upgrade, access_list_id, enabled, advanced_config, locations
             FROM proxy_host WHERE is_deleted = 0 ORDER BY id",
        )?
        .query_map([], |r| {
            Ok(Row {
                id: r.get(0)?,
                domain_names: r.get(1)?,
                forward_scheme: r.get(2)?,
                forward_host: r.get(3)?,
                forward_port: r.get(4)?,
                certificate_id: r.get(5)?,
                ssl_forced: r.get(6)?,
                hsts_enabled: r.get(7)?,
                hsts_subdomains: r.get(8)?,
                block_exploits: r.get(9)?,
                caching_enabled: r.get(10)?,
                allow_websocket_upgrade: r.get(11)?,
                access_list_id: r.get(12)?,
                enabled: r.get(13)?,
                advanced_config: r.get(14)?,
                locations: r.get(15)?,
            })
        })?
        .collect::<rusqlite::Result<_>>()
        .context("reading NPM proxy hosts")?;

    rows.into_iter()
        .map(|row| {
            let id = row.id;
            to_site(row, &certs, npm_data).with_context(|| format!("NPM proxy host #{id}"))
        })
        .collect()
}

fn to_site(row: Row, certs: &HashMap<i64, Cert>, npm_data: Option<&Path>) -> Result<Site> {
    let hosts: Vec<String> = serde_json::from_str::<Vec<String>>(&row.domain_names)
        .context("domain_names is not a JSON list")?
        .iter()
        .map(|h| normalize_host(h))
        .collect();
    anyhow::ensure!(!hosts.is_empty(), "no domain names");

    let host = if row.forward_host.contains(':') {
        format!("[{}]", row.forward_host.trim_matches(|c| c == '[' || c == ']'))
    } else {
        row.forward_host.clone()
    };
    let scheme = row.forward_scheme.to_ascii_lowercase();
    let upstream = format!("{scheme}://{host}:{}", row.forward_port);
    let mut notes = Vec::new();

    let cert = match certs.get(&row.certificate_id) {
        _ if row.certificate_id == 0 => {
            notes.push("NPM served this without a certificate; ttp will issue one".into());
            CertSource::Acme
        }
        None => {
            notes.push(format!("NPM certificate #{} is missing; ttp will issue one", row.certificate_id));
            CertSource::Acme
        }
        Some(c) if c.provider == "letsencrypt" => CertSource::Acme,
        Some(c) if c.nice_name.contains("Origin CA") => {
            notes.push(format!(
                "used a Cloudflare Origin CA certificate (NPM #{}), which only Cloudflare trusts; \
                 replaced with a Let's Encrypt certificate",
                row.certificate_id
            ));
            CertSource::Acme
        }
        Some(c) => {
            notes.push(format!(
                "used custom certificate {:?} (NPM #{}); replaced with a Let's Encrypt certificate. \
                 To keep it, copy /data/custom_ssl/npm-{}/ and set cert = {{ source = \"files\", ... }}",
                c.nice_name, row.certificate_id, row.certificate_id
            ));
            CertSource::Acme
        }
    };

    let advanced = parse_advanced(&row.advanced_config, npm_data, &mut notes);
    if scheme == "https" && !advanced.verify {
        notes.push(
            "nginx did not verify this upstream's certificate; ttp will \
             (set upstream_tls.ca if it is self-signed)"
                .into(),
        );
    }
    if advanced.tls.is_some() && scheme != "https" {
        notes.push("proxy_ssl_* settings ignored: the upstream is plain http".into());
    }
    let upstream_tls = advanced.tls.filter(|_| scheme == "https");

    match (row.block_exploits, row.caching_enabled) {
        (false, false) => {}
        (b, c) => {
            let what = match (b, c) {
                (true, true) => "block-exploits and caching were",
                (true, false) => "block-exploits was",
                _ => "caching was",
            };
            notes.push(format!("NPM {what} on; on the Cloudflare path these become edge settings (WAF rules, cache)"));
        }
    }
    if row.access_list_id != 0 {
        notes.push(format!(
            "used NPM access list #{}; use access = true (Cloudflare Access) instead",
            row.access_list_id
        ));
    }
    let locations = row
        .locations
        .as_deref()
        .and_then(|l| serde_json::from_str::<Vec<serde_json::Value>>(l).ok())
        .map_or(0, |l| l.len());
    if locations > 0 {
        notes.push(format!("{locations} custom locations not imported"));
    }

    Ok(Site {
        name: hosts[0].clone(),
        hosts,
        upstream,
        exposure: Exposure::Lan,
        connector: "hub".into(),
        enabled: row.enabled,
        websockets: row.allow_websocket_upgrade,
        force_https: row.ssl_forced,
        hsts: row.hsts_enabled,
        hsts_subdomains: row.hsts_enabled && row.hsts_subdomains,
        access: false,
        cert,
        upstream_tls,
        redirect: None,
        notes,
    })
}

struct Advanced {
    tls: Option<UpstreamTls>,
    /// `proxy_ssl_verify on` was set.
    verify: bool,
}

/// Map the nginx directives NPM users commonly put in "Custom Nginx
/// Configuration" onto ttp settings; note anything else.
fn parse_advanced(cfg: &str, npm_data: Option<&Path>, notes: &mut Vec<String>) -> Advanced {
    let text: String = cfg.lines().map(|l| l.split('#').next().unwrap_or("")).collect::<Vec<_>>().join("\n");
    let mut tls: Option<UpstreamTls> = None;
    let mut verify = false;
    let mut copied = false;
    let mut path = |p: &str, notes: &mut Vec<String>| -> PathBuf {
        match (p.strip_prefix("/data/"), npm_data) {
            (Some(rest), Some(dir)) => dir.join(rest),
            _ => {
                if !copied {
                    notes.push("upstream TLS files must be copied from the Pi to this machine".into());
                    copied = true;
                }
                PathBuf::from(p)
            }
        }
    };
    // nginx's proxy_ssl_server_name defaults to off, so no SNI unless asked.
    let new_tls = || UpstreamTls { sni: false, ..Default::default() };

    for stmt in text.split(';') {
        let mut words = stmt.split_whitespace();
        let Some(name) = words.next() else { continue };
        let args: Vec<&str> = words.collect();
        let first = args.first().copied().unwrap_or("");
        match name {
            "proxy_buffering" | "proxy_request_buffering" if first == "off" => {}
            "proxy_ssl_certificate" => tls.get_or_insert_with(new_tls).client_cert = Some(path(first, notes)),
            "proxy_ssl_certificate_key" => tls.get_or_insert_with(new_tls).client_key = Some(path(first, notes)),
            "proxy_ssl_trusted_certificate" => tls.get_or_insert_with(new_tls).ca = Some(path(first, notes)),
            "proxy_ssl_name" => tls.get_or_insert_with(new_tls).server_name = Some(first.to_owned()),
            "proxy_ssl_server_name" => tls.get_or_insert_with(new_tls).sni = first == "on",
            "proxy_ssl_protocols" => {
                let t = tls.get_or_insert_with(new_tls);
                if !args.is_empty() && args.iter().all(|a| *a == "TLSv1.3") {
                    t.min_tls = TlsVersion::V1_3;
                }
            }
            "proxy_ssl_verify" => {
                verify = first == "on";
                if !verify {
                    notes.push("proxy_ssl_verify off ignored: ttp always verifies upstream certificates".into());
                }
            }
            "proxy_ssl_verify_depth" => {}
            other => notes.push(format!("unsupported nginx directive `{other}`: review")),
        }
    }
    Advanced { tls, verify }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SCHEMA: &str = "
CREATE TABLE `proxy_host` (`id` integer not null primary key autoincrement, `created_on` datetime not null, `modified_on` datetime not null, `owner_user_id` integer not null, `is_deleted` integer not null default '0', `domain_names` json not null, \"forward_host\" varchar(255) not null, `forward_port` integer not null, `access_list_id` integer not null default '0', `certificate_id` integer not null default '0', `ssl_forced` integer not null default '0', `caching_enabled` integer not null default '0', `block_exploits` integer not null default '0', `advanced_config` text not null default '', `meta` json not null, `allow_websocket_upgrade` integer not null default '0', `http2_support` integer not null default '0', `forward_scheme` varchar(255) not null default 'http', `enabled` integer not null default '1', `locations` json, `hsts_enabled` integer not null default '0', `hsts_subdomains` integer not null default '0', `trust_forwarded_proto` tinyint not null default '0');
CREATE TABLE `certificate` (`id` integer not null primary key autoincrement, `created_on` datetime not null, `modified_on` datetime not null, `owner_user_id` integer not null, `is_deleted` integer not null default '0', `provider` varchar(255) not null, `nice_name` varchar(255) not null default '', `domain_names` json not null, `expires_on` datetime not null, `meta` json not null);
";

    const MTLS: &str = "# TLS to the Mac, both ways. No SNI on purpose.
proxy_ssl_certificate         /data/rob-origin/npm-client.pem;
proxy_ssl_certificate_key     /data/rob-origin/npm-client.key;
proxy_ssl_trusted_certificate /data/rob-origin/origin-ca.pem;
proxy_ssl_verify              on;
proxy_ssl_verify_depth        2;
proxy_ssl_name                origin.app.internal;
proxy_ssl_protocols           TLSv1.3;";

    struct Host<'a> {
        id: i64,
        domains: &'a str,
        scheme: &'a str,
        host: &'a str,
        port: i64,
        cert: i64,
        deleted: bool,
        advanced: &'a str,
    }

    fn db(hosts: &[Host]) -> tempfile::NamedTempFile {
        let file = tempfile::NamedTempFile::new().unwrap();
        let conn = Connection::open(file.path()).unwrap();
        conn.execute_batch(SCHEMA).unwrap();
        let cert = "INSERT INTO certificate VALUES (?1, '', '', 1, 0, ?2, ?3, '[]', '', '{\"secret\":\"x\"}')";
        conn.execute(cert, rusqlite::params![1, "letsencrypt", "a.example.com"]).unwrap();
        conn.execute(cert, rusqlite::params![2, "other", "stats.example.app (Cloudflare Origin CA)"]).unwrap();
        for h in hosts {
            conn.execute(
                "INSERT INTO proxy_host (id, created_on, modified_on, owner_user_id, is_deleted,
                   domain_names, forward_host, forward_port, certificate_id, ssl_forced,
                   block_exploits, advanced_config, meta, allow_websocket_upgrade, forward_scheme,
                   locations, hsts_enabled)
                 VALUES (?1, '', '', 1, ?2, ?3, ?4, ?5, ?6, 1, 1, ?7, '{}', 1, ?8, '[]', 1)",
                rusqlite::params![h.id, h.deleted, h.domains, h.host, h.port, h.cert, h.advanced, h.scheme],
            )
            .unwrap();
        }
        file
    }

    fn plain<'a>(id: i64, domains: &'a str) -> Host<'a> {
        Host { id, domains, scheme: "http", host: "192.0.2.10", port: 8081, cert: 1, deleted: false, advanced: "" }
    }

    #[test]
    fn imports_a_plain_host() {
        let f = db(&[plain(1, r#"["Blog.Example.com"]"#)]);
        let sites = import(f.path(), None).unwrap();
        assert_eq!(sites.len(), 1);
        let s = &sites[0];
        assert_eq!(s.name, "blog.example.com");
        assert_eq!(s.hosts, ["blog.example.com"]);
        assert_eq!(s.upstream, "http://192.0.2.10:8081");
        assert_eq!(s.exposure, Exposure::Lan);
        assert_eq!(s.cert, CertSource::Acme);
        assert!(s.websockets && s.force_https && s.hsts && !s.hsts_subdomains && s.enabled);
        assert!(s.upstream_tls.is_none());
        assert_eq!(s.notes.len(), 1, "{:?}", s.notes);
        assert!(s.notes[0].contains("block-exploits"));
    }

    #[test]
    fn maps_mutual_tls_advanced_config() {
        let mut h = plain(1, r#"["rob.example.app"]"#);
        h.scheme = "https";
        h.host = "192.0.2.20";
        h.port = 8783;
        h.advanced = MTLS;
        let f = db(&[h]);
        let sites = import(f.path(), Some(Path::new("/srv/npm"))).unwrap();
        let s = &sites[0];
        assert_eq!(s.upstream, "https://192.0.2.20:8783");
        let t = s.upstream_tls.as_ref().unwrap();
        assert_eq!(t.client_cert.as_deref(), Some(Path::new("/srv/npm/rob-origin/npm-client.pem")));
        assert_eq!(t.client_key.as_deref(), Some(Path::new("/srv/npm/rob-origin/npm-client.key")));
        assert_eq!(t.ca.as_deref(), Some(Path::new("/srv/npm/rob-origin/origin-ca.pem")));
        assert_eq!(t.server_name.as_deref(), Some("origin.app.internal"));
        assert!(!t.sni, "nginx sends no SNI by default");
        assert_eq!(t.min_tls, TlsVersion::V1_3);
        assert!(s.notes.iter().all(|n| !n.contains("unsupported") && !n.contains("did not verify")), "{:?}", s.notes);
    }

    #[test]
    fn unmapped_paths_get_a_copy_note() {
        let mut h = plain(1, r#"["rob.example.app"]"#);
        h.scheme = "https";
        h.advanced = MTLS;
        let f = db(&[h]);
        let s = &import(f.path(), None).unwrap()[0];
        let t = s.upstream_tls.as_ref().unwrap();
        assert_eq!(t.ca.as_deref(), Some(Path::new("/data/rob-origin/origin-ca.pem")));
        assert_eq!(s.notes.iter().filter(|n| n.contains("copied from the Pi")).count(), 1);
    }

    #[test]
    fn origin_ca_certificate_is_replaced_with_a_note() {
        let mut h = plain(1, r#"["stats.example.app"]"#);
        h.cert = 2;
        let f = db(&[h]);
        let s = &import(f.path(), None).unwrap()[0];
        assert_eq!(s.cert, CertSource::Acme);
        assert!(s.notes.iter().any(|n| n.contains("only Cloudflare trusts")), "{:?}", s.notes);
    }

    #[test]
    fn skips_deleted_hosts() {
        let mut gone = plain(2, r#"["gone.example.com"]"#);
        gone.deleted = true;
        let f = db(&[plain(1, r#"["kept.example.com"]"#), gone]);
        let sites = import(f.path(), None).unwrap();
        assert_eq!(sites.len(), 1);
        assert_eq!(sites[0].name, "kept.example.com");
    }

    #[test]
    fn notes_unsupported_directives_and_unverified_https() {
        let mut h = plain(1, r#"["x.example.com"]"#);
        h.scheme = "https";
        h.advanced = "proxy_buffering off; add_header X-Frame-Options DENY;\nclient_max_body_size 0;";
        let f = db(&[h]);
        let s = &import(f.path(), None).unwrap()[0];
        assert!(s.notes.iter().any(|n| n.contains("`add_header`")), "{:?}", s.notes);
        assert!(s.notes.iter().any(|n| n.contains("`client_max_body_size`")));
        assert!(s.notes.iter().any(|n| n.contains("did not verify")));
        assert!(!s.notes.iter().any(|n| n.contains("proxy_buffering")));
    }

    #[test]
    fn brackets_ipv6_upstreams_and_notes_missing_certificates() {
        let mut h = plain(1, r#"["v6.example.com"]"#);
        h.host = "fd00::5";
        h.cert = 0;
        let f = db(&[h]);
        let s = &import(f.path(), None).unwrap()[0];
        assert_eq!(s.upstream, "http://[fd00::5]:8081");
        assert!(s.notes.iter().any(|n| n.contains("without a certificate")));
        crate::config::parse_upstream(&s.upstream).unwrap();
    }
}
