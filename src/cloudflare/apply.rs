//! Carry out a plan, and undo DNS cutovers.
//!
//! Before any DNS record for a host is changed, the records it had are
//! written to a rollback file (JSON, readable only by the owner). `rollback`
//! puts them back and removes the tunnel CNAME.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use super::plan::Change;
use super::{Client, DnsRecord, NewDnsRecord, Tunnel};
use crate::config::Config;

/// What a host's DNS looked like before ttp pointed it at a tunnel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollbackFile {
    pub version: u32,
    /// UTC, e.g. "20261229T143000Z".
    pub created: String,
    pub zone_id: String,
    pub host: String,
    pub tunnel: String,
    /// The CNAME target ttp set, e.g. "<tunnel id>.cfargotunnel.com".
    pub tunnel_cname: String,
    /// Records that existed before; empty if the host had none.
    pub old_records: Vec<DnsRecord>,
}

pub fn default_rollback_dir() -> PathBuf {
    dirs::data_dir().unwrap_or_else(|| PathBuf::from(".")).join("ttp").join("rollback")
}

/// Write a rollback file, readable only by the owner. Never overwrites.
pub fn write_rollback(dir: &Path, file: &RollbackFile) -> Result<PathBuf> {
    std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    let safe_host = file.host.replace('*', "_wildcard");
    let path = dir.join(format!("{}-{safe_host}.json", file.created));
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let f = opts.open(&path).with_context(|| format!("creating {}", path.display()))?;
    serde_json::to_writer_pretty(f, file).with_context(|| format!("writing {}", path.display()))?;
    Ok(path)
}

pub fn read_rollback(path: &Path) -> Result<RollbackFile> {
    let text = std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    let file: RollbackFile = serde_json::from_str(&text).with_context(|| format!("parsing {}", path.display()))?;
    if file.version != 1 {
        bail!("{} has unsupported version {}", path.display(), file.version);
    }
    Ok(file)
}

/// UTC timestamp like "20261229T143000Z", from seconds since the epoch.
pub fn timestamp(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!("{year:04}{month:02}{day:02}T{:02}{:02}{:02}Z", rem / 3600, rem % 3600 / 60, rem % 60)
}

fn now() -> String {
    timestamp(SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0))
}

/// How to turn `old` records into one CNAME without ever having a CNAME
/// alongside an address record (Cloudflare refuses that): delete all but
/// one, then overwrite the last one. Keeps a CNAME if there is one, else the
/// A record, so IPv4 keeps working until the final switch.
pub fn replacement_steps(old: &[DnsRecord]) -> (Vec<&DnsRecord>, Option<&DnsRecord>) {
    let keep = old
        .iter()
        .find(|r| r.record_type == "CNAME")
        .or_else(|| old.iter().find(|r| r.record_type == "A"))
        .or_else(|| old.first());
    let deletes = old.iter().filter(|r| Some(r.id.as_str()) != keep.map(|k| k.id.as_str())).collect();
    (deletes, keep)
}

/// Execute `changes` in safe order. Returns a line per step done. On error,
/// the error lists the steps that had already been applied.
pub async fn apply(client: &Client, cfg: &Config, account_id: &str, changes: &[Change]) -> Result<Vec<String>> {
    apply_with_rollback_dir(client, cfg, account_id, changes, &default_rollback_dir()).await
}

pub async fn apply_with_rollback_dir(
    client: &Client,
    cfg: &Config,
    account_id: &str,
    changes: &[Change],
    rollback_dir: &Path,
) -> Result<Vec<String>> {
    apply_with(client, cfg, account_id, changes, rollback_dir, &|_| {}).await
}

/// Like [`apply`], calling `on_step` with each line as soon as that step is done.
pub async fn apply_with(
    client: &Client,
    _cfg: &Config,
    account_id: &str,
    changes: &[Change],
    rollback_dir: &Path,
    on_step: &(dyn Fn(&str) + Send + Sync),
) -> Result<Vec<String>> {
    let mut ordered: Vec<&Change> = changes.iter().collect();
    ordered.sort_by_key(|c| c.stage());
    let mut done = Vec::new();
    let mut tunnels: HashMap<String, Tunnel> = HashMap::new();
    for change in ordered {
        match step(client, account_id, change, &mut tunnels, rollback_dir).await {
            Ok(line) => {
                on_step(&line);
                done.push(line);
            }
            Err(e) => {
                let applied = if done.is_empty() { "nothing".to_owned() } else { done.join("\n  ") };
                return Err(e.context(format!("failed at: {change}\nalready applied:\n  {applied}")));
            }
        }
    }
    Ok(done)
}

async fn tunnel_by_name(
    client: &Client,
    account_id: &str,
    name: &str,
    tunnels: &mut HashMap<String, Tunnel>,
) -> Result<Tunnel> {
    if let Some(t) = tunnels.get(name) {
        return Ok(t.clone());
    }
    let t = client.find_tunnel(account_id, name).await?.with_context(|| format!("tunnel {name} doesn't exist"))?;
    tunnels.insert(name.to_owned(), t.clone());
    Ok(t)
}

async fn step(
    client: &Client,
    account_id: &str,
    change: &Change,
    tunnels: &mut HashMap<String, Tunnel>,
    rollback_dir: &Path,
) -> Result<String> {
    match change {
        Change::CreateTunnel { name } => {
            let t = match client.find_tunnel(account_id, name).await? {
                Some(t) => t,
                None => client.create_tunnel(account_id, name).await?,
            };
            let line = format!("tunnel {} is {}", t.name, t.id);
            tunnels.insert(name.clone(), t);
            Ok(line)
        }
        Change::SetIngress { tunnel, rules } => {
            let t = tunnel_by_name(client, account_id, tunnel, tunnels).await?;
            client.put_tunnel_config(account_id, &t.id, rules).await?;
            Ok(format!("set {} ingress ({} rules + 404)", t.name, rules.len()))
        }
        Change::CreateAccessApp { host, emails } | Change::UpdateAccessApp { host, emails, .. } => {
            let app = client.ensure_access_app(account_id, host, emails).await?;
            Ok(format!("Access login for {host} is app {}", app.id))
        }
        Change::RemoveAccessApp { app_id, host } => {
            client.remove_access_app(account_id, app_id).await?;
            Ok(format!("removed Access login for {host}"))
        }
        Change::CreateCname { zone_id, host, tunnel } | Change::ReplaceWithCname { zone_id, host, tunnel, .. } => {
            let t = tunnel_by_name(client, account_id, tunnel, tunnels).await?;
            let old: &[DnsRecord] = match change {
                Change::ReplaceWithCname { old, .. } => old,
                _ => &[],
            };
            let saved = write_rollback(
                rollback_dir,
                &RollbackFile {
                    version: 1,
                    created: now(),
                    zone_id: zone_id.clone(),
                    host: host.clone(),
                    tunnel: t.name.clone(),
                    tunnel_cname: t.cname_target(),
                    old_records: old.to_vec(),
                },
            )?;
            let new = NewDnsRecord::tunnel_cname(host, &t);
            let (deletes, keep) = replacement_steps(old);
            for r in deletes {
                client.delete_dns_record(zone_id, &r.id).await.with_context(|| format!("deleting {r}"))?;
            }
            match keep {
                Some(r) => client.update_dns_record(zone_id, &r.id, &new).await?,
                None => client.create_dns_record(zone_id, &new).await?,
            };
            Ok(format!("{host} → {} (rollback: {})", new.content, saved.display()))
        }
        Change::DeleteCname { zone_id, host, tunnel, record } => {
            let saved = write_rollback(
                rollback_dir,
                &RollbackFile {
                    version: 1,
                    created: now(),
                    zone_id: zone_id.clone(),
                    host: host.clone(),
                    tunnel: tunnel.clone(),
                    tunnel_cname: record.content.clone(),
                    // Rolling back puts the CNAME itself back.
                    old_records: vec![record.clone()],
                },
            )?;
            client.delete_dns_record(zone_id, &record.id).await.with_context(|| format!("deleting {record}"))?;
            Ok(format!("deleted {host} CNAME → {} (rollback: {})", record.content, saved.display()))
        }
    }
}

fn same_record(a: &DnsRecord, b: &DnsRecord) -> bool {
    a.record_type == b.record_type && a.content == b.content && a.proxied == b.proxied
}

/// Undo a DNS cutover: remove the tunnel CNAME and make sure every saved
/// record exists again. Safe to run more than once, and after a partial apply.
pub async fn rollback(client: &Client, path: &Path) -> Result<Vec<String>> {
    let file = read_rollback(path)?;
    let current = client.dns_records(&file.zone_id, &file.host).await?;
    let mut done = Vec::new();
    let mut removed = Vec::new();
    for r in current.iter().filter(|r| r.record_type == "CNAME" && r.content == file.tunnel_cname) {
        // The file of a deleted CNAME lists that CNAME itself: keep it.
        if file.old_records.iter().any(|o| same_record(o, r)) {
            continue;
        }
        client.delete_dns_record(&file.zone_id, &r.id).await?;
        removed.push(r.id.clone());
        done.push(format!("removed {} {r}", file.host));
    }
    for old in &file.old_records {
        let present = current.iter().filter(|r| !removed.contains(&r.id)).any(|r| same_record(r, old));
        if !present {
            client.create_dns_record(&file.zone_id, &old.to_new()).await.with_context(|| format!("restoring {old}"))?;
            done.push(format!("restored {} {old}", file.host));
        }
    }
    if done.is_empty() {
        done.push(format!("{} already matches the rollback file", file.host));
    }
    Ok(done)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(id: &str, t: &str) -> DnsRecord {
        DnsRecord {
            id: id.into(),
            name: "h.example.com".into(),
            record_type: t.into(),
            content: "x".into(),
            proxied: Some(true),
            ttl: 1,
            comment: None,
        }
    }

    #[test]
    fn timestamps_are_utc_and_sortable() {
        assert_eq!(timestamp(0), "19700101T000000Z");
        assert_eq!(timestamp(1_798_544_402), "20261229T114002Z");
        assert_eq!(timestamp(951_782_400), "20000229T000000Z", "leap day");
    }

    #[test]
    fn replacement_keeps_one_record_to_overwrite() {
        let old = vec![rec("aaaa", "AAAA"), rec("a", "A")];
        let (deletes, keep) = replacement_steps(&old);
        assert_eq!(keep.unwrap().id, "a", "keep the A record so IPv4 works until the switch");
        assert_eq!(deletes.iter().map(|r| r.id.as_str()).collect::<Vec<_>>(), vec!["aaaa"]);

        let old = vec![rec("a", "A"), rec("c", "CNAME")];
        assert_eq!(replacement_steps(&old).1.unwrap().id, "c");

        let (deletes, keep) = replacement_steps(&[]);
        assert!(deletes.is_empty() && keep.is_none());
    }

    #[test]
    fn rollback_files_round_trip_privately_and_never_overwrite() {
        let dir = tempfile::tempdir().unwrap();
        let file = RollbackFile {
            version: 1,
            created: "20261229T120000Z".into(),
            zone_id: "z1".into(),
            host: "*.example.com".into(),
            tunnel: "ttp-hub".into(),
            tunnel_cname: "t.cfargotunnel.com".into(),
            old_records: vec![rec("a", "A")],
        };
        let path = write_rollback(dir.path(), &file).unwrap();
        assert!(path.ends_with("20261229T120000Z-_wildcard.example.com.json"));
        assert_eq!(read_rollback(&path).unwrap(), file);
        assert!(write_rollback(dir.path(), &file).is_err(), "an existing file is never overwritten");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        }
    }

    #[test]
    fn stages_put_dns_after_tunnel_and_access() {
        let changes = [
            Change::CreateCname { zone_id: "z".into(), host: "h".into(), tunnel: "t".into() },
            Change::CreateAccessApp { host: "h".into(), emails: vec![] },
            Change::SetIngress { tunnel: "t".into(), rules: vec![] },
            Change::CreateTunnel { name: "t".into() },
        ];
        let mut stages: Vec<u8> = changes.iter().map(Change::stage).collect();
        stages.sort();
        let mut ordered: Vec<&Change> = changes.iter().collect();
        ordered.sort_by_key(|c| c.stage());
        assert!(matches!(ordered[0], Change::CreateTunnel { .. }));
        assert!(matches!(ordered[1], Change::SetIngress { .. }));
        assert!(matches!(ordered[2], Change::CreateAccessApp { .. }));
        assert!(ordered[3].is_dns());
    }
}
