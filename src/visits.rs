//! Traffic counts per site: requests by hour, country and kind of answer.
//!
//! There are two sources, in the same shape ([`Row`]):
//! - **ttp's own log** ([`Recorder`]): every request the hub's proxy
//!   answers, counted as it happens and kept in a small SQLite file. Only
//!   counts are stored: no addresses, no paths.
//! - **Cloudflare's analytics** ([`fetch_cloudflare`]): every request that
//!   reached Cloudflare's edge. That includes sites on connectors, which
//!   the hub never sees, and requests the edge answered itself (from its
//!   cache, or blocked).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use futures_util::future::{join_all, try_join_all};
use rusqlite::{Connection, params};

use crate::cloudflare::analytics::{NotPermitted, slices};
use crate::cloudflare::{Client, Zone, zone_for_host};
use crate::config::{Config, Exposure, Site};

/// Seconds in an hour: the resolution of every count.
pub const HOUR: u64 = 3600;
/// The longest period shown.
pub const MAX_HOURS: usize = 7 * 24;
/// Counts older than this are deleted.
const KEEP: u64 = 90 * 24 * HOUR;
/// How often counts are written to disk.
pub const FLUSH_EVERY: Duration = Duration::from_secs(60);

/// A country code for visitors on the home network.
pub const LAN: &str = "LAN";
/// Cloudflare's code for "can't tell".
pub const UNKNOWN: &str = "XX";

/// Requests to one site in one hour, from one country, with one kind of answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    pub site: String,
    /// Start of the hour, Unix seconds.
    pub hour: u64,
    /// ISO 3166 code as Cloudflare reports it, [`LAN`] or [`UNKNOWN`].
    pub country: String,
    /// First digit of the status: 2 for 200, 5 for 502.
    pub class: u8,
    pub count: u64,
}

/// Who gave a server error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Cause {
    /// The site's own app answered with it.
    App,
    /// ttp couldn't get an answer from the app; why not.
    NoAnswer(String),
    /// Something came back through the tunnel, from the app or from ttp.
    Origin,
    /// Cloudflare answered: nothing came back through the tunnel.
    Edge,
}

/// A request answered with a server error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErrorRow {
    pub site: String,
    /// Unix seconds.
    pub time: u64,
    pub status: u16,
    pub method: String,
    /// Without the query string, which can carry tokens.
    pub path: String,
    pub cause: Cause,
    pub count: u64,
}

pub fn now_unix() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// The first hour of a period of `hours` ending with the current hour.
pub fn period_start(now: u64, hours: usize) -> u64 {
    (now / HOUR + 1).saturating_sub(hours as u64) * HOUR
}

/// The country to record for a visitor. `header` is Cloudflare's
/// `CF-IPCountry`, and only if a trusted proxy sent it.
pub fn country(header: Option<&str>, ip: IpAddr) -> String {
    let local = match ip {
        IpAddr::V4(a) => a.is_private() || a.is_loopback() || a.is_link_local(),
        IpAddr::V6(a) => a.is_loopback() || a.is_unique_local() || a.is_unicast_link_local(),
    };
    match header.map(str::trim) {
        Some(c) if c.len() == 2 && c.bytes().all(|b| b.is_ascii_alphanumeric()) => c.to_ascii_uppercase(),
        _ if local => LAN.into(),
        _ => UNKNOWN.into(),
    }
}

// ------------------------------------------------------------ ttp's own log

type Key = (String, u64, String, u8);

/// Counts requests in memory and writes them to SQLite every minute, so
/// serving a request never waits for the disk.
pub struct Recorder {
    /// Locked before `pending` wherever both are needed, so a reader never
    /// misses counts that are on their way to disk.
    db: Mutex<Connection>,
    pending: Mutex<HashMap<Key, u64>>,
    pending_errors: Mutex<Vec<ErrorRow>>,
}

/// Server errors kept on disk; older ones are dropped.
const KEEP_ERRORS: u32 = 5000;
/// Server errors kept between two saves, so an outage can't fill the memory.
const MAX_PENDING_ERRORS: usize = 1000;
const MAX_PATH: usize = 300;

pub fn default_path() -> PathBuf {
    dirs::data_dir().unwrap_or_else(|| PathBuf::from(".")).join("ttp").join("traffic.sqlite")
}

impl Recorder {
    /// Open or create the file, readable only by its owner.
    pub fn open(path: &Path) -> Result<Recorder> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
        }
        let mut opts = std::fs::OpenOptions::new();
        opts.append(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        opts.open(path).with_context(|| format!("opening {}", path.display()))?;
        let db = Connection::open(path).with_context(|| format!("opening {}", path.display()))?;
        db.busy_timeout(Duration::from_secs(5))?;
        Recorder::with(db)
    }

    /// Counts that last only as long as this process.
    pub fn in_memory() -> Result<Recorder> {
        Recorder::with(Connection::open_in_memory()?)
    }

    fn with(db: Connection) -> Result<Recorder> {
        db.execute_batch(
            "CREATE TABLE IF NOT EXISTS traffic (
                hour INTEGER NOT NULL, site TEXT NOT NULL, country TEXT NOT NULL,
                class INTEGER NOT NULL, count INTEGER NOT NULL,
                PRIMARY KEY (hour, site, country, class)
             ) WITHOUT ROWID;
             CREATE TABLE IF NOT EXISTS errors (
                id INTEGER PRIMARY KEY, time INTEGER NOT NULL, site TEXT NOT NULL, status INTEGER NOT NULL,
                method TEXT NOT NULL, path TEXT NOT NULL, no_answer TEXT
             );",
        )
        .context("preparing the traffic counts")?;
        Ok(Recorder { db: Mutex::new(db), pending: Mutex::default(), pending_errors: Mutex::default() })
    }

    pub fn record(&self, site: &str, time: SystemTime, country: &str, status: u16) {
        let secs = time.duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
        let key = (site.to_owned(), secs / HOUR * HOUR, country.to_owned(), (status / 100) as u8);
        *self.pending.lock().expect("traffic lock").entry(key).or_default() += 1;
    }

    /// Keep what a server error was about. `no_answer` says why the app
    /// couldn't be reached; `None` means it answered with the error itself.
    pub fn record_error(
        &self,
        site: &str,
        time: SystemTime,
        status: u16,
        method: &str,
        path: &str,
        no_answer: Option<String>,
    ) {
        let mut pending = self.pending_errors.lock().expect("traffic lock");
        if pending.len() >= MAX_PENDING_ERRORS {
            return;
        }
        pending.push(ErrorRow {
            site: site.to_owned(),
            time: time.duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0),
            status,
            method: method.to_owned(),
            path: path.split('?').next().unwrap_or("/").chars().take(MAX_PATH).collect(),
            cause: no_answer.map_or(Cause::App, Cause::NoAnswer),
            count: 1,
        });
    }

    /// One site's server errors from `since` on, in no particular order.
    pub fn errors(&self, site: &str, since: u64) -> Result<Vec<ErrorRow>> {
        let db = self.db.lock().expect("traffic db lock");
        let mut q = db.prepare_cached(
            "SELECT time, status, method, path, no_answer FROM errors WHERE site = ?1 AND time >= ?2",
        )?;
        let mut rows: Vec<ErrorRow> = q
            .query_map(params![site, since as i64], |r| {
                Ok(ErrorRow {
                    site: site.to_owned(),
                    time: r.get::<_, i64>(0)? as u64,
                    status: r.get(1)?,
                    method: r.get(2)?,
                    path: r.get(3)?,
                    cause: r.get::<_, Option<String>>(4)?.map_or(Cause::App, Cause::NoAnswer),
                    count: 1,
                })
            })?
            .collect::<rusqlite::Result<_>>()?;
        let pending = self.pending_errors.lock().expect("traffic lock");
        rows.extend(pending.iter().filter(|e| e.site == site && e.time >= since).cloned());
        Ok(rows)
    }

    /// Write what was counted since the last flush. On an error the counts
    /// are kept for the next try.
    pub fn flush(&self) -> Result<()> {
        let mut db = self.db.lock().expect("traffic db lock");
        let taken = std::mem::take(&mut *self.pending.lock().expect("traffic lock"));
        // Every server error is counted too, so no counts means no errors.
        if taken.is_empty() {
            return Ok(());
        }
        let errors = std::mem::take(&mut *self.pending_errors.lock().expect("traffic lock"));
        let written = (|| -> rusqlite::Result<()> {
            let tx = db.transaction()?;
            {
                let mut add = tx.prepare_cached(
                    "INSERT INTO traffic (hour, site, country, class, count) VALUES (?1, ?2, ?3, ?4, ?5)
                     ON CONFLICT DO UPDATE SET count = count + excluded.count",
                )?;
                for ((site, hour, country, class), n) in &taken {
                    add.execute(params![*hour as i64, site, country, class, *n as i64])?;
                }
            }
            tx.execute("DELETE FROM traffic WHERE hour < ?1", [now_unix().saturating_sub(KEEP) as i64])?;
            if !errors.is_empty() {
                let mut add = tx.prepare_cached(
                    "INSERT INTO errors (time, site, status, method, path, no_answer) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                )?;
                for e in &errors {
                    let why = if let Cause::NoAnswer(w) = &e.cause { Some(w) } else { None };
                    add.execute(params![e.time as i64, e.site, e.status, e.method, e.path, why])?;
                }
                tx.execute("DELETE FROM errors WHERE id <= (SELECT max(id) FROM errors) - ?1", [KEEP_ERRORS])?;
            }
            tx.execute("DELETE FROM errors WHERE time < ?1", [now_unix().saturating_sub(KEEP) as i64])?;
            tx.commit()
        })();
        if let Err(e) = written {
            let mut pending = self.pending.lock().expect("traffic lock");
            for (k, n) in taken {
                *pending.entry(k).or_default() += n;
            }
            self.pending_errors.lock().expect("traffic lock").splice(0..0, errors);
            return Err(e).context("saving the traffic counts");
        }
        Ok(())
    }

    /// Everything counted from `since` (Unix seconds) on.
    pub fn rows(&self, since: u64) -> Result<Vec<Row>> {
        let db = self.db.lock().expect("traffic db lock");
        let mut q = db.prepare_cached("SELECT site, hour, country, class, count FROM traffic WHERE hour >= ?1")?;
        let mut rows: Vec<Row> = q
            .query_map([since as i64], |r| {
                Ok(Row {
                    site: r.get(0)?,
                    hour: r.get::<_, i64>(1)? as u64,
                    country: r.get(2)?,
                    class: r.get(3)?,
                    count: r.get::<_, i64>(4)? as u64,
                })
            })?
            .collect::<rusqlite::Result<_>>()?;
        let pending = self.pending.lock().expect("traffic lock");
        rows.extend(pending.iter().filter(|((_, hour, _, _), _)| *hour >= since).map(
            |((site, hour, country, class), n)| Row {
                site: site.clone(),
                hour: *hour,
                country: country.clone(),
                class: *class,
                count: *n,
            },
        ));
        Ok(rows)
    }
}

// --------------------------------------------------- Cloudflare's analytics

/// The last [`MAX_HOURS`] of Cloudflare's counts for the configured sites.
#[derive(Debug, Clone, Default)]
pub struct CfTraffic {
    pub rows: Vec<Row>,
    /// The server errors among them: the latest thousand per zone and day.
    pub server_errors: Vec<ErrorRow>,
    /// Sites whose every hostname was counted (perhaps as zero).
    pub covered: HashSet<String>,
    /// What couldn't be fetched, and why.
    pub errors: Vec<String>,
    /// The API token lacks Zone · Analytics · Read.
    pub needs_permission: bool,
}

/// Whether Cloudflare sees this site's visitors.
pub fn on_cloudflare(site: &Site) -> bool {
    site.enabled && site.exposure == Exposure::Cloudflare
}

/// Which site a hostname belongs to: an exact name first, then a wildcard.
fn site_for<'a>(by_host: &HashMap<&str, &'a str>, host: &str) -> Option<&'a str> {
    by_host.get(host).copied().or_else(|| {
        let (_, parent) = host.split_once('.')?;
        by_host.get(format!("*.{parent}").as_str()).copied()
    })
}

/// Ask Cloudflare for every zone that has a site. One zone failing doesn't
/// lose the others.
pub async fn fetch_cloudflare(client: &Client, cfg: &Config) -> Result<CfTraffic> {
    let now = now_unix();
    let from = period_start(now, MAX_HOURS);
    let zones = client.zones().await?;
    let sites: Vec<&Site> = cfg.sites.iter().filter(|s| on_cloudflare(s)).collect();
    let by_host: HashMap<&str, &str> =
        sites.iter().flat_map(|s| s.hosts.iter().map(|h| (h.as_str(), s.name.as_str()))).collect();

    let mut out = CfTraffic { covered: sites.iter().map(|s| s.name.clone()).collect(), ..Default::default() };
    let mut wanted: BTreeMap<&str, (&Zone, Vec<String>)> = BTreeMap::new();
    for (host, site) in &by_host {
        match zone_for_host(zones, host) {
            Some(z) => wanted.entry(&z.id).or_insert((z, Vec::new())).1.push((*host).to_owned()),
            None => {
                out.covered.remove(*site);
                out.errors.push(format!("no Cloudflare zone for {host}"));
            }
        }
    }
    let results = join_all(wanted.values().map(|(zone, hosts)| async move {
        // A wildcard can't be listed by name: fetch the zone and match here.
        let only = (!hosts.iter().any(|h| h.starts_with("*."))).then_some(hosts.as_slice());
        let counts = client.traffic(zone, only, from, now).await;
        // Ask what the errors were only for the days that had any.
        let bad = counts.iter().flatten().filter(|c| c.status >= 500);
        let hours: HashSet<u64> = bad.map(|c| c.hour).collect();
        let days = slices(from, now).into_iter().filter(|(a, b)| hours.iter().any(|h| (a..b).contains(&h)));
        let errors = try_join_all(days.map(|(a, b)| client.server_errors(zone, only, a, b))).await;
        (hosts, counts, errors)
    }))
    .await;

    let mut sums: HashMap<Key, u64> = HashMap::new();
    for (hosts, result, errors) in results {
        match errors {
            Ok(list) => out.server_errors.extend(list.into_iter().flatten().filter_map(|e| {
                let site = site_for(&by_host, &e.host)?.to_owned();
                let cause = if e.origin == 0 { Cause::Edge } else { Cause::Origin };
                Some(ErrorRow {
                    site,
                    time: e.time,
                    status: e.status,
                    method: e.method,
                    path: e.path,
                    cause,
                    count: e.count,
                })
            })),
            Err(e) => out.errors.push(format!("{e:#}")),
        }
        match result {
            Ok(counts) => {
                for c in counts {
                    let Some(site) = site_for(&by_host, &c.host) else { continue };
                    let country = if c.country.is_empty() { UNKNOWN.to_owned() } else { c.country };
                    *sums.entry((site.to_owned(), c.hour, country, (c.status / 100) as u8)).or_default() += c.count;
                }
            }
            Err(e) => {
                out.needs_permission |= e.chain().any(|c| c.is::<NotPermitted>());
                out.errors.push(format!("{e:#}"));
                for h in hosts {
                    out.covered.remove(by_host[h.as_str()]);
                }
            }
        }
    }
    out.errors.sort();
    out.rows = sums
        .into_iter()
        .filter(|((site, ..), _)| out.covered.contains(site))
        .map(|((site, hour, country, class), count)| Row { site, hour, country, class, count })
        .collect();
    Ok(out)
}

// ------------------------------------------------------------------ totals

/// Counts for one site (or several) over a period, ready to draw.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Totals {
    /// Start of the first hour, Unix seconds.
    pub start: u64,
    /// Requests per hour, oldest first, one entry for every hour.
    pub hours: Vec<u64>,
    /// Requests per country, most first.
    pub countries: Vec<(String, u64)>,
    /// Requests by the first digit of their status.
    pub classes: [u64; 6],
    pub total: u64,
}

impl Totals {
    pub fn new<'a>(rows: impl IntoIterator<Item = &'a Row>, start: u64, hours: usize) -> Totals {
        let mut t = Totals { start, hours: vec![0; hours], countries: Vec::new(), classes: [0; 6], total: 0 };
        let mut countries: HashMap<&str, u64> = HashMap::new();
        for r in rows {
            let Some(slot) = r.hour.checked_sub(start).and_then(|d| t.hours.get_mut((d / HOUR) as usize)) else {
                continue;
            };
            *slot += r.count;
            *countries.entry(&r.country).or_default() += r.count;
            t.classes[if r.class < 6 { r.class as usize } else { 0 }] += r.count;
            t.total += r.count;
        }
        t.countries = countries.into_iter().map(|(c, n)| (c.to_owned(), n)).collect();
        t.countries.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        t
    }

    /// Requests by hour of the day, in a timezone `offset` seconds east of UTC.
    pub fn by_hour_of_day(&self, offset: i64) -> [u64; 24] {
        let mut out = [0; 24];
        for (i, n) in self.hours.iter().enumerate() {
            let local = self.start as i64 + (i as u64 * HOUR) as i64 + offset;
            out[local.div_euclid(HOUR as i64).rem_euclid(24) as usize] += n;
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(secs: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(secs)
    }

    fn sorted(mut rows: Vec<Row>) -> Vec<(String, u64, String, u8, u64)> {
        rows.sort_by(|a, b| (&a.site, a.hour, &a.country, a.class).cmp(&(&b.site, b.hour, &b.country, b.class)));
        rows.into_iter().map(|r| (r.site, r.hour, r.country, r.class, r.count)).collect()
    }

    #[test]
    fn counts_survive_a_restart_and_include_the_unsaved() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sub/traffic.sqlite");
        let hour = now_unix() / HOUR * HOUR;
        {
            let r = Recorder::open(&path).unwrap();
            r.record("app", at(hour + 5), "GB", 200);
            r.record("app", at(hour + 9), "GB", 204);
            r.record("old", at(hour - KEEP - HOUR), "GB", 200);
            r.flush().unwrap();
            r.flush().unwrap();
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        }
        let r = Recorder::open(&path).unwrap();
        r.record("app", at(hour + 10), "GB", 200);
        r.flush().unwrap();
        r.record("app", at(hour + 11), "FR", 502);
        assert_eq!(
            sorted(r.rows(0).unwrap()),
            [("app".into(), hour, "FR".into(), 5, 1), ("app".into(), hour, "GB".into(), 2, 3)],
            "the count from before the retention limit is gone"
        );
        assert!(r.rows(hour + HOUR).unwrap().is_empty());
    }

    #[test]
    fn server_errors_are_kept_without_their_query() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("traffic.sqlite");
        let now = now_unix();
        {
            let r = Recorder::open(&path).unwrap();
            r.record("app", at(now), "GB", 502);
            r.record_error("app", at(now), 502, "GET", "/a?token=x", None);
            r.flush().unwrap();
        }
        let r = Recorder::open(&path).unwrap();
        r.record_error("app", at(now + 1), 502, "POST", "/b", Some("connection refused".into()));
        r.record_error("other", at(now), 500, "GET", "/", None);
        let got: Vec<_> = r.errors("app", now).unwrap().into_iter().map(|e| (e.path, e.cause)).collect();
        assert_eq!(
            got,
            [("/a".to_owned(), Cause::App), ("/b".to_owned(), Cause::NoAnswer("connection refused".into()))]
        );
        assert!(r.errors("app", now + 2).unwrap().is_empty());
    }

    #[test]
    fn countries_come_from_cloudflare_or_the_address() {
        let public: IpAddr = "203.0.113.9".parse().unwrap();
        assert_eq!(country(Some("gb"), public), "GB");
        assert_eq!(country(Some("T1"), public), "T1");
        assert_eq!(country(Some("<b>"), public), UNKNOWN);
        assert_eq!(country(None, public), UNKNOWN);
        assert_eq!(country(None, "192.168.1.4".parse().unwrap()), LAN);
        assert_eq!(country(None, "fd00::1".parse().unwrap()), LAN);
    }

    #[test]
    fn totals_fill_every_hour() {
        let row =
            |hour, country: &str, class, count| Row { site: "a".into(), hour, country: country.into(), class, count };
        let start = 100 * HOUR;
        let rows = [
            row(start - HOUR, "GB", 2, 99),
            row(start, "FR", 2, 1),
            row(start + 2 * HOUR, "GB", 5, 4),
            row(start + 3 * HOUR, "GB", 2, 99),
        ];
        let t = Totals::new(&rows, start, 3);
        assert_eq!(t.hours, [1, 0, 4]);
        assert_eq!(t.total, 5);
        assert_eq!(t.countries, [("GB".to_owned(), 4), ("FR".to_owned(), 1)]);
        assert_eq!((t.classes[2], t.classes[5]), (1, 4));
        // 100 h after the epoch is 04:00 UTC.
        let utc = t.by_hour_of_day(0);
        assert_eq!((utc[4], utc[6]), (1, 4));
        let west = t.by_hour_of_day(-5 * 3600);
        assert_eq!((west[23], west[1]), (1, 4));
    }

    #[test]
    fn a_period_ends_with_the_current_hour() {
        assert_eq!(period_start(100 * HOUR + 30, 24), 77 * HOUR);
        assert_eq!(period_start(100 * HOUR, 1), 100 * HOUR);
    }

    #[test]
    fn hostnames_find_their_site() {
        let m = HashMap::from([("a.example.com", "a"), ("*.example.com", "rest")]);
        assert_eq!(site_for(&m, "a.example.com"), Some("a"));
        assert_eq!(site_for(&m, "b.example.com"), Some("rest"));
        assert_eq!(site_for(&m, "x.b.example.com"), None);
    }
}
