//! How many requests each site has had, counted in five-minute slots for a
//! day. Numbers only: no addresses, no paths. In memory, so they start again
//! with ttp.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;

/// Length of one slot, in seconds.
const SLOT: u64 = 300;
const SLOTS_PER_HOUR: u64 = 3600 / SLOT;
/// Slots kept: 24 hours.
const SLOTS: u64 = 24 * SLOTS_PER_HOUR;

#[derive(Debug, Default, Clone, Copy)]
struct Bucket {
    /// Which slot since the epoch this holds; anything else is out of date.
    slot: u64,
    requests: u64,
    errors: u64,
}

#[derive(Debug)]
struct Counter {
    ring: Vec<Bucket>,
    last: u64,
}

/// One site's numbers. Errors are answers of 500 and above.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize)]
pub struct Counts {
    pub hour: u64,
    pub day: u64,
    pub errors_hour: u64,
    pub errors_day: u64,
    /// When the last request came (seconds since the epoch), if any did.
    pub last: Option<u64>,
}

#[derive(Debug)]
pub struct Traffic {
    since: u64,
    sites: Mutex<HashMap<String, Counter>>,
}

fn secs(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

impl Default for Traffic {
    fn default() -> Self {
        Traffic { since: secs(SystemTime::now()), sites: Mutex::default() }
    }
}

impl Traffic {
    /// When counting began, in seconds since the epoch.
    pub fn since(&self) -> u64 {
        self.since
    }

    pub fn record(&self, site: &str, status: u16, at: SystemTime) {
        let now = secs(at);
        let slot = now / SLOT;
        let mut sites = self.sites.lock().expect("traffic lock");
        if !sites.contains_key(site) {
            sites.insert(site.to_owned(), Counter { ring: vec![Bucket::default(); SLOTS as usize], last: 0 });
        }
        let c = sites.get_mut(site).expect("just inserted");
        c.last = c.last.max(now);
        let b = &mut c.ring[(slot % SLOTS) as usize];
        if b.slot != slot {
            *b = Bucket { slot, ..Default::default() };
        }
        b.requests += 1;
        b.errors += u64::from(status >= 500);
    }

    pub fn counts(&self, site: &str, at: SystemTime) -> Counts {
        let slot = secs(at) / SLOT;
        let sites = self.sites.lock().expect("traffic lock");
        let Some(c) = sites.get(site) else { return Counts::default() };
        let mut out = Counts { last: Some(c.last), ..Default::default() };
        for b in &c.ring {
            let Some(age) = slot.checked_sub(b.slot) else { continue };
            if age < SLOTS {
                out.day += b.requests;
                out.errors_day += b.errors;
            }
            if age < SLOTS_PER_HOUR {
                out.hour += b.requests;
                out.errors_hour += b.errors;
            }
        }
        out
    }

    /// Requests to these sites in each of the last 24 hours, oldest first.
    pub fn hourly<'a>(&self, names: impl Iterator<Item = &'a str>, at: SystemTime) -> Vec<u64> {
        let slot = secs(at) / SLOT;
        let sites = self.sites.lock().expect("traffic lock");
        let mut out = vec![0u64; 24];
        for c in names.filter_map(|n| sites.get(n)) {
            for b in &c.ring {
                if let Some(age) = slot.checked_sub(b.slot).filter(|a| *a < SLOTS) {
                    out[23 - (age / SLOTS_PER_HOUR) as usize] += b.requests;
                }
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn counts_roll_over_the_hour_and_the_day() {
        let t = Traffic::default();
        let start = UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        let at = |h: f64| start + Duration::from_secs((h * 3600.0) as u64);
        t.record("app", 200, at(0.0));
        t.record("app", 502, at(0.0));
        t.record("app", 404, at(5.0));
        assert_eq!(t.counts("app", at(0.0)).hour, 2);
        let c = t.counts("app", at(5.0));
        assert_eq!((c.hour, c.day, c.errors_hour, c.errors_day), (1, 3, 0, 1));
        assert_eq!(c.last, Some(1_800_000_000 + 5 * 3600));
        assert_eq!(t.counts("app", at(24.5)).day, 1, "a day later the first two are gone");
        assert_eq!(t.counts("app", at(40.0)).day, 0);
        // A slot that comes round again starts from nothing.
        t.record("app", 200, at(24.0));
        assert_eq!(t.counts("app", at(24.0)).day, 2);
        assert_eq!(t.counts("nobody", at(0.0)), Counts::default());
    }

    #[test]
    fn hours_are_oldest_first_and_only_for_the_sites_asked() {
        let t = Traffic::default();
        let now = UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        t.record("a", 200, now);
        t.record("a", 200, now - Duration::from_secs(3 * 3600));
        t.record("b", 200, now);
        let h = t.hourly(["a"].into_iter(), now);
        assert_eq!((h.len(), h[23], h[20], h.iter().sum::<u64>()), (24, 1, 1, 2));
        assert_eq!(t.hourly(["a", "b"].into_iter(), now)[23], 2);
    }
}
