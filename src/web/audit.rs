//! The audit log: one JSON line per change made through the UI, in
//! `<data dir>/ttp/audit.jsonl` (owner-only). Sign-ins are logged too.
//! At 5 MB it is rotated to `audit.jsonl.1` (keeping `.1` to `.3`).

use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use anyhow::Result;
use serde::{Deserialize, Serialize};
use tracing::warn;

use super::store;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Entry {
    /// Seconds since the Unix epoch.
    pub time: u64,
    /// The passkey's label, or "-" before sign-in.
    pub passkey: String,
    /// The Cloudflare Access identity, for requests on the public hostname.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_email: Option<String>,
    pub action: String,
    pub target: String,
    /// "ok", "started", or an error message.
    pub outcome: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub job: Option<String>,
}

/// Rotate when the log reaches this size.
pub const ROTATE_BYTES: u64 = 5 * 1024 * 1024;
/// Rotated files kept: `audit.jsonl.1` (newest) to `.3`.
pub const KEEP_ROTATED: u32 = 3;
/// Most bytes read from the end of the log for the Activity page.
const TAIL_BYTES: u64 = 1024 * 1024;

#[derive(Clone)]
pub struct Audit {
    path: PathBuf,
    rotate_at: u64,
    /// Serialises appends with rotation.
    lock: Arc<Mutex<()>>,
}

impl Audit {
    pub fn new(data_dir: &Path) -> Audit {
        Audit { path: data_dir.join("audit.jsonl"), rotate_at: ROTATE_BYTES, lock: Arc::default() }
    }

    #[cfg(test)]
    fn rotating_at(mut self, bytes: u64) -> Audit {
        self.rotate_at = bytes;
        self
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Record an entry. A failure to write is logged, never ignored silently.
    pub fn record(&self, entry: Entry) {
        if let Err(e) = self.try_record(&entry) {
            warn!(error = %format!("{e:#}"), action = %entry.action, "couldn't write the audit log");
        }
    }

    fn try_record(&self, entry: &Entry) -> Result<()> {
        let line = serde_json::to_string(entry)?;
        let _lock = self.lock.lock().unwrap();
        if std::fs::metadata(&self.path).is_ok_and(|m| m.len() >= self.rotate_at) {
            self.rotate()?;
        }
        store::append_private(&self.path, &line)
    }

    fn rotated(&self, n: u32) -> PathBuf {
        let mut p = self.path.clone().into_os_string();
        p.push(format!(".{n}"));
        p.into()
    }

    /// audit.jsonl → .1 → .2 → .3; the oldest goes. Renames keep the 0600 mode.
    fn rotate(&self) -> Result<()> {
        let _ = std::fs::remove_file(self.rotated(KEEP_ROTATED));
        for n in (1..KEEP_ROTATED).rev() {
            let from = self.rotated(n);
            if from.exists() {
                std::fs::rename(&from, self.rotated(n + 1))?;
            }
        }
        std::fs::rename(&self.path, self.rotated(1))?;
        Ok(())
    }

    /// The newest `limit` entries, newest first, read from the end of the
    /// current file only (at most 1 MiB). Unreadable lines are skipped.
    pub fn recent(&self, limit: usize) -> Vec<Entry> {
        let Ok(mut f) = std::fs::File::open(&self.path) else { return Vec::new() };
        let Ok(len) = f.metadata().map(|m| m.len()) else { return Vec::new() };
        let start = len.saturating_sub(TAIL_BYTES);
        let mut buf = Vec::new();
        if f.seek(SeekFrom::Start(start)).is_err() || f.take(TAIL_BYTES).read_to_end(&mut buf).is_err() {
            return Vec::new();
        }
        let text = String::from_utf8_lossy(&buf);
        // Starting mid-file, the first line is probably cut: drop it.
        let lines = text.lines().skip(usize::from(start > 0));
        let lines: Vec<&str> = lines.collect();
        lines.iter().rev().filter_map(|l| serde_json::from_str(l).ok()).take(limit).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_and_reads_back_newest_first() {
        let d = tempfile::tempdir().unwrap();
        let a = Audit::new(d.path());
        for i in 0..3 {
            a.record(Entry {
                time: i,
                passkey: "laptop".into(),
                access_email: None,
                action: "site.add".into(),
                target: format!("s{i}"),
                outcome: "ok".into(),
                job: None,
            });
        }
        std::fs::write(a.path(), format!("{}garbage\n", std::fs::read_to_string(a.path()).unwrap())).unwrap();
        let r = a.recent(2);
        assert_eq!(r.iter().map(|e| e.target.as_str()).collect::<Vec<_>>(), ["s2", "s1"]);
    }

    fn entry(i: u64) -> Entry {
        Entry {
            time: i,
            passkey: "laptop".into(),
            access_email: None,
            action: "site.add".into(),
            target: format!("s{i}"),
            outcome: "ok".into(),
            job: None,
        }
    }

    #[test]
    fn rotates_and_keeps_three_old_files() {
        let d = tempfile::tempdir().unwrap();
        let a = Audit::new(d.path()).rotating_at(400);
        for i in 0..60 {
            a.record(entry(i));
        }
        assert!(std::fs::metadata(a.path()).unwrap().len() < 400 + 200);
        for n in 1..=KEEP_ROTATED {
            let p = a.rotated(n);
            assert!(p.exists(), "{}", p.display());
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                assert_eq!(std::fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o600);
            }
        }
        assert!(!a.rotated(KEEP_ROTATED + 1).exists());
        assert_eq!(a.recent(1)[0].target, "s59", "the newest entry is in the current file");
    }

    #[test]
    fn reads_only_the_tail() {
        let d = tempfile::tempdir().unwrap();
        let a = Audit::new(d.path());
        let line = serde_json::to_string(&entry(0)).unwrap();
        // More than TAIL_BYTES of old entries, then a few new ones.
        let old = (TAIL_BYTES as usize / line.len()) + 100;
        let mut text = String::new();
        for i in 0..old {
            text.push_str(&serde_json::to_string(&entry(i as u64)).unwrap());
            text.push('\n');
        }
        std::fs::write(a.path(), text).unwrap();
        a.record(entry(999_999));
        let r = a.recent(500);
        assert_eq!(r.len(), 500);
        assert_eq!(r[0].target, "s999999");
        assert!(r.iter().all(|e| e.time >= 100), "nothing from the start of the file");
    }
}
