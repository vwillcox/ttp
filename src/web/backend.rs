//! What the web UI needs from the running hub to change things.
//!
//! The UI codes against this small trait rather than the hub itself, so it
//! can be tested with a fake and stays read-only when there is no hub
//! (`ttp ui` on its own).

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use anyhow::Result;
use async_trait::async_trait;
use tokio::sync::broadcast;

use crate::config::Config;

/// A change to the config, applied by the hub to a copy and kept only if
/// the result validates.
pub type ConfigEdit = Box<dyn FnOnce(&mut Config) -> Result<()> + Send>;

/// Long-running work the UI can start. Each becomes a job with a live log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// Issue (or re-issue) a site's certificate.
    IssueCert { site: String, staging: bool },
    /// Apply the Cloudflare plan for a connector. `hosts` limits DNS and
    /// Access changes (empty: all of them); `tunnel_only` skips them.
    Apply { connector: String, hosts: Vec<String>, tunnel_only: bool },
    /// Restore the DNS records saved in a rollback file.
    Rollback { file: PathBuf },
    /// Move a site to its tunnel: certificate if needed, ingress, DNS, then
    /// a check that traffic arrives.
    MoveSite { site: String },
    /// Take a site off its tunnel and out of the config.
    RemoveSite { site: String },
    /// Check that a hostname reaches ttp through its tunnel.
    Verify { host: String },
}

impl Action {
    pub fn kind(&self) -> &'static str {
        match self {
            Action::IssueCert { .. } => "issue-cert",
            Action::Apply { .. } => "apply",
            Action::Rollback { .. } => "rollback",
            Action::MoveSite { .. } => "move-site",
            Action::RemoveSite { .. } => "remove-site",
            Action::Verify { .. } => "verify",
        }
    }

    pub fn target(&self) -> String {
        match self {
            Action::IssueCert { site, staging: true } => format!("{site} (staging)"),
            Action::IssueCert { site, .. } | Action::MoveSite { site } | Action::RemoveSite { site } => site.clone(),
            Action::Apply { connector, hosts, tunnel_only } => {
                if *tunnel_only {
                    format!("{connector} (tunnel only)")
                } else if hosts.is_empty() {
                    format!("{connector} (all hosts)")
                } else {
                    format!("{connector}: {}", hosts.join(", "))
                }
            }
            Action::Rollback { file } => file.file_name().map(|f| f.to_string_lossy().into_owned()).unwrap_or_default(),
            Action::Verify { host } => host.clone(),
        }
    }

    /// Everything but a check changes something: it needs a fresh passkey
    /// confirmation, and only one such job runs at a time.
    pub fn changes_state(&self) -> bool {
        kind_changes_state(self.kind())
    }
}

/// Whether a job of this kind changes DNS, Cloudflare, certificates or the
/// config (everything but `verify`).
pub fn kind_changes_state(kind: &str) -> bool {
    kind != "verify"
}

/// Jobs running at once, of any kind.
pub const MAX_RUNNING_JOBS: usize = 8;
/// The same job asked for again this soon is a double submit: the earlier
/// one is shown instead of starting another.
pub const DOUBLE_SUBMIT_WINDOW: Duration = Duration::from_secs(10);

/// Whether a job may start now, given the hub's jobs.
#[derive(Debug, PartialEq, Eq)]
pub enum Gate {
    Start,
    /// The same job is running, or was started a moment ago.
    Existing(String),
    /// Another change is running; changes run one at a time.
    Busy {
        id: String,
        kind: String,
        target: String,
    },
    /// Too many jobs are running.
    Full,
}

/// The change job running now, if any (changes run one at a time).
pub fn running_change(jobs: &[JobInfo]) -> Option<&JobInfo> {
    jobs.iter().find(|j| j.state == JobState::Running && kind_changes_state(&j.kind))
}

pub fn gate(jobs: &[JobInfo], action: &Action) -> Gate {
    let (kind, target) = (action.kind(), action.target());
    let same = |j: &&JobInfo| j.kind == kind && j.target == target;
    if let Some(j) = jobs
        .iter()
        .filter(same)
        .find(|j| j.state == JobState::Running || j.started.elapsed().is_ok_and(|age| age < DOUBLE_SUBMIT_WINDOW))
    {
        return Gate::Existing(j.id.clone());
    }
    if action.changes_state()
        && let Some(j) = running_change(jobs)
    {
        return Gate::Busy { id: j.id.clone(), kind: j.kind.clone(), target: j.target.clone() };
    }
    if jobs.iter().filter(|j| j.state == JobState::Running).count() >= MAX_RUNNING_JOBS {
        return Gate::Full;
    }
    Gate::Start
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JobState {
    Running,
    Succeeded,
    Failed,
}

#[derive(Debug, Clone)]
pub struct JobInfo {
    pub id: String,
    pub kind: String,
    pub target: String,
    pub actor: String,
    pub state: JobState,
    pub started: SystemTime,
    pub finished: Option<SystemTime>,
    pub lines: Vec<String>,
    /// One-line outcome once finished.
    pub summary: Option<String>,
}

/// Live job events: `Line(text)` and finally `Done(state)`.
pub use crate::jobs::JobEvent;

#[async_trait]
pub trait Backend: Send + Sync + 'static {
    /// The config being served right now.
    fn config(&self) -> Arc<Config>;
    /// Change the config: validate, save (keeping the previous version) and
    /// reload the proxy without a restart.
    async fn update_config(&self, actor: &str, what: &str, edit: ConfigEdit) -> Result<Arc<Config>>;
    /// Start a job; returns its id at once.
    fn start(&self, action: Action, actor: &str) -> Result<String>;
    fn job(&self, id: &str) -> Option<JobInfo>;
    /// Recent jobs, newest first.
    fn jobs(&self) -> Vec<JobInfo>;
    /// Live events for a running job.
    fn subscribe(&self, id: &str) -> Option<broadcast::Receiver<JobEvent>>;
    /// Files for running a connector's tunnel on its machine. They contain
    /// the tunnel token.
    async fn connector_bundle(&self, name: &str) -> Result<Vec<(String, Vec<u8>)>>;
    /// The hub tunnel as this machine sees it (cloudflared and its edge
    /// connections), without asking Cloudflare's API.
    fn tunnel(&self) -> Option<crate::hub::TunnelStatus> {
        None
    }
    /// ttp's own request counts from `since` (Unix seconds) on. May read the
    /// disk.
    fn visits(&self, _since: u64) -> Result<Vec<crate::visits::Row>> {
        Ok(Vec::new())
    }
    /// A site's server errors from `since` on, as ttp saw them.
    fn server_errors(&self, _site: &str, _since: u64) -> Result<Vec<crate::visits::ErrorRow>> {
        Ok(Vec::new())
    }
    /// A site's latest requests, newest first, since ttp started.
    fn recent_requests(&self, _site: &str, _n: usize) -> Vec<crate::hub::AccessEntry> {
        Vec::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn job(id: &str, kind: &str, target: &str, state: JobState, age_secs: u64) -> JobInfo {
        JobInfo {
            id: id.into(),
            kind: kind.into(),
            target: target.into(),
            actor: "test".into(),
            state,
            started: SystemTime::now() - Duration::from_secs(age_secs),
            finished: None,
            lines: Vec::new(),
            summary: None,
        }
    }

    #[test]
    fn one_change_at_a_time_and_no_double_submits() {
        let mv = Action::MoveSite { site: "app".into() };
        let verify = |h: &str| Action::Verify { host: h.into() };
        assert_eq!(gate(&[], &mv), Gate::Start);
        let running = [job("1", "move-site", "app", JobState::Running, 60)];
        assert_eq!(gate(&running, &mv), Gate::Existing("1".into()), "a double submit shows the running job");
        let apply = Action::Apply { connector: "hub".into(), hosts: vec![], tunnel_only: true };
        assert_eq!(
            gate(&running, &apply),
            Gate::Busy { id: "1".into(), kind: "move-site".into(), target: "app".into() },
            "tunnel-only applies count as changes too"
        );
        assert_eq!(gate(&running, &verify("app.example.com")), Gate::Start, "checks may run alongside");
        // Just finished: a second click within the window shows it again.
        let done = [job("2", "move-site", "app", JobState::Succeeded, 2)];
        assert_eq!(gate(&done, &mv), Gate::Existing("2".into()));
        let old = [job("2", "move-site", "app", JobState::Succeeded, 60)];
        assert_eq!(gate(&old, &mv), Gate::Start);
        // At most MAX_RUNNING_JOBS at once.
        let many: Vec<JobInfo> = (0..MAX_RUNNING_JOBS)
            .map(|i| job(&i.to_string(), "verify", &format!("h{i}.example.com"), JobState::Running, 60))
            .collect();
        assert_eq!(gate(&many, &verify("other.example.com")), Gate::Full);
        assert_eq!(gate(&many, &verify("h0.example.com")), Gate::Existing("0".into()));
    }
}
