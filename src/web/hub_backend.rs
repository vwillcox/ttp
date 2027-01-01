//! The web UI's [`Backend`] on top of the running [`Hub`]: config edits go
//! through `Hub::update_config`, and long actions run as hub jobs.

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Result, bail};
use async_trait::async_trait;
use tokio::sync::broadcast;

use super::backend::{Action, Backend, ConfigEdit, JobEvent, JobInfo, JobState};
use crate::config::Config;
use crate::hub::{self, Hub, JobSnapshot};
use crate::{acme, ops, verify};

/// How long a Verify job waits for the hostname to answer through the tunnel.
const VERIFY_TIMEOUT: Duration = Duration::from_secs(60);

pub struct HubBackend(pub Arc<Hub>);

fn info(s: JobSnapshot) -> JobInfo {
    let (state, summary) = match s.state {
        hub::JobState::Running => (JobState::Running, None),
        hub::JobState::Succeeded(m) => (JobState::Succeeded, Some(m)),
        hub::JobState::Failed(m) => (JobState::Failed, Some(m)),
    };
    JobInfo {
        id: s.id.to_string(),
        kind: s.kind,
        target: s.target,
        actor: s.actor,
        state,
        started: s.started,
        finished: s.finished,
        lines: s.log.into_iter().map(|(_, l)| l).collect(),
        summary,
    }
}

fn count(lines: &[String], what: &str) -> String {
    match lines.len() {
        0 => format!("nothing to {what}"),
        1 => format!("1 change {what}"),
        n => format!("{n} changes {what}"),
    }
}

#[async_trait]
impl Backend for HubBackend {
    fn config(&self) -> Arc<Config> {
        self.0.config()
    }

    fn tunnel(&self) -> Option<crate::hub::TunnelStatus> {
        Some(self.0.tunnel_status())
    }

    fn visits(&self, since: u64) -> Result<Vec<crate::visits::Row>> {
        self.0.visits().rows(since)
    }

    fn server_errors(&self, site: &str, since: u64) -> Result<Vec<crate::visits::ErrorRow>> {
        self.0.visits().errors(site, since)
    }

    fn recent_requests(&self, site: &str, n: usize) -> Vec<hub::AccessEntry> {
        self.0.access_tap().recent_for(site, n)
    }

    async fn update_config(&self, actor: &str, what: &str, edit: ConfigEdit) -> Result<Arc<Config>> {
        self.0.update_config(actor, what, move |c| edit(c)).await
    }

    fn start(&self, action: Action, actor: &str) -> Result<String> {
        let (kind, target) = (action.kind(), action.target());
        let hub = self.0.clone();
        let id = self.0.jobs().spawn(kind, &target, actor, move |ctx| async move {
            let ctx = Some(&ctx);
            match action {
                Action::IssueCert { site, staging } => {
                    let issued = ops::issue_cert(&hub, &site, staging, ctx).await?;
                    let which = if staging { "staging certificate" } else { "certificate" };
                    Ok(format!("{which} for {site} valid until {}", acme::fmt_time(issued.not_after)))
                }
                Action::Apply { connector, hosts, tunnel_only } => {
                    let lines = ops::apply(&hub, &connector, &hosts, tunnel_only, ctx).await?;
                    Ok(count(&lines, "applied"))
                }
                Action::Rollback { file } => {
                    let lines = ops::rollback(&hub, &file, ctx).await?;
                    Ok(format!("{} record(s) restored", lines.len()))
                }
                Action::MoveSite { site } => {
                    let checks = ops::move_site(&hub, &site, ctx).await?;
                    let bad: Vec<&str> = checks.iter().filter(|v| !v.ok()).map(|v| v.host.as_str()).collect();
                    if !bad.is_empty() {
                        bail!("moved, but these didn't verify: {}", bad.join(", "));
                    }
                    Ok(format!("{site} goes through its tunnel ({} hostname(s) verified)", checks.len()))
                }
                Action::RemoveSite { site } => {
                    let lines = ops::remove_site(&hub, &site, ctx).await?;
                    Ok(format!("{site} removed; {}", count(&lines, "applied")))
                }
                Action::Verify { host } => {
                    let v = verify::through_hostname(&hub, &host, VERIFY_TIMEOUT, ctx).await?;
                    if !v.ok() {
                        bail!("{host} answered {} but didn't reach the right machine", v.status);
                    }
                    Ok(format!("{host} answered {} via {}", v.status, v.key_exchange))
                }
            }
        });
        Ok(id.to_string())
    }

    fn job(&self, id: &str) -> Option<JobInfo> {
        self.0.jobs().get(id.parse().ok()?).map(info)
    }

    fn jobs(&self) -> Vec<JobInfo> {
        let mut all: Vec<JobInfo> = self.0.jobs().list().into_iter().map(info).collect();
        all.sort_by_key(|j| std::cmp::Reverse(j.started));
        all
    }

    fn subscribe(&self, id: &str) -> Option<broadcast::Receiver<JobEvent>> {
        self.0.jobs().subscribe(id.parse().ok()?)
    }

    async fn connector_bundle(&self, name: &str) -> Result<Vec<(String, Vec<u8>)>> {
        ops::connector_bundle(&self.0, name).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn edits_go_through_the_hub_and_jobs_are_listed() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = Config::default();
        cfg.server.cert_dir = Some(dir.path().join("certs"));
        cfg.sites.push(
            toml::from_str(
                "name = \"app\"\nhosts = [\"app.example.com\"]\nupstream = \"http://127.0.0.1:3100\"\nexposure = \"lan\"",
            )
            .unwrap(),
        );
        let path = dir.path().join("ttp.toml");
        cfg.save(&path).unwrap();
        let hub = Hub::offline(path.clone(), cfg, dir.path().join("history")).unwrap();
        let b = HubBackend(hub);

        let edit: ConfigEdit = Box::new(|c: &mut Config| {
            c.sites[0].enabled = false;
            Ok(())
        });
        let new = b.update_config("test via web", "site.toggle app", edit).await.unwrap();
        assert!(!new.sites[0].enabled && !b.config().sites[0].enabled);
        assert!(std::fs::read_to_string(&path).unwrap().contains("enabled = false"));
        let bad: ConfigEdit = Box::new(|c: &mut Config| {
            c.sites[0].hosts = vec!["not a host".into()];
            Ok(())
        });
        assert!(b.update_config("test via web", "bad", bad).await.is_err());
        assert_eq!(b.config().sites[0].hosts, ["app.example.com"], "a bad edit changes nothing");

        // A job that fails at once (no such site) is still a job with a log.
        let id = b.start(Action::MoveSite { site: "missing".into() }, "test via web").unwrap();
        let mut done = None;
        for _ in 0..100 {
            if let Some(j) = b.job(&id).filter(|j| j.state != JobState::Running) {
                done = Some(j);
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let j = done.expect("the job finished");
        assert_eq!((j.state, j.kind.as_str(), j.actor.as_str()), (JobState::Failed, "move-site", "test via web"));
        assert!(j.summary.unwrap().contains("missing"));
        assert_eq!(b.jobs().len(), 1);
        assert!(b.job("nope").is_none() && b.subscribe("nope").is_none());

        // Finished jobs beyond the last 100 are forgotten.
        for i in 0..110 {
            b.0.jobs().spawn("verify", &format!("h{i}.example.com"), "test", |_| async { Ok("ok".to_owned()) });
        }
        for _ in 0..100 {
            if b.jobs().iter().all(|j| j.state != JobState::Running) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let jobs = b.jobs();
        assert_eq!(jobs.len(), crate::jobs::KEEP_JOBS);
        assert_eq!(jobs[0].target, "h109.example.com", "newest first, oldest dropped");
    }
}
