//! Background jobs for long operations (issuing a certificate, moving a site),
//! with a log that the web UI can show live.

use std::collections::VecDeque;
use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use anyhow::Result;
use serde::Serialize;
use tokio::sync::broadcast;
use tracing::{info, warn};

pub type JobId = u64;

/// Jobs kept for the UI; the oldest finished ones are dropped first.
pub const KEEP_JOBS: usize = 100;
/// Log lines kept per job.
const KEEP_LINES: usize = 2000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "state", content = "message", rename_all = "snake_case")]
pub enum JobState {
    Running,
    /// Finished; the job's summary.
    Succeeded(String),
    /// Failed; the error with its causes.
    Failed(String),
}

impl JobState {
    pub fn is_running(&self) -> bool {
        matches!(self, JobState::Running)
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct JobSnapshot {
    pub id: JobId,
    /// What it does, e.g. "issue-cert" or "move-site".
    pub kind: String,
    /// What it acts on, e.g. a site name.
    pub target: String,
    /// Who started it (a passkey name, or "cli").
    pub actor: String,
    pub state: JobState,
    pub started: SystemTime,
    pub finished: Option<SystemTime>,
    pub log: Vec<(SystemTime, String)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JobEvent {
    Line(String),
    Done(JobState),
}

struct Entry {
    snap: JobSnapshot,
    tx: broadcast::Sender<JobEvent>,
}

#[derive(Default)]
struct Inner {
    /// Oldest first.
    jobs: VecDeque<Entry>,
}

impl Inner {
    fn get_mut(&mut self, id: JobId) -> Option<&mut Entry> {
        self.jobs.iter_mut().find(|e| e.snap.id == id)
    }

    fn prune(&mut self) {
        while self.jobs.len() > KEEP_JOBS {
            match self.jobs.iter().position(|e| !e.snap.state.is_running()) {
                Some(i) => {
                    self.jobs.remove(i);
                }
                None => break,
            }
        }
    }
}

/// The job registry. Cheap to clone; clones share the same jobs.
#[derive(Clone, Default)]
pub struct Jobs {
    next: Arc<AtomicU64>,
    inner: Arc<Mutex<Inner>>,
}

/// Handed to a running job, to report progress.
#[derive(Clone)]
pub struct JobCtx {
    id: JobId,
    actor: Arc<str>,
    jobs: Jobs,
}

impl JobCtx {
    pub fn id(&self) -> JobId {
        self.id
    }

    /// Who started the job.
    pub fn actor(&self) -> &str {
        &self.actor
    }

    /// Add a line to the job's log (also sent to the process log).
    pub fn log(&self, line: impl Into<String>) {
        let line = line.into();
        info!(target: "ttp::job", job = self.id, "{line}");
        let mut inner = self.jobs.inner.lock().expect("jobs lock");
        if let Some(e) = inner.get_mut(self.id) {
            if e.snap.log.len() >= KEEP_LINES {
                e.snap.log.remove(0);
            }
            e.snap.log.push((SystemTime::now(), line.clone()));
            let _ = e.tx.send(JobEvent::Line(line));
        }
    }
}

impl Jobs {
    pub fn new() -> Jobs {
        Jobs::default()
    }

    /// Start `f` in the background. Its `Ok` value becomes the job's summary;
    /// an error (or a panic) marks the job failed.
    pub fn spawn<F, Fut>(&self, kind: &str, target: &str, actor: &str, f: F) -> JobId
    where
        F: FnOnce(JobCtx) -> Fut + Send + 'static,
        Fut: Future<Output = Result<String>> + Send + 'static,
    {
        let id = self.next.fetch_add(1, Ordering::Relaxed) + 1;
        let (tx, _) = broadcast::channel(256);
        {
            let mut inner = self.inner.lock().expect("jobs lock");
            inner.jobs.push_back(Entry {
                snap: JobSnapshot {
                    id,
                    kind: kind.into(),
                    target: target.into(),
                    actor: actor.into(),
                    state: JobState::Running,
                    started: SystemTime::now(),
                    finished: None,
                    log: Vec::new(),
                },
                tx,
            });
            inner.prune();
        }
        info!(target: "ttp::job", job = id, kind, target, actor, "job started");
        let ctx = JobCtx { id, actor: Arc::from(actor), jobs: self.clone() };
        let work = tokio::spawn(f(ctx));
        let jobs = self.clone();
        tokio::spawn(async move {
            let state = match work.await {
                Ok(Ok(summary)) => JobState::Succeeded(summary),
                Ok(Err(e)) => JobState::Failed(format!("{e:#}")),
                Err(e) if e.is_panic() => JobState::Failed("the job crashed (panic)".into()),
                Err(_) => JobState::Failed("the job was cancelled".into()),
            };
            jobs.finish(id, state);
        });
        id
    }

    fn finish(&self, id: JobId, state: JobState) {
        match &state {
            JobState::Failed(e) => warn!(target: "ttp::job", job = id, error = %e, "job failed"),
            _ => info!(target: "ttp::job", job = id, "job finished"),
        }
        let mut inner = self.inner.lock().expect("jobs lock");
        if let Some(e) = inner.get_mut(id) {
            e.snap.state = state.clone();
            e.snap.finished = Some(SystemTime::now());
            let _ = e.tx.send(JobEvent::Done(state));
        }
        inner.prune();
    }

    pub fn get(&self, id: JobId) -> Option<JobSnapshot> {
        self.inner.lock().expect("jobs lock").jobs.iter().find(|e| e.snap.id == id).map(|e| e.snap.clone())
    }

    /// Newest first.
    pub fn list(&self) -> Vec<JobSnapshot> {
        self.inner.lock().expect("jobs lock").jobs.iter().rev().map(|e| e.snap.clone()).collect()
    }

    /// Events from now on. To show a whole job, subscribe first and then
    /// call [`Jobs::get`] for what happened before; a finished job sends nothing more.
    pub fn subscribe(&self, id: JobId) -> Option<broadcast::Receiver<JobEvent>> {
        self.inner.lock().expect("jobs lock").jobs.iter().find(|e| e.snap.id == id).map(|e| e.tx.subscribe())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    async fn wait_done(jobs: &Jobs, id: JobId) -> JobSnapshot {
        for _ in 0..200 {
            let s = jobs.get(id).unwrap();
            if !s.state.is_running() {
                return s;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        panic!("job {id} never finished");
    }

    #[tokio::test]
    async fn jobs_log_succeed_and_fail() {
        let jobs = Jobs::new();
        let (gate_tx, gate_rx) = tokio::sync::oneshot::channel::<()>();
        let ok = jobs.spawn("issue-cert", "app", "tester", |ctx| async move {
            ctx.log("step one");
            gate_rx.await.ok();
            ctx.log("step two");
            Ok("done".into())
        });
        let mut events = jobs.subscribe(ok).unwrap();
        assert!(jobs.get(ok).unwrap().state.is_running());
        gate_tx.send(()).unwrap();
        let snap = wait_done(&jobs, ok).await;
        assert_eq!(snap.state, JobState::Succeeded("done".into()));
        assert_eq!(snap.log.iter().map(|(_, l)| l.as_str()).collect::<Vec<_>>(), ["step one", "step two"]);
        assert_eq!((snap.kind.as_str(), snap.target.as_str(), snap.actor.as_str()), ("issue-cert", "app", "tester"));
        assert!(snap.finished.is_some());
        // Subscribed after "step one": the rest arrives in order.
        let mut seen = Vec::new();
        while let Ok(e) = events.recv().await {
            let done = matches!(e, JobEvent::Done(_));
            seen.push(e);
            if done {
                break;
            }
        }
        assert_eq!(seen.last(), Some(&JobEvent::Done(JobState::Succeeded("done".into()))));
        assert!(seen.contains(&JobEvent::Line("step two".into())));

        let bad = jobs.spawn("move-site", "app", "tester", |_| async { anyhow::bail!("upstream refused") });
        assert_eq!(wait_done(&jobs, bad).await.state, JobState::Failed("upstream refused".into()));

        let boom = jobs.spawn("x", "y", "z", |_| async { panic!("oops") });
        assert!(matches!(wait_done(&jobs, boom).await.state, JobState::Failed(m) if m.contains("panic")));

        let ids: Vec<JobId> = jobs.list().iter().map(|j| j.id).collect();
        assert_eq!(ids, vec![boom, bad, ok], "newest first");
        assert!(jobs.get(999).is_none() && jobs.subscribe(999).is_none());
    }

    #[tokio::test]
    async fn old_finished_jobs_are_dropped_but_running_ones_kept() {
        let jobs = Jobs::new();
        let (_hold, rx) = tokio::sync::watch::channel(());
        let mut rx2 = rx.clone();
        let running = jobs.spawn("long", "t", "a", move |_| async move {
            let _ = rx2.changed().await;
            Ok(String::new())
        });
        let mut last = 0;
        for i in 0..KEEP_JOBS + 10 {
            last = jobs.spawn("quick", &i.to_string(), "a", |_| async { Ok(String::new()) });
        }
        wait_done(&jobs, last).await;
        tokio::time::sleep(Duration::from_millis(20)).await;
        let list = jobs.list();
        assert!(list.len() <= KEEP_JOBS + 1, "{}", list.len());
        assert!(jobs.get(running).is_some(), "a running job is never dropped");
        drop(rx);
    }
}
