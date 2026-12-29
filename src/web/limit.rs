//! Global rate limits for the sign-in endpoints. Global (not per client)
//! because the UI has one user: a flood from anywhere is worth slowing.
//!
//! Accepted risk: someone who can reach these endpoints can use up the
//! allowance (and the 64 challenge slots in [`super::auth`]) and so delay
//! a real sign-in for a minute or two. On the public hostname that takes
//! getting past Cloudflare Access first, and on loopback a local process;
//! either way it can't get them signed in, and the audit log records at
//! most one "rate limited" line per window, so it can't be flushed.

use std::sync::Mutex;
use std::sync::atomic::AtomicU64;
use std::time::{Duration, Instant};

/// At most `max` events per fixed window of `per`.
pub struct Window {
    max: u32,
    per: Duration,
    state: Mutex<State>,
}

struct State {
    started: Instant,
    count: u32,
    /// The limit has been reported (logged) in this window.
    reported: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Verdict {
    Allowed,
    /// Over the limit; `first` only the first time in this window, so a
    /// flood is logged once.
    Limited {
        first: bool,
    },
}

impl Window {
    pub fn new(max: u32, per: Duration) -> Window {
        Window { max, per, state: Mutex::new(State { started: Instant::now(), count: 0, reported: false }) }
    }

    /// Count an event.
    pub fn check(&self) -> Verdict {
        let mut st = self.state.lock().unwrap();
        if st.started.elapsed() >= self.per {
            *st = State { started: Instant::now(), count: 0, reported: false };
        }
        if st.count >= self.max {
            let first = !st.reported;
            st.reported = true;
            return Verdict::Limited { first };
        }
        st.count += 1;
        Verdict::Allowed
    }
}

pub struct RateLimits {
    /// Sign-in and confirmation starts.
    pub sign_in: Window,
    /// Enrolment code attempts.
    pub enrol: Window,
    /// Sign-in, enrolment and confirmation finishes.
    pub finish: Window,
    /// Finishes naming a challenge that doesn't exist (made up, used or
    /// expired): counted, never logged one by one.
    pub unknown_flows: AtomicU64,
}

impl Default for RateLimits {
    fn default() -> Self {
        RateLimits {
            sign_in: Window::new(30, Duration::from_secs(60)),
            enrol: Window::new(10, Duration::from_secs(60)),
            finish: Window::new(30, Duration::from_secs(60)),
            unknown_flows: AtomicU64::new(0),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_window_allows_its_quota_then_refuses() {
        let w = Window::new(3, Duration::from_secs(60));
        assert!((0..3).all(|_| w.check() == Verdict::Allowed));
        assert_eq!(w.check(), Verdict::Limited { first: true });
        assert_eq!(w.check(), Verdict::Limited { first: false }, "reported once per window");
        let quick = Window::new(1, Duration::from_millis(20));
        assert_eq!(quick.check(), Verdict::Allowed);
        assert_ne!(quick.check(), Verdict::Allowed);
        std::thread::sleep(Duration::from_millis(30));
        assert_eq!(quick.check(), Verdict::Allowed, "a new window starts afresh");
    }
}
