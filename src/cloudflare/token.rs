//! The Cloudflare API token, read from the OS keychain once and kept.
//!
//! Reading the keychain can block for as long as nobody answers: macOS asks
//! on the hub's screen whether ttp may read the item (again after every
//! update, because the binary's signature changes), and a Secret Service
//! may be slow to unlock. So reads happen on a blocking thread, at most one
//! at a time, and callers wait a bounded time for it ([`KEYCHAIN_WAIT`]).
//! A read that is still waiting is joined, never repeated; one that failed
//! is retried by the next caller.

use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use anyhow::Result;
use tokio::sync::watch;

use super::Client;
use crate::secrets::{self, Secret, SecretName};

/// How long a caller waits for the keychain before giving up (the read
/// itself carries on, and the next caller joins it).
pub const KEYCHAIN_WAIT: Duration = Duration::from_secs(10);

/// Why there's no client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenError {
    /// The keychain hasn't answered yet (most likely a prompt on the hub).
    Waiting,
    /// The keychain answered: no token, or an error.
    Failed(String),
}

impl std::fmt::Display for TokenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TokenError::Waiting if cfg!(target_os = "macos") => f.write_str(
                "waiting for Keychain approval on the hub: on the Mac's screen, click Always Allow for ttp \
                 (asked again after each update; `ttp secret move-to-file cloudflare` stops the prompts)",
            ),
            TokenError::Waiting => {
                f.write_str("couldn't read the Cloudflare token from the keyring: it hasn't answered yet")
            }
            TokenError::Failed(e) => f.write_str(e),
        }
    }
}

impl std::error::Error for TokenError {}

type LoadFn = Arc<dyn Fn() -> Result<Secret> + Send + Sync>;
/// `None` while the read is running; then its outcome.
type Outcome = Option<Result<(), TokenError>>;

#[derive(Default)]
struct State {
    token: Option<Secret>,
    reading: Option<watch::Receiver<Outcome>>,
}

pub struct TokenLoader {
    load: LoadFn,
    state: Arc<Mutex<State>>,
}

impl TokenLoader {
    pub fn new(load: impl Fn() -> Result<Secret> + Send + Sync + 'static) -> TokenLoader {
        TokenLoader { load: Arc::new(load), state: Arc::default() }
    }

    /// The process-wide loader for the Cloudflare token in the OS keychain.
    pub fn keychain() -> &'static TokenLoader {
        static LOADER: OnceLock<TokenLoader> = OnceLock::new();
        LOADER.get_or_init(|| TokenLoader::new(|| secrets::require(SecretName::Cloudflare)))
    }

    /// A client, waiting at most [`KEYCHAIN_WAIT`] for the keychain.
    pub async fn client(&self) -> Result<Client> {
        self.client_within(KEYCHAIN_WAIT).await
    }

    pub async fn client_within(&self, wait: Duration) -> Result<Client> {
        let token = self.token_within(wait).await?;
        Client::new(token)
    }

    async fn token_within(&self, wait: Duration) -> Result<Secret, TokenError> {
        let mut rx = {
            let mut st = self.state.lock().expect("token state lock");
            if let Some(t) = &st.token {
                return Ok(t.clone());
            }
            match &st.reading {
                Some(rx) => rx.clone(),
                None => {
                    let (tx, rx) = watch::channel(None);
                    st.reading = Some(rx.clone());
                    let (load, state) = (self.load.clone(), self.state.clone());
                    tokio::task::spawn_blocking(move || {
                        let read = load();
                        let mut st = state.lock().expect("token state lock");
                        st.reading = None;
                        let outcome = match read {
                            Ok(t) => {
                                st.token = Some(t);
                                Ok(())
                            }
                            Err(e) => Err(TokenError::Failed(format!("{e:#}"))),
                        };
                        drop(st);
                        let _ = tx.send(Some(outcome));
                    });
                    rx
                }
            }
        };
        match tokio::time::timeout(wait, rx.wait_for(Option::is_some)).await {
            Err(_) => Err(TokenError::Waiting),
            // The read's thread ended without an answer (it panicked).
            Ok(Err(_)) => Err(TokenError::Failed("reading the keychain failed".into())),
            Ok(Ok(outcome)) => match outcome.clone().expect("checked by wait_for") {
                Ok(()) => {
                    let st = self.state.lock().expect("token state lock");
                    // Forgotten between the read and now: count it as waiting.
                    st.token.clone().ok_or(TokenError::Waiting)
                }
                Err(e) => Err(e),
            },
        }
    }

    /// Drop the kept token, so the next caller reads the keychain again
    /// (after `ttp secret set cloudflare`; done on SIGHUP).
    pub fn forget(&self) {
        self.state.lock().expect("token state lock").token = None;
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    fn secret() -> Secret {
        Secret::new("test-token-value".into()).unwrap()
    }

    #[tokio::test]
    async fn the_token_is_read_once_and_kept() {
        let reads = Arc::new(AtomicUsize::new(0));
        let r = reads.clone();
        let loader = TokenLoader::new(move || {
            r.fetch_add(1, Ordering::SeqCst);
            Ok(secret())
        });
        for _ in 0..3 {
            loader.client_within(Duration::from_secs(5)).await.unwrap();
        }
        assert_eq!(reads.load(Ordering::SeqCst), 1);
        loader.forget();
        loader.client_within(Duration::from_secs(5)).await.unwrap();
        assert_eq!(reads.load(Ordering::SeqCst), 2, "read again after forget");
    }

    #[tokio::test]
    async fn a_blocked_read_times_out_is_joined_not_repeated_and_then_used() {
        let reads = Arc::new(AtomicUsize::new(0));
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let release_rx = Mutex::new(release_rx);
        let r = reads.clone();
        let loader = TokenLoader::new(move || {
            r.fetch_add(1, Ordering::SeqCst);
            // Blocks like a keychain prompt nobody has answered yet.
            release_rx.lock().unwrap().recv().unwrap();
            Ok(secret())
        });
        let started = std::time::Instant::now();
        for _ in 0..3 {
            let Err(err) = loader.client_within(Duration::from_millis(50)).await else { panic!("no token yet") };
            assert_eq!(err.downcast_ref::<TokenError>(), Some(&TokenError::Waiting), "{err:#}");
        }
        assert!(started.elapsed() < Duration::from_secs(2), "callers don't hang");
        assert_eq!(reads.load(Ordering::SeqCst), 1, "one read, joined by later callers");
        release_tx.send(()).unwrap();
        loader.client_within(Duration::from_secs(5)).await.unwrap();
        assert_eq!(reads.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn a_failed_read_is_retried_by_the_next_caller() {
        let reads = Arc::new(AtomicUsize::new(0));
        let r = reads.clone();
        let loader = TokenLoader::new(move || {
            if r.fetch_add(1, Ordering::SeqCst) == 0 { anyhow::bail!("no token stored yet") } else { Ok(secret()) }
        });
        let Err(err) = loader.client_within(Duration::from_secs(5)).await else { panic!("the first read fails") };
        assert!(format!("{err:#}").contains("no token stored yet"), "{err:#}");
        loader.client_within(Duration::from_secs(5)).await.unwrap();
        assert_eq!(reads.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn the_waiting_message_says_what_to_do() {
        let msg = TokenError::Waiting.to_string();
        if cfg!(target_os = "macos") {
            assert!(msg.contains("Always Allow"), "{msg}");
        } else {
            assert!(msg.contains("keyring"), "{msg}");
        }
    }
}
