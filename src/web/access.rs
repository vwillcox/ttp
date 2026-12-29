//! Checking the Cloudflare Access token on requests for the UI's public
//! hostname.
//!
//! Cloudflare Access signs a JWT for every request it lets through and sends
//! it to the origin in `Cf-Access-Jwt-Assertion`. The UI accepts a request
//! for `ui.public_host` only with a valid token: signed (RS256) by one of the
//! team's current keys from `https://<team>/cdn-cgi/access/certs`, issued by
//! that team, for the configured application (AUD), not expired, and naming
//! a person by email. So even a request that reaches the UI some other way
//! than through Access can't use the public hostname.

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use serde::Deserialize;
use tokio::sync::Mutex;

use crate::config::{PqPolicy, UiAccess};

pub const HEADER: &str = "cf-access-jwt-assertion";

/// Keys are fetched again at most this often, even for an unknown key id.
pub const REFETCH_INTERVAL: Duration = Duration::from_secs(60);
/// Keys are fetched again once they are this old, so a key Cloudflare has
/// withdrawn stops being accepted.
pub const KEY_TTL: Duration = Duration::from_secs(60 * 60);

/// Clock skew allowed on exp/nbf.
const LEEWAY_SECS: u64 = 30;

/// Fetches the team's signing keys, by key id. Replaced in tests.
pub type KeyFetcher =
    Arc<dyn Fn() -> Pin<Box<dyn Future<Output = Result<HashMap<String, DecodingKey>>> + Send>> + Send + Sync>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    pub email: String,
}

#[derive(Deserialize)]
struct Claims {
    #[serde(default)]
    email: Option<String>,
}

struct Keys {
    by_kid: HashMap<String, DecodingKey>,
    /// No fetch before this (the once-a-minute throttle).
    next_attempt: Option<Instant>,
    /// The keys are stale from this moment (fetched + KEY_TTL).
    stale_at: Option<Instant>,
}

pub struct AccessVerifier {
    issuer: String,
    aud: String,
    fetch: KeyFetcher,
    keys: Mutex<Keys>,
}

impl AccessVerifier {
    pub fn new(cfg: &UiAccess) -> AccessVerifier {
        let team = cfg.team_domain.clone();
        let fetch: KeyFetcher = Arc::new(move || {
            let team = team.clone();
            Box::pin(async move { fetch_keys(&team).await })
        });
        AccessVerifier::with_fetcher(cfg, fetch)
    }

    pub fn with_fetcher(cfg: &UiAccess, fetch: KeyFetcher) -> AccessVerifier {
        AccessVerifier {
            issuer: format!("https://{}", cfg.team_domain),
            aud: cfg.aud.clone(),
            fetch,
            keys: Mutex::new(Keys { by_kid: HashMap::new(), next_attempt: None, stale_at: None }),
        }
    }

    /// Check a token and return who it names.
    pub async fn verify(&self, token: &str) -> Result<Identity> {
        let header = decode_header(token).context("not a JWT")?;
        if header.alg != Algorithm::RS256 {
            bail!("unexpected signing algorithm {:?}", header.alg);
        }
        let kid = header.kid.ok_or_else(|| anyhow!("the token has no key id"))?;
        let key = self.key(&kid).await?;
        let mut v = Validation::new(Algorithm::RS256);
        v.set_audience(&[&self.aud]);
        v.set_issuer(&[&self.issuer]);
        v.set_required_spec_claims(&["exp", "iss", "aud"]);
        v.validate_nbf = true;
        v.leeway = LEEWAY_SECS;
        let data = decode::<Claims>(token, &key, &v).context("the Access token is not valid")?;
        match data.claims.email {
            Some(email) if !email.is_empty() => Ok(Identity { email }),
            _ => bail!("the Access token names no person (service tokens can't use the UI)"),
        }
    }

    async fn key(&self, kid: &str) -> Result<DecodingKey> {
        let mut keys = self.keys.lock().await;
        let now = Instant::now();
        let fresh = keys.stale_at.is_some_and(|t| now < t);
        if fresh && let Some(k) = keys.by_kid.get(kid) {
            return Ok(k.clone());
        }
        // An unknown key id (Cloudflare rotates keys) or keys older than
        // KEY_TTL: fetch again, but not more than once a minute however
        // many tokens arrive.
        if keys.next_attempt.is_none_or(|t| now >= t) {
            keys.next_attempt = Some(now + REFETCH_INTERVAL);
            match (self.fetch)().await {
                Ok(by_kid) => {
                    keys.by_kid = by_kid;
                    keys.stale_at = Some(now + KEY_TTL);
                }
                // Stale but known keys still beat none while Cloudflare is
                // unreachable; an unknown key id fails below either way.
                Err(e) if !keys.by_kid.is_empty() => {
                    tracing::warn!(error = %format!("{e:#}"), "couldn't refresh the Access signing keys; using the old ones");
                }
                Err(e) => return Err(e).context("fetching the Access signing keys"),
            }
        }
        keys.by_kid.get(kid).cloned().ok_or_else(|| anyhow!("unknown Access signing key {kid:?}"))
    }

    /// Make the cached keys stale and the throttle expired, as if an hour
    /// had passed.
    #[cfg(test)]
    async fn age_keys(&self) {
        let mut keys = self.keys.lock().await;
        keys.stale_at = Some(Instant::now());
        keys.next_attempt = Some(Instant::now());
    }
}

/// GET `https://<team>/cdn-cgi/access/certs` and keep the RSA keys.
async fn fetch_keys(team: &str) -> Result<HashMap<String, DecodingKey>> {
    let mut tls = crate::tls::upstream_client_config(crate::tls::provider(PqPolicy::Prefer), None)?;
    tls.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let http = reqwest::Client::builder()
        .tls_backend_preconfigured(tls)
        .https_only(true)
        .timeout(Duration::from_secs(15))
        .user_agent(concat!("ttp/", env!("CARGO_PKG_VERSION")))
        .build()?;
    let url = format!("https://{team}/cdn-cgi/access/certs");
    let set: JwkSet = http.get(&url).send().await?.error_for_status()?.json().await.context("parsing the key set")?;
    keys_from_set(&set)
}

pub fn keys_from_set(set: &JwkSet) -> Result<HashMap<String, DecodingKey>> {
    let mut out = HashMap::new();
    for jwk in &set.keys {
        let Some(kid) = jwk.common.key_id.clone() else { continue };
        if let Ok(key) = DecodingKey::from_jwk(jwk) {
            out.insert(kid, key);
        }
    }
    if out.is_empty() {
        bail!("the key set has no usable keys");
    }
    Ok(out)
}

#[cfg(test)]
pub mod testing {
    //! A throwaway RSA key for signing test tokens.
    use super::*;
    use jsonwebtoken::{EncodingKey, Header, encode};
    use std::sync::OnceLock;
    use std::time::{SystemTime, UNIX_EPOCH};

    pub const KID: &str = "test-kid";
    pub const TEAM: &str = "example.cloudflareaccess.com";
    pub const AUD: &str = "0123456789abcdef0123456789abcdef";

    fn pair() -> &'static (EncodingKey, DecodingKey) {
        static PAIR: OnceLock<(EncodingKey, DecodingKey)> = OnceLock::new();
        PAIR.get_or_init(|| {
            let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_RSA_SHA256).expect("RSA key");
            let enc = EncodingKey::from_rsa_pem(kp.serialize_pem().as_bytes()).unwrap();
            let dec = DecodingKey::from_rsa_pem(kp.public_key_pem().as_bytes()).unwrap();
            (enc, dec)
        })
    }

    pub fn access() -> UiAccess {
        UiAccess { team_domain: TEAM.into(), aud: AUD.into() }
    }

    pub fn fetcher() -> KeyFetcher {
        Arc::new(|| Box::pin(async { Ok(HashMap::from([(KID.to_owned(), pair().1.clone())])) }))
    }

    pub fn token(email: Option<&str>, aud: &str, iss: &str, exp_offset: i64) -> String {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i64;
        let mut claims = serde_json::json!({
            "aud": [aud], "iss": iss, "exp": now + exp_offset, "iat": now, "nbf": now - 5, "type": "app",
            "sub": "user-1",
        });
        if let Some(e) = email {
            claims["email"] = e.into();
        }
        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some(KID.into());
        encode(&header, &claims, &pair().0).unwrap()
    }

    pub fn good(email: &str) -> String {
        token(Some(email), AUD, &format!("https://{TEAM}"), 300)
    }
}

#[cfg(test)]
mod tests {
    use super::testing::*;
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn verifier() -> AccessVerifier {
        AccessVerifier::with_fetcher(&access(), fetcher())
    }

    #[tokio::test]
    async fn accepts_a_valid_token() {
        let id = verifier().verify(&good("you@example.com")).await.unwrap();
        assert_eq!(id.email, "you@example.com");
    }

    #[tokio::test]
    async fn rejects_bad_tokens() {
        let v = verifier();
        let iss = format!("https://{TEAM}");
        for (why, t) in [
            ("wrong audience", token(Some("a@example.com"), "fedcba9876543210fedcba9876543210", &iss, 300)),
            ("wrong issuer", token(Some("a@example.com"), AUD, "https://other.cloudflareaccess.com", 300)),
            ("expired", token(Some("a@example.com"), AUD, &iss, -600)),
            ("no email", token(None, AUD, &iss, 300)),
            ("garbage", "not.a.jwt".to_owned()),
        ] {
            assert!(v.verify(&t).await.is_err(), "{why}");
        }
        // A token signed by someone else's key: same kid, different key.
        let other = rcgen::KeyPair::generate_for(&rcgen::PKCS_RSA_SHA256).unwrap();
        let mut h = jsonwebtoken::Header::new(Algorithm::RS256);
        h.kid = Some(KID.into());
        let forged = jsonwebtoken::encode(
            &h,
            &serde_json::json!({"aud": [AUD], "iss": iss, "exp": u32::MAX, "email": "a@example.com"}),
            &jsonwebtoken::EncodingKey::from_rsa_pem(other.serialize_pem().as_bytes()).unwrap(),
        )
        .unwrap();
        assert!(v.verify(&forged).await.is_err(), "forged signature");
    }

    #[tokio::test]
    async fn unknown_keys_are_refetched_at_most_once_a_minute() {
        static CALLS: AtomicUsize = AtomicUsize::new(0);
        let fetch: KeyFetcher = Arc::new(|| {
            CALLS.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { Ok(HashMap::new()) })
        });
        let v = AccessVerifier::with_fetcher(&access(), fetch);
        for _ in 0..5 {
            assert!(v.verify(&good("a@example.com")).await.is_err());
        }
        assert_eq!(CALLS.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn keys_are_refetched_after_an_hour() {
        static CALLS: AtomicUsize = AtomicUsize::new(0);
        static WITHDRAWN: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
        let fetch: KeyFetcher = Arc::new(|| {
            CALLS.fetch_add(1, Ordering::SeqCst);
            Box::pin(async {
                if WITHDRAWN.load(Ordering::SeqCst) {
                    // Same key material, but the token's kid is no longer listed.
                    fetcher()().await.map(|m| m.into_values().map(|k| ("another-kid".to_owned(), k)).collect())
                } else {
                    fetcher()().await
                }
            })
        });
        let v = AccessVerifier::with_fetcher(&access(), fetch);
        for _ in 0..3 {
            v.verify(&good("a@example.com")).await.unwrap();
        }
        assert_eq!(CALLS.load(Ordering::SeqCst), 1, "cached within the hour");
        // An hour later Cloudflare has withdrawn the key: tokens signed with
        // it stop working after the refetch.
        WITHDRAWN.store(true, Ordering::SeqCst);
        v.age_keys().await;
        assert!(v.verify(&good("a@example.com")).await.is_err());
        assert_eq!(CALLS.load(Ordering::SeqCst), 2);
        // ...and the throttle still holds.
        for _ in 0..3 {
            assert!(v.verify(&good("a@example.com")).await.is_err());
        }
        assert_eq!(CALLS.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn stale_keys_are_kept_while_cloudflare_is_unreachable() {
        static DOWN: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
        let fetch: KeyFetcher = Arc::new(|| {
            Box::pin(async {
                if DOWN.load(Ordering::SeqCst) { Err(anyhow!("unreachable")) } else { fetcher()().await }
            })
        });
        let v = AccessVerifier::with_fetcher(&access(), fetch);
        v.verify(&good("a@example.com")).await.unwrap();
        DOWN.store(true, Ordering::SeqCst);
        v.age_keys().await;
        v.verify(&good("a@example.com")).await.unwrap();
    }

    #[test]
    fn reads_a_jwk_set() {
        let set: JwkSet = serde_json::from_str(
            r#"{"keys":[{"kid":"k1","kty":"RSA","alg":"RS256","use":"sig","e":"AQAB",
            "n":"sXchDaQebHnPiGvyDOAT4saGEUetSyo9MKLOoWFsueri23bOdgWp4Dy1WlUzewbgBHod5pcM9H95GQRV3JDXboIRROSBigeC5yjU1hGzHHyXss8UDprecbAYxknTcQkhslANGRUZmdTOQ5qTRsLAt6BTYuyvVRdhS8exSZEy_c4gs_7svlJJQ4H9_NxsiIoLwAEk7-Q3UXERGYw_75IDrGA84-lA_-Ct4eTlXHBIY2EaV7t7LjJaynVJCpkv4LKjTTAumiGUIuQhrNhZLuF_RJLqHpM2kgWFLU7-VTdL1VbC2tejvcI2BlMkEpk1BzBZI0KQB0GaDWFLN-aEAw3vRw"}]}"#,
        )
        .unwrap();
        assert_eq!(keys_from_set(&set).unwrap().len(), 1);
        assert!(keys_from_set(&JwkSet { keys: vec![] }).is_err());
    }
}
