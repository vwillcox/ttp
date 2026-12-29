//! ACME certificate issuance and renewal with DNS-01 challenges.
//!
//! - The account key lives in `<data dir>/ttp/acme/<directory host>/account.json`
//!   (0600), so staging and production accounts never mix.
//! - Every certificate gets a fresh ECDSA P-256 key.
//! - Certificates land in `<cert_dir>/<first host>/fullchain.pem` and `key.pem`
//!   (0600), which is where [`tls::CertStore`] reads them.
//! - Renewal follows the CA's ARI window (RFC 9773) when it offers one, and
//!   otherwise happens two thirds of the way through the certificate's life.
//! - Challenge TXT records are always removed afterwards, also on failure.

use std::collections::HashMap;
use std::future::Future;
use std::hash::{BuildHasher, Hasher};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow, bail};
use instant_acme::{
    Account, AccountCredentials, AuthorizationStatus, BodyWrapper, CertificateIdentifier, ChallengeType, HttpClient,
    Identifier, NewAccount, NewOrder, Order, OrderStatus, RenewalInfo, RetryPolicy,
};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use tracing::{debug, info, warn};

use crate::config::{self, CertSource, Config, PqPolicy, Site};
use crate::dns::{Dns01, TxtRecord};
use crate::tls;

/// How long to wait after publishing challenge records before asking the CA
/// to look. Cloudflare serves new records within seconds; this leaves margin.
pub const DEFAULT_PROPAGATION_DELAY: Duration = Duration::from_secs(30);
/// The renewal loop re-checks at least this often, so changed ARI windows
/// (for example after a mass revocation) are noticed.
const MAX_SLEEP: Duration = Duration::from_secs(6 * 3600);
const MIN_SLEEP: Duration = Duration::from_secs(60);

/// Where account keys are kept by default.
pub fn default_account_dir() -> PathBuf {
    dirs::data_dir().unwrap_or_else(|| PathBuf::from(".")).join("ttp").join("acme")
}

fn account_path(base: &Path, directory_url: &str) -> Result<PathBuf> {
    let uri: http::Uri =
        directory_url.parse().with_context(|| format!("invalid ACME directory URL {directory_url:?}"))?;
    let host = uri.host().context("the ACME directory URL has no host")?;
    Ok(base.join(host).join("account.json"))
}

/// HTTP client for the CA, using ttp's TLS policy (X25519MLKEM768 first).
fn http_client() -> Result<Box<dyn HttpClient>> {
    let tls = tls::upstream_client_config(tls::provider(PqPolicy::Prefer), None)?;
    let connector = hyper_rustls::HttpsConnectorBuilder::new()
        .with_tls_config(tls)
        .https_only()
        .enable_http1()
        .enable_http2()
        .build();
    let client: hyper_util::client::legacy::Client<_, BodyWrapper<bytes::Bytes>> =
        hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new()).build(connector);
    Ok(Box::new(client))
}

/// The files of an issued certificate.
#[derive(Debug, Clone)]
pub struct Issued {
    pub fullchain: PathBuf,
    pub key: PathBuf,
    pub not_after: SystemTime,
}

/// What ttp needs to know about an existing certificate.
#[derive(Debug, Clone)]
pub struct CertInfo {
    pub not_before: SystemTime,
    pub not_after: SystemTime,
    /// ARI identifier (authority key ID + serial), if the certificate has an AKI.
    pub id: Option<CertificateIdentifier<'static>>,
}

pub fn cert_info(leaf: &CertificateDer<'_>) -> Result<CertInfo> {
    let (_, cert) =
        x509_parser::parse_x509_certificate(leaf.as_ref()).map_err(|e| anyhow!("parsing the certificate: {e}"))?;
    let at = |secs: i64| UNIX_EPOCH + Duration::from_secs(secs.max(0) as u64);
    let validity = cert.validity();
    Ok(CertInfo {
        not_before: at(validity.not_before.timestamp()),
        not_after: at(validity.not_after.timestamp()),
        id: CertificateIdentifier::try_from(leaf).ok().map(CertificateIdentifier::into_owned),
    })
}

/// The leaf (first) certificate of a PEM chain file.
pub fn read_leaf(fullchain: &Path) -> Result<CertificateDer<'static>> {
    tls::load_certs(fullchain)?.into_iter().next().context("empty certificate chain")
}

/// Where a site's ACME certificate lives; the same paths `tls::CertStore` reads.
pub fn cert_paths(cfg: &Config, site: &Site) -> (PathBuf, PathBuf) {
    let dir = cfg.cert_dir().join(&site.hosts[0]);
    (dir.join("fullchain.pem"), dir.join("key.pem"))
}

/// When to renew: a random moment inside the CA's suggested ARI window (RFC
/// 9773 §4.2), or two thirds of the way through the lifetime without ARI.
/// A time in the past means "now".
pub fn next_renewal(cert: &CertInfo, ari: Option<&RenewalInfo>) -> SystemTime {
    match ari {
        Some(info) => {
            pick_in_window(info.suggested_window.start.into(), info.suggested_window.end.into(), random_fraction())
        }
        None => two_thirds(cert),
    }
}

fn two_thirds(cert: &CertInfo) -> SystemTime {
    let life = cert.not_after.duration_since(cert.not_before).unwrap_or_default();
    cert.not_before + life * 2 / 3
}

fn pick_in_window(start: SystemTime, end: SystemTime, fraction: f64) -> SystemTime {
    match end.duration_since(start) {
        Ok(span) => start + span.mul_f64(fraction.clamp(0.0, 1.0)),
        Err(_) => start,
    }
}

fn random_fraction() -> f64 {
    let n = std::collections::hash_map::RandomState::new().build_hasher().finish();
    (n >> 11) as f64 / (1u64 << 53) as f64
}

/// Retry delay after `failures` consecutive failed renewals: 5 minutes,
/// doubling, at most 6 hours. Let's Encrypt allows 5 failed validations per
/// hostname per hour, so retrying faster would only hit the rate limit.
fn backoff(failures: u32) -> Duration {
    let mins = 5u64.saturating_mul(1u64 << failures.saturating_sub(1).min(16));
    Duration::from_secs(mins * 60).min(MAX_SLEEP)
}

fn check_profile<'a>(offered: impl Iterator<Item = &'a str>, wanted: &str) -> Result<()> {
    let mut offered: Vec<&str> = offered.collect();
    if offered.contains(&wanted) {
        return Ok(());
    }
    offered.sort_unstable();
    if offered.is_empty() {
        bail!(
            "the ACME server offers no profiles, but acme.profile is {wanted:?}; \
             remove acme.profile to use the server's default"
        );
    }
    bail!("the ACME server doesn't offer profile {wanted:?} (it offers: {}); fix acme.profile", offered.join(", "))
}

/// An ACME account, ready to order certificates.
pub struct Issuer {
    account: Account,
    profile: Option<String>,
    /// Wait between publishing challenge records and asking the CA to check them.
    pub propagation_delay: Duration,
}

impl Issuer {
    /// Load the account for `acme.directory`, creating it on first use.
    /// Creating an account agrees to the CA's terms of service.
    pub async fn new(acme: &config::Acme) -> Result<Issuer> {
        Self::with_account_dir(acme, &default_account_dir()).await
    }

    pub async fn with_account_dir(acme: &config::Acme, dir: &Path) -> Result<Issuer> {
        let url = acme.directory_url().to_owned();
        let path = account_path(dir, &url)?;
        let account = if path.exists() {
            let creds: AccountCredentials =
                serde_json::from_slice(&std::fs::read(&path).with_context(|| format!("reading {}", path.display()))?)
                    .with_context(|| format!("parsing {}", path.display()))?;
            Account::builder_with_http(http_client()?)
                .from_credentials(creds)
                .await
                .with_context(|| format!("loading the ACME account from {}", path.display()))?
        } else {
            let contact: Vec<&str> = acme.contact.iter().map(String::as_str).collect();
            let new = NewAccount { contact: &contact, terms_of_service_agreed: true, only_return_existing: false };
            let (account, creds) = Account::builder_with_http(http_client()?)
                .create(&new, url.clone(), None)
                .await
                .with_context(|| format!("creating an ACME account at {url}"))?;
            write_private(&path, &serde_json::to_vec_pretty(&creds)?)?;
            info!(directory = %url, account = %path.display(), "created ACME account");
            account
        };
        if let Some(profile) = &acme.profile {
            check_profile(account.profiles().map(|p| p.name), profile)?;
        }
        Ok(Issuer { account, profile: acme.profile.clone(), propagation_delay: DEFAULT_PROPAGATION_DELAY })
    }

    /// Ask the CA for its suggested renewal window. `None` when the CA has no
    /// ARI, the certificate has no identifier, or the query fails.
    pub async fn renewal_info(&self, cert: &CertInfo) -> Option<RenewalInfo> {
        let id = cert.id.as_ref()?;
        match self.account.renewal_info(id).await {
            Ok((info, _retry_after)) => Some(info),
            Err(e) => {
                debug!(error = %e, "no ARI renewal window; using two thirds of the lifetime");
                None
            }
        }
    }

    /// Order a certificate for `hosts` (the first host names the directory),
    /// proving control through DNS-01 with the first provider that manages
    /// each name, and write it to `cert_dir`. `replaces` names the certificate
    /// being renewed, for ARI.
    pub async fn issue(
        &self,
        hosts: &[String],
        cert_dir: &Path,
        providers: &[Arc<dyn Dns01>],
        replaces: Option<CertificateIdentifier<'static>>,
    ) -> Result<Issued> {
        let first = hosts.first().context("no hosts to issue a certificate for")?;
        let ids: Vec<Identifier> = hosts.iter().map(|h| Identifier::Dns(h.clone())).collect();
        let mut order = self.new_order(&ids, replaces).await?;
        let challenges = pending_challenges(&mut order).await?;
        debug!(hosts = ?hosts, pending = challenges.len(), "order created");

        let delay = self.propagation_delay;
        let pending = challenges.len();
        let order_ref = &mut order;
        with_challenge_records(
            providers,
            &challenges,
            move || async move { validate(order_ref, delay, pending).await },
        )
        .await?;

        let key =
            rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).context("generating the certificate key")?;
        let mut params = rcgen::CertificateParams::new(hosts.to_vec()).context("building the CSR")?;
        params.distinguished_name = rcgen::DistinguishedName::new();
        let csr = params.serialize_request(&key).context("signing the CSR")?;
        order.finalize_csr(csr.der()).await.context("finalizing the order")?;
        let chain = order
            .poll_certificate(
                &RetryPolicy::new().initial_delay(Duration::from_secs(1)).timeout(Duration::from_secs(120)),
            )
            .await
            .context("downloading the certificate")?;
        let issued = write_certificate(cert_dir, first, &chain, &key.serialize_pem())?;
        info!(host = %first, expires = %fmt_time(issued.not_after), "certificate issued");
        Ok(issued)
    }

    async fn new_order(&self, ids: &[Identifier], replaces: Option<CertificateIdentifier<'static>>) -> Result<Order> {
        let request = || {
            let req = NewOrder::new(ids);
            match &self.profile {
                Some(p) => req.profile(p),
                None => req,
            }
        };
        if let Some(old) = replaces {
            match self.account.new_order(&request().replaces(old)).await {
                Ok(order) => return Ok(order),
                // E.g. the old certificate was already replaced. A fresh
                // order without the hint is still correct.
                Err(e) => warn!(error = %e, "the CA refused the ARI replacement hint; ordering without it"),
            }
        }
        self.account.new_order(&request()).await.context("creating the ACME order")
    }
}

/// (domain without wildcard, TXT value) for each authorization still pending.
async fn pending_challenges(order: &mut Order) -> Result<Vec<(String, String)>> {
    let mut out = Vec::new();
    let mut authzs = order.authorizations();
    while let Some(authz) = authzs.next().await {
        let mut authz = authz.context("fetching an authorization")?;
        match authz.status {
            AuthorizationStatus::Valid => continue, // reused from a recent order
            AuthorizationStatus::Pending => {}
            other => bail!("the authorization for {} is {other:?}", authz.identifier()),
        }
        let domain = match authz.identifier().identifier {
            Identifier::Dns(d) => d.clone(),
            other => bail!("unsupported identifier {other:?}"),
        };
        let challenge = authz
            .challenge(ChallengeType::Dns01)
            .ok_or_else(|| anyhow!("the CA offered no dns-01 challenge for {domain}"))?;
        out.push((domain, challenge.key_authorization().dns_value()));
    }
    Ok(out)
}

async fn validate(order: &mut Order, delay: Duration, pending: usize) -> Result<()> {
    if pending > 0 {
        info!(records = pending, wait = ?delay, "waiting for challenge records to propagate");
        tokio::time::sleep(delay).await;
        let mut authzs = order.authorizations();
        while let Some(authz) = authzs.next().await {
            let mut authz = authz?;
            if authz.status != AuthorizationStatus::Pending {
                continue;
            }
            authz
                .challenge(ChallengeType::Dns01)
                .context("the dns-01 challenge disappeared")?
                .set_ready()
                .await
                .context("telling the CA the challenge is ready")?;
        }
    }
    let status = if order.state().status == OrderStatus::Ready {
        OrderStatus::Ready
    } else {
        order
            .poll_ready(&RetryPolicy::new().initial_delay(Duration::from_secs(2)).timeout(Duration::from_secs(180)))
            .await
            .context("waiting for the CA to validate")?
    };
    if status != OrderStatus::Ready {
        bail!("the CA rejected the challenge: {}", invalid_reason(order).await);
    }
    Ok(())
}

async fn invalid_reason(order: &mut Order) -> String {
    let mut reasons = Vec::new();
    let mut authzs = order.authorizations();
    while let Some(Ok(mut authz)) = authzs.next().await {
        let name = authz.identifier().to_string();
        if let Ok(state) = authz.refresh().await {
            for c in &state.challenges {
                if let Some(err) = &c.error {
                    reasons.push(format!("{name}: {err}"));
                }
            }
        }
    }
    if reasons.is_empty() { "the CA gave no details".into() } else { reasons.join("; ") }
}

/// Challenge records published so far, so they can all be removed.
#[derive(Default)]
struct Published {
    records: Vec<(Arc<dyn Dns01>, TxtRecord)>,
}

impl Published {
    async fn cleanup(self) {
        for (provider, record) in self.records {
            match provider.cleanup(&record).await {
                Ok(()) => debug!(record = %record.fqdn, "removed challenge record"),
                Err(e) => warn!(
                    provider = provider.name(),
                    record = %record.fqdn,
                    error = %format!("{e:#}"),
                    "couldn't remove a challenge record; delete it by hand"
                ),
            }
        }
    }
}

async fn select_provider<'a>(providers: &'a [Arc<dyn Dns01>], domain: &str) -> Result<&'a Arc<dyn Dns01>> {
    for p in providers {
        if p.handles(domain).await.with_context(|| format!("asking {} about {domain}", p.name()))? {
            return Ok(p);
        }
    }
    bail!("no configured DNS provider manages {domain}, so ttp can't prove control of it")
}

/// Publish a TXT record per challenge, run `body`, and remove every record
/// that was published, whether or not publishing or `body` succeeded.
async fn with_challenge_records<T, F, Fut>(
    providers: &[Arc<dyn Dns01>],
    challenges: &[(String, String)],
    body: F,
) -> Result<T>
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = Result<T>>,
{
    let mut published = Published::default();
    let result = match publish_all(providers, challenges, &mut published).await {
        Ok(()) => body().await,
        Err(e) => Err(e),
    };
    published.cleanup().await;
    result
}

async fn publish_all(
    providers: &[Arc<dyn Dns01>],
    challenges: &[(String, String)],
    published: &mut Published,
) -> Result<()> {
    for (domain, value) in challenges {
        let provider = select_provider(providers, domain).await?;
        let record = provider
            .present(domain, value)
            .await
            .with_context(|| format!("publishing the challenge for {domain} via {}", provider.name()))?;
        published.records.push((provider.clone(), record));
    }
    Ok(())
}

/// Write a certificate chain and its key atomically, after checking they
/// belong together. The key is readable only by the owner.
pub fn write_certificate(cert_dir: &Path, first_host: &str, chain_pem: &str, key_pem: &str) -> Result<Issued> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(chain_pem.as_bytes())
        .collect::<Result<_, _>>()
        .context("parsing the certificate chain")?;
    let leaf = certs.first().cloned().context("the CA returned no certificates")?;
    let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).context("parsing the certificate key")?;
    rustls::sign::CertifiedKey::from_der(certs, key, &tls::provider(PqPolicy::Prefer))
        .context("the certificate doesn't match its key")?;
    let info = cert_info(&leaf)?;

    let dir = cert_dir.join(first_host);
    create_private_dir(&dir)?;
    let issued = Issued { fullchain: dir.join("fullchain.pem"), key: dir.join("key.pem"), not_after: info.not_after };
    // Both files are complete on disk before either is swapped in, so the
    // window where a reader could see a mismatched pair is two renames.
    let key_tmp = write_temp(&issued.key, key_pem.as_bytes(), 0o600)?;
    let chain_tmp = write_temp(&issued.fullchain, chain_pem.as_bytes(), 0o644)?;
    std::fs::rename(&key_tmp, &issued.key)?;
    std::fs::rename(&chain_tmp, &issued.fullchain)?;
    Ok(issued)
}

fn create_private_dir(dir: &Path) -> Result<()> {
    std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn write_temp(path: &Path, data: &[u8], mode: u32) -> Result<PathBuf> {
    let name = path.file_name().context("path has no file name")?.to_string_lossy();
    let tmp = path.with_file_name(format!(".{name}.tmp"));
    let _ = std::fs::remove_file(&tmp);
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(mode);
    }
    #[cfg(not(unix))]
    let _ = mode;
    let mut f = opts.open(&tmp).with_context(|| format!("writing {}", tmp.display()))?;
    f.write_all(data)?;
    f.sync_all()?;
    Ok(tmp)
}

fn write_private(path: &Path, data: &[u8]) -> Result<()> {
    create_private_dir(path.parent().context("path has no parent")?)?;
    let tmp = write_temp(path, data, 0o600)?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

pub fn fmt_time(t: SystemTime) -> String {
    let secs = t.duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    time_from_unix(secs)
}

/// `YYYY-MM-DD HH:MM UTC` without pulling in a date crate.
fn time_from_unix(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let (h, m) = ((secs % 86_400) / 3600, (secs % 3600) / 60);
    // Civil-from-days (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(mo <= 2);
    format!("{y:04}-{mo:02}-{d:02} {h:02}:{m:02} UTC")
}

/// Issue (or re-issue) one site's certificate now, for `ttp cert issue`.
pub async fn issue_site(cfg: &Config, site: &Site, providers: &[Arc<dyn Dns01>]) -> Result<Issued> {
    if !matches!(site.cert, CertSource::Acme) {
        bail!("site {:?} uses certificate files, not ACME", site.name);
    }
    if site.connector != crate::config::HUB {
        bail!(
            "site {:?} runs on connector {:?}: Cloudflare's edge certificate covers it and the hub never serves it, so it needs no certificate from ttp",
            site.name,
            site.connector
        );
    }
    let issuer = Issuer::new(&cfg.acme).await?;
    let (fullchain, _) = cert_paths(cfg, site);
    let replaces = match read_leaf(&fullchain).and_then(|c| cert_info(&c)) {
        Ok(info) if issuer.renewal_info(&info).await.is_some() => info.id,
        _ => None,
    };
    issuer.issue(&site.hosts, &cfg.cert_dir(), providers, replaces).await
}

/// When a site's certificate should next be renewed, and the identifier of
/// the certificate being replaced (when the CA supports ARI).
struct Due {
    when: SystemTime,
    replaces: Option<CertificateIdentifier<'static>>,
    window: Option<(SystemTime, SystemTime)>,
}

async fn due(issuer: &Issuer, cfg: &Config, site: &Site, chosen: &HashMap<String, ChosenTime>) -> Due {
    let (fullchain, key) = cert_paths(cfg, site);
    if !fullchain.exists() || !key.exists() {
        return Due { when: SystemTime::now(), replaces: None, window: None };
    }
    let info = match read_leaf(&fullchain).and_then(|c| cert_info(&c)) {
        Ok(info) => info,
        Err(e) => {
            warn!(site = %site.name, error = %format!("{e:#}"), "can't read the current certificate; re-issuing");
            return Due { when: SystemTime::now(), replaces: None, window: None };
        }
    };
    match issuer.renewal_info(&info).await {
        Some(ari) => {
            let window = (ari.suggested_window.start.into(), ari.suggested_window.end.into());
            // Keep the moment picked earlier while the window is unchanged.
            let when = match chosen.get(&site.name) {
                Some(c) if c.window == window => c.when,
                _ => next_renewal(&info, Some(&ari)),
            };
            Due { when, replaces: info.id, window: Some(window) }
        }
        None => Due { when: next_renewal(&info, None), replaces: None, window: None },
    }
}

struct ChosenTime {
    window: (SystemTime, SystemTime),
    when: SystemTime,
}

struct Failing {
    failures: u32,
    retry_at: SystemTime,
}

/// Sites with an order in progress, so the same certificate is never
/// requested twice at once (a double click, or renewal racing a manual issue).
static ISSUING: std::sync::LazyLock<std::sync::Mutex<std::collections::HashSet<String>>> =
    std::sync::LazyLock::new(Default::default);

/// Held while a site's certificate is being issued; released on drop.
#[derive(Debug)]
pub struct IssuingGuard(String);

impl IssuingGuard {
    /// `None` if that site's certificate is already being issued.
    pub fn try_acquire(site: &str) -> Option<IssuingGuard> {
        ISSUING.lock().expect("issuing lock").insert(site.to_owned()).then(|| IssuingGuard(site.to_owned()))
    }
}

impl Drop for IssuingGuard {
    fn drop(&mut self) {
        ISSUING.lock().expect("issuing lock").remove(&self.0);
    }
}

/// Where the renewal loop gets its DNS providers, asked again each cycle so a
/// Cloudflare token stored after start-up turns renewal on without a restart.
/// Async, because reading the keychain can wait on a prompt.
pub type ProviderSource = Arc<
    dyn Fn() -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Vec<Arc<dyn Dns01>>>> + Send>> + Send + Sync,
>;

/// How long to wait before asking for providers again when there are none.
const NO_PROVIDER_RETRY: Duration = Duration::from_secs(3600);
/// ... and when the keychain hasn't answered yet (a prompt on the hub).
const KEYCHAIN_RETRY: Duration = Duration::from_secs(300);

/// Keep every ACME certificate fresh, forever. The config is read again on
/// every cycle, so edits apply; `wake` starts a cycle early (after an edit).
/// Renewed certificates are swapped into `resolver` without dropping
/// connections. Sites with `cert = Files` are left alone.
pub async fn renewal_loop(
    cfg: Arc<arc_swap::ArcSwap<Config>>,
    providers: ProviderSource,
    resolver: Arc<tls::Resolver>,
    wake: Arc<tokio::sync::Notify>,
) {
    let mut issuer: Option<(String, Issuer)> = None;
    let mut chosen: HashMap<String, ChosenTime> = HashMap::new();
    let mut failing: HashMap<String, Failing> = HashMap::new();
    let mut warned_no_provider = false;
    loop {
        let cfg = cfg.load_full();
        let sleep =
            renewal_cycle(&cfg, &providers, &resolver, &mut issuer, &mut chosen, &mut failing, &mut warned_no_provider)
                .await;
        debug!(minutes = sleep.as_secs() / 60, "next certificate check");
        tokio::select! {
            _ = tokio::time::sleep(sleep) => {}
            _ = wake.notified() => debug!("certificate check woken early"),
        }
    }
}

/// One pass over the sites. Returns how long to sleep.
async fn renewal_cycle(
    cfg: &Config,
    providers: &ProviderSource,
    resolver: &tls::Resolver,
    issuer: &mut Option<(String, Issuer)>,
    chosen: &mut HashMap<String, ChosenTime>,
    failing: &mut HashMap<String, Failing>,
    warned_no_provider: &mut bool,
) -> Duration {
    let sites: Vec<&Site> = cfg
        .sites
        .iter()
        .filter(|s| s.enabled && s.connector == crate::config::HUB && matches!(s.cert, CertSource::Acme))
        .collect();
    if sites.is_empty() {
        return MAX_SLEEP;
    }
    let providers = match providers().await {
        Ok(p) => {
            if *warned_no_provider {
                info!("certificate renewal is on again");
            }
            *warned_no_provider = false;
            p
        }
        Err(e) => {
            if !*warned_no_provider {
                warn!(error = %format!("{e:#}"), "certificate renewal is off until a DNS provider token is available");
            }
            *warned_no_provider = true;
            let waiting =
                e.downcast_ref::<crate::cloudflare::TokenError>() == Some(&crate::cloudflare::TokenError::Waiting);
            return if waiting { KEYCHAIN_RETRY } else { NO_PROVIDER_RETRY };
        }
    };
    // Connect lazily, and again if the directory changed: a CA outage at
    // startup must not stop the proxy.
    let url = cfg.acme.directory_url().to_owned();
    if issuer.as_ref().is_none_or(|(u, _)| *u != url) {
        match Issuer::new(&cfg.acme).await {
            Ok(i) => *issuer = Some((url, i)),
            Err(e) => {
                warn!(error = %format!("{e:#}"), "ACME account unavailable; retrying in 10 minutes");
                return Duration::from_secs(600);
            }
        }
    }
    let iss = &issuer.as_ref().expect("set above").1;

    // Forget sites that are gone.
    chosen.retain(|name, _| sites.iter().any(|s| &s.name == name));
    failing.retain(|name, _| sites.iter().any(|s| &s.name == name));

    let now = SystemTime::now();
    let mut wake = now + MAX_SLEEP;
    let mut renewed = false;
    for site in sites {
        if let Some(f) = failing.get(&site.name)
            && f.retry_at > now
        {
            wake = wake.min(f.retry_at);
            continue;
        }
        let d = due(iss, cfg, site, chosen).await;
        if let Some(window) = d.window {
            chosen.insert(site.name.clone(), ChosenTime { window, when: d.when });
        }
        if d.when > now {
            wake = wake.min(d.when);
            continue;
        }
        let Some(_guard) = IssuingGuard::try_acquire(&site.name) else {
            debug!(site = %site.name, "certificate already being issued; checking again soon");
            wake = wake.min(now + MIN_SLEEP);
            continue;
        };
        info!(site = %site.name, "renewing certificate");
        match iss.issue(&site.hosts, &cfg.cert_dir(), &providers, d.replaces).await {
            Ok(_) => {
                failing.remove(&site.name);
                chosen.remove(&site.name);
                renewed = true;
            }
            Err(e) => {
                let f = failing.entry(site.name.clone()).or_insert(Failing { failures: 0, retry_at: now });
                f.failures += 1;
                let wait = backoff(f.failures);
                f.retry_at = SystemTime::now() + wait;
                wake = wake.min(f.retry_at);
                warn!(
                    site = %site.name,
                    attempt = f.failures,
                    retry_in_minutes = wait.as_secs() / 60,
                    error = %format!("{e:#}"),
                    "certificate renewal failed"
                );
            }
        }
    }

    if renewed {
        match tls::CertStore::from_config(cfg, &tls::provider(cfg.server.pq)) {
            Ok((store, _missing)) => {
                resolver.replace(store);
                info!("reloaded certificates");
            }
            Err(e) => warn!(error = %format!("{e:#}"), "renewed, but reloading certificates failed"),
        }
    }
    wake.duration_since(SystemTime::now()).unwrap_or_default().clamp(MIN_SLEEP, MAX_SLEEP)
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use std::sync::Mutex;

    const DAY: Duration = Duration::from_secs(86_400);

    #[test]
    fn one_order_per_site_at_a_time() {
        let g = IssuingGuard::try_acquire("guard-test-site").unwrap();
        assert!(IssuingGuard::try_acquire("guard-test-site").is_none());
        assert!(IssuingGuard::try_acquire("guard-test-other").is_some());
        drop(g);
        assert!(IssuingGuard::try_acquire("guard-test-site").is_some());
    }

    #[test]
    fn ari_window_parses_and_bounds_the_renewal_time() {
        let info: RenewalInfo = serde_json::from_str(
            r#"{"suggestedWindow":{"start":"2027-01-10T00:00:00Z","end":"2027-01-12T00:00:00Z"},
                "explanationURL":"https://example.com/why"}"#,
        )
        .unwrap();
        let start = UNIX_EPOCH + Duration::from_secs(1_799_539_200); // 2027-01-10
        let end = start + 2 * DAY;
        let cert = CertInfo { not_before: start - 40 * DAY, not_after: start + 5 * DAY, id: None };
        for _ in 0..50 {
            let t = next_renewal(&cert, Some(&info));
            assert!(t >= start && t <= end, "{t:?} outside the window");
        }
        assert_eq!(pick_in_window(start, end, 0.0), start);
        assert_eq!(pick_in_window(start, end, 1.0), end);
        assert_eq!(pick_in_window(start, end, 0.5), start + DAY);
        assert_eq!(pick_in_window(end, start, 0.5), end, "inverted window means its start");
    }

    #[test]
    fn without_ari_renews_at_two_thirds_of_the_lifetime() {
        let nb = UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        let cert = CertInfo { not_before: nb, not_after: nb + 45 * DAY, id: None };
        assert_eq!(next_renewal(&cert, None), nb + 30 * DAY);
    }

    fn self_signed(hosts: &[&str], days: Option<(i32, u8, u8, i32, u8, u8)>) -> (String, String) {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params =
            rcgen::CertificateParams::new(hosts.iter().map(|h| h.to_string()).collect::<Vec<_>>()).unwrap();
        if let Some((y1, m1, d1, y2, m2, d2)) = days {
            params.not_before = rcgen::date_time_ymd(y1, m1, d1);
            params.not_after = rcgen::date_time_ymd(y2, m2, d2);
        }
        let cert = params.self_signed(&key).unwrap();
        (cert.pem(), key.serialize_pem())
    }

    #[test]
    fn reads_validity_from_a_certificate() {
        let (pem, _) = self_signed(&["a.example.com"], Some((2027, 1, 1, 2027, 2, 15)));
        let der = CertificateDer::from_pem_slice(pem.as_bytes()).unwrap();
        let info = cert_info(&der).unwrap();
        let jan1 = UNIX_EPOCH + Duration::from_secs(1_798_761_600); // 2027-01-01
        assert_eq!(info.not_before, jan1);
        assert_eq!(info.not_after, jan1 + 45 * DAY);
        assert_eq!(next_renewal(&info, None), jan1 + 30 * DAY);
        assert!(info.id.is_none(), "self-signed test certs have no AKI");
        assert_eq!(fmt_time(jan1), "2027-01-01 00:00 UTC");
    }

    #[test]
    fn writes_certificates_where_the_cert_store_reads_them() {
        let dir = tempfile::tempdir().unwrap();
        let (chain, key) = self_signed(&["a.example.com"], None);
        let issued = write_certificate(dir.path(), "a.example.com", &chain, &key).unwrap();
        assert_eq!(issued.fullchain, dir.path().join("a.example.com/fullchain.pem"));
        assert_eq!(issued.key, dir.path().join("a.example.com/key.pem"));
        tls::load_certified_key(&tls::provider(PqPolicy::Prefer), &issued.fullchain, &issued.key).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode(&issued.key), 0o600);
            assert_eq!(mode(&dir.path().join("a.example.com")), 0o700);
        }
        // Rewriting (renewal) replaces both files and leaves no temp files.
        let (chain2, key2) = self_signed(&["a.example.com"], None);
        write_certificate(dir.path(), "a.example.com", &chain2, &key2).unwrap();
        assert_eq!(std::fs::read_to_string(&issued.fullchain).unwrap(), chain2);
        let names: Vec<_> = std::fs::read_dir(dir.path().join("a.example.com"))
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        assert_eq!(names.len(), 2, "{names:?}");
    }

    #[test]
    fn refuses_a_key_that_does_not_match() {
        let dir = tempfile::tempdir().unwrap();
        let (chain, _) = self_signed(&["a.example.com"], None);
        let (_, other_key) = self_signed(&["a.example.com"], None);
        let err = write_certificate(dir.path(), "a.example.com", &chain, &other_key).unwrap_err();
        assert!(format!("{err:#}").contains("doesn't match"), "{err:#}");
        assert!(!dir.path().join("a.example.com").exists(), "nothing written");
    }

    #[test]
    fn account_files_are_per_directory_host() {
        let base = Path::new("/data/acme");
        assert_eq!(
            account_path(base, config::Acme::LE_STAGING).unwrap(),
            base.join("acme-staging-v02.api.letsencrypt.org/account.json")
        );
        assert_ne!(
            account_path(base, config::Acme::LE_PRODUCTION).unwrap(),
            account_path(base, config::Acme::LE_STAGING).unwrap()
        );
    }

    #[test]
    fn profile_must_be_offered() {
        check_profile(["classic", "tlsserver"].into_iter(), "tlsserver").unwrap();
        let e = check_profile(["shortlived", "classic"].into_iter(), "tlsserver").unwrap_err().to_string();
        assert!(e.contains("classic, shortlived"), "{e}");
        let e = check_profile(std::iter::empty(), "tlsserver").unwrap_err().to_string();
        assert!(e.contains("no profiles"), "{e}");
    }

    #[test]
    fn backoff_doubles_from_five_minutes_to_six_hours() {
        let mins: Vec<u64> = (1..=9).map(|n| backoff(n).as_secs() / 60).collect();
        assert_eq!(mins, [5, 10, 20, 40, 80, 160, 320, 360, 360]);
        assert_eq!(backoff(1000), MAX_SLEEP);
    }

    /// A DNS provider for example.com that records what exists, and can be
    /// told to fail for one domain.
    #[derive(Default)]
    struct FakeDns {
        live: Mutex<Vec<TxtRecord>>,
        fail_present_for: Option<String>,
        next_id: Mutex<u32>,
    }

    #[async_trait]
    impl Dns01 for FakeDns {
        fn name(&self) -> &str {
            "fake"
        }
        async fn handles(&self, domain: &str) -> Result<bool> {
            Ok(domain == "example.com" || domain.ends_with(".example.com"))
        }
        async fn present(&self, domain: &str, _value: &str) -> Result<TxtRecord> {
            if self.fail_present_for.as_deref() == Some(domain) {
                bail!("simulated API failure");
            }
            let mut id = self.next_id.lock().unwrap();
            *id += 1;
            let rec = TxtRecord { fqdn: crate::dns::challenge_name(domain), handle: id.to_string() };
            self.live.lock().unwrap().push(rec.clone());
            Ok(rec)
        }
        async fn cleanup(&self, record: &TxtRecord) -> Result<()> {
            self.live.lock().unwrap().retain(|r| r != record);
            Ok(())
        }
    }

    fn challenges(domains: &[&str]) -> Vec<(String, String)> {
        domains.iter().map(|d| (d.to_string(), format!("value-for-{d}"))).collect()
    }

    #[tokio::test]
    async fn records_are_removed_after_success() {
        let fake = Arc::new(FakeDns::default());
        let providers: Vec<Arc<dyn Dns01>> = vec![fake.clone()];
        let seen = with_challenge_records(&providers, &challenges(&["a.example.com", "b.example.com"]), || async {
            Ok(fake.live.lock().unwrap().len())
        })
        .await
        .unwrap();
        assert_eq!(seen, 2, "both records exist while the CA validates");
        assert!(fake.live.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn records_are_removed_when_validation_fails() {
        let fake = Arc::new(FakeDns::default());
        let providers: Vec<Arc<dyn Dns01>> = vec![fake.clone()];
        let err = with_challenge_records(&providers, &challenges(&["a.example.com"]), || async {
            anyhow::Result::<()>::Err(anyhow!("CA said no"))
        })
        .await
        .unwrap_err();
        assert_eq!(err.to_string(), "CA said no");
        assert!(fake.live.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn records_are_removed_when_publishing_fails_partway() {
        let fake = Arc::new(FakeDns { fail_present_for: Some("b.example.com".into()), ..Default::default() });
        let providers: Vec<Arc<dyn Dns01>> = vec![fake.clone()];
        let mut ran = false;
        let err = with_challenge_records(&providers, &challenges(&["a.example.com", "b.example.com"]), || {
            ran = true;
            async { Ok(()) }
        })
        .await
        .unwrap_err();
        assert!(format!("{err:#}").contains("b.example.com"), "{err:#}");
        assert!(!ran, "validation never starts");
        assert!(fake.live.lock().unwrap().is_empty(), "the a.example.com record was removed");
    }

    #[tokio::test]
    async fn a_name_no_provider_manages_is_an_error() {
        let fake = Arc::new(FakeDns::default());
        let providers: Vec<Arc<dyn Dns01>> = vec![fake.clone()];
        let err =
            with_challenge_records(&providers, &challenges(&["a.example.com", "x.other.org"]), || async { Ok(()) })
                .await
                .unwrap_err();
        assert!(err.to_string().contains("x.other.org"), "{err}");
        assert!(fake.live.lock().unwrap().is_empty());
    }
}
