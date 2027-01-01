//! Cloudflare API client: accounts, zones, tunnels, DNS records and Access
//! applications, plus a planner ([`plan`]) and an executor with rollback
//! ([`apply`]).
//!
//! The API token comes from the OS keychain and is never logged. Every call
//! uses the same TLS policy as the rest of ttp (TLS 1.3, X25519MLKEM768
//! preferred).

pub mod analytics;
pub mod apply;
pub mod plan;
pub mod token;

use std::fmt;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use async_trait::async_trait;
use reqwest::{Method, StatusCode};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::OnceCell;

use crate::config::{CloudflareCfg, PqPolicy};
use crate::dns::{self, Dns01, TxtRecord};
use crate::secrets::Secret;
use crate::tls;

pub use apply::{RollbackFile, apply, rollback};
pub use plan::{Change, LiveState, plan};
pub use token::{TokenError, TokenLoader};

const API: &str = "https://api.cloudflare.com/client/v4";
const PER_PAGE: u32 = 50;

/// Name of the Access application ttp creates for a host. Apps without this
/// prefix belong to someone else and are never changed or removed.
pub fn access_app_name(host: &str) -> String {
    format!("ttp: {host}")
}

pub struct Client {
    http: reqwest::Client,
    token: Secret,
    zones: OnceCell<Vec<Zone>>,
}

/// Cloudflare's response envelope.
#[derive(Debug, Deserialize)]
struct Envelope<T> {
    success: bool,
    #[serde(default)]
    errors: Vec<ApiMessage>,
    result: Option<T>,
    #[serde(default)]
    result_info: Option<ResultInfo>,
}

#[derive(Debug, Clone, Deserialize)]
struct ApiMessage {
    code: i64,
    message: String,
}

#[derive(Debug, Deserialize)]
struct ResultInfo {
    #[serde(default)]
    total_pages: Option<u32>,
}

/// An API call that Cloudflare answered with an error.
#[derive(Debug)]
pub struct ApiError {
    pub status: StatusCode,
    pub codes: Vec<i64>,
    message: String,
}

impl fmt::Display for ApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} (HTTP {})", self.message, self.status.as_u16())
    }
}

impl std::error::Error for ApiError {}

impl ApiError {
    /// The thing being deleted or fetched doesn't exist.
    pub fn is_not_found(&self) -> bool {
        // 81044: DNS record does not exist.
        self.status == StatusCode::NOT_FOUND || self.codes.contains(&81044)
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct Account {
    pub id: String,
    pub name: String,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct Zone {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub status: Option<String>,
    /// The account that owns the zone.
    #[serde(default)]
    pub account: Option<ZoneAccount>,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct ZoneAccount {
    pub id: String,
    #[serde(default)]
    pub name: Option<String>,
}

/// Distinct accounts owning `zones`, in first-seen order.
fn accounts_from_zones(zones: &[Zone]) -> Vec<Account> {
    let mut out: Vec<Account> = Vec::new();
    for a in zones.iter().filter_map(|z| z.account.as_ref()) {
        if !out.iter().any(|o| o.id == a.id) {
            out.push(Account { id: a.id.clone(), name: a.name.clone().unwrap_or_default() });
        }
    }
    out
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct Tunnel {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub status: Option<String>,
}

impl Tunnel {
    /// What a proxied CNAME must point at to reach this tunnel.
    pub fn cname_target(&self) -> String {
        tunnel_cname(&self.id)
    }
}

pub fn tunnel_cname(tunnel_id: &str) -> String {
    format!("{tunnel_id}.cfargotunnel.com")
}

/// One ingress rule of a remotely managed tunnel. The catch-all
/// `http_status:404` rule is added when the config is sent and dropped when
/// it is read, so it never appears here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IngressRule {
    pub hostname: String,
    pub service: String,
    /// Name cloudflared expects on the origin's certificate (and sends as SNI).
    pub origin_server_name: Option<String>,
}

impl fmt::Display for IngressRule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} → {}", self.hostname, self.service)?;
        if let Some(n) = &self.origin_server_name {
            write!(f, " (TLS name {n})")?;
        }
        Ok(())
    }
}

/// Ingress rule as the API sends and receives it.
#[derive(Debug, Serialize, Deserialize)]
struct WireIngress {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    hostname: Option<String>,
    service: String,
    #[serde(default, rename = "originRequest", skip_serializing_if = "Option::is_none")]
    origin_request: Option<WireOriginRequest>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct WireOriginRequest {
    #[serde(default, rename = "originServerName", skip_serializing_if = "Option::is_none")]
    origin_server_name: Option<String>,
}

#[derive(Debug, Deserialize)]
struct TunnelConfigResult {
    #[serde(default)]
    config: Option<TunnelConfigBody>,
}

#[derive(Debug, Deserialize)]
struct TunnelConfigBody {
    #[serde(default)]
    ingress: Vec<WireIngress>,
}

/// The JSON body for PUT .../configurations: the rules plus the catch-all.
fn tunnel_config_body(rules: &[IngressRule]) -> Value {
    let mut ingress: Vec<WireIngress> = rules
        .iter()
        .map(|r| WireIngress {
            hostname: Some(r.hostname.clone()),
            service: r.service.clone(),
            origin_request: r.origin_server_name.clone().map(|n| WireOriginRequest { origin_server_name: Some(n) }),
        })
        .collect();
    ingress.push(WireIngress { hostname: None, service: "http_status:404".into(), origin_request: None });
    json!({ "config": { "ingress": ingress } })
}

/// The site rules of a fetched config, without the catch-all.
fn ingress_from_config(result: TunnelConfigResult) -> Vec<IngressRule> {
    result
        .config
        .map(|c| c.ingress)
        .unwrap_or_default()
        .into_iter()
        .filter_map(|w| {
            Some(IngressRule {
                hostname: w.hostname?,
                service: w.service,
                origin_server_name: w.origin_request.and_then(|o| o.origin_server_name),
            })
        })
        .collect()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsRecord {
    pub id: String,
    pub name: String,
    #[serde(rename = "type")]
    pub record_type: String,
    pub content: String,
    #[serde(default)]
    pub proxied: Option<bool>,
    #[serde(default = "auto_ttl")]
    pub ttl: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
}

fn auto_ttl() -> u32 {
    1
}

impl DnsRecord {
    /// The record as a creation request, for restoring it.
    pub fn to_new(&self) -> NewDnsRecord {
        NewDnsRecord {
            record_type: self.record_type.clone(),
            name: self.name.clone(),
            content: self.content.clone(),
            ttl: self.ttl,
            proxied: self.proxied,
            comment: self.comment.clone(),
        }
    }

    pub fn is_address_or_cname(&self) -> bool {
        matches!(self.record_type.as_str(), "A" | "AAAA" | "CNAME")
    }
}

impl fmt::Display for DnsRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.record_type, self.content)?;
        if self.proxied == Some(true) {
            f.write_str(" (proxied)")?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NewDnsRecord {
    #[serde(rename = "type")]
    pub record_type: String,
    pub name: String,
    pub content: String,
    /// 1 means automatic.
    pub ttl: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proxied: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
}

impl NewDnsRecord {
    pub fn tunnel_cname(host: &str, tunnel: &Tunnel) -> NewDnsRecord {
        NewDnsRecord {
            record_type: "CNAME".into(),
            name: host.into(),
            content: tunnel.cname_target(),
            ttl: 1,
            proxied: Some(true),
            comment: Some(format!("ttp: tunnel {}", tunnel.name)),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct AccessApp {
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub domain: Option<String>,
    #[serde(default, rename = "type")]
    pub app_type: Option<String>,
    /// The application's audience tag: the `aud` claim in its Access JWTs.
    #[serde(default)]
    pub aud: Option<String>,
    #[serde(default)]
    pub policies: Vec<AccessPolicy>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AccessPolicy {
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub decision: Option<String>,
    #[serde(default)]
    pub include: Vec<Value>,
}

impl AccessApp {
    /// Whether ttp created this app (and may change or remove it).
    pub fn owned_by_ttp(&self) -> bool {
        self.name.starts_with("ttp: ")
    }

    /// Emails allowed by the app's allow policies, sorted.
    pub fn allowed_emails(&self) -> Vec<String> {
        let mut emails: Vec<String> = self
            .policies
            .iter()
            .filter(|p| p.decision.as_deref() == Some("allow"))
            .flat_map(|p| p.include.iter())
            .filter_map(|rule| rule.get("email")?.get("email")?.as_str().map(str::to_owned))
            .collect();
        emails.sort();
        emails.dedup();
        emails
    }
}

fn access_app_body(host: &str, emails: &[String], policy_id: Option<&str>) -> Value {
    let include: Vec<Value> = emails.iter().map(|e| json!({ "email": { "email": e } })).collect();
    let mut policy = json!({
        "name": "ttp: allowed emails",
        "decision": "allow",
        "include": include,
        "precedence": 1,
    });
    if let Some(id) = policy_id {
        policy["id"] = json!(id);
    }
    json!({
        "name": access_app_name(host),
        "domain": host,
        "destinations": [{ "type": "public", "uri": host }],
        "type": "self_hosted",
        "session_duration": "24h",
        "app_launcher_visible": false,
        "policies": [policy],
    })
}

/// The zone a host belongs to: the longest zone name that is the host or a
/// parent of it at a label boundary.
pub fn zone_for_host<'a>(zones: &'a [Zone], host: &str) -> Option<&'a Zone> {
    let host = host.strip_prefix("*.").unwrap_or(host);
    zones.iter().filter(|z| host == z.name || host.ends_with(&format!(".{}", z.name))).max_by_key(|z| z.name.len())
}

/// Turn a response body into the result, or a descriptive error.
fn parse<T: DeserializeOwned>(status: StatusCode, body: &str) -> Result<(T, Option<ResultInfo>)> {
    let env: Envelope<T> = match serde_json::from_str(body) {
        Ok(env) => env,
        Err(e) => {
            if status.is_success() {
                return Err(e).context("unexpected response from Cloudflare");
            }
            bail!(ApiError { status, codes: vec![], message: format!("Cloudflare returned HTTP {status}") });
        }
    };
    if !env.success {
        let mut message =
            env.errors.iter().map(|e| format!("{} (code {})", e.message, e.code)).collect::<Vec<_>>().join("; ");
        if message.is_empty() {
            message = "Cloudflare reported a failure without details".into();
        }
        if env.errors.iter().any(|e| e.code == 9109 || e.message.contains("location")) {
            message.push_str(". The token is locked to your home IP: has it changed?");
        }
        bail!(ApiError { status, codes: env.errors.iter().map(|e| e.code).collect(), message });
    }
    let result = env.result.context("Cloudflare returned no result")?;
    Ok((result, env.result_info))
}

#[derive(Debug, Deserialize)]
pub struct TokenStatus {
    pub id: String,
    pub status: String,
    #[serde(default)]
    pub expires_on: Option<String>,
}

impl Client {
    pub fn new(token: Secret) -> Result<Client> {
        // API calls use the same TLS policy as everything else: TLS 1.3 with
        // X25519MLKEM768 preferred (Cloudflare's API supports it).
        let mut tls = tls::upstream_client_config(tls::provider(PqPolicy::Prefer), None)?;
        tls.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let http = reqwest::Client::builder()
            .tls_backend_preconfigured(tls)
            .https_only(true)
            .timeout(Duration::from_secs(30))
            .user_agent(concat!("ttp/", env!("CARGO_PKG_VERSION")))
            .build()
            .context("building the HTTP client")?;
        Ok(Client { http, token, zones: OnceCell::new() })
    }

    /// Client using the token stored in the OS keychain.
    pub fn from_keychain() -> Result<Client> {
        Client::new(crate::secrets::require(crate::secrets::SecretName::Cloudflare)?)
    }

    async fn call<T: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        body: Option<&Value>,
    ) -> Result<(T, Option<ResultInfo>)> {
        let mut req = self.http.request(method.clone(), format!("{API}{path}")).bearer_auth(self.token.expose());
        if let Some(body) = body {
            req = req.json(body);
        }
        let resp = req.send().await.with_context(|| format!("calling Cloudflare {method} {path}"))?;
        let status = resp.status();
        let text = resp.text().await.context("reading Cloudflare's response")?;
        parse(status, &text).with_context(|| format!("Cloudflare {method} {path}"))
    }

    async fn get<T: DeserializeOwned>(&self, path: &str) -> Result<T> {
        Ok(self.call(Method::GET, path, None).await?.0)
    }

    async fn send<T: DeserializeOwned>(&self, method: Method, path: &str, body: &Value) -> Result<T> {
        Ok(self.call(method, path, Some(body)).await?.0)
    }

    /// GET every page of a list endpoint. `path` may already have a query.
    async fn get_all<T: DeserializeOwned>(&self, path: &str) -> Result<Vec<T>> {
        let sep = if path.contains('?') { '&' } else { '?' };
        let mut all = Vec::new();
        for page in 1.. {
            let (items, info): (Vec<T>, _) =
                self.call(Method::GET, &format!("{path}{sep}page={page}&per_page={PER_PAGE}"), None).await?;
            let n = items.len() as u32;
            all.extend(items);
            let last = match info.and_then(|i| i.total_pages) {
                Some(total) => page >= total,
                None => n < PER_PAGE,
            };
            if last || n == 0 {
                break;
            }
        }
        Ok(all)
    }

    /// Check the token: it must exist, be active, and be usable from here
    /// (the token is locked to the home IP address).
    pub async fn verify_token(&self) -> Result<TokenStatus> {
        let status: TokenStatus = self.get("/user/tokens/verify").await?;
        if status.status != "active" {
            bail!("Cloudflare says the token is {:?}, not active", status.status);
        }
        Ok(status)
    }

    pub async fn accounts(&self) -> Result<Vec<Account>> {
        self.get_all("/accounts").await
    }

    /// The configured account, or the only account the token can see.
    /// Tokens without an account-read permission get an empty account list,
    /// so the zones' owning account is used as a fallback.
    pub async fn account_id(&self, cfg: &CloudflareCfg) -> Result<String> {
        if let Some(id) = &cfg.account_id {
            return Ok(id.clone());
        }
        let mut accounts = self.accounts().await?;
        if accounts.is_empty() {
            accounts = accounts_from_zones(self.zones().await?);
        }
        match accounts.as_slice() {
            [one] => Ok(one.id.clone()),
            [] => bail!("the Cloudflare token can't see any account"),
            many => bail!(
                "the token can see {} accounts; set cloudflare.account_id to one of: {}",
                many.len(),
                many.iter().map(|a| format!("{} ({})", a.id, a.name)).collect::<Vec<_>>().join(", ")
            ),
        }
    }

    /// All zones the token can see (fetched once per client).
    pub async fn zones(&self) -> Result<&[Zone]> {
        let zones = self.zones.get_or_try_init(|| self.get_all::<Zone>("/zones")).await?;
        Ok(zones.as_slice())
    }

    pub async fn zone_for_host(&self, host: &str) -> Result<Zone> {
        zone_for_host(self.zones().await?, host)
            .cloned()
            .with_context(|| format!("no Cloudflare zone this token can edit contains {host}"))
    }

    pub async fn tunnels(&self, account: &str) -> Result<Vec<Tunnel>> {
        self.get_all(&format!("/accounts/{account}/cfd_tunnel?is_deleted=false")).await
    }

    pub async fn find_tunnel(&self, account: &str, name: &str) -> Result<Option<Tunnel>> {
        let found: Vec<Tunnel> =
            self.get_all(&format!("/accounts/{account}/cfd_tunnel?is_deleted=false&name={}", urlencode(name))).await?;
        Ok(found.into_iter().find(|t| t.name == name))
    }

    /// Create a remotely managed tunnel (its config lives at Cloudflare).
    pub async fn create_tunnel(&self, account: &str, name: &str) -> Result<Tunnel> {
        self.send(
            Method::POST,
            &format!("/accounts/{account}/cfd_tunnel"),
            &json!({ "name": name, "config_src": "cloudflare" }),
        )
        .await
    }

    /// The token cloudflared runs the tunnel with.
    pub async fn tunnel_token(&self, account: &str, tunnel_id: &str) -> Result<Secret> {
        let token: String = self.get(&format!("/accounts/{account}/cfd_tunnel/{tunnel_id}/token")).await?;
        Secret::new(token).context("Cloudflare returned an empty tunnel token")
    }

    pub async fn tunnel_ingress(&self, account: &str, tunnel_id: &str) -> Result<Vec<IngressRule>> {
        let result: TunnelConfigResult =
            self.get(&format!("/accounts/{account}/cfd_tunnel/{tunnel_id}/configurations")).await?;
        Ok(ingress_from_config(result))
    }

    pub async fn put_tunnel_config(&self, account: &str, tunnel_id: &str, rules: &[IngressRule]) -> Result<()> {
        let _: Value = self
            .send(
                Method::PUT,
                &format!("/accounts/{account}/cfd_tunnel/{tunnel_id}/configurations"),
                &tunnel_config_body(rules),
            )
            .await?;
        Ok(())
    }

    /// Records whose name is exactly `name`.
    pub async fn dns_records(&self, zone_id: &str, name: &str) -> Result<Vec<DnsRecord>> {
        self.get_all(&format!("/zones/{zone_id}/dns_records?name={}", urlencode(name))).await
    }

    /// Every CNAME in a zone whose target is `target` (e.g. a tunnel's
    /// `<id>.cfargotunnel.com`), whatever its name.
    pub async fn cnames_to(&self, zone_id: &str, target: &str) -> Result<Vec<DnsRecord>> {
        let records: Vec<DnsRecord> =
            self.get_all(&format!("/zones/{zone_id}/dns_records?type=CNAME&content={}", urlencode(target))).await?;
        Ok(records.into_iter().filter(|r| r.record_type == "CNAME" && r.content.eq_ignore_ascii_case(target)).collect())
    }

    pub async fn create_dns_record(&self, zone_id: &str, rec: &NewDnsRecord) -> Result<DnsRecord> {
        self.send(Method::POST, &format!("/zones/{zone_id}/dns_records"), &serde_json::to_value(rec)?).await
    }

    /// Overwrite a record (its type may change).
    pub async fn update_dns_record(&self, zone_id: &str, id: &str, rec: &NewDnsRecord) -> Result<DnsRecord> {
        self.send(Method::PUT, &format!("/zones/{zone_id}/dns_records/{id}"), &serde_json::to_value(rec)?).await
    }

    /// Delete a record. Deleting one that is already gone succeeds.
    pub async fn delete_dns_record(&self, zone_id: &str, id: &str) -> Result<()> {
        match self.call::<Value>(Method::DELETE, &format!("/zones/{zone_id}/dns_records/{id}"), None).await {
            Ok(_) => Ok(()),
            Err(e) if e.downcast_ref::<ApiError>().is_some_and(ApiError::is_not_found) => Ok(()),
            Err(e) => Err(e),
        }
    }

    pub async fn access_apps(&self, account: &str) -> Result<Vec<AccessApp>> {
        self.get_all(&format!("/accounts/{account}/access/apps")).await
    }

    /// Create or update the ttp-owned self-hosted Access app for `host`,
    /// allowing exactly `emails` (one-time PIN by email).
    pub async fn ensure_access_app(&self, account: &str, host: &str, emails: &[String]) -> Result<AccessApp> {
        if emails.is_empty() {
            bail!("refusing to create an Access app for {host} with no allowed emails");
        }
        let existing = self
            .access_apps(account)
            .await?
            .into_iter()
            .find(|a| a.owned_by_ttp() && a.domain.as_deref() == Some(host));
        match existing {
            Some(app) => {
                let policy_id = app.policies.first().and_then(|p| p.id.clone());
                self.send(
                    Method::PUT,
                    &format!("/accounts/{account}/access/apps/{}", app.id),
                    &access_app_body(host, emails, policy_id.as_deref()),
                )
                .await
            }
            None => {
                self.send(
                    Method::POST,
                    &format!("/accounts/{account}/access/apps"),
                    &access_app_body(host, emails, None),
                )
                .await
            }
        }
    }

    pub async fn remove_access_app(&self, account: &str, app_id: &str) -> Result<()> {
        match self.call::<Value>(Method::DELETE, &format!("/accounts/{account}/access/apps/{app_id}"), None).await {
            Ok(_) => Ok(()),
            Err(e) if e.downcast_ref::<ApiError>().is_some_and(ApiError::is_not_found) => Ok(()),
            Err(e) => Err(e),
        }
    }
}

#[async_trait]
impl Dns01 for Client {
    fn name(&self) -> &str {
        "cloudflare"
    }

    async fn handles(&self, domain: &str) -> Result<bool> {
        Ok(zone_for_host(self.zones().await?, domain).is_some())
    }

    async fn present(&self, domain: &str, value: &str) -> Result<TxtRecord> {
        let zone = self.zone_for_host(domain).await?;
        let fqdn = dns::challenge_name(domain);
        let rec = self
            .create_dns_record(
                &zone.id,
                &NewDnsRecord {
                    record_type: "TXT".into(),
                    name: fqdn.clone(),
                    content: format!("\"{value}\""),
                    ttl: 60,
                    proxied: None,
                    comment: Some("ttp: ACME challenge, removed after validation".into()),
                },
            )
            .await
            .with_context(|| format!("publishing {fqdn}"))?;
        Ok(TxtRecord { fqdn, handle: format!("{}/{}", zone.id, rec.id) })
    }

    async fn cleanup(&self, record: &TxtRecord) -> Result<()> {
        let (zone_id, id) = record
            .handle
            .split_once('/')
            .with_context(|| format!("malformed Cloudflare record handle {:?}", record.handle))?;
        self.delete_dns_record(zone_id, id).await.with_context(|| format!("removing {}", record.fqdn))
    }
}

/// Percent-encode a query value (hostnames and tunnel names need little).
fn urlencode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok<T: DeserializeOwned>(body: &str) -> Result<T> {
        parse::<T>(StatusCode::OK, body).map(|(t, _)| t)
    }

    #[test]
    fn parses_a_verified_token() {
        let body = r#"{"result":{"id":"abc","status":"active","expires_on":"2027-12-29T00:00:00Z"},
            "success":true,"errors":[],"messages":[{"code":10000,"message":"This API Token is valid and active"}]}"#;
        let t: TokenStatus = ok(body).unwrap();
        assert_eq!(t.status, "active");
        assert_eq!(t.expires_on.as_deref(), Some("2027-12-29T00:00:00Z"));
    }

    #[test]
    fn ip_rejection_points_at_the_ip_lock() {
        let body = r#"{"success":false,"errors":[{"code":9109,"message":"Cannot use the access token from location: 1.2.3.4"}],
            "messages":[],"result":null}"#;
        let err = parse::<TokenStatus>(StatusCode::FORBIDDEN, body).unwrap_err();
        let api = err.downcast_ref::<ApiError>().unwrap();
        assert_eq!(api.codes, vec![9109]);
        assert!(err.to_string().contains("home IP"), "{err}");
    }

    #[test]
    fn not_found_errors_are_recognised() {
        let body = r#"{"success":false,"errors":[{"code":81044,"message":"Record does not exist."}],"result":null}"#;
        let err = parse::<Value>(StatusCode::NOT_FOUND, body).unwrap_err();
        assert!(err.downcast_ref::<ApiError>().unwrap().is_not_found());
        let err = parse::<Value>(StatusCode::BAD_GATEWAY, "<html>bad gateway</html>").unwrap_err();
        assert_eq!(err.downcast_ref::<ApiError>().unwrap().status, StatusCode::BAD_GATEWAY);
    }

    #[test]
    fn parses_lists_with_paging_info() {
        let body = r#"{"success":true,"errors":[],"messages":[],
            "result":[{"id":"z1","name":"example.com","status":"active","paused":false}],
            "result_info":{"page":1,"per_page":50,"count":1,"total_count":1,"total_pages":1}}"#;
        let (zones, info) = parse::<Vec<Zone>>(StatusCode::OK, body).unwrap();
        assert_eq!(zones[0].name, "example.com");
        assert_eq!(info.unwrap().total_pages, Some(1));
    }

    #[test]
    fn account_falls_back_to_the_zones_owner() {
        let zones: Vec<Zone> = ok(r#"{"success":true,"errors":[],"result":[
            {"id":"z1","name":"a.com","account":{"id":"acc1","name":"Mine"}},
            {"id":"z2","name":"b.com","account":{"id":"acc1","name":"Mine"}}]}"#)
        .unwrap();
        let accounts = accounts_from_zones(&zones);
        assert_eq!(accounts.len(), 1);
        assert_eq!(accounts[0].id, "acc1");
    }

    #[test]
    fn tunnel_token_is_a_bare_string() {
        let token: String = ok(r#"{"success":true,"errors":[],"messages":[],"result":"eyJhIjoi"}"#).unwrap();
        assert_eq!(token, "eyJhIjoi");
    }

    #[test]
    fn reads_and_writes_ingress() {
        let body = r#"{"success":true,"errors":[],"messages":[],"result":{"tunnel_id":"t1","version":3,
            "config":{"ingress":[
              {"hostname":"a.example.com","service":"https://127.0.0.1:8443","originRequest":{"originServerName":"a.example.com"}},
              {"hostname":"b.example.com","service":"http://127.0.0.1:8081","originRequest":{}},
              {"service":"http_status:404"}]},"source":"cloudflare"}}"#;
        let rules = ingress_from_config(ok(body).unwrap());
        assert_eq!(rules.len(), 2, "the catch-all is dropped");
        assert_eq!(rules[0].origin_server_name.as_deref(), Some("a.example.com"));
        assert_eq!(rules[1].origin_server_name, None);

        let sent = tunnel_config_body(&rules);
        let ingress = sent["config"]["ingress"].as_array().unwrap();
        assert_eq!(ingress.len(), 3);
        assert_eq!(ingress[0]["originRequest"]["originServerName"], "a.example.com");
        assert!(ingress[1].get("originRequest").is_none());
        assert_eq!(ingress[2], json!({ "service": "http_status:404" }));
    }

    #[test]
    fn zone_lookup_uses_the_longest_suffix_at_a_label_boundary() {
        let zones = vec![
            Zone { id: "1".into(), name: "example.com".into(), status: None, account: None },
            Zone { id: "2".into(), name: "sub.example.com".into(), status: None, account: None },
        ];
        assert_eq!(zone_for_host(&zones, "a.sub.example.com").unwrap().id, "2");
        assert_eq!(zone_for_host(&zones, "example.com").unwrap().id, "1");
        assert_eq!(zone_for_host(&zones, "*.example.com").unwrap().id, "1");
        assert!(zone_for_host(&zones, "notexample.com").is_none());
    }

    #[test]
    fn parses_dns_records_and_access_apps() {
        let recs: Vec<DnsRecord> = ok(r#"{"success":true,"errors":[],"result":[
            {"id":"r1","zone_id":"z","name":"a.example.com","type":"A","content":"203.0.113.9","proxied":true,"ttl":1,"comment":null,"tags":[]}]}"#)
        .unwrap();
        assert_eq!(recs[0].to_string(), "A 203.0.113.9 (proxied)");
        assert!(recs[0].is_address_or_cname());

        let apps: Vec<AccessApp> = ok(r#"{"success":true,"errors":[],"result":[
            {"id":"app1","name":"ttp: a.example.com","domain":"a.example.com","type":"self_hosted",
             "policies":[{"id":"p1","decision":"allow","include":[{"email":{"email":"b@x.com"}},{"email":{"email":"a@x.com"}}],"precedence":1}]},
            {"id":"app2","name":"Somebody else's","domain":"b.example.com","type":"self_hosted"}]}"#)
        .unwrap();
        assert!(apps[0].owned_by_ttp() && !apps[1].owned_by_ttp());
        assert_eq!(apps[0].allowed_emails(), vec!["a@x.com", "b@x.com"]);
    }

    #[test]
    fn access_app_body_shape() {
        let body = access_app_body("a.example.com", &["me@x.com".into()], Some("p1"));
        assert_eq!(body["type"], "self_hosted");
        assert_eq!(body["name"], "ttp: a.example.com");
        assert_eq!(body["destinations"][0]["uri"], "a.example.com");
        assert_eq!(body["policies"][0]["decision"], "allow");
        assert_eq!(body["policies"][0]["id"], "p1");
        assert_eq!(body["policies"][0]["include"][0]["email"]["email"], "me@x.com");
    }

    #[test]
    fn urlencodes_query_values() {
        assert_eq!(urlencode("*.example.com"), "%2A.example.com");
        assert_eq!(urlencode("ttp-hub"), "ttp-hub");
    }

    /// Read-only survey of the real account. Run with:
    /// `cargo test --lib cloudflare::tests::live_readonly_survey -- --ignored --nocapture`
    /// Only GET requests are made.
    #[tokio::test]
    #[ignore]
    async fn live_readonly_survey() {
        use crate::config::{Config, Exposure, Site};
        let client = Client::from_keychain().unwrap();
        for a in client.accounts().await.unwrap() {
            println!("account {} {}", a.id, a.name);
        }
        let cfg_cf = CloudflareCfg::default();
        let account = client.account_id(&cfg_cf).await.unwrap();
        println!("account (from zones) {account}");
        for z in client.zones().await.unwrap() {
            println!("zone {} {} {:?}", z.id, z.name, z.status);
        }
        for t in client.tunnels(&account).await.unwrap() {
            println!("tunnel {} {} {:?}", t.id, t.name, t.status);
        }
        match client.access_apps(&account).await {
            Ok(apps) => {
                for a in &apps {
                    println!("access app {} {:?} {:?} {:?}", a.name, a.domain, a.app_type, a.allowed_emails());
                }
                println!("{} access apps", apps.len());
            }
            Err(e) => println!("access apps: error {e:#}"),
        }
        // A hostname in one of your zones, e.g. TTP_LIVE_HOST=app.example.com
        let host_owned = std::env::var("TTP_LIVE_HOST").expect("set TTP_LIVE_HOST to a hostname in one of your zones");
        let host = host_owned.as_str();
        let zone = client.zone_for_host(host).await.unwrap();
        for r in client.dns_records(&zone.id, host).await.unwrap() {
            println!("dns {} {} ttl={} comment={:?}", r.name, r, r.ttl, r.comment);
        }

        let site: Site = toml::from_str(&format!(
            "name = \"live\"\nhosts = [\"{host}\"]\nupstream = \"http://127.0.0.1:3100\"\nexposure = \"cloudflare\"\nconnector = \"hub\""
        ))
        .unwrap();
        assert_eq!(site.exposure, Exposure::Cloudflare);
        let cfg = Config { sites: vec![site], ..Default::default() };
        cfg.validate().unwrap();
        let live = LiveState::fetch(&client, &cfg, crate::config::HUB).await.unwrap();
        println!("plan for {host}:");
        for c in plan(&cfg, crate::config::HUB, &live).unwrap() {
            println!("  - {c}");
        }
    }
}
