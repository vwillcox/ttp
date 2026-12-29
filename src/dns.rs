//! DNS providers, as seen by the ACME client: publish and remove the
//! `_acme-challenge` TXT records that prove control of a domain (DNS-01).

use anyhow::Result;
use async_trait::async_trait;

/// A TXT record a provider created, kept so it can be removed again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxtRecord {
    /// Full record name, e.g. `_acme-challenge.blog.example.com`.
    pub fqdn: String,
    /// Provider-specific handle, e.g. "<zone id>/<record id>" for Cloudflare.
    pub handle: String,
}

#[async_trait]
pub trait Dns01: Send + Sync {
    /// Short name for logs, e.g. "cloudflare".
    fn name(&self) -> &str;

    /// Whether this provider manages the zone that `domain` is in.
    async fn handles(&self, domain: &str) -> Result<bool>;

    /// Publish `_acme-challenge.<domain>` TXT `value`. `domain` has no
    /// wildcard prefix. Must not remove other TXT records at that name:
    /// several challenges can be pending at once.
    async fn present(&self, domain: &str, value: &str) -> Result<TxtRecord>;

    /// Remove a record created by `present`. Removing one that is already
    /// gone is not an error.
    async fn cleanup(&self, record: &TxtRecord) -> Result<()>;
}

/// The challenge record name for a domain (a leading `*.` is dropped).
pub fn challenge_name(domain: &str) -> String {
    format!("_acme-challenge.{}", domain.strip_prefix("*.").unwrap_or(domain))
}

#[cfg(test)]
mod tests {
    #[test]
    fn challenge_names() {
        assert_eq!(super::challenge_name("a.example.com"), "_acme-challenge.a.example.com");
        assert_eq!(super::challenge_name("*.example.com"), "_acme-challenge.example.com");
    }
}
