//! The add/edit site form: parsing what was posted into a [`Site`], and
//! drawing the form again (with the posted values and the error) when the
//! result doesn't validate.

use std::path::PathBuf;

use maud::{Html, html};

use crate::config::{CertSource, Config, Exposure, HUB, Site, TlsVersion, UpstreamTls, normalize_host};

/// Form fields as posted, kept as text so a failed form can be shown again.
#[derive(Debug, Clone, Default)]
pub struct SiteForm {
    pub original: Option<String>,
    pub name: String,
    pub hosts: String,
    pub upstream: String,
    pub exposure: String,
    pub connector: String,
    pub websockets: bool,
    pub force_https: bool,
    pub hsts: bool,
    pub hsts_subdomains: bool,
    pub access: bool,
    pub notes: String,
    pub cert_files: bool,
    pub cert_path: String,
    pub key_path: String,
    pub tls_custom: bool,
    pub tls_ca: String,
    pub tls_client_cert: String,
    pub tls_client_key: String,
    pub tls_server_name: String,
    pub tls_sni: bool,
    pub tls_min: String,
}

/// Parse an urlencoded body into its pairs.
pub fn pairs(body: &[u8]) -> Vec<(String, String)> {
    form_urlencoded::parse(body).map(|(k, v)| (k.into_owned(), v.into_owned())).collect()
}

pub fn field<'a>(pairs: &'a [(String, String)], key: &str) -> &'a str {
    pairs.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str()).unwrap_or("")
}

pub fn all<'a>(pairs: &'a [(String, String)], key: &str) -> Vec<&'a str> {
    pairs.iter().filter(|(k, _)| k == key).map(|(_, v)| v.as_str()).collect()
}

fn checked(pairs: &[(String, String)], key: &str) -> bool {
    pairs.iter().any(|(k, v)| k == key && !v.is_empty())
}

impl SiteForm {
    pub fn blank() -> SiteForm {
        SiteForm {
            exposure: "cloudflare".into(),
            connector: HUB.into(),
            force_https: true,
            tls_sni: true,
            tls_min: "1.2".into(),
            ..SiteForm::default()
        }
    }

    pub fn from_site(s: &Site) -> SiteForm {
        let tls = s.upstream_tls.as_ref();
        let path = |p: Option<&PathBuf>| p.map(|p| p.display().to_string()).unwrap_or_default();
        let (cert_files, cert_path, key_path) = match &s.cert {
            CertSource::Acme => (false, String::new(), String::new()),
            CertSource::Files { cert, key } => (true, cert.display().to_string(), key.display().to_string()),
        };
        SiteForm {
            original: Some(s.name.clone()),
            name: s.name.clone(),
            hosts: s.hosts.join("\n"),
            upstream: s.upstream.clone(),
            exposure: crate::web::view::exposure_label(s.exposure).into(),
            connector: s.connector.clone(),
            websockets: s.websockets,
            force_https: s.force_https,
            hsts: s.hsts,
            hsts_subdomains: s.hsts_subdomains,
            access: s.access,
            notes: s.notes.join("\n"),
            cert_files,
            cert_path,
            key_path,
            tls_custom: tls.is_some(),
            tls_ca: path(tls.and_then(|t| t.ca.as_ref())),
            tls_client_cert: path(tls.and_then(|t| t.client_cert.as_ref())),
            tls_client_key: path(tls.and_then(|t| t.client_key.as_ref())),
            tls_server_name: tls.and_then(|t| t.server_name.clone()).unwrap_or_default(),
            tls_sni: tls.is_none_or(|t| t.sni),
            tls_min: match tls.map(|t| t.min_tls) {
                Some(TlsVersion::V1_3) => "1.3".into(),
                _ => "1.2".into(),
            },
        }
    }

    pub fn parse(p: &[(String, String)]) -> SiteForm {
        let t = |k: &str| field(p, k).trim().to_owned();
        SiteForm {
            original: Some(t("original")).filter(|o| !o.is_empty()),
            name: t("name"),
            hosts: t("hosts"),
            upstream: t("upstream"),
            exposure: t("exposure"),
            connector: t("connector"),
            websockets: checked(p, "websockets"),
            force_https: checked(p, "force_https"),
            hsts: checked(p, "hsts"),
            hsts_subdomains: checked(p, "hsts_subdomains"),
            access: checked(p, "access"),
            notes: field(p, "notes").to_owned(),
            cert_files: field(p, "cert_source") == "files",
            cert_path: t("cert_path"),
            key_path: t("key_path"),
            tls_custom: checked(p, "tls_custom"),
            tls_ca: t("tls_ca"),
            tls_client_cert: t("tls_client_cert"),
            tls_client_key: t("tls_client_key"),
            tls_server_name: t("tls_server_name"),
            tls_sni: checked(p, "tls_sni"),
            tls_min: t("tls_min"),
        }
    }

    /// Whether the form puts the site on the hub (where ttp's proxy serves it).
    pub fn on_hub(&self) -> bool {
        self.connector.is_empty() || self.connector == HUB
    }

    /// `force_https`, `hsts` and `hsts_subdomains` are applied by the hub's
    /// proxy only, so for a connector site the posted values are ignored:
    /// what's stored stays (nothing silently flips), and a new connector
    /// site gets them off. The form shows them disabled; this makes a crafted
    /// post harmless too.
    pub fn keep_proxy_only_options(&mut self, stored: Option<&Site>) {
        if self.on_hub() {
            return;
        }
        (self.force_https, self.hsts, self.hsts_subdomains) =
            stored.map_or((false, false, false), |s| (s.force_https, s.hsts, s.hsts_subdomains));
    }

    /// The site this form describes. `enabled` carries over from the site
    /// being edited (new sites start enabled).
    pub fn to_site(&self, enabled: bool) -> Result<Site, String> {
        let exposure = match self.exposure.as_str() {
            "cloudflare" => Exposure::Cloudflare,
            "lan" => Exposure::Lan,
            "vps" => Exposure::Vps,
            other => return Err(format!("unknown exposure {other:?}")),
        };
        let hosts: Vec<String> = self
            .hosts
            .split(|c: char| c == ',' || c.is_whitespace())
            .filter(|h| !h.is_empty())
            .map(normalize_host)
            .collect();
        let opt_path = |s: &str| (!s.is_empty()).then(|| PathBuf::from(s));
        let cert = if self.cert_files {
            if self.cert_path.is_empty() || self.key_path.is_empty() {
                return Err("certificate files need both a certificate and a key path".into());
            }
            CertSource::Files { cert: self.cert_path.clone().into(), key: self.key_path.clone().into() }
        } else {
            CertSource::Acme
        };
        let upstream_tls = self.tls_custom.then(|| UpstreamTls {
            ca: opt_path(&self.tls_ca),
            client_cert: opt_path(&self.tls_client_cert),
            client_key: opt_path(&self.tls_client_key),
            server_name: (!self.tls_server_name.is_empty()).then(|| self.tls_server_name.clone()),
            sni: self.tls_sni,
            min_tls: if self.tls_min == "1.3" { TlsVersion::V1_3 } else { TlsVersion::V1_2 },
        });
        Ok(Site {
            name: self.name.clone(),
            hosts,
            upstream: self.upstream.trim_end_matches('/').to_owned(),
            exposure,
            connector: if self.connector.is_empty() { HUB.into() } else { self.connector.clone() },
            enabled,
            websockets: self.websockets,
            force_https: self.force_https,
            hsts: self.hsts,
            hsts_subdomains: self.hsts_subdomains,
            access: self.access,
            cert,
            upstream_tls,
            notes: self.notes.lines().map(str::trim).filter(|l| !l.is_empty()).map(str::to_owned).collect(),
        })
    }
}

/// Put `site` into a copy of `cfg` (replacing `original` if given) and
/// validate the result, so the form can show the error before saving.
pub fn apply_site(cfg: &Config, original: Option<&str>, site: Site) -> anyhow::Result<Config> {
    let mut next = cfg.clone();
    put_site(&mut next, original, site)?;
    next.validate()?;
    Ok(next)
}

/// The edit itself, shared by the pre-check and the hub's update.
pub fn put_site(cfg: &mut Config, original: Option<&str>, site: Site) -> anyhow::Result<()> {
    match original {
        Some(orig) => {
            let slot = cfg
                .sites
                .iter_mut()
                .find(|s| s.name == orig)
                .ok_or_else(|| anyhow::anyhow!("site {orig:?} no longer exists"))?;
            *slot = site;
        }
        None => {
            if cfg.sites.iter().any(|s| s.name == site.name) {
                anyhow::bail!("a site named {:?} already exists", site.name);
            }
            cfg.sites.push(site);
        }
    }
    Ok(())
}

fn check(name: &str, label: &str, on: bool, hint: &str) -> Html {
    html! {
        label.check {
            input type="checkbox" name=(name) value="on" checked[on];
            span { (label) }
            @if !hint.is_empty() { span.hint { (hint) } }
        }
    }
}

/// A checkbox for an option only the hub's proxy applies: disabled (and so
/// not posted) when the site is on a connector. app.js flips `disabled` when
/// the connector select changes.
fn hub_check(name: &str, label: &str, on: bool, hint: &str, on_hub: bool) -> Html {
    html! {
        label.check {
            input type="checkbox" name=(name) value="on" checked[on] disabled[!on_hub] data-hub-only="1";
            span { (label) }
            @if !hint.is_empty() { span.hint { (hint) } }
        }
    }
}

pub const HUB_ONLY_NOTE: &str = "Applied by ttp's proxy on the hub only. For sites on a connector, use Cloudflare's \
     Always Use HTTPS and HSTS settings for the zone.";

fn text(name: &str, label: &str, value: &str, placeholder: &str, hint: &str) -> Html {
    html! {
        label.field {
            span.label { (label) }
            input type="text" name=(name) value=(value) placeholder=(placeholder) autocomplete="off" spellcheck="false";
            @if !hint.is_empty() { span.hint { (hint) } }
        }
    }
}

/// The form body (the page around it is drawn by `pages::site_form`).
pub fn render(f: &SiteForm, cfg: &Config, csrf: &str, error: Option<&str>) -> Html {
    let editing = f.original.is_some();
    let action = match &f.original {
        Some(o) => format!("/sites/{}", urlencode(o)),
        None => "/sites".into(),
    };
    let connectors: Vec<String> =
        std::iter::once(HUB.to_owned()).chain(cfg.connectors.iter().map(|c| c.name.clone())).collect();
    let on_hub = f.on_hub();
    html! {
        @if let Some(e) = error {
            div.callout.bad role="alert" { div { p.callout-title { "Not saved" } p.small { (e) } } }
        }
        form.site-form method="post" action=(action) data-step-up="1" {
            input type="hidden" name="_csrf" value=(csrf);
            @if let Some(o) = &f.original { input type="hidden" name="original" value=(o); }
            fieldset {
                legend { "Site" }
                @if editing {
                    label.field { span.label { "Name" } input type="text" name="name" value=(f.name) readonly; span.hint { "Names can't change: certificates are filed under them." } }
                } @else {
                    (text("name", "Name", &f.name, "wiki", "Unique; letters, digits and dashes read best."))
                }
                label.field {
                    span.label { "Hostnames" }
                    textarea name="hosts" rows="3" placeholder="wiki.example.com" spellcheck="false" { (f.hosts) }
                    span.hint { "One per line. *.example.com matches one extra label." }
                }
                (text("upstream", "Upstream", &f.upstream, "http://127.0.0.1:3000", "scheme://host:port, from the connector's point of view. No path."))
                div.row {
                    label.field {
                        span.label { "Exposure" }
                        select name="exposure" {
                            @for (v, l) in [("cloudflare", "Cloudflare Tunnel"), ("lan", "LAN only"), ("vps", "VPS relay (not built yet)")] {
                                option value=(v) selected[f.exposure == v] { (l) }
                            }
                        }
                    }
                    label.field {
                        span.label { "Connector" }
                        select name="connector" data-hub-switch="1" {
                            @for c in &connectors { option value=(c) selected[&f.connector == c] { (c) } }
                        }
                    }
                }
            }
            fieldset {
                legend { "Behaviour" }
                (hub_check("force_https", "Redirect plain HTTP to HTTPS", f.force_https, "", on_hub))
                (hub_check("hsts", "HSTS", f.hsts, "Browsers remember to use HTTPS for two years.", on_hub))
                (hub_check("hsts_subdomains", "HSTS for subdomains too", f.hsts_subdomains, "", on_hub))
                p.hint.hub-only-note data-hub-only-note="1" hidden[on_hub] { (HUB_ONLY_NOTE) }
                (check("websockets", "WebSockets", f.websockets, ""))
                (check("access", "Cloudflare Access login in front", f.access, "Uses cloudflare.access_emails."))
            }
            details.fold open[f.cert_files] {
                summary { "Certificate" }
                label.check { input type="radio" name="cert_source" value="acme" checked[!f.cert_files]; span { "Let's Encrypt, issued and renewed by ttp" } }
                label.check { input type="radio" name="cert_source" value="files" checked[f.cert_files]; span { "Files managed elsewhere" } }
                (text("cert_path", "Certificate file", &f.cert_path, "/etc/ttp/certs/site/fullchain.pem", ""))
                (text("key_path", "Key file", &f.key_path, "/etc/ttp/certs/site/key.pem", ""))
            }
            details.fold open[f.tls_custom] {
                summary { "Upstream TLS (https upstreams)" }
                (check("tls_custom", "Custom upstream TLS settings", f.tls_custom, "Otherwise the public roots verify the upstream by its URL host."))
                (text("tls_ca", "CA bundle", &f.tls_ca, "/etc/ttp/upstream/site/origin-ca.pem", ""))
                (text("tls_client_cert", "Client certificate", &f.tls_client_cert, "", "For mutual TLS."))
                (text("tls_client_key", "Client key", &f.tls_client_key, "", ""))
                (text("tls_server_name", "Verify as", &f.tls_server_name, "origin.app.internal", "Name to check on the upstream certificate."))
                (check("tls_sni", "Send SNI", f.tls_sni, ""))
                label.field {
                    span.label { "Minimum TLS" }
                    select name="tls_min" {
                        option value="1.2" selected[f.tls_min != "1.3"] { "TLS 1.2" }
                        option value="1.3" selected[f.tls_min == "1.3"] { "TLS 1.3" }
                    }
                }
            }
            label.field {
                span.label { "Notes" }
                textarea name="notes" rows="2" { (f.notes) }
            }
            div.actions {
                button.primary type="submit" { (if editing { "Save changes" } else { "Add site" }) }
                a.button href="/" { "Cancel" }
            }
            p.muted.small { "Saving changes the config and reloads the proxy. Public DNS doesn't change until you move the site to its tunnel." }
            p.muted.small { "The config file is rewritten without its comments; the previous file is kept in the config history." }
        }
    }
}

pub fn urlencode(s: &str) -> String {
    form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn post(body: &str) -> SiteForm {
        SiteForm::parse(&pairs(body.as_bytes()))
    }

    #[test]
    fn parses_a_posted_site() {
        let f = post(
            "name=wiki&hosts=Wiki.Example.com%0D%0Awww.example.com.&upstream=http%3A%2F%2F127.0.0.1%3A3000%2F&exposure=cloudflare&connector=hub&force_https=on&hsts=on&notes=a%0D%0A%0D%0Ab",
        );
        let s = f.to_site(true).unwrap();
        assert_eq!(s.hosts, ["wiki.example.com", "www.example.com"]);
        assert_eq!(s.upstream, "http://127.0.0.1:3000");
        assert!(s.force_https && s.hsts && !s.websockets && s.upstream_tls.is_none());
        assert_eq!(s.notes, ["a", "b"]);
        assert_eq!(s.cert, CertSource::Acme);
    }

    #[test]
    fn round_trips_an_existing_site() {
        let site: Site = toml::from_str(
            r#"name = "game"
            hosts = ["game.example.net"]
            upstream = "https://127.0.0.1:9443"
            exposure = "cloudflare"
            [upstream_tls]
            ca = "/etc/ttp/ca.pem"
            server_name = "origin.app.internal"
            sni = false
            min_tls = "1.3""#,
        )
        .unwrap();
        let f = SiteForm::from_site(&site);
        let back = f.to_site(true).unwrap();
        let t = back.upstream_tls.unwrap();
        assert_eq!(t.server_name.as_deref(), Some("origin.app.internal"));
        assert!(!t.sni && t.min_tls == TlsVersion::V1_3);
        assert_eq!(back.hosts, site.hosts);
    }

    fn pi_cfg() -> Config {
        let mut cfg = Config::default();
        cfg.connectors.push(crate::config::Connector { name: "pi".into(), description: None });
        cfg
    }

    #[test]
    fn a_connector_site_form_disables_the_proxy_only_boxes() {
        let cfg = pi_cfg();
        let mut f = SiteForm::blank();
        f.connector = "pi".into();
        f.hsts = true;
        let page = render(&f, &cfg, "tok", None).into_string();
        for name in ["force_https", "hsts", "hsts_subdomains"] {
            let at = page.find(&format!(r#"name="{name}""#)).unwrap();
            let tag = &page[page[..at].rfind('<').unwrap()..at + page[at..].find('>').unwrap()];
            assert!(tag.contains("disabled"), "{name} is disabled: {tag}");
        }
        assert!(!page.contains(r#"data-hub-only-note="1" hidden"#), "the note is shown");
        assert!(page.contains("Always Use HTTPS"));

        let hub = render(&SiteForm::blank(), &cfg, "tok", None).into_string();
        assert!(!hub.contains("disabled"), "nothing is disabled for a hub site");
        assert!(hub.contains(r#"data-hub-only-note="1" hidden"#), "the note is hidden");
    }

    #[test]
    fn a_post_cant_change_proxy_only_options_on_a_connector_site() {
        let mut stored = post("name=blog&hosts=blog.example.com&upstream=http%3A%2F%2F127.0.0.1%3A2368&exposure=cloudflare&connector=pi&hsts=on")
            .to_site(true)
            .unwrap();
        stored.force_https = false;
        // A crafted post: turns everything on, and also drops hsts.
        let mut f = post(
            "name=blog&hosts=blog.example.com&upstream=http%3A%2F%2F127.0.0.1%3A2368&exposure=cloudflare&connector=pi&force_https=on&hsts_subdomains=on",
        );
        f.keep_proxy_only_options(Some(&stored));
        let s = f.to_site(true).unwrap();
        assert!(!s.force_https && s.hsts && !s.hsts_subdomains, "what was stored stays");

        let mut new = post(
            "name=n&hosts=n.example.com&upstream=http%3A%2F%2F127.0.0.1%3A1&exposure=cloudflare&connector=pi&force_https=on&hsts=on",
        );
        new.keep_proxy_only_options(None);
        let s = new.to_site(true).unwrap();
        assert!(!s.force_https && !s.hsts && !s.hsts_subdomains, "a new connector site gets them off");

        let mut hub = post(
            "name=h&hosts=h.example.com&upstream=http%3A%2F%2F127.0.0.1%3A1&exposure=cloudflare&connector=hub&hsts=on",
        );
        hub.keep_proxy_only_options(Some(&stored));
        assert!(hub.to_site(true).unwrap().hsts && !hub.force_https, "hub sites take what was posted");
    }

    #[test]
    fn validation_happens_on_a_copy() {
        let cfg = Config::default();
        let bad = post("name=x&hosts=not_a_host&upstream=http%3A%2F%2F127.0.0.1%3A1&exposure=lan&connector=hub");
        assert!(apply_site(&cfg, None, bad.to_site(true).unwrap()).is_err());
        assert!(cfg.sites.is_empty());
    }
}
