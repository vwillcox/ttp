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
    /// Drawn for a redirect site: no upstream, websockets, upstream TLS or
    /// connector fields, and the stored rules are kept on save.
    pub redirect: bool,
}

/// A change refused because what it was made against changed after the
/// page was shown, e.g. the config file was edited by hand (409).
#[derive(Debug)]
pub struct Conflict(pub String);

impl std::fmt::Display for Conflict {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Conflict {}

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
            redirect: s.redirect.is_some(),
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
            redirect: field(p, "kind") == "redirect",
        }
    }

    /// Whether the form puts the site on the hub (where ttp's proxy serves
    /// it). A redirect site is always there.
    pub fn on_hub(&self) -> bool {
        self.redirect || self.connector.is_empty() || self.connector == HUB
    }

    /// `force_https`, `hsts` and `hsts_subdomains` are applied by the hub's
    /// proxy only, so saving a connector site turns them off, whatever was
    /// posted or stored: they would do nothing, and leaving them on keeps
    /// the "no effect" warning up with no way to clear it from the UI (the
    /// form shows the boxes disabled). A crafted post can't turn them on.
    pub fn clear_proxy_only_options(&mut self) {
        if !self.on_hub() {
            (self.force_https, self.hsts, self.hsts_subdomains) = (false, false, false);
        }
    }

    /// The site this form describes. `enabled` carries over from the site
    /// being edited (new sites start enabled). A redirect site's form has no
    /// upstream, websockets, upstream TLS or connector (it is always on the
    /// hub), whatever was posted; its rules are added by [`put_site`].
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
        let upstream_tls = (self.tls_custom && !self.redirect).then(|| UpstreamTls {
            ca: opt_path(&self.tls_ca),
            client_cert: opt_path(&self.tls_client_cert),
            client_key: opt_path(&self.tls_client_key),
            server_name: (!self.tls_server_name.is_empty()).then(|| self.tls_server_name.clone()),
            sni: self.tls_sni,
            min_tls: if self.tls_min == "1.3" { TlsVersion::V1_3 } else { TlsVersion::V1_2 },
        });
        let (upstream, connector) = if self.redirect {
            (String::new(), HUB.to_owned())
        } else {
            let connector = if self.connector.is_empty() { HUB.into() } else { self.connector.clone() };
            (self.upstream.trim_end_matches('/').to_owned(), connector)
        };
        Ok(Site {
            name: self.name.clone(),
            hosts,
            upstream,
            exposure,
            connector,
            enabled,
            websockets: self.websockets && !self.redirect,
            force_https: self.force_https,
            hsts: self.hsts,
            hsts_subdomains: self.hsts_subdomains,
            access: self.access,
            cert,
            upstream_tls,
            redirect: None,
            notes: self.notes.lines().map(str::trim).filter(|l| !l.is_empty()).map(str::to_owned).collect(),
        })
    }
}

/// Put `site` into a copy of `cfg` (replacing `original` if given) and
/// validate the result, so the form can show the error before saving.
pub fn apply_site(cfg: &Config, original: Option<&str>, site: Site, redirect: bool) -> anyhow::Result<Config> {
    let mut next = cfg.clone();
    put_site(&mut next, original, site, redirect)?;
    next.validate()?;
    Ok(next)
}

/// The edit itself, shared by the pre-check and the hub's update.
/// `redirect`: the form was drawn for a redirect site. The stored site must
/// still be of that kind, checked against the config the edit is applied to
/// (the file may have been changed by hand since the page was shown), and a
/// redirect site keeps the rules stored there: the form doesn't carry them.
pub fn put_site(cfg: &mut Config, original: Option<&str>, mut site: Site, redirect: bool) -> anyhow::Result<()> {
    match original {
        Some(orig) => {
            let slot = cfg
                .sites
                .iter_mut()
                .find(|s| s.name == orig)
                .ok_or_else(|| anyhow::anyhow!("site {orig:?} no longer exists"))?;
            match (slot.redirect.is_some(), redirect) {
                (true, false) => {
                    return Err(Conflict(format!(
                        "{orig:?} has become a redirect site since this form was opened (the config file was changed), so nothing was saved: open the form again"
                    ))
                    .into());
                }
                (false, true) => {
                    return Err(Conflict(format!(
                        "{orig:?} is no longer a redirect site (the config file was changed since this form was opened), so nothing was saved: open the form again"
                    ))
                    .into());
                }
                _ => {}
            }
            site.redirect = slot.redirect.clone();
            *slot = site;
        }
        None => {
            if redirect {
                anyhow::bail!("sites added here proxy to an upstream; make a redirect site in the config file");
            }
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

pub const HUB_ONLY_NOTE: &str = "Applied by ttp's proxy on the hub only, so a site on a connector is saved with these \
     off. Use Cloudflare's Always Use HTTPS and HSTS settings for the zone instead.";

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
            input type="hidden" name="kind" value=(if f.redirect { "redirect" } else { "proxy" });
            @if f.redirect {
                div.callout.info role="note" {
                    div {
                        p.callout-title { "A redirect site" }
                        p.small {
                            "It answers every request with a redirect, so it has no upstream and stays on the hub. Its rules and default target are on "
                            a href=(format!("/sites/{}/redirects", urlencode(&f.name))) { "the Redirects page" } "; saving this form keeps them."
                        }
                    }
                }
            }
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
                @if !f.redirect {
                    (text("upstream", "Upstream", &f.upstream, "http://127.0.0.1:3000", "scheme://host:port, from the connector's point of view. No path."))
                }
                div.row {
                    label.field {
                        span.label { "Exposure" }
                        select name="exposure" {
                            @for (v, l) in [("cloudflare", "Cloudflare Tunnel"), ("lan", "LAN only"), ("vps", "VPS relay (not built yet)")] {
                                option value=(v) selected[f.exposure == v] { (l) }
                            }
                        }
                    }
                    @if !f.redirect {
                        label.field {
                            span.label { "Connector" }
                            select name="connector" data-hub-switch="1" {
                                @for c in &connectors { option value=(c) selected[&f.connector == c] { (c) } }
                            }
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
                @if !f.redirect { (check("websockets", "WebSockets", f.websockets, "")) }
                (check("access", "Cloudflare Access login in front", f.access, "Uses cloudflare.access_emails."))
            }
            details.fold open[f.cert_files] {
                summary { "Certificate" }
                label.check { input type="radio" name="cert_source" value="acme" checked[!f.cert_files]; span { "Let's Encrypt, issued and renewed by ttp" } }
                label.check { input type="radio" name="cert_source" value="files" checked[f.cert_files]; span { "Files managed elsewhere" } }
                (text("cert_path", "Certificate file", &f.cert_path, "/etc/ttp/certs/site/fullchain.pem", ""))
                (text("key_path", "Key file", &f.key_path, "/etc/ttp/certs/site/key.pem", ""))
            }
            @if !f.redirect {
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

/// Percent-encode for a path segment or a query value. A space becomes
/// `%20`, not `+`: a path segment doesn't decode `+` (a literal `+` is
/// already `%2B`).
pub fn urlencode(s: &str) -> String {
    form_urlencoded::byte_serialize(s.as_bytes()).collect::<String>().replace('+', "%20")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urlencode_gives_a_path_segment() {
        assert_eq!(urlencode("old blog"), "old%20blog");
        assert_eq!(urlencode("a+b/c"), "a%2Bb%2Fc");
    }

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
    fn saving_a_connector_site_turns_proxy_only_options_off() {
        // A crafted post turns everything on; a stored site may have them on
        // from before. Either way a connector site is saved with them off,
        // which is what clears the "no effect" warning.
        let mut f = post(
            "name=blog&hosts=blog.example.com&upstream=http%3A%2F%2F127.0.0.1%3A2368&exposure=cloudflare&connector=pi&force_https=on&hsts=on&hsts_subdomains=on",
        );
        f.clear_proxy_only_options();
        let s = f.to_site(true).unwrap();
        assert!(!s.force_https && !s.hsts && !s.hsts_subdomains, "a connector site is saved with them off");
        let mut cfg = pi_cfg();
        cfg.sites.push(s);
        assert!(cfg.warnings().is_empty(), "so the warning goes: {:?}", cfg.warnings());

        let mut hub = post(
            "name=h&hosts=h.example.com&upstream=http%3A%2F%2F127.0.0.1%3A1&exposure=cloudflare&connector=hub&hsts=on",
        );
        hub.clear_proxy_only_options();
        assert!(hub.to_site(true).unwrap().hsts && !hub.force_https, "hub sites take what was posted");
    }

    #[test]
    fn a_redirect_site_form_has_no_proxy_fields() {
        let site: Site = toml::from_str(
            r#"name = "old"
            hosts = ["old.example.com"]
            exposure = "cloudflare"
            hsts = true
            [redirect]
            default = "https://blog.example.com/""#,
        )
        .unwrap();
        let f = SiteForm::from_site(&site);
        assert!(f.redirect && f.on_hub());
        let page = render(&f, &pi_cfg(), "tok", None).into_string();
        assert!(page.contains(r#"name="kind" value="redirect""#) && page.contains("/sites/old/redirects"), "{page}");
        for name in ["upstream", "connector", "websockets", "tls_custom", "tls_ca"] {
            assert!(!page.contains(&format!(r#"name="{name}""#)), "{name}: {page}");
        }
        assert!(!page.contains("disabled"), "a redirect site is on the hub: {page}");

        // Proxy fields slipped into the post are dropped, and the rules come
        // from the stored site.
        let mut f = post(
            "kind=redirect&hosts=old.example.com&exposure=cloudflare&hsts=on&upstream=http%3A%2F%2F127.0.0.1%3A1&connector=pi&websockets=on&tls_custom=on",
        );
        f.original = Some("old".into());
        f.name = "old".into();
        f.clear_proxy_only_options();
        let s = f.to_site(true).unwrap();
        assert!(s.upstream.is_empty() && s.connector == HUB && !s.websockets && s.upstream_tls.is_none() && s.hsts);
        assert!(s.redirect.is_none(), "the form carries no rules");
        let mut cfg = pi_cfg();
        cfg.sites.push(site.clone());
        let next = apply_site(&cfg, Some("old"), s.clone(), true).unwrap();
        assert!(next.sites[0].redirect.is_some(), "put_site keeps the stored rules");
        let e = apply_site(&cfg, Some("old"), s, false).unwrap_err();
        assert!(e.downcast_ref::<Conflict>().is_some(), "{e:#}");
    }

    #[test]
    fn validation_happens_on_a_copy() {
        let cfg = Config::default();
        let bad = post("name=x&hosts=not_a_host&upstream=http%3A%2F%2F127.0.0.1%3A1&exposure=lan&connector=hub");
        assert!(apply_site(&cfg, None, bad.to_site(true).unwrap(), false).is_err());
        assert!(cfg.sites.is_empty());
    }
}
