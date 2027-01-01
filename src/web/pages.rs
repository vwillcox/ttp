//! Page templates. maud escapes every interpolated value; the only raw HTML
//! is the fixed inline SVG icons below. No inline styles or scripts, so the
//! strict Content-Security-Policy holds.

use maud::{DOCTYPE, Html, display, html};

use super::audit::Entry;
use super::auth::PasskeyInfo;
use super::backend::{JobInfo, JobState};
use super::forms::urlencode;
use super::redirects::{self, FormCtx, RuleForm, SettingsForm, Tested};
use super::view::{CertState, CfData, CfView, EXPIRY_WARNING_DAYS, PlanKind, RollbackEntry, Summary, exposure_label};
use super::{Ctx, Via};
use crate::acme;
use crate::config::{CertSource, Config, Exposure, HUB, PqPolicy, Redirect, RedirectRule, Site, TlsVersion};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Nav {
    Sites,
    Traffic,
    Cloudflare,
    Rollback,
    Jobs,
    Connectors,
    Activity,
    PostQuantum,
    None,
}

const VERSION: &str = env!("CARGO_PKG_VERSION");

/// What every page shows around its content: who is signed in, the CSRF
/// token for forms, and whether this UI can change things.
#[derive(Debug, Clone, Default)]
pub struct Chrome {
    pub user: Option<String>,
    pub access_email: Option<String>,
    pub csrf: Option<String>,
    pub writable: bool,
    pub public: bool,
    /// Seconds left of the session's passkey confirmation, so the page can
    /// skip asking again (the server checks regardless).
    pub step_up_left: u64,
}

impl Chrome {
    pub fn csrf(&self) -> &str {
        self.csrf.as_deref().unwrap_or("")
    }

    /// Forms only make sense when signed in to a UI that can change things.
    fn can_write(&self) -> bool {
        self.writable && self.user.is_some()
    }
}

// Icons: fixed markup, stroke follows the text colour.
const I_LOGO: &str = r#"<svg class="logo" viewBox="0 0 32 32" width="26" height="26" aria-hidden="true" focusable="false"><path d="M4 28V15a12 12 0 0 1 24 0v13" fill="none" stroke="currentColor" stroke-width="2.6" stroke-linecap="round"/><path d="M10.5 28V16a5.5 5.5 0 0 1 11 0v12" fill="none" stroke="currentColor" stroke-width="2.6" stroke-linecap="round" opacity=".55"/><circle cx="16" cy="24" r="2.2" fill="currentColor"/></svg>"#;
pub(super) const I_CLOUD: &str = r#"<svg viewBox="0 0 24 24" width="14" height="14" aria-hidden="true" focusable="false"><path d="M7 18h10.5a4 4 0 0 0 .6-7.95A6 6 0 0 0 6.6 9.1 4.5 4.5 0 0 0 7 18z" fill="none" stroke="currentColor" stroke-width="2" stroke-linejoin="round"/></svg>"#;
pub(super) const I_SERVER: &str = r#"<svg viewBox="0 0 24 24" width="14" height="14" aria-hidden="true" focusable="false"><rect x="4" y="4" width="16" height="7" rx="2" fill="none" stroke="currentColor" stroke-width="2"/><rect x="4" y="13" width="16" height="7" rx="2" fill="none" stroke="currentColor" stroke-width="2"/><path d="M8 7.5h.01M8 16.5h.01" stroke="currentColor" stroke-width="2.6" stroke-linecap="round"/></svg>"#;
const I_HOME: &str = r#"<svg viewBox="0 0 24 24" width="14" height="14" aria-hidden="true" focusable="false"><path d="M4 11.5 12 5l8 6.5V20H4z" fill="none" stroke="currentColor" stroke-width="2" stroke-linejoin="round"/><path d="M10 20v-5h4v5" fill="none" stroke="currentColor" stroke-width="2"/></svg>"#;
const I_CHECK: &str = r#"<svg viewBox="0 0 24 24" width="14" height="14" aria-hidden="true" focusable="false"><path d="m5 12.5 4.5 4.5L19 7.5" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"/></svg>"#;
pub(super) const I_ALERT: &str = r#"<svg viewBox="0 0 24 24" width="14" height="14" aria-hidden="true" focusable="false"><path d="M12 4 2.8 19.5h18.4z" fill="none" stroke="currentColor" stroke-width="2" stroke-linejoin="round"/><path d="M12 10v4.5M12 17.3h.01" stroke="currentColor" stroke-width="2.2" stroke-linecap="round"/></svg>"#;
const I_CROSS: &str = r#"<svg viewBox="0 0 24 24" width="14" height="14" aria-hidden="true" focusable="false"><circle cx="12" cy="12" r="8.5" fill="none" stroke="currentColor" stroke-width="2"/><path d="m9 9 6 6m0-6-6 6" stroke="currentColor" stroke-width="2.2" stroke-linecap="round"/></svg>"#;
pub(super) const I_DASH: &str = r#"<svg viewBox="0 0 24 24" width="14" height="14" aria-hidden="true" focusable="false"><circle cx="12" cy="12" r="8.5" fill="none" stroke="currentColor" stroke-width="2" stroke-dasharray="3 3"/></svg>"#;
const I_LOCK: &str = r#"<svg viewBox="0 0 24 24" width="14" height="14" aria-hidden="true" focusable="false"><rect x="5" y="10.5" width="14" height="9.5" rx="2" fill="none" stroke="currentColor" stroke-width="2"/><path d="M8.5 10.5V8a3.5 3.5 0 0 1 7 0v2.5" fill="none" stroke="currentColor" stroke-width="2"/></svg>"#;
const I_ATOM: &str = r#"<svg viewBox="0 0 24 24" width="14" height="14" aria-hidden="true" focusable="false"><ellipse cx="12" cy="12" rx="9.5" ry="3.8" fill="none" stroke="currentColor" stroke-width="1.8"/><ellipse cx="12" cy="12" rx="9.5" ry="3.8" transform="rotate(60 12 12)" fill="none" stroke="currentColor" stroke-width="1.8"/><ellipse cx="12" cy="12" rx="9.5" ry="3.8" transform="rotate(120 12 12)" fill="none" stroke="currentColor" stroke-width="1.8"/><circle cx="12" cy="12" r="1.6" fill="currentColor"/></svg>"#;

pub(super) fn icon(svg: &'static str) -> Html {
    // XSS-SAFETY: only the fixed icon constants above are passed in.
    Html::from_already_escaped_const(svg)
}

/// A POST form with the CSRF token. `step_up` forms ask for a passkey
/// confirmation first (app.js).
fn post_form(c: &Chrome, action: &str, class: &str, step_up: bool, inner: Html) -> Html {
    html! {
        form method="post" action=(action) class=(class) data-step-up=[step_up.then_some("1")] {
            input type="hidden" name="_csrf" value=(c.csrf());
            (inner)
        }
    }
}

pub fn layout(c: &Chrome, title: &str, nav: Nav, body: Html) -> Html {
    let item = |n: Nav, href: &str, label: &str| {
        html! { li { a href=(href) aria-current=[(n == nav).then_some("page")] { (label) } } }
    };
    html! {
        (DOCTYPE)
        html lang="en" {
            head {
                meta charset="utf-8";
                meta name="viewport" content="width=device-width, initial-scale=1";
                meta name="color-scheme" content="light dark";
                meta name="referrer" content=(super::REFERRER_POLICY);
                @if let Some(t) = &c.csrf {
                    meta name="csrf-token" content=(t);
                    meta name="step-up-left" content=(c.step_up_left);
                }
                title { (title) " · ttp" }
                link rel="icon" href="/static/icon.svg" type="image/svg+xml";
                link rel="stylesheet" href="/static/style.css";
                script src="/static/app.js" defer {}
            }
            body {
                a.skip href="#main" { "Skip to content" }
                header.topbar {
                    div.topbar-inner {
                        a.brand href="/" aria-label="ttp home" {
                            (icon(I_LOGO))
                            span.wordmark { "ttp" }
                            span.tagline { "tunnel-first proxy" }
                        }
                        @if c.user.is_some() {
                            nav aria-label="Main" {
                                ul.nav {
                                    (item(Nav::Sites, "/", "Sites"))
                                    (item(Nav::Traffic, "/traffic", "Traffic"))
                                    (item(Nav::Cloudflare, "/cloudflare", "Cloudflare"))
                                    (item(Nav::Rollback, "/rollback", "Rollback"))
                                    @if c.writable {
                                        (item(Nav::Jobs, "/jobs", "Jobs"))
                                        (item(Nav::Connectors, "/connectors", "Connectors"))
                                    }
                                    (item(Nav::Activity, "/activity", "Activity"))
                                    (item(Nav::PostQuantum, "/pq", "Post-quantum"))
                                }
                            }
                            div.who {
                                span.who-name title="Signed in with this passkey" { (icon(I_LOCK)) " " (c.user.as_deref().unwrap_or("")) }
                                @if let Some(e) = &c.access_email { span.who-email.muted.small { (e) } }
                                form.inline method="post" action="/logout" {
                                    input type="hidden" name="_csrf" value=(c.csrf());
                                    button.link type="submit" { "Sign out" }
                                }
                            }
                        }
                    }
                }
                main #main .page { (body) }
                footer.foot {
                    span { "ttp " (VERSION) }
                    span.sep aria-hidden="true" { "·" }
                    span { (if c.writable { "web UI" } else { "read-only web UI" }) }
                    span.sep aria-hidden="true" { "·" }
                    span { (if c.public { "through Cloudflare Access" } else { "loopback" }) }
                }
            }
        }
    }
}

pub(super) fn badge(state: &str, svg: &'static str, text: &str) -> Html {
    html! { span class=(format!("badge {state}")) { (icon(svg)) span { (text) } } }
}

fn cert_badge(c: &CertState) -> Html {
    match c {
        CertState::Valid { expires, days } => html! {
            span.badge.ok title=(format!("Expires {expires}")) { (icon(I_CHECK)) span { "Valid · " (days) " days left" } }
        },
        CertState::Expiring { expires, days } => html! {
            span.badge.warn title=(format!("Expires {expires}")) { (icon(I_ALERT)) span { "Expires in " (days) " days" } }
        },
        CertState::Expired { expires } => html! {
            span.badge.bad title=(format!("Expired {expires}")) { (icon(I_CROSS)) span { "Expired " (expires) } }
        },
        CertState::Missing => badge("none", I_DASH, "Not issued yet"),
        CertState::Unreadable(e) => html! {
            span.badge.bad title=(e) { (icon(I_CROSS)) span { "Unreadable" } }
        },
        CertState::Edge { connector, cloudflare: true } => html! {
            span.badge.edge title=(format!("Connector {connector}'s cloudflared serves this site straight from the upstream; visitors see Cloudflare's edge certificate. ttp issues none.")) {
                (icon(I_CLOUD)) span { "Edge (Cloudflare)" }
            }
        },
        CertState::Edge { connector, cloudflare: false } => html! {
            span.badge.none title="ttp issues certificates only for sites on the hub." {
                (icon(I_DASH)) span { "n/a · connector " (connector) }
            }
        },
    }
}

fn exposure_pill(site: &Site) -> Html {
    let label = exposure_label(site.exposure);
    let svg = match label {
        "cloudflare" => I_CLOUD,
        "vps" => I_SERVER,
        _ => I_HOME,
    };
    let title = match label {
        "cloudflare" => "Public through Cloudflare Tunnel",
        "vps" => "Public through the VPS relay, decrypted only at home",
        _ => "LAN only, not public",
    };
    html! { span class=(format!("pill {label}")) title=(title) { (icon(svg)) span { (label) } } }
}

fn flag(on: bool, label: &str) -> Html {
    html! {
        li class=(if on { "flag on" } else { "flag off" }) {
            (icon(if on { I_CHECK } else { I_DASH }))
            span { (label) }
            span.visually-hidden { (if on { ": on" } else { ": off" }) }
        }
    }
}

/// A flag for an option only the hub's proxy applies: on a connector site
/// it is shown as not applied, whatever the config says.
fn hub_flag(site: &Site, on: bool, label: &str) -> Html {
    if on && !site.on_hub() {
        html! {
            li.flag.off.inert title=(super::forms::HUB_ONLY_NOTE) {
                (icon(I_DASH))
                span { (label) }
                span.hint { "not applied (connector site)" }
            }
        }
    } else {
        flag(on, label)
    }
}

/// The site's buttons. `is_ui`: this site publishes the web UI itself, so
/// it can't be edited, disabled or removed from here.
fn site_actions(c: &Chrome, site: &Site, is_ui: bool) -> Html {
    let base = format!("/sites/{}", urlencode(&site.name));
    let hub_acme = site.connector == HUB && matches!(site.cert, CertSource::Acme);
    html! {
        @if is_ui {
            p.muted.small.ui-site-note {
                (icon(I_LOCK)) " This site publishes the web UI: change, move or remove it, and the " code { "[ui]" } " section, on the hub (config file, then "
                code { "ttp cloudflare apply --host " (site.hosts.first().map(String::as_str).unwrap_or("")) } ")."
            }
        }
        div.card-actions {
            @if !is_ui { a.button.small href=(format!("{base}/edit")) { "Edit" } }
            @if site.redirect.is_some() { a.button.small href=(format!("{base}/redirects")) { "Edit rules" } }
            @if site.enabled && site.exposure == Exposure::Cloudflare {
                @if !is_ui { a.button.small.primary href=(format!("{base}/move")) { "Move to tunnel" } }
                (post_form(c, &format!("{base}/verify"), "inline", false, html! { button.small type="submit" { "Verify" } }))
            }
            @if site.enabled && hub_acme {
                (post_form(c, &format!("{base}/cert"), "inline", true, html! { button.small type="submit" { "Issue certificate" } }))
                (post_form(c, &format!("{base}/cert"), "inline", true, html! {
                    input type="hidden" name="staging" value="1";
                    button.small.quiet type="submit" title="A test certificate from Let's Encrypt's staging CA" { "Staging test" }
                }))
            }
            @if !is_ui {
                (post_form(c, &format!("{base}/toggle"), "inline", true, html! {
                    input type="hidden" name="enabled" value=(if site.enabled { "0" } else { "1" });
                    button.small.quiet type="submit" { (if site.enabled { "Disable" } else { "Enable" }) }
                }))
                a.button.small.danger href=(format!("{base}/remove")) { "Remove" }
            }
        }
    }
}

fn site_card(c: &Chrome, site: &Site, cert: &CertState, is_ui: bool) -> Html {
    let id = format!("site-{}", slug(&site.name));
    html! {
        article.card.disabled[!site.enabled] aria-labelledby=(format!("{id}-h")) id=(id) {
            header.card-head {
                h3 id=(format!("{id}-h")) { (site.name) }
                div.card-tags {
                    @if !site.enabled { span.badge.none.off { "disabled" } }
                    (exposure_pill(site))
                }
            }
            ul.hosts aria-label="Hostnames" {
                @for h in &site.hosts { li { code { (h) } } }
            }
            dl.facts {
                @if site.redirect.is_some() {
                    div { dt { "Redirects" } dd { a href=(format!("/sites/{}/redirects", urlencode(&site.name))) { (site.serves().trim_start_matches("redirects: ")) } } }
                } @else {
                    div { dt { "Upstream" } dd { code { (site.upstream) } } }
                }
                div { dt { "Connector" } dd { (site.connector) } }
                div {
                    dt { "Certificate" }
                    dd {
                        (cert_badge(cert))
                        @if matches!(site.cert, CertSource::Files { .. }) { span.muted.small { " (files)" } }
                    }
                }
                @if site.upstream_tls.is_some() {
                    div { dt { "Upstream TLS" } dd { (badge("ok", I_LOCK, "verified, mutual TLS-capable")) } }
                }
            }
            ul.flags aria-label="Settings" {
                (hub_flag(site, site.force_https, "Force HTTPS"))
                (hub_flag(site, site.hsts || site.hsts_subdomains, "HSTS"))
                (flag(site.websockets, "WebSockets"))
                (flag(site.access, "Access login"))
            }
            @if !site.notes.is_empty() {
                details.notes {
                    summary { "Notes (" (site.notes.len()) ")" }
                    ul { @for n in &site.notes { li { (n) } } }
                }
            }
            @if site.enabled { p.small.card-link { a href=(format!("/sites/{}/traffic", urlencode(&site.name))) { "Traffic" } } }
            @if c.can_write() { (site_actions(c, site, is_ui)) }
        }
    }
}

pub fn slug(s: &str) -> String {
    s.chars().map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { '-' }).collect()
}

fn pq_label(p: PqPolicy) -> &'static str {
    match p {
        PqPolicy::Prefer => "prefer",
        PqPolicy::Require => "require",
    }
}

fn tls_label(v: TlsVersion) -> &'static str {
    match v {
        TlsVersion::V1_2 => "TLS 1.2+",
        TlsVersion::V1_3 => "TLS 1.3",
    }
}

pub fn dashboard(c: &Chrome, cfg: &Config, certs: &[CertState], s: &Summary) -> Html {
    let cert_state = if s.certs_total == 0 {
        "none"
    } else if s.certs_bad > 0 {
        "bad"
    } else if s.certs_expiring > 0 {
        "warn"
    } else if s.certs_ok > 0 {
        "ok"
    } else {
        "none"
    };
    let body = html! {
        div.page-head.with-action {
            div {
                h1 { "Sites" }
                p.lede { "What ttp serves, and how each site reaches the internet." }
            }
            @if c.can_write() { a.button.primary href="/sites/new" { "Add site" } }
        }
        @if !c.writable {
            div.callout.warn role="note" {
                (icon(I_ALERT))
                div {
                    p.callout-title { "Read-only" }
                    p.small { "This UI was started with " code { "ttp ui" } ", which only shows things. The UI inside " code { "ttp serve" } " can add sites, issue certificates and move sites to their tunnels." }
                }
            }
        }
        @let warnings = cfg.warnings();
        @if !warnings.is_empty() {
            div.callout.warn role="note" {
                (icon(I_ALERT))
                div {
                    p.callout-title { "Settings with no effect" }
                    ul.small { @for w in &warnings { li { (w) } } }
                    p.small.muted { "To clear one here, open the site with Edit and Save it: a site on a connector is saved with these off." }
                }
            }
        }
        section.stats aria-label="Summary" {
            div.stat {
                div.stat-label { "Sites" }
                div.stat-value { (s.sites) }
                div.stat-sub { (s.cloudflare) " cloudflare · " (s.vps) " vps · " (s.lan) " lan" }
            }
            div.stat {
                div.stat-label { "Certificates" }
                @if s.certs_total == 0 {
                    div.stat-value data-state="none" { "none needed" }
                } @else {
                    div.stat-value data-state=(cert_state) { (s.certs_ok) "/" (s.certs_total) " valid" }
                }
                div.stat-sub {
                    (s.certs_expiring) " expiring within " (EXPIRY_WARNING_DAYS) " days · " (s.certs_missing) " not issued"
                    @if s.certs_bad > 0 { " · " (s.certs_bad) " expired or unreadable" }
                    @if s.certs_edge > 0 { " · " (s.certs_edge) " on Cloudflare's edge" }
                }
            }
            div.stat {
                div.stat-label { "Hub tunnel" }
                @if s.uses_hub_tunnel {
                    div.stat-value #tunnel-status data-state="pending" aria-live="polite" { a href="/cloudflare" { "check status" } }
                    div.stat-sub #tunnel-sub { (cfg.cloudflare.tunnel_name(crate::config::HUB)) }
                } @else {
                    div.stat-value data-state="none" { "not used" }
                    div.stat-sub { "no hub site uses Cloudflare yet" }
                }
            }
            div.stat {
                div.stat-label { "Post-quantum" }
                div.stat-value data-state="ok" { (pq_label(cfg.server.pq)) }
                div.stat-sub { "X25519MLKEM768 first · " (tls_label(cfg.server.min_tls)) }
            }
        }
        section aria-labelledby="sites-h" {
            h2 #sites-h .visually-hidden { "Site list" }
            @if cfg.sites.is_empty() {
                div.empty {
                    p { "No sites configured yet." }
                    @if c.can_write() { p { a href="/sites/new" { "Add the first one" } } }
                    p.muted { "Or import your Nginx Proxy Manager hosts with " code { "ttp import-npm" } "." }
                }
            } @else {
                div.grid {
                    @let ui_site = cfg.ui_site().map(|s| s.name.as_str());
                    @for (site, cert) in cfg.sites.iter().zip(certs) { (site_card(c, site, cert, ui_site == Some(site.name.as_str()))) }
                }
            }
        }
    };
    layout(c, "Sites", Nav::Sites, body)
}

pub fn cloudflare(c: &Chrome, view: &CfView, cache_seconds: u64) -> Html {
    let body = html! {
        div.page-head {
            h1 { "Cloudflare" }
            p.lede {
                "Account, zones, tunnels and what " code { "ttp cloudflare apply" } " would change. Refreshed at most every " (cache_seconds) " seconds. "
                a href="/cloudflare?refresh=1" { "Refresh" }
            }
        }
        @match view {
            CfView::NoToken(detail) => {
                div.callout.warn role="status" {
                    (icon(I_ALERT))
                    div {
                        p.callout-title { "No Cloudflare API token in this session" }
                        p { "Add one in a terminal on this machine with " code { "ttp secret set cloudflare" } ". On macOS run it in Terminal on the Mac itself: SSH sessions can't reach the login keychain." }
                        p.muted.small { (detail) }
                    }
                }
            }
            CfView::Error(e) => {
                div.callout.bad role="alert" {
                    (icon(I_CROSS))
                    div {
                        p.callout-title { "Couldn't load data from Cloudflare" }
                        p.small { (e) }
                        p.muted.small { "If the message mentions your location, the token is locked to your home IP: check whether it has changed." }
                    }
                }
            }
            CfView::Ready(d) => (cloudflare_ready(c, d)),
        }
    };
    layout(c, "Cloudflare", Nav::Cloudflare, body)
}

fn tunnel_badge(status: Option<&str>) -> Html {
    match status.unwrap_or("unknown") {
        "healthy" => badge("ok", I_CHECK, "healthy"),
        "degraded" => badge("warn", I_ALERT, "degraded"),
        "inactive" => badge("none", I_DASH, "inactive (no connector running)"),
        other => html! { span.badge.bad { (icon(I_CROSS)) span { (other) } } },
    }
}

pub fn plan_list(lines: &[super::view::PlanLine]) -> Html {
    html! {
        ol.plan {
            @for l in lines {
                @let (class, sym, word) = match l.kind {
                    PlanKind::Add => ("add", "+", "add"),
                    PlanKind::Change => ("change", "~", "change"),
                    PlanKind::Remove => ("remove", "−", "remove"),
                };
                li class=(class) {
                    span.sym aria-hidden="true" { (sym) }
                    span.visually-hidden { (word) ": " }
                    span.plan-text { (l.text) }
                }
            }
        }
    }
}

/// Apply form for one connector's plan: pick hostnames, or tunnel only.
fn apply_form(c: &Chrome, connector: &str, lines: &[super::view::PlanLine]) -> Html {
    let mut hosts: Vec<&str> = lines.iter().filter_map(|l| l.host.as_deref()).collect();
    hosts.sort_unstable();
    hosts.dedup();
    let tunnel_wide = lines.iter().any(|l| l.host.is_none());
    post_form(
        c,
        "/cloudflare/apply",
        "apply-form",
        true,
        html! {
            input type="hidden" name="connector" value=(connector);
            fieldset {
                legend { "Apply for " code { (connector) } }
                @for h in &hosts {
                    label.check { input type="checkbox" name="host" value=(h); span { code { (h) } } }
                }
                @if tunnel_wide {
                    label.check {
                        input type="checkbox" name="tunnel_only" value="1";
                        span { "Tunnel and ingress only (no DNS or Access changes)" }
                    }
                }
            }
            p.muted.small { "Tunnel and ingress changes are always included. DNS replacements save the old records for rollback first. You'll confirm with your passkey." }
            button.primary type="submit" { "Apply" }
        },
    )
}

fn cloudflare_ready(c: &Chrome, d: &CfData) -> Html {
    html! {
        div.panels {
            section.panel aria-labelledby="acct-h" {
                h2 #acct-h { "Account" }
                p { code.wrap { (d.account) } }
                p.muted.small { "Fetched " (acme::fmt_time(d.fetched_at)) }
            }
            section.panel aria-labelledby="zones-h" {
                h2 #zones-h { "Zones" }
                @if d.zones.is_empty() { p.muted { "The token can't see any zones." } } @else {
                    table {
                        thead { tr { th scope="col" { "Zone" } th scope="col" { "ID" } } }
                        tbody { @for (name, id) in &d.zones { tr { td { (name) } td { code.small { (id) } } } } }
                    }
                }
            }
        }
        section.panel aria-labelledby="tunnels-h" {
            h2 #tunnels-h { "Tunnels" }
            @if d.tunnels.is_empty() { p.muted { "No tunnels yet. " code { "ttp cloudflare apply" } " creates them." } } @else {
                table {
                    thead { tr { th scope="col" { "Name" } th scope="col" { "Status" } th scope="col" { "ID" } } }
                    tbody { @for t in &d.tunnels { tr { td { (t.name) } td { (tunnel_badge(t.status.as_deref())) } td { code.small { (t.id) } } } } }
                }
            }
        }
        section.panel aria-labelledby="access-h" {
            h2 #access-h { "Access logins" }
            @if d.access_apps.is_empty() { p.muted { "No sites use Cloudflare Access yet." } } @else {
                table {
                    thead { tr { th scope="col" { "Application" } th scope="col" { "Domain" } th scope="col" { "Allowed" } } }
                    tbody { @for a in &d.access_apps { tr { td { (a.name) } td { code { (a.domain) } } td { (a.emails.join(", ")) } } } }
                }
            }
        }
        section.panel aria-labelledby="plan-h" {
            h2 #plan-h { "Pending changes" }
            p.muted.small { "What " code { "ttp cloudflare apply --connector <name>" } " would do now. DNS replacements save the old records for rollback first." }
            @for p in &d.plans {
                h3.plan-title { "Connector " code { (p.connector) } }
                @match &p.result {
                    Ok(lines) if lines.is_empty() => { p { (badge("ok", I_CHECK, "In sync: nothing to change")) } }
                    Ok(lines) => {
                        (plan_list(lines))
                        @if c.can_write() { (apply_form(c, &p.connector, lines)) }
                    }
                    Err(e) => { div.callout.bad { (icon(I_CROSS)) p.small { (e) } } }
                }
            }
        }
    }
}

/// `ui_host`: the web UI's own hostname, whose records are restored only
/// with the CLI.
pub fn rollback(c: &Chrome, entries: &[RollbackEntry], dir: &std::path::Path, ui_host: Option<&str>) -> Html {
    let body = html! {
        div.page-head {
            h1 { "Rollback" }
            p.lede { "ttp saves the old DNS records before every replacement. Restore one with " code { "ttp cloudflare rollback <file>" } "." }
        }
        @if entries.is_empty() {
            div.empty {
                p { "No rollback files yet." }
                p.muted.small { "They will appear in " code.wrap { (display(dir.display())) } }
            }
        }
        @for e in entries {
            section.panel {
                @match &e.result {
                    Ok(rb) => {
                        div.panel-head {
                            h2 { (rb.host) }
                            span.muted.small { "saved " (stamp(&rb.created)) }
                        }
                        dl.facts.inline {
                            div { dt { "Replaced by" } dd { code.wrap { (rb.tunnel_cname) } " (" (rb.tunnel) ")" } }
                            div { dt { "Zone" } dd { code.small { (rb.zone_id) } } }
                        }
                        @if rb.old_records.is_empty() {
                            p.muted { "The host had no records before; rollback removes the tunnel CNAME." }
                        } @else {
                            table {
                                thead { tr { th scope="col" { "Type" } th scope="col" { "Name" } th scope="col" { "Content" } th scope="col" { "Proxied" } th scope="col" { "TTL" } } }
                                tbody {
                                    @for r in &rb.old_records {
                                        tr {
                                            td { (r.record_type) }
                                            td { code { (r.name) } }
                                            td { code.wrap { (r.content) } }
                                            td { (match r.proxied { Some(true) => "yes", Some(false) => "no", None => "-" }) }
                                            td { (if r.ttl == 1 { "auto".to_owned() } else { r.ttl.to_string() }) }
                                        }
                                    }
                                }
                            }
                        }
                        p.muted.small { "Restore: " code.wrap { "ttp cloudflare rollback " (display(e.path.display())) } }
                        @if ui_host == Some(rb.host.as_str()) {
                            p.muted.small.ui-site-note { (icon(I_LOCK)) " This is the web UI's own hostname: restore it with the command above on the hub, not from here." }
                        } @else if c.can_write() {
                            (post_form(c, "/rollback/restore", "inline", true, html! {
                                input type="hidden" name="file" value=(e.file);
                                button.danger type="submit" { "Restore these records" }
                            }))
                        }
                    }
                    Err(err) => {
                        h2 { (e.file) }
                        div.callout.bad { (icon(I_CROSS)) p.small { (err) } }
                    }
                }
            }
        }
    };
    layout(c, "Rollback", Nav::Rollback, body)
}

/// "20261229T121338Z" → "2026-12-29 12:13 UTC"; anything else unchanged.
fn stamp(s: &str) -> String {
    let b = s.as_bytes();
    let digits = |r: std::ops::Range<usize>| b.get(r).is_some_and(|x| x.iter().all(u8::is_ascii_digit));
    if b.len() == 16 && digits(0..8) && b[8] == b'T' && digits(9..15) && b[15] == b'Z' {
        format!("{}-{}-{} {}:{} UTC", &s[0..4], &s[4..6], &s[6..8], &s[9..11], &s[11..13])
    } else {
        s.to_owned()
    }
}

pub fn post_quantum(c: &Chrome, cfg: &Config) -> Html {
    let hop = |from: &str, to: &str, state: &str, svg: &'static str, label: &str, note: &str| {
        html! {
            tr {
                th scope="row" {
                    (from)
                    @if !to.is_empty() { span.arrow aria-hidden="true" { " → " } span.visually-hidden { " to " } (to) }
                }
                td { (badge(state, svg, label)) }
                td.muted.small { (note) }
            }
        }
    };
    let body = html! {
        div.page-head {
            h1 { "Post-quantum" }
            p.lede {
                "ttp uses the hybrid " code { "X25519MLKEM768" } " key exchange wherever it controls the connection. "
                "That protects traffic recorded today from being decrypted later by a quantum computer."
            }
        }
        div.panels {
            section.panel aria-labelledby="pqset-h" {
                h2 #pqset-h { (icon(I_ATOM)) " Settings" }
                dl.facts {
                    div { dt { "Incoming policy" } dd {
                        strong { (pq_label(cfg.server.pq)) }
                        span.muted.small { (match cfg.server.pq {
                            PqPolicy::Prefer => " · post-quantum first, classical fallback for old clients",
                            PqPolicy::Require => " · clients without X25519MLKEM768 are refused",
                        }) }
                    } }
                    div { dt { "Minimum TLS" } dd { (tls_label(cfg.server.min_tls)) } }
                    div { dt { "Upstreams" } dd { "prefer post-quantum, never require" } }
                    div { dt { "Listening on" } dd { @for a in &cfg.server.listen { code { (display(a)) } " " } } }
                }
            }
            section.panel aria-labelledby="pqwhy-h" {
                h2 #pqwhy-h { "What isn't post-quantum yet" }
                p.small { "Certificate signatures are still classical (ECDSA) everywhere on the public web: Let's Encrypt doesn't issue post-quantum certificates yet. Key exchange is the part that matters against record-now-decrypt-later attacks." }
                p.small.muted { "Check any server with " code { "ttp pq-check host:port" } "." }
            }
        }
        section.panel aria-labelledby="hops-h" {
            h2 #hops-h { "Each hop" }
            table.hops {
                thead { tr { th scope="col" { "Hop" } th scope="col" { "Key exchange" } th scope="col" { "Notes" } } }
                tbody {
                    (hop("Browser", "Cloudflare edge", "ok", I_CHECK, "post-quantum", "Cloudflare enables it by default; current Chrome, Firefox and Safari support it."))
                    (hop("Cloudflare edge", "cloudflared", "ok", I_CHECK, "post-quantum, strict", "cloudflared runs with --post-quantum over QUIC: no classical fallback."))
                    (hop("cloudflared", "ttp", "ok", I_CHECK, "post-quantum preferred", "Loopback only. ttp logs the negotiated group at debug level."))
                    (hop("LAN client", "ttp", "ok", I_CHECK, pq_label(cfg.server.pq), "Follows the incoming policy above."))
                    (hop("ttp", "backend", "none", I_DASH, "when the backend supports it", "Most backends are plain HTTP on loopback or behind a connector."))
                    (hop("Connector cloudflared", "backend", "none", I_DASH, "local hop", "Sites on other connectors: cloudflared on that machine reaches the upstream directly, usually plain HTTP on its loopback."))
                    (hop("Certificates", "", "none", I_DASH, "classical signatures", "No public CA issues ML-DSA certificates yet."))
                }
            }
        }
    };
    layout(c, "Post-quantum", Nav::PostQuantum, body)
}

/// Like [`message`], with a link to follow.
pub fn message_link(c: &Chrome, title: &str, text: &str, href: &str, link: &str) -> Html {
    layout(
        c,
        title,
        Nav::None,
        html! {
            div.empty {
                h1 { (title) }
                p { (text) }
                p { a href=(href) { (link) } " · " a href="/" { "Back to sites" } }
            }
        },
    )
}

/// A plain page with a heading and a sentence (errors, refusals).
pub fn message(c: &Chrome, title: &str, text: &str) -> Html {
    layout(
        c,
        title,
        Nav::None,
        html! {
            div.empty {
                h1 { (title) }
                p { (text) }
                p { a href="/" { "Back to sites" } }
            }
        },
    )
}

fn when(t: u64) -> String {
    acme::fmt_time(std::time::UNIX_EPOCH + std::time::Duration::from_secs(t))
}

fn signed_out(ctx: &Ctx) -> Chrome {
    Chrome { access_email: ctx.access_email.clone(), public: ctx.via == Via::Public, ..Chrome::default() }
}

/// Sign-in page. `enrolled`: None on an IP address (no passkeys possible),
/// else whether this hostname has a passkey yet.
pub fn login(ctx: &Ctx, enrolled: Option<bool>, port: Option<&str>, next: &str) -> Html {
    let body = html! {
        div.auth-card {
            h1 { "Sign in" }
            @if let Some(e) = &ctx.access_email { p.muted.small { "Cloudflare Access: " (e) } }
            @match enrolled {
                None => {
                    div.callout.warn role="status" {
                        (icon(I_ALERT))
                        div {
                            p.callout-title { "Passkeys need a hostname" }
                            p { "Browsers don't allow passkeys on an IP address. Open the UI as "
                                a href=(format!("http://localhost{}/login", port.map(|p| format!(":{p}")).unwrap_or_default())) {
                                    "http://localhost" @if let Some(p) = port { ":" (p) } "/" }
                                " instead (with an SSH tunnel from another machine)." }
                        }
                    }
                }
                Some(false) => {
                    p { "No passkey is enrolled for " code { (ctx.rp.as_ref().map(|r| r.id.as_str()).unwrap_or("")) } " yet." }
                    ol.steps {
                        li { "On the hub, run " code { "ttp ui enroll --name \"my laptop\"" } "." }
                        li { "Open " a href="/enroll" { "the enrolment page" } " and enter the code it prints." }
                    }
                }
                Some(true) => {
                    p.lede { "Use the passkey you enrolled for this address." }
                    div #login-box data-next=(next) {
                        button.primary #login type="button" { (icon(I_LOCK)) " Sign in with passkey" }
                        p.small.status #login-status role="status" aria-live="polite" {}
                    }
                    noscript { p.callout.warn { "Signing in with a passkey needs JavaScript." } }
                    p.muted.small { "Lost your passkey? Enrol another with " code { "ttp ui enroll" } " on the hub." }
                }
            }
        }
    };
    layout(&signed_out(ctx), "Sign in", Nav::None, body)
}

pub fn enrol(ctx: &Ctx) -> Html {
    let body = html! {
        div.auth-card {
            h1 { "Enrol a passkey" }
            @if let Some(rp) = &ctx.rp {
                p.lede { "Create a passkey for " code { (rp.id) } " with the one-time code from " code { "ttp ui enroll" } "." }
                form #enrol-form {
                    label.field {
                        span.label { "Enrolment code" }
                        input #enrol-code type="text" name="code" autocomplete="one-time-code" inputmode="text" spellcheck="false" required placeholder="XXXX-XXXX-XXXX-XXXX";
                        span.hint { "Valid for 10 minutes, for one passkey. Five wrong tries cancel it." }
                    }
                    button.primary type="submit" { (icon(I_LOCK)) " Create passkey" }
                    p.small.status #enrol-status role="status" aria-live="polite" {}
                }
                noscript { p.callout.warn { "Creating a passkey needs JavaScript." } }
                @if ctx.via == Via::Public {
                    p.muted.small { "A passkey made here works only on this hostname. For the SSH-tunnel address (localhost), enrol another there." }
                }
            } @else {
                p { "Passkeys need a hostname: open " code { "http://localhost:<port>/enroll" } " instead of an IP address." }
            }
        }
    };
    layout(&signed_out(ctx), "Enrol a passkey", Nav::None, body)
}

pub fn site_form(c: &Chrome, title: &str, form: &Html) -> Html {
    let body = html! {
        div.page-head { h1 { (title) } }
        section.panel { (form) }
    };
    layout(c, title, Nav::Sites, body)
}

pub fn move_site(c: &Chrome, site: &Site, view: &CfView) -> Html {
    let base = format!("/sites/{}", urlencode(&site.name));
    let body = html! {
        div.page-head {
            h1 { "Move " (site.name) " to its tunnel" }
            p.lede { "ttp makes sure the certificate and the tunnel's ingress are in place, points each hostname's DNS at the tunnel (saving the old records first), then checks that a request reaches ttp through the tunnel." }
        }
        section.panel {
            h2 { "Hostnames" }
            ul.hosts { @for h in &site.hosts { li { code { (h) } } } }
            dl.facts.inline {
                @if site.redirect.is_some() {
                    div { dt { "Redirects" } dd { (site.serves().trim_start_matches("redirects: ")) } }
                } @else {
                    div { dt { "Upstream" } dd { code { (site.upstream) } } }
                }
                div { dt { "Connector" } dd { (site.connector) } }
            }
        }
        section.panel {
            h2 { "What will change" }
            @match view {
                CfView::Ready(d) => {
                    @let lines: Vec<super::view::PlanLine> = d.plans.iter()
                        .filter(|p| p.connector == site.connector)
                        .flat_map(|p| p.result.clone().unwrap_or_default())
                        .filter(|l| l.host.as_ref().is_none_or(|h| site.hosts.contains(h)))
                        .collect();
                    @if lines.is_empty() {
                        p { (badge("ok", I_CHECK, "Nothing to change: this site already goes through its tunnel")) }
                    } @else {
                        (plan_list(&lines))
                    }
                }
                CfView::NoToken(d) => { div.callout.warn { (icon(I_ALERT)) div { p.callout-title { "No Cloudflare API token on the hub" } p.small { (d) } } } }
                CfView::Error(e) => { div.callout.bad { (icon(I_CROSS)) div { p.callout-title { "Couldn't load the plan" } p.small { (e) } } } }
            }
        }
        div.actions {
            (post_form(c, &format!("{base}/move"), "inline", true, html! { button.primary type="submit" { "Move now" } }))
            a.button href="/" { "Cancel" }
        }
        p.muted.small { "You'll confirm with your passkey. Each DNS change can be undone from the Rollback page." }
    };
    layout(c, "Move site", Nav::Sites, body)
}

pub fn remove_site(c: &Chrome, site: &Site) -> Html {
    let base = format!("/sites/{}", urlencode(&site.name));
    let body = html! {
        div.page-head {
            h1 { "Remove " (site.name) "?" }
            p.lede { "ttp takes the site out of the config and the tunnel's ingress, and deletes the DNS records that point its hostnames at the tunnel (saved for rollback first)." }
        }
        section.panel {
            ul.hosts { @for h in &site.hosts { li { code { (h) } } } }
            p.muted.small { "To keep it but stop serving it, disable it instead." }
        }
        div.actions {
            (post_form(c, &format!("{base}/remove"), "inline", true, html! { button.danger type="submit" { "Remove site" } }))
            a.button href="/" { "Cancel" }
        }
    };
    layout(c, "Remove site", Nav::Sites, body)
}

/// A rule's status: its own, or the site's (muted).
fn rule_status(rule: &RedirectRule, r: &Redirect) -> Html {
    html! {
        @match rule.status {
            Some(code) => { span title=(redirects::status_label(code)) { (code) } }
            None => { span.muted title=(format!("The site's status: {}", redirects::status_label(r.status))) { (r.status) } }
        }
    }
}

/// A rule's row buttons: edit, move up and down, delete.
fn rule_actions(c: &Chrome, base: &str, n: usize, count: usize, fp: &str) -> Html {
    let step = |dir: &str, label: &str, glyph: &str, possible: bool| {
        html! {
            @if possible {
                (post_form(c, &format!("{base}/{n}/move"), "inline", true, html! {
                    input type="hidden" name="fp" value=(fp);
                    input type="hidden" name="dir" value=(dir);
                    button.small.quiet type="submit" title=(label) aria-label=(format!("{label}: rule {n}")) { (glyph) }
                }))
            } @else {
                button.small.quiet type="button" disabled aria-hidden="true" { (glyph) }
            }
        }
    };
    html! {
        div.row-actions {
            a.button.small href=(format!("{base}/{n}/edit")) aria-label=(format!("Edit rule {n}")) { "Edit" }
            (step("up", "Move up", "↑", n > 1))
            (step("down", "Move down", "↓", n < count))
            a.button.small.danger href=(format!("{base}/{n}/delete")) aria-label=(format!("Delete rule {n}")) { "Delete" }
        }
    }
}

fn test_result(t: &Tested) -> Html {
    html! {
        @match &t.result {
            Ok(Some(m)) => {
                div.callout.ok role="status" {
                    (icon(I_CHECK))
                    div {
                        @match m.rule {
                            Some(n) => { p.callout-title { "Rule " (n) " matches · " a href=(format!("#rule-{n}")) { "show it" } } }
                            None => { p.callout-title { "No rule matched: the default" } }
                        }
                        p { (redirects::status_label(m.status.as_u16())) " to " code.wrap { (m.to) } }
                    }
                }
            }
            Ok(None) => {
                div.callout.warn role="status" {
                    (icon(I_ALERT))
                    div { p.callout-title { "No rule matched, and there's no default: 404" } }
                }
            }
            Err(e) => {
                div.callout.bad role="alert" {
                    (icon(I_CROSS))
                    div { p.callout-title { "The rules don't load" } pre.error-text { (e) } }
                }
            }
        }
        p.muted.small {
            "Tested the path " code.wrap { (t.path) }
            @if let Some(q) = &t.query { " with the query " code.wrap { (q) } } @else { " with no query" } "."
        }
        @if let Some(h) = &t.other_host {
            p.muted.small { code { (h) } " isn't one of this site's hostnames, so the proxy wouldn't send that URL here." }
        }
    }
}

/// A redirect site's rules, with a URL tester and, in a writable UI, the
/// forms that change them. `fp` is the rules' fingerprint, which every
/// change carries.
pub fn redirects(c: &Chrome, site: &Site, r: &Redirect, fp: &str, tested: Option<&Tested>) -> Html {
    let base = format!("/sites/{}/redirects", urlencode(&site.name));
    let hit = tested.and_then(|t| t.result.as_ref().ok()).and_then(Option::as_ref).and_then(|m| m.rule);
    let queries = r.rules.iter().any(|x| x.query.is_some());
    let notes = r.rules.iter().any(|x| x.note.is_some());
    let count = r.rules.len();
    let cx = FormCtx { site: &site.name, fp, csrf: c.csrf(), status: r.status, count };
    let example = format!(
        "https://{}/2019/05/17/hello-world/",
        site.hosts.first().map_or("www.example.com", |h| h.trim_start_matches("*."))
    );
    let body = html! {
        div.page-head.with-action {
            div {
                h1 { "Redirects: " (site.name) }
                p.lede { "Every request to this site gets a redirect. Rules are tried in order against the request path, and the first match wins; requests no rule matches go to the default. The query string is never carried over." }
            }
            div.actions {
                @if c.can_write() { a.button href=(format!("/sites/{}/edit", urlencode(&site.name))) { "Edit site" } }
                a.button href=(format!("/#site-{}", slug(&site.name))) { "Back to sites" }
            }
        }
        div.panels {
            section.panel aria-labelledby="rsite-h" {
                h2 #rsite-h { "Site" @if !site.enabled { " " span.badge.none.off { "disabled" } } }
                ul.hosts aria-label="Hostnames" { @for h in &site.hosts { li { code { (h) } } } }
                dl.facts.spaced {
                    div {
                        dt { "Default" }
                        dd {
                            @match &r.default {
                                Some(d) => { code.wrap { (d) } }
                                None => { "none: requests no rule matches get 404" }
                            }
                        }
                    }
                    div { dt { "Status" } dd { (redirects::status_label(r.status)) } }
                    div { dt { "Rules" } dd { (count) } }
                }
            }
            section.panel aria-labelledby="test-h" {
                h2 #test-h { "Test a URL" }
                form.test-form method="get" action=(base) {
                    label.field {
                        span.label { "URL or path" }
                        input.mono type="text" name="test" value=(tested.map_or("", |t| t.input.as_str())) placeholder=(example) autocomplete="off" spellcheck="false";
                        span.hint { "A full URL, or a path with an optional ?query. Spaces and non-ASCII characters are percent-encoded, as a browser would send them." }
                    }
                    button type="submit" { "Test" }
                }
                @if let Some(t) = tested { (test_result(t)) }
            }
        }
        section.panel aria-labelledby="rules-h" {
            h2 #rules-h { "Rules (" (count) ")" }
            @if r.rules.is_empty() {
                p.muted { "No rules: every request goes to the default." }
            } @else {
                table.rules {
                    thead {
                        tr {
                            th.num scope="col" { "#" }
                            th scope="col" { "Path" }
                            @if queries { th scope="col" { "Query" } }
                            th scope="col" { "To" }
                            th scope="col" { "Status" }
                            @if notes { th scope="col" { "Note" } }
                            @if c.can_write() { th scope="col" { span.visually-hidden { "Actions" } } }
                        }
                    }
                    tbody {
                        @for (i, rule) in r.rules.iter().enumerate() {
                            @let n = i + 1;
                            tr id=(format!("rule-{n}")) class=[(hit == Some(n)).then_some("hit")] {
                                td.num { (n) }
                                td { code.wrap { (rule.path) } }
                                @if queries { td { @if let Some(q) = &rule.query { code.wrap { (q) } } } }
                                td { code.wrap { (rule.to) } }
                                td { (rule_status(rule, r)) }
                                @if notes { td.small { (rule.note.as_deref().unwrap_or("")) } }
                                @if c.can_write() { td { (rule_actions(c, &base, n, count, fp)) } }
                            }
                        }
                    }
                }
            }
        }
        @if c.can_write() {
            div.panels {
                section.panel aria-labelledby="add-h" {
                    h2 #add-h { "Add a rule" }
                    (redirects::rule_form(&cx, &RuleForm::default(), None, false))
                }
                section.panel aria-labelledby="settings-h" {
                    h2 #settings-h { "Settings" }
                    (redirects::settings_form(&cx, &SettingsForm::from_redirect(r), false))
                }
            }
            p.muted.small { "Each change is saved to the config and reloads the proxy at once, after you confirm with your passkey. The config file is rewritten without its comments; the previous file is kept in the config history." }
        }
    };
    layout(c, &format!("Redirects: {}", site.name), Nav::Sites, body)
}

fn not_saved(e: &str) -> Html {
    html! {
        div.callout.bad role="alert" {
            (icon(I_CROSS))
            div { p.callout-title { "Not saved" } pre.error-text { (e) } }
        }
    }
}

/// A page with one rules form: editing a rule, or a form shown again with
/// its error.
pub fn redirect_form(c: &Chrome, site: &Site, title: &str, error: Option<&str>, form: &Html) -> Html {
    let base = format!("/sites/{}/redirects", urlencode(&site.name));
    let body = html! {
        div.page-head {
            h1 { (title) }
            p.lede { a href=(base) { "All of " (site.name) "'s rules" } }
        }
        @if let Some(e) = error { (not_saved(e)) }
        section.panel { (form) }
    };
    layout(c, title, Nav::Sites, body)
}

pub fn delete_rule(c: &Chrome, site: &Site, n: usize, rule: &RedirectRule, fp: &str, error: Option<&str>) -> Html {
    let base = format!("/sites/{}/redirects", urlencode(&site.name));
    let body = html! {
        div.page-head {
            h1 { "Delete rule " (n) " of " (site.name) "?" }
            p.lede { "The rules after it move up one place. Requests it matched go to the next rule that matches, or to the default." }
        }
        @if let Some(e) = error { (not_saved(e)) }
        section.panel {
            dl.facts {
                div { dt { "Path" } dd { code.wrap { (rule.path) } } }
                @if let Some(q) = &rule.query { div { dt { "Query" } dd { code.wrap { (q) } } } }
                div { dt { "To" } dd { code.wrap { (rule.to) } } }
                @if let Some(code) = rule.status { div { dt { "Status" } dd { (redirects::status_label(code)) } } }
                @if let Some(note) = &rule.note { div { dt { "Note" } dd { (note) } } }
            }
        }
        div.actions {
            (post_form(c, &format!("{base}/{n}/delete"), "inline", true, html! {
                input type="hidden" name="fp" value=(fp);
                button.danger type="submit" { "Delete rule" }
            }))
            a.button href=(format!("{base}#rule-{n}")) { "Cancel" }
        }
    };
    layout(c, "Delete rule", Nav::Sites, body)
}

pub fn connectors(c: &Chrome, cfg: &Config, error: Option<&str>) -> Html {
    let body = html! {
        div.page-head {
            h1 { "Connectors" }
            p.lede { "Machines that run only cloudflared for their own apps. Each has its own tunnel; sites on it give their upstream from that machine's point of view." }
        }
        section.panel {
            table {
                thead { tr { th scope="col" { "Name" } th scope="col" { "Tunnel" } th scope="col" { "Sites" } th scope="col" { "" } } }
                tbody {
                    tr {
                        td { strong { (HUB) } " " span.muted.small { "this machine" } }
                        td { code { (cfg.cloudflare.tunnel_name(HUB)) } }
                        td { (cfg.sites.iter().filter(|s| s.connector == HUB).count()) }
                        td.muted.small { "run by ttp serve" }
                    }
                    @for k in &cfg.connectors {
                        tr {
                            td { strong { (k.name) } @if let Some(d) = &k.description { br; span.muted.small { (d) } } }
                            td { code { (cfg.cloudflare.tunnel_name(&k.name)) } }
                            td { (cfg.sites.iter().filter(|s| s.connector == k.name).count()) }
                            td {
                                @if c.can_write() {
                                    (post_form(c, &format!("/connectors/{}/bundle", urlencode(&k.name)), "inline", true, html! {
                                        button.small type="submit" title="docker compose and systemd files, with the tunnel token" { "Download bundle" }
                                    }))
                                }
                            }
                        }
                    }
                }
            }
            p.muted.small { "The bundle contains the connector's tunnel token: copy it to that machine over SSH and keep it private. Create the tunnel first by applying the connector's plan on the Cloudflare page." }
        }
        @if c.can_write() {
            section.panel {
                h2 { "Add a connector" }
                @if let Some(e) = error { div.callout.bad role="alert" { div { p.callout-title { "Not added" } p.small { (e) } } } }
                (post_form(c, "/connectors", "stack", true, html! {
                    label.field { span.label { "Name" } input type="text" name="name" required pattern="[a-z0-9-]{1,32}" placeholder="nas"; span.hint { "Lowercase letters, digits and dashes. The tunnel is named after it." } }
                    label.field { span.label { "Description" } input type="text" name="description" placeholder="Storage box in the cupboard"; }
                    button.primary type="submit" { "Add connector" }
                }))
            }
        }
    };
    layout(c, "Connectors", Nav::Connectors, body)
}

fn job_badge(state: JobState) -> Html {
    match state {
        JobState::Running => badge("warn", I_DASH, "running"),
        JobState::Succeeded => badge("ok", I_CHECK, "done"),
        JobState::Failed => badge("bad", I_CROSS, "failed"),
    }
}

pub fn jobs(c: &Chrome, jobs: &[JobInfo]) -> Html {
    let body = html! {
        div.page-head {
            h1 { "Jobs" }
            p.lede { "Certificates, Cloudflare changes, moves and checks started from this UI since ttp last started." }
        }
        @if jobs.is_empty() {
            div.empty { p { "No jobs yet." } }
        } @else {
            section.panel {
                table {
                    thead { tr { th scope="col" { "Job" } th scope="col" { "Target" } th scope="col" { "State" } th scope="col" { "Started" } th scope="col" { "By" } } }
                    tbody {
                        @for j in jobs {
                            tr {
                                td { a href=(format!("/jobs/{}", urlencode(&j.id))) { "#" (j.id) " " (j.kind) } }
                                td { (j.target) }
                                td { (job_badge(j.state)) }
                                td.small { (acme::fmt_time(j.started)) }
                                td.small.muted { (j.actor) }
                            }
                        }
                    }
                }
            }
        }
    };
    layout(c, "Jobs", Nav::Jobs, body)
}

pub fn job(c: &Chrome, j: &JobInfo) -> Html {
    let body = html! {
        div.page-head {
            h1 { "#" (j.id) " " (j.kind) }
            p.lede { (j.target) }
        }
        section.panel {
            dl.facts.inline {
                div { dt { "State" } dd #job-state { (job_badge(j.state)) } }
                div { dt { "Started" } dd { (acme::fmt_time(j.started)) } }
                @if let Some(f) = j.finished { div { dt { "Finished" } dd { (acme::fmt_time(f)) } } }
                div { dt { "By" } dd { (j.actor) } }
            }
            p #job-summary .summary { (j.summary.as_deref().unwrap_or("")) }
            pre.log #job-log data-job=(j.id) data-running=[(j.state == JobState::Running).then_some("1")] aria-live="polite" {
                @for l in &j.lines { (l) "\n" }
            }
        }
        p { a href="/jobs" { "All jobs" } " · " a href="/" { "Sites" } }
    };
    layout(c, "Job", Nav::Jobs, body)
}

pub fn activity(c: &Chrome, entries: &[Entry], passkeys: &[PasskeyInfo], ignored: u64) -> Html {
    let body = html! {
        div.page-head {
            h1 { "Activity" }
            p.lede { "Every sign-in and change made through the web UI, newest first, from the audit log." }
        }
        section.panel {
            h2 { "Passkeys" }
            @if passkeys.is_empty() { p.muted { "None enrolled." } } @else {
                table {
                    thead { tr { th scope="col" { "Label" } th scope="col" { "Hostname" } th scope="col" { "Enrolled" } th scope="col" { "Last used" } } }
                    tbody {
                        @for p in passkeys {
                            tr {
                                td { (p.name) }
                                td { code { (p.rp_id) } }
                                td.small { (when(p.created)) }
                                td.small { (p.last_used.map(when).unwrap_or_else(|| "never".into())) }
                            }
                        }
                    }
                }
            }
            p.muted.small { "Enrol another with " code { "ttp ui enroll" } " on the hub." }
            p.muted.small { "The web UI's own settings (" code { "[ui]" } ", and the site that publishes it) are read-only here: change them in the config file on the hub." }
        }
        section.panel {
            h2 { "Log" }
            @if ignored > 0 {
                p.muted.small { (ignored) " sign-in attempts naming an unknown or expired challenge were ignored since ttp started (not logged one by one)." }
            }
            @if entries.is_empty() { p.muted { "Nothing yet." } } @else {
                table {
                    thead { tr { th scope="col" { "When" } th scope="col" { "Who" } th scope="col" { "What" } th scope="col" { "Target" } th scope="col" { "Outcome" } } }
                    tbody {
                        @for e in entries {
                            tr {
                                td.small { (when(e.time)) }
                                td.small { (e.passkey) @if let Some(m) = &e.access_email { br; span.muted { (m) } } }
                                td { (e.action) }
                                td { (e.target) }
                                td.small {
                                    @if let Some(j) = &e.job { a href=(format!("/jobs/{}", urlencode(j))) { (e.outcome) } } @else { (e.outcome) }
                                }
                            }
                        }
                    }
                }
            }
        }
    };
    layout(c, "Activity", Nav::Activity, body)
}

#[cfg(test)]
mod tests {
    #[test]
    fn formats_rollback_stamps() {
        assert_eq!(super::stamp("20261229T121338Z"), "2026-12-29 12:13 UTC");
        assert_eq!(super::stamp("yesterday"), "yesterday");
        assert_eq!(super::stamp("2026122xT121338Z"), "2026122xT121338Z");
    }
}
