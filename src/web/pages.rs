//! Page templates. maud escapes every interpolated value; the only raw HTML
//! is the fixed inline SVG icons below. No inline styles or scripts, so the
//! strict Content-Security-Policy holds.

use maud::{DOCTYPE, Html, display, html};

use super::view::{CertState, CfData, CfView, EXPIRY_WARNING_DAYS, PlanKind, RollbackEntry, Summary, exposure_label};
use crate::acme;
use crate::config::{CertSource, Config, PqPolicy, Site, TlsVersion};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Nav {
    Sites,
    Cloudflare,
    Rollback,
    PostQuantum,
}

const VERSION: &str = env!("CARGO_PKG_VERSION");

// Icons: fixed markup, stroke follows the text colour.
const I_LOGO: &str = r#"<svg class="logo" viewBox="0 0 32 32" width="26" height="26" aria-hidden="true" focusable="false"><path d="M4 28V15a12 12 0 0 1 24 0v13" fill="none" stroke="currentColor" stroke-width="2.6" stroke-linecap="round"/><path d="M10.5 28V16a5.5 5.5 0 0 1 11 0v12" fill="none" stroke="currentColor" stroke-width="2.6" stroke-linecap="round" opacity=".55"/><circle cx="16" cy="24" r="2.2" fill="currentColor"/></svg>"#;
const I_CLOUD: &str = r#"<svg viewBox="0 0 24 24" width="14" height="14" aria-hidden="true" focusable="false"><path d="M7 18h10.5a4 4 0 0 0 .6-7.95A6 6 0 0 0 6.6 9.1 4.5 4.5 0 0 0 7 18z" fill="none" stroke="currentColor" stroke-width="2" stroke-linejoin="round"/></svg>"#;
const I_SERVER: &str = r#"<svg viewBox="0 0 24 24" width="14" height="14" aria-hidden="true" focusable="false"><rect x="4" y="4" width="16" height="7" rx="2" fill="none" stroke="currentColor" stroke-width="2"/><rect x="4" y="13" width="16" height="7" rx="2" fill="none" stroke="currentColor" stroke-width="2"/><path d="M8 7.5h.01M8 16.5h.01" stroke="currentColor" stroke-width="2.6" stroke-linecap="round"/></svg>"#;
const I_HOME: &str = r#"<svg viewBox="0 0 24 24" width="14" height="14" aria-hidden="true" focusable="false"><path d="M4 11.5 12 5l8 6.5V20H4z" fill="none" stroke="currentColor" stroke-width="2" stroke-linejoin="round"/><path d="M10 20v-5h4v5" fill="none" stroke="currentColor" stroke-width="2"/></svg>"#;
const I_CHECK: &str = r#"<svg viewBox="0 0 24 24" width="14" height="14" aria-hidden="true" focusable="false"><path d="m5 12.5 4.5 4.5L19 7.5" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"/></svg>"#;
const I_ALERT: &str = r#"<svg viewBox="0 0 24 24" width="14" height="14" aria-hidden="true" focusable="false"><path d="M12 4 2.8 19.5h18.4z" fill="none" stroke="currentColor" stroke-width="2" stroke-linejoin="round"/><path d="M12 10v4.5M12 17.3h.01" stroke="currentColor" stroke-width="2.2" stroke-linecap="round"/></svg>"#;
const I_CROSS: &str = r#"<svg viewBox="0 0 24 24" width="14" height="14" aria-hidden="true" focusable="false"><circle cx="12" cy="12" r="8.5" fill="none" stroke="currentColor" stroke-width="2"/><path d="m9 9 6 6m0-6-6 6" stroke="currentColor" stroke-width="2.2" stroke-linecap="round"/></svg>"#;
const I_DASH: &str = r#"<svg viewBox="0 0 24 24" width="14" height="14" aria-hidden="true" focusable="false"><circle cx="12" cy="12" r="8.5" fill="none" stroke="currentColor" stroke-width="2" stroke-dasharray="3 3"/></svg>"#;
const I_LOCK: &str = r#"<svg viewBox="0 0 24 24" width="14" height="14" aria-hidden="true" focusable="false"><rect x="5" y="10.5" width="14" height="9.5" rx="2" fill="none" stroke="currentColor" stroke-width="2"/><path d="M8.5 10.5V8a3.5 3.5 0 0 1 7 0v2.5" fill="none" stroke="currentColor" stroke-width="2"/></svg>"#;
const I_ATOM: &str = r#"<svg viewBox="0 0 24 24" width="14" height="14" aria-hidden="true" focusable="false"><ellipse cx="12" cy="12" rx="9.5" ry="3.8" fill="none" stroke="currentColor" stroke-width="1.8"/><ellipse cx="12" cy="12" rx="9.5" ry="3.8" transform="rotate(60 12 12)" fill="none" stroke="currentColor" stroke-width="1.8"/><ellipse cx="12" cy="12" rx="9.5" ry="3.8" transform="rotate(120 12 12)" fill="none" stroke="currentColor" stroke-width="1.8"/><circle cx="12" cy="12" r="1.6" fill="currentColor"/></svg>"#;

fn icon(svg: &'static str) -> Html {
    // XSS-SAFETY: only the fixed icon constants above are passed in.
    Html::from_already_escaped_const(svg)
}

pub fn layout(title: &str, nav: Nav, body: Html) -> Html {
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
                meta name="referrer" content="no-referrer";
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
                        nav aria-label="Main" {
                            ul.nav {
                                (item(Nav::Sites, "/", "Sites"))
                                (item(Nav::Cloudflare, "/cloudflare", "Cloudflare"))
                                (item(Nav::Rollback, "/rollback", "Rollback"))
                                (item(Nav::PostQuantum, "/pq", "Post-quantum"))
                            }
                        }
                    }
                }
                main #main .page { (body) }
                footer.foot {
                    span { "ttp " (VERSION) }
                    span.sep aria-hidden="true" { "·" }
                    span { "read-only dashboard, loopback only" }
                }
            }
        }
    }
}

fn badge(state: &str, svg: &'static str, text: &str) -> Html {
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

fn site_card(site: &Site, cert: &CertState) -> Html {
    let id = format!("site-{}", slug(&site.name));
    html! {
        article.card.disabled[!site.enabled] aria-labelledby=(id) {
            header.card-head {
                h3 #(id) { (site.name) }
                div.card-tags {
                    @if !site.enabled { span.badge.none.off { "disabled" } }
                    (exposure_pill(site))
                }
            }
            ul.hosts aria-label="Hostnames" {
                @for h in &site.hosts { li { code { (h) } } }
            }
            dl.facts {
                div { dt { "Upstream" } dd { code { (site.upstream) } } }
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
                (flag(site.force_https, "Force HTTPS"))
                (flag(site.hsts, "HSTS"))
                (flag(site.websockets, "WebSockets"))
                (flag(site.access, "Access login"))
            }
            @if !site.notes.is_empty() {
                details.notes {
                    summary { "Notes (" (site.notes.len()) ")" }
                    ul { @for n in &site.notes { li { (n) } } }
                }
            }
        }
    }
}

fn slug(s: &str) -> String {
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

pub fn dashboard(cfg: &Config, certs: &[CertState], s: &Summary) -> Html {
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
        div.page-head {
            h1 { "Sites" }
            p.lede { "What ttp serves, and how each site reaches the internet." }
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
                div.empty { p { "No sites configured yet." } p.muted { "Import your Nginx Proxy Manager hosts with " code { "ttp import-npm" } "." } }
            } @else {
                div.grid {
                    @for (site, cert) in cfg.sites.iter().zip(certs) { (site_card(site, cert)) }
                }
            }
        }
    };
    layout("Sites", Nav::Sites, body)
}

pub fn cloudflare(view: &CfView, cache_seconds: u64) -> Html {
    let body = html! {
        div.page-head {
            h1 { "Cloudflare" }
            p.lede { "Account, zones, tunnels and what " code { "ttp cloudflare apply" } " would change. Read-only; refreshed at most every " (cache_seconds) " seconds." }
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
            CfView::Ready(d) => (cloudflare_ready(d)),
        }
    };
    layout("Cloudflare", Nav::Cloudflare, body)
}

fn tunnel_badge(status: Option<&str>) -> Html {
    match status.unwrap_or("unknown") {
        "healthy" => badge("ok", I_CHECK, "healthy"),
        "degraded" => badge("warn", I_ALERT, "degraded"),
        "inactive" => badge("none", I_DASH, "inactive (no connector running)"),
        other => html! { span.badge.bad { (icon(I_CROSS)) span { (other) } } },
    }
}

fn cloudflare_ready(d: &CfData) -> Html {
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
                    Err(e) => { div.callout.bad { (icon(I_CROSS)) p.small { (e) } } }
                }
            }
        }
    }
}

pub fn rollback(entries: &[RollbackEntry], dir: &std::path::Path) -> Html {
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
                    }
                    Err(err) => {
                        h2 { (e.file) }
                        div.callout.bad { (icon(I_CROSS)) p.small { (err) } }
                    }
                }
            }
        }
    };
    layout("Rollback", Nav::Rollback, body)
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

pub fn post_quantum(cfg: &Config) -> Html {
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
    layout("Post-quantum", Nav::PostQuantum, body)
}

pub fn not_found() -> Html {
    layout("Not found", Nav::Sites, html! { div.empty { h1 { "Not found" } p { a href="/" { "Back to sites" } } } })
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
