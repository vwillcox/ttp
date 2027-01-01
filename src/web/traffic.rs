//! The Traffic pages: requests per site by hour, time of day and country.
//!
//! A site published through Cloudflare is shown with Cloudflare's counts
//! when they can be read, since they include connector sites and what the
//! edge answered itself. Otherwise, and for LAN sites, the counts are ttp's
//! own. The charts are SVG drawn here, so they work without JavaScript;
//! app.js adds tooltips, country names and the browser's timezone.

use std::sync::Arc;

use axum::extract::{Extension, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{Html as HtmlBody, IntoResponse, Response};
use maud::{Html, html};
use serde::Deserialize;
use time::{OffsetDateTime, UtcOffset};

use super::forms::urlencode;
use super::handlers::chrome;
use super::pages::{self, Chrome, I_ALERT, I_CLOUD, I_DASH, I_SERVER, Nav, badge, icon, layout};
use super::{AppState, Ctx, cookie, html as page};
use crate::cloudflare::TokenLoader;
use crate::config::{Config, Site};
use crate::hub::AccessEntry;
use crate::visits::{self, Cause, CfTraffic, ErrorRow, HOUR, LAN, MAX_HOURS, Row, Totals, UNKNOWN};

/// The browser's minutes east of UTC, set by app.js.
const TZ_COOKIE: &str = "ttp_tz";
const RECENT: usize = 50;

pub async fn fetch(cfg: &Config) -> CfTraffic {
    let result = match TokenLoader::keychain().client().await {
        Ok(client) => visits::fetch_cloudflare(&client, cfg).await,
        Err(e) => Err(e),
    };
    result.unwrap_or_else(|e| CfTraffic { errors: vec![format!("{e:#}")], ..Default::default() })
}

#[derive(Deserialize)]
pub struct Params {
    #[serde(default)]
    range: Option<String>,
    #[serde(default)]
    source: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Range {
    Day,
    Week,
}

impl Range {
    fn hours(self) -> usize {
        match self {
            Range::Day => 24,
            Range::Week => MAX_HOURS,
        }
    }
    fn key(self) -> &'static str {
        match self {
            Range::Day => "24h",
            Range::Week => "7d",
        }
    }
    fn label(self) -> &'static str {
        match self {
            Range::Day => "last 24 hours",
            Range::Week => "last 7 days",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Source {
    Cloudflare,
    Ttp,
}

/// Everything a page needs, for one period.
struct Data {
    cf: Arc<CfTraffic>,
    own: Vec<Row>,
    own_error: Option<String>,
    /// The hub's counts exist at all (not in the read-only `ttp ui`).
    has_own: bool,
    range: Range,
    start: u64,
    tz: UtcOffset,
}

impl Data {
    async fn load(s: &AppState, headers: &HeaderMap, p: &Params) -> Data {
        let range = if p.range.as_deref() == Some("7d") { Range::Week } else { Range::Day };
        let start = visits::period_start(visits::now_unix(), range.hours());
        let wants_cf = s.config().sites.iter().any(visits::on_cloudflare);
        let cf = if wants_cf { s.cloudflare_traffic().await } else { Arc::default() };
        let (own, own_error) = match s.backend.clone() {
            Some(b) => match tokio::task::spawn_blocking(move || b.visits(start)).await {
                Ok(Ok(rows)) => (rows, None),
                Ok(Err(e)) => (Vec::new(), Some(format!("{e:#}"))),
                Err(e) => (Vec::new(), Some(e.to_string())),
            },
            None => (Vec::new(), None),
        };
        Data { cf, own, own_error, has_own: s.backend.is_some(), range, start, tz: timezone(headers) }
    }

    /// Where this site's counts can come from, the better one first.
    fn sources(&self, site: &Site) -> Vec<Source> {
        let mut out = Vec::new();
        if visits::on_cloudflare(site) && self.cf.covered.contains(&site.name) {
            out.push(Source::Cloudflare);
        }
        if site.on_hub() && self.has_own {
            out.push(Source::Ttp);
        }
        out
    }

    fn totals(&self, site: &Site, source: Source) -> Totals {
        let rows = match source {
            Source::Cloudflare => &self.cf.rows,
            Source::Ttp => &self.own,
        };
        Totals::new(rows.iter().filter(|r| r.site == site.name), self.start, self.range.hours())
    }

    fn local(&self, unix: u64) -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(unix as i64).unwrap_or(OffsetDateTime::UNIX_EPOCH).to_offset(self.tz)
    }
}

/// The timezone app.js put in a cookie, or UTC. One offset is used for the
/// whole period, so hours before a clock change are an hour out.
fn timezone(headers: &HeaderMap) -> UtcOffset {
    cookie(headers, TZ_COOKIE)
        .and_then(|v| v.parse::<i32>().ok())
        .filter(|m| (-14 * 60..=14 * 60).contains(m))
        .and_then(|m| UtcOffset::from_whole_seconds(m * 60).ok())
        .unwrap_or(UtcOffset::UTC)
}

fn tz_label(tz: UtcOffset) -> String {
    let m = tz.whole_minutes();
    match m {
        0 => "UTC".into(),
        _ => format!("UTC{}{}:{:02}", if m < 0 { '−' } else { '+' }, m.abs() / 60, m.abs() % 60),
    }
}

// --------------------------------------------------------------- formatting

/// 1,284 · 12.9K · 4.2M
fn compact(n: u64) -> String {
    match n {
        0..10_000 => grouped(n),
        10_000..999_950 => format!("{:.1}K", n as f64 / 1e3),
        _ => format!("{:.1}M", n as f64 / 1e6),
    }
}

fn grouped(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

fn percent(n: u64, of: u64) -> String {
    match (n, of) {
        (0, _) | (_, 0) => "0%".into(),
        _ if n * 100 < of => "<1%".into(),
        _ => format!("{}%", (n * 100 + of / 2) / of),
    }
}

/// A country code, which app.js replaces with the name.
fn country(code: &str) -> Html {
    match code {
        LAN => html! { "Home network" },
        UNKNOWN => html! { "Unknown" },
        "T1" => html! { "Tor" },
        _ => html! { span data-country=(code) { (code) } },
    }
}

fn weekday(t: OffsetDateTime) -> &'static str {
    ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"][t.weekday().number_days_from_monday() as usize]
}

// ------------------------------------------------------------------- charts

/// One column: its tooltip, its value and, for some, a label under the axis.
struct Column {
    tip: String,
    axis: Option<String>,
    value: u64,
}

/// The first of 2, 4, 6, 8, 10, 20, 40... that is at least `n`: a round top
/// for the axis, with a round half.
fn round_up(n: u64) -> u64 {
    let mut step = 1;
    loop {
        for m in [1, 2, 4, 6, 8] {
            if step * m >= n {
                return step * m;
            }
        }
        step *= 10;
    }
}

/// A column with a rounded top and a square foot.
fn column_path(x: f64, w: f64, top: f64, bottom: f64) -> String {
    let r = (w / 2.0).min(3.0).min(bottom - top);
    format!(
        "M{x:.1} {bottom:.1}V{:.1}Q{x:.1} {top:.1} {:.1} {top:.1}H{:.1}Q{:.1} {top:.1} {:.1} {:.1}V{bottom:.1}Z",
        top + r,
        x + r,
        x + w - r,
        x + w,
        x + w,
        top + r
    )
}

fn columns(label: &str, cols: &[Column]) -> Html {
    const W: f64 = 1150.0;
    const LEFT: f64 = 46.0;
    const TOP: f64 = 10.0;
    const BOTTOM: f64 = 170.0;
    let max = round_up(cols.iter().map(|c| c.value).max().unwrap_or(0).max(2));
    let slot = (W - LEFT) / cols.len().max(1) as f64;
    let gap = if slot > 8.0 { 2.0 } else { 1.0 };
    let bar = (slot - gap).min(24.0);
    let y = |v: u64| BOTTOM - (BOTTOM - TOP) * v as f64 / max as f64;
    html! {
        svg.chart viewBox="0 0 1150 194" role="img" aria-label=(label) {
            @for v in [0, max / 2, max] {
                line.grid-line x1=(LEFT) x2=(W) y1=(y(v)) y2=(y(v)) {}
                text.tick x=(LEFT - 8.0) y=(y(v) + 4.0) text-anchor="end" { (compact(v)) }
            }
            @for (i, c) in cols.iter().enumerate() {
                @let x = LEFT + slot * i as f64;
                g.col data-tip=(c.tip) {
                    rect.hit x=(format!("{x:.1}")) y=(TOP) width=(format!("{slot:.1}")) height=(BOTTOM - TOP) {}
                    @if c.value > 0 {
                        // At least a sliver, so one request can be seen.
                        path.bar d=(column_path(x + (slot - bar) / 2.0, bar, y(c.value).min(BOTTOM - 1.5), BOTTOM)) {}
                    }
                }
                @if let Some(a) = &c.axis { text.tick x=(format!("{:.1}", x + slot / 2.0)) y="188" text-anchor="middle" { (a) } }
            }
        }
    }
}

/// Small columns without axes, for a site's card.
fn sparkline(hours: &[u64], label: &str) -> Html {
    // At most 56 columns: a week in 3-hour steps.
    let step = hours.len().div_ceil(56);
    let sums: Vec<u64> = hours.chunks(step).map(|c| c.iter().sum()).collect();
    let max = sums.iter().copied().max().unwrap_or(0).max(1) as f64;
    let slot = 280.0 / sums.len().max(1) as f64;
    html! {
        svg.spark viewBox="0 0 280 44" role="img" aria-label=(label) {
            line.grid-line x1="0" x2="280" y1="43.5" y2="43.5" {}
            @for (i, v) in sums.iter().enumerate() {
                @if *v > 0 {
                    path.bar d=(column_path(slot * i as f64 + 0.5, slot - 1.0, 43.0 - (40.0 * *v as f64 / max).max(1.5), 43.0)) {}
                }
            }
        }
    }
}

/// A horizontal bar beside a number in a table.
fn share_bar(n: u64, max: u64) -> Html {
    let w = (100.0 * n as f64 / max.max(1) as f64).max(1.0);
    html! {
        svg.share viewBox="0 0 100 8" preserveAspectRatio="none" aria-hidden="true" { rect.bar width=(format!("{w:.1}")) height="8" {} }
    }
}

// -------------------------------------------------------------------- pages

fn source_badge(source: Option<Source>) -> Html {
    match source {
        Some(Source::Cloudflare) => badge("edge", I_CLOUD, "Cloudflare"),
        Some(Source::Ttp) => badge("none", I_SERVER, "ttp's log"),
        None => badge("none", I_DASH, "no data"),
    }
}

fn range_links(base: &str, current: Range, source: Option<Source>) -> Html {
    let extra = if source == Some(Source::Ttp) { "&source=ttp" } else { "" };
    html! {
        nav.segmented aria-label="Period" {
            @for r in [Range::Day, Range::Week] {
                a href=(format!("{base}?range={}{extra}", r.key())) aria-current=[(r == current).then_some("true")] {
                    (if r == Range::Day { "24 hours" } else { "7 days" })
                }
            }
        }
    }
}

/// What couldn't be read, and how to fix it.
fn problems(d: &Data) -> Html {
    html! {
        @if d.cf.needs_permission {
            div.callout.warn role="status" {
                (icon(I_ALERT))
                div {
                    p.callout-title { "The Cloudflare API token can't read analytics yet" }
                    p.small { "In Cloudflare, open My Profile → API Tokens, edit the hub's token, and add the permission " strong { "Zone · Analytics · Read" } " for the same zones. The token's value stays the same, so nothing changes here; reload this page afterwards." }
                    p.small.muted { "Until then, sites on the hub show ttp's own counts, and sites on connectors show nothing." }
                }
            }
        } @else if !d.cf.errors.is_empty() {
            div.callout.warn role="status" {
                (icon(I_ALERT))
                div {
                    p.callout-title { "Some of Cloudflare's counts are missing" }
                    ul.small { @for e in &d.cf.errors { li { (e) } } }
                }
            }
        }
        @if let Some(e) = &d.own_error {
            div.callout.bad role="alert" {
                (icon(I_ALERT))
                div { p.callout-title { "Couldn't read ttp's own counts" } p.small { (e) } }
            }
        }
    }
}

pub async fn overview(
    State(s): State<AppState>,
    Extension(ctx): Extension<Ctx>,
    headers: HeaderMap,
    Query(p): Query<Params>,
) -> Response {
    let d = Data::load(&s, &headers, &p).await;
    page(overview_page(&chrome(&s, &ctx), &s.config(), &d))
}

fn overview_page(c: &Chrome, cfg: &Config, d: &Data) -> Html {
    let mut sites: Vec<(&Site, Option<Source>, Totals)> = cfg
        .sites
        .iter()
        .filter(|s| s.enabled)
        .map(|s| {
            let source = d.sources(s).first().copied();
            let totals = source.map_or_else(|| Totals::new([], d.start, d.range.hours()), |x| d.totals(s, x));
            (s, source, totals)
        })
        .collect();
    sites.sort_by(|a, b| b.2.total.cmp(&a.2.total).then_with(|| a.0.name.cmp(&b.0.name)));
    let total: u64 = sites.iter().map(|x| x.2.total).sum();
    let errors: u64 = sites.iter().map(|x| x.2.classes[5]).sum();
    let mut countries: Vec<(&str, u64)> = Vec::new();
    for (code, n) in sites.iter().flat_map(|x| &x.2.countries) {
        match countries.iter_mut().find(|x| x.0 == code) {
            Some(x) => x.1 += n,
            None => countries.push((code, *n)),
        }
    }
    countries.sort_by_key(|x| std::cmp::Reverse(x.1));
    let body = html! {
        div.page-head.with-action data-tz=(d.tz.whole_minutes()) {
            div {
                h1 { "Traffic" }
                p.lede { "Requests to each site in the " (d.range.label()) ", with the busiest first." }
            }
            (range_links("/traffic", d.range, None))
        }
        (problems(d))
        section.stats aria-label="Summary" {
            div.stat { div.stat-label { "Requests" } div.stat-value { (compact(total)) } div.stat-sub { "to " (sites.iter().filter(|x| x.2.total > 0).count()) " of " (sites.len()) " sites" } }
            div.stat {
                div.stat-label { "Busiest site" }
                @if let Some((site, _, t)) = sites.first().filter(|x| x.2.total > 0) {
                    div.stat-value { (site.name) }
                    div.stat-sub { (grouped(t.total)) " requests · " (percent(t.total, total)) }
                } @else { div.stat-value data-state="none" { "–" } }
            }
            div.stat {
                div.stat-label { "Top country" }
                @if let Some((code, n)) = countries.first() {
                    div.stat-value { (country(code)) }
                    div.stat-sub { (percent(*n, total)) " of requests · " (countries.len()) " in all" }
                } @else { div.stat-value data-state="none" { "–" } }
            }
            div.stat {
                div.stat-label { "Server errors" }
                div.stat-value { (compact(errors)) }
                div.stat-sub { (percent(errors, total)) " of requests answered 5xx" }
            }
        }
        div.grid {
            @for (site, source, t) in &sites { (site_card(site, *source, t, d)) }
        }
        (about())
    };
    layout(c, "Traffic", Nav::Traffic, body)
}

fn site_card(site: &Site, source: Option<Source>, t: &Totals, d: &Data) -> Html {
    let href = format!("/sites/{}/traffic?range={}", urlencode(&site.name), d.range.key());
    html! {
        article.card.traffic-card {
            header.card-head {
                h3 { a href=(href) { (site.name) } }
                (source_badge(source))
            }
            @if source.is_some() {
                p.figure { strong { (compact(t.total)) } " " span.muted.small { "requests" } }
                (sparkline(&t.hours, &format!("Requests to {} over the {}", site.name, d.range.label())))
                @if t.total > 0 {
                    p.small {
                        @for (i, (code, n)) in t.countries.iter().take(3).enumerate() {
                            @if i > 0 { " · " }
                            (country(code)) " " span.muted { (percent(*n, t.total)) }
                        }
                    }
                }
                @if t.classes[5] > 0 { p.small { a href=(format!("{href}#errors")) title="Show what they were" { (badge("bad", I_ALERT, &format!("{} server errors", grouped(t.classes[5])))) } } }
            } @else if site.on_hub() {
                p.muted.small { "No counts here: ttp's own log is shown only by the UI inside " code { "ttp serve" } "." }
            } @else {
                p.muted.small { "This site is on connector " (site.connector) ", so only Cloudflare sees its visitors, and its counts couldn't be read." }
            }
        }
    }
}

fn about() -> Html {
    html! {
        p.muted.small { "Cloudflare counts every request that reaches its edge, including ones it answers itself, and estimates busy sites from a sample. ttp counts what its own proxy answers. Both include bots. Countries are estimated from the visitor's address by Cloudflare." }
    }
}

pub async fn site_page(
    State(s): State<AppState>,
    Extension(ctx): Extension<Ctx>,
    Path(name): Path<String>,
    headers: HeaderMap,
    Query(p): Query<Params>,
) -> Response {
    let c = chrome(&s, &ctx);
    let cfg = s.config();
    let Some(site) = cfg.sites.iter().find(|x| x.name == name) else {
        let text = format!("There is no site named {name:?}.");
        return (StatusCode::NOT_FOUND, HtmlBody(pages::message(&c, "No such site", &text).into_string()))
            .into_response();
    };
    let d = Data::load(&s, &headers, &p).await;
    let recent = match &s.backend {
        Some(b) if site.on_hub() => b.recent_requests(&name, RECENT),
        _ => Vec::new(),
    };
    let own_errors = match s.backend.clone() {
        Some(b) if site.on_hub() => {
            let start = d.start;
            tokio::task::spawn_blocking(move || b.server_errors(&name, start).unwrap_or_default())
                .await
                .unwrap_or_default()
        }
        _ => Vec::new(),
    };
    page(detail_page(&c, site, &d, p.source.as_deref() == Some("ttp"), &recent, &own_errors))
}

fn detail_page(
    c: &Chrome,
    site: &Site,
    d: &Data,
    want_own: bool,
    recent: &[AccessEntry],
    own_errors: &[ErrorRow],
) -> Html {
    let sources = d.sources(site);
    let source = sources.iter().copied().find(|x| want_own && *x == Source::Ttp).or(sources.first().copied());
    let base = format!("/sites/{}/traffic", urlencode(&site.name));
    let body = html! {
        div.page-head.with-action data-tz=(d.tz.whole_minutes()) {
            div {
                h1 { "Traffic: " (site.name) }
                p.lede { (site.hosts.join(", ")) " · " a href="/traffic" { "All sites" } }
            }
            (range_links(&base, d.range, source))
        }
        (problems(d))
        @if let Some(source) = source {
            (detail(site, d, source, &sources, &base))
            (server_errors(site, d, source, own_errors))
        } @else {
            div.empty { p { "No counts for this site yet." } }
        }
        @if site.on_hub() && d.has_own { (recent_requests(recent, d)) }
        (about())
    };
    layout(c, &format!("Traffic: {}", site.name), Nav::Traffic, body)
}

fn detail(site: &Site, d: &Data, source: Source, sources: &[Source], base: &str) -> Html {
    let t = d.totals(site, source);
    let local: Vec<OffsetDateTime> = (0..t.hours.len() as u64).map(|i| d.local(t.start + i * HOUR)).collect();
    let when =
        |x: &OffsetDateTime| format!("{} {} {}, {:02}:{:02}", weekday(*x), x.day(), x.month(), x.hour(), x.minute());
    let timeline: Vec<Column> = t
        .hours
        .iter()
        .zip(&local)
        .map(|(&value, at)| Column {
            tip: format!("{}: {} requests", when(at), grouped(value)),
            axis: match d.range {
                Range::Day => at.hour().is_multiple_of(3).then(|| format!("{:02}", at.hour())),
                Range::Week => (at.hour() == 12).then(|| format!("{} {}", weekday(*at), at.day())),
            },
            value,
        })
        .collect();
    let of_day = t.by_hour_of_day(d.tz.whole_seconds().into());
    let day: Vec<Column> = of_day
        .iter()
        .enumerate()
        .map(|(h, &value)| Column {
            tip: format!("{h:02}:00 to {:02}:00: {} requests", (h + 1) % 24, grouped(value)),
            axis: h.is_multiple_of(3).then(|| format!("{h:02}")),
            value,
        })
        .collect();
    let peak = of_day.iter().enumerate().max_by_key(|(h, n)| (**n, std::cmp::Reverse(*h))).filter(|(_, n)| **n > 0);
    let top = t.countries.first().map_or(0, |x| x.1);
    let classes = [
        (2, "Succeeded", "2xx"),
        (3, "Redirected or unchanged", "3xx"),
        (4, "Refused or not found", "4xx"),
        (5, "Server errors", "5xx"),
    ];
    let most = t.classes.iter().copied().max().unwrap_or(0);
    html! {
        section.stats aria-label="Summary" {
            div.stat { div.stat-label { "Requests" } div.stat-value { (compact(t.total)) } div.stat-sub { (d.range.label()) } }
            div.stat {
                div.stat-label { "Busiest time of day" }
                @if let Some((h, n)) = peak {
                    div.stat-value { (format!("{h:02}:00–{:02}:00", (h + 1) % 24)) }
                    div.stat-sub { (percent(*n, t.total)) " of requests · " (tz_label(d.tz)) }
                } @else { div.stat-value data-state="none" { "–" } }
            }
            div.stat {
                div.stat-label { "Countries" }
                div.stat-value { (t.countries.len()) }
                div.stat-sub { @if let Some((code, n)) = t.countries.first() { (country(code)) " " (percent(*n, t.total)) } }
            }
            div.stat {
                div.stat-label { "Counted by" }
                div.stat-value { (match source { Source::Cloudflare => "Cloudflare", Source::Ttp => "ttp" }) }
                div.stat-sub {
                    @if sources.len() > 1 {
                        @let (other, label, extra) = match source {
                            Source::Cloudflare => (Source::Ttp, "reached ttp", "&source=ttp"),
                            Source::Ttp => (Source::Cloudflare, "at Cloudflare", ""),
                        };
                        a href=(format!("{base}?range={}{extra}", d.range.key())) { (grouped(d.totals(site, other).total)) " " (label) }
                    } @else if source == Source::Ttp { "what its proxy answered" } @else { "at its edge" }
                }
            }
        }
        section.panel aria-labelledby="time-h" {
            div.panel-head { h2 #time-h { "Requests per hour" } span.muted.small { "Times in " (tz_label(d.tz)) } }
            (columns(&format!("Requests per hour, {}", d.range.label()), &timeline))
            details.notes {
                summary { "Show as a table" }
                table.numbers {
                    thead { tr { th scope="col" { "Hour" } th.num scope="col" { "Requests" } } }
                    tbody { @for (n, at) in t.hours.iter().zip(&local).rev() { tr { td { (when(at)) } td.num { (grouped(*n)) } } } }
                }
            }
        }
        // Over one day the chart above already is the time of day.
        @if d.range == Range::Week {
            section.panel aria-labelledby="day-h" {
                div.panel-head { h2 #day-h { "Time of day" } span.muted.small { "7 days added together, " (tz_label(d.tz)) } }
                (columns("Requests by hour of the day", &day))
            }
        }
        div.panels {
            section.panel aria-labelledby="country-h" {
                h2 #country-h { "Countries" }
                @if t.countries.is_empty() { p.muted { "No requests in this period." } } @else {
                    table.numbers {
                        thead { tr { th scope="col" { "Country" } th.bar-cell scope="col" { span.visually-hidden { "Share" } } th.num scope="col" { "Requests" } th.num scope="col" { "Share" } } }
                        tbody {
                            @for (code, n) in t.countries.iter().take(15) {
                                tr { td { (country(code)) } td.bar-cell { (share_bar(*n, top)) } td.num { (grouped(*n)) } td.num { (percent(*n, t.total)) } }
                            }
                        }
                    }
                    @if t.countries.len() > 15 {
                        p.muted.small { "And " (t.countries.len() - 15) " more, with " (grouped(t.countries[15..].iter().map(|x| x.1).sum())) " requests." }
                    }
                }
            }
            section.panel aria-labelledby="answers-h" {
                h2 #answers-h { "Answers" }
                table.numbers {
                    thead { tr { th scope="col" { "Result" } th.bar-cell scope="col" { span.visually-hidden { "Share" } } th.num scope="col" { "Requests" } th.num scope="col" { "Share" } } }
                    tbody {
                        @for (i, label, code) in classes {
                            tr { td { (label) " " span.muted.small { (code) } } td.bar-cell { @if t.classes[i] > 0 { (share_bar(t.classes[i], most)) } } td.num { (grouped(t.classes[i])) } td.num { (percent(t.classes[i], t.total)) } }
                        }
                        @let other = t.classes[0] + t.classes[1];
                        @if other > 0 { tr { td { "Other" } td.bar-cell { (share_bar(other, most)) } td.num { (grouped(other)) } td.num { (percent(other, t.total)) } } }
                    }
                }
            }
        }
    }
}

/// Server errors that look the same, added together.
struct ErrorGroup<'a> {
    status: u16,
    method: &'a str,
    path: &'a str,
    cause: &'a Cause,
    count: u64,
    first: u64,
    last: u64,
}

/// Cloudflare's errors say less about the cause than ttp's own record of the
/// same request, so take the cause from that when there is one.
fn group_errors<'a>(list: &[&'a ErrorRow], own: &'a [ErrorRow]) -> Vec<ErrorGroup<'a>> {
    let mut out: Vec<ErrorGroup> = Vec::new();
    for e in list {
        let same = |o: &&ErrorRow| o.status == e.status && o.path == e.path && o.time.abs_diff(e.time) <= 5;
        let cause =
            if e.cause == Cause::Origin { own.iter().find(same).map_or(&e.cause, |o| &o.cause) } else { &e.cause };
        let key = (e.status, e.method.as_str(), e.path.as_str(), cause);
        match out.iter_mut().find(|g| (g.status, g.method, g.path, g.cause) == key) {
            Some(g) => {
                g.count += e.count;
                g.first = g.first.min(e.time);
                g.last = g.last.max(e.time);
            }
            None => out.push(ErrorGroup {
                status: e.status,
                method: &e.method,
                path: &e.path,
                cause,
                count: e.count,
                first: e.time,
                last: e.time,
            }),
        }
    }
    out.sort_by_key(|g| std::cmp::Reverse(g.last));
    out
}

fn status_meaning(status: u16) -> &'static str {
    match status {
        500 => "internal error",
        501 => "not supported",
        502 => "bad gateway",
        503 => "unavailable",
        504 => "took too long",
        520 => "unexpected answer",
        521 => "refused the connection",
        522 | 524 => "timed out",
        523 => "unreachable",
        525 => "TLS handshake failed",
        526 => "invalid certificate",
        530 => "tunnel down",
        _ => "server error",
    }
}

fn cause_text(cause: &Cause) -> Html {
    match cause {
        Cause::App => html! { "The app answered with this error itself. Its own log says why." },
        Cause::NoAnswer(why) => html! { "ttp couldn't get an answer from the app: " span.muted { (why) } },
        Cause::Origin => html! { "Came back through the tunnel, from the app or from ttp." },
        Cause::Edge => html! { "Cloudflare answered: nothing came back through the tunnel." },
    }
}

const ERROR_GROUPS: usize = 50;

fn server_errors(site: &Site, d: &Data, source: Source, own: &[ErrorRow]) -> Html {
    let list: Vec<&ErrorRow> = match source {
        Source::Cloudflare => d.cf.server_errors.iter().filter(|e| e.site == site.name && e.time >= d.start).collect(),
        Source::Ttp => own.iter().collect(),
    };
    let groups = group_errors(&list, own);
    let total: u64 = groups.iter().map(|g| g.count).sum();
    let counted = d.totals(site, source).classes[5];
    let when = |t: u64| {
        let t = d.local(t);
        format!("{} {} {}, {:02}:{:02}", weekday(t), t.day(), t.month(), t.hour(), t.minute())
    };
    html! {
        section.panel #errors aria-labelledby="errors-h" {
            div.panel-head { h2 #errors-h { "Server errors" } span.muted.small { "Times in " (tz_label(d.tz)) } }
            @if groups.is_empty() {
                p.muted { @if counted == 0 { "None in this period." } @else { (grouped(counted)) " counted, but their details weren't recorded." } }
            } @else {
                table.numbers {
                    thead { tr { th scope="col" { "Request" } th scope="col" { "Answer" } th scope="col" { "What happened" } th.num scope="col" { "Times" } th scope="col" { "When" } } }
                    tbody {
                        @for g in groups.iter().take(ERROR_GROUPS) {
                            tr {
                                td { (g.method) " " code.wrap { (g.path) } }
                                td { (g.status) " " span.muted.small { (status_meaning(g.status)) } }
                                td.small { (cause_text(g.cause)) }
                                td.num { (grouped(g.count)) }
                                td.small { (when(g.last)) @if g.first != g.last { br; span.muted { "first " (when(g.first)) } } }
                            }
                        }
                    }
                }
                @if groups.len() > ERROR_GROUPS { p.muted.small { "And " (groups.len() - ERROR_GROUPS) " other kinds, last seen earlier." } }
                @if total < counted { p.muted.small { "Details are known for " (grouped(total)) " of " (grouped(counted)) " errors." } }
            }
        }
    }
}

/// The latest requests through the hub. Query strings are left out: they can
/// carry tokens.
fn recent_requests(recent: &[AccessEntry], d: &Data) -> Html {
    html! {
        section.panel aria-labelledby="recent-h" {
            div.panel-head { h2 #recent-h { "Latest requests through ttp" } span.muted.small { "Kept in memory since ttp started; times in " (tz_label(d.tz)) } }
            @if recent.is_empty() { p.muted { "None since ttp started." } } @else {
                table.numbers {
                    thead { tr { th scope="col" { "Time" } th scope="col" { "Request" } th scope="col" { "Status" } th scope="col" { "Country" } th scope="col" { "Address" } } }
                    tbody {
                        @for e in recent {
                            @let at = OffsetDateTime::from(e.time).to_offset(d.tz);
                            tr {
                                td.small { (format!("{} {:02}:{:02}:{:02}", weekday(at), at.hour(), at.minute(), at.second())) }
                                td { (e.method) " " code.wrap { (e.path.split('?').next().unwrap_or("/")) } }
                                td { (e.status) }
                                td.small { (country(&e.country)) }
                                td.small { (e.client_ip) }
                            }
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_read_well() {
        assert_eq!([0, 999, 1284, 12_940, 4_200_000].map(compact), ["0", "999", "1,284", "12.9K", "4.2M"]);
        assert_eq!(grouped(1_234_567), "1,234,567");
        assert_eq!((percent(0, 0), percent(1, 1000), percent(1, 3)), ("0%".into(), "<1%".into(), "33%".into()));
        assert_eq!([2, 3, 7, 11, 501, 801].map(round_up), [2, 4, 8, 20, 600, 1000]);
    }

    #[test]
    fn the_timezone_cookie_is_checked() {
        let tz = |v: &str| {
            let mut h = HeaderMap::new();
            h.insert("cookie", format!("{TZ_COOKIE}={v}").parse().unwrap());
            tz_label(timezone(&h))
        };
        assert_eq!(tz("60"), "UTC+1:00");
        assert_eq!(tz("-210"), "UTC−3:30");
        assert_eq!(tz("99999"), "UTC");
        assert_eq!(tz("x"), "UTC");
        assert_eq!(timezone(&HeaderMap::new()), UtcOffset::UTC);
    }
}
