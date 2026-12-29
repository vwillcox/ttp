//! A redirect site's rules in the web UI: the forms that change them, the
//! changes themselves, the fingerprint that refuses a change made from a
//! stale page, and the URL tester.

use http::StatusCode;
use maud::{Html, html};

use super::forms::{Conflict, field, urlencode};
use super::store;
use crate::config::{Config, Redirect, RedirectRule};
use crate::redirect::{Match, Redirector, STATUSES};

/// Why a change from a stale page is refused (409).
pub const STALE: &str = "The rules changed since you opened this page (in another tab, by someone else, or in the config file), so nothing was saved. Rule numbers may have moved: open the page again and check before trying again.";

/// A short hash of a site's redirect section. Every form that changes the
/// rules carries the one its page was drawn from, and the change is refused
/// if the section is different by the time it's applied: rule numbers shift
/// when a rule is added, moved or deleted.
pub fn fingerprint(r: &Redirect) -> String {
    let text = serde_json::to_string(r).unwrap_or_default();
    store::sha256_hex(text.as_bytes())[..16].to_owned()
}

/// A rule's fields as posted, kept as text so a failed form can be shown
/// again.
#[derive(Debug, Clone, Default)]
pub struct RuleForm {
    pub path: String,
    pub query: String,
    pub to: String,
    /// Blank: the site's status.
    pub status: String,
    pub note: String,
    /// Adding: the rule to insert it before, counted from 1; blank for the
    /// end.
    pub before: String,
}

impl RuleForm {
    pub fn from_rule(r: &RedirectRule) -> RuleForm {
        RuleForm {
            path: r.path.clone(),
            query: r.query.clone().unwrap_or_default(),
            to: r.to.clone(),
            status: r.status.map(|s| s.to_string()).unwrap_or_default(),
            note: r.note.clone().unwrap_or_default(),
            before: String::new(),
        }
    }

    pub fn parse(p: &[(String, String)]) -> RuleForm {
        let t = |k: &str| field(p, k).trim().to_owned();
        RuleForm {
            path: t("path"),
            query: t("query"),
            to: t("to"),
            status: t("status"),
            note: t("note"),
            before: t("before"),
        }
    }

    pub fn to_rule(&self) -> Result<RedirectRule, String> {
        if self.path.is_empty() {
            return Err("a rule needs a path pattern (^/ matches every path)".into());
        }
        if self.to.is_empty() {
            return Err("a rule needs a target URL".into());
        }
        let status = match self.status.as_str() {
            "" => None,
            s => Some(parse_status(s)?),
        };
        Ok(RedirectRule {
            path: self.path.clone(),
            query: Some(self.query.clone()).filter(|q| !q.is_empty()),
            to: self.to.clone(),
            status,
            note: Some(self.note.clone()).filter(|n| !n.is_empty()),
        })
    }

    /// Where to add the rule: before this rule (counted from 1), or at the
    /// end.
    pub fn before(&self) -> Result<Option<usize>, String> {
        match self.before.as_str() {
            "" => Ok(None),
            b => b.parse().map(Some).map_err(|_| format!("the position {b:?} isn't a rule number")),
        }
    }

    /// The change this form asks for: `editing` rule n, or adding one.
    pub fn change(&self, editing: Option<usize>) -> Result<Change, String> {
        let rule = self.to_rule()?;
        Ok(match editing {
            Some(n) => Change::Update { n, rule },
            None => Change::Add { rule, before: self.before()? },
        })
    }
}

/// The site-wide settings as posted.
#[derive(Debug, Clone, Default)]
pub struct SettingsForm {
    /// Blank: no default, so unmatched requests get 404.
    pub default: String,
    pub status: String,
}

impl SettingsForm {
    pub fn from_redirect(r: &Redirect) -> SettingsForm {
        SettingsForm { default: r.default.clone().unwrap_or_default(), status: r.status.to_string() }
    }

    pub fn parse(p: &[(String, String)]) -> SettingsForm {
        SettingsForm { default: field(p, "default").trim().to_owned(), status: field(p, "status").trim().to_owned() }
    }

    pub fn change(&self) -> Result<Change, String> {
        Ok(Change::Settings {
            default: Some(self.default.clone()).filter(|d| !d.is_empty()),
            status: parse_status(&self.status)?,
        })
    }
}

fn parse_status(s: &str) -> Result<u16, String> {
    s.parse().map_err(|_| format!("the status {s:?} isn't a number: use 301, 302, 303, 307 or 308"))
}

/// One change to a redirect site's rules. Rules are counted from 1.
#[derive(Debug, Clone)]
pub enum Change {
    Add { rule: RedirectRule, before: Option<usize> },
    Update { n: usize, rule: RedirectRule },
    Move { n: usize, up: bool },
    Delete { n: usize },
    Settings { default: Option<String>, status: u16 },
}

impl Change {
    /// The audit log's name for it.
    pub fn action(&self) -> &'static str {
        match self {
            Change::Add { .. } => "redirect.add",
            Change::Update { .. } => "redirect.update",
            Change::Move { up: true, .. } => "redirect.move-up",
            Change::Move { up: false, .. } => "redirect.move-down",
            Change::Delete { .. } => "redirect.delete",
            Change::Settings { .. } => "redirect.settings",
        }
    }

    /// The existing rule it acts on.
    pub fn rule(&self) -> Option<usize> {
        match self {
            Change::Update { n, .. } | Change::Move { n, .. } | Change::Delete { n } => Some(*n),
            Change::Add { .. } | Change::Settings { .. } => None,
        }
    }

    /// What the audit log names: the site, and the rule if there is one.
    pub fn target(&self, site: &str) -> String {
        match self {
            Change::Add { before: Some(b), .. } => format!("{site} before rule {b}"),
            Change::Add { before: None, .. } => format!("{site} at the end"),
            _ => match self.rule() {
                Some(n) => format!("{site} rule {n}"),
                None => site.to_owned(),
            },
        }
    }

    /// Apply it to `r`. Returns the number of the rule to show afterwards.
    fn apply(self, r: &mut Redirect) -> anyhow::Result<Option<usize>> {
        let len = r.rules.len();
        let check = |n: usize| {
            if n == 0 || n > len {
                anyhow::bail!("there is no rule {n}");
            }
            Ok(n - 1)
        };
        Ok(match self {
            Change::Add { rule, before: None } => {
                r.rules.push(rule);
                Some(len + 1)
            }
            Change::Add { rule, before: Some(b) } => {
                let i = check(b).map_err(|_| anyhow::anyhow!("there is no rule {b} to add it before"))?;
                r.rules.insert(i, rule);
                Some(b)
            }
            Change::Update { n, rule } => {
                r.rules[check(n)?] = rule;
                Some(n)
            }
            Change::Move { n, up: true } => {
                let i = check(n)?;
                if i == 0 {
                    anyhow::bail!("rule 1 is already first");
                }
                r.rules.swap(i, i - 1);
                Some(n - 1)
            }
            Change::Move { n, up: false } => {
                let i = check(n)?;
                if n == len {
                    anyhow::bail!("rule {n} is already last");
                }
                r.rules.swap(i, i + 1);
                Some(n + 1)
            }
            Change::Delete { n } => {
                r.rules.remove(check(n)?);
                None
            }
            Change::Settings { default, status } => {
                r.default = default;
                r.status = status;
                None
            }
        })
    }
}

/// Apply `change` to site `site`'s rules in `cfg`, if they are still the
/// ones fingerprinted `fp`; a [`Conflict`] otherwise. Returns the number of
/// the rule to show afterwards. Used for the pre-check and, again, on the
/// config the hub applies the edit to.
pub fn edit(cfg: &mut Config, site: &str, fp: &str, change: Change) -> anyhow::Result<Option<usize>> {
    let s = cfg
        .sites
        .iter_mut()
        .find(|x| x.name == site)
        .ok_or_else(|| Conflict(format!("site {site:?} no longer exists, so nothing was saved")))?;
    let r = s.redirect.as_mut().ok_or_else(|| {
        Conflict(format!("{site:?} is no longer a redirect site (the config file was changed), so nothing was saved"))
    })?;
    if fingerprint(r) != fp {
        return Err(Conflict(STALE.into()).into());
    }
    change.apply(r)
}

/// What the tester found for one URL.
#[derive(Debug)]
pub struct Tested {
    /// As typed.
    pub input: String,
    /// The path and query matched, percent-encoded as a browser sends them.
    pub path: String,
    pub query: Option<String>,
    /// The URL's host, when it isn't one of the site's.
    pub other_host: Option<String>,
    /// Where it goes; `Ok(None)` is a 404.
    pub result: Result<Option<Match>, String>,
}

/// Run a full URL, or a path with an optional query, through the rules the
/// way the proxy does.
pub fn test(r: &Redirect, hosts: &[String], input: &str) -> Tested {
    let (host, path, query) = split_url(input);
    let other_host = host.filter(|h| !hosts.iter().any(|p| host_matches(p, h)));
    let result = Redirector::new(r).map(|x| x.find(&path, query.as_deref())).map_err(|e| format!("{e:#}"));
    Tested { input: input.to_owned(), path, query, other_host, result }
}

/// `https://Host:8443/a b?x=1#top` → (`host`, `/a%20b`, `x=1`).
fn split_url(input: &str) -> (Option<String>, String, Option<String>) {
    let s = input.trim();
    let s = s.split('#').next().unwrap_or("");
    let lower = s.to_ascii_lowercase();
    let scheme = ["https://", "http://"].into_iter().find(|p| lower.starts_with(p));
    let (host, rest) = match scheme {
        Some(p) => {
            let rest = &s[p.len()..];
            let end = rest.find(['/', '?']).unwrap_or(rest.len());
            let authority = &rest[..end];
            let host = authority.rsplit('@').next().unwrap_or("");
            let host = match host.rsplit_once(':') {
                Some((h, port)) if port.bytes().all(|b| b.is_ascii_digit()) => h,
                _ => host,
            };
            (Some(crate::config::normalize_host(host)), &rest[end..])
        }
        None => (None, s),
    };
    let (path, query) = match rest.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (rest, None),
    };
    let path = if path.starts_with('/') { path.to_owned() } else { format!("/{path}") };
    (host, encode(&path, PATH_ENCODED), query.map(|q| encode(q, QUERY_ENCODED)))
}

/// The printable characters a browser percent-encodes in a path, and in a
/// query (the WHATWG URL standard's path and special-query sets).
const PATH_ENCODED: &[u8] = b"\"<>`{}";
const QUERY_ENCODED: &[u8] = b"\"<>'";

/// Percent-encode what a browser wouldn't send as it is: spaces, controls,
/// non-ASCII bytes and `extra`.
fn encode(s: &str, extra: &[u8]) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if (0x21..=0x7e).contains(&b) && !extra.contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// A site's host pattern against a request host: exact, or `*.parent` for
/// one more label.
fn host_matches(pattern: &str, host: &str) -> bool {
    match pattern.strip_prefix("*.") {
        Some(parent) => host
            .strip_suffix(parent)
            .and_then(|l| l.strip_suffix('.'))
            .is_some_and(|label| !label.is_empty() && !label.contains('.')),
        None => pattern == host,
    }
}

pub fn status_label(code: u16) -> String {
    let reason = StatusCode::from_u16(code).ok().and_then(|s| s.canonical_reason()).unwrap_or("");
    format!("{code} {reason}").trim_end().to_owned()
}

/// What every rules form needs to know about the page it's on.
pub struct FormCtx<'a> {
    pub site: &'a str,
    pub fp: &'a str,
    pub csrf: &'a str,
    /// The site's status, for rules without their own.
    pub status: u16,
    /// How many rules there are, for the position choice.
    pub count: usize,
}

impl FormCtx<'_> {
    pub fn base(&self) -> String {
        format!("/sites/{}/redirects", urlencode(self.site))
    }

    /// The hidden fields every change carries.
    fn hidden(&self) -> Html {
        html! {
            input type="hidden" name="_csrf" value=(self.csrf);
            input type="hidden" name="fp" value=(self.fp);
        }
    }
}

fn mono(name: &str, label: &str, value: &str, placeholder: &str, hint: Html) -> Html {
    html! {
        label.field {
            span.label { (label) }
            input.mono type="text" name=(name) value=(value) placeholder=(placeholder) autocomplete="off" spellcheck="false";
            span.hint { (hint) }
        }
    }
}

/// The form for adding a rule, or for editing rule `editing`. `cancel`
/// adds a link back to the rules page.
pub fn rule_form(cx: &FormCtx, f: &RuleForm, editing: Option<usize>, cancel: bool) -> Html {
    let base = cx.base();
    let action = match editing {
        Some(n) => format!("{base}/{n}"),
        None => base.clone(),
    };
    html! {
        form.rule-form method="post" action=(action) data-step-up="1" {
            (cx.hidden())
            (mono("path", "Path pattern", &f.path, "^/old/(.*)$", html! {
                "A regular expression for the request path, from its leading " code { "/" } ", percent-encoded as sent. Anchor it with " code { "^…$" } " unless a partial match is meant."
            }))
            (mono("query", "Query pattern", &f.query, "(?:^|&)p=123(?:&|$)", html! {
                "Optional. It must also match the query string, without the " code { "?" } ". No query counts as an empty one."
            }))
            (mono("to", "Target", &f.to, "https://blog.example.com/new/$1", html! {
                "An absolute URL. " code { "$1" } " or " code { "${name}" } " put in the path's captures, after the host; " code { "$$" } " is a literal " code { "$" } ". The query string is never carried over."
            }))
            div.row {
                label.field {
                    span.label { "Status" }
                    select name="status" {
                        option value="" selected[f.status.is_empty()] { "The site's (" (cx.status) ")" }
                        @for code in STATUSES {
                            option value=(code) selected[f.status == code.to_string()] { (status_label(code)) }
                        }
                    }
                }
                @if editing.is_none() {
                    label.field {
                        span.label { "Position" }
                        select name="before" {
                            option value="" selected[f.before.is_empty()] { "At the end" }
                            @for n in 1..=cx.count {
                                option value=(n) selected[f.before == n.to_string()] { "Before rule " (n) }
                            }
                        }
                    }
                }
            }
            label.field {
                span.label { "Note" }
                input type="text" name="note" value=(f.note) placeholder="What the rule is for" autocomplete="off";
            }
            div.actions {
                button.primary type="submit" { (if editing.is_some() { "Save rule" } else { "Add rule" }) }
                @if cancel { a.button href=(base) { "Cancel" } }
            }
        }
    }
}

/// The form for the default target and the site's status.
pub fn settings_form(cx: &FormCtx, f: &SettingsForm, cancel: bool) -> Html {
    let base = cx.base();
    html! {
        form.rule-form method="post" action=(format!("{base}/settings")) data-step-up="1" {
            (cx.hidden())
            (mono("default", "Default target", &f.default, "https://blog.example.com/", html! {
                "Where requests no rule matches go. Leave it blank to answer them with 404."
            }))
            label.field {
                span.label { "Status" }
                select name="status" {
                    @for code in STATUSES {
                        option value=(code) selected[f.status == code.to_string()] { (status_label(code)) }
                    }
                }
                span.hint { "For the default, and for rules without their own." }
            }
            div.actions {
                button.primary type="submit" { "Save settings" }
                @if cancel { a.button href=(base) { "Cancel" } }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(path: &str, to: &str) -> RedirectRule {
        RedirectRule { path: path.into(), query: None, to: to.into(), status: None, note: None }
    }

    fn redirect() -> Redirect {
        Redirect {
            default: Some("https://blog.example.com/".into()),
            status: 301,
            rules: vec![
                rule("^/a$", "https://blog.example.com/a"),
                rule("^/b$", "https://blog.example.com/b"),
                rule("^/c$", "https://blog.example.com/c"),
            ],
        }
    }

    fn paths(r: &Redirect) -> Vec<&str> {
        r.rules.iter().map(|x| x.path.as_str()).collect()
    }

    #[test]
    fn changes_renumber_the_rules() {
        let new = rule("^/new$", "https://blog.example.com/new");
        let mut r = redirect();
        assert_eq!(Change::Add { rule: new.clone(), before: None }.apply(&mut r).unwrap(), Some(4));
        assert_eq!(paths(&r), ["^/a$", "^/b$", "^/c$", "^/new$"]);
        let mut r = redirect();
        assert_eq!(Change::Add { rule: new.clone(), before: Some(1) }.apply(&mut r).unwrap(), Some(1));
        assert_eq!(paths(&r), ["^/new$", "^/a$", "^/b$", "^/c$"]);
        assert!(Change::Add { rule: new.clone(), before: Some(5) }.apply(&mut redirect()).is_err());
        assert!(Change::Add { rule: new.clone(), before: Some(0) }.apply(&mut redirect()).is_err());

        let mut r = redirect();
        assert_eq!(Change::Move { n: 2, up: true }.apply(&mut r).unwrap(), Some(1));
        assert_eq!(paths(&r), ["^/b$", "^/a$", "^/c$"]);
        assert_eq!(Change::Move { n: 2, up: false }.apply(&mut r).unwrap(), Some(3));
        assert_eq!(paths(&r), ["^/b$", "^/c$", "^/a$"]);
        assert!(Change::Move { n: 1, up: true }.apply(&mut r).is_err(), "already first");
        assert!(Change::Move { n: 3, up: false }.apply(&mut r).is_err(), "already last");

        let mut r = redirect();
        assert_eq!(Change::Update { n: 3, rule: new.clone() }.apply(&mut r).unwrap(), Some(3));
        assert_eq!(paths(&r), ["^/a$", "^/b$", "^/new$"]);
        assert_eq!(Change::Delete { n: 1 }.apply(&mut r).unwrap(), None);
        assert_eq!(paths(&r), ["^/b$", "^/new$"]);
        assert!(Change::Delete { n: 3 }.apply(&mut r).is_err());
        assert!(Change::Update { n: 0, rule: new }.apply(&mut r).is_err());
    }

    #[test]
    fn the_fingerprint_follows_every_field() {
        let r = redirect();
        let fp = fingerprint(&r);
        assert_eq!(fp.len(), 16);
        assert_eq!(fingerprint(&redirect()), fp, "stable");
        let mut x = redirect();
        x.rules.swap(0, 1);
        assert_ne!(fingerprint(&x), fp, "order");
        let mut x = redirect();
        x.rules[2].note = Some("why".into());
        assert_ne!(fingerprint(&x), fp, "a note");
        let mut x = redirect();
        x.status = 302;
        assert_ne!(fingerprint(&x), fp, "the status");
    }

    #[test]
    fn a_stale_edit_is_a_conflict() {
        let mut cfg = Config::default();
        let mut site: crate::config::Site =
            toml::from_str("name = \"old\"\nhosts = [\"old.example.com\"]\nexposure = \"lan\"").unwrap();
        site.redirect = Some(redirect());
        cfg.sites.push(site);
        let fp = fingerprint(&redirect());
        let e = edit(&mut cfg.clone(), "old", "0123456789abcdef", Change::Delete { n: 1 }).unwrap_err();
        assert!(e.downcast_ref::<Conflict>().is_some_and(|c| c.0 == STALE), "{e:#}");
        let e = edit(&mut cfg.clone(), "gone", &fp, Change::Delete { n: 1 }).unwrap_err();
        assert!(e.downcast_ref::<Conflict>().is_some(), "{e:#}");
        edit(&mut cfg, "old", &fp, Change::Delete { n: 1 }).unwrap();
        assert_eq!(paths(cfg.sites[0].redirect.as_ref().unwrap()), ["^/b$", "^/c$"]);
    }

    #[test]
    fn rule_forms_parse() {
        let p = crate::web::forms::pairs(
            b"path=+%5E%2Fx%24+&query=&to=https%3A%2F%2Fexample.com%2F&status=&note=+why+&before=2",
        );
        let f = RuleForm::parse(&p);
        let r = f.to_rule().unwrap();
        assert_eq!(
            (r.path.as_str(), r.query.as_deref(), r.status, r.note.as_deref()),
            ("^/x$", None, None, Some("why"))
        );
        assert_eq!(f.before(), Ok(Some(2)));
        let back = RuleForm::from_rule(&r);
        assert_eq!((back.path, back.status, back.note), ("^/x$".into(), String::new(), "why".into()));
        let bad = |body: &[u8]| RuleForm::parse(&crate::web::forms::pairs(body)).change(None).is_err();
        assert!(bad(b"path=&to=https%3A%2F%2Fexample.com%2F"), "no path");
        assert!(bad(b"path=x&to="), "no target");
        assert!(bad(b"path=x&to=https%3A%2F%2Fexample.com%2F&status=moved"), "status not a number");
        assert!(bad(b"path=x&to=https%3A%2F%2Fexample.com%2F&before=last"), "position not a number");
        let s = SettingsForm::parse(&crate::web::forms::pairs(b"default=&status=308"));
        assert!(matches!(s.change(), Ok(Change::Settings { default: None, status: 308 })));
    }

    #[test]
    fn the_tester_takes_urls_and_paths() {
        assert_eq!(split_url("/a?b=1"), (None, "/a".into(), Some("b=1".into())));
        assert_eq!(split_url("  a/b  "), (None, "/a/b".into(), None));
        assert_eq!(
            split_url("HTTPS://user@WWW.Example.com.:8443/caf\u{e9} x?q=a b#frag"),
            (Some("www.example.com".into()), "/caf%C3%A9%20x".into(), Some("q=a%20b".into()))
        );
        assert_eq!(split_url("http://example.com"), (Some("example.com".into()), "/".into(), None));
        assert_eq!(split_url("http://example.com?p=1"), (Some("example.com".into()), "/".into(), Some("p=1".into())));
        assert_eq!(
            split_url("/a{1}<\"`>?q='{x}'"),
            (None, "/a%7B1%7D%3C%22%60%3E".into(), Some("q=%27{x}%27".into())),
            "encoded as a browser sends them"
        );

        let hosts = vec!["old.example.com".to_owned(), "*.old.example.org".to_owned()];
        let t = test(&redirect(), &hosts, "https://old.example.com/b");
        assert_eq!(t.other_host, None);
        assert_eq!(t.result.unwrap().unwrap().rule, Some(2));
        assert_eq!(test(&redirect(), &hosts, "https://www.old.example.org/").other_host, None);
        let t = test(&redirect(), &hosts, "https://elsewhere.example.net/zzz");
        assert_eq!(t.other_host.as_deref(), Some("elsewhere.example.net"));
        assert_eq!(t.result.unwrap().unwrap().rule, None, "the default");
        let mut r = redirect();
        r.default = None;
        assert_eq!(test(&r, &hosts, "/zzz").result.unwrap(), None, "404");
    }
}
