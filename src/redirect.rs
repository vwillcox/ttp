//! Redirect sites: answer every request with a redirect instead of proxying.
//!
//! Rules are regular expressions tried in order against the request path;
//! the first match wins, and its target can use the path's captures. A
//! redirect site keeps an old site's URLs working after the old site (and
//! its `.htaccess` map) is gone.
//!
//! The request's query string is matched by a rule's optional `query`
//! pattern but never copied to the target, like Apache's `QSD` flag.

use anyhow::{Context, Result, bail};
use http::StatusCode;
use regex::Regex;

use crate::config;

/// The statuses a redirect may use.
pub const STATUSES: [u16; 5] = [301, 302, 303, 307, 308];

/// A site's redirect rules, compiled.
#[derive(Debug)]
pub struct Redirector {
    rules: Vec<Rule>,
    default: Option<String>,
    status: StatusCode,
}

/// Where a request goes: `rule` is the matching rule's number, counted
/// from 1, or `None` for the default.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Match {
    pub rule: Option<usize>,
    pub status: StatusCode,
    pub to: String,
}

#[derive(Debug)]
struct Rule {
    path: Regex,
    query: Option<Regex>,
    to: String,
    status: StatusCode,
}

impl Redirector {
    pub fn new(r: &config::Redirect) -> Result<Redirector> {
        let status = redirect_status(r.status)?;
        if let Some(d) = &r.default {
            check_target(d).context("redirect default")?;
            if d.contains('$') {
                bail!("redirect default {d:?} can't use $ captures: there is no rule to capture from");
            }
        }
        if r.rules.is_empty() && r.default.is_none() {
            bail!("a redirect needs rules, a default, or both");
        }
        let rules = r
            .rules
            .iter()
            .enumerate()
            .map(|(i, rule)| {
                let ctx = || format!("redirect rule {} (path {:?})", i + 1, rule.path);
                let path = Regex::new(&rule.path).with_context(ctx)?;
                let query = rule.query.as_deref().map(Regex::new).transpose().with_context(ctx)?;
                check_target(&rule.to).with_context(ctx)?;
                check_captures(&rule.to, &path).with_context(ctx)?;
                let status = rule.status.map(redirect_status).transpose().with_context(ctx)?.unwrap_or(status);
                Ok(Rule { path, query, to: rule.to.clone(), status })
            })
            .collect::<Result<_>>()?;
        Ok(Redirector { rules, default: r.default.clone(), status })
    }

    /// Where a request for `path` (with `query`, without the `?`) goes, or
    /// `None` when no rule matches and there's no default.
    pub fn target(&self, path: &str, query: Option<&str>) -> Option<(StatusCode, String)> {
        self.find(path, query).map(|m| (m.status, m.to))
    }

    /// Like [`Redirector::target`], saying which rule matched as well.
    pub fn find(&self, path: &str, query: Option<&str>) -> Option<Match> {
        let query = query.unwrap_or("");
        for (i, rule) in self.rules.iter().enumerate() {
            let Some(caps) = rule.path.captures(path) else { continue };
            if rule.query.as_ref().is_some_and(|q| !q.is_match(query)) {
                continue;
            }
            let mut to = String::new();
            caps.expand(&rule.to, &mut to);
            return Some(Match { rule: Some(i + 1), status: rule.status, to: encode_unsafe(&to) });
        }
        self.default.clone().map(|to| Match { rule: None, status: self.status, to })
    }

    /// How many rules there are.
    pub fn len(&self) -> usize {
        self.rules.len()
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }
}

/// Percent-encode any byte a `Location` header can't carry. A target is
/// checked to be plain ASCII when loaded, so only a capture of a path sent
/// with raw non-ASCII bytes can bring one in.
fn encode_unsafe(to: &str) -> String {
    if to.bytes().all(header_safe) {
        return to.to_owned();
    }
    let mut out = String::with_capacity(to.len() + 8);
    for b in to.bytes() {
        if header_safe(b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn header_safe(b: u8) -> bool {
    (0x21..=0x7e).contains(&b)
}

fn redirect_status(code: u16) -> Result<StatusCode> {
    if !STATUSES.contains(&code) {
        bail!("redirect status {code} must be one of 301, 302, 303, 307 or 308");
    }
    Ok(StatusCode::from_u16(code)?)
}

/// A target is an absolute http(s) URL whose host is written out (captures
/// may only appear after it), so a rule can't send visitors to a host taken
/// from the request.
fn check_target(to: &str) -> Result<()> {
    let rest = to
        .strip_prefix("https://")
        .or_else(|| to.strip_prefix("http://"))
        .with_context(|| format!("redirect target {to:?} must start with https:// or http://"))?;
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    if host.is_empty() || host.contains('$') || host.contains('@') {
        bail!("redirect target {to:?} must name its host directly");
    }
    if !to.bytes().all(header_safe) {
        bail!(
            "redirect target {to:?} must be plain ASCII with no spaces: percent-encode the path (é is %C3%A9) and write an international host in its xn-- form"
        );
    }
    Ok(())
}

/// Every `$n`, `${n}` or `$name` in `to` must be a group of `path`: the regex
/// crate expands an unknown one to nothing, which would silently send
/// visitors to the wrong page. (`$1a` is the group "1a", not `$1` then "a";
/// write `${1}a`.)
fn check_captures(to: &str, path: &Regex) -> Result<()> {
    let names: Vec<&str> = path.capture_names().flatten().collect();
    let known = |r: &str| match r.parse::<usize>() {
        Ok(n) => n < path.captures_len(),
        Err(_) => names.contains(&r),
    };
    let mut chars = to.char_indices().peekable();
    while let Some((_, c)) = chars.next() {
        if c != '$' {
            continue;
        }
        let reference: String = match chars.peek() {
            Some((_, '$')) => {
                chars.next();
                continue;
            }
            Some((_, '{')) => {
                chars.next();
                let mut r = String::new();
                loop {
                    match chars.next() {
                        Some((_, '}')) => break,
                        Some((_, c)) => r.push(c),
                        // The regex crate copies an unclosed `${` as text.
                        None => bail!("redirect target {to:?} has a ${{ with no closing }}"),
                    }
                }
                r
            }
            _ => {
                let mut r = String::new();
                while let Some(&(_, c)) = chars.peek() {
                    if !(c.is_ascii_alphanumeric() || c == '_') {
                        break;
                    }
                    r.push(c);
                    chars.next();
                }
                r
            }
        };
        if reference.is_empty() {
            bail!("redirect target {to:?} has a lone $; write $$ for a literal $");
        }
        if !known(&reference) {
            bail!("redirect target {to:?} uses ${{{reference}}}, which the path pattern doesn't capture");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Redirect, RedirectRule};

    fn rule(path: &str, to: &str) -> RedirectRule {
        RedirectRule { path: path.into(), query: None, to: to.into(), status: None, note: None }
    }

    fn redirect(rules: Vec<RedirectRule>, default: Option<&str>) -> Redirect {
        Redirect { default: default.map(Into::into), status: 301, rules }
    }

    #[test]
    fn the_first_matching_rule_wins_and_captures_expand() {
        let r = Redirector::new(&redirect(
            vec![
                rule("^/2018/09/30/a-fresh-start(?:/.*)?$", "https://blog.example.com/post/a-fresh-start"),
                rule(r"^/\d{4}/\d{2}/\d{2}/([a-z0-9-]+)(?:/.*)?$", "https://blog.example.com/post/$1"),
                rule("^/tag/(?P<tag>[a-z-]+)/?", "https://blog.example.com/tag/${tag}"),
            ],
            Some("https://blog.example.com/"),
        ))
        .unwrap();
        let go = |p: &str| r.target(p, None).map(|(s, t)| (s.as_u16(), t));
        assert_eq!(go("/2018/09/30/a-fresh-start/"), Some((301, "https://blog.example.com/post/a-fresh-start".into())));
        assert_eq!(
            go("/2018/09/30/a-fresh-start/amp/"),
            Some((301, "https://blog.example.com/post/a-fresh-start".into()))
        );
        assert_eq!(go("/2019/01/02/other/"), Some((301, "https://blog.example.com/post/other".into())));
        assert_eq!(go("/tag/pimoroni/"), Some((301, "https://blog.example.com/tag/pimoroni".into())));
        assert_eq!(go("/anything/else"), Some((301, "https://blog.example.com/".into())), "the default");
        assert_eq!(r.len(), 3);

        // `find` also says which rule matched, counted from 1.
        assert_eq!(r.find("/2018/09/30/a-fresh-start/", None).unwrap().rule, Some(1));
        assert_eq!(r.find("/2019/01/02/other/", None).unwrap().rule, Some(2));
        let tag = r.find("/tag/pimoroni/", None).unwrap();
        assert_eq!(
            (tag.rule, tag.status.as_u16(), tag.to.as_str()),
            (Some(3), 301, "https://blog.example.com/tag/pimoroni")
        );
        assert_eq!(r.find("/anything/else", None).unwrap().rule, None, "the default");
    }

    #[test]
    fn a_query_pattern_must_match_too_and_the_query_is_never_copied() {
        let mut short = rule("^/$", "https://blog.example.com/post/archiving");
        short.query = Some("(?:^|&)p=19990(?:&|$)".into());
        let mut bare = rule("^/$", "https://blog.example.com/");
        bare.query = Some("^$".into());
        let r = Redirector::new(&redirect(vec![short, bare], None)).unwrap();
        let go = |p: &str, q: Option<&str>| r.target(p, q).map(|(_, t)| t);
        assert_eq!(go("/", Some("p=19990")), Some("https://blog.example.com/post/archiving".into()));
        assert_eq!(go("/", Some("utm=x&p=19990")), Some("https://blog.example.com/post/archiving".into()));
        assert_eq!(go("/", Some("p=199901")), None, "a different id, and no default");
        assert_eq!(go("/", None), Some("https://blog.example.com/".into()), "no query counts as empty");
        assert_eq!(go("/", Some("s=x")), None);
    }

    #[test]
    fn a_raw_non_ascii_capture_is_percent_encoded() {
        let r = Redirector::new(&redirect(vec![rule("^/(.*)$", "https://example.com/$1")], None)).unwrap();
        assert_eq!(r.target("/caf\u{e9}", None).unwrap().1, "https://example.com/caf%C3%A9");
        assert_eq!(r.target("/caf%C3%A9", None).unwrap().1, "https://example.com/caf%C3%A9");
    }

    #[test]
    fn statuses_come_from_the_rule_or_the_site() {
        let mut temp = rule("^/temp$", "https://example.com/t");
        temp.status = Some(302);
        let mut r = redirect(vec![temp, rule("^/perm$", "https://example.com/p")], Some("https://example.com/"));
        r.status = 308;
        let r = Redirector::new(&r).unwrap();
        assert_eq!(r.target("/temp", None).unwrap().0, StatusCode::FOUND);
        assert_eq!(r.target("/perm", None).unwrap().0, StatusCode::PERMANENT_REDIRECT);
        assert_eq!(r.target("/x", None).unwrap().0, StatusCode::PERMANENT_REDIRECT);
    }

    #[test]
    fn bad_rules_are_refused() {
        let bad = |rules: Vec<RedirectRule>, default: Option<&str>| Redirector::new(&redirect(rules, default)).is_err();
        assert!(bad(vec![], None), "nothing to do");
        assert!(bad(vec![rule("^/(unclosed$", "https://example.com/")], None), "bad regex");
        assert!(bad(vec![rule("^/x$", "/relative")], None), "relative target");
        assert!(bad(vec![rule("^/x$", "ftp://example.com/")], None), "not http(s)");
        assert!(bad(vec![rule("^/(.*)$", "https://$1/")], None), "host from the request");
        assert!(bad(vec![rule("^/x$", "https://user@example.com/")], None), "userinfo");
        assert!(bad(vec![rule("^/(x)$", "https://example.com/$2")], None), "no group 2");
        assert!(bad(vec![rule("^/(x)$", "https://example.com/$1a")], None), "$1a is the group named 1a");
        assert!(bad(vec![rule("^/(x)$", "https://example.com/${name}")], None), "no group called name");
        assert!(bad(vec![rule("^/x$", "https://example.com/$")], None), "lone $");
        assert!(bad(vec![rule("^/(x)$", "https://example.com/${1")], None), "unclosed brace");
        assert!(bad(vec![rule("^/x$", "https://example.com/caf\u{e9}")], None), "non-ASCII path");
        assert!(bad(vec![rule("^/x$", "https://example.com/a b")], None), "space");
        assert!(bad(vec![], Some("https://b\u{fc}cher.example/")), "non-ASCII host in the default");
        assert!(bad(vec![], Some("https://example.com/$1")), "default with a capture");
        let mut r = redirect(vec![], Some("https://example.com/"));
        r.status = 200;
        assert!(Redirector::new(&r).is_err(), "not a redirect status");

        let ok = |to: &str| Redirector::new(&redirect(vec![rule("^/(x)$", to)], None)).is_ok();
        assert!(ok("https://example.com/${1}a"));
        assert!(ok("https://example.com/costs$$5"));
        assert!(ok("http://example.com:8080/$1?from=old"));
    }
}
