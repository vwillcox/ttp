//! Page and action handlers. The guard has already checked the host, the
//! session, the origin and the CSRF token before any of these run.

use std::convert::Infallible;
use std::sync::Arc;

use axum::Json;
use axum::body::Bytes;
use axum::extract::{Extension, Path, Query, State};
use axum::http::{StatusCode, header};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{Html, IntoResponse, Redirect, Response};
use futures_util::stream::{self, Stream, StreamExt};
use serde::Deserialize;

use super::audit::Entry;
use super::backend::{self, Action, Backend, ConfigEdit, Gate, JobEvent, JobState};
use super::forms::{self, Conflict, SiteForm};
use super::pages::{self, Chrome};
use super::redirects::{self, Change, FormCtx, RuleForm, SettingsForm};
use super::{AppState, CACHE_TTL, Ctx, html, store, tar, view};
use crate::config::{self, Config, Connector, Site};

pub fn chrome(s: &AppState, ctx: &Ctx) -> Chrome {
    Chrome {
        user: ctx.session.as_ref().map(|s| s.passkey.clone()),
        access_email: ctx.access_email.clone(),
        csrf: ctx.session.as_ref().map(|s| s.csrf.clone()),
        writable: s.writable(),
        public: ctx.via == super::Via::Public,
        step_up_left: ctx.session.as_ref().map_or(0, |s| s.step_up_left()),
    }
}

fn message(s: &AppState, ctx: &Ctx, status: StatusCode, title: &str, text: &str) -> Response {
    (status, Html(pages::message(&chrome(s, ctx), title, text).into_string())).into_response()
}

fn read_only(s: &AppState, ctx: &Ctx) -> Response {
    message(
        s,
        ctx,
        StatusCode::NOT_FOUND,
        "Read-only",
        "This UI was started with `ttp ui`, which only shows things. Changes are made from the UI inside `ttp serve`.",
    )
}

fn backend(s: &AppState, ctx: &Ctx) -> Result<Arc<dyn Backend>, Box<Response>> {
    s.backend.clone().ok_or_else(|| Box::new(read_only(s, ctx)))
}

fn audit(s: &AppState, ctx: &Ctx, action: &str, target: &str, outcome: &str, job: Option<String>) {
    s.audit.record(Entry {
        time: store::now_unix(),
        passkey: ctx.session.as_ref().map(|s| s.passkey.clone()).unwrap_or_else(|| "-".into()),
        access_email: ctx.access_email.clone(),
        action: action.into(),
        target: target.into(),
        outcome: outcome.into(),
        job,
    });
}

/// Every change needs a passkey confirmation from the last few minutes.
fn step_up_needed(s: &AppState, ctx: &Ctx) -> Option<Response> {
    if ctx.session.as_ref().is_some_and(|s| s.stepped_up_recently()) {
        return None;
    }
    Some(message(
        s,
        ctx,
        StatusCode::FORBIDDEN,
        "Confirm with your passkey",
        "Changes need a passkey confirmation from the last 5 minutes. Go back and press the button again: your browser will ask for your passkey (this needs JavaScript).",
    ))
}

/// The web UI's own site is changed only in the config file, so the UI
/// can't cut itself off or loosen its own protection.
fn ui_site_refusal(s: &AppState, ctx: &Ctx, name: &str) -> Option<Response> {
    let cfg = s.config();
    let site = cfg.ui_site().filter(|x| x.name == name)?;
    Some(ui_refusal(s, ctx, &format!("ttp cloudflare apply --host {}", site.hosts.first().map_or("", |h| h.as_str()))))
}

/// Changes to the web UI's own site or hostname are made on the hub, so a
/// mistake can't take away the page being used to make it.
fn ui_refusal(s: &AppState, ctx: &Ctx, cli: &str) -> Response {
    message(
        s,
        ctx,
        StatusCode::FORBIDDEN,
        "The web UI's own site",
        &format!(
            "This would change the site that publishes the web UI, so it can't be done from the web UI: a mistake would take away the page you're using. Do it on the hub instead: edit the config file if needed, then run `{cli}`."
        ),
    )
}

/// Wrap a config edit so it can't change `[ui]` or the site that publishes
/// the UI, whatever else it does.
pub(super) fn guarded(edit: impl FnOnce(&mut Config) -> anyhow::Result<()> + Send + 'static) -> ConfigEdit {
    Box::new(move |c: &mut Config| {
        let ui = c.ui.clone();
        let site = c.ui_site().map(serde_json::to_value).transpose()?;
        edit(c)?;
        if c.ui != ui {
            anyhow::bail!("the web UI can't change the [ui] section: edit the config file on the hub");
        }
        if c.ui_site().map(serde_json::to_value).transpose()? != site {
            anyhow::bail!("the web UI can't change the site that publishes it: edit the config file on the hub");
        }
        Ok(())
    })
}

/// The page for a change refused because another one is running.
fn busy(s: &AppState, ctx: &Ctx, id: &str, kind: &str, target: &str) -> Response {
    let page = pages::message_link(
        &chrome(s, ctx),
        "Another change is running",
        &format!(
            "another change is running: #{id} {kind} {target}. Changes run one at a time: wait for it to finish, then try again."
        ),
        &format!("/jobs/{}", forms::urlencode(id)),
        "Show the running job",
    );
    (StatusCode::CONFLICT, Html(page.into_string())).into_response()
}

enum EditError {
    /// Refused while a change job runs: the page to show.
    Busy(Response),
    Failed(anyhow::Error),
}

/// Apply a config edit under the job gate, the same lock that starts jobs:
/// no job can start mid-edit, and no edit happens while a change job runs
/// (a move re-reads the config part way through, so a toggle then could
/// make it delete the site's DNS).
async fn edit_config(
    s: &AppState,
    ctx: &Ctx,
    b: &Arc<dyn Backend>,
    action: &str,
    target: &str,
    edit: ConfigEdit,
) -> Result<Arc<Config>, EditError> {
    let _gate = s.job_gate.lock().await;
    if let Some(j) = backend::running_change(&b.jobs()) {
        audit(s, ctx, action, target, &format!("refused: another change is running (job {})", j.id), None);
        return Err(EditError::Busy(busy(s, ctx, &j.id, &j.kind, &j.target)));
    }
    b.update_config(&ctx.actor(), &format!("{action} {target}"), edit).await.map_err(EditError::Failed)
}

/// Start a job and show it. Changes need a fresh passkey confirmation and
/// run one at a time; asking twice shows the job already started.
async fn start(s: &AppState, ctx: &Ctx, action: Action) -> Response {
    let b = match backend(s, ctx) {
        Ok(b) => b,
        Err(r) => return *r,
    };
    if action.changes_state()
        && let Some(r) = step_up_needed(s, ctx)
    {
        return r;
    }
    let (kind, target) = (action.kind(), action.target());
    let job = format!("job: {kind}");
    let decision = {
        let _gate = s.job_gate.lock().await;
        match backend::gate(&b.jobs(), &action) {
            Gate::Start => b.start(action, &ctx.actor()).map(|id| (id, true)),
            Gate::Existing(id) => Ok((id, false)),
            Gate::Busy { id, kind: k, target: t } => {
                audit(s, ctx, &job, &target, &format!("refused: another change is running (job {id})"), None);
                return busy(s, ctx, &id, &k, &t);
            }
            Gate::Full => {
                audit(s, ctx, &job, &target, "refused: too many jobs running", None);
                return message(
                    s,
                    ctx,
                    StatusCode::TOO_MANY_REQUESTS,
                    "Couldn't start that",
                    "Too many jobs are running; try again when one finishes.",
                );
            }
        }
    };
    match decision {
        Ok((id, fresh)) => {
            if fresh {
                audit(s, ctx, &job, &target, "started", Some(id.clone()));
                s.invalidate_cloudflare().await;
            }
            Redirect::to(&format!("/jobs/{}", forms::urlencode(&id))).into_response()
        }
        Err(e) => {
            audit(s, ctx, &job, &target, &format!("refused: {e:#}"), None);
            message(s, ctx, StatusCode::BAD_REQUEST, "Couldn't start that", &format!("{e:#}"))
        }
    }
}

// ----------------------------------------------------------------- pages

pub async fn dashboard(State(s): State<AppState>, Extension(ctx): Extension<Ctx>) -> Response {
    let cfg = s.config();
    let certs: Vec<_> = cfg.sites.iter().map(|site| view::cert_state(&cfg, site)).collect();
    let summary = view::summary(&cfg, &certs);
    html(pages::dashboard(&chrome(&s, &ctx), &cfg, &certs, &summary))
}

#[derive(Deserialize)]
pub struct RefreshQuery {
    #[serde(default)]
    refresh: Option<String>,
}

pub async fn cloudflare_page(
    State(s): State<AppState>,
    Extension(ctx): Extension<Ctx>,
    Query(q): Query<RefreshQuery>,
) -> Response {
    let view = s.cloudflare(q.refresh.is_some()).await;
    html(pages::cloudflare(&chrome(&s, &ctx), &view, CACHE_TTL.as_secs()))
}

pub async fn rollback_page(State(s): State<AppState>, Extension(ctx): Extension<Ctx>) -> Response {
    let dir = s.rollback_dir.clone();
    let entries = tokio::task::spawn_blocking(move || view::rollbacks(&dir)).await.unwrap_or_default();
    let cfg = s.config();
    html(pages::rollback(&chrome(&s, &ctx), &entries, &s.rollback_dir, cfg.ui.public_host.as_deref()))
}

pub async fn pq_page(State(s): State<AppState>, Extension(ctx): Extension<Ctx>) -> Response {
    html(pages::post_quantum(&chrome(&s, &ctx), &s.config()))
}

/// The header's tunnel panel. Inside `ttp serve` it answers from the hub's
/// own view of cloudflared, so a slow API or a keychain prompt can't hold
/// it up; Cloudflare's opinion is added only when it's already cached. The
/// read-only `ttp ui` has no local tunnel, so it asks Cloudflare (bounded).
pub async fn api_tunnel(State(s): State<AppState>) -> Json<serde_json::Value> {
    let cfg = s.config();
    let (state, label, detail) = match s.backend.as_ref().and_then(|b| b.tunnel()) {
        Some(t) => {
            let (state, label, mut detail) = view::local_tunnel_status(&t);
            if let Some(v) = s.cached_cloudflare()
                && matches!(*v, view::CfView::Ready(_))
            {
                let (_, api, _) = v.tunnel_status(&cfg);
                detail = format!("{detail}; Cloudflare reports {api}");
            }
            (state, label, detail)
        }
        None => s.cloudflare(false).await.tunnel_status(&cfg),
    };
    Json(serde_json::json!({ "state": state, "label": label, "detail": detail }))
}

pub async fn not_found(State(s): State<AppState>, ctx: Option<Extension<Ctx>>) -> Response {
    match ctx {
        Some(Extension(ctx)) => message(&s, &ctx, StatusCode::NOT_FOUND, "Not found", "There's nothing here."),
        None => (StatusCode::NOT_FOUND, "Not found.\n").into_response(),
    }
}

// ----------------------------------------------------------------- sites

pub async fn new_site(State(s): State<AppState>, Extension(ctx): Extension<Ctx>) -> Response {
    if !s.writable() {
        return read_only(&s, &ctx);
    }
    let c = chrome(&s, &ctx);
    html(pages::site_form(&c, "Add a site", &forms::render(&SiteForm::blank(), &s.config(), c.csrf(), None)))
}

pub async fn edit_site(
    State(s): State<AppState>,
    Extension(ctx): Extension<Ctx>,
    Path(name): Path<String>,
) -> Response {
    if !s.writable() {
        return read_only(&s, &ctx);
    }
    if let Some(r) = ui_site_refusal(&s, &ctx, &name) {
        return r;
    }
    let cfg = s.config();
    let Some(site) = cfg.sites.iter().find(|x| x.name == name) else {
        return message(&s, &ctx, StatusCode::NOT_FOUND, "No such site", &format!("There is no site named {name:?}."));
    };
    let c = chrome(&s, &ctx);
    html(pages::site_form(
        &c,
        &format!("Edit {name}"),
        &forms::render(&SiteForm::from_site(site), &cfg, c.csrf(), None),
    ))
}

pub async fn create_site(State(s): State<AppState>, Extension(ctx): Extension<Ctx>, body: Bytes) -> Response {
    save_site(s, ctx, body, None).await
}

pub async fn update_site(
    State(s): State<AppState>,
    Extension(ctx): Extension<Ctx>,
    Path(name): Path<String>,
    body: Bytes,
) -> Response {
    save_site(s, ctx, body, Some(name)).await
}

async fn save_site(s: AppState, ctx: Ctx, body: Bytes, original: Option<String>) -> Response {
    let b = match backend(&s, &ctx) {
        Ok(b) => b,
        Err(r) => return *r,
    };
    if let Some(r) = original.as_deref().and_then(|o| ui_site_refusal(&s, &ctx, o)) {
        return r;
    }
    if let Some(r) = step_up_needed(&s, &ctx) {
        return r;
    }
    let mut form = SiteForm::parse(&forms::pairs(&body));
    form.original = original.clone();
    if let Some(o) = &original {
        form.name = o.clone();
    } else {
        // Sites added here proxy to an upstream; redirect sites are made in
        // the config file.
        form.redirect = false;
    }
    let cfg = s.config();
    let stored = original.as_ref().and_then(|o| cfg.sites.iter().find(|x| &x.name == o));
    let enabled = stored.is_none_or(|x| x.enabled);
    form.clear_proxy_only_options();
    let c = chrome(&s, &ctx);
    let title = if original.is_some() { format!("Edit {}", form.name) } else { "Add a site".to_owned() };
    let fail = |err: String| {
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            Html(pages::site_form(&c, &title, &forms::render(&form, &cfg, c.csrf(), Some(&err))).into_string()),
        )
            .into_response()
    };
    // The site changed kind since the form was drawn: its fields no longer fit.
    let conflict = |e: &Conflict| {
        let page = pages::message_link(
            &c,
            "The site changed",
            &e.0,
            &format!("/sites/{}/edit", forms::urlencode(&form.name)),
            "Open the form again",
        );
        (StatusCode::CONFLICT, Html(page.into_string())).into_response()
    };
    let site = match form.to_site(enabled) {
        Ok(site) => site,
        Err(e) => return fail(e),
    };
    let redirect = form.redirect;
    if let Err(e) = forms::apply_site(&cfg, original.as_deref(), site.clone(), redirect) {
        return match e.downcast_ref::<Conflict>() {
            Some(c) => conflict(c),
            None => fail(format!("{e:#}")),
        };
    }
    let what = if original.is_some() { "site.update" } else { "site.add" };
    let name = site.name.clone();
    let orig = original.clone();
    let edit = guarded(move |c: &mut Config| forms::put_site(c, orig.as_deref(), site, redirect));
    match edit_config(&s, &ctx, &b, what, &name, edit).await {
        Ok(_) => {
            audit(&s, &ctx, what, &name, "ok", None);
            s.invalidate_cloudflare().await;
            Redirect::to(&format!("/#site-{}", pages::slug(&name))).into_response()
        }
        Err(EditError::Busy(r)) => r,
        Err(EditError::Failed(e)) => {
            audit(&s, &ctx, what, &name, &format!("refused: {e:#}"), None);
            match e.downcast_ref::<Conflict>() {
                Some(c) => conflict(c),
                None => fail(format!("{e:#}")),
            }
        }
    }
}

/// Enable or disable a site. The form says which (`enabled=1|0`), so a
/// double submit sets the same state twice instead of flipping it back.
pub async fn toggle_site(
    State(s): State<AppState>,
    Extension(ctx): Extension<Ctx>,
    Path(name): Path<String>,
    body: Bytes,
) -> Response {
    let b = match backend(&s, &ctx) {
        Ok(b) => b,
        Err(r) => return *r,
    };
    if let Some(r) = ui_site_refusal(&s, &ctx, &name) {
        return r;
    }
    if let Some(r) = step_up_needed(&s, &ctx) {
        return r;
    }
    let on = match forms::field(&forms::pairs(&body), "enabled") {
        "1" => true,
        "0" => false,
        _ => return message(&s, &ctx, StatusCode::BAD_REQUEST, "Not changed", "Say whether to enable or disable it."),
    };
    let n = name.clone();
    let action = if on { "site.enable" } else { "site.disable" };
    let edit = guarded(move |c: &mut Config| {
        let site = c.sites.iter_mut().find(|x| x.name == n).ok_or_else(|| anyhow::anyhow!("no site {n:?}"))?;
        site.enabled = on;
        Ok(())
    });
    match edit_config(&s, &ctx, &b, action, &name, edit).await {
        Ok(_) => {
            audit(&s, &ctx, action, &name, "ok", None);
            s.invalidate_cloudflare().await;
            Redirect::to(&format!("/#site-{}", pages::slug(&name))).into_response()
        }
        Err(EditError::Busy(r)) => r,
        Err(EditError::Failed(e)) => message(&s, &ctx, StatusCode::BAD_REQUEST, "Not changed", &format!("{e:#}")),
    }
}

pub async fn issue_cert(
    State(s): State<AppState>,
    Extension(ctx): Extension<Ctx>,
    Path(name): Path<String>,
    body: Bytes,
) -> Response {
    let staging = forms::field(&forms::pairs(&body), "staging") == "1";
    start(&s, &ctx, Action::IssueCert { site: name, staging }).await
}

pub async fn verify_site(
    State(s): State<AppState>,
    Extension(ctx): Extension<Ctx>,
    Path(name): Path<String>,
    body: Bytes,
) -> Response {
    let cfg = s.config();
    let p = forms::pairs(&body);
    let host = match forms::field(&p, "host") {
        "" => cfg.sites.iter().find(|x| x.name == name).and_then(|x| x.hosts.first().cloned()),
        h => cfg.sites.iter().find(|x| x.name == name).and_then(|x| x.hosts.iter().find(|y| *y == h).cloned()),
    };
    let Some(host) = host else {
        return message(&s, &ctx, StatusCode::NOT_FOUND, "No such site", &format!("There is no site named {name:?}."));
    };
    start(&s, &ctx, Action::Verify { host }).await
}

pub async fn move_page(
    State(s): State<AppState>,
    Extension(ctx): Extension<Ctx>,
    Path(name): Path<String>,
) -> Response {
    if !s.writable() {
        return read_only(&s, &ctx);
    }
    if let Some(r) = ui_site_refusal(&s, &ctx, &name) {
        return r;
    }
    let cfg = s.config();
    let Some(site) = cfg.sites.iter().find(|x| x.name == name).cloned() else {
        return message(&s, &ctx, StatusCode::NOT_FOUND, "No such site", &format!("There is no site named {name:?}."));
    };
    let view = s.cloudflare(true).await;
    html(pages::move_site(&chrome(&s, &ctx), &site, &view))
}

pub async fn move_site(
    State(s): State<AppState>,
    Extension(ctx): Extension<Ctx>,
    Path(name): Path<String>,
) -> Response {
    if s.writable()
        && let Some(r) = ui_site_refusal(&s, &ctx, &name)
    {
        return r;
    }
    start(&s, &ctx, Action::MoveSite { site: name }).await
}

pub async fn remove_page(
    State(s): State<AppState>,
    Extension(ctx): Extension<Ctx>,
    Path(name): Path<String>,
) -> Response {
    if !s.writable() {
        return read_only(&s, &ctx);
    }
    if let Some(r) = ui_site_refusal(&s, &ctx, &name) {
        return r;
    }
    let cfg = s.config();
    let Some(site) = cfg.sites.iter().find(|x| x.name == name) else {
        return message(&s, &ctx, StatusCode::NOT_FOUND, "No such site", &format!("There is no site named {name:?}."));
    };
    html(pages::remove_site(&chrome(&s, &ctx), site))
}

pub async fn remove_site(
    State(s): State<AppState>,
    Extension(ctx): Extension<Ctx>,
    Path(name): Path<String>,
) -> Response {
    if s.writable()
        && let Some(r) = ui_site_refusal(&s, &ctx, &name)
    {
        return r;
    }
    start(&s, &ctx, Action::RemoveSite { site: name }).await
}

// ----------------------------------------------------------------- redirects

#[derive(Deserialize)]
pub struct TestQuery {
    #[serde(default)]
    test: Option<String>,
}

/// The redirect site `name` and its rules, or a 404 page.
fn find_redirect_site<'a>(
    s: &AppState,
    ctx: &Ctx,
    cfg: &'a Config,
    name: &str,
) -> Result<(&'a Site, &'a config::Redirect), Box<Response>> {
    cfg.sites.iter().find(|x| x.name == name).and_then(|x| x.redirect.as_ref().map(|r| (x, r))).ok_or_else(|| {
        Box::new(message(
            s,
            ctx,
            StatusCode::NOT_FOUND,
            "No such redirect site",
            &format!("There is no redirect site named {name:?}."),
        ))
    })
}

fn no_rule(s: &AppState, ctx: &Ctx, name: &str, n: &str) -> Response {
    let page = pages::message_link(
        &chrome(s, ctx),
        "No such rule",
        &format!("{name:?} has no rule {n}."),
        &format!("/sites/{}/redirects", forms::urlencode(name)),
        "Show its rules",
    );
    (StatusCode::NOT_FOUND, Html(page.into_string())).into_response()
}

/// Rule `n` (counted from 1), if there is one.
fn rule_at<'a>(r: &'a config::Redirect, n: &str) -> Option<(usize, &'a config::RedirectRule)> {
    let n: usize = n.parse().ok()?;
    Some((n, r.rules.get(n.checked_sub(1)?)?))
}

/// A change refused because the rules (or the site) changed since the page
/// was drawn.
fn rules_conflict(s: &AppState, ctx: &Ctx, name: &str, text: &str) -> Response {
    let page = pages::message_link(
        &chrome(s, ctx),
        "The rules changed",
        text,
        &format!("/sites/{}/redirects", forms::urlencode(name)),
        "Open the rules again",
    );
    (StatusCode::CONFLICT, Html(page.into_string())).into_response()
}

/// A redirect site's rules, with a URL tester. Shown in the read-only UI
/// too, without the forms.
pub async fn redirects_page(
    State(s): State<AppState>,
    Extension(ctx): Extension<Ctx>,
    Path(name): Path<String>,
    Query(q): Query<TestQuery>,
) -> Response {
    let cfg = s.config();
    let (site, r) = match find_redirect_site(&s, &ctx, &cfg, &name) {
        Ok(found) => found,
        Err(resp) => return *resp,
    };
    let tested = q.test.as_deref().map(str::trim).filter(|t| !t.is_empty()).map(|t| redirects::test(r, &site.hosts, t));
    html(pages::redirects(&chrome(&s, &ctx), site, r, &redirects::fingerprint(r), tested.as_ref()))
}

pub async fn edit_rule_page(
    State(s): State<AppState>,
    Extension(ctx): Extension<Ctx>,
    Path((name, n)): Path<(String, String)>,
) -> Response {
    if !s.writable() {
        return read_only(&s, &ctx);
    }
    if let Some(r) = ui_site_refusal(&s, &ctx, &name) {
        return r;
    }
    let cfg = s.config();
    let (site, r) = match find_redirect_site(&s, &ctx, &cfg, &name) {
        Ok(found) => found,
        Err(resp) => return *resp,
    };
    let Some((n, rule)) = rule_at(r, &n) else { return no_rule(&s, &ctx, &name, &n) };
    let c = chrome(&s, &ctx);
    let fp = redirects::fingerprint(r);
    let cx = FormCtx { site: &site.name, fp: &fp, csrf: c.csrf(), status: r.status, count: r.rules.len() };
    let form = redirects::rule_form(&cx, &RuleForm::from_rule(rule), Some(n), true);
    html(pages::redirect_form(&c, site, &format!("Edit rule {n} of {name}"), None, &form))
}

pub async fn delete_rule_page(
    State(s): State<AppState>,
    Extension(ctx): Extension<Ctx>,
    Path((name, n)): Path<(String, String)>,
) -> Response {
    if !s.writable() {
        return read_only(&s, &ctx);
    }
    if let Some(r) = ui_site_refusal(&s, &ctx, &name) {
        return r;
    }
    let cfg = s.config();
    let (site, r) = match find_redirect_site(&s, &ctx, &cfg, &name) {
        Ok(found) => found,
        Err(resp) => return *resp,
    };
    let Some((n, rule)) = rule_at(r, &n) else { return no_rule(&s, &ctx, &name, &n) };
    html(pages::delete_rule(&chrome(&s, &ctx), site, n, rule, &redirects::fingerprint(r), None))
}

pub async fn add_rule(
    State(s): State<AppState>,
    Extension(ctx): Extension<Ctx>,
    Path(name): Path<String>,
    body: Bytes,
) -> Response {
    change_rules(s, ctx, name, body, |p| {
        let form = RuleForm::parse(p);
        (form.change(None), Redraw::Rule(form, None))
    })
    .await
}

pub async fn update_rule(
    State(s): State<AppState>,
    Extension(ctx): Extension<Ctx>,
    Path((name, n)): Path<(String, String)>,
    body: Bytes,
) -> Response {
    let n = n.parse().unwrap_or(0);
    change_rules(s, ctx, name, body, |p| {
        let form = RuleForm::parse(p);
        (form.change(Some(n)), Redraw::Rule(form, Some(n)))
    })
    .await
}

/// Move a rule up or down one place. The form says which (`dir=up|down`).
pub async fn move_rule(
    State(s): State<AppState>,
    Extension(ctx): Extension<Ctx>,
    Path((name, n)): Path<(String, String)>,
    body: Bytes,
) -> Response {
    let n = n.parse().unwrap_or(0);
    change_rules(s, ctx, name, body, |p| {
        let change = match forms::field(p, "dir") {
            "up" => Ok(Change::Move { n, up: true }),
            "down" => Ok(Change::Move { n, up: false }),
            _ => Err("say whether to move it up or down".to_owned()),
        };
        (change, Redraw::Message)
    })
    .await
}

pub async fn delete_rule(
    State(s): State<AppState>,
    Extension(ctx): Extension<Ctx>,
    Path((name, n)): Path<(String, String)>,
    body: Bytes,
) -> Response {
    let n = n.parse().unwrap_or(0);
    change_rules(s, ctx, name, body, |_| (Ok(Change::Delete { n }), Redraw::Delete(n))).await
}

/// The default target and the site's status.
pub async fn redirect_settings(
    State(s): State<AppState>,
    Extension(ctx): Extension<Ctx>,
    Path(name): Path<String>,
    body: Bytes,
) -> Response {
    change_rules(s, ctx, name, body, |p| {
        let form = SettingsForm::parse(p);
        (form.change(), Redraw::Settings(form))
    })
    .await
}

/// What to draw again, with the error and what was posted, when a change to
/// the rules isn't saved.
enum Redraw {
    /// The add form (`None`) or the edit form for a rule.
    Rule(RuleForm, Option<usize>),
    Settings(SettingsForm),
    /// The confirmation page for deleting a rule.
    Delete(usize),
    Message,
}

/// The 422 page for a change that didn't validate. `fp` is the posted
/// fingerprint, so a corrected form is still checked against the page the
/// change was started from.
fn redraw(s: &AppState, ctx: &Ctx, site: &Site, r: &config::Redirect, fp: &str, what: Redraw, err: &str) -> Response {
    let c = chrome(s, ctx);
    let cx = FormCtx { site: &site.name, fp, csrf: c.csrf(), status: r.status, count: r.rules.len() };
    let name = &site.name;
    let page = match what {
        Redraw::Rule(form, editing) => {
            let title = match editing {
                Some(n) => format!("Edit rule {n} of {name}"),
                None => format!("Add a rule to {name}"),
            };
            pages::redirect_form(&c, site, &title, Some(err), &redirects::rule_form(&cx, &form, editing, true))
        }
        Redraw::Settings(form) => pages::redirect_form(
            &c,
            site,
            &format!("Redirect settings for {name}"),
            Some(err),
            &redirects::settings_form(&cx, &form, true),
        ),
        Redraw::Delete(n) => match n.checked_sub(1).and_then(|i| r.rules.get(i)) {
            Some(rule) => pages::delete_rule(&c, site, n, rule, fp, Some(err)),
            None => pages::message(&c, "Not changed", err),
        },
        Redraw::Message => pages::message(&c, "Not changed", err),
    };
    (StatusCode::UNPROCESSABLE_ENTITY, Html(page.into_string())).into_response()
}

/// Every change to a redirect site's rules, with the same checks and save
/// path as the site form: a writable UI, the CSRF token (checked by the
/// guard), a recent passkey confirmation, never the UI's own site, the
/// config's own validation, the hub's update with history, and an audit
/// line. The form's fingerprint must match the rules the change is applied
/// to, so a page drawn before another change can't act on the wrong rule.
/// `parse` turns the posted form into the change, and says what to draw
/// again if it isn't saved.
async fn change_rules(
    s: AppState,
    ctx: Ctx,
    name: String,
    body: Bytes,
    parse: impl FnOnce(&[(String, String)]) -> (Result<Change, String>, Redraw),
) -> Response {
    let b = match backend(&s, &ctx) {
        Ok(b) => b,
        Err(r) => return *r,
    };
    if let Some(r) = ui_site_refusal(&s, &ctx, &name) {
        return r;
    }
    if let Some(r) = step_up_needed(&s, &ctx) {
        return r;
    }
    let p = forms::pairs(&body);
    let fp = forms::field(&p, "fp").to_owned();
    let (change, what) = parse(&p);
    let cfg = s.config();
    let (site, r) = match find_redirect_site(&s, &ctx, &cfg, &name) {
        Ok(found) => found,
        Err(resp) => return *resp,
    };
    if redirects::fingerprint(r) != fp {
        return rules_conflict(&s, &ctx, &name, redirects::STALE);
    }
    let change = match change {
        Ok(change) => change,
        Err(e) => return redraw(&s, &ctx, site, r, &fp, what, &e),
    };
    if let Some(n) = change.rule()
        && !(1..=r.rules.len()).contains(&n)
    {
        return no_rule(&s, &ctx, &name, &n.to_string());
    }
    // Validate on a copy first, so the form can show the error.
    let mut next = (*cfg).clone();
    let shown = match redirects::edit(&mut next, &name, &fp, change.clone()).and_then(|shown| {
        next.validate()?;
        Ok(shown)
    }) {
        Ok(shown) => shown,
        Err(e) => return redraw(&s, &ctx, site, r, &fp, what, &format!("{e:#}")),
    };
    let (action, target) = (change.action(), change.target(&name));
    let (n, f) = (name.clone(), fp.clone());
    let edit = guarded(move |c: &mut Config| redirects::edit(c, &n, &f, change).map(|_| ()));
    match edit_config(&s, &ctx, &b, action, &target, edit).await {
        Ok(_) => {
            audit(&s, &ctx, action, &target, "ok", None);
            let base = format!("/sites/{}/redirects", forms::urlencode(&name));
            Redirect::to(&match shown {
                Some(n) => format!("{base}#rule-{n}"),
                None => base,
            })
            .into_response()
        }
        Err(EditError::Busy(r)) => r,
        Err(EditError::Failed(e)) => {
            audit(&s, &ctx, action, &target, &format!("refused: {e:#}"), None);
            match e.downcast_ref::<Conflict>() {
                Some(c) => rules_conflict(&s, &ctx, &name, &c.0),
                None => redraw(&s, &ctx, site, r, &fp, what, &format!("{e:#}")),
            }
        }
    }
}

// ------------------------------------------------------- cloudflare, rollback

pub async fn apply(State(s): State<AppState>, Extension(ctx): Extension<Ctx>, body: Bytes) -> Response {
    let p = forms::pairs(&body);
    let connector = forms::field(&p, "connector").to_owned();
    let cfg = s.config();
    if connector != crate::config::HUB && !cfg.connectors.iter().any(|c| c.name == connector) {
        return message(
            &s,
            &ctx,
            StatusCode::BAD_REQUEST,
            "Unknown connector",
            &format!("{connector:?} isn't in the config."),
        );
    }
    let tunnel_only = !forms::field(&p, "tunnel_only").is_empty();
    let hosts: Vec<String> = forms::all(&p, "host").into_iter().map(str::to_owned).collect();
    if !tunnel_only && hosts.is_empty() {
        return message(
            &s,
            &ctx,
            StatusCode::BAD_REQUEST,
            "Nothing chosen",
            "Tick the hostnames to change, or choose “tunnel and ingress only”.",
        );
    }
    start(&s, &ctx, Action::Apply { connector, hosts, tunnel_only }).await
}

pub async fn restore(State(s): State<AppState>, Extension(ctx): Extension<Ctx>, body: Bytes) -> Response {
    let p = forms::pairs(&body);
    let file = forms::field(&p, "file");
    // Only a plain file name inside the rollback directory.
    let plain = !file.is_empty()
        && file.ends_with(".json")
        && !file.contains('/')
        && !file.contains('\\')
        && !file.starts_with('.');
    let path = s.rollback_dir.join(file);
    if !plain || !path.is_file() {
        return message(&s, &ctx, StatusCode::NOT_FOUND, "No such rollback file", "Pick one from the Rollback page.");
    }
    // Not for the UI's own hostname (an unreadable file fails in the job).
    let host = std::fs::read(&path)
        .ok()
        .and_then(|b| serde_json::from_slice::<crate::cloudflare::RollbackFile>(&b).ok())
        .map(|rb| rb.host);
    if s.writable() && host.is_some() && host.as_deref() == s.config().ui.public_host.as_deref() {
        return ui_refusal(&s, &ctx, &format!("ttp cloudflare rollback {}", path.display()));
    }
    start(&s, &ctx, Action::Rollback { file: path }).await
}

// ----------------------------------------------------------------- connectors

pub async fn connectors_page(State(s): State<AppState>, Extension(ctx): Extension<Ctx>) -> Response {
    html(pages::connectors(&chrome(&s, &ctx), &s.config(), None))
}

pub async fn add_connector(State(s): State<AppState>, Extension(ctx): Extension<Ctx>, body: Bytes) -> Response {
    let b = match backend(&s, &ctx) {
        Ok(b) => b,
        Err(r) => return *r,
    };
    if let Some(r) = step_up_needed(&s, &ctx) {
        return r;
    }
    let p = forms::pairs(&body);
    let name = forms::field(&p, "name").trim().to_owned();
    let description = Some(forms::field(&p, "description").trim().to_owned()).filter(|d| !d.is_empty());
    let cfg = s.config();
    // A double submit finds it already there.
    if cfg.connectors.iter().any(|c| c.name == name && c.description == description) {
        return Redirect::to("/connectors").into_response();
    }
    let mut next = (*cfg).clone();
    next.connectors.push(Connector { name: name.clone(), description: description.clone() });
    if let Err(e) = next.validate() {
        return (
            StatusCode::UNPROCESSABLE_ENTITY,
            Html(pages::connectors(&chrome(&s, &ctx), &cfg, Some(&format!("{e:#}"))).into_string()),
        )
            .into_response();
    }
    let n = name.clone();
    let edit = guarded(move |c: &mut Config| {
        c.connectors.push(Connector { name: n, description });
        Ok(())
    });
    match edit_config(&s, &ctx, &b, "connector.add", &name, edit).await {
        Ok(_) => {
            audit(&s, &ctx, "connector.add", &name, "ok", None);
            s.invalidate_cloudflare().await;
            Redirect::to("/connectors").into_response()
        }
        Err(EditError::Busy(r)) => r,
        Err(EditError::Failed(e)) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            Html(pages::connectors(&chrome(&s, &ctx), &cfg, Some(&format!("{e:#}"))).into_string()),
        )
            .into_response(),
    }
}

/// The bundle holds the connector's tunnel token, so it needs a fresh
/// passkey confirmation and is never cached.
pub async fn connector_bundle(
    State(s): State<AppState>,
    Extension(ctx): Extension<Ctx>,
    Path(name): Path<String>,
) -> Response {
    let b = match backend(&s, &ctx) {
        Ok(b) => b,
        Err(r) => return *r,
    };
    if let Some(r) = step_up_needed(&s, &ctx) {
        return r;
    }
    if !s.config().connectors.iter().any(|c| c.name == name) {
        return message(
            &s,
            &ctx,
            StatusCode::NOT_FOUND,
            "No such connector",
            &format!("{name:?} isn't in the config."),
        );
    }
    match b.connector_bundle(&name).await {
        Ok(files) => {
            audit(&s, &ctx, "connector.bundle", &name, "downloaded", None);
            let files: Vec<(String, Vec<u8>, u32)> = files
                .into_iter()
                .map(|(n, data)| {
                    let private = n.ends_with(".env") || n.ends_with(".token") || n.starts_with('.');
                    (n, data, if private { 0o600 } else { 0o644 })
                })
                .collect();
            let dir = format!("ttp-connector-{name}");
            (
                [
                    (header::CONTENT_TYPE, "application/x-tar".to_owned()),
                    (header::CONTENT_DISPOSITION, format!("attachment; filename=\"{dir}.tar\"")),
                    (header::CACHE_CONTROL, "no-store".to_owned()),
                ],
                tar::pack(&dir, &files),
            )
                .into_response()
        }
        Err(e) => {
            audit(&s, &ctx, "connector.bundle", &name, &format!("failed: {e:#}"), None);
            message(&s, &ctx, StatusCode::BAD_GATEWAY, "Couldn't make the bundle", &format!("{e:#}"))
        }
    }
}

// ----------------------------------------------------------------- jobs

pub async fn jobs_page(State(s): State<AppState>, Extension(ctx): Extension<Ctx>) -> Response {
    let jobs = s.backend.as_ref().map(|b| b.jobs()).unwrap_or_default();
    html(pages::jobs(&chrome(&s, &ctx), &jobs))
}

pub async fn job_page(State(s): State<AppState>, Extension(ctx): Extension<Ctx>, Path(id): Path<String>) -> Response {
    match s.backend.as_ref().and_then(|b| b.job(&id)) {
        Some(job) => html(pages::job(&chrome(&s, &ctx), &job)),
        None => message(&s, &ctx, StatusCode::NOT_FOUND, "No such job", "It may have been forgotten after a restart."),
    }
}

/// Server-sent events: the lines so far, then live lines, then `done`.
pub async fn job_events(State(s): State<AppState>, Path(id): Path<String>) -> Response {
    let Some(b) = s.backend.clone() else { return StatusCode::NOT_FOUND.into_response() };
    // Subscribe before taking the snapshot, so no line falls in between.
    let rx = b.subscribe(&id);
    let Some(job) = b.job(&id) else { return StatusCode::NOT_FOUND.into_response() };
    let mut first: Vec<Event> = job.lines.iter().map(|l| Event::default().event("line").data(l)).collect();
    let finished = job.state != JobState::Running;
    if finished {
        first.push(done_event(job.state == JobState::Succeeded, job.summary.as_deref().unwrap_or("")));
    }
    let live: std::pin::Pin<Box<dyn Stream<Item = Event> + Send>> = match (rx, finished) {
        (Some(rx), false) => Box::pin(stream::unfold(Some(rx), |rx| async move {
            let mut rx = rx?;
            loop {
                match rx.recv().await {
                    Ok(JobEvent::Line(l)) => return Some((Event::default().event("line").data(l), Some(rx))),
                    Ok(JobEvent::Done(state)) => {
                        let (ok, summary) = match state {
                            crate::jobs::JobState::Running => continue,
                            crate::jobs::JobState::Succeeded(s) => (true, s),
                            crate::jobs::JobState::Failed(s) => (false, s),
                        };
                        return Some((done_event(ok, &summary), None));
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => return None,
                }
            }
        })),
        _ => Box::pin(stream::empty()),
    };
    let events = stream::iter(first).chain(live).map(Ok::<_, Infallible>);
    Sse::new(events).keep_alive(KeepAlive::default()).into_response()
}

fn done_event(ok: bool, summary: &str) -> Event {
    Event::default().event("done").data(serde_json::json!({ "ok": ok, "summary": summary }).to_string())
}

pub async fn activity_page(State(s): State<AppState>, Extension(ctx): Extension<Ctx>) -> Response {
    let audit = s.audit.clone();
    let auth = s.auth.clone();
    let (entries, passkeys) =
        tokio::task::spawn_blocking(move || (audit.recent(500), auth.passkeys())).await.unwrap_or_default();
    let ignored = s.limits.unknown_flows.load(std::sync::atomic::Ordering::Relaxed);
    html(pages::activity(&chrome(&s, &ctx), &entries, &passkeys, ignored))
}
