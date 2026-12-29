//! Sign-in, enrolment, step-up and sign-out handlers.

use axum::Json;
use axum::extract::{Extension, Query, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};
use serde::Deserialize;
use serde_json::json;
use webauthn_rs::prelude::{PublicKeyCredential, RegisterPublicKeyCredential};

use super::audit::Entry;
use super::auth::UnknownFlow;
use super::limit::{Verdict, Window};
use super::{AppState, Ctx, html, pages, store};
use std::sync::atomic::Ordering;

#[derive(Deserialize)]
pub struct NextQuery {
    #[serde(default)]
    next: Option<String>,
}

/// Only a local path may be the target after sign-in: exactly one leading
/// '/', and no control character, whitespace or backslash (browsers drop
/// tabs and newlines and read '\\' as '/', which can turn "/\t/x" into
/// "//x", another site). Checked as given and percent-decoded once more.
pub fn safe_next(next: Option<&str>) -> String {
    let local = |n: &str| {
        n.starts_with('/')
            && !n.starts_with("//")
            && !n.chars().any(|c| c.is_control() || c.is_whitespace() || c == '\\')
            && !n.starts_with("/login")
    };
    match next {
        Some(n) if local(n) && local(&percent_decode(n)) => n.to_owned(),
        _ => "/".to_owned(),
    }
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let hex = |c: u8| (c as char).to_digit(16);
        if b[i] == b'%'
            && let (Some(h), Some(l)) = (b.get(i + 1).copied().and_then(hex), b.get(i + 2).copied().and_then(hex))
        {
            out.push((h * 16 + l) as u8);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Count a request against `w`. Over the limit: a 429, and one audit line
/// per window at most, so a flood can't push real entries out of the log.
fn limited(s: &AppState, ctx: &Ctx, w: &Window, action: &str, what: &str) -> Option<Response> {
    match w.check() {
        Verdict::Allowed => None,
        Verdict::Limited { first } => {
            if first {
                audit(s, ctx, "-", action, "-", "refused: rate limited (more attempts this minute aren't logged)");
            }
            Some(too_many(what))
        }
    }
}

/// A failed finish: unknown challenges are only counted; real failures
/// (a challenge we issued) are logged.
fn finish_failed(s: &AppState, ctx: &Ctx, who: &str, action: &str, e: &anyhow::Error) {
    if e.downcast_ref::<UnknownFlow>().is_some() {
        s.limits.unknown_flows.fetch_add(1, Ordering::Relaxed);
    } else {
        audit(s, ctx, who, action, "-", &format!("failed: {e:#}"));
    }
}

fn too_many(what: &str) -> Response {
    json_error(
        StatusCode::TOO_MANY_REQUESTS,
        format!("too many {what} in the last minute; wait a minute and try again"),
    )
}

fn json_error(status: StatusCode, msg: impl std::fmt::Display) -> Response {
    (status, Json(json!({ "error": msg.to_string() }))).into_response()
}

fn audit(s: &AppState, ctx: &Ctx, passkey: &str, action: &str, target: &str, outcome: &str) {
    s.audit.record(Entry {
        time: store::now_unix(),
        passkey: passkey.to_owned(),
        access_email: ctx.access_email.clone(),
        action: action.into(),
        target: target.into(),
        outcome: outcome.into(),
        job: None,
    });
}

pub async fn login_page(
    State(s): State<AppState>,
    Extension(ctx): Extension<Ctx>,
    Query(q): Query<NextQuery>,
) -> Response {
    if ctx.session.is_some() {
        return Redirect::to(&safe_next(q.next.as_deref())).into_response();
    }
    let enrolled = ctx.rp.as_ref().map(|rp| s.auth.has_passkeys(&rp.id));
    let port = ctx.origin.rsplit_once(':').map(|(_, p)| p.to_owned()).filter(|p| p.bytes().all(|b| b.is_ascii_digit()));
    html(pages::login(&ctx, enrolled, port.as_deref(), &safe_next(q.next.as_deref())))
}

pub async fn enrol_page(Extension(ctx): Extension<Ctx>) -> Response {
    html(pages::enrol(&ctx))
}

#[derive(Deserialize)]
pub struct EnrolStart {
    code: String,
}

pub async fn enrol_start(
    State(s): State<AppState>,
    Extension(ctx): Extension<Ctx>,
    Json(body): Json<EnrolStart>,
) -> Response {
    let Some(rp) = ctx.rp.clone() else {
        return json_error(StatusCode::BAD_REQUEST, "passkeys need a hostname: open the UI at http://localhost");
    };
    if let Some(r) = limited(&s, &ctx, &s.limits.enrol, "passkey.enrol", "enrolment attempts") {
        return r;
    }
    let auth = s.auth.clone();
    let result = tokio::task::spawn_blocking(move || auth.start_enrol(&body.code, &rp)).await;
    match result {
        Ok(Ok((flow, options))) => Json(json!({ "flow": flow, "options": options })).into_response(),
        Ok(Err(e)) => {
            audit(&s, &ctx, "-", "passkey.enrol", "-", &format!("refused: {e:#}"));
            json_error(StatusCode::BAD_REQUEST, format!("{e:#}"))
        }
        Err(e) => json_error(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

#[derive(Deserialize)]
pub struct EnrolFinish {
    flow: String,
    credential: RegisterPublicKeyCredential,
}

pub async fn enrol_finish(
    State(s): State<AppState>,
    Extension(ctx): Extension<Ctx>,
    Json(body): Json<EnrolFinish>,
) -> Response {
    let Some(rp) = ctx.rp.clone() else { return json_error(StatusCode::BAD_REQUEST, "no relying party") };
    if let Some(r) = limited(&s, &ctx, &s.limits.finish, "passkey.enrol", "enrolment attempts") {
        return r;
    }
    let auth = s.auth.clone();
    let result = tokio::task::spawn_blocking(move || auth.finish_enrol(&body.flow, &body.credential, &rp)).await;
    match result {
        Ok(Ok(name)) => {
            audit(&s, &ctx, &name, "passkey.enrol", ctx.rp.as_ref().map(|r| r.id.as_str()).unwrap_or("-"), "ok");
            signed_in(&s, &ctx, &name, "/")
        }
        Ok(Err(e)) => {
            finish_failed(&s, &ctx, "-", "passkey.enrol", &e);
            json_error(StatusCode::BAD_REQUEST, format!("{e:#}"))
        }
        Err(e) => json_error(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

/// Start a session and tell the page where to go.
fn signed_in(s: &AppState, ctx: &Ctx, passkey: &str, next: &str) -> Response {
    let session = s.auth.create_session(&ctx.origin, passkey, ctx.access_email.as_deref());
    ([(header::SET_COOKIE, ctx.session_cookie(&session.id))], Json(json!({ "ok": true, "next": next }))).into_response()
}

pub async fn login_start(State(s): State<AppState>, Extension(ctx): Extension<Ctx>) -> Response {
    let Some(rp) = ctx.rp.clone() else {
        return json_error(StatusCode::BAD_REQUEST, "passkeys need a hostname: open the UI at http://localhost");
    };
    if let Some(r) = limited(&s, &ctx, &s.limits.sign_in, "login", "sign-in attempts") {
        return r;
    }
    let auth = s.auth.clone();
    match tokio::task::spawn_blocking(move || auth.start_login(&rp)).await {
        Ok(Ok((flow, options))) => Json(json!({ "flow": flow, "options": options })).into_response(),
        Ok(Err(e)) => json_error(StatusCode::CONFLICT, format!("{e:#}")),
        Err(e) => json_error(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

#[derive(Deserialize)]
pub struct AssertionFinish {
    flow: String,
    credential: PublicKeyCredential,
    #[serde(default)]
    next: Option<String>,
}

pub async fn login_finish(
    State(s): State<AppState>,
    Extension(ctx): Extension<Ctx>,
    Json(body): Json<AssertionFinish>,
) -> Response {
    let Some(rp) = ctx.rp.clone() else { return json_error(StatusCode::BAD_REQUEST, "no relying party") };
    if let Some(r) = limited(&s, &ctx, &s.limits.finish, "login", "sign-in attempts") {
        return r;
    }
    let auth = s.auth.clone();
    let (flow, cred) = (body.flow, body.credential);
    match tokio::task::spawn_blocking(move || auth.finish_login(&flow, &cred, &rp)).await {
        Ok(Ok(name)) => {
            audit(&s, &ctx, &name, "login", &ctx.origin, "ok");
            signed_in(&s, &ctx, &name, &safe_next(body.next.as_deref()))
        }
        Ok(Err(e)) => {
            finish_failed(&s, &ctx, "-", "login", &e);
            json_error(StatusCode::UNAUTHORIZED, format!("{e:#}"))
        }
        Err(e) => json_error(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

pub async fn step_up_start(State(s): State<AppState>, Extension(ctx): Extension<Ctx>) -> Response {
    let (Some(rp), Some(session)) = (ctx.rp.clone(), ctx.session.clone()) else {
        return json_error(StatusCode::BAD_REQUEST, "sign in on a hostname first");
    };
    if let Some(r) = limited(&s, &ctx, &s.limits.sign_in, "step-up", "sign-in attempts") {
        return r;
    }
    let auth = s.auth.clone();
    match tokio::task::spawn_blocking(move || auth.start_step_up(&session, &rp)).await {
        Ok(Ok((flow, options))) => Json(json!({ "flow": flow, "options": options })).into_response(),
        Ok(Err(e)) => json_error(StatusCode::CONFLICT, format!("{e:#}")),
        Err(e) => json_error(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

pub async fn step_up_finish(
    State(s): State<AppState>,
    Extension(ctx): Extension<Ctx>,
    Json(body): Json<AssertionFinish>,
) -> Response {
    let (Some(rp), Some(session)) = (ctx.rp.clone(), ctx.session.clone()) else {
        return json_error(StatusCode::BAD_REQUEST, "sign in on a hostname first");
    };
    if let Some(r) = limited(&s, &ctx, &s.limits.finish, "step-up", "sign-in attempts") {
        return r;
    }
    let auth = s.auth.clone();
    let (flow, cred) = (body.flow, body.credential);
    match tokio::task::spawn_blocking(move || auth.finish_step_up(&flow, &cred, &rp, &session)).await {
        Ok(Ok(())) => Json(json!({ "ok": true })).into_response(),
        Ok(Err(e)) => {
            let who = ctx.session.as_ref().map(|s| s.passkey.clone()).unwrap_or_default();
            finish_failed(&s, &ctx, &who, "step-up", &e);
            json_error(StatusCode::UNAUTHORIZED, format!("{e:#}"))
        }
        Err(e) => json_error(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

pub async fn logout(State(s): State<AppState>, Extension(ctx): Extension<Ctx>) -> Response {
    if let Some(session) = &ctx.session {
        s.auth.end_session(&session.id);
        audit(&s, &ctx, &session.passkey, "logout", &ctx.origin, "ok");
    }
    ([(header::SET_COOKIE, ctx.clear_cookie())], Redirect::to("/login")).into_response()
}

#[cfg(test)]
mod tests {
    #[test]
    fn next_must_be_local() {
        use super::safe_next;
        assert_eq!(safe_next(Some("/sites/new")), "/sites/new");
        for bad in [
            "//evil.example",
            "https://evil.example",
            "/\\evil",
            "/\\evil.example",
            "/\t/evil.example",
            "/\n/evil.example",
            "/ /evil.example",
            "/%09/evil.example",
            "/%2F/evil.example",
            "/%5Cevil.example",
            "/login?next=/",
            "evil",
            "",
        ] {
            assert_eq!(safe_next(Some(bad)), "/", "{bad}");
        }
        assert_eq!(safe_next(None), "/");
        // Encoded once more is still just a path here (browsers don't decode
        // a Location's path), and ordinary encoded paths survive.
        assert_eq!(safe_next(Some("/%2509/evil.example")), "/%2509/evil.example");
        assert_eq!(safe_next(Some("/sites/my%2Dsite/edit")), "/sites/my%2Dsite/edit");
    }
}
