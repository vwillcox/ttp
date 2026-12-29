//! Signing in to the UI with a passkey.
//!
//! - Passkeys are stored per relying-party ID (the hostname the UI was opened
//!   on: `localhost` or `ui.public_host`) in `<data dir>/ttp/ui/passkeys.json`,
//!   owner-only. A passkey made on one hostname doesn't work on another.
//! - The first passkey (and any later one) is enrolled with a one-time code
//!   from `ttp ui enroll`, valid for 10 minutes and for one passkey. Only the
//!   code's SHA-256 is stored, in `<data dir>/ttp/ui/enroll.json`; five wrong
//!   guesses burn it.
//! - Sessions live in memory (a restart signs everyone out), are bound to
//!   the origin they were made on and, on the public hostname, to the
//!   Cloudflare Access identity. They end after 30 idle minutes (15 on
//!   loopback) or 12 hours.
//! - Every action that changes something needs a passkey confirmation from
//!   the last 5 minutes (step-up); signing in counts as one.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use webauthn_rs::prelude::{
    CreationChallengeResponse, Passkey, PasskeyAuthentication, PasskeyRegistration, PublicKeyCredential,
    RegisterPublicKeyCredential, RequestChallengeResponse, Url, Uuid, Webauthn, WebauthnBuilder,
};

use super::store;

/// Idle limit on the public hostname (behind Cloudflare Access).
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(30 * 60);
/// Idle limit on loopback, where any local program can make requests.
pub const IDLE_TIMEOUT_LOOPBACK: Duration = Duration::from_secs(15 * 60);
pub const MAX_SESSION: Duration = Duration::from_secs(12 * 60 * 60);
pub const STEP_UP_WINDOW: Duration = Duration::from_secs(5 * 60);
pub const ENROL_TTL: Duration = Duration::from_secs(10 * 60);
const FLOW_TTL: Duration = Duration::from_secs(3 * 60);
/// Sign-ins, enrolments and confirmations in progress at once. When full,
/// new ones are refused (not evicted, so a flood can't cancel a real one).
const MAX_FLOWS: usize = 64;
const MAX_ENROL_ATTEMPTS: u32 = 5;
/// Crockford base32: no I, L, O or U, so codes are easy to read out.
const CODE_ALPHABET: &[u8] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// A finish naming a challenge that doesn't exist: made up, already used
/// or expired. Callers count these rather than log each one.
#[derive(Debug)]
pub struct UnknownFlow;

impl std::fmt::Display for UnknownFlow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("this sign-in attempt expired; try again")
    }
}

impl std::error::Error for UnknownFlow {}

/// The relying party for a request: the hostname it was made to, and the
/// origin the browser will report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rp {
    pub id: String,
    pub origin: String,
}

impl Rp {
    fn webauthn(&self) -> Result<Webauthn> {
        let origin = Url::parse(&self.origin).with_context(|| format!("bad origin {:?}", self.origin))?;
        WebauthnBuilder::new(&self.id, &origin)
            .map_err(|e| anyhow!("passkeys can't be used on {:?}: {e}", self.id))?
            .rp_name("ttp")
            .build()
            .map_err(|e| anyhow!("setting up passkeys: {e}"))
    }
}

#[derive(Debug, Clone)]
pub struct Session {
    pub id: String,
    pub csrf: String,
    pub origin: String,
    pub passkey: String,
    pub access_email: Option<String>,
    created: Instant,
    last_seen: Instant,
    stepped_up: Instant,
}

impl Session {
    pub fn stepped_up_recently(&self) -> bool {
        self.stepped_up.elapsed() < STEP_UP_WINDOW
    }

    /// Seconds left of the current passkey confirmation (0 if none).
    pub fn step_up_left(&self) -> u64 {
        STEP_UP_WINDOW.saturating_sub(self.stepped_up.elapsed()).as_secs()
    }

    fn idle_limit(&self) -> Duration {
        idle_limit(&self.origin)
    }

    fn expired(&self) -> bool {
        self.created.elapsed() >= MAX_SESSION || self.last_seen.elapsed() >= self.idle_limit()
    }
}

/// Sessions on plain-HTTP loopback origins idle out sooner.
pub fn idle_limit(origin: &str) -> Duration {
    if origin.starts_with("https://") { IDLE_TIMEOUT } else { IDLE_TIMEOUT_LOOPBACK }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredPasskey {
    name: String,
    created: u64,
    #[serde(default)]
    last_used: Option<u64>,
    passkey: Passkey,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct PasskeyStore {
    #[serde(default)]
    user_id: Option<Uuid>,
    /// Relying-party ID → its passkeys.
    #[serde(default)]
    rps: BTreeMap<String, Vec<StoredPasskey>>,
}

/// A passkey as listed in the UI (never the key itself).
#[derive(Debug, Clone)]
pub struct PasskeyInfo {
    pub rp_id: String,
    pub name: String,
    pub created: u64,
    pub last_used: Option<u64>,
}

#[derive(Debug, Serialize, Deserialize)]
struct Enrolment {
    sha256: String,
    name: String,
    expires: u64,
    #[serde(default)]
    attempts: u32,
}

enum FlowKind {
    Enrol { state: PasskeyRegistration, code_sha256: String, name: String },
    Login { state: PasskeyAuthentication },
    StepUp { state: PasskeyAuthentication, session: String },
}

struct Flow {
    created: Instant,
    rp: Rp,
    kind: FlowKind,
}

pub struct Auth {
    dir: PathBuf,
    sessions: Mutex<HashMap<String, Session>>,
    flows: Mutex<HashMap<String, Flow>>,
    /// Serialises read-modify-write of the passkey and enrolment files.
    files: Mutex<()>,
}

/// Make a one-time enrolment code (for `ttp ui enroll`). Replaces any
/// earlier code. Returns the code to show once.
pub fn create_enrolment(data_dir: &Path, name: &str) -> Result<String> {
    let name = name.trim();
    if name.is_empty() || name.len() > 64 || name.chars().any(char::is_control) {
        bail!("the passkey label must be 1 to 64 printable characters");
    }
    let raw = store::random_bytes(16);
    let code: String = raw.iter().map(|b| CODE_ALPHABET[(*b as usize) % 32] as char).collect();
    let e = Enrolment {
        sha256: store::sha256_hex(code.as_bytes()),
        name: name.to_owned(),
        expires: store::now_unix() + ENROL_TTL.as_secs(),
        attempts: 0,
    };
    store::write_private(&enrol_path(data_dir), &serde_json::to_vec_pretty(&e)?)?;
    Ok(format!("{}-{}-{}-{}", &code[0..4], &code[4..8], &code[8..12], &code[12..16]))
}

fn enrol_path(data_dir: &Path) -> PathBuf {
    data_dir.join("ui").join("enroll.json")
}

fn normalize_code(code: &str) -> String {
    code.chars().filter(|c| c.is_ascii_alphanumeric()).map(|c| c.to_ascii_uppercase()).collect()
}

impl Auth {
    pub fn new(data_dir: &Path) -> Auth {
        Auth { dir: data_dir.to_owned(), sessions: Mutex::default(), flows: Mutex::default(), files: Mutex::default() }
    }

    fn passkeys_path(&self) -> PathBuf {
        self.dir.join("ui").join("passkeys.json")
    }

    fn load(&self) -> Result<PasskeyStore> {
        match std::fs::read(self.passkeys_path()) {
            Ok(b) => serde_json::from_slice(&b).context("reading passkeys.json"),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(PasskeyStore::default()),
            Err(e) => Err(e).context("reading passkeys.json"),
        }
    }

    fn save(&self, s: &PasskeyStore) -> Result<()> {
        store::write_private(&self.passkeys_path(), &serde_json::to_vec_pretty(s)?)
    }

    pub fn has_passkeys(&self, rp_id: &str) -> bool {
        self.load().map(|s| s.rps.get(rp_id).is_some_and(|v| !v.is_empty())).unwrap_or(false)
    }

    pub fn passkeys(&self) -> Vec<PasskeyInfo> {
        let Ok(s) = self.load() else { return Vec::new() };
        s.rps
            .iter()
            .flat_map(|(rp, list)| {
                list.iter().map(move |p| PasskeyInfo {
                    rp_id: rp.clone(),
                    name: p.name.clone(),
                    created: p.created,
                    last_used: p.last_used,
                })
            })
            .collect()
    }

    fn new_flow(&self, rp: &Rp, kind: FlowKind) -> Result<String> {
        let id = store::random_hex(16);
        let mut flows = self.flows.lock().unwrap();
        flows.retain(|_, f| f.created.elapsed() < FLOW_TTL);
        if flows.len() >= MAX_FLOWS {
            bail!("too many sign-ins in progress; try again in a few minutes");
        }
        flows.insert(id.clone(), Flow { created: Instant::now(), rp: rp.clone(), kind });
        Ok(id)
    }

    /// Take a flow: single use, unexpired, and for the same relying party.
    fn take_flow(&self, id: &str, rp: &Rp) -> Result<FlowKind> {
        let f = self.flows.lock().unwrap().remove(id).ok_or(UnknownFlow)?;
        if f.created.elapsed() >= FLOW_TTL {
            return Err(UnknownFlow.into());
        }
        if f.rp != *rp {
            bail!("this sign-in attempt was started on another address");
        }
        Ok(f.kind)
    }

    /// Check an enrolment code without using it up. Wrong guesses count.
    fn check_code(&self, code: &str) -> Result<Enrolment> {
        let path = enrol_path(&self.dir);
        let mut e: Enrolment = match std::fs::read(&path) {
            Ok(b) => serde_json::from_slice(&b).context("reading enroll.json")?,
            Err(_) => bail!("no enrolment code is waiting: run `ttp ui enroll` on the hub first"),
        };
        if store::now_unix() >= e.expires {
            let _ = std::fs::remove_file(&path);
            bail!("the enrolment code has expired: run `ttp ui enroll` again");
        }
        let given = store::sha256_hex(normalize_code(code).as_bytes());
        if !store::ct_eq(given.as_bytes(), e.sha256.as_bytes()) {
            e.attempts += 1;
            if e.attempts >= MAX_ENROL_ATTEMPTS {
                let _ = std::fs::remove_file(&path);
                bail!("wrong code; too many attempts, so the code is cancelled: run `ttp ui enroll` again");
            }
            store::write_private(&path, &serde_json::to_vec_pretty(&e)?)?;
            bail!("wrong enrolment code");
        }
        Ok(e)
    }

    pub fn start_enrol(&self, code: &str, rp: &Rp) -> Result<(String, CreationChallengeResponse)> {
        let _files = self.files.lock().unwrap();
        let enrolment = self.check_code(code)?;
        let mut s = self.load()?;
        let fresh = s.user_id.is_none();
        let user = *s.user_id.get_or_insert_with(Uuid::new_v4);
        if fresh {
            self.save(&s)?;
        }
        let exclude: Vec<_> =
            s.rps.get(&rp.id).map(|v| v.iter().map(|p| p.passkey.cred_id().clone()).collect()).unwrap_or_default();
        let (options, state) = rp
            .webauthn()?
            .start_passkey_registration(user, "ttp", "ttp administrator", Some(exclude))
            .map_err(|e| anyhow!("starting passkey registration: {e}"))?;
        let flow = self.new_flow(rp, FlowKind::Enrol { state, code_sha256: enrolment.sha256, name: enrolment.name })?;
        Ok((flow, options))
    }

    /// Finish enrolling; uses up the code. Returns the new passkey's label.
    pub fn finish_enrol(&self, flow: &str, cred: &RegisterPublicKeyCredential, rp: &Rp) -> Result<String> {
        let FlowKind::Enrol { state, code_sha256, name } = self.take_flow(flow, rp)? else {
            bail!("not an enrolment");
        };
        let _files = self.files.lock().unwrap();
        // Single use: the code must still be the one this flow started with.
        let path = enrol_path(&self.dir);
        let current: Option<Enrolment> = std::fs::read(&path).ok().and_then(|b| serde_json::from_slice(&b).ok());
        match current {
            Some(e) if e.sha256 == code_sha256 && store::now_unix() < e.expires => {}
            _ => bail!("the enrolment code was already used or has expired"),
        }
        let passkey = rp.webauthn()?.finish_passkey_registration(cred, &state).map_err(|e| anyhow!("{e}"))?;
        let mut s = self.load()?;
        let list = s.rps.entry(rp.id.clone()).or_default();
        let mut label = name.clone();
        let mut n = 2;
        while list.iter().any(|p| p.name == label) {
            label = format!("{name} ({n})");
            n += 1;
        }
        list.push(StoredPasskey { name: label.clone(), created: store::now_unix(), last_used: None, passkey });
        self.save(&s)?;
        std::fs::remove_file(&path).context("using up the enrolment code")?;
        Ok(label)
    }

    fn start_assertion(&self, rp: &Rp) -> Result<(RequestChallengeResponse, PasskeyAuthentication)> {
        let keys: Vec<Passkey> =
            self.load()?.rps.get(&rp.id).map(|v| v.iter().map(|p| p.passkey.clone()).collect()).unwrap_or_default();
        if keys.is_empty() {
            bail!("no passkey is enrolled for {}: run `ttp ui enroll` on the hub, then open /enroll", rp.id);
        }
        rp.webauthn()?.start_passkey_authentication(&keys).map_err(|e| anyhow!("starting sign-in: {e}"))
    }

    pub fn start_login(&self, rp: &Rp) -> Result<(String, RequestChallengeResponse)> {
        let (options, state) = self.start_assertion(rp)?;
        Ok((self.new_flow(rp, FlowKind::Login { state })?, options))
    }

    /// Finish a sign-in; returns the passkey's label.
    pub fn finish_login(&self, flow: &str, cred: &PublicKeyCredential, rp: &Rp) -> Result<String> {
        let FlowKind::Login { state } = self.take_flow(flow, rp)? else { bail!("not a sign-in") };
        self.verify_assertion(&state, cred, rp)
    }

    pub fn start_step_up(&self, session: &Session, rp: &Rp) -> Result<(String, RequestChallengeResponse)> {
        let (options, state) = self.start_assertion(rp)?;
        Ok((self.new_flow(rp, FlowKind::StepUp { state, session: session.id.clone() })?, options))
    }

    pub fn finish_step_up(&self, flow: &str, cred: &PublicKeyCredential, rp: &Rp, session: &Session) -> Result<()> {
        let FlowKind::StepUp { state, session: sid } = self.take_flow(flow, rp)? else { bail!("not a confirmation") };
        if sid != session.id {
            bail!("this confirmation belongs to another session");
        }
        self.verify_assertion(&state, cred, rp)?;
        if let Some(s) = self.sessions.lock().unwrap().get_mut(&session.id) {
            s.stepped_up = Instant::now();
        }
        Ok(())
    }

    fn verify_assertion(&self, state: &PasskeyAuthentication, cred: &PublicKeyCredential, rp: &Rp) -> Result<String> {
        let result = rp.webauthn()?.finish_passkey_authentication(cred, state).map_err(|e| anyhow!("{e}"))?;
        let _files = self.files.lock().unwrap();
        let mut s = self.load()?;
        let list = s.rps.get_mut(&rp.id).ok_or_else(|| anyhow!("no passkeys for {}", rp.id))?;
        let p = list
            .iter_mut()
            .find(|p| p.passkey.cred_id() == result.cred_id())
            .ok_or_else(|| anyhow!("that passkey is no longer enrolled"))?;
        p.passkey.update_credential(&result);
        p.last_used = Some(store::now_unix());
        let name = p.name.clone();
        self.save(&s)?;
        Ok(name)
    }

    pub fn create_session(&self, origin: &str, passkey: &str, access_email: Option<&str>) -> Session {
        let now = Instant::now();
        let s = Session {
            id: store::random_hex(32),
            csrf: store::random_hex(32),
            origin: origin.to_owned(),
            passkey: passkey.to_owned(),
            access_email: access_email.map(str::to_owned),
            created: now,
            last_seen: now,
            stepped_up: now,
        };
        let mut sessions = self.sessions.lock().unwrap();
        sessions.retain(|_, s| !s.expired());
        sessions.insert(s.id.clone(), s.clone());
        s
    }

    /// The session for a cookie value, if it is current and was made on this
    /// origin by this Access identity. Refreshes its idle timer.
    pub fn session(&self, id: &str, origin: &str, access_email: Option<&str>) -> Option<Session> {
        let mut sessions = self.sessions.lock().unwrap();
        let s = sessions.get_mut(id)?;
        if s.expired() || s.origin != origin || s.access_email.as_deref() != access_email {
            sessions.remove(id);
            return None;
        }
        s.last_seen = Instant::now();
        Some(s.clone())
    }

    pub fn end_session(&self, id: &str) {
        self.sessions.lock().unwrap().remove(id);
    }

    #[cfg(test)]
    pub fn age_session(&self, id: &str, by: Duration) {
        if let Some(s) = self.sessions.lock().unwrap().get_mut(id) {
            s.last_seen -= by;
            s.stepped_up -= by;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rp() -> Rp {
        Rp { id: "localhost".into(), origin: "http://localhost:7080".into() }
    }

    #[test]
    fn enrolment_codes_are_hashed_single_use_and_limited() {
        let d = tempfile::tempdir().unwrap();
        let code = create_enrolment(d.path(), "laptop").unwrap();
        assert_eq!(code.len(), 19);
        let stored = std::fs::read_to_string(enrol_path(d.path())).unwrap();
        assert!(!stored.contains(&normalize_code(&code)), "only the hash is stored");
        let auth = Auth::new(d.path());
        // Lower case and missing dashes are fine.
        let (flow, opts) = auth.start_enrol(&code.to_lowercase().replace('-', ""), &rp()).unwrap();
        assert!(!flow.is_empty() && serde_json::to_string(&opts).unwrap().contains("publicKey"));
        // Five wrong guesses cancel the code.
        for i in 0..MAX_ENROL_ATTEMPTS {
            let err = auth.start_enrol("WRONG-CODE-0000-0000", &rp()).unwrap_err().to_string();
            assert!(err.contains("wrong"), "attempt {i}: {err}");
        }
        assert!(auth.start_enrol(&code, &rp()).unwrap_err().to_string().contains("no enrolment code"));
    }

    #[test]
    fn enrolment_codes_expire() {
        let d = tempfile::tempdir().unwrap();
        let code = create_enrolment(d.path(), "laptop").unwrap();
        let path = enrol_path(d.path());
        let mut e: Enrolment = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        e.expires = store::now_unix() - 1;
        std::fs::write(&path, serde_json::to_vec(&e).unwrap()).unwrap();
        assert!(Auth::new(d.path()).start_enrol(&code, &rp()).unwrap_err().to_string().contains("expired"));
        assert!(!path.exists());
    }

    #[test]
    fn flows_are_single_use_and_bound_to_the_origin() {
        let d = tempfile::tempdir().unwrap();
        let code = create_enrolment(d.path(), "laptop").unwrap();
        let auth = Auth::new(d.path());
        let (flow, _) = auth.start_enrol(&code, &rp()).unwrap();
        let other = Rp { id: "localhost".into(), origin: "http://localhost:9999".into() };
        assert!(auth.take_flow(&flow, &other).is_err(), "another origin");
        assert!(auth.take_flow(&flow, &rp()).is_err(), "already taken");
    }

    #[test]
    fn login_needs_an_enrolled_passkey() {
        let d = tempfile::tempdir().unwrap();
        let err = Auth::new(d.path()).start_login(&rp()).unwrap_err().to_string();
        assert!(err.contains("ttp ui enroll"), "{err}");
    }

    #[test]
    fn sessions_are_bound_and_expire() {
        let d = tempfile::tempdir().unwrap();
        let auth = Auth::new(d.path());
        let s = auth.create_session("https://ttp.example.com", "phone", Some("you@example.com"));
        assert!(auth.session(&s.id, "https://ttp.example.com", Some("you@example.com")).is_some());
        assert!(auth.session(&s.id, "https://ttp.example.com", Some("other@example.com")).is_none());
        assert!(auth.session(&s.id, "https://ttp.example.com", Some("you@example.com")).is_none(), "mismatch ends it");
        let s = auth.create_session("http://localhost:7080", "laptop", None);
        assert!(s.stepped_up_recently());
        auth.age_session(&s.id, STEP_UP_WINDOW);
        assert!(!auth.session(&s.id, "http://localhost:7080", None).unwrap().stepped_up_recently());
        auth.age_session(&s.id, IDLE_TIMEOUT);
        assert!(auth.session(&s.id, "http://localhost:7080", None).is_none(), "idle too long");
        assert!(Rp { id: "127.0.0.1".into(), origin: "http://127.0.0.1:7080".into() }.webauthn().is_err());
    }

    #[test]
    fn loopback_sessions_idle_out_sooner() {
        let d = tempfile::tempdir().unwrap();
        let auth = Auth::new(d.path());
        let local = auth.create_session("http://localhost:7080", "laptop", None);
        let public = auth.create_session("https://ttp.example.com", "laptop", Some("you@example.com"));
        let sixteen = Duration::from_secs(16 * 60);
        auth.age_session(&local.id, sixteen);
        auth.age_session(&public.id, sixteen);
        assert!(auth.session(&local.id, "http://localhost:7080", None).is_none(), "15 minutes on loopback");
        assert!(auth.session(&public.id, "https://ttp.example.com", Some("you@example.com")).is_some());
        assert_eq!(idle_limit("http://127.0.0.1:7080"), IDLE_TIMEOUT_LOOPBACK);
    }

    #[test]
    fn challenge_slots_are_limited_not_recycled() {
        let d = tempfile::tempdir().unwrap();
        let code = create_enrolment(d.path(), "laptop").unwrap();
        let auth = Auth::new(d.path());
        let (first, _) = auth.start_enrol(&code, &rp()).unwrap();
        for _ in 1..MAX_FLOWS {
            auth.start_enrol(&code, &rp()).unwrap();
        }
        let err = auth.start_enrol(&code, &rp()).unwrap_err().to_string();
        assert!(err.contains("too many sign-ins"), "{err}");
        assert!(auth.take_flow(&first, &rp()).is_ok(), "the oldest one was not evicted");
    }
}
