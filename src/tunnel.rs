//! cloudflared supervision on the hub, and setup bundles for connectors on
//! other machines.
//!
//! cloudflared stays a separate program (its edge protocol is Cloudflare's
//! own and changes often). ttp runs it with the tunnel token only in the
//! `TUNNEL_TOKEN` environment variable, never on the command line where any
//! local user could read it with `ps`, and always in strict post-quantum
//! mode: QUIC with `--post-quantum`, so a connection without X25519MLKEM768
//! fails instead of quietly falling back to classical key exchange.

use std::ffi::OsString;
use std::io::Write;
use std::net::{SocketAddr, TcpListener as StdTcpListener};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use bytes::Bytes;
use http_body_util::{BodyExt, Empty};
use hyper_util::rt::TokioIo;
use serde::Deserialize;
use tokio::io::{AsyncBufReadExt, AsyncRead, BufReader};
use tokio::net::TcpStream;
use tokio::process::{Child, Command};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::{debug, error, info, warn};

use crate::secrets::Secret;

/// The cloudflared image connector bundles pin. Bump deliberately.
pub const CLOUDFLARED_IMAGE: &str = "cloudflare/cloudflared:2026.12.2";

/// Metrics address connectors use on their own machine.
pub const CONNECTOR_METRICS: &str = "127.0.0.1:20241";

/// Environment variable that overrides where ttp looks for cloudflared.
pub const BINARY_ENV: &str = "TTP_CLOUDFLARED";

const COMMON_DIRS: &[&str] = &["/opt/homebrew/bin", "/usr/local/bin", "/usr/bin"];

/// Find the cloudflared binary: an explicit path, then `$TTP_CLOUDFLARED`,
/// then `$PATH`, then the usual install locations.
pub fn find_cloudflared(explicit: Option<&Path>) -> Result<PathBuf> {
    locate(explicit, std::env::var_os(BINARY_ENV), std::env::var_os("PATH"), COMMON_DIRS)
}

fn locate(
    explicit: Option<&Path>,
    env_override: Option<OsString>,
    path_var: Option<OsString>,
    common: &[&str],
) -> Result<PathBuf> {
    if let Some(p) = explicit {
        return check_executable(p);
    }
    if let Some(p) = env_override.filter(|p| !p.is_empty()) {
        return check_executable(Path::new(&p)).with_context(|| format!("from ${BINARY_ENV}"));
    }
    let dirs = path_var.iter().flat_map(std::env::split_paths).chain(common.iter().map(PathBuf::from));
    for dir in dirs {
        let candidate = dir.join("cloudflared");
        if is_executable(&candidate) {
            return Ok(candidate);
        }
    }
    bail!(
        "cloudflared is not installed (or not on PATH).\n  \
         macOS:  brew install cloudflared\n  \
         Debian: add Cloudflare's apt repository (https://pkg.cloudflare.com/) \
         and run `sudo apt install cloudflared`\n  \
         Or set ${BINARY_ENV} to its full path."
    )
}

fn check_executable(p: &Path) -> Result<PathBuf> {
    if !p.exists() {
        bail!("{} does not exist", p.display());
    }
    if !is_executable(p) {
        bail!("{} is not an executable file", p.display());
    }
    Ok(p.to_path_buf())
}

fn is_executable(p: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(p) else { return false };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.is_file() && meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        meta.is_file()
    }
}

/// How to run cloudflared.
#[derive(Debug, Clone)]
pub struct Options {
    pub binary: PathBuf,
    /// Loopback address for cloudflared's metrics and `/ready` endpoint.
    pub metrics: SocketAddr,
    /// QUIC with `--post-quantum`: no classical fallback. Keep this on.
    pub strict_pq: bool,
    pub backoff_initial: Duration,
    pub backoff_max: Duration,
    /// A run longer than this resets the backoff.
    pub stable_after: Duration,
    /// How long `stop()` waits after SIGTERM before killing.
    pub stop_timeout: Duration,
}

impl Options {
    /// Defaults, with the metrics endpoint on a free loopback port.
    pub fn new(binary: PathBuf) -> Result<Options> {
        Ok(Options {
            binary,
            metrics: free_loopback_addr()?,
            strict_pq: true,
            backoff_initial: Duration::from_secs(1),
            backoff_max: Duration::from_secs(60),
            stable_after: Duration::from_secs(60),
            stop_timeout: Duration::from_secs(10),
        })
    }
}

fn free_loopback_addr() -> Result<SocketAddr> {
    let l = StdTcpListener::bind("127.0.0.1:0").context("finding a free loopback port")?;
    Ok(l.local_addr()?)
}

/// The arguments for `cloudflared tunnel ... run`. Never contains the token.
pub fn tunnel_args(metrics: &str, strict_pq: bool) -> Vec<String> {
    let mut args = vec!["tunnel".to_string(), "--no-autoupdate".into()];
    if strict_pq {
        // Post-quantum key agreement needs QUIC; HTTP/2 can't do it.
        args.extend(["--protocol".into(), "quic".into(), "--post-quantum".into()]);
    }
    args.extend(["--metrics".into(), metrics.to_string(), "--loglevel".into(), "info".into(), "run".into()]);
    args
}

/// What cloudflared's `/ready` endpoint reported.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct ReadyStatus {
    #[serde(default, rename = "readyConnections")]
    pub ready_connections: u32,
    #[serde(default, rename = "connectorId")]
    pub connector_id: Option<String>,
}

/// One supervised cloudflared process, restarted with backoff if it exits.
pub struct Supervisor {
    name: Arc<str>,
    metrics: SocketAddr,
    restarts: Arc<AtomicU32>,
    shutdown: watch::Sender<bool>,
    task: Option<JoinHandle<()>>,
}

impl Supervisor {
    /// Start supervising. `name` is used in logs (e.g. "ttp-hub").
    pub fn spawn(name: impl Into<String>, token: Secret, opts: Options) -> Supervisor {
        let name: Arc<str> = Arc::from(name.into());
        let restarts = Arc::new(AtomicU32::new(0));
        let (shutdown, shutdown_rx) = watch::channel(false);
        let metrics = opts.metrics;
        let task = tokio::spawn(supervise(name.clone(), token, opts, restarts.clone(), shutdown_rx));
        Supervisor { name, metrics, restarts, shutdown, task: Some(task) }
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn metrics_addr(&self) -> SocketAddr {
        self.metrics
    }

    /// How many times cloudflared has been restarted after exiting.
    pub fn restarts(&self) -> u32 {
        self.restarts.load(Ordering::Relaxed)
    }

    /// Wait until cloudflared reports at least one edge connection.
    pub async fn ready(&self, timeout: Duration) -> Result<ReadyStatus> {
        wait_ready(self.metrics, timeout).await.with_context(|| format!("tunnel {}", self.name))
    }

    /// Stop cloudflared: SIGTERM, then a kill if it hasn't exited in time.
    pub async fn stop(mut self) -> Result<()> {
        let _ = self.shutdown.send(true);
        if let Some(task) = self.task.take() {
            task.await.context("supervisor task failed")?;
        }
        Ok(())
    }
}

impl Drop for Supervisor {
    fn drop(&mut self) {
        // Dropped without stop(): abort, and kill_on_drop ends the child.
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

async fn supervise(
    name: Arc<str>,
    token: Secret,
    opts: Options,
    restarts: Arc<AtomicU32>,
    mut shutdown: watch::Receiver<bool>,
) {
    let args = tunnel_args(&opts.metrics.to_string(), opts.strict_pq);
    let mut backoff = opts.backoff_initial;
    let mut first = true;
    loop {
        if *shutdown.borrow() {
            return;
        }
        if !first {
            restarts.fetch_add(1, Ordering::Relaxed);
        }
        first = false;

        let started = Instant::now();
        match start(&opts.binary, &args, &token, &name) {
            Ok(mut child) => {
                info!(tunnel = %name, pid = child.id().unwrap_or(0), metrics = %opts.metrics, "cloudflared started");
                tokio::select! {
                    status = child.wait() => match status {
                        Ok(s) => warn!(tunnel = %name, status = %s, "cloudflared exited"),
                        Err(e) => error!(tunnel = %name, error = %e, "waiting for cloudflared failed"),
                    },
                    _ = stopped(&mut shutdown) => {
                        terminate(&mut child, opts.stop_timeout, &name).await;
                        return;
                    }
                }
            }
            Err(e) => error!(tunnel = %name, error = %format!("{e:#}"), "could not start cloudflared"),
        }

        if started.elapsed() >= opts.stable_after {
            backoff = opts.backoff_initial;
        }
        info!(tunnel = %name, delay_ms = backoff.as_millis() as u64, "restarting cloudflared after a delay");
        tokio::select! {
            _ = tokio::time::sleep(backoff) => {}
            _ = stopped(&mut shutdown) => return,
        }
        backoff = (backoff * 2).min(opts.backoff_max);
    }
}

/// Resolves once stop() has been called. The watch guard is dropped inside,
/// so it is never held across an await (it isn't Send).
async fn stopped(rx: &mut watch::Receiver<bool>) {
    let _ = rx.wait_for(|stop| *stop).await;
}

fn start(binary: &Path, args: &[String], token: &Secret, name: &Arc<str>) -> Result<Child> {
    let mut child = Command::new(binary)
        .args(args)
        .env("TUNNEL_TOKEN", token.expose())
        // Make sure nothing inherited overrides the token we pass.
        .env_remove("TUNNEL_TOKEN_FILE")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .with_context(|| format!("running {}", binary.display()))?;
    if let Some(out) = child.stdout.take() {
        tokio::spawn(forward_logs(name.clone(), out));
    }
    if let Some(err) = child.stderr.take() {
        tokio::spawn(forward_logs(name.clone(), err));
    }
    Ok(child)
}

async fn terminate(child: &mut Child, timeout: Duration, name: &str) {
    #[cfg(unix)]
    if let Some(pid) = child.id() {
        sys::signal(pid, sys::SIGTERM);
    }
    match tokio::time::timeout(timeout, child.wait()).await {
        Ok(_) => info!(tunnel = %name, "cloudflared stopped"),
        Err(_) => {
            warn!(tunnel = %name, "cloudflared ignored SIGTERM; killing it");
            let _ = child.kill().await;
        }
    }
}

#[cfg(unix)]
mod sys {
    // SIGTERM is 15 and pid_t is a 32-bit int on both Linux and macOS.
    pub const SIGTERM: i32 = 15;

    unsafe extern "C" {
        fn kill(pid: i32, sig: i32) -> i32;
    }

    /// Send a signal; returns whether it was delivered.
    pub fn signal(pid: u32, sig: i32) -> bool {
        let Ok(pid) = i32::try_from(pid) else { return false };
        // SAFETY: kill(2) has no memory-safety preconditions.
        unsafe { kill(pid, sig) == 0 }
    }
}

/// Send cloudflared's output lines to our log, at the level it printed.
async fn forward_logs<R: AsyncRead + Unpin>(name: Arc<str>, reader: R) {
    let mut lines = BufReader::new(reader).lines();
    while let Ok(Some(line)) = lines.next_line().await {
        let (level, msg) = split_level(&line);
        match level {
            "ERR" | "FTL" => error!(target: "ttp::cloudflared", tunnel = %name, "{msg}"),
            "WRN" => warn!(target: "ttp::cloudflared", tunnel = %name, "{msg}"),
            "DBG" => debug!(target: "ttp::cloudflared", tunnel = %name, "{msg}"),
            _ => info!(target: "ttp::cloudflared", tunnel = %name, "{msg}"),
        }
    }
}

/// cloudflared's text logs look like `2026-12-29T10:00:00Z INF message ...`.
fn split_level(line: &str) -> (&str, &str) {
    let mut parts = line.splitn(3, ' ');
    let (Some(_time), Some(level), Some(msg)) = (parts.next(), parts.next(), parts.next()) else {
        return ("", line);
    };
    if level.len() == 3 && level.bytes().all(|b| b.is_ascii_uppercase()) { (level, msg) } else { ("", line) }
}

async fn wait_ready(addr: SocketAddr, timeout: Duration) -> Result<ReadyStatus> {
    let deadline = Instant::now() + timeout;
    let mut last;
    loop {
        match probe_ready(addr).await {
            Ok(Ok(status)) => return Ok(status),
            Ok(Err(code)) => last = format!("HTTP {code} (no edge connections yet)"),
            Err(e) => last = format!("{e:#}"),
        }
        if Instant::now() >= deadline {
            bail!("cloudflared not ready after {}s: {last}", timeout.as_secs_f32());
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

/// One GET of `/ready`: Ok(Ok) when ready, Ok(Err(status)) otherwise.
async fn probe_ready(addr: SocketAddr) -> Result<std::result::Result<ReadyStatus, u16>> {
    let stream = TcpStream::connect(addr).await.context("connecting to the metrics endpoint")?;
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
    tokio::spawn(conn);
    let req = http::Request::get("/ready").header(http::header::HOST, addr.to_string()).body(Empty::<Bytes>::new())?;
    let resp = tokio::time::timeout(Duration::from_secs(5), sender.send_request(req))
        .await
        .context("metrics endpoint timed out")??;
    let status = resp.status();
    let body = resp.into_body().collect().await?.to_bytes();
    if status != http::StatusCode::OK {
        return Ok(Err(status.as_u16()));
    }
    let ready: ReadyStatus = serde_json::from_slice(&body).context("parsing /ready")?;
    if ready.ready_connections == 0 {
        return Ok(Err(status.as_u16()));
    }
    Ok(Ok(ready))
}

/// Files written for a connector machine.
#[derive(Debug)]
pub struct Bundle {
    pub dir: PathBuf,
    pub files: Vec<PathBuf>,
}

/// Write everything a connector machine (e.g. the Pi) needs to run its
/// tunnel: a docker compose file with the token in `.env` (mode 0600), or
/// a systemd unit that loads the token as a credential. The token appears
/// only in `.env` and `connector-<name>.token`.
pub fn write_connector_bundle(dir: &Path, connector: &str, token: &Secret) -> Result<Bundle> {
    if connector.is_empty()
        || connector.len() > 32
        || !connector.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        bail!("connector name {connector:?} must be lowercase letters, digits and dashes");
    }
    std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }

    let docker_args = tunnel_args(CONNECTOR_METRICS, true).join(" ");
    let unit_name = format!("ttp-connector-{connector}.service");
    let token_file = format!("connector-{connector}.token");

    let compose = format!(
        "# ttp connector \"{connector}\": cloudflared for the apps on this machine.\n\
         # Generated by ttp. The tunnel token is in .env: keep that file private.\n\
         name: ttp-connector-{connector}\n\
         services:\n  \
           cloudflared:\n    \
             image: {CLOUDFLARED_IMAGE}\n    \
             container_name: ttp-cloudflared-{connector}\n    \
             restart: unless-stopped\n    \
             # Host networking, so it can reach apps on 127.0.0.1 and on Docker\n    \
             # bridges such as 172.18.0.1.\n    \
             network_mode: host\n    \
             env_file: .env\n    \
             command: {docker_args}\n    \
             read_only: true\n    \
             cap_drop: [ALL]\n    \
             security_opt: [\"no-new-privileges:true\"]\n"
    );

    let unit = format!(
        "# ttp connector \"{connector}\" as a systemd service (alternative to docker compose).\n\
         # Needs cloudflared 2025.4 or later (for --token-file).\n\
         [Unit]\n\
         Description=ttp connector {connector} (cloudflared)\n\
         After=network-online.target\n\
         Wants=network-online.target\n\
         \n\
         [Service]\n\
         Type=simple\n\
         DynamicUser=yes\n\
         # The token is handed over as a systemd credential, not an environment variable.\n\
         LoadCredential=tunnel-token:/etc/ttp/{token_file}\n\
         ExecStart=/usr/bin/cloudflared {} --token-file %d/tunnel-token\n\
         Restart=on-failure\n\
         RestartSec=5s\n\
         NoNewPrivileges=yes\n\
         ProtectSystem=strict\n\
         ProtectHome=yes\n\
         PrivateTmp=yes\n\
         CapabilityBoundingSet=\n\
         \n\
         [Install]\n\
         WantedBy=multi-user.target\n",
        tunnel_args(CONNECTOR_METRICS, true).join(" ")
    );

    let readme = format!(
        "# ttp connector \"{connector}\"\n\n\
         Runs cloudflared on this machine so its apps can be published through\n\
         Cloudflare Tunnel without open ports. Strict post-quantum (QUIC with\n\
         `--post-quantum`). Needs outbound UDP 7844.\n\n\
         `.env` and `{token_file}` hold the tunnel token. Anyone with it can run\n\
         this tunnel: keep them private (mode 0600) and don't commit them.\n\n\
         ## Docker compose (CasaOS, Debian)\n\n\
         Copy this folder to the machine, then in it:\n\n\
         ```\n\
         docker compose up -d                 # start\n\
         docker compose logs -f cloudflared   # watch the logs\n\
         curl -s http://{CONNECTOR_METRICS}/ready   # readyConnections > 0 means connected\n\
         docker compose down                  # stop\n\
         ```\n\n\
         Use the command line rather than the CasaOS app UI, which may not keep\n\
         `env_file`.\n\n\
         ## systemd (alternative)\n\n\
         Install cloudflared from Cloudflare's apt repository (https://pkg.cloudflare.com/), then:\n\n\
         ```\n\
         sudo install -d -m 700 /etc/ttp\n\
         sudo install -m 600 {token_file} /etc/ttp/\n\
         sudo install -m 644 {unit_name} /etc/systemd/system/\n\
         sudo systemctl daemon-reload\n\
         sudo systemctl enable --now {unit_name}\n\
         journalctl -u {unit_name} -f\n\
         ```\n\n\
         Stop with `sudo systemctl disable --now {unit_name}`.\n"
    );

    let mut files = Vec::new();
    files.push(write_file(dir, "docker-compose.yml", compose.as_bytes(), 0o644)?);
    files.push(write_file(dir, &unit_name, unit.as_bytes(), 0o644)?);
    files.push(write_file(dir, "README.md", readme.as_bytes(), 0o644)?);
    files.push(write_file(dir, ".env", format!("TUNNEL_TOKEN={}\n", token.expose()).as_bytes(), 0o600)?);
    files.push(write_file(dir, &token_file, format!("{}\n", token.expose()).as_bytes(), 0o600)?);
    Ok(Bundle { dir: dir.to_path_buf(), files })
}

/// Write a file with its final permissions from creation (no window where a
/// secret file is world-readable), replacing any existing one.
fn write_file(dir: &Path, name: &str, contents: &[u8], mode: u32) -> Result<PathBuf> {
    let path = dir.join(name);
    let tmp = dir.join(format!(".{name}.tmp"));
    let _ = std::fs::remove_file(&tmp);
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(mode);
    }
    #[cfg(not(unix))]
    let _ = mode;
    let mut f = opts.open(&tmp).with_context(|| format!("creating {}", tmp.display()))?;
    f.write_all(contents)?;
    f.sync_all()?;
    drop(f);
    std::fs::rename(&tmp, &path).with_context(|| format!("writing {}", path.display()))?;
    Ok(path)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const TOKEN: &str = "test-token-Abc123";

    /// A stand-in for cloudflared that records its arguments, token and PID.
    fn fake_cloudflared(dir: &Path, behaviour: &str) -> PathBuf {
        let body = match behaviour {
            "exit" => "exit 1",
            "ignore-term" => "trap '' TERM\nwhile true; do sleep 0.05; done",
            _ => "trap 'echo term > \"$d/terminated\"; exit 0' TERM\nwhile true; do sleep 0.05; done",
        };
        let script = format!(
            "#!/bin/sh\n\
             d=\"$(dirname \"$0\")\"\n\
             n=$(cat \"$d/count\" 2>/dev/null || echo 0); n=$((n+1)); echo $n > \"$d/count\"\n\
             printf '%s\\n' \"$@\" > \"$d/args.$n\"\n\
             printf '%s' \"$TUNNEL_TOKEN\" > \"$d/token.$n\"\n\
             echo $$ > \"$d/pid.$n\"\n\
             echo '2026-12-29T00:00:00Z INF Starting tunnel' >&2\n\
             {body}\n"
        );
        let path = dir.join("cloudflared");
        std::fs::write(&path, script).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    fn opts(binary: PathBuf) -> Options {
        Options {
            backoff_initial: Duration::from_millis(20),
            backoff_max: Duration::from_millis(80),
            stop_timeout: Duration::from_millis(500),
            ..Options::new(binary).unwrap()
        }
    }

    /// Wait (bounded) for a file the fake cloudflared writes.
    async fn wait_for_file(path: &Path) -> String {
        for _ in 0..200 {
            if let Ok(s) = std::fs::read_to_string(path)
                && !s.is_empty()
            {
                return s;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("{} never appeared", path.display());
    }

    fn alive(pid: u32) -> bool {
        sys::signal(pid, 0)
    }

    #[test]
    fn args_are_strict_post_quantum_and_never_hold_the_token() {
        let args = tunnel_args("127.0.0.1:20241", true);
        let joined = args.join(" ");
        assert_eq!(
            joined,
            "tunnel --no-autoupdate --protocol quic --post-quantum --metrics 127.0.0.1:20241 --loglevel info run"
        );
        assert!(!tunnel_args("127.0.0.1:1", false).iter().any(|a| a == "--post-quantum"));
    }

    #[test]
    fn log_levels_are_parsed() {
        assert_eq!(split_level("2026-12-29T00:00:00Z ERR boom x=1"), ("ERR", "boom x=1"));
        assert_eq!(split_level("2026-12-29T00:00:00Z INF Registered"), ("INF", "Registered"));
        assert_eq!(split_level("plain line here"), ("", "plain line here"));
    }

    #[test]
    fn locate_prefers_explicit_then_env_then_path() {
        let a = tempfile::tempdir().unwrap();
        let b = tempfile::tempdir().unwrap();
        let in_a = fake_cloudflared(a.path(), "run");
        let in_b = fake_cloudflared(b.path(), "run");
        let path_var = Some(OsString::from(b.path()));
        assert_eq!(locate(Some(&in_a), None, path_var.clone(), &[]).unwrap(), in_a);
        assert_eq!(locate(None, Some(in_a.clone().into()), path_var.clone(), &[]).unwrap(), in_a);
        assert_eq!(locate(None, None, path_var, &[]).unwrap(), in_b);
        let err = locate(None, None, Some(OsString::from("/nonexistent")), &[]).unwrap_err();
        assert!(err.to_string().contains("brew install cloudflared"));
        assert!(locate(Some(Path::new("/nonexistent/cloudflared")), None, None, &[]).is_err());
        let not_exec = a.path().join("plain");
        std::fs::write(&not_exec, "x").unwrap();
        assert!(locate(Some(&not_exec), None, None, &[]).is_err());
    }

    #[tokio::test]
    async fn token_goes_in_env_not_argv_and_stop_terminates_gracefully() {
        let dir = tempfile::tempdir().unwrap();
        let bin = fake_cloudflared(dir.path(), "run");
        let sup = Supervisor::spawn("ttp-test", Secret::new(TOKEN.into()).unwrap(), opts(bin));
        let args = wait_for_file(&dir.path().join("args.1")).await;
        assert_eq!(wait_for_file(&dir.path().join("token.1")).await, TOKEN);
        assert!(!args.contains(TOKEN), "token leaked into argv: {args}");
        for flag in ["--post-quantum", "quic", "--no-autoupdate", "run"] {
            assert!(args.lines().any(|l| l == flag), "missing {flag}: {args}");
        }
        let pid: u32 = wait_for_file(&dir.path().join("pid.1")).await.trim().parse().unwrap();
        assert!(alive(pid));
        sup.stop().await.unwrap();
        assert_eq!(std::fs::read_to_string(dir.path().join("terminated")).unwrap().trim(), "term");
        assert!(!alive(pid), "cloudflared still running after stop()");
    }

    #[tokio::test]
    async fn exits_are_restarted_with_backoff() {
        let dir = tempfile::tempdir().unwrap();
        let bin = fake_cloudflared(dir.path(), "exit");
        let sup = Supervisor::spawn("ttp-test", Secret::new(TOKEN.into()).unwrap(), opts(bin));
        wait_for_file(&dir.path().join("args.4")).await;
        assert!(sup.restarts() >= 3, "restarts = {}", sup.restarts());
        // Every restart got the token again.
        assert_eq!(std::fs::read_to_string(dir.path().join("token.4")).unwrap(), TOKEN);
        sup.stop().await.unwrap();
    }

    #[tokio::test]
    async fn stop_kills_a_process_that_ignores_sigterm() {
        let dir = tempfile::tempdir().unwrap();
        let bin = fake_cloudflared(dir.path(), "ignore-term");
        let mut o = opts(bin);
        o.stop_timeout = Duration::from_millis(200);
        let sup = Supervisor::spawn("ttp-test", Secret::new(TOKEN.into()).unwrap(), o);
        let pid: u32 = wait_for_file(&dir.path().join("pid.1")).await.trim().parse().unwrap();
        sup.stop().await.unwrap();
        assert!(!alive(pid), "process survived stop()");
    }

    #[tokio::test]
    async fn dropping_the_supervisor_kills_cloudflared() {
        let dir = tempfile::tempdir().unwrap();
        let bin = fake_cloudflared(dir.path(), "ignore-term");
        let sup = Supervisor::spawn("ttp-test", Secret::new(TOKEN.into()).unwrap(), opts(bin));
        let pid: u32 = wait_for_file(&dir.path().join("pid.1")).await.trim().parse().unwrap();
        drop(sup);
        for _ in 0..100 {
            if !alive(pid) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("process survived the supervisor being dropped");
    }

    /// A fake metrics endpoint: 503 for the first `not_ready` requests, then ready.
    async fn fake_metrics(not_ready: usize) -> SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let mut n = 0;
            loop {
                let (mut s, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf).await;
                let (status, body) = if n < not_ready {
                    ("503 Service Unavailable", r#"{"status":503,"readyConnections":0,"connectorId":"c1"}"#)
                } else {
                    ("200 OK", r#"{"status":200,"readyConnections":4,"connectorId":"c1"}"#)
                };
                n += 1;
                let resp = format!(
                    "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            }
        });
        addr
    }

    #[tokio::test]
    async fn ready_waits_for_edge_connections() {
        let dir = tempfile::tempdir().unwrap();
        let mut o = opts(fake_cloudflared(dir.path(), "run"));
        o.metrics = fake_metrics(2).await;
        let sup = Supervisor::spawn("ttp-test", Secret::new(TOKEN.into()).unwrap(), o);
        let status = sup.ready(Duration::from_secs(5)).await.unwrap();
        assert_eq!(status.ready_connections, 4);
        assert_eq!(status.connector_id.as_deref(), Some("c1"));
        sup.stop().await.unwrap();
    }

    #[tokio::test]
    async fn ready_times_out_with_a_useful_error() {
        let err = wait_ready(fake_metrics(usize::MAX).await, Duration::from_millis(600)).await.unwrap_err();
        assert!(err.to_string().contains("503"), "{err}");
    }

    #[test]
    fn connector_bundle_keeps_the_token_in_private_files_only() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("pi");
        let bundle = write_connector_bundle(&out, "pi", &Secret::new(TOKEN.into()).unwrap()).unwrap();
        assert_eq!(bundle.files.len(), 5);
        assert_eq!(std::fs::metadata(&out).unwrap().permissions().mode() & 0o777, 0o700);
        for f in &bundle.files {
            let name = f.file_name().unwrap().to_string_lossy().into_owned();
            let text = std::fs::read_to_string(f).unwrap();
            let mode = std::fs::metadata(f).unwrap().permissions().mode() & 0o777;
            if name == ".env" || name == "connector-pi.token" {
                assert!(text.contains(TOKEN), "{name} should hold the token");
                assert_eq!(mode, 0o600, "{name} must be private");
            } else {
                assert!(!text.contains(TOKEN), "token leaked into {name}");
            }
        }
        let compose = std::fs::read_to_string(out.join("docker-compose.yml")).unwrap();
        assert!(compose.contains(&format!("image: {CLOUDFLARED_IMAGE}")));
        assert!(compose.contains("network_mode: host") && compose.contains("restart: unless-stopped"));
        assert!(compose.contains("--protocol quic --post-quantum"));
        assert!(compose.contains("env_file: .env"));
        let unit = std::fs::read_to_string(out.join("ttp-connector-pi.service")).unwrap();
        assert!(unit.contains("LoadCredential=tunnel-token:/etc/ttp/connector-pi.token"));
        assert!(unit.contains("--post-quantum") && unit.contains("--token-file %d/tunnel-token"));
        assert_eq!(std::fs::read_to_string(out.join(".env")).unwrap(), format!("TUNNEL_TOKEN={TOKEN}\n"));
        // Rewriting replaces files rather than failing.
        write_connector_bundle(&out, "pi", &Secret::new(TOKEN.into()).unwrap()).unwrap();
        assert!(write_connector_bundle(&out, "Pi; rm -rf", &Secret::new(TOKEN.into()).unwrap()).is_err());
    }
}

/// Where the hub keeps a tunnel's run token: `<data dir>/ttp/tunnels/<name>.token`.
/// A tunnel token can only run that one tunnel, so the long-running proxy
/// holds this instead of the account-wide API token.
pub fn token_file(tunnel: &str) -> PathBuf {
    dirs::data_dir().unwrap_or_else(|| PathBuf::from(".")).join("ttp").join("tunnels").join(format!("{tunnel}.token"))
}

/// Write a token file atomically, readable only by the owner.
pub fn write_token_file(path: &Path, token: &Secret) -> Result<()> {
    let dir = path.parent().context("token path has no parent directory")?;
    std::fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    let tmp = path.with_extension("token.tmp");
    {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp).with_context(|| format!("creating {}", tmp.display()))?;
        std::io::Write::write_all(&mut f, token.expose().as_bytes())?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path)?;
    Ok(())
}

/// Read a token file, refusing one that other users could read.
pub fn read_token_file(path: &Path) -> Result<Option<Secret>> {
    let meta = match std::fs::metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o077 != 0 {
            bail!("{} is readable by other users; run chmod 600 on it", path.display());
        }
    }
    let _ = meta;
    let text = std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    Secret::new(text).map(Some).with_context(|| format!("{} is not a valid token file", path.display()))
}
