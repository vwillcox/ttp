//! Running `ttp serve` as a background service.
//!
//! - **macOS:** a LaunchAgent (`local.ttp.hub`) in the user's GUI session,
//!   so the login Keychain (and the Cloudflare API token in it) is
//!   available. LaunchAgents start only after the user logs in: with
//!   auto-login off, ttp stays down after a reboot until someone logs in.
//! - **Linux:** a systemd user unit (`~/.config/systemd/user/ttp.service`),
//!   which can reach the Secret Service when a session bus exists (enable
//!   lingering with `loginctl enable-linger` to start it at boot), or a
//!   hardened system unit. A system unit has no Secret Service, so the API
//!   token isn't available there and certificate renewal stays off.
//!
//! The generators are pure functions so they can be tested; `install`,
//! `uninstall` and `status` run `launchctl` / `systemctl`.

use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, bail};

pub const LAUNCHD_LABEL: &str = "local.ttp.hub";
pub const SYSTEMD_UNIT: &str = "ttp.service";
/// Seconds launchd waits before restarting a job that exited.
const THROTTLE_INTERVAL: u32 = 10;
/// launchd's process type. "Background" applies resource limits (lower CPU
/// and I/O priority); switch to "Standard" if that ever slows proxying.
const PROCESS_TYPE: &str = "Background";
const LAUNCHD_PATH: &str = "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin";

/// What to run, and where its files go.
#[derive(Debug, Clone)]
pub struct ServiceSpec {
    /// Absolute path to the ttp binary.
    pub ttp: PathBuf,
    /// Absolute path to the config file.
    pub config: PathBuf,
    /// The user's home directory.
    pub home: PathBuf,
    /// RUST_LOG for the service.
    pub rust_log: String,
}

impl ServiceSpec {
    pub fn new(ttp: PathBuf, config: PathBuf, home: PathBuf) -> Result<ServiceSpec> {
        for (what, p) in [("ttp binary", &ttp), ("config", &config), ("home", &home)] {
            if !p.is_absolute() {
                bail!("the {what} path {} must be absolute", p.display());
            }
        }
        Ok(ServiceSpec { ttp, config, home, rust_log: "ttp=info".into() })
    }

    /// The running binary, the given config (made absolute) and $HOME.
    pub fn detect(config: &Path) -> Result<ServiceSpec> {
        let ttp = std::env::current_exe().context("finding the ttp binary")?;
        let config = std::fs::canonicalize(config).with_context(|| format!("config {} not found", config.display()))?;
        let home = dirs::home_dir().context("finding the home directory")?;
        ServiceSpec::new(ttp, config, home)
    }
}

/// A file to write, with its permissions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceFile {
    pub path: PathBuf,
    pub contents: String,
    pub mode: u32,
}

/// A command line to run. `ignore_failure` is for steps such as unloading
/// a job that may not be loaded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cmd {
    pub program: String,
    pub args: Vec<String>,
    pub ignore_failure: bool,
}

impl Cmd {
    fn new(program: &str, args: &[&str]) -> Cmd {
        Cmd { program: program.into(), args: args.iter().map(|a| a.to_string()).collect(), ignore_failure: false }
    }

    fn ignoring_failure(mut self) -> Cmd {
        self.ignore_failure = true;
        self
    }

    fn run(&self) -> Result<String> {
        let out = Command::new(&self.program)
            .args(&self.args)
            .output()
            .with_context(|| format!("running {}", self.program))?;
        let text = String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
        if !out.status.success() && !self.ignore_failure {
            bail!("`{} {}` failed: {}", self.program, self.args.join(" "), text.trim());
        }
        Ok(text)
    }
}

// ---------------------------------------------------------------- macOS

pub fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c => out.push(c),
        }
    }
    out
}

pub fn launchd_plist_path(home: &Path) -> PathBuf {
    home.join("Library/LaunchAgents").join(format!("{LAUNCHD_LABEL}.plist"))
}

pub fn launchd_log_path(home: &Path) -> PathBuf {
    home.join("Library/Logs/ttp/ttp.log")
}

/// The LaunchAgent property list.
pub fn launchd_plist(spec: &ServiceSpec) -> ServiceFile {
    let s = |p: &Path| format!("<string>{}</string>", xml_escape(&p.to_string_lossy()));
    let log = launchd_log_path(&spec.home);
    let contents = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>{label}</string>
	<key>ProgramArguments</key>
	<array>
		{ttp}
		<string>--config</string>
		{config}
		<string>serve</string>
	</array>
	<key>WorkingDirectory</key>
	{home}
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<dict>
		<key>SuccessfulExit</key>
		<false/>
		<key>Crashed</key>
		<true/>
	</dict>
	<key>ThrottleInterval</key>
	<integer>{throttle}</integer>
	<key>ProcessType</key>
	<string>{process_type}</string>
	<key>StandardOutPath</key>
	{log}
	<key>StandardErrorPath</key>
	{log}
	<key>EnvironmentVariables</key>
	<dict>
		<key>RUST_LOG</key>
		<string>{rust_log}</string>
		<key>PATH</key>
		<string>{path}</string>
	</dict>
</dict>
</plist>
"#,
        label = LAUNCHD_LABEL,
        ttp = s(&spec.ttp),
        config = s(&spec.config),
        home = s(&spec.home),
        throttle = THROTTLE_INTERVAL,
        process_type = PROCESS_TYPE,
        log = s(&log),
        rust_log = xml_escape(&spec.rust_log),
        path = LAUNCHD_PATH,
    );
    ServiceFile { path: launchd_plist_path(&spec.home), contents, mode: 0o644 }
}

fn launchd_target(uid: u32) -> String {
    format!("gui/{uid}/{LAUNCHD_LABEL}")
}

/// Unload any old copy (it may not be loaded), then load the plist.
pub fn launchd_install_cmds(uid: u32, plist: &Path) -> Vec<Cmd> {
    let domain = format!("gui/{uid}");
    vec![
        Cmd::new("launchctl", &["bootout", &launchd_target(uid)]).ignoring_failure(),
        Cmd::new("launchctl", &["bootstrap", &domain, &plist.to_string_lossy()]),
    ]
}

pub fn launchd_uninstall_cmds(uid: u32) -> Vec<Cmd> {
    vec![Cmd::new("launchctl", &["bootout", &launchd_target(uid)]).ignoring_failure()]
}

pub fn launchd_status_cmd(uid: u32) -> Cmd {
    Cmd::new("launchctl", &["print", &launchd_target(uid)])
}

/// The parts of `launchctl print` worth showing.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ServiceStatus {
    pub state: Option<String>,
    pub pid: Option<String>,
    pub last_exit: Option<String>,
}

impl std::fmt::Display for ServiceStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "state {}, pid {}, last exit {}",
            self.state.as_deref().unwrap_or("unknown"),
            self.pid.as_deref().unwrap_or("-"),
            self.last_exit.as_deref().unwrap_or("-")
        )
    }
}

/// Read the job's own top-level fields (one tab deep) from `launchctl print`.
pub fn parse_launchd_print(output: &str) -> ServiceStatus {
    let mut st = ServiceStatus::default();
    for line in output.lines() {
        // Nested blocks are indented further; only the first level is the job's.
        let Some(rest) = line.strip_prefix('\t') else { continue };
        if rest.starts_with('\t') {
            continue;
        }
        let Some((key, value)) = rest.split_once(" = ") else { continue };
        let value = Some(value.trim().to_string());
        match key.trim() {
            "state" if st.state.is_none() => st.state = value,
            "pid" if st.pid.is_none() => st.pid = value,
            "last exit code" if st.last_exit.is_none() => st.last_exit = value,
            _ => {}
        }
    }
    st
}

// ---------------------------------------------------------------- Linux

/// Quote one ExecStart argument: wrap in double quotes, escape backslashes
/// and quotes, and double `%` (specifiers) and `$` (variable expansion).
pub fn systemd_quote(arg: &str) -> String {
    let mut out = String::from("\"");
    for c in arg.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '%' => out.push_str("%%"),
            '$' => out.push_str("$$"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn exec_start(spec: &ServiceSpec) -> String {
    format!(
        "{} --config {} serve",
        systemd_quote(&spec.ttp.to_string_lossy()),
        systemd_quote(&spec.config.to_string_lossy())
    )
}

pub fn systemd_user_unit_path(home: &Path) -> PathBuf {
    home.join(".config/systemd/user").join(SYSTEMD_UNIT)
}

/// A user unit. Most sandboxing options need privileges a user manager
/// lacks, so this keeps to the ones that work unprivileged.
pub fn systemd_user_unit(spec: &ServiceSpec) -> ServiceFile {
    let contents = format!(
        "[Unit]
Description=ttp reverse proxy hub
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart={exec}
Environment={env}
Restart=on-failure
RestartSec=5
NoNewPrivileges=yes
UMask=0077

[Install]
WantedBy=default.target
",
        exec = exec_start(spec),
        env = systemd_quote(&format!("RUST_LOG={}", spec.rust_log)),
    );
    ServiceFile { path: systemd_user_unit_path(&spec.home), contents, mode: 0o644 }
}

/// Settings for the hardened system unit.
#[derive(Debug, Clone)]
pub struct SystemUnitOpts {
    /// Account the service runs as.
    pub user: String,
    /// The only writable location (certificates, ACME account, rollback files).
    pub data_dir: PathBuf,
    /// Whether ttp listens on a port below 1024 (needs CAP_NET_BIND_SERVICE).
    pub bind_low_port: bool,
}

pub fn systemd_system_unit(spec: &ServiceSpec, opts: &SystemUnitOpts) -> ServiceFile {
    let caps = if opts.bind_low_port {
        "CapabilityBoundingSet=CAP_NET_BIND_SERVICE\nAmbientCapabilities=CAP_NET_BIND_SERVICE"
    } else {
        "CapabilityBoundingSet="
    };
    let contents = format!(
        "[Unit]
Description=ttp reverse proxy hub
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User={user}
ExecStart={exec}
Environment={env}
Restart=on-failure
RestartSec=5
UMask=0077
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=read-only
ReadWritePaths={data}
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallErrorNumber=EPERM
{caps}

[Install]
WantedBy=multi-user.target
",
        user = opts.user,
        exec = exec_start(spec),
        env = systemd_quote(&format!("RUST_LOG={}", spec.rust_log)),
        data = systemd_quote(&opts.data_dir.to_string_lossy()),
    );
    ServiceFile { path: PathBuf::from("/etc/systemd/system").join(SYSTEMD_UNIT), contents, mode: 0o644 }
}

pub fn systemd_user_install_cmds() -> Vec<Cmd> {
    vec![
        Cmd::new("systemctl", &["--user", "daemon-reload"]),
        Cmd::new("systemctl", &["--user", "enable", "--now", SYSTEMD_UNIT]),
    ]
}

pub fn systemd_user_uninstall_cmds() -> Vec<Cmd> {
    vec![Cmd::new("systemctl", &["--user", "disable", "--now", SYSTEMD_UNIT]).ignoring_failure()]
}

pub fn systemd_user_status_cmd() -> Cmd {
    Cmd::new("systemctl", &["--user", "show", SYSTEMD_UNIT, "--property=ActiveState,SubState,MainPID,ExecMainStatus"])
}

/// Read `systemctl show --property=...` output.
pub fn parse_systemd_show(output: &str) -> ServiceStatus {
    let mut st = ServiceStatus::default();
    let (mut active, mut sub) = (None, None);
    for line in output.lines() {
        let Some((k, v)) = line.split_once('=') else { continue };
        let v = v.trim().to_string();
        match k {
            "ActiveState" => active = Some(v),
            "SubState" => sub = Some(v),
            "MainPID" if v != "0" => st.pid = Some(v),
            "ExecMainStatus" => st.last_exit = Some(v),
            _ => {}
        }
    }
    st.state = match (active, sub) {
        (Some(a), Some(s)) => Some(format!("{a} ({s})")),
        (a, s) => a.or(s),
    };
    st
}

// ---------------------------------------------------------------- side effects

fn write_file(file: &ServiceFile) -> Result<()> {
    let dir = file.path.parent().context("service file has no parent directory")?;
    std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    let tmp = file.path.with_extension("tmp");
    std::fs::write(&tmp, &file.contents).with_context(|| format!("writing {}", tmp.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(file.mode))?;
    }
    std::fs::rename(&tmp, &file.path).with_context(|| format!("writing {}", file.path.display()))?;
    Ok(())
}

fn current_uid() -> Result<u32> {
    let out = Cmd::new("id", &["-u"]).run()?;
    out.trim().parse().with_context(|| format!("unexpected `id -u` output {out:?}"))
}

/// Install and start the service for this OS. Returns what was done.
pub fn install(spec: &ServiceSpec) -> Result<Vec<String>> {
    let mut done = Vec::new();
    match std::env::consts::OS {
        "macos" => {
            let log_dir = launchd_log_path(&spec.home);
            let log_dir = log_dir.parent().expect("log path has a directory");
            std::fs::create_dir_all(log_dir).with_context(|| format!("creating {}", log_dir.display()))?;
            let file = launchd_plist(spec);
            write_file(&file)?;
            done.push(format!("wrote {}", file.path.display()));
            for cmd in launchd_install_cmds(current_uid()?, &file.path) {
                cmd.run()?;
                done.push(format!("ran {} {}", cmd.program, cmd.args.join(" ")));
            }
            done.push(format!("logs: {}", launchd_log_path(&spec.home).display()));
        }
        "linux" => {
            let file = systemd_user_unit(spec);
            write_file(&file)?;
            done.push(format!("wrote {}", file.path.display()));
            for cmd in systemd_user_install_cmds() {
                cmd.run()?;
                done.push(format!("ran {} {}", cmd.program, cmd.args.join(" ")));
            }
            done.push("logs: journalctl --user -u ttp.service".into());
        }
        os => bail!("installing a service isn't supported on {os}"),
    }
    Ok(done)
}

/// Stop the service and remove its file.
pub fn uninstall(home: &Path) -> Result<Vec<String>> {
    let mut done = Vec::new();
    let (cmds, path) = match std::env::consts::OS {
        "macos" => (launchd_uninstall_cmds(current_uid()?), launchd_plist_path(home)),
        "linux" => (systemd_user_uninstall_cmds(), systemd_user_unit_path(home)),
        os => bail!("services aren't supported on {os}"),
    };
    for cmd in cmds {
        cmd.run()?;
        done.push(format!("ran {} {}", cmd.program, cmd.args.join(" ")));
    }
    match std::fs::remove_file(&path) {
        Ok(()) => done.push(format!("removed {}", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e).with_context(|| format!("removing {}", path.display())),
    }
    if std::env::consts::OS == "linux" {
        Cmd::new("systemctl", &["--user", "daemon-reload"]).ignoring_failure().run()?;
    }
    Ok(done)
}

/// A one-line summary, or "not installed / not loaded".
pub fn status() -> Result<String> {
    match std::env::consts::OS {
        "macos" => {
            let cmd = launchd_status_cmd(current_uid()?).ignoring_failure();
            let out = cmd.run()?;
            if out.contains("Could not find service") || !out.contains(LAUNCHD_LABEL) {
                return Ok(format!("{LAUNCHD_LABEL} is not loaded"));
            }
            Ok(format!("{LAUNCHD_LABEL}: {}", parse_launchd_print(&out)))
        }
        "linux" => {
            let out = systemd_user_status_cmd().ignoring_failure().run()?;
            Ok(format!("{SYSTEMD_UNIT}: {}", parse_systemd_show(&out)))
        }
        os => bail!("services aren't supported on {os}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec() -> ServiceSpec {
        ServiceSpec::new(
            "/Users/alex/Projects/ttp/target/release/ttp".into(),
            "/Users/alex/Library/Application Support/ttp/ttp & co.toml".into(),
            "/Users/alex".into(),
        )
        .unwrap()
    }

    /// Minimal well-formedness check: tags balance, no stray `<` or `&` in text.
    fn assert_well_formed(xml: &str) {
        let mut stack: Vec<String> = Vec::new();
        let mut rest = xml;
        while let Some(start) = rest.find('<') {
            let text = &rest[..start];
            for (i, _) in text.match_indices('&') {
                let ent = &text[i..];
                assert!(
                    ["&amp;", "&lt;", "&gt;", "&quot;", "&apos;"].iter().any(|e| ent.starts_with(e)),
                    "bare & in text: {text:?}"
                );
            }
            let end = rest[start..].find('>').expect("unclosed tag") + start;
            let tag = &rest[start + 1..end];
            assert!(!tag.contains('<'), "nested < in tag {tag:?}");
            if tag.starts_with('?') || tag.starts_with('!') || tag.ends_with('/') {
                // declaration, doctype or self-closing
            } else if let Some(name) = tag.strip_prefix('/') {
                assert_eq!(stack.pop().as_deref(), Some(name), "mismatched </{name}>");
            } else {
                stack.push(tag.split_whitespace().next().unwrap().to_string());
            }
            rest = &rest[end + 1..];
        }
        assert!(stack.is_empty(), "unclosed tags: {stack:?}");
    }

    #[test]
    fn plist_is_well_formed_with_escaped_paths() {
        let f = launchd_plist(&spec());
        assert_eq!(f.path, PathBuf::from("/Users/alex/Library/LaunchAgents/local.ttp.hub.plist"));
        assert_well_formed(&f.contents);
        let c = &f.contents;
        assert!(c.contains("<string>/Users/alex/Library/Application Support/ttp/ttp &amp; co.toml</string>"));
        assert!(!c.contains("ttp & co"), "raw & must be escaped");
        for key in [
            "Label",
            "ProgramArguments",
            "RunAtLoad",
            "KeepAlive",
            "ThrottleInterval",
            "ProcessType",
            "StandardOutPath",
            "StandardErrorPath",
            "EnvironmentVariables",
            "RUST_LOG",
            "PATH",
        ] {
            assert!(c.contains(&format!("<key>{key}</key>")), "missing {key}");
        }
        assert!(c.contains("<string>local.ttp.hub</string>"));
        assert!(c.contains("<string>--config</string>") && c.contains("<string>serve</string>"));
        assert!(c.contains("/opt/homebrew/bin:/usr/local/bin"));
        assert!(c.contains("<string>/Users/alex/Library/Logs/ttp/ttp.log</string>"));
        assert!(c.contains("<key>SuccessfulExit</key>\n\t\t<false/>"));
        assert_eq!(f.mode, 0o644);
    }

    #[test]
    fn xml_escaping() {
        assert_eq!(xml_escape(r#"a&b<c>"d"'e"#), "a&amp;b&lt;c&gt;&quot;d&quot;&apos;e");
    }

    #[test]
    fn relative_paths_are_rejected() {
        assert!(ServiceSpec::new("ttp".into(), "/c.toml".into(), "/home/u".into()).is_err());
    }

    #[test]
    fn launchctl_command_lines() {
        let plist = Path::new("/Users/v/Library/LaunchAgents/local.ttp.hub.plist");
        let cmds = launchd_install_cmds(501, plist);
        assert_eq!(
            cmds[0],
            Cmd {
                program: "launchctl".into(),
                args: vec!["bootout".into(), "gui/501/local.ttp.hub".into()],
                ignore_failure: true
            }
        );
        assert_eq!(cmds[1].args, vec!["bootstrap", "gui/501", "/Users/v/Library/LaunchAgents/local.ttp.hub.plist"]);
        assert!(!cmds[1].ignore_failure);
        assert_eq!(launchd_uninstall_cmds(501)[0].args, vec!["bootout", "gui/501/local.ttp.hub"]);
        assert!(launchd_uninstall_cmds(501)[0].ignore_failure);
        assert_eq!(launchd_status_cmd(501).args, vec!["print", "gui/501/local.ttp.hub"]);
    }

    #[test]
    fn parses_launchctl_print() {
        let out = "gui/501/local.ttp.hub = {\n\tactive count = 1\n\tpath = /Users/v/Library/LaunchAgents/local.ttp.hub.plist\n\
            \tstate = running\n\n\tprogram = /x/ttp\n\tenvironment = {\n\t\tstate = nested\n\t}\n\tpid = 4242\n\
            \tlast exit code = (never exited)\n}\n";
        let st = parse_launchd_print(out);
        assert_eq!(st.state.as_deref(), Some("running"));
        assert_eq!(st.pid.as_deref(), Some("4242"));
        assert_eq!(st.last_exit.as_deref(), Some("(never exited)"));
        assert_eq!(st.to_string(), "state running, pid 4242, last exit (never exited)");
    }

    #[test]
    fn systemd_quoting() {
        assert_eq!(systemd_quote("/a b/ttp"), "\"/a b/ttp\"");
        assert_eq!(systemd_quote(r#"x"y\z%n$HOME"#), r#""x\"y\\z%%n$$HOME""#);
    }

    #[test]
    fn user_unit_quotes_exec_start() {
        let f = systemd_user_unit(&spec());
        assert_eq!(f.path, PathBuf::from("/Users/alex/.config/systemd/user/ttp.service"));
        assert!(f.contents.contains(
            "ExecStart=\"/Users/alex/Projects/ttp/target/release/ttp\" --config \
             \"/Users/alex/Library/Application Support/ttp/ttp & co.toml\" serve"
        ));
        assert!(f.contents.contains("Restart=on-failure"));
        assert!(f.contents.contains("Environment=\"RUST_LOG=ttp=info\""));
        assert!(f.contents.contains("WantedBy=default.target"));
    }

    #[test]
    fn system_unit_is_hardened() {
        let opts = SystemUnitOpts { user: "ttp".into(), data_dir: "/var/lib/ttp data".into(), bind_low_port: false };
        let c = systemd_system_unit(&spec(), &opts).contents;
        for line in [
            "NoNewPrivileges=yes",
            "ProtectSystem=strict",
            "ProtectHome=read-only",
            "ReadWritePaths=\"/var/lib/ttp data\"",
            "PrivateTmp=yes",
            "RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK",
            "SystemCallFilter=@system-service",
            "Restart=on-failure",
            "User=ttp",
            "\nCapabilityBoundingSet=\n",
            "WantedBy=multi-user.target",
        ] {
            assert!(c.contains(line), "missing {line:?}");
        }
        assert!(!c.contains("CAP_NET_BIND_SERVICE"));

        let low = SystemUnitOpts { bind_low_port: true, ..opts };
        let c = systemd_system_unit(&spec(), &low).contents;
        assert!(c.contains("CapabilityBoundingSet=CAP_NET_BIND_SERVICE"));
        assert!(c.contains("AmbientCapabilities=CAP_NET_BIND_SERVICE"));
    }

    #[test]
    fn systemctl_command_lines() {
        let install = systemd_user_install_cmds();
        assert_eq!(install[0].args, vec!["--user", "daemon-reload"]);
        assert_eq!(install[1].args, vec!["--user", "enable", "--now", "ttp.service"]);
        let un = systemd_user_uninstall_cmds();
        assert_eq!(un[0].args, vec!["--user", "disable", "--now", "ttp.service"]);
        assert!(un[0].ignore_failure);
    }

    #[test]
    fn parses_systemctl_show() {
        let st = parse_systemd_show("ActiveState=active\nSubState=running\nMainPID=99\nExecMainStatus=0\n");
        assert_eq!(st.to_string(), "state active (running), pid 99, last exit 0");
        let st = parse_systemd_show("ActiveState=inactive\nSubState=dead\nMainPID=0\nExecMainStatus=1\n");
        assert_eq!(st.pid, None);
        assert_eq!(st.state.as_deref(), Some("inactive (dead)"));
    }
}
