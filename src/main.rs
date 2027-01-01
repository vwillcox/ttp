use std::io::IsTerminal;
use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use tracing_subscriber::EnvFilter;

use ttp::config::{Config, PqPolicy};
use ttp::secrets::{self, SecretName};

#[derive(Parser)]
#[command(name = "ttp", version, about = "Tunnel-first, post-quantum reverse proxy manager")]
struct Cli {
    /// Config file [default: <platform config dir>/ttp/ttp.toml]
    #[arg(long, short, global = true)]
    config: Option<PathBuf>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the hub: the proxy, cloudflared for the hub tunnel, certificate renewal and the dashboard.
    Serve,
    /// Run only the read-only web dashboard, until Ctrl-C (or enrol a passkey).
    Ui {
        /// Address to listen on [default: ui.listen from the config, 127.0.0.1:7080].
        #[arg(long)]
        listen: Option<std::net::SocketAddr>,
        #[command(subcommand)]
        action: Option<UiCmd>,
    },
    /// Run `ttp serve` as a background service (macOS LaunchAgent, Linux systemd user unit).
    Service {
        #[command(subcommand)]
        action: ServiceCmd,
    },
    /// Issue certificates.
    Cert {
        #[command(subcommand)]
        action: CertCmd,
    },
    /// Cloudflare tunnels, DNS and Access.
    Cloudflare {
        #[command(subcommand)]
        action: CfCmd,
    },
    /// Files for running a tunnel connector on another machine.
    Connector {
        #[command(subcommand)]
        action: ConnectorCmd,
    },
    /// Check the config, certificates and upstream TLS settings without serving.
    Check,
    /// List configured sites.
    Sites,
    /// The read-only status feed for a dashboard elsewhere in the house.
    Status {
        #[command(subcommand)]
        action: StatusCmd,
    },
    /// Import proxy hosts from Nginx Proxy Manager's database.sqlite.
    ImportNpm {
        /// Path to a copy of NPM's database.sqlite.
        db: PathBuf,
        /// Directory on this machine holding a copy of NPM's /data folder,
        /// used to rewrite file paths from its custom nginx settings.
        #[arg(long)]
        npm_data: Option<PathBuf>,
        /// Overwrite the config file if it exists.
        #[arg(long)]
        force: bool,
    },
    /// Manage provider credentials in the OS keychain.
    Secret {
        #[command(subcommand)]
        action: SecretCmd,
    },
    /// Connect to a TLS server and show whether the key exchange is post-quantum.
    PqCheck {
        /// host or host:port (port defaults to 443).
        target: String,
        /// Server name to send and verify, if different from the host.
        #[arg(long)]
        sni: Option<String>,
        /// CA bundle to verify against instead of the public roots.
        #[arg(long)]
        ca: Option<PathBuf>,
        /// Offer only X25519MLKEM768, so a server without it fails.
        #[arg(long)]
        require_pq: bool,
    },
}

#[derive(Subcommand)]
enum UiCmd {
    /// Print a one-time code (valid 10 minutes) for enrolling a passkey in the web UI.
    Enroll {
        /// Label for the new passkey, e.g. "laptop".
        #[arg(long, default_value = "passkey")]
        name: String,
    },
}

#[derive(Subcommand)]
enum StatusCmd {
    /// Print the connection code to paste into the dashboard. It lets whoever has it read the feed.
    Code {
        /// Make a new token first, so codes given out before stop working.
        #[arg(long)]
        new: bool,
    },
}

#[derive(Subcommand)]
enum SecretCmd {
    /// Store a credential. Prompts with hidden input, or reads one line from piped stdin.
    Set {
        name: SecretName,
        /// Store without checking it with the provider first.
        #[arg(long)]
        no_verify: bool,
        /// Store in an owner-only file instead of the OS keychain. For hubs
        /// nobody watches: on macOS the Keychain asks again after every update.
        #[arg(long)]
        file: bool,
    },
    /// Move a credential from the OS keychain to an owner-only file (and
    /// delete the keychain copy). Never prints the value.
    MoveToFile { name: SecretName },
    /// Check a stored credential with its provider. Never prints the value.
    Check { name: SecretName },
    /// Remove a stored credential, from its file and the OS keychain.
    Delete { name: SecretName },
}

#[derive(Subcommand)]
enum ServiceCmd {
    /// Install and start the service for this binary and config. Run it in the
    /// logged-in desktop session on macOS, once certificates and tokens are in place.
    Install,
    /// Stop and remove the service.
    Uninstall,
    /// Show whether the service is running.
    Status,
}

#[derive(Subcommand)]
enum CertCmd {
    /// Issue (or re-issue) a site's certificate now, via DNS-01.
    Issue {
        /// The site's name in the config.
        site: String,
        /// Use Let's Encrypt's staging CA (untrusted certificates, saved under <cert_dir>/staging).
        #[arg(long)]
        staging: bool,
    },
}

#[derive(Subcommand)]
enum CfCmd {
    /// Show the account, zones, tunnels and ttp's Access apps. Read-only.
    Status,
    /// Requests per site over the last 7 days, from Cloudflare's analytics. Read-only.
    Traffic {
        /// List this site's server errors too.
        #[arg(long)]
        errors: Option<String>,
    },
    /// Show what `apply` would change for a connector. Read-only.
    Plan {
        #[arg(long, default_value = "hub")]
        connector: String,
    },
    /// Make the planned changes. DNS replacements are saved for rollback first.
    Apply {
        #[arg(long, default_value = "hub")]
        connector: String,
        /// Only make DNS/Access changes for these hosts (tunnel and ingress always).
        #[arg(long, conflicts_with = "tunnel_only")]
        host: Vec<String>,
        /// Only create the tunnel and set its ingress: no DNS or Access changes.
        #[arg(long)]
        tunnel_only: bool,
        /// Don't ask for confirmation.
        #[arg(long)]
        yes: bool,
    },
    /// Put back the DNS records saved in a rollback file.
    Rollback {
        /// A rollback file written by `apply` (in <data dir>/ttp/rollback/).
        file: PathBuf,
        /// Don't ask for confirmation.
        #[arg(long)]
        yes: bool,
    },
    /// Save a tunnel's run token to a 0600 file (default: where `serve` looks).
    TunnelToken {
        #[arg(long, default_value = "hub")]
        connector: String,
        /// Where to write it [default: <data dir>/ttp/tunnels/<tunnel>.token].
        #[arg(long)]
        out: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum ConnectorCmd {
    /// Write a docker compose / systemd bundle for a connector machine.
    Bundle {
        /// The connector's name in the config.
        name: String,
        /// Directory to write the bundle to (it contains the tunnel token).
        #[arg(long)]
        out: PathBuf,
    },
}

fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| "ttp=info".into()))
        .init();
    let cli = Cli::parse();
    let runtime = tokio::runtime::Runtime::new().expect("starting the async runtime");
    match runtime.block_on(run(cli)) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("error: {e:#}");
            ExitCode::FAILURE
        }
    }
}

async fn run(cli: Cli) -> Result<ExitCode> {
    let config_path = cli.config.unwrap_or_else(Config::default_path);
    match cli.cmd {
        Cmd::Serve => ttp::ops::serve(config_path.clone(), Config::load(&config_path)?).await?,
        Cmd::Ui { action: Some(UiCmd::Enroll { name }), .. } => {
            let cfg = Config::load(&config_path)?;
            let code = ttp::web::auth::create_enrolment(&ttp::web::store::default_data_dir(), &name)?;
            let minutes = ttp::web::auth::ENROL_TTL.as_secs() / 60;
            println!("Enrolment code for {name:?} (one passkey, valid {minutes} minutes):\n\n    {code}\n");
            println!("Enter it at:");
            println!(
                "    http://localhost:{}/enroll   (on this machine, or through an SSH tunnel)",
                cfg.ui.listen.port()
            );
            if let Some(host) = &cfg.ui.public_host {
                println!("    https://{host}/enroll   (through Cloudflare Access)");
            }
            println!("\nA passkey works only at the address it was made on: enrol one for each.");
        }
        Cmd::Ui { listen, action: None } => {
            let mut cfg = Config::load(&config_path)?;
            // The UI answers only on its own port, so --listen replaces ui.listen.
            if let Some(l) = listen {
                cfg.ui.listen = l;
            }
            let listener = ttp::web::bind(&cfg, cfg.ui.listen).await?;
            let addr = listener.local_addr()?;
            let url = if addr.ip().is_loopback() {
                format!("http://localhost:{}/", addr.port())
            } else {
                format!("http://{addr}/")
            };
            println!("Dashboard: {url}  (read-only; Ctrl-C to stop)");
            ttp::web::serve(listener, ttp::web::AppState::new(cfg), ttp::proxy::shutdown_signal()).await?;
        }
        Cmd::Service { action } => match action {
            ServiceCmd::Install => {
                Config::load(&config_path)?;
                let spec = ttp::service::ServiceSpec::detect(&config_path)?;
                for line in ttp::service::install(&spec)? {
                    println!("{line}");
                }
            }
            ServiceCmd::Uninstall => {
                let home = dirs::home_dir().context("finding the home directory")?;
                for line in ttp::service::uninstall(&home)? {
                    println!("{line}");
                }
            }
            ServiceCmd::Status => println!("{}", ttp::service::status()?),
        },
        Cmd::Cert { action } => cert(action, &Config::load(&config_path)?).await?,
        Cmd::Cloudflare { action } => cloudflare(action, &Config::load(&config_path)?).await?,
        Cmd::Connector { action } => connector(action, &Config::load(&config_path)?).await?,
        Cmd::Check => {
            let cfg = Config::load(&config_path)?;
            let built = ttp::proxy::build(&cfg)?;
            println!("{}: {} sites, config OK", config_path.display(), cfg.sites.len());
            for site in &built.missing_certs {
                println!("  no certificate yet: {site}");
            }
            for w in cfg.warnings() {
                println!("  warning: {w}");
            }
        }
        Cmd::Sites => {
            let cfg = Config::load(&config_path)?;
            println!("{:<28} {:<10} {:<9} {:<28} HOSTS", "NAME", "EXPOSURE", "CONNECTOR", "UPSTREAM");
            for s in &cfg.sites {
                let exposure = format!("{:?}", s.exposure).to_lowercase();
                let name = if s.enabled { s.name.clone() } else { format!("{} (off)", s.name) };
                println!("{name:<28} {exposure:<10} {:<9} {:<28} {}", s.connector, s.serves(), s.hosts.join(", "));
            }
        }
        Cmd::Status { action: StatusCmd::Code { new } } => {
            let cfg = Config::load(&config_path)?;
            let status = cfg.status.context(
                "the status feed is off: add a [status] section with listen = \"<this machine's address>:7443\" to the config",
            )?;
            println!("{}", ttp::status::code(&ttp::status::default_dir(), status.listen, new)?);
        }
        Cmd::ImportNpm { db, npm_data, force } => {
            if config_path.exists() && !force {
                bail!("{} already exists; pass --force to overwrite it", config_path.display());
            }
            let sites = ttp::import_npm::import(&db, npm_data.as_deref())?;
            let mut cfg = Config { sites, ..Default::default() };
            cfg.normalize();
            cfg.validate().context("the imported sites don't form a valid config")?;
            cfg.save(&config_path)?;
            let noted = cfg.sites.iter().filter(|s| !s.notes.is_empty()).count();
            println!("Imported {} sites into {}", cfg.sites.len(), config_path.display());
            println!("Every site is exposure = \"lan\": nothing is public until you choose cloudflare or vps.");
            if noted > 0 {
                println!("{noted} sites have notes about settings that need your attention.");
            }
        }
        Cmd::Secret { action } => secret(action).await?,
        Cmd::PqCheck { target, sni, ca, require_pq } => {
            let addr = if target.rsplit_once(':').is_some_and(|(_, p)| p.parse::<u16>().is_ok()) {
                target.clone()
            } else {
                format!("{target}:443")
            };
            let host = addr.rsplit_once(':').map(|(h, _)| h).unwrap_or(&addr);
            let name = sni.as_deref().unwrap_or(host.trim_start_matches('[').trim_end_matches(']'));
            let pq = if require_pq { PqPolicy::Require } else { PqPolicy::Prefer };
            let hs = ttp::tls::probe(&addr, name, ca.as_deref(), pq).await?;
            let verdict = if hs.is_post_quantum() { "post-quantum" } else { "NOT post-quantum" };
            println!(
                "{addr}  {}  {}  {}  ALPN {}  => {verdict}",
                hs.version,
                hs.cipher_suite,
                hs.key_exchange,
                hs.alpn.as_deref().unwrap_or("-")
            );
            if !hs.is_post_quantum() {
                return Ok(ExitCode::from(2));
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}

async fn secret(action: SecretCmd) -> Result<()> {
    match action {
        SecretCmd::Set { name, no_verify, file } => {
            let value = secrets::read_from_user(name)?;
            if !no_verify {
                verify(name, secrets::Secret::new(value.expose().to_owned())?).await?;
            }
            if file {
                let path = secrets::store_file(name, &value)?;
                println!("Saved the {} to {} (readable only by you).", name.label(), path.display());
            } else {
                secrets::store(name, &value)?;
                println!("Saved the {} to the OS keychain.", name.label());
                if secrets::file_path(name).exists() {
                    println!(
                        "Note: {} exists and is used instead; delete it to use the keychain.",
                        secrets::file_path(name).display()
                    );
                }
            }
        }
        SecretCmd::MoveToFile { name } => {
            let value = secrets::load_keychain(name)?
                .with_context(|| format!("no {} in the OS keychain to move", name.label()))?;
            let path = secrets::store_file(name, &value)?;
            println!("Saved the {} to {} (readable only by you).", name.label(), path.display());
            match secrets::delete(name) {
                Ok(_) => println!("Deleted the keychain copy."),
                Err(e) => println!("Couldn't delete the keychain copy ({e:#}); the file is used regardless."),
            }
        }
        SecretCmd::Check { name } => verify(name, secrets::require(name)?).await?,
        SecretCmd::Delete { name } => {
            let in_file = secrets::delete_file(name)?;
            let in_keychain = secrets::delete(name)?;
            match (in_file, in_keychain) {
                (false, false) => println!("No {} was stored.", name.label()),
                _ => println!(
                    "Deleted the {}{}{}.",
                    name.label(),
                    if in_file { " file" } else { "" },
                    if in_keychain { if in_file { " and keychain copy" } else { " from the OS keychain" } } else { "" }
                ),
            }
        }
    }
    Ok(())
}

async fn verify(name: SecretName, value: secrets::Secret) -> Result<()> {
    match name {
        SecretName::Cloudflare => {
            let status =
                ttp::cloudflare::Client::new(value)?.verify_token().await.context("Cloudflare rejected the token")?;
            let expires = status.expires_on.as_deref().unwrap_or("never");
            println!("Cloudflare token {} is active (expires {expires}).", status.id);
        }
        SecretName::MythicBeasts => {
            println!("Mythic Beasts keys can't be checked yet (phase 2); not verified.");
        }
    }
    Ok(())
}

async fn cert(action: CertCmd, cfg: &Config) -> Result<()> {
    match action {
        CertCmd::Issue { site, staging } => {
            let ca = if staging { "Let's Encrypt staging" } else { "Let's Encrypt" };
            println!(
                "Requesting a certificate for {site:?} from {ca} (DNS-01 via Cloudflare). Using ttp's ACME account means agreeing to the CA's subscriber agreement."
            );
            let issued = ttp::ops::cert_issue(cfg, &site, staging).await?;
            println!("Issued: {} (expires {})", issued.fullchain.display(), ttp::acme::fmt_time(issued.not_after));
        }
    }
    Ok(())
}

async fn cloudflare(action: CfCmd, cfg: &Config) -> Result<()> {
    use ttp::cloudflare::{self as cf, Client};
    match action {
        CfCmd::Traffic { errors } => {
            use ttp::visits::{self, Totals};
            let t = visits::fetch_cloudflare(&Client::from_keychain()?, cfg).await?;
            let start = visits::period_start(visits::now_unix(), visits::MAX_HOURS);
            println!("{:<24} {:>10}  TOP COUNTRIES (last 7 days)", "SITE", "REQUESTS");
            for s in cfg.sites.iter().filter(|s| t.covered.contains(&s.name)) {
                let sum = Totals::new(t.rows.iter().filter(|r| r.site == s.name), start, visits::MAX_HOURS);
                let top: Vec<String> = sum.countries.iter().take(5).map(|(c, n)| format!("{c} {n}")).collect();
                println!("{:<24} {:>10}  {}", s.name, sum.total, top.join(", "));
            }
            if let Some(site) = errors {
                println!("\nServer errors on {site}, newest first:");
                let mut list: Vec<_> = t.server_errors.iter().filter(|e| e.site == site).collect();
                list.sort_by_key(|e| std::cmp::Reverse(e.time));
                for e in list {
                    let at = ttp::acme::fmt_time(std::time::UNIX_EPOCH + std::time::Duration::from_secs(e.time));
                    println!("  {at}  {} x{}  {} {}  ({:?})", e.status, e.count, e.method, e.path, e.cause);
                }
            }
            for e in &t.errors {
                println!("  not fetched: {e}");
            }
            if t.needs_permission {
                bail!("give the API token the permission Zone · Analytics · Read");
            }
        }
        CfCmd::Status => {
            let client = Client::from_keychain()?;
            let account = client.account_id(&cfg.cloudflare).await?;
            println!("account {account}");
            for z in client.zones().await? {
                println!("  zone {:<22} {}", z.name, z.id);
            }
            let tunnels = client.tunnels(&account).await?;
            if tunnels.is_empty() {
                println!("  no tunnels");
            }
            for t in tunnels {
                println!("  tunnel {:<20} {} {}", t.name, t.id, t.status.as_deref().unwrap_or("-"));
            }
            for app in client.access_apps(&account).await?.iter().filter(|a| a.name.starts_with("ttp: ")) {
                println!(
                    "  access app {} ({}) aud={}",
                    app.name,
                    app.domain.as_deref().unwrap_or("-"),
                    app.aud.as_deref().unwrap_or("-")
                );
            }
        }
        CfCmd::Plan { connector } => {
            let (_, _, changes) = ttp::ops::cloudflare_plan(cfg, &connector).await?;
            print_changes(&changes);
        }
        CfCmd::Apply { connector, host, tunnel_only, yes } => {
            let (client, live, changes) = ttp::ops::cloudflare_plan(cfg, &connector).await?;
            let changes =
                if tunnel_only { ttp::ops::only_tunnel(changes) } else { ttp::ops::only_hosts(changes, &host) };
            print_changes(&changes);
            if changes.is_empty() {
                return Ok(());
            }
            confirm(&format!("Apply these {} changes at Cloudflare?", changes.len()), yes)?;
            for line in cf::apply(&client, cfg, &live.account_id, &changes).await? {
                println!("  done: {line}");
            }
        }
        CfCmd::Rollback { file, yes } => {
            let rb = cf::apply::read_rollback(&file)?;
            println!("Restore {} to {} record(s) saved at {}:", rb.host, rb.old_records.len(), rb.created);
            for r in &rb.old_records {
                println!("  {r:?}");
            }
            confirm("Remove the tunnel CNAME and put these back?", yes)?;
            let client = Client::from_keychain()?;
            for line in cf::rollback(&client, &file).await? {
                println!("  done: {line}");
            }
        }
        CfCmd::TunnelToken { connector, out } => {
            let out = out.unwrap_or_else(|| ttp::tunnel::token_file(&cfg.cloudflare.tunnel_name(&connector)));
            ttp::ops::save_tunnel_token(cfg, &connector, &out).await?;
            println!(
                "Saved the {} tunnel token to {} (mode 0600).",
                cfg.cloudflare.tunnel_name(&connector),
                out.display()
            );
        }
    }
    Ok(())
}

async fn connector(action: ConnectorCmd, cfg: &Config) -> Result<()> {
    match action {
        ConnectorCmd::Bundle { name, out } => {
            let client = ttp::cloudflare::Client::from_keychain()?;
            let token = ttp::ops::fetch_tunnel_token(&client, cfg, &name).await?;
            let bundle = ttp::tunnel::write_connector_bundle(&out, &name, &token)?;
            println!("Wrote the {name} connector bundle to {}:", bundle.dir.display());
            for f in &bundle.files {
                println!("  {}", f.display());
            }
            println!("It contains the tunnel token: copy it to the connector over SSH and keep it private.");
        }
    }
    Ok(())
}

fn print_changes(changes: &[ttp::cloudflare::Change]) {
    if changes.is_empty() {
        println!("Nothing to change.");
    }
    for (i, c) in changes.iter().enumerate() {
        println!("{:>2}. {c}", i + 1);
    }
}

fn confirm(question: &str, yes: bool) -> Result<()> {
    if yes {
        return Ok(());
    }
    if !std::io::stdin().is_terminal() {
        bail!("not confirmed: pass --yes to apply without a prompt");
    }
    eprint!("{question} [y/N] ");
    let mut answer = String::new();
    std::io::stdin().read_line(&mut answer)?;
    if !matches!(answer.trim(), "y" | "Y" | "yes") {
        bail!("cancelled");
    }
    Ok(())
}
