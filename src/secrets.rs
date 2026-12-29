//! Provider credentials, kept in the OS keychain (the macOS Keychain, the
//! Secret Service on Linux, Windows Credential Manager) or, if you choose,
//! in an owner-only file under `<data dir>/ttp/secrets/`. They never go in
//! the config file, logs or command output.
//!
//! The file is for unattended hubs. On macOS a Keychain item is tied to the
//! exact build that was allowed to read it (unless the binary is signed with
//! an Apple-issued certificate), so every update asks for "Always Allow"
//! again, on a screen nobody may be watching. A file avoids that, at the
//! cost that any process running as the same user can read it. When the
//! file exists it wins over the keychain.

use std::fmt;
use std::io::{BufRead, IsTerminal};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use clap::ValueEnum;

const SERVICE: &str = "ttp";

/// The credentials ttp knows about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum SecretName {
    /// Cloudflare API token.
    Cloudflare,
    /// Mythic Beasts DNS API key (phase 2).
    MythicBeasts,
}

impl SecretName {
    fn account(self) -> &'static str {
        match self {
            SecretName::Cloudflare => "cloudflare-api-token",
            SecretName::MythicBeasts => "mythic-beasts-api-key",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            SecretName::Cloudflare => "Cloudflare API token",
            SecretName::MythicBeasts => "Mythic Beasts API key",
        }
    }
}

/// A secret value. Its Debug output is redacted, and it has no Display, so
/// it can't end up in a log line or an error message by accident.
pub struct Secret(String);

impl Secret {
    pub fn new(value: String) -> Result<Secret> {
        let value = value.trim().to_owned();
        if value.is_empty() {
            bail!("the value is empty");
        }
        if !value.bytes().all(|b| b.is_ascii_graphic()) {
            bail!("the value contains spaces or unexpected characters; check what you pasted");
        }
        Ok(Secret(value))
    }

    pub fn expose(&self) -> &str {
        &self.0
    }
}

/// A copy is zeroed on drop like the original.
impl Clone for Secret {
    fn clone(&self) -> Secret {
        Secret(self.0.clone())
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret([redacted])")
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        // Best effort: overwrite the bytes before the memory is freed.
        // SAFETY: zero bytes are valid UTF-8.
        unsafe { self.0.as_bytes_mut() }.fill(0);
    }
}

fn entry(name: SecretName) -> Result<keyring::Entry> {
    keyring::Entry::new(SERVICE, name.account()).context("opening the OS keychain")
}

/// Where the owner-only secret files live.
pub fn secrets_dir() -> PathBuf {
    dirs::data_dir().unwrap_or_else(|| PathBuf::from(".")).join("ttp").join("secrets")
}

/// The owner-only file a secret is kept in, if it's kept in a file.
pub fn file_path(name: SecretName) -> PathBuf {
    file_in(&secrets_dir(), name)
}

fn file_in(dir: &Path, name: SecretName) -> PathBuf {
    dir.join(name.account())
}

/// Save to the OS keychain.
pub fn store(name: SecretName, secret: &Secret) -> Result<()> {
    entry(name)?
        .set_password(secret.expose())
        .with_context(|| format!("saving the {} to the OS keychain", name.label()))
}

/// Save to the owner-only file (0600, in a 0700 directory) and read it back.
pub fn store_file(name: SecretName, secret: &Secret) -> Result<PathBuf> {
    store_file_in(&secrets_dir(), name, secret)
}

fn store_file_in(dir: &Path, name: SecretName, secret: &Secret) -> Result<PathBuf> {
    let path = file_in(dir, name);
    crate::tunnel::write_token_file(&path, secret).with_context(|| format!("writing {}", path.display()))?;
    match crate::tunnel::read_token_file(&path)? {
        Some(back) if back.expose() == secret.expose() => Ok(path),
        _ => bail!("{} didn't read back the same; not using it", path.display()),
    }
}

/// The secret from its file if there is one, else from the OS keychain.
pub fn load(name: SecretName) -> Result<Option<Secret>> {
    if let Some(s) = load_file_in(&secrets_dir(), name)? {
        return Ok(Some(s));
    }
    load_keychain(name)
}

fn load_file_in(dir: &Path, name: SecretName) -> Result<Option<Secret>> {
    crate::tunnel::read_token_file(&file_in(dir, name))
        .with_context(|| format!("reading the {} from its file", name.label()))
}

/// The secret from the OS keychain only.
pub fn load_keychain(name: SecretName) -> Result<Option<Secret>> {
    match entry(name)?.get_password() {
        Ok(value) => Ok(Some(Secret::new(value)?)),
        Err(keyring::Error::NoEntry) => Ok(None),
        Err(e) => Err(e).with_context(|| format!("reading the {} from the OS keychain", name.label())),
    }
}

/// Delete the secret's file. Ok(false) if there was none.
pub fn delete_file(name: SecretName) -> Result<bool> {
    let path = file_path(name);
    match std::fs::remove_file(&path) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e).with_context(|| format!("deleting {}", path.display())),
    }
}

/// Like [`load`], but a missing secret is an error that says how to add it.
pub fn require(name: SecretName) -> Result<Secret> {
    load(name)?.with_context(|| {
        let arg = name.to_possible_value().map(|v| v.get_name().to_owned()).unwrap_or_default();
        format!("no {} stored yet; run `ttp secret set {arg}`", name.label())
    })
}

pub fn delete(name: SecretName) -> Result<bool> {
    match entry(name)?.delete_credential() {
        Ok(()) => Ok(true),
        Err(keyring::Error::NoEntry) => Ok(false),
        Err(e) => Err(e).with_context(|| format!("deleting the {} from the OS keychain", name.label())),
    }
}

/// Read a secret from the terminal without echoing it, or from stdin when
/// it's piped (`ttp secret set cloudflare < file`).
pub fn read_from_user(name: SecretName) -> Result<Secret> {
    let value = if std::io::stdin().is_terminal() {
        rpassword::prompt_password(format!("Paste the {} (input is hidden), then press Enter: ", name.label()))
            .context("reading from the terminal")?
    } else {
        let mut line = String::new();
        std::io::stdin().lock().read_line(&mut line).context("reading stdin")?;
        line
    };
    Secret::new(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_secret_file_is_private_read_back_and_wins() {
        let dir = tempfile::tempdir().unwrap();
        let secrets = dir.path().join("secrets");
        assert!(load_file_in(&secrets, SecretName::Cloudflare).unwrap().is_none(), "no file yet");
        let path = store_file_in(&secrets, SecretName::Cloudflare, &Secret::new("tok_123".into()).unwrap()).unwrap();
        assert_eq!(path, secrets.join("cloudflare-api-token"));
        assert_eq!(load_file_in(&secrets, SecretName::Cloudflare).unwrap().unwrap().expose(), "tok_123");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
            assert_eq!(std::fs::metadata(&secrets).unwrap().permissions().mode() & 0o777, 0o700);
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
            let err = load_file_in(&secrets, SecretName::Cloudflare).unwrap_err();
            assert!(format!("{err:#}").contains("readable by other users"), "{err:#}");
        }
    }

    #[test]
    fn secrets_are_trimmed_validated_and_redacted() {
        let s = Secret::new("  abc_DEF-123\n".into()).unwrap();
        assert_eq!(s.expose(), "abc_DEF-123");
        assert_eq!(format!("{s:?}"), "Secret([redacted])");
        assert!(Secret::new(" \n".into()).is_err());
        assert!(Secret::new("two words".into()).is_err());
    }
}
