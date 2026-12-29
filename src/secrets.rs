//! Provider credentials, kept in the OS keychain: the macOS Keychain, the
//! Secret Service (gnome-keyring, KWallet) on Linux, or Windows Credential
//! Manager. They never go in the config file, logs or command output.

use std::fmt;
use std::io::{BufRead, IsTerminal};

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

pub fn store(name: SecretName, secret: &Secret) -> Result<()> {
    entry(name)?
        .set_password(secret.expose())
        .with_context(|| format!("saving the {} to the OS keychain", name.label()))
}

pub fn load(name: SecretName) -> Result<Option<Secret>> {
    match entry(name)?.get_password() {
        Ok(value) => Ok(Some(Secret::new(value)?)),
        Err(keyring::Error::NoEntry) => Ok(None),
        Err(e) => Err(e).with_context(|| format!("reading the {} from the OS keychain", name.label())),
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
    fn secrets_are_trimmed_validated_and_redacted() {
        let s = Secret::new("  abc_DEF-123\n".into()).unwrap();
        assert_eq!(s.expose(), "abc_DEF-123");
        assert_eq!(format!("{s:?}"), "Secret([redacted])");
        assert!(Secret::new(" \n".into()).is_err());
        assert!(Secret::new("two words".into()).is_err());
    }
}
