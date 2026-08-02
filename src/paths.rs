//! Path resolution for the `tl` application.
//!
//! `tl` stores all of its state under the `tl` directory, following the XDG
//! Base Directory Specification. Each user repository is a git repository
//! located at `<data_root>/repos/<name>/timeline`, and the `FOLLOW` submodules
//! live inside each timeline.
//!
//! The data root and config file location can be overridden at runtime via
//! command-line flags (see [`Paths::resolve`]), which is what the integration
//! tests use to keep every run isolated.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

/// Resolved filesystem layout for the application.
#[derive(Debug, Clone)]
pub struct Paths {
    /// Root directory holding all `tl` data.
    pub data_root: PathBuf,
    /// Root directory holding all user repositories.
    pub repos_root: PathBuf,
    /// Path to the TOML configuration file.
    pub config_file: PathBuf,
}

impl Paths {
    /// Resolve the layout, honouring explicit overrides for the data root and
    /// configuration file. When no override is given, XDG defaults are used:
    ///
    /// * data root: `$XDG_DATA_HOME/tl` (falling back to `~/.local/share/tl`)
    /// * config file: `$XDG_CONFIG_HOME/tl/tl.toml` (falling back to `~/.config/tl/tl.toml`)
    ///
    /// # Arguments
    ///
    /// * `data_override` — an optional explicit data root directory.
    /// * `config_override` — an optional explicit configuration file path.
    ///
    /// # Returns
    ///
    /// The resolved [`Paths`] structure, or an error when neither a data
    /// directory nor a home directory can be determined.
    pub fn resolve(data_override: Option<&Path>, config_override: Option<&Path>) -> Result<Self> {
        let home = dirs::home_dir().context("cannot determine home directory")?;
        let data_root = data_override.map(Path::to_path_buf).unwrap_or_else(|| {
            dirs::data_dir()
                .unwrap_or_else(|| home.join(".local").join("share"))
                .join("tl")
        });
        let config_file = config_override.map(Path::to_path_buf).unwrap_or_else(|| {
            dirs::config_dir()
                .unwrap_or_else(|| home.join(".config"))
                .join("tl")
                .join("tl.toml")
        });
        let repos_root = data_root.join("repos");
        Ok(Self {
            data_root,
            repos_root,
            config_file,
        })
    }

    /// Compute the configuration file path for a given CLI `--config` override.
    ///
    /// Used to load the configuration before resolving the data directory
    /// (which itself can be configured via the `[data_dir]` key).
    ///
    /// # Arguments
    ///
    /// * `config_override` — the value of `--config`, if any.
    ///
    /// # Returns
    ///
    /// The path the configuration file lives at (it may not exist yet).
    pub fn config_file_path(config_override: Option<&Path>) -> PathBuf {
        let home = dirs::home_dir().unwrap_or_else(|| PathBuf::from("."));
        config_override.map(Path::to_path_buf).unwrap_or_else(|| {
            dirs::config_dir()
                .unwrap_or_else(|| home.join(".config"))
                .join("tl")
                .join("tl.toml")
        })
    }

    /// The directory holding a named repository's timeline.
    ///
    /// # Arguments
    ///
    /// * `name` — the repository name.
    ///
    /// # Returns
    ///
    /// The timeline directory for the named repository.
    pub fn timeline(&self, name: &str) -> PathBuf {
        self.repos_root.join(name).join("timeline")
    }

    /// The `FOLLOW` submodule directory of a named repository's timeline.
    ///
    /// # Arguments
    ///
    /// * `name` — the repository name.
    ///
    /// # Returns
    ///
    /// The follow directory inside the named repository's timeline.
    pub fn follow(&self, name: &str) -> PathBuf {
        self.timeline(name).join("FOLLOW")
    }

    /// The tl-owned keyring directory.
    ///
    /// Public keys imported from followed timelines are stored here, under
    /// format-specific subdirectories (`gpg` and `pqp`), so the user's default
    /// keyrings are never modified.
    ///
    /// # Returns
    ///
    /// The keyring directory under the data root.
    pub fn keyring(&self) -> PathBuf {
        self.data_root.join("keyring")
    }

    /// The tl-owned directory holding the user's own private keys.
    ///
    /// Direct messages are decrypted with the user's secret key, which the user
    /// must import here manually (never via `tl` and never into a timeline).
    /// The directory is separated from [`Paths::keyring`] so the public keys
    /// imported by `tl verify` and the user's secret keys never share a store.
    ///
    /// # Arguments
    ///
    /// * `format` — the signature/encryption format whose keyring to address.
    ///
    /// # Returns
    ///
    /// The private keyring directory for the given format, under the data root.
    pub fn private_keyring(&self, format: crate::keyring::SigFormat) -> PathBuf {
        match format {
            crate::keyring::SigFormat::Pgp => self.keyring().join("private").join("gpg"),
            crate::keyring::SigFormat::Pqp => self.keyring().join("private").join("pqp"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn resolve_applies_overrides() {
        let data = PathBuf::from("/tmp/tl-data");
        let cfg = PathBuf::from("/tmp/tl-cfg/tl.toml");
        let paths = Paths::resolve(Some(&data), Some(&cfg)).expect("resolve");
        assert_eq!(paths.data_root, data);
        assert_eq!(paths.config_file, cfg);
        assert_eq!(paths.repos_root, data.join("repos"));
        assert_eq!(
            paths.timeline("main"),
            data.join("repos").join("main").join("timeline")
        );
        assert_eq!(
            paths.follow("main"),
            data.join("repos")
                .join("main")
                .join("timeline")
                .join("FOLLOW")
        );
        assert_eq!(paths.keyring(), data.join("keyring"));
        assert_eq!(
            paths.private_keyring(crate::keyring::SigFormat::Pgp),
            data.join("keyring").join("private").join("gpg")
        );
        assert_eq!(
            paths.private_keyring(crate::keyring::SigFormat::Pqp),
            data.join("keyring").join("private").join("pqp")
        );
    }

    #[test]
    fn resolve_defaults_are_xdg_based() {
        let paths = Paths::resolve(None, None).expect("resolve");
        assert!(paths.repos_root.to_string_lossy().ends_with("tl/repos"));
        assert!(paths.config_file.to_string_lossy().ends_with("tl/tl.toml"));
    }
}
