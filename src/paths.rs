//! Path resolution for the `tl` application.
//!
//! `tl` stores all of its state under the `tl` directory, following the XDG
//! Base Directory Specification. The user timeline is a git repository located
//! at `<data_root>/timeline`, and the `FOLLOW` submodules live inside it.
//!
//! The data root and config file location can be overridden at runtime via
//! command-line flags (see [`Paths::resolve`]), which is what the integration
//! tests use to keep every run isolated.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

/// Resolved filesystem layout for the application.
#[derive(Debug, Clone)]
pub struct Paths {
    /// Root directory holding all `tl` data (timeline repository and friends).
    pub data_root: PathBuf,
    /// The user timeline git repository.
    pub timeline: PathBuf,
    /// Directory (inside [`Paths::timeline`]) holding the followed submodules.
    pub follow: PathBuf,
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
        Ok(Self {
            timeline: data_root.join("timeline"),
            follow: data_root.join("timeline").join("FOLLOW"),
            data_root,
            config_file,
        })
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
        assert_eq!(paths.timeline, data.join("timeline"));
        assert_eq!(paths.follow, data.join("timeline").join("FOLLOW"));
    }

    #[test]
    fn resolve_defaults_are_xdg_based() {
        let paths = Paths::resolve(None, None).expect("resolve");
        assert!(paths.timeline.to_string_lossy().ends_with("tl/timeline"));
        assert!(paths.config_file.to_string_lossy().ends_with("tl/tl.toml"));
    }
}
