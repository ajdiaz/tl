//! Configuration file handling for the `tl` application.
//!
//! The configuration file is a TOML document stored at
//! `$XDG_CONFIG_HOME/tl/tl.toml`. It holds:
//!
//! * the local user's pull and push URLs,
//! * a human-friendly display name,
//! * a map of followed users (sha3 id → pull URL),
//! * a map of aliases (sha3 id → alias) for display purposes, and
//! * options for the `list` command (e.g. the date format).
//!
//! Aliases are **never** stored inside the timeline repository; they only live
//! in this configuration file.
//!
//! # Example
//!
//! ```toml
//! [user]
//! name = "alice"
//! pull_url = "https://example.com/alice/timeline.git"
//! push_url = "git@example.com:alice/timeline.git"
//!
//! [list]
//! date_format = "%Y-%m-%d %H:%M:%S"
//!
//! [following]
//! "3f4a..." = "https://example.com/bob/timeline.git"
//!
//! [aliases]
//! "3f4a..." = "bob"
//! ```

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

/// The local user profile.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct User {
    /// Human-friendly display name.
    pub name: Option<String>,
    /// URL used to pull the user timeline.
    pub pull_url: Option<String>,
    /// URL used to push the user timeline.
    pub push_url: Option<String>,
}

/// The full configuration file contents.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Config {
    /// The local user profile.
    #[serde(default)]
    pub user: User,
    /// Followed users: sha3 user id → repository pull URL.
    #[serde(default)]
    pub following: BTreeMap<String, String>,
    /// Display aliases: sha3 user id → alias.
    #[serde(default)]
    pub aliases: BTreeMap<String, String>,
    /// Options for the `list` command.
    #[serde(default)]
    pub list: List,
}

/// Options that tune the `list` command.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct List {
    /// `strftime`-style format used to render post dates.
    ///
    /// The CLI `--date-format` flag always overrides this value.
    pub date_format: Option<String>,
}

impl Config {
    /// Load the configuration from `path`.
    ///
    /// A missing file yields a default (empty) [`Config`]. A file that exists
    /// but is malformed yields an error.
    ///
    /// # Arguments
    ///
    /// * `path` — path to the TOML configuration file.
    ///
    /// # Returns
    ///
    /// The parsed [`Config`], or an error if the file could not be parsed.
    pub fn load(path: &Path) -> Result<Self> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let raw = fs::read_to_string(path)
            .with_context(|| format!("cannot read config file `{}`", path.display()))?;
        toml::from_str(&raw)
            .with_context(|| format!("cannot parse config file `{}`", path.display()))
    }

    /// Serialize and write the configuration to `path`.
    ///
    /// Creates the parent directory if it does not exist.
    ///
    /// # Arguments
    ///
    /// * `path` — path to write the TOML document to.
    ///
    /// # Returns
    ///
    /// `Ok(())` on success, or an error if writing failed.
    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .with_context(|| format!("cannot create config dir `{}`", parent.display()))?;
        }
        let raw = toml::to_string_pretty(self)?;
        fs::write(path, raw)
            .with_context(|| format!("cannot write config file `{}`", path.display()))
    }

    /// Register (or update) a followed user.
    ///
    /// # Arguments
    ///
    /// * `id` — the sha3 user id of the followed timeline.
    /// * `url` — the repository pull URL of the followed timeline.
    pub fn add_following(&mut self, id: &str, url: &str) {
        self.following.insert(id.to_string(), url.to_string());
    }

    /// Set a display alias for a user id.
    ///
    /// # Arguments
    ///
    /// * `id` — the sha3 user id.
    /// * `alias` — the display alias.
    pub fn set_alias(&mut self, id: &str, alias: &str) {
        self.aliases.insert(id.to_string(), alias.to_string());
    }

    /// Look up the display name for a user id.
    ///
    /// Returns the alias when present, otherwise the short form of the id.
    ///
    /// # Arguments
    ///
    /// * `id` — the sha3 user id.
    ///
    /// # Returns
    ///
    /// The display name for the user id.
    pub fn display_name(&self, id: &str) -> String {
        self.aliases
            .get(id)
            .cloned()
            .unwrap_or_else(|| crate::ids::short_id(id))
    }

    /// Look up the pull URL for a followed user id.
    ///
    /// # Arguments
    ///
    /// * `id` — the sha3 user id.
    ///
    /// # Returns
    ///
    /// `Some(url)` when the user is followed, `None` otherwise.
    pub fn followed_url(&self, id: &str) -> Option<&str> {
        self.following.get(id).map(String::as_str)
    }

    /// The `strftime` date format configured for the `list` command.
    ///
    /// # Returns
    ///
    /// `Some(format)` when set in the config file, `None` otherwise.
    pub fn date_format(&self) -> Option<&str> {
        self.list.date_format.as_deref()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn load_missing_file_is_empty_config() {
        let cfg = Config::load(Path::new("/nonexistent/tl.toml")).expect("load");
        assert!(cfg.user.name.is_none());
        assert!(cfg.following.is_empty());
        assert!(cfg.aliases.is_empty());
    }

    #[test]
    fn save_and_load_round_trips() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("nested").join("tl.toml");

        let mut cfg = Config::default();
        cfg.user.name = Some("alice".into());
        cfg.user.pull_url = Some("https://example.com/alice.git".into());
        cfg.user.push_url = Some("git@example.com:alice.git".into());
        cfg.add_following("abc", "https://example.com/bob.git");
        cfg.set_alias("abc", "bob");

        cfg.save(&path).expect("save");

        let loaded = Config::load(&path).expect("load");
        assert_eq!(loaded.user.name.as_deref(), Some("alice"));
        assert_eq!(
            loaded.followed_url("abc"),
            Some("https://example.com/bob.git")
        );
        assert_eq!(loaded.display_name("abc"), "bob");
    }

    #[test]
    fn display_name_falls_back_to_short_id() {
        let cfg = Config::default();
        let id = crate::ids::user_id("https://example.com/x.git");
        assert_eq!(cfg.display_name(&id), crate::ids::short_id(&id));
    }

    #[test]
    fn malformed_file_is_error() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("tl.toml");
        fs::write(&path, "not [valid toml {{{").expect("write");
        assert!(Config::load(&path).is_err());
    }

    #[test]
    fn save_creates_parent_dirs() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path: PathBuf = dir.path().join("a").join("b").join("c").join("tl.toml");
        Config::default().save(&path).expect("save");
        assert!(path.exists());
    }

    #[test]
    fn sample_file_is_valid_and_in_sync() {
        let sample_path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("config")
            .join("tl.toml.sample");
        let sample_raw = fs::read_to_string(&sample_path).expect("read sample file");
        let cfg = Config::load(&sample_path).expect("sample file must parse as valid Config");

        // Every top-level table documented in the sample.
        for section in ["[user]", "[list]", "[following]", "[aliases]"] {
            assert!(
                sample_raw.contains(section),
                "sample file must document the `{section}` table"
            );
        }

        // Every parameter of the [user] and [list] tables documented in the sample.
        for key in ["name", "pull_url", "push_url", "date_format"] {
            assert!(
                sample_raw.contains(key),
                "sample file must document the `{key}` parameter"
            );
        }

        // A fully-populated Config must survive a round-trip through the sample
        // schema: save then load must preserve every field.
        let mut full = Config::default();
        full.user.name = Some("alice".into());
        full.user.pull_url = Some("https://example.com/alice.git".into());
        full.user.push_url = Some("git@example.com:alice.git".into());
        full.list.date_format = Some("%Y/%m/%d".into());
        full.add_following("abc", "https://example.com/bob.git");
        full.set_alias("abc", "bob");
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("tl.toml");
        full.save(&path).expect("save");
        let round = Config::load(&path).expect("load");
        assert_eq!(round.user.name, Some("alice".into()));
        assert_eq!(
            round.following.get("abc").map(String::as_str),
            Some("https://example.com/bob.git")
        );
        assert_eq!(round.aliases.get("abc").map(String::as_str), Some("bob"));
        assert_eq!(round.date_format(), Some("%Y/%m/%d"));

        // The sample's commented-out values are not active, so parsing it must
        // yield an empty (default) configuration.
        assert!(cfg.user.name.is_none());
        assert!(cfg.following.is_empty());
        assert!(cfg.aliases.is_empty());
    }
}
