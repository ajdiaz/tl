//! Configuration file handling for the `tl` application.
//!
//! The configuration file is a TOML document stored at
//! `$XDG_CONFIG_HOME/tl/tl.toml`. It holds:
//!
//! * a map of user repositories (`[repo.<name>]`), each with its own pull and
//!   push URLs, followed users and aliases,
//! * the name of the default repository (the first one created), and
//! * options for the `list`, `post`, `reply` and `repost` commands (e.g. the
//!   date format and default signing).
//!
//! Every repository is identified by its name, which acts as a human-friendly
//! alias for the SHA3 user id. Aliases are **never** stored inside the timeline
//! repository; they only live in this configuration file.
//!
//! # Example
//!
//! ```toml
//! default_repo = "main"
//!
//! [repo.main]
//! pull_url = "https://example.com/alice/timeline.git"
//! push_url = "git@example.com:alice/timeline.git"
//!
//! [repo.main.following]
//! "3f4a..." = "https://example.com/bob/timeline.git"
//!
//! [repo.main.aliases]
//! "3f4a..." = "bob"
//! ```

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

/// A single user timeline repository.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Repo {
    /// URL used to pull the timeline.
    pub pull_url: String,
    /// URL used to push the timeline.
    pub push_url: String,
    /// Followed users: sha3 user id → repository pull URL.
    #[serde(default)]
    pub following: BTreeMap<String, String>,
    /// Display aliases: sha3 user id → alias.
    #[serde(default)]
    pub aliases: BTreeMap<String, String>,
}

impl Repo {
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
}

/// The full configuration file contents.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Config {
    /// Name of the default repository (the first one created).
    #[serde(default)]
    pub default_repo: String,
    /// Directory where `tl` stores its data (repositories, keyring, …).
    ///
    /// This is the full data root, equivalent to the value passed to the CLI
    /// `--data` flag. The CLI `--data` flag overrides this value. When
    /// neither is set, the XDG data directory (`$XDG_DATA_HOME/tl` or
    /// `~/.local/share/tl`) is used.
    #[serde(default)]
    pub data_dir: Option<String>,
    /// All user repositories, keyed by name.
    #[serde(default)]
    pub repos: BTreeMap<String, Repo>,
    /// Options for the `create` command.
    #[serde(default)]
    pub create: Create,
    /// Options for the `list` command.
    #[serde(default)]
    pub list: List,
    /// Options for the `post` command.
    #[serde(default)]
    pub post: Post,
    /// Options for the `reply` command.
    #[serde(default)]
    pub reply: Reply,
    /// Options for the `repost` command.
    #[serde(default)]
    pub repost: Repost,
    /// Options for the `search` command.
    #[serde(default)]
    pub search: Search,
    /// Options for the `discover` command.
    #[serde(default)]
    pub discover: Discover,
    /// Options for signing posts.
    #[serde(default)]
    pub sign: Sign,
}

/// Options for signing posts with the external `pqp` tool.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Sign {
    /// Path to the `pqp` binary used to sign and verify posts.
    ///
    /// The `--signer` flag overrides the key, but this selects the program.
    #[serde(default)]
    pub program: Option<String>,
    /// The PQP key ID or user ID used to sign posts by default.
    ///
    /// The `--signer` flag on `tl post` / `tl reply` overrides this value.
    #[serde(default)]
    pub key: Option<String>,
    /// Path to the `gpg` binary used to verify OpenPGP-signed posts.
    ///
    /// `gpg` is only invoked on a tl-owned keyring (see [`crate::keyring`]);
    /// the user's default keyring is never touched.
    #[serde(default)]
    pub gpg_program: Option<String>,
    /// Default signing tool: `"pqp"` or `"gpg"`.
    ///
    /// Required when the active repository holds keys of both types. The CLI
    /// `--sign-tool` flag on `tl post` / `tl reply` / `tl repost` overrides
    /// this value.
    #[serde(default)]
    pub tool: Option<String>,
}

/// Options that tune the `create` command.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Create {
    /// Default pull URL applied to `tl create` when `--pull-url` is absent.
    ///
    /// The CLI `--pull-url` flag overrides this value. If neither the flag
    /// nor this config value is set, `tl create` errors out.
    #[serde(default)]
    pub pull_url: Option<String>,
    /// Default push URL applied to `tl create` when `--push-url` is absent.
    ///
    /// The CLI `--push-url` flag overrides this value. If neither the flag
    /// nor this config value is set, `tl create` errors out.
    #[serde(default)]
    pub push_url: Option<String>,
}

/// Options that tune the `post` command.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Post {
    /// Whether to sign every post by default.
    ///
    /// The CLI `--sign` flag overrides this value. When signing is enabled the
    /// signer is resolved from `--signer` or the `[sign] key` config value.
    #[serde(default)]
    pub sign: Option<bool>,
    /// Regular expression used to find user mentions in the post message.
    ///
    /// Every match is reverse-resolved against the active repository's alias
    /// map and replaced with the referenced user's sha3 id before the commit
    /// is created. Matches that do not reference a known alias are left
    /// untouched. The CLI `--regex-mention` flag on `tl post` overrides this
    /// value.
    #[serde(default)]
    pub regex_mention: Option<String>,
}

/// Options that tune the `reply` command.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Reply {
    /// Whether to sign every reply by default.
    ///
    /// The CLI `--sign` flag overrides this value. When signing is enabled the
    /// signer is resolved from `--signer` or the `[sign] key` config value.
    #[serde(default)]
    pub sign: Option<bool>,
}

/// Options that tune the `repost` command.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Repost {
    /// Whether to sign every repost by default.
    ///
    /// The CLI `--sign` flag overrides this value. When signing is enabled the
    /// signer is resolved from `--signer` or the `[sign] key` config value.
    #[serde(default)]
    pub sign: Option<bool>,
}

/// Options that tune the `search` command.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Search {
    /// Treat the `search` pattern as a regular expression instead of a glob.
    ///
    /// The CLI `--regex` flag overrides this value.
    #[serde(default)]
    pub regex: Option<bool>,
}

/// Options that tune the `discover` command.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Discover {
    /// Maximum distance (follow level) to traverse. `None` walks the whole
    /// follow tree.
    ///
    /// The CLI `--depth` flag overrides this value.
    #[serde(default)]
    pub depth: Option<usize>,
    /// Maximum number of repositories to print.
    ///
    /// The CLI `--limit` flag overrides this value.
    #[serde(default)]
    pub limit: Option<usize>,
}

/// Options that tune the `list` command.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct List {
    /// `strftime`-style format used to render post dates.
    ///
    /// The CLI `--date-format` flag always overrides this value.
    pub date_format: Option<String>,
    /// Maximum number of posts to print.
    ///
    /// The CLI `--limit` flag overrides this value.
    #[serde(default)]
    pub limit: Option<usize>,
    /// Exclude the followed timelines and the local "follow" commits from the
    /// output so only the user's own posts and replies are listed.
    ///
    /// The CLI `--no-follow` flag, when given, enables this regardless of
    /// the config value.
    #[serde(default)]
    pub no_follow: Option<bool>,
    /// Print newest posts first.
    ///
    /// The CLI `--reverse` flag, when given, enables this regardless of the
    /// config value.
    #[serde(default)]
    pub reverse: Option<bool>,
    /// Output format: `"table"` (default) or `"json"`.
    ///
    /// The CLI `--format` flag overrides this value. An unknown value is
    /// reported before the list is rendered.
    #[serde(default)]
    pub format: Option<String>,
    /// Comma-separated fields for the table output (see `--fields`).
    ///
    /// The CLI `--fields` flag overrides this value.
    #[serde(default)]
    pub fields: Option<String>,
    /// Keep replies whose original post is not present in any timeline.
    ///
    /// The CLI `--show-orphans` flag, when given, enables this regardless of
    /// the config value.
    pub show_orphans: Option<bool>,
    /// Draw a horizontal line between posts already printed by `tl list` and
    /// new ones (tracked per repository in a `seen.txt` state file).
    ///
    /// The CLI `--no-new-posts-line` flag, when given, disables this
    /// regardless of the config value. Defaults to `true`.
    #[serde(default)]
    pub new_posts_line: Option<bool>,
    /// Character used to render posts in the table.
    ///
    /// The CLI `--kind-post-char` flag overrides this value.
    pub kind_post_char: Option<char>,
    /// Character used to render follows in the table.
    ///
    /// The CLI `--kind-follow-char` flag overrides this value.
    pub kind_follow_char: Option<char>,
    /// Character used to render replies in the table.
    ///
    /// The CLI `--kind-reply-char` flag overrides this value.
    pub kind_reply_char: Option<char>,
    /// Character used to render reposts in the table.
    ///
    /// The CLI `--kind-repost-char` flag overrides this value.
    pub kind_repost_char: Option<char>,
    /// Character used to render direct messages in the table.
    ///
    /// The CLI `--kind-message-char` flag overrides this value.
    pub kind_message_char: Option<char>,
    /// Character used to render published-key commits in the table.
    ///
    /// The CLI `--kind-key-char` flag overrides this value.
    pub kind_key_char: Option<char>,
    /// Character used to render signed messages in the table.
    ///
    /// The CLI `--kind-signed-char` flag overrides this value.
    pub kind_signed_char: Option<char>,
    /// Character used to render signed messages whose signature is invalid or
    /// could not be verified.
    ///
    /// The CLI `--kind-invalid-signed-char` flag overrides this value.
    pub kind_invalid_signed_char: Option<char>,
    /// Character prefixed to the user name/id in the user column of the table.
    ///
    /// The CLI `--user-char` flag overrides this value.
    pub user_char: Option<char>,
    /// Master switch for table colors.
    ///
    /// When `true` (the default) colors are used only when stdout is a
    /// terminal, unless `--no-color` or `--force-color` overrides this.
    #[serde(default)]
    pub color: Option<bool>,
    /// Per-field colors for the table, keyed by field name (`id`, `date`,
    /// `user`, `kind`, `kind_char`, `message`, `account`, `commit`, `repo`,
    /// `message_id`, `parent`). Values are `foreground,background,modifier`
    /// specifications.
    #[serde(default)]
    pub colors: BTreeMap<String, String>,
    /// Number of spaces to indent each reply nesting level in the table.
    ///
    /// The CLI `--reply-indent` flag overrides this value.
    #[serde(default)]
    pub reply_indent: Option<usize>,
    /// Color used to render the signed kind character in the table.
    ///
    /// The CLI `--color-signed-char` flag overrides this value. The other
    /// per-field colors live in the `colors` map.
    #[serde(default)]
    pub color_signed_char: Option<String>,
    /// Color used to highlight URLs found in the message column of the table.
    ///
    /// The CLI `--color-message-url` flag overrides this value.
    #[serde(default)]
    pub color_message_url: Option<String>,
    /// Regex used to match URLs inside the message column of the table.
    ///
    /// The CLI `--regex-message-url` flag overrides this value.
    #[serde(default)]
    pub regex_message_url: Option<String>,
    /// Color used to highlight user mentions in the message column of the
    /// table.
    ///
    /// The CLI `--color-mention` flag overrides this value.
    #[serde(default)]
    pub color_mention: Option<String>,
    /// Regex used to match user mentions inside the message column of the
    /// table.
    ///
    /// The CLI `--regex-mention` flag overrides this value.
    #[serde(default)]
    pub regex_mention: Option<String>,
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

    /// Register a new repository, making it the default when none exists yet.
    ///
    /// # Arguments
    ///
    /// * `name` — the repository name (alias for the user id).
    /// * `pull_url` — URL used to pull the timeline.
    /// * `push_url` — URL used to push the timeline.
    ///
    /// # Returns
    ///
    /// `Ok(())` when the repository was added, or an error if the name is
    /// already in use.
    pub fn add_repo(&mut self, name: &str, pull_url: &str, push_url: &str) -> Result<()> {
        if self.repos.contains_key(name) {
            bail!("repository `{name}` already exists in the config");
        }
        self.repos.insert(
            name.to_string(),
            Repo {
                pull_url: pull_url.to_string(),
                push_url: push_url.to_string(),
                ..Repo::default()
            },
        );
        if self.default_repo.is_empty() {
            self.default_repo = name.to_string();
        }
        Ok(())
    }

    /// Look up a repository by name.
    ///
    /// # Arguments
    ///
    /// * `name` — the repository name.
    ///
    /// # Returns
    ///
    /// `Some(&Repo)` when the repository exists, `None` otherwise.
    pub fn repo(&self, name: &str) -> Option<&Repo> {
        self.repos.get(name)
    }

    /// Mutably look up a repository by name.
    ///
    /// # Arguments
    ///
    /// * `name` — the repository name.
    ///
    /// # Returns
    ///
    /// `Some(&mut Repo)` when the repository exists, `None` otherwise.
    pub fn repo_mut(&mut self, name: &str) -> Option<&mut Repo> {
        self.repos.get_mut(name)
    }

    /// The name of the default repository, when one exists.
    ///
    /// # Returns
    ///
    /// `Some(name)` when a default has been set, `None` otherwise.
    pub fn default_repo(&self) -> Option<&str> {
        if self.default_repo.is_empty() {
            None
        } else {
            Some(self.default_repo.as_str())
        }
    }

    /// The `strftime` date format configured for the `list` command.
    ///
    /// # Returns
    ///
    /// `Some(format)` when set in the config file, `None` otherwise.
    pub fn date_format(&self) -> Option<&str> {
        self.list.date_format.as_deref()
    }

    /// The character configured to render direct messages in `tl list`.
    ///
    /// # Returns
    ///
    /// `Some(char)` when set in the config file, `None` otherwise.
    pub fn kind_message_char(&self) -> Option<char> {
        self.list.kind_message_char
    }

    /// The character configured to render published-key commits in `tl list`.
    ///
    /// # Returns
    ///
    /// `Some(char)` when set in the config file, `None` otherwise.
    pub fn kind_key_char(&self) -> Option<char> {
        self.list.kind_key_char
    }

    /// The character configured to render signed messages with an invalid or
    /// unverifiable signature in `tl list`.
    ///
    /// # Returns
    ///
    /// `Some(char)` when set in the config file, `None` otherwise.
    pub fn kind_invalid_signed_char(&self) -> Option<char> {
        self.list.kind_invalid_signed_char
    }

    /// The path to the `pqp` binary used for signing.
    ///
    /// # Returns
    ///
    /// The configured program path, or the default `pqp`.
    pub fn sign_program(&self) -> &str {
        self.sign.program.as_deref().unwrap_or("pqp")
    }

    /// The default PQP key used to sign posts, if configured.
    ///
    /// # Returns
    ///
    /// `Some(key)` when a signing key is configured.
    pub fn sign_key(&self) -> Option<&str> {
        self.sign.key.as_deref()
    }

    /// The path to the `gpg` binary used to verify OpenPGP-signed posts.
    ///
    /// # Returns
    ///
    /// The configured program path, or the default `gpg`.
    pub fn gpg_program(&self) -> &str {
        self.sign.gpg_program.as_deref().unwrap_or("gpg")
    }

    /// The default signing tool configured for the `[sign]` section.
    ///
    /// # Returns
    ///
    /// `Some("pqp")` / `Some("gpg")` when set in the config file, `None`
    /// otherwise.
    pub fn sign_tool(&self) -> Option<&str> {
        self.sign.tool.as_deref()
    }

    /// Whether `tl search` should treat its pattern as a regular expression.
    ///
    /// # Returns
    ///
    /// `Some(true)`/`Some(false)` when set in the config file, `None`
    /// otherwise.
    pub fn search_regex(&self) -> Option<bool> {
        self.search.regex
    }

    /// The configured parent directory under which `tl` stores its data.
    ///
    /// # Returns
    ///
    /// `Some(path)` when set in the config file, `None` otherwise.
    pub fn data_dir(&self) -> Option<&str> {
        self.data_dir.as_deref()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn load_missing_file_is_empty_config() {
        let cfg = Config::load(Path::new("/nonexistent/tl.toml")).expect("load");
        assert!(cfg.repos.is_empty());
        assert!(cfg.default_repo().is_none());
    }

    #[test]
    fn save_and_load_round_trips() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("nested").join("tl.toml");

        let mut cfg = Config::default();
        cfg.add_repo(
            "main",
            "https://example.com/alice.git",
            "git@example.com:alice.git",
        )
        .expect("add");
        let repo = cfg.repo_mut("main").expect("repo");
        repo.add_following("abc", "https://example.com/bob.git");
        repo.set_alias("abc", "bob");

        cfg.save(&path).expect("save");

        let loaded = Config::load(&path).expect("load");
        assert_eq!(loaded.default_repo(), Some("main"));
        assert_eq!(
            loaded.repo("main").and_then(|r| r.followed_url("abc")),
            Some("https://example.com/bob.git")
        );
        assert_eq!(
            loaded.repo("main").map(|r| r.display_name("abc")),
            Some("bob".into())
        );
    }

    #[test]
    fn display_name_falls_back_to_short_id() {
        let cfg = Config::default();
        let id = crate::ids::user_id("https://example.com/x.git");
        assert_eq!(cfg.repo("nope").map(|r| r.display_name(&id)), None);
        let repo = Repo::default();
        assert_eq!(repo.display_name(&id), crate::ids::short_id(&id));
    }

    #[test]
    fn add_repo_sets_default_on_first() {
        let mut cfg = Config::default();
        cfg.add_repo("a", "pa", "ua").expect("add");
        cfg.add_repo("b", "pb", "ub").expect("add");
        assert_eq!(cfg.default_repo(), Some("a"));
    }

    #[test]
    fn add_repo_rejects_duplicate() {
        let mut cfg = Config::default();
        cfg.add_repo("a", "pa", "ua").expect("add");
        let err = cfg.add_repo("a", "pb", "ub").unwrap_err();
        assert!(err.to_string().contains("already exists"));
    }

    #[test]
    fn gpg_program_defaults_to_gpg() {
        let cfg = Config::default();
        assert_eq!(cfg.gpg_program(), "gpg");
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
        for section in [
            "[repo.",
            "[create]",
            "[list]",
            "[post]",
            "[reply]",
            "[repost]",
            "[repo.<name>.following]",
            "[repo.<name>.aliases]",
        ] {
            assert!(
                sample_raw.contains(section),
                "sample file must document `{section}`"
            );
        }

        // Every parameter documented in the sample.
        for key in [
            "default_repo",
            "data_dir",
            "pull_url",
            "push_url",
            "date_format",
            "limit",
            "no_follow",
            "reverse",
            "format",
            "fields",
            "show_orphans",
            "new_posts_line",
            "kind_post_char",
            "kind_follow_char",
            "kind_reply_char",
            "kind_repost_char",
            "kind_message_char",
            "kind_key_char",
            "kind_signed_char",
            "kind_invalid_signed_char",
            "user_char",
            "color",
            "colors",
            "reply_indent",
            "color_signed_char",
            "color_message_url",
            "regex_message_url",
            "color_mention",
            "regex_mention",
            "post",
            "sign",
            "create",
            "reply",
            "repost",
            "search",
            "discover",
            "depth",
            "limit",
            "program",
            "key",
            "gpg_program",
            "tool",
            "[sign]",
        ] {
            assert!(
                sample_raw.contains(key),
                "sample file must document the `{key}` parameter"
            );
        }

        // A fully-populated Config must survive a round-trip through the sample
        // schema: save then load must preserve every field.
        let mut full = Config::default();
        full.add_repo(
            "main",
            "https://example.com/alice.git",
            "git@example.com:alice.git",
        )
        .expect("add");
        let repo = full.repo_mut("main").expect("repo");
        repo.add_following("abc", "https://example.com/bob.git");
        repo.set_alias("abc", "bob");
        full.data_dir = Some("/tmp/tl-data".into());
        full.list.date_format = Some("%Y/%m/%d".into());
        full.list.limit = Some(10);
        full.list.no_follow = Some(true);
        full.list.reverse = Some(true);
        full.list.format = Some("json".into());
        full.list.fields = Some("id,message".into());
        full.list.show_orphans = Some(true);
        full.list.new_posts_line = Some(false);
        full.list.kind_post_char = Some('P');
        full.list.kind_follow_char = Some('F');
        full.list.kind_reply_char = Some('R');
        full.list.kind_repost_char = Some('B');
        full.list.kind_message_char = Some('M');
        full.list.kind_key_char = Some('K');
        full.list.kind_signed_char = Some('S');
        full.list.kind_invalid_signed_char = Some('X');
        full.list.user_char = Some('@');
        full.list.color = Some(true);
        full.list
            .colors
            .insert("user".to_string(), "cyan".to_string());
        full.list.reply_indent = Some(4);
        full.list.color_signed_char = Some("green,bold".into());
        full.list.color_message_url = Some("underline".into());
        full.list.regex_message_url = Some(r"https?://[^\s]+".into());
        full.list.color_mention = Some("magenta".into());
        full.list.regex_mention = Some(r"@\w+".into());
        full.create.pull_url = Some("https://create-default.git".into());
        full.create.push_url = Some("git@create-default.git".into());
        full.post.sign = Some(true);
        full.post.regex_mention = Some(r"@\w+".into());
        full.reply.sign = Some(true);
        full.repost.sign = Some(true);
        full.search.regex = Some(true);
        full.discover.depth = Some(3);
        full.discover.limit = Some(20);
        full.sign.program = Some("pqp".into());
        full.sign.key = Some("a1b2c3d4e5f6a7b8".into());
        full.sign.gpg_program = Some("my-gpg".into());
        full.sign.tool = Some("gpg".into());
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("tl.toml");
        full.save(&path).expect("save");
        let round = Config::load(&path).expect("load");
        assert_eq!(round.default_repo(), Some("main"));
        assert_eq!(
            round
                .repo("main")
                .and_then(|r| r.following.get("abc"))
                .map(String::as_str),
            Some("https://example.com/bob.git")
        );
        assert_eq!(
            round
                .repo("main")
                .and_then(|r| r.aliases.get("abc"))
                .map(String::as_str),
            Some("bob")
        );
        assert_eq!(round.date_format(), Some("%Y/%m/%d"));
        assert_eq!(round.data_dir(), Some("/tmp/tl-data"));
        assert_eq!(round.list.limit, Some(10));
        assert_eq!(round.list.no_follow, Some(true));
        assert_eq!(round.list.reverse, Some(true));
        assert_eq!(round.list.format.as_deref(), Some("json"));
        assert_eq!(round.list.fields.as_deref(), Some("id,message"));
        assert_eq!(round.list.show_orphans, Some(true));
        assert_eq!(round.list.new_posts_line, Some(false));
        assert_eq!(round.list.kind_post_char, Some('P'));
        assert_eq!(round.list.kind_follow_char, Some('F'));
        assert_eq!(round.list.kind_reply_char, Some('R'));
        assert_eq!(round.list.kind_repost_char, Some('B'));
        assert_eq!(round.list.kind_message_char, Some('M'));
        assert_eq!(round.kind_message_char(), Some('M'));
        assert_eq!(round.list.kind_key_char, Some('K'));
        assert_eq!(round.kind_key_char(), Some('K'));
        assert_eq!(round.list.kind_signed_char, Some('S'));
        assert_eq!(round.list.kind_invalid_signed_char, Some('X'));
        assert_eq!(round.kind_invalid_signed_char(), Some('X'));
        assert_eq!(round.list.user_char, Some('@'));
        assert_eq!(round.list.color, Some(true));
        assert_eq!(
            round.list.colors.get("user").map(String::as_str),
            Some("cyan")
        );
        assert_eq!(round.list.reply_indent, Some(4));
        assert_eq!(round.list.color_signed_char.as_deref(), Some("green,bold"));
        assert_eq!(round.list.color_message_url.as_deref(), Some("underline"));
        assert_eq!(
            round.list.regex_message_url.as_deref(),
            Some(r"https?://[^\s]+")
        );
        assert_eq!(round.list.color_mention.as_deref(), Some("magenta"));
        assert_eq!(round.list.regex_mention.as_deref(), Some(r"@\w+"));
        assert_eq!(
            round.create.pull_url.as_deref(),
            Some("https://create-default.git")
        );
        assert_eq!(
            round.create.push_url.as_deref(),
            Some("git@create-default.git")
        );
        assert_eq!(round.post.sign, Some(true));
        assert_eq!(round.post.regex_mention.as_deref(), Some(r"@\w+"));
        assert_eq!(round.reply.sign, Some(true));
        assert_eq!(round.repost.sign, Some(true));
        assert_eq!(round.discover.depth, Some(3));
        assert_eq!(round.discover.limit, Some(20));
        assert_eq!(round.search.regex, Some(true));
        assert_eq!(round.search_regex(), Some(true));
        assert_eq!(round.sign_program(), "pqp");
        assert_eq!(round.sign_key(), Some("a1b2c3d4e5f6a7b8"));
        assert_eq!(round.gpg_program(), "my-gpg");
        assert_eq!(round.sign_tool(), Some("gpg"));

        // The sample's commented-out values are not active, so parsing it must
        // yield an empty (default) configuration.
        assert!(cfg.repos.is_empty());
        assert!(cfg.default_repo().is_none());
    }
}
