//! The `info` command: show details about the local timeline.
//!
//! Prints the timeline's location, pull and push URLs, the SHA3 user id derived
//! from the pull URL, the configured display name, the number of messages in
//! the local timeline, and the number of followed users.

use anyhow::{bail, Result};

use crate::config::Config;
use crate::git::Git;
use crate::ids::user_id;
use crate::paths::Paths;

/// A snapshot of the local timeline's details.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Info {
    /// Local filesystem path of the timeline repository.
    pub path: std::path::PathBuf,
    /// URL used to pull the timeline.
    pub pull_url: Option<String>,
    /// URL used to push the timeline.
    pub push_url: Option<String>,
    /// SHA3 user id (digest of the pull URL).
    pub id: String,
    /// Display name of the local user, when configured.
    pub name: Option<String>,
    /// Number of messages (commits) in the local timeline.
    pub messages: usize,
    /// Number of followed users.
    pub follows: usize,
}

/// Collect details about the local timeline.
///
/// # Arguments
///
/// * `git` — the git backend to operate on.
/// * `paths` — resolved filesystem layout.
/// * `config` — configuration holding the user profile and follows.
///
/// # Returns
///
/// The collected [`Info`], or an error when no timeline exists.
pub fn run(git: &dyn Git, paths: &Paths, config: &Config) -> Result<Info> {
    if !paths.timeline.exists() {
        bail!(
            "no timeline found at `{}`; run `tl create` first",
            paths.timeline.display()
        );
    }

    let pull_url = config.user.pull_url.clone();
    let id = pull_url.as_deref().map(user_id).unwrap_or_default();
    let messages = git.log(&paths.timeline)?.len();

    Ok(Info {
        path: paths.timeline.clone(),
        pull_url,
        push_url: config.user.push_url.clone(),
        id,
        name: config.user.name.clone(),
        messages,
        follows: config.following.len(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::git::{Commit, MockGit};
    use tempfile::tempdir;

    fn paths_with_timeline(dir: &tempfile::TempDir) -> Paths {
        let paths = Paths::resolve(
            Some(&dir.path().join("data")),
            Some(&dir.path().join("cfg").join("tl.toml")),
        )
        .expect("paths");
        std::fs::create_dir_all(&paths.timeline).expect("mkdir");
        paths
    }

    fn commit(msg: &str) -> Commit {
        Commit {
            hash: format!("h-{msg}"),
            author: "a".into(),
            date: "2026-01-01T10:00:00+00:00".into(),
            message: msg.into(),
        }
    }

    #[test]
    fn info_reports_all_fields() {
        let dir = tempdir().expect("tempdir");
        let paths = paths_with_timeline(&dir);
        let git = MockGit::with_commits(vec![commit("one"), commit("two")]);
        let mut config = Config::default();
        config.user.name = Some("alice".into());
        config.user.pull_url = Some("https://example.com/a/pull.git".into());
        config.user.push_url = Some("git@example.com:a/push.git".into());
        config.add_following(&user_id("https://b.git"), "https://b.git");
        config.add_following(&user_id("https://c.git"), "https://c.git");

        let info = run(&git, &paths, &config).expect("run");
        assert_eq!(info.path, paths.timeline);
        assert_eq!(
            info.pull_url.as_deref(),
            Some("https://example.com/a/pull.git")
        );
        assert_eq!(info.push_url.as_deref(), Some("git@example.com:a/push.git"));
        assert_eq!(info.id, user_id("https://example.com/a/pull.git"));
        assert_eq!(info.name.as_deref(), Some("alice"));
        assert_eq!(info.messages, 2);
        assert_eq!(info.follows, 2);
    }

    #[test]
    fn info_counts_messages_from_git_log() {
        let dir = tempdir().expect("tempdir");
        let paths = paths_with_timeline(&dir);
        let git = MockGit::with_commits(vec![commit("a"), commit("b"), commit("c")]);
        let config = Config::default();

        let info = run(&git, &paths, &config).expect("run");
        assert_eq!(info.messages, 3);
        assert_eq!(info.follows, 0);
        assert_eq!(info.id, "");
        assert!(info.pull_url.is_none());
    }

    #[test]
    fn info_requires_timeline() {
        let dir = tempdir().expect("tempdir");
        let paths = Paths::resolve(
            Some(&dir.path().join("data")),
            Some(&dir.path().join("cfg").join("tl.toml")),
        )
        .expect("paths");
        let git = MockGit::new();
        let err = run(&git, &paths, &Config::default()).unwrap_err();
        assert!(err.to_string().contains("run `tl create`"));
    }
}
