//! The `info` command: show details about a repository's timeline.
//!
//! Prints the repository name, the timeline's location, pull and push URLs, the
//! SHA3 user id derived from the pull URL, the number of messages in the local
//! timeline, and the number of followed users.

use anyhow::{bail, Context, Result};

use crate::config::Config;
use crate::git::Git;
use crate::ids::user_id;
use crate::paths::Paths;

/// A snapshot of a repository's timeline details.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Info {
    /// Repository name.
    pub repo: String,
    /// Local filesystem path of the timeline repository.
    pub path: std::path::PathBuf,
    /// URL used to pull the timeline.
    pub pull_url: Option<String>,
    /// URL used to push the timeline.
    pub push_url: Option<String>,
    /// SHA3 user id (digest of the pull URL).
    pub id: String,
    /// Number of messages (commits) in the local timeline.
    pub messages: usize,
    /// Number of followed users.
    pub follows: usize,
}

/// Collect details about a repository's timeline.
///
/// # Arguments
///
/// * `git` — the git backend to operate on.
/// * `paths` — resolved filesystem layout.
/// * `config` — configuration holding the repository profile and follows.
/// * `repo` — the name of the repository to inspect.
///
/// # Returns
///
/// The collected [`Info`], or an error when no timeline exists.
pub fn run(git: &dyn Git, paths: &Paths, config: &Config, repo: &str) -> Result<Info> {
    let timeline = paths.timeline(repo);
    if !timeline.exists() {
        bail!(
            "no timeline found for repository `{repo}` at `{}`; run `tl create` first",
            timeline.display()
        );
    }
    let repo_cfg = config
        .repo(repo)
        .with_context(|| format!("repository `{repo}` not found in the config"))?;

    let id = user_id(&repo_cfg.pull_url);
    let messages = git.log(&timeline)?.len();

    Ok(Info {
        repo: repo.to_string(),
        path: timeline,
        pull_url: Some(repo_cfg.pull_url.clone()),
        push_url: Some(repo_cfg.push_url.clone()),
        id,
        messages,
        follows: repo_cfg.following.len(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::git::{Commit, MockGit};
    use tempfile::tempdir;

    fn paths_with_timeline(dir: &tempfile::TempDir, repo: &str) -> Paths {
        let paths = Paths::resolve(
            Some(&dir.path().join("data")),
            Some(&dir.path().join("cfg").join("tl.toml")),
        )
        .expect("paths");
        std::fs::create_dir_all(paths.timeline(repo)).expect("mkdir");
        paths
    }

    fn commit(msg: &str) -> Commit {
        Commit {
            hash: format!("h-{msg}"),
            author: "a".into(),
            date: "2026-01-01T10:00:00+00:00".into(),
            message: msg.into(),
            signed: false,
        }
    }

    #[test]
    fn info_reports_all_fields() {
        let dir = tempdir().expect("tempdir");
        let paths = paths_with_timeline(&dir, "main");
        let git = MockGit::with_commits(vec![commit("one"), commit("two")]);
        let mut config = Config::default();
        config
            .add_repo(
                "main",
                "https://example.com/a/pull.git",
                "git@example.com:a/push.git",
            )
            .expect("add");
        let repo = config.repo_mut("main").expect("repo");
        repo.add_following(&user_id("https://b.git"), "https://b.git");
        repo.add_following(&user_id("https://c.git"), "https://c.git");

        let info = run(&git, &paths, &config, "main").expect("run");
        assert_eq!(info.repo, "main");
        assert_eq!(info.path, paths.timeline("main"));
        assert_eq!(
            info.pull_url.as_deref(),
            Some("https://example.com/a/pull.git")
        );
        assert_eq!(info.push_url.as_deref(), Some("git@example.com:a/push.git"));
        assert_eq!(info.id, user_id("https://example.com/a/pull.git"));
        assert_eq!(info.messages, 2);
        assert_eq!(info.follows, 2);
    }

    #[test]
    fn info_counts_messages_from_git_log() {
        let dir = tempdir().expect("tempdir");
        let paths = paths_with_timeline(&dir, "main");
        let git = MockGit::with_commits(vec![commit("a"), commit("b"), commit("c")]);
        let mut config = Config::default();
        config.add_repo("main", "https://x.git", "u").expect("add");

        let info = run(&git, &paths, &config, "main").expect("run");
        assert_eq!(info.messages, 3);
        assert_eq!(info.follows, 0);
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
        let mut config = Config::default();
        config.add_repo("main", "p", "u").expect("add");
        let err = run(&git, &paths, &config, "main").unwrap_err();
        assert!(err.to_string().contains("run `tl create`"));
    }

    #[test]
    fn info_requires_repo_in_config() {
        let dir = tempdir().expect("tempdir");
        let paths = paths_with_timeline(&dir, "main");
        let git = MockGit::new();
        let config = Config::default();
        let err = run(&git, &paths, &config, "main").unwrap_err();
        assert!(err.to_string().contains("not found in the config"));
    }
}
