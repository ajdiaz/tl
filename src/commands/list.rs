//! The `list` command: render the aggregated timeline.
//!
//! Collects commits from the local user's timeline plus, unless restricted, from
//! every followed submodule under `FOLLOW/`, then prints them newest-first.

use std::path::Path;

use anyhow::{bail, Context, Result};

use crate::config::Config;
use crate::git::{Commit, Git};
use crate::paths::Paths;

/// A single rendered post with its origin label.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Post {
    /// Display name of the timeline the post comes from.
    pub source: String,
    /// The underlying commit.
    pub commit: Commit,
}

/// Render the timeline.
///
/// # Arguments
///
/// * `git` — the git backend to operate on.
/// * `paths` — resolved filesystem layout.
/// * `config` — configuration used to resolve display names.
/// * `limit` — maximum number of posts to print (`None` means all).
/// * `user_only` — when `true`, only the local user's posts are listed.
/// * `reverse` — when `true`, print oldest posts first.
///
/// # Returns
///
/// The collected posts in display order.
pub fn run(
    git: &dyn Git,
    paths: &Paths,
    config: &Config,
    limit: Option<usize>,
    user_only: bool,
    reverse: bool,
) -> Result<Vec<Post>> {
    if !paths.timeline.exists() {
        bail!(
            "no timeline found at `{}`; run `tl create` first",
            paths.timeline.display()
        );
    }

    let mut posts = collect_posts(git, paths, config, user_only)?;
    posts.sort_by(|a, b| b.commit.date.cmp(&a.commit.date));
    if reverse {
        posts.reverse();
    }
    if let Some(n) = limit {
        posts.truncate(n);
    }
    Ok(posts)
}

/// Collect all posts from the local timeline and followed users.
///
/// # Arguments
///
/// * `git` — the git backend.
/// * `paths` — resolved filesystem layout.
/// * `config` — configuration used to resolve display names.
/// * `user_only` — when `true`, skip followed timelines.
///
/// # Returns
///
/// The collected (unsorted) posts.
fn collect_posts(
    git: &dyn Git,
    paths: &Paths,
    config: &Config,
    user_only: bool,
) -> Result<Vec<Post>> {
    let mut posts = Vec::new();
    let me = config.user.name.clone().unwrap_or_else(|| "me".to_string());
    for commit in git.log(&paths.timeline)? {
        posts.push(Post {
            source: me.clone(),
            commit,
        });
    }

    if !user_only {
        for dir in list_followed(&paths.follow)? {
            let id = dir
                .file_name()
                .and_then(|s| s.to_str())
                .context("non-UTF-8 submodule folder name")?
                .to_string();
            let source = config.display_name(&id);
            for commit in git.log(&dir)? {
                posts.push(Post {
                    source: source.clone(),
                    commit,
                });
            }
        }
    }
    Ok(posts)
}

/// List the followed submodule directories under `FOLLOW/`.
///
/// Returns an empty list when the folder does not exist yet.
///
/// # Arguments
///
/// * `follow_dir` — the `FOLLOW/` directory path.
///
/// # Returns
///
/// The directories directly inside `follow_dir`.
fn list_followed(follow_dir: &Path) -> Result<Vec<std::path::PathBuf>> {
    let mut dirs = Vec::new();
    if let Ok(entries) = std::fs::read_dir(follow_dir) {
        for entry in entries {
            let entry = entry.context("cannot read FOLLOW entry")?;
            if entry.path().is_dir() {
                dirs.push(entry.path());
            }
        }
    }
    Ok(dirs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::git::MockGit;
    use tempfile::tempdir;

    fn commit(day: &str, msg: &str) -> Commit {
        Commit {
            hash: format!("h-{day}"),
            author: "a".into(),
            date: format!("2026-01-{day}T10:00:00+00:00"),
            message: msg.into(),
        }
    }

    fn setup(followed: Vec<&str>) -> (Paths, Config, tempfile::TempDir) {
        let dir = tempdir().expect("tempdir");
        let paths = Paths::resolve(
            Some(&dir.path().join("data")),
            Some(&dir.path().join("cfg").join("tl.toml")),
        )
        .expect("paths");
        std::fs::create_dir_all(&paths.timeline).expect("mkdir");
        std::fs::create_dir_all(&paths.follow).expect("mkdir");
        let mut config = Config::default();
        config.user.name = Some("alice".into());
        for (i, url) in followed.iter().enumerate() {
            let id = crate::ids::user_id(url);
            std::fs::create_dir_all(paths.follow.join(&id)).expect("mkdir");
            config.add_following(&id, url);
            config.set_alias(&id, &format!("user{i}"));
        }
        (paths, config, dir)
    }

    #[test]
    fn list_merges_and_sorts_newest_first() {
        let (paths, config, _dir) = setup(vec!["https://u1.git", "https://u2.git"]);
        let git =
            MockGit::with_commits(vec![commit("01", "oldest-own"), commit("03", "newest-own")]);
        // MockGit returns the same commits for every repo, so the ordering test
        // is driven by the date sort alone.
        let posts = run(&git, &paths, &config, None, false, false).expect("run");
        assert!(posts[0].commit.date >= posts.last().unwrap().commit.date);
        assert!(posts.len() >= 4);
    }

    #[test]
    fn list_user_only_skips_followed() {
        let (paths, config, _dir) = setup(vec!["https://u1.git"]);
        let git = MockGit::with_commits(vec![commit("02", "mine")]);
        let posts = run(&git, &paths, &config, None, true, false).expect("run");
        assert!(posts.iter().all(|p| p.source == "alice"));
    }

    #[test]
    fn list_limit_truncates() {
        let (paths, config, _dir) = setup(vec!["https://u1.git"]);
        let git = MockGit::with_commits(vec![
            commit("01", "a"),
            commit("02", "b"),
            commit("03", "c"),
        ]);
        let posts = run(&git, &paths, &config, Some(2), false, false).expect("run");
        assert_eq!(posts.len(), 2);
    }

    #[test]
    fn list_reverse_flips_order() {
        let (paths, config, _dir) = setup(vec![]);
        let git = MockGit::with_commits(vec![commit("01", "a"), commit("03", "c")]);
        let posts = run(&git, &paths, &config, None, false, true).expect("run");
        assert_eq!(posts[0].commit.date, "2026-01-01T10:00:00+00:00");
        assert_eq!(posts[1].commit.date, "2026-01-03T10:00:00+00:00");
    }

    #[test]
    fn list_uses_aliases_for_sources() {
        let (paths, config, _dir) = setup(vec!["https://u1.git"]);
        let git = MockGit::with_commits(vec![commit("02", "hi")]);
        let posts = run(&git, &paths, &config, None, false, false).expect("run");
        assert!(posts.iter().any(|p| p.source == "user0"));
        assert!(posts.iter().any(|p| p.source == "alice"));
    }

    #[test]
    fn list_requires_timeline() {
        let dir = tempdir().expect("tempdir");
        let paths = Paths::resolve(
            Some(&dir.path().join("data")),
            Some(&dir.path().join("cfg").join("tl.toml")),
        )
        .expect("paths");
        let git = MockGit::new();
        let err = run(&git, &paths, &Config::default(), None, false, false).unwrap_err();
        assert!(err.to_string().contains("run `tl create`"));
    }
}
