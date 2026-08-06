//! The `sync` command: update your local timeline with new messages.
//!
//! Sync performs three operations:
//!
//! 1. It pulls new commits from your own pull URL into the local timeline
//!    repository, so posts published elsewhere are mirrored locally.
//! 2. It runs `git submodule update --init --remote`, fetching the newest
//!    commits from every timeline you follow.
//! 3. It exchanges direct messages: every followed user's message branch (the
//!    branch named with your user id) is fetched from their timeline into the
//!    local submodule, and every local message branch is pushed to your push
//!    URL so the recipients can pull them.
//!
//! The pull is skipped gracefully when the remote does not yet have any
//! commits; message-branch failures are warnings, since not every followed
//! timeline may carry a message branch.

use anyhow::{bail, Context, Result};

use crate::config::Config;
use crate::git::Git;
use crate::paths::Paths;

/// Synchronize a repository's timeline with the pull URL and followed users.
///
/// # Arguments
///
/// * `git` — the git backend to operate on.
/// * `paths` — resolved filesystem layout.
/// * `config` — configuration holding the repository's pull URL.
/// * `repo` — the name of the repository to sync.
///
/// # Returns
///
/// `Ok(())` when the timeline is up to date.
pub fn run(git: &dyn Git, paths: &Paths, config: &Config, repo: &str) -> Result<()> {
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

    let pull_url = repo_cfg.pull_url.as_str();
    if git
        .remote_has_head(pull_url)
        .with_context(|| format!("cannot inspect remote `{pull_url}`"))?
    {
        git.pull(&timeline, pull_url)
            .with_context(|| format!("cannot pull from `{pull_url}`"))?;
    } else {
        eprintln!("nothing to pull from `{pull_url}`");
    }

    git.submodule_update(&timeline)
        .context("cannot update followed submodules")?;

    // Receive direct messages: fetch the branch named with our user id from
    // every followed timeline. Deliver ours: push every local message branch
    // (one per followed user) to our push URL.
    let local_id = crate::ids::user_id(&repo_cfg.pull_url);
    for (id, url) in &repo_cfg.following {
        let dir = paths.follow(repo).join(id);
        if let Err(err) = git.fetch_branch(&dir, url, &local_id) {
            eprintln!("warning: cannot fetch messages from `{url}`: {err:#}");
        }
        if let Err(err) = git.push_branch(&timeline, pull_url, id) {
            eprintln!("warning: cannot deliver messages to `{url}`: {err:#}");
        }
    }
    eprintln!("timeline is up to date");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::git::MockGit;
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

    #[test]
    fn sync_pulls_and_updates_submodules() {
        let dir = tempdir().expect("tempdir");
        let paths = paths_with_timeline(&dir, "main");
        let mut config = Config::default();
        config
            .add_repo("main", "https://example.com/alice.git", "u")
            .expect("add");

        let git = MockGit::new();
        run(&git, &paths, &config, "main").expect("run");

        let timeline = paths.timeline("main");
        assert_eq!(
            git.calls(),
            vec![
                "remote_has_head:https://example.com/alice.git".to_string(),
                format!("pull:{}:https://example.com/alice.git", timeline.display()),
                format!("submodule_update:{}", timeline.display()),
            ]
        );
    }

    #[test]
    fn sync_skips_pull_when_remote_has_no_head() {
        let dir = tempdir().expect("tempdir");
        let paths = paths_with_timeline(&dir, "main");
        let mut config = Config::default();
        config
            .add_repo("main", "https://empty.git", "u")
            .expect("add");

        let git = MockGit::with_remote_has_head(false);
        run(&git, &paths, &config, "main").expect("run");

        assert_eq!(
            git.calls(),
            vec![
                "remote_has_head:https://empty.git".to_string(),
                format!("submodule_update:{}", paths.timeline("main").display()),
            ]
        );
    }

    #[test]
    fn sync_exchanges_message_branches_with_followed_users() {
        let dir = tempdir().expect("tempdir");
        let paths = paths_with_timeline(&dir, "main");
        let follow_url = "https://example.com/bob.git";
        let bob_id = crate::ids::user_id(follow_url);
        std::fs::create_dir_all(paths.follow("main").join(&bob_id)).expect("mkdir");
        let mut config = Config::default();
        config
            .add_repo("main", "https://example.com/me.git", "u")
            .expect("add");
        config
            .repo_mut("main")
            .expect("repo")
            .add_following(&bob_id, follow_url);

        let git = MockGit::new();
        run(&git, &paths, &config, "main").expect("run");

        let timeline = paths.timeline("main");
        let follow_dir = paths.follow("main").join(&bob_id);
        let me_id = crate::ids::user_id("https://example.com/me.git");
        let calls = git.calls();
        assert!(
            calls.contains(&format!(
                "fetch_branch:{}:https://example.com/bob.git:{me_id}",
                follow_dir.display()
            )),
            "calls:\n{calls:?}"
        );
        assert!(
            calls.contains(&format!(
                "push_branch:{}:https://example.com/me.git:{bob_id}",
                timeline.display()
            )),
            "calls:\n{calls:?}"
        );
    }

    #[test]
    fn sync_requires_timeline() {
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
    fn sync_requires_repo_in_config() {
        let dir = tempdir().expect("tempdir");
        let paths = paths_with_timeline(&dir, "main");
        let git = MockGit::new();
        let config = Config::default();
        let err = run(&git, &paths, &config, "main").unwrap_err();
        assert!(err.to_string().contains("not found in the config"));
    }

    #[test]
    fn sync_propagates_pull_errors() {
        struct FailingPull;
        impl crate::git::Git for FailingPull {
            fn init(&self, _p: &std::path::Path) -> Result<(), crate::git::GitError> {
                Ok(())
            }
            fn set_remote(
                &self,
                _p: &std::path::Path,
                _a: &str,
                _b: &str,
            ) -> Result<(), crate::git::GitError> {
                Ok(())
            }
            fn add_submodule(
                &self,
                _p: &std::path::Path,
                _u: &str,
                _path: &std::path::Path,
            ) -> Result<(), crate::git::GitError> {
                Ok(())
            }
            fn commit(&self, _p: &std::path::Path, _m: &str) -> Result<(), crate::git::GitError> {
                Ok(())
            }
            fn write_tree(&self, _p: &std::path::Path) -> Result<String, crate::git::GitError> {
                Ok("t".into())
            }
            fn commit_tree(
                &self,
                _p: &std::path::Path,
                _t: &str,
                _pa: Option<&str>,
                _m: &str,
            ) -> Result<String, crate::git::GitError> {
                Ok("u".into())
            }
            fn cat_commit(
                &self,
                _p: &std::path::Path,
                _h: &str,
            ) -> Result<Vec<u8>, crate::git::GitError> {
                Ok(vec![])
            }
            fn cat_file(
                &self,
                _p: &std::path::Path,
                _s: &str,
            ) -> Result<Vec<u8>, crate::git::GitError> {
                Ok(vec![])
            }
            fn write_commit(
                &self,
                _p: &std::path::Path,
                _c: &[u8],
            ) -> Result<String, crate::git::GitError> {
                Ok("s".into())
            }
            fn hash_blob(
                &self,
                _p: &std::path::Path,
                _c: &[u8],
            ) -> Result<String, crate::git::GitError> {
                Ok("blob".into())
            }
            fn mktree(
                &self,
                _p: &std::path::Path,
                _e: &[crate::git::TreeEntry],
            ) -> Result<String, crate::git::GitError> {
                Ok("tree".into())
            }
            fn update_ref(
                &self,
                _p: &std::path::Path,
                _h: &str,
            ) -> Result<(), crate::git::GitError> {
                Ok(())
            }
            fn rev_parse_head(
                &self,
                _p: &std::path::Path,
            ) -> Result<Option<String>, crate::git::GitError> {
                Ok(None)
            }
            fn reset_hard(&self, _p: &std::path::Path) -> Result<(), crate::git::GitError> {
                Ok(())
            }
            fn add(
                &self,
                _p: &std::path::Path,
                _a: &std::path::Path,
            ) -> Result<(), crate::git::GitError> {
                Ok(())
            }
            fn set_identity(
                &self,
                _p: &std::path::Path,
                _n: &str,
                _e: &str,
            ) -> Result<(), crate::git::GitError> {
                Ok(())
            }
            fn log(
                &self,
                _p: &std::path::Path,
            ) -> Result<Vec<crate::git::Commit>, crate::git::GitError> {
                Ok(vec![])
            }
            fn pull(&self, _p: &std::path::Path, _u: &str) -> Result<(), crate::git::GitError> {
                Err(crate::git::GitError::Command("boom".into()))
            }
            fn submodule_update(&self, _p: &std::path::Path) -> Result<(), crate::git::GitError> {
                Ok(())
            }
            fn remote_has_head(&self, _u: &str) -> Result<bool, crate::git::GitError> {
                Ok(true)
            }
            fn rev_parse(
                &self,
                _p: &std::path::Path,
                _r: &str,
            ) -> Result<Option<String>, crate::git::GitError> {
                Ok(None)
            }
            fn update_ref_branch(
                &self,
                _p: &std::path::Path,
                _b: &str,
                _h: &str,
            ) -> Result<(), crate::git::GitError> {
                Ok(())
            }
            fn log_branch(
                &self,
                _p: &std::path::Path,
                _b: &str,
            ) -> Result<Vec<crate::git::Commit>, crate::git::GitError> {
                Ok(vec![])
            }
            fn fetch_branch(
                &self,
                _p: &std::path::Path,
                _u: &str,
                _b: &str,
            ) -> Result<(), crate::git::GitError> {
                Ok(())
            }
            fn push_branch(
                &self,
                _p: &std::path::Path,
                _u: &str,
                _b: &str,
            ) -> Result<(), crate::git::GitError> {
                Ok(())
            }
            fn clone_repo(
                &self,
                _u: &str,
                _d: &std::path::Path,
            ) -> Result<(), crate::git::GitError> {
                Ok(())
            }
            fn last_commit_date(
                &self,
                _d: &std::path::Path,
            ) -> Result<Option<String>, crate::git::GitError> {
                Ok(None)
            }
        }

        let dir = tempdir().expect("tempdir");
        let paths = paths_with_timeline(&dir, "main");
        let mut config = Config::default();
        config.add_repo("main", "https://x.git", "u").expect("add");
        let err = run(&FailingPull, &paths, &config, "main").unwrap_err();
        assert!(err.to_string().contains("cannot pull"));
    }
}
