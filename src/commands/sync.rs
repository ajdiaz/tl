//! The `sync` command: update your local timeline with new messages.
//!
//! Sync performs two operations:
//!
//! 1. It pulls new commits from your own pull URL into the local timeline
//!    repository, so posts published elsewhere are mirrored locally.
//! 2. It runs `git submodule update --init --remote`, fetching the newest
//!    commits from every timeline you follow.
//!
//! The pull is skipped gracefully when the remote does not yet have any
//! commits.

use anyhow::{bail, Context, Result};

use crate::config::Config;
use crate::git::Git;
use crate::paths::Paths;

/// Synchronize the local timeline with the pull URL and followed users.
///
/// # Arguments
///
/// * `git` — the git backend to operate on.
/// * `paths` — resolved filesystem layout.
/// * `config` — configuration holding the user's pull URL.
///
/// # Returns
///
/// `Ok(())` when the timeline is up to date.
pub fn run(git: &dyn Git, paths: &Paths, config: &Config) -> Result<()> {
    if !paths.timeline.exists() {
        bail!(
            "no timeline found at `{}`; run `tl create` first",
            paths.timeline.display()
        );
    }

    if let Some(pull_url) = config.user.pull_url.as_deref() {
        if git
            .remote_has_head(pull_url)
            .with_context(|| format!("cannot inspect remote `{pull_url}`"))?
        {
            git.pull(&paths.timeline, pull_url)
                .with_context(|| format!("cannot pull from `{pull_url}`"))?;
        } else {
            eprintln!("nothing to pull from `{pull_url}`");
        }
    }

    git.submodule_update(&paths.timeline)
        .context("cannot update followed submodules")?;
    eprintln!("timeline is up to date");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::git::MockGit;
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

    #[test]
    fn sync_pulls_and_updates_submodules() {
        let dir = tempdir().expect("tempdir");
        let paths = paths_with_timeline(&dir);
        let mut config = Config::default();
        config.user.pull_url = Some("https://example.com/alice.git".into());

        let git = MockGit::new();
        run(&git, &paths, &config).expect("run");

        assert_eq!(
            git.calls(),
            vec![
                "remote_has_head:https://example.com/alice.git".to_string(),
                format!(
                    "pull:{}:https://example.com/alice.git",
                    paths.timeline.display()
                ),
                format!("submodule_update:{}", paths.timeline.display()),
            ]
        );
    }

    #[test]
    fn sync_without_pull_url_skips_pull() {
        let dir = tempdir().expect("tempdir");
        let paths = paths_with_timeline(&dir);
        let config = Config::default();

        let git = MockGit::new();
        run(&git, &paths, &config).expect("run");

        assert_eq!(
            git.calls(),
            vec![format!("submodule_update:{}", paths.timeline.display())]
        );
    }

    #[test]
    fn sync_skips_pull_when_remote_has_no_head() {
        let dir = tempdir().expect("tempdir");
        let paths = paths_with_timeline(&dir);
        let mut config = Config::default();
        config.user.pull_url = Some("https://empty.git".into());

        let git = MockGit::with_remote_has_head(false);
        run(&git, &paths, &config).expect("run");

        assert_eq!(
            git.calls(),
            vec![
                "remote_has_head:https://empty.git".to_string(),
                format!("submodule_update:{}", paths.timeline.display()),
            ]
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
        let err = run(&git, &paths, &Config::default()).unwrap_err();
        assert!(err.to_string().contains("run `tl create`"));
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
        }

        let dir = tempdir().expect("tempdir");
        let paths = paths_with_timeline(&dir);
        let mut config = Config::default();
        config.user.pull_url = Some("https://x.git".into());
        let err = run(&FailingPull, &paths, &config).unwrap_err();
        assert!(err.to_string().contains("cannot pull"));
    }
}
