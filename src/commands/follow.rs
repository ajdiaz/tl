//! The `follow` command: subscribe to another user's timeline.
//!
//! Registers the followed repository as a git submodule at
//! `FOLLOW/<sha3-of-url>` inside the local timeline, commits the registration,
//! and records the relation in the configuration file. An optional alias is
//! stored in the config only and never added to the timeline repository.

use anyhow::{bail, Context, Result};

use crate::config::Config;
use crate::git::Git;
use crate::ids::user_id;
use crate::paths::Paths;

/// Follow another user's timeline.
///
/// # Arguments
///
/// * `git` — the git backend to operate on.
/// * `paths` — resolved filesystem layout.
/// * `config` — configuration to persist the followed user into.
/// * `url` — the pull URL of the timeline to follow.
/// * `alias` — optional display alias stored only in the config.
///
/// # Returns
///
/// `Ok(())` when the submodule was added and the config updated.
pub fn run(
    git: &dyn Git,
    paths: &Paths,
    config: &mut Config,
    url: &str,
    alias: Option<&str>,
) -> Result<()> {
    if !paths.timeline.exists() {
        bail!(
            "no timeline found at `{}`; run `tl create` first",
            paths.timeline.display()
        );
    }

    let id = user_id(url);
    let submodule_path = paths.follow.join(&id);

    git.add_submodule(&paths.timeline, url, &submodule_path)
        .with_context(|| format!("cannot follow `{}`", url))?;
    git.commit(&paths.timeline, &format!("follow {url}"))
        .context("cannot record the follow in the timeline")?;

    config.add_following(&id, url);
    if let Some(alias) = alias {
        config.set_alias(&id, alias);
    }
    config.save(&paths.config_file)?;

    let display = config.display_name(&id);
    eprintln!("now following `{display}` ({url})");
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
    fn follow_adds_submodule_and_config() {
        let dir = tempdir().expect("tempdir");
        let paths = paths_with_timeline(&dir);
        let git = MockGit::new();
        let mut config = Config::default();

        run(
            &git,
            &paths,
            &mut config,
            "https://example.com/bob/timeline.git",
            Some("bob"),
        )
        .expect("run");

        let id = user_id("https://example.com/bob/timeline.git");
        assert_eq!(
            git.calls(),
            vec![
                format!(
                    "add_submodule:{}:https://example.com/bob/timeline.git:{}",
                    paths.timeline.display(),
                    paths.follow.join(&id).display()
                ),
                format!(
                    "commit:{}:follow https://example.com/bob/timeline.git",
                    paths.timeline.display()
                ),
            ]
        );
        let saved = Config::load(&paths.config_file).expect("config");
        assert_eq!(
            saved.followed_url(&id),
            Some("https://example.com/bob/timeline.git")
        );
        assert_eq!(saved.display_name(&id), "bob");
    }

    #[test]
    fn follow_without_alias_uses_short_id() {
        let dir = tempdir().expect("tempdir");
        let paths = paths_with_timeline(&dir);
        let git = MockGit::new();
        let mut config = Config::default();

        run(
            &git,
            &paths,
            &mut config,
            "https://example.com/carol.git",
            None,
        )
        .expect("run");

        let id = user_id("https://example.com/carol.git");
        let saved = Config::load(&paths.config_file).expect("config");
        assert_eq!(saved.display_name(&id), crate::ids::short_id(&id));
    }

    #[test]
    fn follow_requires_timeline() {
        let dir = tempdir().expect("tempdir");
        let paths = Paths::resolve(
            Some(&dir.path().join("data")),
            Some(&dir.path().join("cfg").join("tl.toml")),
        )
        .expect("paths");
        let git = MockGit::new();
        let mut config = Config::default();
        let err = run(&git, &paths, &mut config, "https://x.git", None).unwrap_err();
        assert!(err.to_string().contains("run `tl create`"));
    }

    #[test]
    fn follow_propagates_git_errors() {
        struct FailingGit;
        impl crate::git::Git for FailingGit {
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
                Err(crate::git::GitError::Command("boom".into()))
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
                Ok(())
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
        let err = run(&FailingGit, &paths, &mut config, "https://x.git", None).unwrap_err();
        assert!(err.to_string().contains("cannot follow"));
    }
}
