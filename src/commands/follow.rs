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
/// * `repo` — the name of the repository to follow from.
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
    repo: &str,
    url: &str,
    alias: Option<&str>,
) -> Result<()> {
    let timeline = paths.timeline(repo);
    if !timeline.exists() {
        bail!(
            "no timeline found for repository `{repo}` at `{}`; run `tl create` first",
            timeline.display()
        );
    }
    let id = user_id(url);
    let submodule_path = paths.follow(repo).join(&id);

    git.add_submodule(&timeline, url, &submodule_path)
        .with_context(|| format!("cannot follow `{}`", url))?;
    git.commit(&timeline, &format!("follow {url}"))
        .context("cannot record the follow in the timeline")?;

    {
        let repo_cfg = config
            .repo_mut(repo)
            .with_context(|| format!("repository `{repo}` not found in the config"))?;
        repo_cfg.add_following(&id, url);
        if let Some(alias) = alias {
            repo_cfg.set_alias(&id, alias);
        }
    }
    config.save(&paths.config_file)?;

    let display = config
        .repo(repo)
        .map(|r| r.display_name(&id))
        .unwrap_or_else(|| crate::ids::short_id(&id));
    eprintln!("now following `{display}` ({url})");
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
    fn follow_adds_submodule_and_config() {
        let dir = tempdir().expect("tempdir");
        let paths = paths_with_timeline(&dir, "main");
        let git = MockGit::new();
        let mut config = Config::default();
        config.add_repo("main", "p", "u").expect("add");

        run(
            &git,
            &paths,
            &mut config,
            "main",
            "https://example.com/bob/timeline.git",
            Some("bob"),
        )
        .expect("run");

        let id = user_id("https://example.com/bob/timeline.git");
        let timeline = paths.timeline("main");
        assert_eq!(
            git.calls(),
            vec![
                format!(
                    "add_submodule:{}:https://example.com/bob/timeline.git:{}",
                    timeline.display(),
                    paths.follow("main").join(&id).display()
                ),
                format!(
                    "commit:{}:follow https://example.com/bob/timeline.git",
                    timeline.display()
                ),
            ]
        );
        let saved = Config::load(&paths.config_file).expect("config");
        assert_eq!(
            saved.repo("main").and_then(|r| r.followed_url(&id)),
            Some("https://example.com/bob/timeline.git")
        );
        assert_eq!(
            saved.repo("main").map(|r| r.display_name(&id)),
            Some("bob".into())
        );
    }

    #[test]
    fn follow_without_alias_uses_short_id() {
        let dir = tempdir().expect("tempdir");
        let paths = paths_with_timeline(&dir, "main");
        let git = MockGit::new();
        let mut config = Config::default();
        config.add_repo("main", "p", "u").expect("add");

        run(
            &git,
            &paths,
            &mut config,
            "main",
            "https://example.com/carol.git",
            None,
        )
        .expect("run");

        let id = user_id("https://example.com/carol.git");
        let saved = Config::load(&paths.config_file).expect("config");
        assert_eq!(
            saved.repo("main").map(|r| r.display_name(&id)),
            Some(crate::ids::short_id(&id))
        );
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
        config.add_repo("main", "p", "u").expect("add");
        let err = run(&git, &paths, &mut config, "main", "https://x.git", None).unwrap_err();
        assert!(err.to_string().contains("run `tl create`"));
    }

    #[test]
    fn follow_requires_repo_in_config() {
        let dir = tempdir().expect("tempdir");
        let paths = paths_with_timeline(&dir, "main");
        let git = MockGit::new();
        let mut config = Config::default();
        let err = run(&git, &paths, &mut config, "main", "https://x.git", None).unwrap_err();
        assert!(err.to_string().contains("not found in the config"));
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
            fn log_branch(
                &self,
                _p: &std::path::Path,
                _b: &str,
            ) -> Result<Vec<crate::git::Commit>, crate::git::GitError> {
                Ok(vec![])
            }
            fn pull(&self, _p: &std::path::Path, _u: &str) -> Result<(), crate::git::GitError> {
                Ok(())
            }
            fn submodule_update(&self, _p: &std::path::Path) -> Result<(), crate::git::GitError> {
                Ok(())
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
            fn remote_has_head(&self, _u: &str) -> Result<bool, crate::git::GitError> {
                Ok(true)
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
        config.add_repo("main", "p", "u").expect("add");
        let err = run(
            &FailingGit,
            &paths,
            &mut config,
            "main",
            "https://x.git",
            None,
        )
        .unwrap_err();
        assert!(err.to_string().contains("cannot follow"));
    }
}
