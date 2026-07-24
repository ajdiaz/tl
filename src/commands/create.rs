//! The `create` command: bootstrap a new user timeline repository.
//!
//! Creates a fresh git repository for a named repository, configures the
//! `origin` remote with the pull and push URLs, sets a local git identity
//! derived from the user id (so commits work without a global git config), and
//! persists the repository into the configuration file. The first repository
//! created becomes the default.

use std::path::Path;

use anyhow::{bail, Context, Result};

use crate::config::Config;
use crate::git::Git;
use crate::ids::user_id;
use crate::paths::Paths;

/// Create a new user timeline repository.
///
/// Fails if the repository already exists.
///
/// # Arguments
///
/// * `git` — the git backend to operate on.
/// * `paths` — resolved filesystem layout.
/// * `config` — configuration to persist the repository into.
/// * `name` — the repository name (alias for the user id).
/// * `pull_url` — URL used to pull the timeline.
/// * `push_url` — URL used to push the timeline.
///
/// # Returns
///
/// `Ok(())` when the repository and config were written successfully.
pub fn run(
    git: &dyn Git,
    paths: &Paths,
    config: &mut Config,
    name: &str,
    pull_url: &str,
    push_url: &str,
) -> Result<()> {
    let timeline = paths.timeline(name);
    if timeline.exists() {
        bail!("timeline already exists at `{}`", timeline.display());
    }
    if config.repo(name).is_some() {
        bail!("repository `{name}` already exists in the config");
    }
    ensure_parent(&timeline)?;

    git.init(&timeline)
        .context("cannot initialize timeline repository")?;
    git.set_remote(&timeline, pull_url, push_url)
        .context("cannot configure timeline remote")?;

    // Set a repository-local git identity derived from the user id so commits
    // work even when the user has no global git config. The name and email are
    // the SHA3 digest of the pull URL (never a real name or address).
    let id = user_id(pull_url);
    git.set_identity(&timeline, &id, &format!("{id}@tl"))
        .context("cannot configure timeline git identity")?;

    config.add_repo(name, pull_url, push_url)?;
    config.save(&paths.config_file)?;

    eprintln!("timeline `{name}` created at `{}`", timeline.display());
    Ok(())
}

/// Create the parent directory of a path if needed.
///
/// # Arguments
///
/// * `path` — the path whose parent must exist.
///
/// # Returns
///
/// `Ok(())` when the parent directory exists.
fn ensure_parent(path: &Path) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("cannot create `{}`", parent.display()))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::git::MockGit;
    use tempfile::tempdir;

    #[test]
    fn create_initializes_repo_and_config() {
        let dir = tempdir().expect("tempdir");
        let paths = Paths::resolve(
            Some(&dir.path().join("data")),
            Some(&dir.path().join("cfg").join("tl.toml")),
        )
        .expect("paths");
        let git = MockGit::new();
        let mut config = Config::default();

        run(
            &git,
            &paths,
            &mut config,
            "main",
            "https://example.com/a/pull.git",
            "git@example.com:a/push.git",
        )
        .expect("run");

        let timeline = paths.timeline("main");
        let id = user_id("https://example.com/a/pull.git");
        assert_eq!(
            git.calls(),
            vec![
                format!("init:{}", timeline.display()),
                format!(
                    "set_remote:{}:https://example.com/a/pull.git:git@example.com:a/push.git",
                    timeline.display()
                ),
                format!("set_identity:{}:{id}:{id}@tl", timeline.display()),
            ]
        );
        let saved = Config::load(&paths.config_file).expect("config");
        assert_eq!(saved.default_repo(), Some("main"));
        assert_eq!(
            saved.repo("main").map(|r| r.pull_url.as_str()),
            Some("https://example.com/a/pull.git")
        );
        assert_eq!(
            saved.repo("main").map(|r| r.push_url.as_str()),
            Some("git@example.com:a/push.git")
        );
    }

    #[test]
    fn create_fails_when_timeline_exists() {
        let dir = tempdir().expect("tempdir");
        let paths = Paths::resolve(
            Some(&dir.path().join("data")),
            Some(&dir.path().join("cfg").join("tl.toml")),
        )
        .expect("paths");
        std::fs::create_dir_all(paths.timeline("main")).expect("mkdir");
        let git = MockGit::new();
        let mut config = Config::default();
        let err = run(&git, &paths, &mut config, "main", "pull", "push").unwrap_err();
        assert!(err.to_string().contains("already exists"));
    }

    #[test]
    fn create_fails_when_name_in_config() {
        let dir = tempdir().expect("tempdir");
        let paths = Paths::resolve(
            Some(&dir.path().join("data")),
            Some(&dir.path().join("cfg").join("tl.toml")),
        )
        .expect("paths");
        let git = MockGit::new();
        let mut config = Config::default();
        config.add_repo("main", "p", "u").expect("add");
        let err = run(&git, &paths, &mut config, "main", "pull", "push").unwrap_err();
        assert!(err.to_string().contains("already exists in the config"));
    }
}
