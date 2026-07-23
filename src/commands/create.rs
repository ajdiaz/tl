//! The `create` command: bootstrap the local user timeline.
//!
//! Creates a fresh git repository at [`crate::paths::Paths::timeline`], configures
//! the `origin` remote with the pull and push URLs, sets a local git identity
//! derived from the user id (so commits work without a global git config), and
//! persists the user profile into the configuration file.

use std::path::Path;

use anyhow::{bail, Context, Result};

use crate::config::Config;
use crate::git::Git;
use crate::ids::user_id;
use crate::paths::Paths;

/// Create the user timeline repository.
///
/// Fails if the timeline repository already exists.
///
/// # Arguments
///
/// * `git` — the git backend to operate on.
/// * `paths` — resolved filesystem layout.
/// * `config` — configuration to persist the user profile into.
/// * `pull_url` — URL used to pull the timeline.
/// * `push_url` — URL used to push the timeline.
/// * `name` — optional display name for the local user.
///
/// # Returns
///
/// `Ok(())` when the repository and config were written successfully.
pub fn run(
    git: &dyn Git,
    paths: &Paths,
    config: &mut Config,
    pull_url: &str,
    push_url: &str,
    name: Option<&str>,
) -> Result<()> {
    if paths.timeline.exists() {
        bail!("timeline already exists at `{}`", paths.timeline.display());
    }
    ensure_parent(&paths.timeline)?;

    git.init(&paths.timeline)
        .context("cannot initialize timeline repository")?;
    git.set_remote(&paths.timeline, pull_url, push_url)
        .context("cannot configure timeline remote")?;

    // Set a repository-local git identity derived from the user id so commits
    // work even when the user has no global git config. The name and email are
    // the SHA3 digest of the pull URL (never a real name or address).
    let id = user_id(pull_url);
    git.set_identity(&paths.timeline, &id, &format!("{id}@tl"))
        .context("cannot configure timeline git identity")?;

    config.user.name = name.map(str::to_string);
    config.user.pull_url = Some(pull_url.to_string());
    config.user.push_url = Some(push_url.to_string());
    config.save(&paths.config_file)?;

    eprintln!("timeline created at `{}`", paths.timeline.display());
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
            "https://example.com/a/pull.git",
            "git@example.com:a/push.git",
            Some("alice"),
        )
        .expect("run");

        let id = user_id("https://example.com/a/pull.git");
        assert_eq!(
            git.calls(),
            vec![
                format!("init:{}", paths.timeline.display()),
                format!(
                    "set_remote:{}:https://example.com/a/pull.git:git@example.com:a/push.git",
                    paths.timeline.display()
                ),
                format!("set_identity:{}:{}:{}@tl", paths.timeline.display(), id, id),
            ]
        );
        let saved = Config::load(&paths.config_file).expect("config");
        assert_eq!(saved.user.name.as_deref(), Some("alice"));
        assert_eq!(
            saved.user.pull_url.as_deref(),
            Some("https://example.com/a/pull.git")
        );
        assert_eq!(
            saved.user.push_url.as_deref(),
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
        std::fs::create_dir_all(&paths.timeline).expect("mkdir");
        let git = MockGit::new();
        let mut config = Config::default();
        let err = run(&git, &paths, &mut config, "pull", "push", None).unwrap_err();
        assert!(err.to_string().contains("already exists"));
    }
}
