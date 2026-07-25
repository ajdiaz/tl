//! The `reset` command: discard any dirty files in a repository's timeline.
//!
//! Runs `git reset --hard` in the timeline repository, resetting the index and
//! working tree to the last commit and removing any uncommitted changes.

use anyhow::{bail, Context, Result};

use crate::git::Git;
use crate::paths::Paths;

/// Reset a repository's timeline, discarding all uncommitted changes.
///
/// # Arguments
///
/// * `git` — the git backend to operate on.
/// * `paths` — resolved filesystem layout.
/// * `repo` — the name of the repository to reset.
///
/// # Returns
///
/// `Ok(())` when the timeline was reset.
pub fn run(git: &dyn Git, paths: &Paths, repo: &str) -> Result<()> {
    let timeline = paths.timeline(repo);
    if !timeline.exists() {
        bail!(
            "no timeline found for repository `{repo}` at `{}`; run `tl create` first",
            timeline.display()
        );
    }

    git.reset_hard(&timeline)
        .with_context(|| format!("cannot reset repository `{repo}`"))?;
    eprintln!("timeline `{repo}` reset");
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
    fn reset_discards_changes() {
        let dir = tempdir().expect("tempdir");
        let paths = paths_with_timeline(&dir, "main");
        let git = MockGit::new();

        run(&git, &paths, "main").expect("run");

        assert_eq!(
            git.calls(),
            vec![format!("reset_hard:{}", paths.timeline("main").display())]
        );
    }

    #[test]
    fn reset_requires_timeline() {
        let dir = tempdir().expect("tempdir");
        let paths = Paths::resolve(
            Some(&dir.path().join("data")),
            Some(&dir.path().join("cfg").join("tl.toml")),
        )
        .expect("paths");
        let git = MockGit::new();
        let err = run(&git, &paths, "main").unwrap_err();
        assert!(err.to_string().contains("run `tl create`"));
    }
}
