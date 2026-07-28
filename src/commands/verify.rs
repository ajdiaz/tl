//! The `verify` command: check the signature of a post.
//!
//! Resolves a post by its sequential id (shown by `tl list`), reads its commit
//! object, extracts the `gpgsig` signature and the exact payload it covers, and
//! verifies them with the external `pqp` tool.

use anyhow::{bail, Context, Result};

use crate::commands::list;
use crate::config::Config;
use crate::git::{self, Git};
use crate::paths::Paths;
use crate::sign::{PqpSigner, Signer};

/// Verify the signature of a post.
///
/// # Arguments
///
/// * `git` — the git backend to operate on.
/// * `paths` — resolved filesystem layout.
/// * `config` — configuration holding the repositories and signer settings.
/// * `repo` — the name of the repository.
/// * `id` — the sequential id of the post to verify.
///
/// # Returns
///
/// `Ok(())` when the post carries a valid signature.
pub fn run(git: &dyn Git, paths: &Paths, config: &Config, repo: &str, id: usize) -> Result<()> {
    let timeline = paths.timeline(repo);
    if !timeline.exists() {
        bail!(
            "no timeline found for repository `{repo}` at `{}`; run `tl create` first",
            timeline.display()
        );
    }

    let post = list::find_by_id(git, paths, config, repo, id)?
        .with_context(|| format!("no post with id `{id}` in the timeline"))?;
    let content = git.cat_commit(&timeline, &post.commit.hash)?;

    let (payload, signature) = git::extract_commit_signature(&content)
        .with_context(|| format!("post `{id}` is not signed"))?;

    let signer = PqpSigner::new(config.sign_program(), config.sign_key().unwrap_or(""));
    signer
        .verify(&signature, &payload)
        .with_context(|| format!("signature of post `{id}` is invalid"))?;
    eprintln!("verified: post `{id}` has a valid signature");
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

    fn commit(hash: &str, msg: &str) -> crate::git::Commit {
        crate::git::Commit {
            hash: hash.into(),
            author: "a".into(),
            date: "2026-01-01T10:00:00+00:00".into(),
            message: msg.into(),
            signed: false,
        }
    }

    #[test]
    fn verify_requires_signature() {
        let dir = tempdir().expect("tempdir");
        let paths = paths_with_timeline(&dir, "main");
        // MockGit's cat_commit returns an unsigned payload, so verification
        // fails with "not signed".
        let mock = MockGit::with_commits(vec![commit("abc", "hello")]);
        let mut config = Config::default();
        config.add_repo("main", "p", "u").expect("add");
        let err = run(&mock, &paths, &config, "main", 1).unwrap_err();
        assert!(err.to_string().contains("not signed"));
    }

    #[test]
    fn verify_requires_timeline() {
        let dir = tempdir().expect("tempdir");
        let paths = Paths::resolve(
            Some(&dir.path().join("data")),
            Some(&dir.path().join("cfg").join("tl.toml")),
        )
        .expect("paths");
        let mock = MockGit::new();
        let config = Config::default();
        let err = run(&mock, &paths, &config, "main", 1).unwrap_err();
        assert!(err.to_string().contains("run `tl create`"));
    }

    #[test]
    fn verify_requires_existing_post() {
        let dir = tempdir().expect("tempdir");
        let paths = paths_with_timeline(&dir, "main");
        let mock = MockGit::new();
        let mut config = Config::default();
        config.add_repo("main", "p", "u").expect("add");
        let err = run(&mock, &paths, &config, "main", 99).unwrap_err();
        assert!(err.to_string().contains("no post with id"));
    }
}
