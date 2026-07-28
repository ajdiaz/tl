//! The `reply` command: post a reply to an existing message.
//!
//! Resolves the sequential id shown by `tl list` to a specific post, computes
//! that post's unique message id (`sha3(repo_url):commit`), and commits a new
//! message whose subject is `reply <parent-id> <text>` so that `tl list` can
//! thread the reply directly under its parent. Attachments given with
//! `--attach` are copied into the post like [`crate::commands::post`].

use std::path::PathBuf;

use anyhow::{bail, Context, Result};

use crate::commands::list;
use crate::config::Config;
use crate::git::Git;
use crate::paths::Paths;

/// Options that shape a reply.
#[derive(Default)]
pub struct ReplyOptions {
    /// The sequential id (from `tl list`) of the post being replied to.
    pub id: usize,
    /// The reply content (the commit subject text).
    pub message: String,
    /// Paths of files to copy into the reply before committing.
    pub attachments: Vec<PathBuf>,
    /// When given, the reply is signed and the signature embedded as a
    /// `gpgsig` header in the commit.
    pub signer: Option<Box<dyn crate::sign::Signer>>,
}

/// Post a reply to a message shown in `tl list`.
///
/// # Arguments
///
/// * `git` — the git backend to operate on.
/// * `paths` — resolved filesystem layout.
/// * `config` — configuration holding the repositories and display names.
/// * `repo` — the name of the repository to post the reply in.
/// * `options` — the reply options (id, message, attachments, signer).
///
/// # Returns
///
/// `Ok(())` when the reply was committed.
pub fn run(
    git: &dyn Git,
    paths: &Paths,
    config: &Config,
    repo: &str,
    options: ReplyOptions,
) -> Result<()> {
    let ReplyOptions {
        id,
        message,
        attachments,
        signer,
    } = options;
    let timeline = paths.timeline(repo);
    if !timeline.exists() {
        bail!(
            "no timeline found for repository `{repo}` at `{}`; run `tl create` first",
            timeline.display()
        );
    }

    let parent = list::find_by_id(git, paths, config, repo, id)?
        .with_context(|| format!("no post with id `{id}` in the timeline"))?;
    let parent_id = parent.message_id();

    let subject = format!("{}{parent_id} {message}", crate::git::REPLY_PREFIX);
    let post_dir = crate::commands::post::unique_dir();
    for src in &attachments {
        let rel = crate::commands::post::copy_attachment(src, &timeline, &post_dir)
            .with_context(|| format!("cannot attach `{}`", src.display()))?;
        git.add(&timeline, &rel)
            .with_context(|| format!("cannot stage `{}`", src.display()))?;
    }

    if let Some(signer) = signer {
        crate::git::commit_signed(git, &timeline, &subject, signer.as_ref())
            .with_context(|| format!("cannot sign reply `{message}`"))?;
        eprintln!("replied (signed) to {parent_id}: {message}");
    } else {
        git.commit(&timeline, &subject)
            .with_context(|| format!("cannot post reply `{message}`"))?;
        eprintln!("replied to {parent_id}: {message}");
    }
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

    fn commit(hash: &str, day: &str, msg: &str) -> crate::git::Commit {
        crate::git::Commit {
            hash: hash.into(),
            author: "a".into(),
            date: format!("2026-01-{day}T10:00:00+00:00"),
            message: msg.into(),
            signed: false,
        }
    }

    #[test]
    fn reply_commits_threaded_subject() {
        let dir = tempdir().expect("tempdir");
        let paths = paths_with_timeline(&dir, "main");
        let git = MockGit::with_commits(vec![commit("abc123", "01", "original")]);
        let mut config = Config::default();
        config
            .add_repo("main", "https://example.com/a.git", "u")
            .expect("add");

        run(
            &git,
            &paths,
            &config,
            "main",
            ReplyOptions {
                id: 1,
                message: "good point".into(),
                ..ReplyOptions::default()
            },
        )
        .expect("run");

        let parent_id = crate::git::message_id("https://example.com/a.git", "abc123");
        let calls = git.calls();
        assert_eq!(calls.len(), 1, "calls: {calls:?}");
        assert_eq!(
            calls[0],
            format!(
                "commit:{}:reply {parent_id} good point",
                paths.timeline("main").display()
            )
        );
    }

    #[test]
    fn reply_copies_and_stages_attachments() {
        let dir = tempdir().expect("tempdir");
        let paths = paths_with_timeline(&dir, "main");
        let git = MockGit::with_commits(vec![commit("abc123", "01", "original")]);
        let mut config = Config::default();
        config
            .add_repo("main", "https://example.com/a.git", "u")
            .expect("add");

        let attach = dir.path().join("a.txt");
        std::fs::write(&attach, "hello").expect("write");

        run(
            &git,
            &paths,
            &config,
            "main",
            ReplyOptions {
                id: 1,
                message: "see attach".into(),
                attachments: vec![attach],
                ..ReplyOptions::default()
            },
        )
        .expect("run");

        let calls = git.calls();
        assert_eq!(calls.len(), 2, "calls: {calls:?}");
        assert!(calls[0].starts_with(&format!("add:{}:", paths.timeline("main").display())));
        assert!(calls[1].starts_with("commit:"));
        assert!(calls[1].contains("see attach"));
    }

    #[test]
    fn reply_requires_timeline() {
        let dir = tempdir().expect("tempdir");
        let paths = Paths::resolve(
            Some(&dir.path().join("data")),
            Some(&dir.path().join("cfg").join("tl.toml")),
        )
        .expect("paths");
        let git = MockGit::new();
        let config = Config::default();
        let err = run(
            &git,
            &paths,
            &config,
            "main",
            ReplyOptions {
                id: 1,
                message: "hi".into(),
                ..ReplyOptions::default()
            },
        )
        .unwrap_err();
        assert!(err.to_string().contains("run `tl create`"));
    }

    #[test]
    fn reply_requires_existing_post() {
        let dir = tempdir().expect("tempdir");
        let paths = paths_with_timeline(&dir, "main");
        let git = MockGit::new();
        let mut config = Config::default();
        config.add_repo("main", "p", "u").expect("add");
        let err = run(
            &git,
            &paths,
            &config,
            "main",
            ReplyOptions {
                id: 42,
                message: "hi".into(),
                ..ReplyOptions::default()
            },
        )
        .unwrap_err();
        assert!(err.to_string().contains("no post with id"));
    }
}
