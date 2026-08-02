//! The `repost` command: share a message on your own timeline.
//!
//! Resolves the sequential id shown by `tl list` to a specific post, reads the
//! raw commit object that carries it (from the local timeline or the followed
//! submodule it lives in), and commits a new message in the active repository
//! whose subject is `repost <id> <text>`. The original commit object —
//! including any `gpgsig` signature header — is copied verbatim into
//! `REPOST/<original-commit>/original` inside the timeline, so the repost
//! durably encapsulates the original message and its signature. `tl verify`
//! reads that encapsulated copy back to check the original signature.

use anyhow::{bail, Context, Result};

use crate::commands::list;
use crate::config::Config;
use crate::git::{self, Git};
use crate::ids::user_id;
use crate::paths::Paths;

/// Folder (inside the timeline repository) that holds the encapsulated
/// original commit of every repost.
pub const REPOST_DIR: &str = "REPOST";

/// Name of the file holding a repost's encapsulated original commit object.
pub const ORIGINAL_FILE: &str = "original";

/// Options that shape a repost.
#[derive(Default)]
pub struct RepostOptions {
    /// The sequential id (from `tl list`) of the message being reposted.
    pub id: usize,
    /// When given, the repost is signed and the signature embedded as a
    /// `gpgsig` header in the commit.
    pub signer: Option<Box<dyn crate::sign::Signer>>,
}

/// Share a message shown in `tl list` on the active repository's timeline.
///
/// The original commit object (headers plus body, including any `gpgsig`
/// signature header) is copied into `REPOST/<original-commit>/original` inside
/// the timeline and committed together with a subject of the form
/// `repost <id> <text>`, where `<id>` is the original message's unique id
/// (`sha3(repo_url):<commit>`) and `<text>` is the original message's visible
/// content. The repost can be signed like any other message with `--sign`.
///
/// # Arguments
///
/// * `git` — the git backend to operate on.
/// * `paths` — resolved filesystem layout.
/// * `config` — configuration holding the repositories and display names.
/// * `repo` — the name of the repository to post the repost in.
/// * `options` — the repost options (id, signer).
///
/// # Returns
///
/// `Ok(())` when the repost was committed.
pub fn run(
    git: &dyn Git,
    paths: &Paths,
    config: &Config,
    repo: &str,
    options: RepostOptions,
) -> Result<()> {
    let RepostOptions { id, signer } = options;
    let timeline = paths.timeline(repo);
    if !timeline.exists() {
        bail!(
            "no timeline found for repository `{repo}` at `{}`; run `tl create` first",
            timeline.display()
        );
    }

    let post = list::find_by_id(git, paths, config, repo, id)?
        .with_context(|| format!("no post with id `{id}` in the timeline"))?;
    let parent_id = post.message_id();

    // The original commit object lives in the repository the message was posted
    // to: the local timeline for our own posts, or the followed submodule
    // otherwise. Read it verbatim so the signature header, if any, is preserved.
    let pull_url = config.repo(repo).map(|r| r.pull_url.as_str()).unwrap_or("");
    let repo_dir = if post.repo_url == pull_url {
        timeline.clone()
    } else {
        paths.follow(repo).join(user_id(&post.repo_url))
    };
    let original = git
        .cat_commit(&repo_dir, &post.commit.hash)
        .with_context(|| format!("cannot read original post `{id}`"))?;

    // `repost <parent-id> <text>`; drop any trailing whitespace when the
    // original message has no visible text.
    let text = post.commit.display_message().trim();
    let subject = if text.is_empty() {
        format!("{}{parent_id}", git::REPOST_PREFIX)
    } else {
        format!("{}{parent_id} {text}", git::REPOST_PREFIX)
    };

    // Encapsulate the original commit object (with its signature, if any) in
    // the repost so the shared message stays verifiable forever.
    encapsulate_original(git, &timeline, &post.commit.hash, &original)?;

    if let Some(signer) = signer {
        git::commit_signed(git, &timeline, &subject, signer.as_ref())
            .with_context(|| format!("cannot sign repost of `{parent_id}`"))?;
        eprintln!("reposted (signed) {parent_id}: {text}");
    } else {
        git.commit(&timeline, &subject)
            .with_context(|| format!("cannot repost `{parent_id}`"))?;
        eprintln!("reposted {parent_id}: {text}");
    }
    Ok(())
}

/// Copy the raw original commit object into `timeline/REPOST/<hash>/original`
/// and stage it for the upcoming repost commit.
///
/// The destination is derived from the original commit hash, so the same
/// original is never duplicated and `verify` can always locate it.
///
/// # Arguments
///
/// * `git` — the git backend to operate on.
/// * `timeline` — the timeline repository directory.
/// * `original_hash` — the original commit's hash.
/// * `content` — the raw original commit object bytes.
///
/// # Returns
///
/// The destination path relative to `timeline`.
fn encapsulate_original(
    git: &dyn Git,
    timeline: &std::path::Path,
    original_hash: &str,
    content: &[u8],
) -> Result<std::path::PathBuf> {
    let dest = timeline
        .join(REPOST_DIR)
        .join(original_hash)
        .join(ORIGINAL_FILE);
    std::fs::create_dir_all(dest.parent().expect("dest has a parent")).with_context(|| {
        format!(
            "cannot create `{}`",
            dest.parent().expect("parent").display()
        )
    })?;
    std::fs::write(&dest, content).with_context(|| format!("cannot write `{}`", dest.display()))?;
    let rel = dest
        .strip_prefix(timeline)
        .expect("dest is inside timeline")
        .to_path_buf();
    git.add(timeline, &rel)
        .with_context(|| format!("cannot stage `{}`", rel.display()))?;
    Ok(rel)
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
    fn repost_commits_subject_and_encapsulates_original() {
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
            RepostOptions {
                id: 1,
                ..RepostOptions::default()
            },
        )
        .expect("run");

        let parent_id = crate::git::message_id("https://example.com/a.git", "abc123");
        let timeline = paths.timeline("main");
        let calls = git.calls();
        assert_eq!(calls.len(), 3, "calls: {calls:?}");
        // 1. read the original commit, 2. stage the encapsulated copy,
        // 3. commit the repost.
        assert_eq!(
            calls[0],
            format!("cat_commit:{}:abc123", timeline.display())
        );
        assert_eq!(
            calls[1],
            format!(
                "add:{}:{REPOST_DIR}/abc123/{ORIGINAL_FILE}",
                timeline.display()
            )
        );
        assert_eq!(
            calls[2],
            format!("commit:{}:repost {parent_id} original", timeline.display())
        );

        // The encapsulated original really was written into the timeline.
        let enc = timeline.join(REPOST_DIR).join("abc123").join(ORIGINAL_FILE);
        assert!(enc.is_file(), "encapsulated file missing");
        assert_eq!(
            std::fs::read(&enc).expect("read"),
            b"tree abc123\n\npayload".as_slice()
        );
    }

    #[test]
    fn repost_requires_timeline() {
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
            RepostOptions {
                id: 1,
                ..RepostOptions::default()
            },
        )
        .unwrap_err();
        assert!(err.to_string().contains("run `tl create`"));
    }

    #[test]
    fn repost_requires_existing_post() {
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
            RepostOptions {
                id: 42,
                ..RepostOptions::default()
            },
        )
        .unwrap_err();
        assert!(err.to_string().contains("no post with id"));
    }

    #[test]
    fn repost_reads_followed_original_from_submodule() {
        let dir = tempdir().expect("tempdir");
        let paths = paths_with_timeline(&dir, "main");
        let follow_url = "https://example.com/bob.git";
        let bob_id = crate::ids::user_id(follow_url);
        std::fs::create_dir_all(paths.follow("main").join(&bob_id)).expect("mkdir");

        let git = MockGit::with_commits_in(
            &paths.follow("main").join(&bob_id),
            vec![commit("xyz", "02", "bob's post")],
        );
        let mut config = Config::default();
        config
            .add_repo("main", "https://example.com/me.git", "u")
            .expect("add");
        config
            .repo_mut("main")
            .expect("repo")
            .add_following(&bob_id, follow_url);

        run(
            &git,
            &paths,
            &config,
            "main",
            RepostOptions {
                id: 1,
                ..RepostOptions::default()
            },
        )
        .expect("run");

        // The original is read from the followed submodule, and the subject
        // references the followed user's message id.
        let timeline = paths.timeline("main");
        let follow_dir = paths.follow("main").join(&bob_id);
        let calls = git.calls();
        assert!(
            calls
                .iter()
                .any(|c| c == &format!("cat_commit:{}:xyz", follow_dir.display())),
            "calls:\n{calls:?}"
        );
        let parent_id = crate::git::message_id(follow_url, "xyz");
        assert!(
            calls.iter().any(|c| {
                c == &format!(
                    "commit:{}:repost {parent_id} bob's post",
                    timeline.display()
                )
            }),
            "calls:\n{calls:?}"
        );
    }

    #[test]
    fn repost_with_signer_builds_signed_commit() {
        struct FakeSigner;
        impl crate::sign::Signer for FakeSigner {
            fn sign(&self, payload: &[u8]) -> anyhow::Result<Vec<u8>> {
                Ok(format!("SIG:{}", String::from_utf8_lossy(payload)).into_bytes())
            }
            fn verify(&self, _sig: &[u8], _payload: &[u8]) -> anyhow::Result<()> {
                Ok(())
            }
        }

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
            RepostOptions {
                id: 1,
                signer: Some(Box::new(FakeSigner)),
            },
        )
        .expect("run");

        let calls = git.calls();
        let timeline = paths.timeline("main");
        assert_eq!(calls.len(), 8, "calls: {calls:?}");
        // write_tree, rev_parse_head, commit_tree, cat_commit, write_commit,
        // update_ref after the add step; the signature covers the exact commit
        // payload via commit_signed.
        assert!(calls[1].starts_with(&format!("add:{}:{REPOST_DIR}", timeline.display())));
        assert!(calls.iter().any(|c| c.starts_with("write_tree:")));
        assert!(calls.iter().any(|c| c.starts_with("update_ref:")));
    }
}
