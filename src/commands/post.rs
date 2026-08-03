//! The `post` command: publish a new message on your timeline.
//!
//! Creates a commit in the local timeline whose subject is the post content.
//! Files given with `--attach` are copied into a dedicated `ATTACH/<post>/`
//! folder inside the timeline and committed in the same commit as the message,
//! becoming the "content" of the post.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use regex::Regex;

use crate::git::Git;
use crate::paths::Paths;

/// Folder (inside the timeline repository) that holds attached files.
pub const ATTACH_DIR: &str = "ATTACH";

/// Default regex used to find user mentions in a post message.
///
/// Matches a word that starts with `@`, e.g. `@c52f…`. This is the same
/// default as the `tl list` `--regex-mention` flag.
pub const DEFAULT_MENTION_REGEX: &str = r"@\w+";

/// Replace user mentions in `text` with the referenced user's sha3 id.
///
/// A "mention" is a match of `regex` in the message. The match is treated as
/// a user reference, optionally preceded by a single-character prefix (the
/// "user character", normally `@`). The function reverse-looks-up the user
/// reference in `reverse_aliases` (an `alias → id` map) and replaces the
/// match with the id, preserving the prefix when one was present. Matches
/// that do not reference a known alias are left untouched.
///
/// # Arguments
///
/// * `text` — the post message to transform.
/// * `regex` — the compiled mention regex (e.g. `r"@\w+"`).
/// * `reverse_aliases` — the active repository's `alias → id` map.
///
/// # Returns
///
/// The message with every known alias mention replaced by the corresponding
/// sha3 id.
pub fn resolve_mentions(
    text: &str,
    regex: &Regex,
    reverse_aliases: &BTreeMap<String, String>,
) -> String {
    regex
        .replace_all(text, |caps: &regex::Captures<'_>| -> String {
            let m = caps.get(0).unwrap().as_str();
            // No-prefix lookup: the match is the bare user reference.
            if let Some(id) = reverse_aliases.get(m) {
                return id.clone();
            }
            // Prefixed lookup: strip the first character as the "user
            // character" and look up the remainder. Preserve the prefix on
            // replacement so the mention format is kept.
            let mut iter = m.chars();
            if let Some(prefix) = iter.next() {
                let rest: String = iter.collect();
                if !rest.is_empty() {
                    if let Some(id) = reverse_aliases.get(&rest) {
                        return format!("{prefix}{id}");
                    }
                }
            }
            m.to_string()
        })
        .into_owned()
}

/// Publish a post on a repository's timeline.
///
/// # Arguments
///
/// * `git` — the git backend to operate on.
/// * `paths` — resolved filesystem layout.
/// * `repo` — the name of the repository to post to.
/// * `message` — the post content (the commit subject).
/// * `attachments` — paths of files to copy into the post before committing.
/// * `signer` — when given, the post is signed and the signature embedded as a
///   `gpgsig` header in the commit.
///
/// # Returns
///
/// `Ok(())` when the post was committed to the timeline.
pub fn run(
    git: &dyn Git,
    paths: &Paths,
    repo: &str,
    message: &str,
    attachments: &[PathBuf],
    signer: Option<&dyn crate::sign::Signer>,
) -> Result<()> {
    let timeline = paths.timeline(repo);
    if !timeline.exists() {
        bail!(
            "no timeline found for repository `{repo}` at `{}`; run `tl create` first",
            timeline.display()
        );
    }

    let post_dir = unique_dir();
    for src in attachments {
        let rel = copy_attachment(src, &timeline, &post_dir)
            .with_context(|| format!("cannot attach `{}`", src.display()))?;
        git.add(&timeline, &rel)
            .with_context(|| format!("cannot stage `{}`", src.display()))?;
    }

    if let Some(signer) = signer {
        crate::git::commit_signed(git, &timeline, message, signer)
            .with_context(|| format!("cannot sign post `{message}`"))?;
        eprintln!("posted (signed): {message}");
    } else {
        git.commit(&timeline, message)
            .with_context(|| format!("cannot post `{message}`"))?;
        eprintln!("posted: {message}");
    }
    Ok(())
}

/// Copy an attachment into `timeline/ATTACH/<post>/`, returning its path
/// relative to the timeline.
///
/// # Arguments
///
/// * `src` — the file to copy.
/// * `timeline` — the timeline repository directory.
/// * `post_dir` — the per-post subdirectory under `ATTACH/`.
///
/// # Returns
///
/// The destination path relative to `timeline`.
pub(crate) fn copy_attachment(src: &Path, timeline: &Path, post_dir: &str) -> Result<PathBuf> {
    if !src.is_file() {
        bail!("attachment `{}` is not a file", src.display());
    }
    let name = src.file_name().context("attachment has no file name")?;
    let dest = timeline.join(ATTACH_DIR).join(post_dir).join(name);
    std::fs::create_dir_all(dest.parent().expect("dest has a parent"))?;
    std::fs::copy(src, &dest).with_context(|| format!("cannot copy `{}`", src.display()))?;
    Ok(dest
        .strip_prefix(timeline)
        .expect("dest is inside timeline")
        .to_path_buf())
}

/// Generate a per-post directory name guaranteed to differ between posts.
///
/// Uses the number of nanoseconds since the Unix epoch; posts made within the
/// same nanosecond are unlikely and harmless (the directory would simply hold
/// both attachments).
///
/// # Returns
///
/// A unique directory name.
pub(crate) fn unique_dir() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos().to_string())
        .unwrap_or_default()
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
    fn post_without_attachments_commits_message() {
        let dir = tempdir().expect("tempdir");
        let paths = paths_with_timeline(&dir, "main");
        let git = MockGit::new();

        run(&git, &paths, "main", "hello world", &[], None).expect("run");

        assert_eq!(
            git.calls(),
            vec![format!(
                "commit:{}:hello world",
                paths.timeline("main").display()
            )]
        );
    }

    #[test]
    fn post_with_signer_builds_signed_commit() {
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
        let git = MockGit::new();
        let timeline = paths.timeline("main");

        run(&git, &paths, "main", "signed post", &[], Some(&FakeSigner)).expect("run");

        assert_eq!(
            git.calls(),
            vec![
                format!("write_tree:{}", timeline.display()),
                format!("rev_parse_head:{}", timeline.display()),
                format!(
                    "commit_tree:{}:tree123:-:signed post",
                    timeline.display()
                ),
                format!("cat_commit:{}:unsigned123", timeline.display()),
                // write_commit receives the signed payload with the gpgsig
                // header; the multi-line signature is stored as continuation
                // lines.
                format!(
                    "write_commit:{}:tree unsigned123\ngpgsig SIG:tree unsigned123\n \n payload\n\npayload",
                    timeline.display()
                ),
                format!("update_ref:{}:signed123", timeline.display()),
            ]
        );
    }

    #[test]
    fn post_copies_and_stages_attachments() {
        let dir = tempdir().expect("tempdir");
        let paths = paths_with_timeline(&dir, "main");
        let timeline = paths.timeline("main");

        let a = dir.path().join("a.txt");
        std::fs::write(&a, "hello").expect("write");
        let b = dir.path().join("b.txt");
        std::fs::write(&b, "world").expect("write");

        let git = MockGit::new();
        run(&git, &paths, "main", "with files", &[a, b], None).expect("run");

        let calls = git.calls();
        assert_eq!(calls.len(), 3);
        assert!(calls[0].starts_with(&format!("add:{}:{ATTACH_DIR}", timeline.display())));
        assert!(calls[0].ends_with("a.txt"), "got {}", calls[0]);
        assert!(calls[1].ends_with("b.txt"), "got {}", calls[1]);
        assert_eq!(
            calls[2],
            format!("commit:{}:with files", timeline.display())
        );

        // The files really were copied into the timeline.
        let mut copied = 0;
        for entry in std::fs::read_dir(timeline.join(ATTACH_DIR)).expect("read ATTACH") {
            let entry = entry.expect("entry");
            for file in std::fs::read_dir(entry.path()).expect("read post dir") {
                copied += 1;
                let name = file.expect("file").file_name();
                assert!(
                    name == "a.txt" || name == "b.txt",
                    "unexpected file {name:?}"
                );
            }
        }
        assert_eq!(copied, 2);
    }

    #[test]
    fn post_requires_timeline() {
        let dir = tempdir().expect("tempdir");
        let paths = Paths::resolve(
            Some(&dir.path().join("data")),
            Some(&dir.path().join("cfg").join("tl.toml")),
        )
        .expect("paths");
        let git = MockGit::new();
        let err = run(&git, &paths, "main", "hi", &[], None).unwrap_err();
        assert!(err.to_string().contains("run `tl create`"));
    }

    #[test]
    fn post_rejects_missing_attachment() {
        let dir = tempdir().expect("tempdir");
        let paths = paths_with_timeline(&dir, "main");
        let git = MockGit::new();
        let missing = dir.path().join("nope.txt");
        let err = run(&git, &paths, "main", "hi", &[missing], None).unwrap_err();
        assert!(format!("{err:#}").contains("is not a file"));
    }

    fn aliases() -> BTreeMap<String, String> {
        let mut m = BTreeMap::new();
        m.insert("bob".to_string(), "c52f5b08e1f0".to_string());
        m.insert("alice".to_string(), "abc12345e1f0".to_string());
        m
    }

    #[test]
    fn resolve_mentions_rewrites_prefixed_alias() {
        let re = Regex::new(DEFAULT_MENTION_REGEX).expect("regex");
        let map = aliases();
        assert_eq!(resolve_mentions("hi @bob", &re, &map), "hi @c52f5b08e1f0");
        assert_eq!(
            resolve_mentions("@alice and @bob", &re, &map),
            "@abc12345e1f0 and @c52f5b08e1f0"
        );
    }

    #[test]
    fn resolve_mentions_rewrites_bare_alias() {
        // The default regex only matches `@<word>`, so a bare alias is left
        // alone. A custom regex that matches bare words rewrites them without
        // adding a prefix.
        let custom = Regex::new(r"\b\w+\b").expect("regex");
        assert_eq!(
            resolve_mentions("hi bob", &custom, &aliases()),
            "hi c52f5b08e1f0"
        );
    }

    #[test]
    fn resolve_mentions_leaves_unknown_mentions() {
        let re = Regex::new(DEFAULT_MENTION_REGEX).expect("regex");
        let map = aliases();
        assert_eq!(resolve_mentions("hi @nobody", &re, &map), "hi @nobody");
        assert_eq!(
            resolve_mentions("no mention here", &re, &map),
            "no mention here"
        );
    }

    #[test]
    fn resolve_mentions_does_not_match_partial_aliases() {
        let re = Regex::new(DEFAULT_MENTION_REGEX).expect("regex");
        let map = aliases();
        // '@bo' is not a known alias and stripping the prefix leaves 'bo',
        // which is also unknown. The mention is left untouched.
        assert_eq!(resolve_mentions("hi @bo", &re, &map), "hi @bo");
    }
}
