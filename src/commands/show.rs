//! The `show` command: print the details of a single post.
//!
//! `tl show <ID>` resolves a post by the sequential id printed by `tl list`
//! and prints its content plus metadata: the message kind, the timeline it
//! came from, its date, author, account and repository, the commit hash, the
//! unique message id, and kind-specific details (the followed URL of a
//! `follow`, the parent of a `reply`/`repost`, the recipient of a `message`,
//! the published key). It also reports whether the message is signed and
//! whether that signature verifies (see [`crate::commands::verify`]).

use anyhow::{Context, Result};

use crate::commands::list;
use crate::commands::verify::{check_signature, VerifyStatus};
use crate::config::Config;
use crate::git::{self, Git, PostKind};
use crate::paths::Paths;

/// Print the details of a post shown by `tl list`.
///
/// # Arguments
///
/// * `git` — the git backend to operate on.
/// * `paths` — resolved filesystem layout.
/// * `config` — configuration holding the repositories.
/// * `repo` — the name of the repository.
/// * `id` — the sequential post id (from `tl list`).
///
/// # Returns
///
/// `Ok(())` when the post details were printed.
pub fn run(git: &dyn Git, paths: &Paths, config: &Config, repo: &str, id: usize) -> Result<()> {
    let post = list::find_by_id(git, paths, config, repo, id)?
        .with_context(|| format!("no post with id `{id}` in the timeline"))?;
    let status = check_signature(git, paths, config, repo, id)?;
    let date_format = list::resolve_date_format(None, config);
    print!("{}", render(&post, &date_format, &status));
    Ok(())
}

/// Render the details of a post as labeled text.
///
/// # Arguments
///
/// * `post` — the post to describe.
/// * `date_format` — the `strftime` format used to render the date.
/// * `status` — the signature verification outcome.
///
/// # Returns
///
/// The rendered detail block.
pub fn render(post: &list::Post, date_format: &str, status: &VerifyStatus) -> String {
    let mut out = String::new();
    let line = |out: &mut String, name: &str, value: &str| {
        out.push_str(&format!("{name:<12}{value}\n"));
    };
    line(&mut out, "id:", &post.id.to_string());
    line(&mut out, "kind:", &post.commit.kind().to_string());
    line(&mut out, "source:", &post.source);
    line(
        &mut out,
        "date:",
        &list::format_date(&post.commit.date, date_format),
    );
    line(&mut out, "author:", &post.commit.author);
    line(&mut out, "account:", &crate::ids::user_id(&post.repo_url));
    line(&mut out, "repo:", &post.repo_url);
    line(&mut out, "commit:", &post.commit.hash);
    line(&mut out, "message id:", &post.message_id());
    if let Some(parent) = git::parent_id(&post.commit.message) {
        line(&mut out, "parent:", parent);
    }
    match post.commit.kind() {
        PostKind::Follow => {
            if let Some(url) = post.commit.message.strip_prefix("follow ") {
                line(&mut out, "followed:", url);
            }
        }
        PostKind::Message => {
            if let Some(recipient) = git::message_recipient_id(&post.commit.message) {
                line(&mut out, "to:", recipient);
            }
        }
        PostKind::Key => {
            if let Some(key) = git::key_text(&post.commit.message) {
                line(&mut out, "key:", key);
            }
        }
        _ => {}
    }
    let (signed, verified) = match status {
        VerifyStatus::Unsigned => ("no", "-"),
        VerifyStatus::Valid => ("yes", "yes"),
        VerifyStatus::Unverified { .. } => ("yes", "no"),
    };
    line(&mut out, "signed:", signed);
    line(&mut out, "verified:", verified);
    out.push_str("message:\n");
    out.push_str("  ");
    out.push_str(&post.display_message());
    out.push('\n');
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::git::{Commit, MockGit};
    use tempfile::tempdir;

    fn commit(hash: &str, msg: &str) -> Commit {
        Commit {
            hash: format!("h-{hash}"),
            author: "alice".into(),
            date: "2026-08-05T10:00:00+00:00".into(),
            message: msg.into(),
            signed: false,
        }
    }

    fn post(id: usize, msg: &str) -> list::Post {
        list::Post {
            id,
            source: "main".into(),
            repo_url: "https://example.com/me.git".into(),
            depth: 0,
            commit: commit(&format!("c{id}"), msg),
            plaintext: None,
        }
    }

    fn paths_with_timeline(dir: &tempfile::TempDir) -> Paths {
        let paths = Paths::resolve(
            Some(&dir.path().join("data")),
            Some(&dir.path().join("cfg").join("tl.toml")),
        )
        .expect("paths");
        std::fs::create_dir_all(paths.timeline("main")).expect("mkdir");
        paths
    }

    fn config_for() -> Config {
        let mut config = Config::default();
        config
            .add_repo("main", "https://example.com/me.git", "u")
            .expect("add");
        config
    }

    #[test]
    fn render_includes_common_fields() {
        let p = post(3, "a normal post");
        let out = render(&p, "%Y/%m/%d", &VerifyStatus::Unsigned);
        assert!(out.contains("id:         3\n"), "{out}");
        assert!(out.contains("kind:       post\n"), "{out}");
        assert!(out.contains("source:     main\n"), "{out}");
        assert!(out.contains("date:       2026/08/05\n"), "{out}");
        assert!(out.contains("author:     alice\n"), "{out}");
        assert!(
            out.contains(&format!(
                "account:    {}\n",
                crate::ids::user_id("https://example.com/me.git")
            )),
            "{out}"
        );
        assert!(
            out.contains("repo:       https://example.com/me.git\n"),
            "{out}"
        );
        assert!(out.contains("commit:     h-c3\n"), "{out}");
        assert!(
            out.contains(&format!(
                "message id: {}:h-c3\n",
                crate::ids::user_id("https://example.com/me.git")
            )),
            "{out}"
        );
        assert!(out.contains("signed:     no\n"), "{out}");
        assert!(out.contains("verified:   -\n"), "{out}");
        assert!(out.contains("  a normal post\n"), "{out}");
    }

    #[test]
    fn render_includes_follow_url() {
        let mut p = post(1, "follow https://example.com/bob.git");
        p.commit.author = "b50347c8".into();
        let out = render(&p, "%Y-%m-%d", &VerifyStatus::Unsigned);
        assert!(out.contains("kind:       follow\n"), "{out}");
        assert!(
            out.contains("followed:   https://example.com/bob.git\n"),
            "{out}"
        );
    }

    #[test]
    fn render_includes_message_recipient_and_plaintext() {
        let id = crate::ids::user_id("https://example.com/bob.git");
        let mut p = post(2, &format!("message {id} Q0lQSEVSRUQ="));
        p.plaintext = Some("hola bob".into());
        let out = render(&p, "%Y-%m-%d", &VerifyStatus::Unsigned);
        assert!(out.contains("kind:       message\n"), "{out}");
        assert!(out.contains(&format!("to:         {id}\n")), "{out}");
        assert!(out.contains("  hola bob\n"), "{out}");
    }

    #[test]
    fn render_includes_parent_for_replies_and_reposts() {
        let parent = format!(
            "{}:abc123",
            crate::ids::user_id("https://example.com/me.git")
        );
        let reply = post(4, &format!("reply {parent} nice one"));
        let out = render(&reply, "%Y-%m-%d", &VerifyStatus::Unsigned);
        assert!(out.contains("kind:       reply\n"), "{out}");
        assert!(out.contains(&format!("parent:     {parent}\n")), "{out}");

        let repost = post(5, &format!("repost {parent} shared"));
        let out = render(&repost, "%Y-%m-%d", &VerifyStatus::Unsigned);
        assert!(out.contains("kind:       repost\n"), "{out}");
        assert!(out.contains(&format!("parent:     {parent}\n")), "{out}");
    }

    #[test]
    fn render_reports_signature_status() {
        let p = post(1, "hello");
        let valid = render(&p, "%Y-%m-%d", &VerifyStatus::Valid);
        assert!(valid.contains("signed:     yes\n"), "{valid}");
        assert!(valid.contains("verified:   yes\n"), "{valid}");

        let unverified = render(
            &p,
            "%Y-%m-%d",
            &VerifyStatus::Unverified {
                reason: "no key".into(),
            },
        );
        assert!(unverified.contains("signed:     yes\n"), "{unverified}");
        assert!(unverified.contains("verified:   no\n"), "{unverified}");
    }

    #[test]
    fn show_requires_existing_post() {
        let dir = tempdir().expect("tempdir");
        let paths = paths_with_timeline(&dir);
        let config = config_for();
        let git = MockGit::new();
        let err = run(&git, &paths, &config, "main", 99).unwrap_err();
        assert!(err.to_string().contains("no post with id"), "err:\n{err}");
    }

    #[test]
    fn show_requires_timeline() {
        let dir = tempdir().expect("tempdir");
        let paths = Paths::resolve(
            Some(&dir.path().join("data")),
            Some(&dir.path().join("cfg").join("tl.toml")),
        )
        .expect("paths");
        let config = config_for();
        let git = MockGit::new();
        let err = run(&git, &paths, &config, "main", 1).unwrap_err();
        assert!(err.to_string().contains("run `tl create`"), "err:\n{err}");
    }
}
