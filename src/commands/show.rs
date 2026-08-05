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
use crate::commands::verify::{check_signature, post_signature, VerifyStatus};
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
    let signature = post_signature(git, paths, config, repo, &post)?;
    let local_id = config
        .repo(repo)
        .map(|r| crate::ids::user_id(&r.pull_url))
        .unwrap_or_default();
    let date_format = list::resolve_date_format(None, config);
    print!(
        "{}",
        render(
            &post,
            &date_format,
            &status,
            &local_id,
            signature.as_deref()
        )
    );
    Ok(())
}

/// Render the details of a post as labeled text.
///
/// For direct messages the encrypted payload, the plaintext and its origin
/// (the internal cache for sent messages, decryption for received ones) are
/// reported in addition to the common fields. For signed messages the raw
/// `gpgsig` signature is shown too.
///
/// # Arguments
///
/// * `post` — the post to describe.
/// * `date_format` — the `strftime` format used to render the date.
/// * `status` — the signature verification outcome.
/// * `local_id` — the active repository's SHA3 user id, used to tell received
///   messages (addressed to the local user) from sent ones.
/// * `signature` — the raw `gpgsig` signature, when the message is signed.
///
/// # Returns
///
/// The rendered detail block.
pub fn render(
    post: &list::Post,
    date_format: &str,
    status: &VerifyStatus,
    local_id: &str,
    signature: Option<&[u8]>,
) -> String {
    let mut out = String::new();
    let line = |out: &mut String, name: &str, value: &str| {
        out.push_str(&format!("{name:<18}{value}\n"));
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
            let recipient = git::message_recipient_id(&post.commit.message);
            if let Some(id) = recipient {
                line(&mut out, "to:", id);
            }
            if let Some(payload) = git::message_text(&post.commit.message) {
                line(&mut out, "payload:", payload);
            }
            match &post.plaintext {
                Some(plain) => {
                    line(&mut out, "plaintext:", plain);
                    let origin = if recipient == Some(local_id) {
                        "decrypt"
                    } else {
                        "cache"
                    };
                    line(&mut out, "plaintext source:", origin);
                }
                None => {
                    line(&mut out, "plaintext:", "(unavailable)");
                    line(&mut out, "plaintext source:", "-");
                }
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
    if let Some(signature) = signature {
        out.push_str("signature:\n");
        for line in String::from_utf8_lossy(signature).lines() {
            out.push_str("  ");
            out.push_str(line);
            out.push('\n');
        }
    }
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
            follow_label: None,
            signature_valid: None,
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
        let out = render(&p, "%Y/%m/%d", &VerifyStatus::Unsigned, "local", None);
        assert!(out.contains(&format!("{:<18}{}", "id:", "3")), "{out}");
        assert!(out.contains(&format!("{:<18}{}", "kind:", "post")), "{out}");
        assert!(
            out.contains(&format!("{:<18}{}", "source:", "main")),
            "{out}"
        );
        assert!(
            out.contains(&format!("{:<18}{}", "date:", "2026/08/05")),
            "{out}"
        );
        assert!(
            out.contains(&format!("{:<18}{}", "author:", "alice")),
            "{out}"
        );
        assert!(
            out.contains(&format!(
                "{:<18}{}",
                "account:",
                crate::ids::user_id("https://example.com/me.git")
            )),
            "{out}"
        );
        assert!(
            out.contains(&format!("{:<18}{}", "repo:", "https://example.com/me.git")),
            "{out}"
        );
        assert!(
            out.contains(&format!("{:<18}{}", "commit:", "h-c3")),
            "{out}"
        );
        let message_id = format!("{}:h-c3", crate::ids::user_id("https://example.com/me.git"));
        assert!(
            out.contains(&format!("{:<18}{}", "message id:", message_id)),
            "{out}"
        );
        assert!(out.contains(&format!("{:<18}{}", "signed:", "no")), "{out}");
        assert!(
            out.contains(&format!("{:<18}{}", "verified:", "-")),
            "{out}"
        );
        assert!(out.contains("  a normal post\n"), "{out}");
    }

    #[test]
    fn render_includes_follow_url() {
        let mut p = post(1, "follow https://example.com/bob.git");
        p.commit.author = "b50347c8".into();
        let out = render(&p, "%Y-%m-%d", &VerifyStatus::Unsigned, "local", None);
        assert!(
            out.contains(&format!("{:<18}{}", "kind:", "follow")),
            "{out}"
        );
        assert!(
            out.contains(&format!(
                "{:<18}{}",
                "followed:", "https://example.com/bob.git"
            )),
            "{out}"
        );
    }

    #[test]
    fn render_includes_message_details_for_sent_messages() {
        let id = crate::ids::user_id("https://example.com/bob.git");
        let local = crate::ids::user_id("https://example.com/me.git");
        let mut p = post(2, &format!("message {id} Q0lQSEVSRUQ="));
        p.plaintext = Some("hola bob".into());
        let out = render(&p, "%Y-%m-%d", &VerifyStatus::Unsigned, &local, None);
        assert!(
            out.contains(&format!("{:<18}{}", "kind:", "message")),
            "{out}"
        );
        assert!(out.contains(&format!("{:<18}{}", "to:", id)), "{out}");
        // The recipient is not the local user, so this is a sent message whose
        // plaintext comes from the cache. The payload is shown as-is.
        assert!(
            out.contains(&format!("{:<18}{}", "payload:", "Q0lQSEVSRUQ=")),
            "{out}"
        );
        assert!(
            out.contains(&format!("{:<18}{}", "plaintext:", "hola bob")),
            "{out}"
        );
        assert!(
            out.contains(&format!("{:<18}{}", "plaintext source:", "cache")),
            "{out}"
        );
        assert!(out.contains("  hola bob\n"), "{out}");
    }

    #[test]
    fn render_includes_message_details_for_received_messages() {
        let local = crate::ids::user_id("https://example.com/me.git");
        let mut p = post(2, &format!("message {local} Q0lQSEVSRUQ="));
        p.plaintext = Some("hola alice".into());
        let out = render(&p, "%Y-%m-%d", &VerifyStatus::Unsigned, &local, None);
        // The recipient is the local user: a received message, decrypted with
        // the private key.
        assert!(
            out.contains(&format!("{:<18}{}", "payload:", "Q0lQSEVSRUQ=")),
            "{out}"
        );
        assert!(
            out.contains(&format!("{:<18}{}", "plaintext:", "hola alice")),
            "{out}"
        );
        assert!(
            out.contains(&format!("{:<18}{}", "plaintext source:", "decrypt")),
            "{out}"
        );
    }

    #[test]
    fn render_reports_unavailable_plaintext() {
        let local = crate::ids::user_id("https://example.com/me.git");
        let p = post(2, &format!("message {local} Q0lQSEVSRUQ="));
        let out = render(&p, "%Y-%m-%d", &VerifyStatus::Unsigned, &local, None);
        assert!(
            out.contains(&format!("{:<18}{}", "plaintext:", "(unavailable)")),
            "{out}"
        );
        assert!(
            out.contains(&format!("{:<18}{}", "plaintext source:", "-")),
            "{out}"
        );
    }

    #[test]
    fn render_includes_parent_for_replies_and_reposts() {
        let parent = format!(
            "{}:abc123",
            crate::ids::user_id("https://example.com/me.git")
        );
        let reply = post(4, &format!("reply {parent} nice one"));
        let out = render(&reply, "%Y-%m-%d", &VerifyStatus::Unsigned, "local", None);
        assert!(
            out.contains(&format!("{:<18}{}", "kind:", "reply")),
            "{out}"
        );
        assert!(
            out.contains(&format!("{:<18}{}", "parent:", parent)),
            "{out}"
        );

        let repost = post(5, &format!("repost {parent} shared"));
        let out = render(&repost, "%Y-%m-%d", &VerifyStatus::Unsigned, "local", None);
        assert!(
            out.contains(&format!("{:<18}{}", "kind:", "repost")),
            "{out}"
        );
        assert!(
            out.contains(&format!("{:<18}{}", "parent:", parent)),
            "{out}"
        );
    }

    #[test]
    fn render_reports_signature_status() {
        let p = post(1, "hello");
        let valid = render(&p, "%Y-%m-%d", &VerifyStatus::Valid, "local", None);
        assert!(
            valid.contains(&format!("{:<18}{}", "signed:", "yes")),
            "{valid}"
        );
        assert!(
            valid.contains(&format!("{:<18}{}", "verified:", "yes")),
            "{valid}"
        );

        let unverified = render(
            &p,
            "%Y-%m-%d",
            &VerifyStatus::Unverified {
                reason: "no key".into(),
            },
            "local",
            None,
        );
        assert!(
            unverified.contains(&format!("{:<18}{}", "signed:", "yes")),
            "{unverified}"
        );
        assert!(
            unverified.contains(&format!("{:<18}{}", "verified:", "no")),
            "{unverified}"
        );
    }

    #[test]
    fn render_includes_signature_payload() {
        let p = post(1, "hello");
        let signature = b"ML-DSA+SHA3-256+BASE64::QUJDREVG\nline-two";
        let out = render(
            &p,
            "%Y-%m-%d",
            &VerifyStatus::Valid,
            "local",
            Some(signature.as_slice()),
        );
        assert!(out.contains("signature:\n"), "{out}");
        assert!(
            out.contains("  ML-DSA+SHA3-256+BASE64::QUJDREVG\n"),
            "{out}"
        );
        assert!(out.contains("  line-two\n"), "{out}");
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
