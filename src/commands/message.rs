//! The `message` command: send an encrypted direct message to a followed user.
//!
//! `tl message <user> <text>` encrypts `<text>` with the recipient's public key
//! — a `PQPKEY` or `PGPKEY` file in the root of their followed timeline — and
//! commits `message <recipient-id> <base64-ciphertext>` on a branch named with
//! the recipient's sha3 user id inside the local timeline. The branch and the
//! subject always use the sha3 user id, never the display alias.
//!
//! Files given with `--attach` are encrypted with the same recipient key and
//! stored as blobs in the message commit's tree (under `ATTACH/<name>`), so a
//! message can carry documents and images without ever committing plaintext.
//!
//! Encryption follows the recipient's key format: a `PQPKEY` selects the `pqp`
//! backend and a `PGPKEY` the `gpg` backend. When neither file is published the
//! command errors out — a message cannot be encrypted without a key. The
//! ciphertext is stored in the commit subject; the user's private key is never
//! stored in a timeline and is only used for *decrypting* received messages via
//! the tl-owned private keyring (see [`crate::cipher`]).

use std::path::PathBuf;

use anyhow::{bail, Context, Result};
use base64::Engine;

use crate::cipher::cipher_for;
use crate::config::{Config, Repo};
use crate::git::{Git, MESSAGE_PREFIX};
use crate::ids::{short_id, user_id};
use crate::keyring::SigFormat;
use crate::paths::Paths;

/// The canonical git empty-tree hash, used for the tree of a message commit.
///
/// Direct messages carry their payload in the commit subject, so the tree is
/// deliberately empty; this keeps `commit-tree` from touching the index or the
/// working tree of the timeline.
const EMPTY_TREE: &str = "4b825dc642cb6eb9a060e54bf8d69288fbee4904";

/// Send an encrypted direct message to a followed user.
///
/// # Arguments
///
/// * `git` — the git backend to operate on.
/// * `paths` — resolved filesystem layout.
/// * `config` — configuration holding the repositories and tool programs.
/// * `repo` — the name of the repository to send from.
/// * `user` — the recipient: an alias, a sha3 user id, or a pull URL.
/// * `text` — the plaintext message payload.
/// * `attachments` — files to attach; each one is encrypted with the
///   recipient's public key and stored in the message commit's tree (under
///   `ATTACH/<name>`), so no plaintext file is ever committed.
///
/// # Returns
///
/// `Ok(())` when the encrypted message was committed to the recipient's branch.
pub fn run(
    git: &dyn Git,
    paths: &Paths,
    config: &Config,
    repo: &str,
    user: &str,
    text: &str,
    attachments: &[PathBuf],
) -> Result<()> {
    let timeline = paths.timeline(repo);
    if !timeline.exists() {
        bail!(
            "no timeline found for repository `{repo}` at `{}`; run `tl create` first",
            timeline.display()
        );
    }
    let repo_cfg = config
        .repo(repo)
        .with_context(|| format!("repository `{repo}` not found in the config"))?;

    let recipient = resolve_recipient(repo_cfg, user)
        .with_context(|| format!("cannot send a message to `{user}`: not a followed user"))?;
    let display = repo_cfg.display_name(&recipient);

    let (format, key_file) = recipient_key(paths, repo, &recipient)
        .with_context(|| format!("`{display}` publishes no public key in their timeline"))?;
    let program = match format {
        SigFormat::Pgp => config.gpg_program(),
        SigFormat::Pqp => config.sign_program(),
    };

    let cipher = cipher_for(format, program, paths.private_keyring(format));
    let ciphertext = cipher.encrypt(text.as_bytes(), &key_file)?;
    let payload = base64::engine::general_purpose::STANDARD.encode(&ciphertext);
    let subject = format!("{MESSAGE_PREFIX}{recipient} {payload}");

    // Encrypt every attachment with the recipient's key and assemble the
    // message tree from the resulting blobs, so no plaintext file is ever
    // committed. Without attachments the tree stays empty.
    let tree = if attachments.is_empty() {
        EMPTY_TREE.to_string()
    } else {
        let mut blobs: Vec<crate::git::TreeEntry> = Vec::new();
        for src in attachments {
            let data = std::fs::read(src)
                .with_context(|| format!("cannot read attachment `{}`", src.display()))?;
            let encrypted = cipher.encrypt(&data, &key_file)?;
            let blob = git.hash_blob(&timeline, &encrypted)?;
            let name = src
                .file_name()
                .context("attachment has no file name")?
                .to_string_lossy()
                .into_owned();
            blobs.push(crate::git::TreeEntry {
                mode: "100644",
                kind: "blob",
                hash: blob,
                path: name,
            });
        }
        // The attachments live under ATTACH/, mirroring `tl post`.
        let attach_tree = git.mktree(&timeline, &blobs)?;
        let root = [crate::git::TreeEntry {
            mode: "040000",
            kind: "tree",
            hash: attach_tree,
            path: "ATTACH".into(),
        }];
        git.mktree(&timeline, &root)?
    };

    let branch = &recipient;
    let parent = git.rev_parse(&timeline, &format!("refs/heads/{branch}"))?;
    let hash = git.commit_tree(&timeline, &tree, parent.as_deref(), &subject)?;
    git.update_ref_branch(&timeline, branch, &hash)?;

    // The sender has no private key for the recipient's message, so the
    // plaintext is cached outside the repo (never committed) to let `tl list`
    // show it back. A cache failure only degrades display, never the send.
    let message_id = crate::git::message_id(&repo_cfg.pull_url, &hash);
    if let Err(err) = crate::cache::save_message(paths, &message_id, text) {
        eprintln!("warning: cannot cache the message plaintext: {err:#}");
    }

    eprintln!(
        "encrypted message sent to `{display}` on branch `{}`",
        short_id(branch)
    );
    Ok(())
}

/// Resolve a `message` recipient argument to its sha3 user id.
///
/// The argument may be a display alias (looked up in the repository's alias
/// map), a pull URL (hashed into its id), or the raw sha3 user id. In every
/// case the id must belong to a followed user.
///
/// # Arguments
///
/// * `repo_cfg` — the active repository's configuration.
/// * `user` — the recipient as given on the command line.
///
/// # Returns
///
/// `Some(id)` when the argument resolves to a followed user, `None` otherwise.
fn resolve_recipient(repo_cfg: &Repo, user: &str) -> Option<String> {
    for (id, alias) in &repo_cfg.aliases {
        if alias == user {
            return Some(id.clone());
        }
    }
    if user.contains('/') || user.contains(':') {
        let id = user_id(user);
        return repo_cfg.followed_url(&id).map(|_| id);
    }
    repo_cfg.followed_url(user).map(|_| user.to_string())
}

/// Pick the encryption backend for a recipient and locate their public key.
///
/// The recipient's key file is looked up in the root of their followed
/// timeline: a `PQPKEY` selects the post-quantum `pqp` backend (the default)
/// and a `PGPKEY` the `gpg` backend. When both are published the post-quantum
/// key wins.
///
/// # Arguments
///
/// * `paths` — resolved filesystem layout.
/// * `repo` — the name of the repository to send from.
/// * `recipient` — the recipient's sha3 user id.
///
/// # Returns
///
/// The key format and the public-key file, or `None` when the recipient
/// publishes no public key.
fn recipient_key(
    paths: &Paths,
    repo: &str,
    recipient: &str,
) -> Option<(SigFormat, std::path::PathBuf)> {
    let follow_dir = paths.follow(repo).join(recipient);
    let pqp_key = follow_dir.join(SigFormat::Pqp.key_file());
    if pqp_key.is_file() {
        return Some((SigFormat::Pqp, pqp_key));
    }
    let pgp_key = follow_dir.join(SigFormat::Pgp.key_file());
    if pgp_key.is_file() {
        return Some((SigFormat::Pgp, pgp_key));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::git::{Commit, MockGit};
    use std::path::{Path, PathBuf};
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

    /// Build a config whose `main` repo follows a user at `follow_url` and
    /// creates their submodule directory.
    fn setup(dir: &tempfile::TempDir, follow_url: &str) -> (Paths, Config, String) {
        let paths = paths_with_timeline(dir, "main");
        let id = user_id(follow_url);
        std::fs::create_dir_all(paths.follow("main").join(&id)).expect("mkdir");
        let mut config = Config::default();
        config
            .add_repo("main", "https://example.com/me.git", "u")
            .expect("add");
        config
            .repo_mut("main")
            .expect("repo")
            .add_following(&id, follow_url);
        (paths, config, id)
    }

    /// Write an executable fake `gpg`/`pqp` binary. `list-keys` reports a key
    /// `RECIPIENT123`, encryption writes `CIPHERED` to the `--output` file, and
    /// decrypt prints `PLAIN TEXT` when the private keyring holds a key.
    /// Invocations are recorded in `log`.
    fn fake_tool(dir: &Path, log: &Path) -> PathBuf {
        let path = dir.join("fake-tool");
        let script = format!(
            "#!/bin/sh\n\
             echo \"$@\" >> \"{log}\"\n\
             prev=\"\"\n\
             out=\"\"\n\
             for a in \"$@\"; do\n\
               if [ \"$prev\" = \"--output\" ]; then\n\
                 out=\"$a\"\n\
               fi\n\
               prev=\"$a\"\n\
             done\n\
             case \" $* \" in\n\
               *\" list-keys \"*)\n\
                 printf '%s' '[{{\"key_id\":\"RECIPIENT123\",\"user_id\":\"u\",\"created_at\":\"2026-08-05T10:00:00+00:00\",\"has_public\":true,\"has_secret\":false,\"type\":\"pub\",\"kem_algorithm\":\"ML-KEM-768\",\"sign_algorithm\":\"ML-DSA-65\",\"compress_algorithm\":\"zstd\",\"expiration_date\":\"2031-08-05\",\"expired\":false,\"fingerprint\":\"fp\"}}]'\n\
                 exit 0 ;;\n\
             esac\n\
             case \" $* \" in\n\
               *\" encrypt \"*|*\" --recipient-file \"*)\n\
                 printf '%s' 'CIPHERED' > \"$out\"\n\
                 exit 0 ;;\n\
             esac\n\
             printf '%s' 'PLAIN TEXT'\n\
             exit 0\n",
            log = log.display()
        );
        std::fs::write(&path, script).expect("write fake tool");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))
                .expect("chmod fake tool");
        }
        path
    }

    fn commit(hash: &str, msg: &str) -> Commit {
        Commit {
            hash: hash.into(),
            author: "a".into(),
            date: "2026-01-01T10:00:00+00:00".into(),
            message: msg.into(),
            signed: false,
        }
    }

    #[test]
    fn sends_encrypted_message_on_recipient_branch() {
        let dir = tempdir().expect("tempdir");
        let (paths, mut config, id) = setup(&dir, "https://example.com/bob.git");
        let tool = fake_tool(dir.path(), &dir.path().join("calls.log"));
        config.sign.program = Some(tool.to_string_lossy().into_owned());
        std::fs::write(paths.follow("main").join(&id).join("PQPKEY"), b"pubkey")
            .expect("write PQPKEY");

        let git = MockGit::new();
        run(&git, &paths, &config, "main", &id, "secret hello", &[]).expect("run");

        let payload = base64::engine::general_purpose::STANDARD.encode(b"CIPHERED");
        let subject = format!("{MESSAGE_PREFIX}{id} {payload}");
        let calls = git.calls();
        let timeline = paths.timeline("main");
        assert!(
            calls.contains(&format!(
                "commit_tree:{}:{EMPTY_TREE}:-:{subject}",
                timeline.display()
            )),
            "calls:\n{calls:?}"
        );
        assert!(
            calls.contains(&format!(
                "update_ref_branch:{}:{id}:unsigned123",
                timeline.display()
            )),
            "calls:\n{calls:?}"
        );
    }

    #[test]
    fn uses_gpg_when_only_pgpkey_is_published() {
        let dir = tempdir().expect("tempdir");
        let (paths, mut config, id) = setup(&dir, "https://example.com/carol.git");
        let tool = fake_tool(dir.path(), &dir.path().join("calls.log"));
        config.sign.gpg_program = Some(tool.to_string_lossy().into_owned());
        std::fs::write(paths.follow("main").join(&id).join("PGPKEY"), b"pubkey")
            .expect("write PGPKEY");

        let git = MockGit::new();
        run(&git, &paths, &config, "main", &id, "hi", &[]).expect("run");

        let calls = git.calls();
        let subject = format!(
            "{MESSAGE_PREFIX}{id} {}",
            base64::engine::general_purpose::STANDARD.encode(b"CIPHERED")
        );
        assert!(
            calls.iter().any(|c| c.contains(&subject)),
            "calls:\n{calls:?}"
        );
    }

    #[test]
    fn prefers_pqpkey_over_pgpkey() {
        let dir = tempdir().expect("tempdir");
        let (paths, mut config, id) = setup(&dir, "https://example.com/dave.git");
        let tool = fake_tool(dir.path(), &dir.path().join("calls.log"));
        config.sign.program = Some(tool.to_string_lossy().into_owned());
        config.sign.gpg_program = Some(tool.to_string_lossy().into_owned());
        std::fs::write(paths.follow("main").join(&id).join("PQPKEY"), b"pq").expect("write PQPKEY");
        std::fs::write(paths.follow("main").join(&id).join("PGPKEY"), b"pg").expect("write PGPKEY");

        let git = MockGit::new();
        run(&git, &paths, &config, "main", &id, "hi", &[]).expect("run");
        let calls = git.calls();
        assert!(
            calls.iter().any(|c| c.contains(MESSAGE_PREFIX)),
            "calls:\n{calls:?}"
        );
    }

    #[test]
    fn rejects_users_that_are_not_followed() {
        let dir = tempdir().expect("tempdir");
        let paths = paths_with_timeline(&dir, "main");
        let git = MockGit::new();
        let mut config = Config::default();
        config
            .add_repo("main", "https://example.com/me.git", "u")
            .expect("add");
        let err = run(&git, &paths, &config, "main", "stranger", "hi", &[]).unwrap_err();
        assert!(
            err.to_string().contains("not a followed user"),
            "err:\n{err}"
        );
    }

    #[test]
    fn rejects_recipients_without_a_public_key() {
        let dir = tempdir().expect("tempdir");
        let (paths, config, id) = setup(&dir, "https://example.com/eve.git");
        let git = MockGit::new();
        let err = run(&git, &paths, &config, "main", &id, "hi", &[]).unwrap_err();
        assert!(err.to_string().contains("no public key"), "err:\n{err}");
    }

    #[test]
    fn requires_timeline() {
        let dir = tempdir().expect("tempdir");
        let paths = Paths::resolve(
            Some(&dir.path().join("data")),
            Some(&dir.path().join("cfg").join("tl.toml")),
        )
        .expect("paths");
        let git = MockGit::new();
        let mut config = Config::default();
        config
            .add_repo("main", "https://example.com/me.git", "u")
            .expect("add");
        let err = run(&git, &paths, &config, "main", "x", "hi", &[]).unwrap_err();
        assert!(err.to_string().contains("run `tl create`"));
    }

    #[test]
    fn recipient_key_prefers_pqp() {
        let dir = tempdir().expect("tempdir");
        let (paths, _config, id) = setup(&dir, "https://example.com/frank.git");
        // No key published.
        assert!(recipient_key(&paths, "main", &id).is_none());

        std::fs::write(paths.follow("main").join(&id).join("PQPKEY"), b"k").expect("write");
        let (format, _) = recipient_key(&paths, "main", &id).expect("key");
        assert_eq!(format, SigFormat::Pqp);

        std::fs::write(paths.follow("main").join(&id).join("PGPKEY"), b"k").expect("write");
        let (format, _) = recipient_key(&paths, "main", &id).expect("key");
        assert_eq!(format, SigFormat::Pqp);
    }

    #[test]
    fn resolve_recipient_accepts_alias() {
        let url = "https://example.com/bob.git";
        let id = user_id(url);
        let mut repo_cfg = Repo::default();
        repo_cfg.add_following(&id, url);
        repo_cfg.set_alias(&id, "bob");
        // The alias, the raw id and the pull URL all resolve to the id.
        assert_eq!(resolve_recipient(&repo_cfg, "bob"), Some(id.clone()));
        assert_eq!(resolve_recipient(&repo_cfg, &id), Some(id.clone()));
        assert_eq!(resolve_recipient(&repo_cfg, url), Some(id.clone()));
        assert_eq!(resolve_recipient(&repo_cfg, "stranger"), None);
    }

    #[test]
    fn sends_to_recipient_by_alias() {
        let dir = tempdir().expect("tempdir");
        let (paths, mut config, id) = setup(&dir, "https://example.com/bob.git");
        config.repo_mut("main").expect("repo").set_alias(&id, "bob");
        let tool = fake_tool(dir.path(), &dir.path().join("calls.log"));
        config.sign.program = Some(tool.to_string_lossy().into_owned());
        std::fs::write(paths.follow("main").join(&id).join("PQPKEY"), b"pubkey")
            .expect("write PQPKEY");

        let git = MockGit::new();
        run(&git, &paths, &config, "main", "bob", "hi bob", &[]).expect("run");

        let payload = base64::engine::general_purpose::STANDARD.encode(b"CIPHERED");
        let subject = format!("{MESSAGE_PREFIX}{id} {payload}");
        let calls = git.calls();
        let timeline = paths.timeline("main");
        // The message is committed to the recipient's id branch with the id in
        // the subject — never the alias.
        assert!(
            calls.contains(&format!(
                "update_ref_branch:{}:{id}:unsigned123",
                timeline.display()
            )),
            "calls:\n{calls:?}"
        );
        assert!(
            calls.iter().any(|c| c.contains(&subject)),
            "calls:\n{calls:?}"
        );
    }

    #[test]
    fn sends_message_with_encrypted_attachment() {
        let dir = tempdir().expect("tempdir");
        let (paths, mut config, id) = setup(&dir, "https://example.com/bob.git");
        let tool = fake_tool(dir.path(), &dir.path().join("calls.log"));
        config.sign.program = Some(tool.to_string_lossy().into_owned());
        std::fs::write(paths.follow("main").join(&id).join("PQPKEY"), b"pubkey")
            .expect("write PQPKEY");

        let attachment = dir.path().join("notes.txt");
        std::fs::write(&attachment, b"secret file").expect("write attachment");

        let git = MockGit::new();
        run(
            &git,
            &paths,
            &config,
            "main",
            &id,
            "secret hello",
            &[attachment],
        )
        .expect("run");

        let calls = git.calls();
        let timeline = paths.timeline("main");
        let payload = base64::engine::general_purpose::STANDARD.encode(b"CIPHERED");
        let subject = format!("{MESSAGE_PREFIX}{id} {payload}");

        // The attachment is encrypted (CIPHERED) and added to a tree built via
        // mktree under ATTACH/; the commit uses that tree, never the empty one.
        assert!(
            calls.contains(&format!("hash_blob:{}:CIPHERED", timeline.display())),
            "calls:\n{calls:?}"
        );
        assert!(
            calls.contains(&format!("mktree:{}:notes.txt", timeline.display())),
            "calls:\n{calls:?}"
        );
        assert!(
            calls.contains(&format!("mktree:{}:ATTACH", timeline.display())),
            "calls:\n{calls:?}"
        );
        assert!(
            calls.contains(&format!(
                "commit_tree:{}:treeabc:-:{subject}",
                timeline.display()
            )),
            "calls:\n{calls:?}"
        );
        assert!(
            calls.contains(&format!(
                "update_ref_branch:{}:{id}:unsigned123",
                timeline.display()
            )),
            "calls:\n{calls:?}"
        );
    }

    #[test]
    fn message_helpers_parse_subject() {
        let id = user_id("https://example.com/bob.git");
        let subject = format!("{MESSAGE_PREFIX}{id} Q0lQSEVSRUQ=");
        assert_eq!(
            crate::git::message_recipient_id(&subject),
            Some(id.as_str())
        );
        assert_eq!(crate::git::message_text(&subject), Some("Q0lQSEVSRUQ="));
        assert_eq!(crate::git::message_text("hello world"), None);
        assert_eq!(
            crate::git::PostKind::from_message(&subject),
            crate::git::PostKind::Message
        );
        assert_eq!(commit("h", &subject).kind(), crate::git::PostKind::Message);
    }
}
