//! The `verify` command: check the signature of a post.
//!
//! Resolves a post by its sequential id (shown by `tl list`), reads its commit
//! object, extracts the `gpgsig` signature and the exact payload it covers, and
//! verifies them with the external `pqp` (or `gpg`) tool.
//!
//! A repost (`repost <id> <text>`) encapsulates the original commit object
//! verbatim under `REPOST/<hash>/original` in the timeline, so verifying a
//! repost checks the signature of the encapsulated original message rather than
//! the (possibly unsigned) repost commit itself.
//!
//! When the author's public key is not available via the configured signer,
//! `tl` looks for a `PQPKEY` (or `PGPKEY`) file at the root of the author's
//! timeline (the followed submodule), imports it into a tl-owned keyring (see
//! [`crate::keyring`]) and re-verifies against it.

use anyhow::{bail, Context, Result};

use crate::commands::list;
use crate::commands::repost::{ORIGINAL_FILE, REPOST_DIR};
use crate::config::Config;
use crate::git::{self, Git, PostKind};
use crate::ids::user_id;
use crate::keyring::{Keyring, SigFormat};
use crate::paths::Paths;
use crate::sign::{GpgSigner, PqpSigner, Signer};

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
    match check_signature(git, paths, config, repo, id)? {
        VerifyStatus::Valid => {
            eprintln!("verified: post `{id}` has a valid signature");
            Ok(())
        }
        VerifyStatus::Unsigned => bail!("post `{id}` is not signed"),
        VerifyStatus::Unverified { reason } => bail!("cannot verify post `{id}`: {reason}"),
    }
}

/// The outcome of checking a post's signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifyStatus {
    /// The message carries no signature.
    Unsigned,
    /// The signature is present and valid.
    Valid,
    /// The signature could not be verified (key unavailable or invalid).
    Unverified {
        /// Why verification could not establish validity.
        reason: String,
    },
}

/// Check the signature of a post without printing a verdict.
///
/// Resolves the post by its sequential id, extracts its `gpgsig` (for a repost
/// the encapsulated original commit), and tries the keys the user holds
/// locally before importing the author's published key. This is the reusable
/// core of both `tl verify` and `tl show`.
///
/// # Arguments
///
/// * `git` — the git backend to operate on.
/// * `paths` — resolved filesystem layout.
/// * `config` — configuration holding the repositories and signer settings.
/// * `repo` — the name of the repository.
/// * `id` — the sequential id of the post to check.
///
/// # Returns
///
/// The verification status, or an error when the post cannot be resolved or
/// its content cannot be read.
pub fn check_signature(
    git: &dyn Git,
    paths: &Paths,
    config: &Config,
    repo: &str,
    id: usize,
) -> Result<VerifyStatus> {
    let timeline = paths.timeline(repo);
    if !timeline.exists() {
        bail!(
            "no timeline found for repository `{repo}` at `{}`; run `tl create` first",
            timeline.display()
        );
    }

    let post = list::find_by_id(git, paths, config, repo, id)?
        .with_context(|| format!("no post with id `{id}` in the timeline"))?;
    verify_post(git, paths, config, repo, &post)
}

/// Check the signature of a post without printing a verdict.
///
/// Extracts the post's `gpgsig` (for a repost the encapsulated original
/// commit) and tries the keys the user holds locally before importing the
/// author's published key. This is the reusable core of `tl verify`, `tl show`
/// and the `tl list` validity indicator.
///
/// # Arguments
///
/// * `git` — the git backend to operate on.
/// * `paths` — resolved filesystem layout.
/// * `config` — configuration holding the repositories and signer settings.
/// * `repo` — the name of the repository.
/// * `post` — the resolved post to check.
///
/// # Returns
///
/// The verification status, or an error when the post's content cannot be
/// read.
pub fn verify_post(
    git: &dyn Git,
    paths: &Paths,
    config: &Config,
    repo: &str,
    post: &list::Post,
) -> Result<VerifyStatus> {
    let (content, author_dir, label) = post_content(git, paths, config, repo, post)?;

    let (payload, signature) = match git::extract_commit_signature(&content) {
        Some(pair) => pair,
        None => return Ok(VerifyStatus::Unsigned),
    };

    // First try the keys the user holds locally. The PQP signer covers keys in
    // the user's default keyring; for OpenPGP signatures the tl-owned private
    // keyring (holding the user's own secret key) is tried too. Either path
    // verifies our own posts without needing the public key published.
    let format = SigFormat::detect(&signature);
    match format {
        SigFormat::Pqp => {
            let keyring = paths.private_keyring(SigFormat::Pqp);
            if keyring.exists() {
                let signer = PqpSigner::new(
                    config.sign_program(),
                    config.sign_key().unwrap_or(""),
                    keyring,
                );
                if signer.verify(&signature, &payload).is_ok() {
                    return Ok(VerifyStatus::Valid);
                }
            }
        }
        SigFormat::Pgp => {
            let homedir = paths.private_keyring(SigFormat::Pgp);
            if homedir.exists() {
                let signer = GpgSigner::new(config.gpg_program(), "", homedir);
                if signer.verify(&signature, &payload).is_ok() {
                    return Ok(VerifyStatus::Valid);
                }
            }
        }
    }

    // Otherwise we do not hold the author's key: look it up in the author's
    // followed timeline and verify against a tl-owned keyring.
    let key_file = author_dir.join(format.key_file());
    if !key_file.is_file() {
        return Ok(VerifyStatus::Unverified {
            reason: format!(
                "the author's public key is not available; publish a `{}` file in the root of `{label}`",
                format.key_file()
            ),
        });
    }

    let program = match format {
        SigFormat::Pgp => config.gpg_program(),
        SigFormat::Pqp => config.sign_program(),
    };
    let keyring = Keyring::new(paths);
    match keyring
        .import(program, format, &key_file)
        .and_then(|_| keyring.verify(program, format, &signature, &payload))
    {
        Ok(()) => Ok(VerifyStatus::Valid),
        Err(err) => Ok(VerifyStatus::Unverified {
            reason: format!("signature is invalid: {err:#}"),
        }),
    }
}

/// Extract the raw `gpgsig` signature of a post, if any.
///
/// For a repost the signature is read from the encapsulated original commit;
/// for every other post from the post's own commit object.
///
/// # Arguments
///
/// * `git` — the git backend to operate on.
/// * `paths` — resolved filesystem layout.
/// * `config` — configuration holding the repositories.
/// * `repo` — the name of the repository.
/// * `post` — the resolved post.
///
/// # Returns
///
/// The signature bytes, or `None` when the message carries no signature.
pub fn post_signature(
    git: &dyn Git,
    paths: &Paths,
    config: &Config,
    repo: &str,
    post: &list::Post,
) -> Result<Option<Vec<u8>>> {
    let (content, _, _) = post_content(git, paths, config, repo, post)?;
    Ok(git::extract_commit_signature(&content).map(|(_, signature)| signature))
}

/// The raw content, author directory and label of the message being verified.
///
/// A repost (`repost <id> <text>`) encapsulates the original commit object
/// verbatim under `REPOST/<hash>/original`, so the message being verified is
/// that encapsulated original rather than the (possibly unsigned) repost
/// commit itself. Anything else is verified as its own commit object.
///
/// # Arguments
///
/// * `git` — the git backend to operate on.
/// * `paths` — resolved filesystem layout.
/// * `config` — configuration holding the repositories.
/// * `repo` — the name of the repository.
/// * `post` — the post being verified.
///
/// # Returns
///
/// The raw commit content, the directory holding the author's public key, and
/// a human label for the author.
fn post_content(
    git: &dyn Git,
    paths: &Paths,
    config: &Config,
    repo: &str,
    post: &list::Post,
) -> Result<(Vec<u8>, std::path::PathBuf, String)> {
    let timeline = paths.timeline(repo);
    if post.commit.kind() == PostKind::Repost {
        let original_id = git::repost_parent_id(&post.commit.message)
            .context("repost subject has no parent id")?;
        let (owner_id, commit_hash) = original_id
            .split_once(':')
            .context("malformed repost parent id")?;
        let enc = format!("{REPOST_DIR}/{commit_hash}/{ORIGINAL_FILE}");
        let content = git
            .cat_file(&timeline, &enc)
            .with_context(|| format!("cannot read encapsulated original of post `{}`", post.id))?;
        let author_dir = if owner_id == user_id(&pull_url(config, repo)) {
            timeline.clone()
        } else {
            paths.follow(repo).join(owner_id)
        };
        Ok((content, author_dir, original_id.to_string()))
    } else {
        // The commit object lives in the repository the post was posted to:
        // the local timeline for our own posts, or the followed submodule
        // otherwise.
        let repo_dir = if post.repo_url == pull_url(config, repo) {
            timeline.clone()
        } else {
            paths.follow(repo).join(user_id(&post.repo_url))
        };
        Ok((
            git.cat_commit(&repo_dir, &post.commit.hash)?,
            repo_dir,
            post.repo_url.clone(),
        ))
    }
}

/// The active repository's pull URL, or an empty string when missing.
fn pull_url(config: &Config, repo: &str) -> String {
    config
        .repo(repo)
        .map(|r| r.pull_url.clone())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::git::Commit;
    use crate::git::MockGit;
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
    fn verify_checks_encapsulated_original_of_repost() {
        let dir = tempdir().expect("tempdir");
        let log = dir.path().join("calls.log");
        let program = fake_tool(dir.path(), &log);
        let (paths, mut config) = setup_followed(&dir, "https://example.com/me.git");

        // The timeline publishes our own post-quantum public key.
        std::fs::write(paths.timeline("main").join("PQPKEY"), b"pubkey").expect("write PQPKEY");

        config.sign.program = Some(program.to_string_lossy().into_owned());
        let owner_id = crate::ids::user_id("p");
        let subject = format!("repost {owner_id}:abc original text");
        let mut git =
            MockGit::with_cat_file(signed_content("abc", "ML-DSA+SHA3-256+BASE64::QUJDREVG"));
        git.set_commits(vec![commit("repost1", &subject)]);

        // The repost commit itself is unsigned, so verification must read the
        // encapsulated original and verify its signature instead.
        run(&git, &paths, &config, "main", 1).expect("verify");
        let calls = std::fs::read_to_string(&log).expect("read log");
        assert!(calls.contains("import"), "calls:\n{calls}");
        assert!(calls.contains("--keyring-path"), "calls:\n{calls}");
        assert!(calls.contains("verify"), "calls:\n{calls}");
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

    /// A git backend that only reports a single commit inside a followed
    /// submodule (never the local timeline), used to drive the author-key
    /// import path of [`run`].
    struct FollowOnlyGit {
        follow_dir: PathBuf,
        follow_commit: Commit,
        signed_content: Vec<u8>,
    }

    impl Git for FollowOnlyGit {
        fn init(&self, _d: &Path) -> Result<(), crate::git::GitError> {
            Ok(())
        }
        fn set_remote(&self, _d: &Path, _p: &str, _u: &str) -> Result<(), crate::git::GitError> {
            Ok(())
        }
        fn set_identity(&self, _d: &Path, _n: &str, _e: &str) -> Result<(), crate::git::GitError> {
            Ok(())
        }
        fn add_submodule(
            &self,
            _d: &Path,
            _u: &str,
            _p: &Path,
        ) -> Result<(), crate::git::GitError> {
            Ok(())
        }
        fn add(&self, _d: &Path, _p: &Path) -> Result<(), crate::git::GitError> {
            Ok(())
        }
        fn commit(&self, _d: &Path, _m: &str) -> Result<(), crate::git::GitError> {
            Ok(())
        }
        fn write_tree(&self, _d: &Path) -> Result<String, crate::git::GitError> {
            Ok("tree".into())
        }
        fn commit_tree(
            &self,
            _d: &Path,
            _t: &str,
            _pa: Option<&str>,
            _m: &str,
        ) -> Result<String, crate::git::GitError> {
            Ok("unsigned".into())
        }
        fn cat_commit(&self, _d: &Path, _h: &str) -> Result<Vec<u8>, crate::git::GitError> {
            Ok(self.signed_content.clone())
        }
        fn cat_file(&self, _d: &Path, _s: &str) -> Result<Vec<u8>, crate::git::GitError> {
            Ok(self.signed_content.clone())
        }
        fn write_commit(&self, _d: &Path, _c: &[u8]) -> Result<String, crate::git::GitError> {
            Ok("signed".into())
        }
        fn hash_blob(&self, _d: &Path, _c: &[u8]) -> Result<String, crate::git::GitError> {
            Ok("blob".into())
        }
        fn mktree(
            &self,
            _d: &Path,
            _e: &[crate::git::TreeEntry],
        ) -> Result<String, crate::git::GitError> {
            Ok("tree".into())
        }
        fn update_ref(&self, _d: &Path, _h: &str) -> Result<(), crate::git::GitError> {
            Ok(())
        }
        fn rev_parse_head(&self, _d: &Path) -> Result<Option<String>, crate::git::GitError> {
            Ok(None)
        }
        fn rev_parse(&self, _d: &Path, _r: &str) -> Result<Option<String>, crate::git::GitError> {
            Ok(None)
        }
        fn update_ref_branch(
            &self,
            _d: &Path,
            _b: &str,
            _h: &str,
        ) -> Result<(), crate::git::GitError> {
            Ok(())
        }
        fn reset_hard(&self, _d: &Path) -> Result<(), crate::git::GitError> {
            Ok(())
        }
        fn log(&self, dir: &Path) -> Result<Vec<Commit>, crate::git::GitError> {
            if dir == self.follow_dir {
                Ok(vec![self.follow_commit.clone()])
            } else {
                Ok(vec![])
            }
        }
        fn log_branch(&self, _d: &Path, _b: &str) -> Result<Vec<Commit>, crate::git::GitError> {
            Ok(vec![])
        }
        fn pull(&self, _d: &Path, _u: &str) -> Result<(), crate::git::GitError> {
            Ok(())
        }
        fn submodule_update(&self, _d: &Path) -> Result<(), crate::git::GitError> {
            Ok(())
        }
        fn fetch_branch(&self, _d: &Path, _u: &str, _b: &str) -> Result<(), crate::git::GitError> {
            Ok(())
        }
        fn push_branch(&self, _d: &Path, _u: &str, _b: &str) -> Result<(), crate::git::GitError> {
            Ok(())
        }
        fn remote_has_head(&self, _u: &str) -> Result<bool, crate::git::GitError> {
            Ok(true)
        }
        fn clone_repo(&self, _u: &str, _d: &Path) -> Result<(), crate::git::GitError> {
            Ok(())
        }
        fn last_commit_date(&self, _d: &Path) -> Result<Option<String>, crate::git::GitError> {
            Ok(None)
        }
    }

    /// Write an executable fake `pqp`/`gpg` binary that records its arguments
    /// to `log`. Imports and keyring-backed verifications succeed; a plain
    /// `verify` (no tl keyring) fails, simulating a missing author key.
    fn fake_tool(dir: &Path, log: &Path) -> PathBuf {
        let bin = dir.join("fake-tool");
        std::fs::write(
            &bin,
            format!(
                "#!/bin/sh\n\
                 echo \"$@\" >> \"{log}\"\n\
                 case \" $* \" in\n\
                   *\" import \"*|*\" --import \"*) exit 0 ;;\n\
                   *\" --homedir \"*|*\" --keyring-path \"*) exit 0 ;;\n\
                 esac\n\
                 exit 1\n",
                log = log.display()
            ),
        )
        .expect("write fake tool");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755))
                .expect("chmod fake tool");
        }
        bin
    }

    /// A signed commit payload: `tree <hash>` header, a `gpgsig` header with
    /// the given signature, and a `hello` message body.
    fn signed_content(hash: &str, sig: &str) -> Vec<u8> {
        let payload = format!("tree {hash}\n\nhello");
        let blank = payload.find("\n\n").expect("blank");
        let head = &payload[..blank + 1];
        let body = &payload[blank + 1..];
        format!("{head}gpgsig {sig}\n{body}").into_bytes()
    }

    fn setup_followed(dir: &tempfile::TempDir, follow_url: &str) -> (Paths, Config) {
        let paths = Paths::resolve(
            Some(&dir.path().join("data")),
            Some(&dir.path().join("cfg").join("tl.toml")),
        )
        .expect("paths");
        std::fs::create_dir_all(paths.timeline("main")).expect("mkdir");
        let id = crate::ids::user_id(follow_url);
        std::fs::create_dir_all(paths.follow("main").join(&id)).expect("mkdir");
        let mut config = Config::default();
        config.add_repo("main", "p", "u").expect("add");
        config
            .repo_mut("main")
            .expect("repo")
            .add_following(&id, follow_url);
        (paths, config)
    }

    #[test]
    fn verify_imports_author_key_and_verifies() {
        let dir = tempdir().expect("tempdir");
        let log = dir.path().join("calls.log");
        let program = fake_tool(dir.path(), &log);
        let follow_url = "https://example.com/bob.git";
        let (paths, mut config) = setup_followed(&dir, follow_url);

        // The followed submodule publishes its post-quantum public key.
        let id = crate::ids::user_id(follow_url);
        std::fs::write(paths.follow("main").join(&id).join("PQPKEY"), b"pubkey")
            .expect("write PQPKEY");

        config.sign.program = Some(program.to_string_lossy().into_owned());
        let git = FollowOnlyGit {
            follow_dir: paths.follow("main").join(&id),
            follow_commit: commit("abc", "signed from bob"),
            signed_content: signed_content("abc", "ML-DSA+SHA3-256+BASE64::QUJDREVG"),
        };

        // The configured signer lacks the author's key, so `tl` imports the
        // PQPKEY and verifies against the tl-owned keyring.
        run(&git, &paths, &config, "main", 1).expect("verify");
        let calls = std::fs::read_to_string(&log).expect("read log");
        assert!(calls.contains("import"), "calls:\n{calls}");
        assert!(calls.contains("--keyring-path"), "calls:\n{calls}");
        assert!(calls.contains("verify"), "calls:\n{calls}");
        assert!(paths.keyring().join("pqp").is_dir(), "tl keyring created");
    }

    #[test]
    fn verify_imports_pgp_key_and_verifies() {
        let dir = tempdir().expect("tempdir");
        let log = dir.path().join("calls.log");
        let program = fake_tool(dir.path(), &log);
        let follow_url = "https://example.com/carol.git";
        let (paths, mut config) = setup_followed(&dir, follow_url);

        let id = crate::ids::user_id(follow_url);
        std::fs::write(paths.follow("main").join(&id).join("PGPKEY"), b"pubkey")
            .expect("write PGPKEY");

        config.sign.program = Some(program.to_string_lossy().into_owned());
        config.sign.gpg_program = Some(program.to_string_lossy().into_owned());
        let git = FollowOnlyGit {
            follow_dir: paths.follow("main").join(&id),
            follow_commit: commit("def", "signed from carol"),
            signed_content: signed_content("def", "-----BEGIN PGP SIGNATURE-----\nAAAA"),
        };

        run(&git, &paths, &config, "main", 1).expect("verify");
        let calls = std::fs::read_to_string(&log).expect("read log");
        assert!(calls.contains("--homedir"), "calls:\n{calls}");
        assert!(calls.contains("--import"), "calls:\n{calls}");
        assert!(calls.contains("--verify"), "calls:\n{calls}");
        assert!(
            paths.keyring().join("gpg").is_dir(),
            "tl gpg keyring created"
        );
    }

    #[test]
    fn verify_fails_without_author_key_file() {
        let dir = tempdir().expect("tempdir");
        let log = dir.path().join("calls.log");
        let program = fake_tool(dir.path(), &log);
        let follow_url = "https://example.com/dave.git";
        let (paths, mut config) = setup_followed(&dir, follow_url);

        config.sign.program = Some(program.to_string_lossy().into_owned());
        let id = crate::ids::user_id(follow_url);
        let git = FollowOnlyGit {
            follow_dir: paths.follow("main").join(&id),
            follow_commit: commit("abc", "signed from dave"),
            signed_content: signed_content("abc", "ML-DSA+SHA3-256+BASE64::QUJDREVG"),
        };

        // No PQPKEY/PGPKEY file is published by the author.
        let err = run(&git, &paths, &config, "main", 1).unwrap_err();
        assert!(err.to_string().contains("not available"), "err:\n{err}");
    }
}
