//! Thin, mockable wrapper around the `git` command-line tool.
//!
//! All git interactions performed by `tl` go through the [`Git`] trait so that
//! commands can be unit-tested against an in-memory [`MockGit`] and integration
//! tests can exercise the real `git` binary against local repositories without
//! ever touching the network.
//!
//! # Commands used
//!
//! * `git init` — create a fresh timeline repository.
//! * `git remote add` / `git remote set-url --push` — configure pull/push URLs.
//! * `git submodule add` — register a followed user under `FOLLOW/<id>`; on
//!   failure any partially-cloned directory and `.gitmodules` changes are
//!   removed so the timeline stays clean.
//! * `git add` — stage an attached file before posting.
//! * `git commit` — record a follow or post in a timeline.
//! * `git log` — enumerate posts (commits).
//! * `git pull --rebase` — sync the timeline from a remote.
//! * `git submodule update --init --remote` — fetch new posts from followed
//!   users.
//! * `git ls-remote` — detect remotes with no commits yet.
//! * `git clone --depth 1` — shallow-clone a candidate repository so `discover`
//!   can read its `.gitmodules` and last update.
//! * `git log -1 --format=%aI HEAD` — report the last update of a discovered
//!   repository.
//! * `git write-tree` / `git commit-tree` / `git cat-file commit` /
//!   `git hash-object -t commit` / `git update-ref` — build a signed commit
//!   object by hand so a post's signature is embedded as a `gpgsig` header.

use std::collections::HashMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::{Arc, Mutex};

use anyhow::Result;
use thiserror::Error;

/// The prefix marking a commit subject as a reply.
pub const REPLY_PREFIX: &str = "reply ";

/// The prefix marking a commit subject as a follow.
pub const FOLLOW_PREFIX: &str = "follow ";

/// The prefix marking a commit subject as a repost.
pub const REPOST_PREFIX: &str = "repost ";

/// The prefix marking a commit subject as a direct message.
pub const MESSAGE_PREFIX: &str = "message ";

/// The prefix marking a commit subject as a published public key.
pub const KEY_PREFIX: &str = "key ";

/// The separator between the repo id and the commit id inside a message id.
pub const MSG_ID_SEP: char = ':';

/// The kind of a message, inferred from the commit that carries it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PostKind {
    /// A regular post written by the user.
    Post,
    /// A follow of another user's timeline (commit subject starts with `follow`).
    Follow,
    /// A reply to another post (commit subject starts with `reply <id>`).
    Reply,
    /// A repost of another message (commit subject starts with `repost <id>`).
    Repost,
    /// A direct message to a followed user (commit subject starts with
    /// `message <recipient-id>` and lives on a per-recipient branch).
    Message,
    /// A published public key (commit subject starts with `key <key-id>`).
    Key,
}

impl PostKind {
    /// Infer the message kind from its commit subject.
    ///
    /// Follows are committed with a subject of the form `follow <url>`, replies
    /// with `reply <id> <text>`, reposts with `repost <id> <text>`, direct
    /// messages with `message <recipient-id> <ciphertext>` and published keys
    /// with `key <key-id>`, so any subject starting with those prefixes gets
    /// the matching kind; everything else is a post.
    ///
    /// # Arguments
    ///
    /// * `message` — the commit subject.
    ///
    /// # Returns
    ///
    /// The inferred [`PostKind`].
    pub fn from_message(message: &str) -> Self {
        if message.starts_with(FOLLOW_PREFIX) {
            PostKind::Follow
        } else if message.starts_with(REPLY_PREFIX) {
            PostKind::Reply
        } else if message.starts_with(REPOST_PREFIX) {
            PostKind::Repost
        } else if message.starts_with(MESSAGE_PREFIX) {
            PostKind::Message
        } else if message.starts_with(KEY_PREFIX) {
            PostKind::Key
        } else {
            PostKind::Post
        }
    }
}

impl fmt::Display for PostKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PostKind::Post => write!(f, "post"),
            PostKind::Follow => write!(f, "follow"),
            PostKind::Reply => write!(f, "reply"),
            PostKind::Repost => write!(f, "repost"),
            PostKind::Message => write!(f, "message"),
            PostKind::Key => write!(f, "key"),
        }
    }
}

/// Build the unique message id of a commit in a repository.
///
/// The id is the SHA3 of the repository's pull URL, a separator, and the full
/// commit hash: `sha3(url):<commit>`. It uniquely identifies a message across
/// every timeline.
///
/// # Arguments
///
/// * `repo_url` — the repository's pull URL.
/// * `commit` — the full commit hash.
///
/// # Returns
///
/// The unique message id.
pub fn message_id(repo_url: &str, commit: &str) -> String {
    format!("{}{}{}", crate::ids::user_id(repo_url), MSG_ID_SEP, commit)
}

/// Extract the id of the message a reply answers, from a reply subject.
///
/// A reply subject has the form `reply <id> <text>`; the id is the first
/// whitespace-separated token after the `reply ` prefix.
///
/// # Arguments
///
/// * `subject` — the commit subject.
///
/// # Returns
///
/// The parent message id, or `None` when the subject is not a reply.
pub fn reply_parent_id(subject: &str) -> Option<&str> {
    let rest = subject.strip_prefix(REPLY_PREFIX)?;
    rest.split_whitespace().next()
}

/// Extract the visible text of a reply, without the `reply <id>` link prefix.
///
/// A reply subject has the form `reply <id> <text>`. The link part
/// (`<id>`, the `sha3:<commit>` parent reference) is used for threading only,
/// so this returns everything after it for display.
///
/// # Arguments
///
/// * `subject` — the commit subject.
///
/// # Returns
///
/// The reply text, or `None` when the subject is not a reply.
pub fn reply_text(subject: &str) -> Option<&str> {
    let rest = subject.strip_prefix(REPLY_PREFIX)?;
    if rest.is_empty() {
        return None;
    }
    match rest.find(char::is_whitespace) {
        Some(id_end) => Some(rest[id_end..].trim()),
        // `reply <id>` with no text: the whole subject is the link prefix.
        None => Some(""),
    }
}

/// Extract the id of the message a repost shares, from a repost subject.
///
/// A repost subject has the form `repost <id> <text>`; the id is the first
/// whitespace-separated token after the `repost ` prefix.
///
/// # Arguments
///
/// * `subject` — the commit subject.
///
/// # Returns
///
/// The shared message id, or `None` when the subject is not a repost.
pub fn repost_parent_id(subject: &str) -> Option<&str> {
    let rest = subject.strip_prefix(REPOST_PREFIX)?;
    rest.split_whitespace().next()
}

/// Extract the visible text of a repost, without the `repost <id>` link prefix.
///
/// A repost subject has the form `repost <id> <text>`. The link part (`<id>`,
/// the `sha3:<commit>` reference to the original message) is only used to
/// reference the original, so this returns everything after it for display.
///
/// # Arguments
///
/// * `subject` — the commit subject.
///
/// # Returns
///
/// The repost text, or `None` when the subject is not a repost.
pub fn repost_text(subject: &str) -> Option<&str> {
    let rest = subject.strip_prefix(REPOST_PREFIX)?;
    if rest.is_empty() {
        return None;
    }
    match rest.find(char::is_whitespace) {
        Some(id_end) => Some(rest[id_end..].trim()),
        // `repost <id>` with no text: the whole subject is the link prefix.
        None => Some(""),
    }
}

/// Extract the id of the message a reply or repost references, if any.
///
/// Handles both the `reply <id>` and `repost <id>` subject prefixes, returning
/// the shared/replied-to message id.
///
/// # Arguments
///
/// * `subject` — the commit subject.
///
/// # Returns
///
/// The referenced message id, or `None` when the subject is neither a reply
/// nor a repost.
pub fn parent_id(subject: &str) -> Option<&str> {
    reply_parent_id(subject).or_else(|| repost_parent_id(subject))
}

/// Extract the id of the recipient of a direct message, from its subject.
///
/// A message subject has the form `message <recipient-id> <ciphertext>`; the
/// id is the first whitespace-separated token after the `message ` prefix.
///
/// # Arguments
///
/// * `subject` — the commit subject.
///
/// # Returns
///
/// The recipient's sha3 user id, or `None` when the subject is not a message.
pub fn message_recipient_id(subject: &str) -> Option<&str> {
    let rest = subject.strip_prefix(MESSAGE_PREFIX)?;
    rest.split_whitespace().next()
}

/// Extract the payload of a direct message, without the `message <id>` prefix.
///
/// A message subject has the form `message <id> <ciphertext>`. The link part
/// (`<id>`, the recipient's sha3 user id) is only used to route the message,
/// so this returns the rest (the base64 ciphertext) for display and
/// decryption.
///
/// # Arguments
///
/// * `subject` — the commit subject.
///
/// # Returns
///
/// The message payload, or `None` when the subject is not a message.
pub fn message_text(subject: &str) -> Option<&str> {
    let rest = subject.strip_prefix(MESSAGE_PREFIX)?;
    if rest.is_empty() {
        return None;
    }
    match rest.find(char::is_whitespace) {
        Some(id_end) => Some(rest[id_end..].trim()),
        // `message <id>` with no payload: the whole subject is the link part.
        None => Some(""),
    }
}

/// Extract the visible text of a published-key commit, without the `key `
/// prefix.
///
/// A key subject has the form `key <key-id>`; the prefix is used only to mark
/// the kind, so this returns the key id for display.
///
/// # Arguments
///
/// * `subject` — the commit subject.
///
/// # Returns
///
/// The key id, or `None` when the subject is not a key commit.
pub fn key_text(subject: &str) -> Option<&str> {
    let rest = subject.strip_prefix(KEY_PREFIX)?;
    if rest.is_empty() {
        return None;
    }
    Some(rest.trim())
}

/// Extract the URL of a follow, from its subject.
///
/// A follow subject has the form `follow <url>`; the prefix is used only to
/// mark the kind, so this returns the followed repository URL.
///
/// # Arguments
///
/// * `subject` — the commit subject.
///
/// # Returns
///
/// The followed URL, or `None` when the subject is not a follow.
pub fn follow_url(subject: &str) -> Option<&str> {
    let rest = subject.strip_prefix(FOLLOW_PREFIX)?;
    if rest.is_empty() {
        return None;
    }
    Some(rest.trim())
}

/// Header name used to embed a message signature in a commit object.
///
/// Matches git's own `gpgsig` header (used for PGP, SSH and X.509 signatures)
/// so a PQP-signed commit remains a valid, inspectable git object.
pub const GPG_SIG_HEADER: &str = "gpgsig";

/// Embed `signature` into a raw commit payload as a `gpgsig` header.
///
/// The commit format is `headers\n\nmessage`; the signature header is inserted
/// after the last header line and before the blank separator, following git's
/// multi-line header rule (continuation lines are prefixed with a space).
/// Multi-line signatures — such as ASCII-armored OpenPGP signatures — are
/// stored as continuation lines, which [`extract_commit_signature`] folds back
/// into their original form.
///
/// # Arguments
///
/// * `payload` — the unsigned commit object content.
/// * `signature` — the detached signature bytes to embed.
///
/// # Returns
///
/// The signed commit object content.
pub fn embed_commit_signature(payload: &[u8], signature: &[u8]) -> Vec<u8> {
    let payload_str = String::from_utf8_lossy(payload);
    // The payload is `headers\n\nmessage`; the blank separator is the single
    // `\n` that ends the header block.
    let blank = payload_str
        .find("\n\n")
        .expect("commit payload contains a blank separator");
    let head = &payload_str[..blank + 1]; // includes the trailing `\n` of the last header
    let body = &payload_str[blank + 1..]; // the `\nmessage\n` tail

    // The signature value is stored verbatim on the header line, with every
    // embedded newline turned into a continuation line (newline + space) so the
    // block stays a single git header. Single-line PQP signatures are
    // unaffected; multi-line PGP armor round-trips exactly.
    let sig = String::from_utf8_lossy(signature);
    let sig = sig.replace('\n', "\n ");
    let header = format!("{GPG_SIG_HEADER} {sig}");

    format!("{head}{header}\n{body}").into_bytes()
}

/// Extract the `gpgsig` signature and the payload it covers from a commit.
///
/// Returns `(payload, signature)` where the payload is the commit content with
/// the signature header removed (exactly what the signature was computed
/// over), or `None` when the commit has no signature header.
///
/// # Arguments
///
/// * `content` — the raw commit object content.
///
/// # Returns
///
/// The payload and signature, or `None` when unsigned.
pub fn extract_commit_signature(content: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let content = String::from_utf8_lossy(content);
    let header_line = format!("{GPG_SIG_HEADER} ");
    let start = content.find(&header_line)?;

    // Find the end of the signature block: the header line plus any
    // continuation lines (prefixed with a space), up to the newline that ends
    // the last continuation line.
    let mut pos = start;
    loop {
        let nl = content[pos..].find('\n').map(|p| pos + p)?;
        // If the next char after this newline is a space, it is a continuation.
        if content[nl + 1..].starts_with(' ') {
            pos = nl + 1;
        } else {
            pos = nl;
            break;
        }
    }

    // The signature is the header value plus continuation lines with the
    // leading space stripped.
    let sig_block = &content[start..pos];
    let sig = sig_block
        .strip_prefix(&header_line)
        .unwrap_or(sig_block)
        .replace("\n ", "\n");

    // The payload is everything except the signature header block (including
    // its trailing newline), so the rest is unchanged.
    let mut payload = content.to_string();
    payload.replace_range(start..=pos, "");
    Some((payload.into_bytes(), sig.into_bytes()))
}

/// A single entry of a tree being built with [`Git::mktree`].
///
/// The path is a single level (no slashes); a subtree is referenced with
/// kind `tree` and mode `040000`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreeEntry {
    /// File mode, e.g. `100644` for a regular file or `040000` for a subtree.
    pub mode: &'static str,
    /// Object type: `blob` or `tree`.
    pub kind: &'static str,
    /// Object hash.
    pub hash: String,
    /// Path (single level, no slashes).
    pub path: String,
}

/// A single post in a timeline, i.e. one commit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Commit {
    /// Full commit hash.
    pub hash: String,
    /// Author name.
    pub author: String,
    /// Author date in ISO 8601 format (`%aI`).
    pub date: String,
    /// Commit message subject (the post content).
    pub message: String,
    /// Whether the commit carries a signature (e.g. a `gpgsig` header).
    pub signed: bool,
}

impl Commit {
    /// The kind of this message, inferred from the commit subject.
    ///
    /// # Returns
    ///
    /// [`PostKind::Follow`] when the subject starts with `follow `,
    /// [`PostKind::Reply`] when it starts with `reply `, otherwise
    /// [`PostKind::Post`].
    pub fn kind(&self) -> PostKind {
        PostKind::from_message(&self.message)
    }

    /// The message text to show in `tl list`.
    ///
    /// For replies the `reply <id>` link prefix (the `sha3:<commit>` parent
    /// reference) is hidden — it is only used to build the thread — so this
    /// returns just the reply text. Likewise, reposts hide the `repost <id>`
    /// reference to the original and show only the shared text, direct
    /// messages hide the `message <recipient-id>` routing prefix and show the
    /// payload (the base64 ciphertext), and key commits hide the `key `
    /// kind prefix and show the key id. For every other kind the full subject
    /// is returned.
    ///
    /// # Returns
    ///
    /// The display text of the message.
    pub fn display_message(&self) -> &str {
        reply_text(&self.message)
            .or_else(|| repost_text(&self.message))
            .or_else(|| message_text(&self.message))
            .or_else(|| key_text(&self.message))
            .unwrap_or(&self.message)
    }
}

/// Errors raised by the git backend.
#[derive(Debug, Error)]
pub enum GitError {
    /// The underlying `git` invocation failed.
    #[error("git command failed: {0}")]
    Command(String),
    /// An I/O error occurred while spawning or reading output.
    #[error("git I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Abstraction over git repository operations used by the commands.
///
/// Real operations are implemented by [`SystemGit`]; tests may use
/// [`MockGit`] to avoid touching a real repository.
pub trait Git {
    /// Create a new git repository at `dir`.
    fn init(&self, dir: &Path) -> Result<(), GitError>;

    /// Configure the pull and push URLs of the remote `origin`.
    fn set_remote(&self, dir: &Path, pull_url: &str, push_url: &str) -> Result<(), GitError>;

    /// Set the local (repository-scoped) `user.name` and `user.email` so
    /// commits work without a global git identity.
    fn set_identity(&self, dir: &Path, name: &str, email: &str) -> Result<(), GitError>;

    /// Register `path` as a submodule pointing at `url` inside repository `dir`.
    fn add_submodule(&self, dir: &Path, url: &str, path: &Path) -> Result<(), GitError>;

    /// Stage the file or directory at `path` (relative to `dir`) for commit.
    fn add(&self, dir: &Path, path: &Path) -> Result<(), GitError>;

    /// Record a commit with subject `message` in the repository at `dir`.
    ///
    /// Uses `--allow-empty` so posts without attachments still produce a commit.
    fn commit(&self, dir: &Path, message: &str) -> Result<(), GitError>;

    /// Write the current index as a tree object and return its hash.
    fn write_tree(&self, dir: &Path) -> Result<String, GitError>;

    /// Create an unsigned commit object for `message` and return its hash.
    ///
    /// The commit is written to the object store but `HEAD` is not updated.
    fn commit_tree(
        &self,
        dir: &Path,
        tree: &str,
        parent: Option<&str>,
        message: &str,
    ) -> Result<String, GitError>;

    /// Read the raw content of a commit object by hash.
    fn cat_commit(&self, dir: &Path, hash: &str) -> Result<Vec<u8>, GitError>;

    /// Read a blob object from the repository, addressed as `rev:path`.
    ///
    /// The spec follows the `git cat-file` object syntax, e.g.
    /// `<commit>:<path>` resolves the blob at `<path>` inside `<commit>`'s
    /// tree. Used to read files committed inside a timeline, such as the
    /// encapsulated original of a repost.
    fn cat_file(&self, dir: &Path, spec: &str) -> Result<Vec<u8>, GitError>;

    /// Write a commit object from raw content and return its hash.
    fn write_commit(&self, dir: &Path, content: &[u8]) -> Result<String, GitError>;

    /// Write a blob object from raw content and return its hash.
    ///
    /// Used to store encrypted message attachments in the object database
    /// without touching the working tree or index.
    fn hash_blob(&self, dir: &Path, content: &[u8]) -> Result<String, GitError>;

    /// Build a tree object from entries and return its hash.
    ///
    /// Each entry names a single path (no slashes); nested folders are built
    /// by first creating the subtree with [`Git::mktree`] and then referencing
    /// it with a [`TreeEntry`] of kind `tree`.
    fn mktree(&self, dir: &Path, entries: &[TreeEntry]) -> Result<String, GitError>;

    /// Point `HEAD` at the given commit hash.
    fn update_ref(&self, dir: &Path, hash: &str) -> Result<(), GitError>;

    /// The hash of the current `HEAD`, or `None` when the repository has no
    /// commits yet.
    fn rev_parse_head(&self, dir: &Path) -> Result<Option<String>, GitError>;

    /// Resolve an arbitrary rev (e.g. `HEAD`, a commit hash, or a branch ref)
    /// to its commit hash, or `None` when it does not resolve.
    ///
    /// The resolution is tolerant: a missing rev yields `None` instead of an
    /// error.
    fn rev_parse(&self, dir: &Path, rev: &str) -> Result<Option<String>, GitError>;

    /// Point the branch ref `refs/heads/<branch>` at the given commit hash
    /// without checking the branch out.
    fn update_ref_branch(&self, dir: &Path, branch: &str, hash: &str) -> Result<(), GitError>;

    /// Discard all uncommitted changes in the repository at `dir`, resetting
    /// the working tree and index to the last commit.
    fn reset_hard(&self, dir: &Path) -> Result<(), GitError>;

    /// Enumerate the commits of the repository at `dir`, newest first.
    fn log(&self, dir: &Path) -> Result<Vec<Commit>, GitError>;

    /// Enumerate the commits reachable from the branch `refs/heads/<branch>`,
    /// newest first, or an empty vec when the branch does not exist.
    fn log_branch(&self, dir: &Path, branch: &str) -> Result<Vec<Commit>, GitError>;

    /// Fetch and integrate new commits from `url` into the repository at `dir`.
    ///
    /// Uses a rebase so the timeline history stays linear and no "merge"
    /// pseudo-post is created.
    fn pull(&self, dir: &Path, url: &str) -> Result<(), GitError>;

    /// Update every followed submodule of the repository at `dir` to the
    /// newest commit available on its remote.
    fn submodule_update(&self, dir: &Path) -> Result<(), GitError>;

    /// Fetch the branch `refs/heads/<branch>` from `url` into the local branch
    /// ref of the same name, without checking it out.
    ///
    /// Used to receive direct messages, which are published on per-recipient
    /// branches rather than on the followed timeline's default branch.
    fn fetch_branch(&self, dir: &Path, url: &str, branch: &str) -> Result<(), GitError>;

    /// Push the local branch `refs/heads/<branch>` to `url` under the same
    /// name, without touching the working tree.
    ///
    /// Used to deliver direct messages, which are published on per-recipient
    /// branches rather than on the timeline's default branch.
    fn push_branch(&self, dir: &Path, url: &str, branch: &str) -> Result<(), GitError>;

    /// Check whether `url` points to a repository that has at least one commit
    /// (a resolvable `HEAD`).
    fn remote_has_head(&self, url: &str) -> Result<bool, GitError>;

    /// Clone a repository at `url` into `dir`, one commit deep (shallow).
    ///
    /// Used by `discover` to inspect a candidate repository's `.gitmodules`
    /// and last update without checking it out as a submodule. Any existing
    /// content at `dir` is removed first. Local file URLs work offline thanks
    /// to the `protocol.file.allow` override.
    fn clone_repo(&self, url: &str, dir: &Path) -> Result<(), GitError>;

    /// The author date (`%aI`) of the newest commit reachable from `HEAD`, or
    /// `None` when the repository has no commits yet.
    ///
    /// Used by `discover` to report the last update of a candidate repository.
    fn last_commit_date(&self, dir: &Path) -> Result<Option<String>, GitError>;
}

/// Real git backend that shells out to the `git` binary.
#[derive(Debug, Default, Clone)]
pub struct SystemGit;

impl SystemGit {
    fn run(&self, cwd: &Path, args: &[&str]) -> Result<Output, GitError> {
        let out = Command::new("git").current_dir(cwd).args(args).output()?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            return Err(GitError::Command(format!(
                "`git {}` failed: {}",
                args.join(" "),
                stderr.trim()
            )));
        }
        Ok(out)
    }

    fn stdout(&self, cwd: &Path, args: &[&str]) -> Result<String, GitError> {
        let out = self.run(cwd, args)?;
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }

    /// Run `git` feeding `input` on stdin, returning the raw stdout.
    fn run_stdin(&self, cwd: &Path, args: &[&str], input: &[u8]) -> Result<Vec<u8>, GitError> {
        use std::io::Write;
        use std::process::Stdio;
        let mut child = Command::new("git")
            .current_dir(cwd)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        child
            .stdin
            .take()
            .expect("stdin is piped")
            .write_all(input)?;
        let out = child.wait_with_output()?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            return Err(GitError::Command(format!(
                "`git {}` failed: {}",
                args.join(" "),
                stderr.trim()
            )));
        }
        Ok(out.stdout)
    }

    /// Remove any partial state a failed `git submodule add` may have left.
    ///
    /// Deletes the partially cloned submodule working-tree directory and the
    /// gitdir git may have stored under `.git/modules/`, then restores
    /// `.gitmodules` and the index to their committed state. Best-effort: a
    /// failure to clean up is ignored so the original error is not masked.
    ///
    /// # Arguments
    ///
    /// * `dir` — the repository directory.
    /// * `rel` — the submodule path relative to `dir`.
    fn cleanup_partial_submodule(&self, dir: &Path, rel: &Path) -> Result<(), GitError> {
        let _ = std::fs::remove_dir_all(dir.join(rel));
        let _ = std::fs::remove_dir_all(dir.join(".git").join("modules").join(rel));
        // Unstage the submodule gitlink and any `.gitmodules` changes, then
        // restore `.gitmodules` from the index so nothing stays modified.
        // Failures are ignored: the paths may not exist in the index yet.
        let rel = rel.to_string_lossy().into_owned();
        let _ = self.run(dir, &["reset", "--", &rel]);
        let _ = self.run(dir, &["reset", "--", ".gitmodules"]);
        let _ = self.run(dir, &["checkout", "--", ".gitmodules"]);
        Ok(())
    }

    /// Enumerate the commits reachable from `rev`, newest first.
    ///
    /// A rev that does not resolve (e.g. a repository with no commits, or a
    /// message branch that was never created) yields an empty vec instead of
    /// letting `git log` fail.
    fn log_rev(&self, dir: &Path, rev: &str) -> Result<Vec<Commit>, GitError> {
        if self
            .stdout(dir, &["rev-parse", "--verify", "-q", rev])
            .is_err()
        {
            return Ok(Vec::new());
        }
        let fmt = "--format=%H\x1f%an\x1f%aI\x1f%s";
        let out = self.stdout(dir, &["log", fmt, rev])?;
        let mut commits = parse_log(&out);

        // Detect signed commits by inspecting the raw content of every commit
        // in a single `cat-file --batch` call, looking for a `gpgsig` header.
        let hashes: Vec<String> = commits.iter().map(|c| c.hash.clone()).collect();
        if !hashes.is_empty() {
            let input = format!("{}\n", hashes.join("\n"));
            let raw = self.run_stdin(dir, &["cat-file", "--batch"], input.as_bytes())?;
            let signed = parse_batch_signed(&raw);
            for commit in commits.iter_mut() {
                commit.signed = signed.contains(&commit.hash);
            }
        }
        Ok(commits)
    }
}

impl Git for SystemGit {
    fn init(&self, dir: &Path) -> Result<(), GitError> {
        std::fs::create_dir_all(dir)?;
        self.run(dir, &["init", "--quiet"])?;
        Ok(())
    }

    fn set_remote(&self, dir: &Path, pull_url: &str, push_url: &str) -> Result<(), GitError> {
        self.stdout(dir, &["remote", "add", "origin", pull_url])?;
        self.stdout(dir, &["remote", "set-url", "--push", "origin", push_url])?;
        Ok(())
    }

    fn set_identity(&self, dir: &Path, name: &str, email: &str) -> Result<(), GitError> {
        self.stdout(dir, &["config", "user.name", name])?;
        self.stdout(dir, &["config", "user.email", email])?;
        Ok(())
    }

    fn add_submodule(&self, dir: &Path, url: &str, path: &Path) -> Result<(), GitError> {
        // Store the submodule with a path relative to `dir`; an absolute path
        // in `.gitmodules` cannot be matched by `git submodule update`.
        let rel = path.strip_prefix(dir).unwrap_or(path);
        let path_str = rel.to_str().ok_or_else(|| {
            GitError::Command(format!("submodule path `{}` is not UTF-8", rel.display()))
        })?;
        // Allow `file://` and local-path URLs so `tl follow` works with local
        // repositories (and tests never need the network).
        let result = self.run(
            dir,
            &[
                "-c",
                "protocol.file.allow=always",
                "submodule",
                "add",
                "--quiet",
                url,
                path_str,
            ],
        );
        if result.is_err() {
            // A failed `submodule add` can leave the partially-cloned
            // submodule directory and staged `.gitmodules` changes behind.
            // Remove them so the timeline stays clean and retryable.
            self.cleanup_partial_submodule(dir, rel)?;
        }
        result.map(|_| ())
    }

    fn log(&self, dir: &Path) -> Result<Vec<Commit>, GitError> {
        self.log_rev(dir, "HEAD")
    }

    fn log_branch(&self, dir: &Path, branch: &str) -> Result<Vec<Commit>, GitError> {
        self.log_rev(dir, &format!("refs/heads/{branch}"))
    }

    fn add(&self, dir: &Path, path: &Path) -> Result<(), GitError> {
        let path_str = path
            .to_str()
            .ok_or_else(|| GitError::Command(format!("path `{}` is not UTF-8", path.display())))?;
        self.run(dir, &["add", "--", path_str])?;
        Ok(())
    }

    fn commit(&self, dir: &Path, message: &str) -> Result<(), GitError> {
        self.run(dir, &["commit", "--allow-empty", "-m", message])?;
        Ok(())
    }

    fn write_tree(&self, dir: &Path) -> Result<String, GitError> {
        let out = self.stdout(dir, &["write-tree"])?;
        Ok(out.trim().to_string())
    }

    fn commit_tree(
        &self,
        dir: &Path,
        tree: &str,
        parent: Option<&str>,
        message: &str,
    ) -> Result<String, GitError> {
        let mut args = vec!["commit-tree", tree, "-m", message];
        if let Some(parent) = parent {
            args.push("-p");
            args.push(parent);
        }
        let out = self.stdout(dir, &args)?;
        Ok(out.trim().to_string())
    }

    fn cat_commit(&self, dir: &Path, hash: &str) -> Result<Vec<u8>, GitError> {
        self.run(dir, &["cat-file", "commit", hash])
            .map(|o| o.stdout)
    }

    fn cat_file(&self, dir: &Path, spec: &str) -> Result<Vec<u8>, GitError> {
        self.run(dir, &["cat-file", "blob", spec]).map(|o| o.stdout)
    }

    fn write_commit(&self, dir: &Path, content: &[u8]) -> Result<String, GitError> {
        let out = self.run_stdin(
            dir,
            &["hash-object", "-t", "commit", "-w", "--stdin"],
            content,
        )?;
        Ok(String::from_utf8_lossy(&out).trim().to_string())
    }

    fn hash_blob(&self, dir: &Path, content: &[u8]) -> Result<String, GitError> {
        let out = self.run_stdin(dir, &["hash-object", "-w", "--stdin"], content)?;
        Ok(String::from_utf8_lossy(&out).trim().to_string())
    }

    fn mktree(&self, dir: &Path, entries: &[TreeEntry]) -> Result<String, GitError> {
        let mut input = String::new();
        for entry in entries {
            input.push_str(&format!(
                "{} {} {}\t{}\n",
                entry.mode, entry.kind, entry.hash, entry.path
            ));
        }
        let out = self.run_stdin(dir, &["mktree"], input.as_bytes())?;
        Ok(String::from_utf8_lossy(&out).trim().to_string())
    }

    fn update_ref(&self, dir: &Path, hash: &str) -> Result<(), GitError> {
        self.run(dir, &["update-ref", "HEAD", hash])?;
        Ok(())
    }

    fn rev_parse_head(&self, dir: &Path) -> Result<Option<String>, GitError> {
        self.rev_parse(dir, "HEAD")
    }

    fn rev_parse(&self, dir: &Path, rev: &str) -> Result<Option<String>, GitError> {
        match self.stdout(dir, &["rev-parse", "--verify", "-q", rev]) {
            Ok(out) => Ok(Some(out.trim().to_string())),
            Err(_) => Ok(None),
        }
    }

    fn update_ref_branch(&self, dir: &Path, branch: &str, hash: &str) -> Result<(), GitError> {
        self.run(dir, &["update-ref", &format!("refs/heads/{branch}"), hash])?;
        Ok(())
    }

    fn reset_hard(&self, dir: &Path) -> Result<(), GitError> {
        self.run(dir, &["reset", "--hard"])?;
        Ok(())
    }

    fn pull(&self, dir: &Path, url: &str) -> Result<(), GitError> {
        self.run(dir, &["pull", "--rebase", url])?;
        Ok(())
    }

    fn submodule_update(&self, dir: &Path) -> Result<(), GitError> {
        // `--remote` fetches and checks out the newest commit of each followed
        // timeline; `--init` clones any submodule that is not checked out yet.
        self.run(
            dir,
            &[
                "-c",
                "protocol.file.allow=always",
                "submodule",
                "update",
                "--init",
                "--remote",
            ],
        )?;
        Ok(())
    }

    fn fetch_branch(&self, dir: &Path, url: &str, branch: &str) -> Result<(), GitError> {
        // Message branches are never checked out, so fetching into the local
        // `refs/heads/<branch>` is safe even in a non-bare repository. The
        // `protocol.file.allow` override keeps local file URLs working offline.
        let refspec = format!("refs/heads/{branch}:refs/heads/{branch}");
        self.run(
            dir,
            &["-c", "protocol.file.allow=always", "fetch", url, &refspec],
        )?;
        Ok(())
    }

    fn push_branch(&self, dir: &Path, url: &str, branch: &str) -> Result<(), GitError> {
        // Same as fetch_branch but in reverse: deliver the local message branch
        // to the remote. The branch is never checked out locally.
        let refspec = format!("refs/heads/{branch}:refs/heads/{branch}");
        self.run(
            dir,
            &["-c", "protocol.file.allow=always", "push", url, &refspec],
        )?;
        Ok(())
    }

    fn remote_has_head(&self, url: &str) -> Result<bool, GitError> {
        // `ls-remote` does not need a repository working directory, but the
        // runner requires a valid one.
        let out = self.stdout(Path::new("."), &["ls-remote", url, "HEAD"])?;
        Ok(!out.trim().is_empty())
    }

    fn clone_repo(&self, url: &str, dir: &Path) -> Result<(), GitError> {
        if dir.exists() {
            std::fs::remove_dir_all(dir)?;
        }
        if let Some(parent) = dir.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let dir_str = dir.to_str().ok_or_else(|| {
            GitError::Command(format!("clone path `{}` is not UTF-8", dir.display()))
        })?;
        // `--depth 1` only fetches the newest commit; `protocol.file.allow`
        // keeps local file URLs working offline.
        self.run(
            Path::new("."),
            &[
                "-c",
                "protocol.file.allow=always",
                "clone",
                "--depth",
                "1",
                "--quiet",
                url,
                dir_str,
            ],
        )?;
        Ok(())
    }

    fn last_commit_date(&self, dir: &Path) -> Result<Option<String>, GitError> {
        match self.stdout(dir, &["log", "-1", "--format=%aI", "HEAD"]) {
            Ok(out) => {
                let date = out.trim().to_string();
                Ok(if date.is_empty() { None } else { Some(date) })
            }
            Err(_) => Ok(None),
        }
    }
}

/// Create a signed commit in the repository at `dir`.
///
/// Builds an unsigned commit object, signs its raw content with `signer`, then
/// rewrites the commit with the signature embedded as a `gpgsig` header and
/// points `HEAD` at it. The signature therefore covers exactly the bytes of
/// the commit that git would normally produce.
///
/// # Arguments
///
/// * `git` — the git backend.
/// * `dir` — the repository directory.
/// * `message` — the commit subject.
/// * `signer` — the signer used to produce the detached signature.
///
/// # Returns
///
/// The hash of the signed commit.
pub fn commit_signed(
    git: &dyn Git,
    dir: &Path,
    message: &str,
    signer: &dyn crate::sign::Signer,
) -> Result<String, GitError> {
    let tree = git.write_tree(dir)?;
    let parent = git.rev_parse_head(dir)?;
    let unsigned = git.commit_tree(dir, &tree, parent.as_deref(), message)?;
    let payload = git.cat_commit(dir, &unsigned)?;

    let signature = signer
        .sign(&payload)
        .map_err(|e| GitError::Command(format!("signing failed: {e:#}")))?;

    let signed = embed_commit_signature(&payload, &signature);
    let hash = git.write_commit(dir, &signed)?;
    git.update_ref(dir, &hash)?;
    Ok(hash)
}

/// Parse the `git log` output produced by [`SystemGit::log`].
///
/// Each line is `hash \x1f author \x1f date \x1f subject`. Empty output (a
/// repository with no commits) yields an empty vec.
///
/// # Arguments
///
/// * `output` — the raw `git log` output.
///
/// # Returns
///
/// The parsed commits, newest first.
pub fn parse_log(output: &str) -> Vec<Commit> {
    output
        .lines()
        .filter_map(|line| {
            let mut it = line.split('\x1f');
            Some(Commit {
                hash: it.next()?.to_string(),
                author: it.next()?.to_string(),
                date: it.next()?.to_string(),
                message: it.next()?.to_string(),
                signed: false,
            })
        })
        .collect()
}

/// Parse `git cat-file --batch` output and return the hashes whose commit
/// content carries a `gpgsig` signature header.
///
/// The batch format is `<hash> commit <size>\n<raw content>` for each
/// requested object. A commit is signed when its raw content contains a line
/// starting with `gpgsig `.
///
/// # Arguments
///
/// * `output` — the raw `cat-file --batch` output.
///
/// # Returns
///
/// The set of signed commit hashes.
fn parse_batch_signed(output: &[u8]) -> std::collections::HashSet<String> {
    let mut signed = std::collections::HashSet::new();
    let mut pos = 0;
    while pos < output.len() {
        // Parse the `<hash> commit <size>\n` header line.
        let header_end = match output[pos..].iter().position(|&b| b == b'\n') {
            Some(p) => pos + p,
            None => break,
        };
        let header = std::str::from_utf8(&output[pos..header_end]).unwrap_or("");
        pos = header_end + 1;
        let mut parts = header.split_whitespace();
        let hash = parts.next().unwrap_or("");
        let size = parts
            .nth(1)
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(0);
        // Read `size` bytes of content, then skip the trailing LF git adds
        // when the object content does not already end with one.
        let content = &output[pos..(pos + size).min(output.len())];
        pos += size;
        if pos < output.len() && output[pos] == b'\n' {
            pos += 1;
        }
        let text = String::from_utf8_lossy(content);
        if text
            .lines()
            .any(|l| l.starts_with(&format!("{GPG_SIG_HEADER} ")))
        {
            signed.insert(hash.to_string());
        }
    }
    signed
}

/// In-memory git backend for unit tests.
///
/// Records every call made against it and returns canned commits seeded via
/// [`MockGit::with_commits`]. [`Git::remote_has_head`] returns
/// [`MockGit::remote_has_head`] (default `true`).
#[derive(Debug, Clone)]
pub struct MockGit {
    calls: Arc<Mutex<Vec<String>>>,
    commits: Arc<Mutex<Vec<Commit>>>,
    dir_commits: Arc<Mutex<HashMap<PathBuf, Vec<Commit>>>>,
    branch_commits: Arc<Mutex<HashMap<String, Vec<Commit>>>>,
    remote_has_head: Arc<Mutex<bool>>,
    cat_file_bytes: Arc<Mutex<Vec<u8>>>,
    last_commit_dates: Arc<Mutex<HashMap<PathBuf, Option<String>>>>,
}

impl Default for MockGit {
    /// [`Git::remote_has_head`] defaults to `true`.
    fn default() -> Self {
        Self {
            calls: Arc::new(Mutex::new(Vec::new())),
            commits: Arc::new(Mutex::new(Vec::new())),
            dir_commits: Arc::new(Mutex::new(HashMap::new())),
            branch_commits: Arc::new(Mutex::new(HashMap::new())),
            remote_has_head: Arc::new(Mutex::new(true)),
            cat_file_bytes: Arc::new(Mutex::new(Vec::new())),
            last_commit_dates: Arc::new(Mutex::new(HashMap::new())),
        }
    }
}

impl MockGit {
    /// Create a fresh mock with no canned commits.
    pub fn new() -> Self {
        Self::default()
    }

    /// Seed the mock with the commits returned by [`Git::log`].
    pub fn with_commits(commits: Vec<Commit>) -> Self {
        let this = Self::new();
        *this.commits.lock().unwrap() = commits;
        this
    }

    /// Control the value returned by [`Git::remote_has_head`].
    pub fn with_remote_has_head(value: bool) -> Self {
        let this = Self::new();
        *this.remote_has_head.lock().unwrap() = value;
        this
    }

    /// Seed the bytes returned by [`Git::cat_file`] (e.g. an encapsulated
    /// original commit object).
    pub fn with_cat_file(bytes: Vec<u8>) -> Self {
        let this = Self::new();
        *this.cat_file_bytes.lock().unwrap() = bytes;
        this
    }

    /// Seed the value returned by [`Git::last_commit_date`] for one directory.
    ///
    /// Directories not present in this map report `None` (an empty repository).
    pub fn with_last_commit_date(dir: &Path, date: Option<&str>) -> Self {
        let this = Self::new();
        this.last_commit_dates
            .lock()
            .unwrap()
            .insert(dir.to_path_buf(), date.map(str::to_string));
        this
    }

    /// Seed the commits returned by [`Git::log`] for one specific directory
    /// (e.g. a followed submodule), overriding the shared commit list.
    ///
    /// Paths that are not present in this map fall back to the shared list set
    /// by [`MockGit::with_commits`].
    pub fn with_commits_in(dir: &Path, commits: Vec<Commit>) -> Self {
        let this = Self::new();
        this.dir_commits
            .lock()
            .unwrap()
            .insert(dir.to_path_buf(), commits);
        this
    }

    /// Seed the commits returned by [`Git::log_branch`] for one branch name.
    ///
    /// Branches not present in this map resolve to an empty log, matching a
    /// message branch that was never created.
    pub fn with_branch(branch: &str, commits: Vec<Commit>) -> Self {
        let this = Self::new();
        this.branch_commits
            .lock()
            .unwrap()
            .insert(branch.to_string(), commits);
        this
    }

    /// Replace the commits returned by [`Git::log`] on an existing mock.
    ///
    /// Useful to combine several canned behaviours on one instance, e.g.
    /// commits plus [`MockGit::with_cat_file`] bytes.
    pub fn set_commits(&mut self, commits: Vec<Commit>) {
        *self.commits.lock().unwrap() = commits;
    }

    /// The list of recorded method invocations, e.g. `"init:/tmp/x"`.
    pub fn calls(&self) -> Vec<String> {
        self.calls.lock().unwrap().clone()
    }
}

impl Git for MockGit {
    fn init(&self, dir: &Path) -> Result<(), GitError> {
        self.calls
            .lock()
            .unwrap()
            .push(format!("init:{}", dir.display()));
        Ok(())
    }

    fn set_remote(&self, dir: &Path, pull_url: &str, push_url: &str) -> Result<(), GitError> {
        self.calls.lock().unwrap().push(format!(
            "set_remote:{}:{}:{}",
            dir.display(),
            pull_url,
            push_url
        ));
        Ok(())
    }

    fn set_identity(&self, dir: &Path, name: &str, email: &str) -> Result<(), GitError> {
        self.calls.lock().unwrap().push(format!(
            "set_identity:{}:{}:{}",
            dir.display(),
            name,
            email
        ));
        Ok(())
    }

    fn add_submodule(&self, dir: &Path, url: &str, path: &Path) -> Result<(), GitError> {
        self.calls.lock().unwrap().push(format!(
            "add_submodule:{}:{}:{}",
            dir.display(),
            url,
            path.display()
        ));
        Ok(())
    }

    fn add(&self, dir: &Path, path: &Path) -> Result<(), GitError> {
        self.calls
            .lock()
            .unwrap()
            .push(format!("add:{}:{}", dir.display(), path.display()));
        Ok(())
    }

    fn commit(&self, dir: &Path, message: &str) -> Result<(), GitError> {
        self.calls
            .lock()
            .unwrap()
            .push(format!("commit:{}:{message}", dir.display()));
        Ok(())
    }

    fn write_tree(&self, dir: &Path) -> Result<String, GitError> {
        self.calls
            .lock()
            .unwrap()
            .push(format!("write_tree:{}", dir.display()));
        Ok("tree123".into())
    }

    fn commit_tree(
        &self,
        dir: &Path,
        tree: &str,
        parent: Option<&str>,
        message: &str,
    ) -> Result<String, GitError> {
        self.calls.lock().unwrap().push(format!(
            "commit_tree:{}:{tree}:{}:{message}",
            dir.display(),
            parent.unwrap_or("-")
        ));
        Ok("unsigned123".into())
    }

    fn cat_commit(&self, dir: &Path, hash: &str) -> Result<Vec<u8>, GitError> {
        self.calls
            .lock()
            .unwrap()
            .push(format!("cat_commit:{}:{hash}", dir.display()));
        Ok(format!("tree {hash}\n\npayload").into_bytes())
    }

    fn cat_file(&self, dir: &Path, spec: &str) -> Result<Vec<u8>, GitError> {
        self.calls
            .lock()
            .unwrap()
            .push(format!("cat_file:{}:{spec}", dir.display()));
        Ok(self.cat_file_bytes.lock().unwrap().clone())
    }

    fn write_commit(&self, dir: &Path, content: &[u8]) -> Result<String, GitError> {
        self.calls.lock().unwrap().push(format!(
            "write_commit:{}:{}",
            dir.display(),
            String::from_utf8_lossy(content)
        ));
        Ok("signed123".into())
    }

    fn hash_blob(&self, dir: &Path, content: &[u8]) -> Result<String, GitError> {
        self.calls.lock().unwrap().push(format!(
            "hash_blob:{}:{}",
            dir.display(),
            String::from_utf8_lossy(content)
        ));
        Ok("blob123".into())
    }

    fn mktree(&self, dir: &Path, entries: &[TreeEntry]) -> Result<String, GitError> {
        let paths: Vec<&str> = entries.iter().map(|e| e.path.as_str()).collect();
        self.calls
            .lock()
            .unwrap()
            .push(format!("mktree:{}:{}", dir.display(), paths.join(",")));
        Ok("treeabc".into())
    }

    fn update_ref(&self, dir: &Path, hash: &str) -> Result<(), GitError> {
        self.calls
            .lock()
            .unwrap()
            .push(format!("update_ref:{}:{hash}", dir.display()));
        Ok(())
    }

    fn rev_parse_head(&self, dir: &Path) -> Result<Option<String>, GitError> {
        self.calls
            .lock()
            .unwrap()
            .push(format!("rev_parse_head:{}", dir.display()));
        Ok(None)
    }

    fn rev_parse(&self, dir: &Path, rev: &str) -> Result<Option<String>, GitError> {
        self.calls
            .lock()
            .unwrap()
            .push(format!("rev_parse:{}:{rev}", dir.display()));
        Ok(None)
    }

    fn update_ref_branch(&self, dir: &Path, branch: &str, hash: &str) -> Result<(), GitError> {
        self.calls.lock().unwrap().push(format!(
            "update_ref_branch:{}:{branch}:{hash}",
            dir.display()
        ));
        Ok(())
    }

    fn reset_hard(&self, dir: &Path) -> Result<(), GitError> {
        self.calls
            .lock()
            .unwrap()
            .push(format!("reset_hard:{}", dir.display()));
        Ok(())
    }

    fn log(&self, dir: &Path) -> Result<Vec<Commit>, GitError> {
        if let Some(commits) = self.dir_commits.lock().unwrap().get(dir) {
            return Ok(commits.clone());
        }
        Ok(self.commits.lock().unwrap().clone())
    }

    fn log_branch(&self, dir: &Path, branch: &str) -> Result<Vec<Commit>, GitError> {
        self.calls
            .lock()
            .unwrap()
            .push(format!("log_branch:{}:{branch}", dir.display()));
        Ok(self
            .branch_commits
            .lock()
            .unwrap()
            .get(branch)
            .cloned()
            .unwrap_or_default())
    }

    fn pull(&self, dir: &Path, url: &str) -> Result<(), GitError> {
        self.calls
            .lock()
            .unwrap()
            .push(format!("pull:{}:{}", dir.display(), url));
        Ok(())
    }

    fn submodule_update(&self, dir: &Path) -> Result<(), GitError> {
        self.calls
            .lock()
            .unwrap()
            .push(format!("submodule_update:{}", dir.display()));
        Ok(())
    }

    fn fetch_branch(&self, dir: &Path, url: &str, branch: &str) -> Result<(), GitError> {
        self.calls
            .lock()
            .unwrap()
            .push(format!("fetch_branch:{}:{url}:{branch}", dir.display()));
        Ok(())
    }

    fn push_branch(&self, dir: &Path, url: &str, branch: &str) -> Result<(), GitError> {
        self.calls
            .lock()
            .unwrap()
            .push(format!("push_branch:{}:{url}:{branch}", dir.display()));
        Ok(())
    }

    fn remote_has_head(&self, url: &str) -> Result<bool, GitError> {
        self.calls
            .lock()
            .unwrap()
            .push(format!("remote_has_head:{url}"));
        Ok(*self.remote_has_head.lock().unwrap())
    }

    fn clone_repo(&self, url: &str, dir: &Path) -> Result<(), GitError> {
        self.calls
            .lock()
            .unwrap()
            .push(format!("clone_repo:{url}:{}", dir.display()));
        Ok(())
    }

    fn last_commit_date(&self, dir: &Path) -> Result<Option<String>, GitError> {
        self.calls
            .lock()
            .unwrap()
            .push(format!("last_commit_date:{}", dir.display()));
        Ok(self
            .last_commit_dates
            .lock()
            .unwrap()
            .get(dir)
            .cloned()
            .flatten())
    }
}

/// Convenience constructor so callers do not need to name the concrete type.
///
/// # Returns
///
/// A new [`SystemGit`] backend.
pub fn system_git() -> SystemGit {
    SystemGit
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_commit(message: &str) -> Commit {
        Commit {
            hash: "abc123".into(),
            author: "alice".into(),
            date: "2026-01-01T10:00:00+00:00".into(),
            message: message.into(),
            signed: false,
        }
    }

    #[test]
    fn parse_log_handles_multiple_commits() {
        let raw = "h1\x1falice\x1f2026-01-01T10:00:00+00:00\x1fhello\nh2\x1fbob\x1f2025-12-01T10:00:00+00:00\x1fworld\n";
        let commits = parse_log(raw);
        assert_eq!(commits.len(), 2);
        assert_eq!(commits[0].hash, "h1");
        assert_eq!(commits[1].message, "world");
    }

    #[test]
    fn parse_log_empty_is_empty() {
        assert!(parse_log("").is_empty());
    }

    #[test]
    fn parse_log_skips_malformed_lines() {
        let raw = "h1\x1falice\n"; // only 2 fields
        assert!(parse_log(raw).is_empty());
    }

    #[test]
    fn batch_signed_detects_gpgsig_headers() {
        // Two batch entries: the first carries a gpgsig header, the second not.
        let signed = "tree 1\n\ngpgsig ML-DSA+ABC\n\nmsg\n";
        let plain = "tree 1\n\nmsg\n";
        let mut batch = String::new();
        for (hash, content) in [("a1", signed), ("b2", plain)] {
            batch.push_str(&format!("{hash} commit {}\n{content}", content.len()));
        }
        let signed_hashes = parse_batch_signed(batch.as_bytes());
        assert!(signed_hashes.contains("a1"));
        assert!(!signed_hashes.contains("b2"));
    }

    #[test]
    fn post_kind_infers_from_subject() {
        assert_eq!(
            PostKind::from_message("follow https://example.com/bob.git"),
            PostKind::Follow
        );
        assert_eq!(
            PostKind::from_message("reply abc123:def456 nice point"),
            PostKind::Reply
        );
        assert_eq!(
            PostKind::from_message("repost abc123:def456 nice point"),
            PostKind::Repost
        );
        assert_eq!(
            PostKind::from_message("key a1b2c3d4e5f6a7b8"),
            PostKind::Key
        );
        assert_eq!(PostKind::from_message("hello world"), PostKind::Post);
        assert_eq!(PostKind::from_message("followme"), PostKind::Post);
        assert_eq!(PostKind::from_message(""), PostKind::Post);
    }

    #[test]
    fn commit_kind_matches_subject() {
        let follow = Commit {
            hash: "h1".into(),
            author: "a".into(),
            date: "2026-01-01T10:00:00+00:00".into(),
            message: "follow https://x.git".into(),
            signed: false,
        };
        let post = Commit {
            hash: "h2".into(),
            author: "a".into(),
            date: "2026-01-01T10:00:00+00:00".into(),
            message: "a normal post".into(),
            signed: false,
        };
        let reply = Commit {
            hash: "h3".into(),
            author: "a".into(),
            date: "2026-01-01T10:00:00+00:00".into(),
            message: "reply abc123:def456 thanks!".into(),
            signed: false,
        };
        assert_eq!(follow.kind(), PostKind::Follow);
        assert_eq!(post.kind(), PostKind::Post);
        assert_eq!(reply.kind(), PostKind::Reply);
    }

    #[test]
    fn post_kind_displays() {
        assert_eq!(PostKind::Post.to_string(), "post");
        assert_eq!(PostKind::Follow.to_string(), "follow");
        assert_eq!(PostKind::Reply.to_string(), "reply");
        assert_eq!(PostKind::Repost.to_string(), "repost");
        assert_eq!(PostKind::Key.to_string(), "key");
    }

    #[test]
    fn message_id_round_trips() {
        let commit = "abc123";
        let id = message_id("https://example.com/a.git", commit);
        assert_eq!(
            id,
            format!(
                "{}:{commit}",
                crate::ids::user_id("https://example.com/a.git")
            )
        );
    }

    #[test]
    fn reply_parent_id_parses_subject() {
        let id = message_id("https://example.com/a.git", "abc123");
        assert_eq!(
            reply_parent_id(&format!("{REPLY_PREFIX}{id} good point")),
            Some(id.as_str())
        );
        assert_eq!(reply_parent_id("hello world"), None);
        assert_eq!(reply_parent_id("reply "), None);
    }

    #[test]
    fn reply_text_strips_link_prefix() {
        let id = message_id("https://example.com/a.git", "abc123");
        let subject = format!("{REPLY_PREFIX}{id} thanks, great point!");
        assert_eq!(reply_text(&subject), Some("thanks, great point!"));
        assert_eq!(reply_text("hello world"), None);
        assert_eq!(reply_text("reply "), None);
        assert_eq!(reply_text(&format!("{REPLY_PREFIX}{id}")), Some(""));
    }

    #[test]
    fn repost_helpers_parse_subject() {
        let id = message_id("https://example.com/a.git", "abc123");
        let subject = format!("{REPOST_PREFIX}{id} shared this");
        assert_eq!(repost_parent_id(&subject), Some(id.as_str()));
        assert_eq!(repost_text(&subject), Some("shared this"));
        assert_eq!(repost_parent_id("hello world"), None);
        assert_eq!(repost_text("hello world"), None);
        assert_eq!(repost_parent_id("repost "), None);
        assert_eq!(repost_text(&format!("{REPOST_PREFIX}{id}")), Some(""));
    }

    #[test]
    fn parent_id_covers_replies_and_reposts() {
        let id = message_id("https://example.com/a.git", "abc123");
        assert_eq!(
            parent_id(&format!("{REPLY_PREFIX}{id} good point")),
            Some(id.as_str())
        );
        assert_eq!(
            parent_id(&format!("{REPOST_PREFIX}{id} shared")),
            Some(id.as_str())
        );
        assert_eq!(parent_id("hello world"), None);
    }

    #[test]
    fn display_message_hides_reply_link() {
        let id = message_id("https://example.com/a.git", "abc123");
        let reply = Commit {
            hash: "h3".into(),
            author: "a".into(),
            date: "2026-01-01T10:00:00+00:00".into(),
            message: format!("{REPLY_PREFIX}{id} nice one"),
            signed: false,
        };
        let post = Commit {
            hash: "h2".into(),
            author: "a".into(),
            date: "2026-01-01T10:00:00+00:00".into(),
            message: "a normal post".into(),
            signed: false,
        };
        let repost = Commit {
            hash: "h4".into(),
            author: "a".into(),
            date: "2026-01-01T10:00:00+00:00".into(),
            message: format!("{REPOST_PREFIX}{id} boosted this"),
            signed: false,
        };
        assert_eq!(reply.display_message(), "nice one");
        assert_eq!(post.display_message(), "a normal post");
        assert_eq!(repost.display_message(), "boosted this");
    }

    #[test]
    fn key_text_strips_prefix() {
        assert_eq!(key_text("key a1b2c3d4e5f6a7b8"), Some("a1b2c3d4e5f6a7b8"));
        assert_eq!(key_text("key "), None);
        assert_eq!(key_text("hello world"), None);
        let commit = Commit {
            hash: "h5".into(),
            author: "a".into(),
            date: "2026-01-01T10:00:00+00:00".into(),
            message: "key a1b2c3d4e5f6a7b8".into(),
            signed: false,
        };
        assert_eq!(commit.kind(), PostKind::Key);
        assert_eq!(commit.display_message(), "a1b2c3d4e5f6a7b8");
    }

    #[test]
    fn follow_url_extracts_url() {
        let url = "https://example.com/bob.git";
        assert_eq!(follow_url(&format!("{FOLLOW_PREFIX}{url}")), Some(url));
        assert_eq!(follow_url(&format!("{FOLLOW_PREFIX}{url} ")), Some(url));
        assert_eq!(follow_url("follow "), None);
        assert_eq!(follow_url("hello world"), None);
    }

    #[test]
    fn embed_and_extract_signature_round_trips() {
        let payload = "tree 123\nparent 456\nauthor a <a@x>\ncommitter a <a@x>\n\nhello world\n";
        let signature = "ML-DSA+SHA3-256+BASE64::abcdef0123456789";
        let signed = embed_commit_signature(payload.as_bytes(), signature.as_bytes());
        let signed_str = String::from_utf8_lossy(&signed);
        assert!(signed_str.contains("gpgsig ML-DSA+SHA3-256+BASE64::abcdef0123456789"));

        let (extracted_payload, extracted_sig) =
            extract_commit_signature(&signed).expect("signature");
        assert_eq!(extracted_payload, payload.as_bytes());
        assert_eq!(extracted_sig, signature.as_bytes());
    }

    #[test]
    fn embed_and_extract_multiline_pgp_signature_round_trips() {
        // ASCII-armored OpenPGP signatures span several lines, including blank
        // ones. They must survive the gpgsig header round-trip byte-for-byte.
        let payload = "tree 123\n\nhello\n";
        let signature =
            "-----BEGIN PGP SIGNATURE-----\n\nabc123\n=def\n-----END PGP SIGNATURE-----\n";
        let signed = embed_commit_signature(payload.as_bytes(), signature.as_bytes());
        let (extracted_payload, extracted_sig) =
            extract_commit_signature(&signed).expect("signature");
        assert_eq!(extracted_payload, payload.as_bytes());
        assert_eq!(extracted_sig, signature.as_bytes());
    }

    #[test]
    fn embed_keeps_long_signature_on_one_line() {
        let payload = "tree 123\n\nhello\n";
        let long = "A".repeat(200);
        let signed = embed_commit_signature(payload.as_bytes(), long.as_bytes());
        let signed_str = String::from_utf8_lossy(&signed);
        // The signature is stored verbatim on the gpgsig line, no wrapping.
        assert!(signed_str.lines().nth(1).unwrap().starts_with("gpgsig "));
        assert_eq!(signed_str.lines().nth(1).unwrap().len(), 7 + 200);
        let (_, sig) = extract_commit_signature(&signed).expect("signature");
        assert_eq!(sig, long.as_bytes());
    }

    #[test]
    fn extract_signature_returns_none_when_unsigned() {
        let content = "tree 123\n\nhello\n";
        assert!(extract_commit_signature(content.as_bytes()).is_none());
    }

    #[test]
    fn mock_records_calls() {
        let mock = MockGit::with_commits(vec![sample_commit("hi")]);
        mock.init(Path::new("/tmp/repo")).unwrap();
        mock.set_remote(Path::new("/tmp/repo"), "pull", "push")
            .unwrap();
        mock.set_identity(Path::new("/tmp/repo"), "id123", "id123@tl")
            .unwrap();
        mock.add_submodule(
            Path::new("/tmp/repo"),
            "https://x.git",
            Path::new("FOLLOW/a"),
        )
        .unwrap();
        mock.commit(Path::new("/tmp/repo"), "follow https://x.git")
            .unwrap();
        mock.add(Path::new("/tmp/repo"), Path::new("ATTACH/x.txt"))
            .unwrap();
        let commits = mock.log(Path::new("/tmp/repo")).unwrap();
        assert_eq!(commits[0].message, "hi");
        assert!(mock.remote_has_head("https://x.git").unwrap());
        mock.pull(Path::new("/tmp/repo"), "https://pull.git")
            .unwrap();
        mock.submodule_update(Path::new("/tmp/repo")).unwrap();
        mock.reset_hard(Path::new("/tmp/repo")).unwrap();
        assert_eq!(
            mock.calls(),
            vec![
                "init:/tmp/repo",
                "set_remote:/tmp/repo:pull:push",
                "set_identity:/tmp/repo:id123:id123@tl",
                "add_submodule:/tmp/repo:https://x.git:FOLLOW/a",
                "commit:/tmp/repo:follow https://x.git",
                "add:/tmp/repo:ATTACH/x.txt",
                "remote_has_head:https://x.git",
                "pull:/tmp/repo:https://pull.git",
                "submodule_update:/tmp/repo",
                "reset_hard:/tmp/repo",
            ]
        );
    }
}
