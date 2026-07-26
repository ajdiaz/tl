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

use std::fmt;
use std::path::Path;
use std::process::{Command, Output};
use std::sync::{Arc, Mutex};

use anyhow::Result;
use thiserror::Error;

/// The prefix marking a commit subject as a reply.
pub const REPLY_PREFIX: &str = "reply ";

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
}

impl PostKind {
    /// Infer the message kind from its commit subject.
    ///
    /// Follows are committed with a subject of the form `follow <url>` and
    /// replies with `reply <id> <text>`, so any subject starting with those
    /// prefixes gets the matching kind; everything else is a post.
    ///
    /// # Arguments
    ///
    /// * `message` — the commit subject.
    ///
    /// # Returns
    ///
    /// The inferred [`PostKind`].
    pub fn from_message(message: &str) -> Self {
        if message.starts_with("follow ") {
            PostKind::Follow
        } else if message.starts_with(REPLY_PREFIX) {
            PostKind::Reply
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
    /// returns just the reply text. For every other kind the full subject is
    /// returned.
    ///
    /// # Returns
    ///
    /// The display text of the message.
    pub fn display_message(&self) -> &str {
        reply_text(&self.message).unwrap_or(&self.message)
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

    /// Discard all uncommitted changes in the repository at `dir`, resetting
    /// the working tree and index to the last commit.
    fn reset_hard(&self, dir: &Path) -> Result<(), GitError>;

    /// Enumerate the commits of the repository at `dir`, newest first.
    fn log(&self, dir: &Path) -> Result<Vec<Commit>, GitError>;

    /// Fetch and integrate new commits from `url` into the repository at `dir`.
    ///
    /// Uses a rebase so the timeline history stays linear and no "merge"
    /// pseudo-post is created.
    fn pull(&self, dir: &Path, url: &str) -> Result<(), GitError>;

    /// Update every followed submodule of the repository at `dir` to the
    /// newest commit available on its remote.
    fn submodule_update(&self, dir: &Path) -> Result<(), GitError>;

    /// Check whether `url` points to a repository that has at least one commit
    /// (a resolvable `HEAD`).
    fn remote_has_head(&self, url: &str) -> Result<bool, GitError>;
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
        // A repository with no commits yet has no HEAD; treat it as empty
        // instead of letting `git log` fail.
        if self
            .stdout(dir, &["rev-parse", "--verify", "HEAD"])
            .is_err()
        {
            return Ok(Vec::new());
        }
        let fmt = "--format=%H\x1f%an\x1f%aI\x1f%s";
        let out = self.stdout(dir, &["log", fmt])?;
        Ok(parse_log(&out))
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

    fn remote_has_head(&self, url: &str) -> Result<bool, GitError> {
        // `ls-remote` does not need a repository working directory, but the
        // runner requires a valid one.
        let out = self.stdout(Path::new("."), &["ls-remote", url, "HEAD"])?;
        Ok(!out.trim().is_empty())
    }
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
            })
        })
        .collect()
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
    remote_has_head: Arc<Mutex<bool>>,
}

impl Default for MockGit {
    /// [`Git::remote_has_head`] defaults to `true`.
    fn default() -> Self {
        Self {
            calls: Arc::new(Mutex::new(Vec::new())),
            commits: Arc::new(Mutex::new(Vec::new())),
            remote_has_head: Arc::new(Mutex::new(true)),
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

    fn reset_hard(&self, dir: &Path) -> Result<(), GitError> {
        self.calls
            .lock()
            .unwrap()
            .push(format!("reset_hard:{}", dir.display()));
        Ok(())
    }

    fn log(&self, _dir: &Path) -> Result<Vec<Commit>, GitError> {
        Ok(self.commits.lock().unwrap().clone())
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

    fn remote_has_head(&self, url: &str) -> Result<bool, GitError> {
        self.calls
            .lock()
            .unwrap()
            .push(format!("remote_has_head:{url}"));
        Ok(*self.remote_has_head.lock().unwrap())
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
    fn post_kind_infers_from_subject() {
        assert_eq!(
            PostKind::from_message("follow https://example.com/bob.git"),
            PostKind::Follow
        );
        assert_eq!(
            PostKind::from_message("reply abc123:def456 nice point"),
            PostKind::Reply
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
        };
        let post = Commit {
            hash: "h2".into(),
            author: "a".into(),
            date: "2026-01-01T10:00:00+00:00".into(),
            message: "a normal post".into(),
        };
        let reply = Commit {
            hash: "h3".into(),
            author: "a".into(),
            date: "2026-01-01T10:00:00+00:00".into(),
            message: "reply abc123:def456 thanks!".into(),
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
    fn display_message_hides_reply_link() {
        let id = message_id("https://example.com/a.git", "abc123");
        let reply = Commit {
            hash: "h3".into(),
            author: "a".into(),
            date: "2026-01-01T10:00:00+00:00".into(),
            message: format!("{REPLY_PREFIX}{id} nice one"),
        };
        let post = Commit {
            hash: "h2".into(),
            author: "a".into(),
            date: "2026-01-01T10:00:00+00:00".into(),
            message: "a normal post".into(),
        };
        assert_eq!(reply.display_message(), "nice one");
        assert_eq!(post.display_message(), "a normal post");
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
