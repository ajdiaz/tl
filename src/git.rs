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
//! * `git submodule add` — register a followed user under `FOLLOW/<id>`.
//! * `git log` — enumerate posts (commits).

use std::path::Path;
use std::process::{Command, Output};
use std::sync::{Arc, Mutex};

use anyhow::Result;
use thiserror::Error;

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

    /// Register `path` as a submodule pointing at `url` inside repository `dir`.
    fn add_submodule(&self, dir: &Path, url: &str, path: &Path) -> Result<(), GitError>;

    /// Enumerate the commits of the repository at `dir`, newest first.
    fn log(&self, dir: &Path) -> Result<Vec<Commit>, GitError>;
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

    fn add_submodule(&self, dir: &Path, url: &str, path: &Path) -> Result<(), GitError> {
        let path_str = path.to_str().ok_or_else(|| {
            GitError::Command(format!("submodule path `{}` is not UTF-8", path.display()))
        })?;
        // Allow `file://` and local-path URLs so `tl follow` works with local
        // repositories (and tests never need the network).
        self.run(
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
        )?;
        Ok(())
    }

    fn log(&self, dir: &Path) -> Result<Vec<Commit>, GitError> {
        let fmt = "--format=%H\x1f%an\x1f%aI\x1f%s";
        let out = self.stdout(dir, &["log", fmt])?;
        Ok(parse_log(&out))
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
/// [`MockGit::with_commits`].
#[derive(Debug, Default, Clone)]
pub struct MockGit {
    calls: Arc<Mutex<Vec<String>>>,
    commits: Arc<Mutex<Vec<Commit>>>,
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

    fn add_submodule(&self, dir: &Path, url: &str, path: &Path) -> Result<(), GitError> {
        self.calls.lock().unwrap().push(format!(
            "add_submodule:{}:{}:{}",
            dir.display(),
            url,
            path.display()
        ));
        Ok(())
    }

    fn log(&self, _dir: &Path) -> Result<Vec<Commit>, GitError> {
        Ok(self.commits.lock().unwrap().clone())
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
    fn mock_records_calls() {
        let mock = MockGit::with_commits(vec![sample_commit("hi")]);
        mock.init(Path::new("/tmp/repo")).unwrap();
        mock.set_remote(Path::new("/tmp/repo"), "pull", "push")
            .unwrap();
        mock.add_submodule(
            Path::new("/tmp/repo"),
            "https://x.git",
            Path::new("FOLLOW/a"),
        )
        .unwrap();
        let commits = mock.log(Path::new("/tmp/repo")).unwrap();
        assert_eq!(commits[0].message, "hi");
        assert_eq!(
            mock.calls(),
            vec![
                "init:/tmp/repo",
                "set_remote:/tmp/repo:pull:push",
                "add_submodule:/tmp/repo:https://x.git:FOLLOW/a",
            ]
        );
    }
}
