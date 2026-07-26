//! The `git` command: run raw git commands inside the active repository's
//! timeline.
//!
//! Every argument after `tl git` is passed straight to `git` with the timeline
//! repository as the working directory, so `tl git log --oneline` behaves like
//! `cd <timeline> && git log --oneline`. The output and exit code of `git` are
//! propagated unchanged, which makes the command useful for inspecting or
//! repairing the underlying repository.

use std::process::{Command, ExitCode, ExitStatus};

use anyhow::{bail, Result};

use crate::paths::Paths;

/// Run a raw `git` command in the active repository's timeline.
///
/// # Arguments
///
/// * `paths` — resolved filesystem layout.
/// * `repo` — the name of the repository to operate on.
/// * `args` — the raw arguments passed through to `git`.
///
/// # Returns
///
/// The exit code reported by `git`, so scripts can chain commands reliably.
pub fn run(paths: &Paths, repo: &str, args: &[String]) -> Result<ExitCode> {
    let timeline = paths.timeline(repo);
    if !timeline.exists() {
        bail!(
            "no timeline found for repository `{repo}` at `{}`; run `tl create` first",
            timeline.display()
        );
    }

    let status = Command::new("git")
        .current_dir(&timeline)
        .args(args)
        .status()?;
    Ok(exit_code(status))
}

/// Convert a git [`ExitStatus`] into an [`ExitCode`].
///
/// A successful exit maps to [`ExitCode::SUCCESS`]; any other exit code is
/// preserved. Processes killed by a signal map to [`ExitCode::FAILURE`].
///
/// # Arguments
///
/// * `status` — the status of the spawned `git` process.
///
/// # Returns
///
/// The equivalent [`ExitCode`].
pub fn exit_code(status: ExitStatus) -> ExitCode {
    match status.code() {
        Some(0) => ExitCode::SUCCESS,
        Some(code) => ExitCode::from(code as u8),
        None => ExitCode::FAILURE,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    use std::os::unix::process::ExitStatusExt;

    #[cfg(unix)]
    #[test]
    fn exit_code_maps_success() {
        let status = ExitStatus::from_raw(0);
        assert_eq!(exit_code(status), ExitCode::SUCCESS);
    }

    #[cfg(unix)]
    #[test]
    fn exit_code_preserves_failure() {
        let status = ExitStatus::from_raw(1);
        assert_eq!(exit_code(status), ExitCode::from(1));
    }

    #[cfg(unix)]
    #[test]
    fn exit_code_maps_signal_to_failure() {
        let status = ExitStatus::from_raw(-1);
        assert_eq!(exit_code(status), ExitCode::FAILURE);
    }

    #[test]
    fn git_command_requires_timeline() {
        let dir = tempfile::tempdir().expect("tempdir");
        let paths = Paths::resolve(
            Some(&dir.path().join("data")),
            Some(&dir.path().join("cfg").join("tl.toml")),
        )
        .expect("paths");
        let err = run(&paths, "main", &["log".to_string()]).unwrap_err();
        assert!(err.to_string().contains("run `tl create`"));
    }
}
