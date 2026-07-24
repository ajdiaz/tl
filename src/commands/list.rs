//! The `list` command: render the aggregated timeline.
//!
//! Collects commits from the local user's timeline plus, unless restricted, from
//! every followed submodule under `FOLLOW/`, then prints them newest-first.

use std::path::Path;

use anyhow::{bail, Context, Result};

use crate::config::Config;
use crate::git::{Commit, Git};
use crate::paths::Paths;

/// Default `strftime` format for post dates: `YYYY-mm-dd HH:MM:ss`.
pub const DEFAULT_DATE_FORMAT: &str = "%Y-%m-%d %H:%M:%S";

/// Resolve the effective date format for a `list` run.
///
/// The CLI `--date-format` flag wins over the config file value, which in turn
/// wins over the [`DEFAULT_DATE_FORMAT`].
///
/// # Arguments
///
/// * `cli` — the format given on the command line, if any.
/// * `config` — the configuration holding a possible `list.date_format`.
///
/// # Returns
///
/// The effective format string.
pub fn resolve_date_format(cli: Option<&str>, config: &Config) -> String {
    cli.or_else(|| config.date_format())
        .unwrap_or(DEFAULT_DATE_FORMAT)
        .to_string()
}

/// Format an ISO 8601 date string with a `strftime` format.
///
/// The commit dates produced by the git backend use the `%aI` (author date)
/// ISO 8601 representation. When the string cannot be parsed the input is
/// returned unchanged.
///
/// # Arguments
///
/// * `iso` — an ISO 8601 date string.
/// * `format` — the `strftime`-style format to render with.
///
/// # Returns
///
/// The formatted date, or `iso` unchanged when it is not parseable.
pub fn format_date(iso: &str, format: &str) -> String {
    match chrono::DateTime::parse_from_rfc3339(iso) {
        Ok(dt) => dt.format(format).to_string(),
        Err(_) => iso.to_string(),
    }
}

/// A single rendered post with its origin label.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Post {
    /// Display name of the timeline the post comes from.
    pub source: String,
    /// The underlying commit.
    pub commit: Commit,
}

/// Render a repository's timeline.
///
/// # Arguments
///
/// * `git` — the git backend to operate on.
/// * `paths` — resolved filesystem layout.
/// * `config` — configuration used to resolve display names.
/// * `repo` — the name of the repository to list.
/// * `limit` — maximum number of posts to print (`None` means all).
/// * `user_only` — when `true`, only the local user's posts are listed.
/// * `reverse` — when `true`, print oldest posts first.
///
/// # Returns
///
/// The collected posts in display order.
pub fn run(
    git: &dyn Git,
    paths: &Paths,
    config: &Config,
    repo: &str,
    limit: Option<usize>,
    user_only: bool,
    reverse: bool,
) -> Result<Vec<Post>> {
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

    let mut posts = collect_posts(git, paths, repo_cfg, user_only, repo)?;
    posts.sort_by(|a, b| b.commit.date.cmp(&a.commit.date));
    if reverse {
        posts.reverse();
    }
    if let Some(n) = limit {
        posts.truncate(n);
    }
    Ok(posts)
}

/// Collect all posts from a repository's timeline and its followed users.
///
/// # Arguments
///
/// * `git` — the git backend.
/// * `paths` — resolved filesystem layout.
/// * `repo_cfg` — the active repository's configuration.
/// * `user_only` — when `true`, skip followed timelines.
/// * `repo` — the repository name (used as the local source label).
///
/// # Returns
///
/// The collected (unsorted) posts.
fn collect_posts(
    git: &dyn Git,
    paths: &Paths,
    repo_cfg: &crate::config::Repo,
    user_only: bool,
    repo: &str,
) -> Result<Vec<Post>> {
    let mut posts = Vec::new();
    for commit in git.log(&paths.timeline(repo))? {
        posts.push(Post {
            source: repo.to_string(),
            commit,
        });
    }

    if !user_only {
        for dir in list_followed(&paths.follow(repo))? {
            let id = dir
                .file_name()
                .and_then(|s| s.to_str())
                .context("non-UTF-8 submodule folder name")?
                .to_string();
            let source = repo_cfg.display_name(&id);
            for commit in git.log(&dir)? {
                posts.push(Post {
                    source: source.clone(),
                    commit,
                });
            }
        }
    }
    Ok(posts)
}

/// List the followed submodule directories under `FOLLOW/`.
///
/// Returns an empty list when the folder does not exist yet.
///
/// # Arguments
///
/// * `follow_dir` — the `FOLLOW/` directory path.
///
/// # Returns
///
/// The directories directly inside `follow_dir`.
fn list_followed(follow_dir: &Path) -> Result<Vec<std::path::PathBuf>> {
    let mut dirs = Vec::new();
    if let Ok(entries) = std::fs::read_dir(follow_dir) {
        for entry in entries {
            let entry = entry.context("cannot read FOLLOW entry")?;
            if entry.path().is_dir() {
                dirs.push(entry.path());
            }
        }
    }
    Ok(dirs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::git::MockGit;
    use tempfile::tempdir;

    fn commit(day: &str, msg: &str) -> Commit {
        Commit {
            hash: format!("h-{day}"),
            author: "a".into(),
            date: format!("2026-01-{day}T10:00:00+00:00"),
            message: msg.into(),
        }
    }

    fn setup(followed: Vec<&str>) -> (Paths, Config, tempfile::TempDir) {
        let dir = tempdir().expect("tempdir");
        let paths = Paths::resolve(
            Some(&dir.path().join("data")),
            Some(&dir.path().join("cfg").join("tl.toml")),
        )
        .expect("paths");
        std::fs::create_dir_all(paths.timeline("main")).expect("mkdir");
        std::fs::create_dir_all(paths.follow("main")).expect("mkdir");
        let mut config = Config::default();
        config.add_repo("main", "p", "u").expect("add");
        for (i, url) in followed.iter().enumerate() {
            let id = crate::ids::user_id(url);
            std::fs::create_dir_all(paths.follow("main").join(&id)).expect("mkdir");
            let repo = config.repo_mut("main").expect("repo");
            repo.add_following(&id, url);
            repo.set_alias(&id, &format!("user{i}"));
        }
        (paths, config, dir)
    }

    #[test]
    fn list_merges_and_sorts_newest_first() {
        let (paths, config, _dir) = setup(vec!["https://u1.git", "https://u2.git"]);
        let git =
            MockGit::with_commits(vec![commit("01", "oldest-own"), commit("03", "newest-own")]);
        // MockGit returns the same commits for every repo, so the ordering test
        // is driven by the date sort alone.
        let posts = run(&git, &paths, &config, "main", None, false, false).expect("run");
        assert!(posts[0].commit.date >= posts.last().unwrap().commit.date);
        assert!(posts.len() >= 4);
    }

    #[test]
    fn list_user_only_skips_followed() {
        let (paths, config, _dir) = setup(vec!["https://u1.git"]);
        let git = MockGit::with_commits(vec![commit("02", "mine")]);
        let posts = run(&git, &paths, &config, "main", None, true, false).expect("run");
        assert!(posts.iter().all(|p| p.source == "main"));
    }

    #[test]
    fn list_limit_truncates() {
        let (paths, config, _dir) = setup(vec!["https://u1.git"]);
        let git = MockGit::with_commits(vec![
            commit("01", "a"),
            commit("02", "b"),
            commit("03", "c"),
        ]);
        let posts = run(&git, &paths, &config, "main", Some(2), false, false).expect("run");
        assert_eq!(posts.len(), 2);
    }

    #[test]
    fn list_reverse_flips_order() {
        let (paths, config, _dir) = setup(vec![]);
        let git = MockGit::with_commits(vec![commit("01", "a"), commit("03", "c")]);
        let posts = run(&git, &paths, &config, "main", None, false, true).expect("run");
        assert_eq!(posts[0].commit.date, "2026-01-01T10:00:00+00:00");
        assert_eq!(posts[1].commit.date, "2026-01-03T10:00:00+00:00");
    }

    #[test]
    fn list_uses_aliases_for_sources() {
        let (paths, config, _dir) = setup(vec!["https://u1.git"]);
        let git = MockGit::with_commits(vec![commit("02", "hi")]);
        let posts = run(&git, &paths, &config, "main", None, false, false).expect("run");
        assert!(posts.iter().any(|p| p.source == "user0"));
        assert!(posts.iter().any(|p| p.source == "main"));
    }

    #[test]
    fn list_requires_timeline() {
        let dir = tempdir().expect("tempdir");
        let paths = Paths::resolve(
            Some(&dir.path().join("data")),
            Some(&dir.path().join("cfg").join("tl.toml")),
        )
        .expect("paths");
        let git = MockGit::new();
        let mut config = Config::default();
        config.add_repo("main", "p", "u").expect("add");
        let err = run(&git, &paths, &config, "main", None, false, false).unwrap_err();
        assert!(err.to_string().contains("run `tl create`"));
    }

    #[test]
    fn list_requires_repo_in_config() {
        let dir = tempdir().expect("tempdir");
        let paths = Paths::resolve(
            Some(&dir.path().join("data")),
            Some(&dir.path().join("cfg").join("tl.toml")),
        )
        .expect("paths");
        std::fs::create_dir_all(paths.timeline("main")).expect("mkdir");
        let git = MockGit::new();
        let config = Config::default();
        let err = run(&git, &paths, &config, "main", None, false, false).unwrap_err();
        assert!(err.to_string().contains("not found in the config"));
    }

    #[test]
    fn format_date_defaults_to_readable() {
        assert_eq!(
            format_date("2026-01-02T13:04:05+00:00", DEFAULT_DATE_FORMAT),
            "2026-01-02 13:04:05"
        );
    }

    #[test]
    fn format_date_honours_custom_format() {
        assert_eq!(
            format_date("2026-01-02T13:04:05+00:00", "%d/%m/%Y"),
            "02/01/2026"
        );
    }

    #[test]
    fn format_date_preserves_timezone() {
        assert_eq!(
            format_date("2026-01-02T13:04:05+02:00", DEFAULT_DATE_FORMAT),
            "2026-01-02 13:04:05"
        );
    }

    #[test]
    fn format_date_falls_back_on_unparseable_input() {
        assert_eq!(format_date("not-a-date", DEFAULT_DATE_FORMAT), "not-a-date");
    }

    #[test]
    fn resolve_date_format_prioritises_cli() {
        let mut config = Config::default();
        config.list.date_format = Some("%Y/%m/%d".into());
        assert_eq!(resolve_date_format(Some("%H:%M"), &config), "%H:%M");
    }

    #[test]
    fn resolve_date_format_falls_back_to_config() {
        let mut config = Config::default();
        config.list.date_format = Some("%Y/%m/%d".into());
        assert_eq!(resolve_date_format(None, &config), "%Y/%m/%d");
    }

    #[test]
    fn resolve_date_format_defaults_when_unset() {
        assert_eq!(
            resolve_date_format(None, &Config::default()),
            DEFAULT_DATE_FORMAT
        );
    }
}
