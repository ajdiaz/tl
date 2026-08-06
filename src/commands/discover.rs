//! The `discover` command: traverse the follow graph of the active repository
//! and print a list of candidate repositories to follow.
//!
//! The traversal starts from the users the active repository already follows
//! (distance 1). Each followed repository's `.gitmodules` file lists the
//! repositories *it* follows (distance 2), whose own `.gitmodules` files list
//! distance-3 repositories, and so on — the whole follow tree up to an
//! optional `--depth` bound. Every repository visited is reported with its pull
//! URL, the last time it was updated (the author date of its newest commit) and
//! its distance from the local repository.
//!
//! Repositories that are already followed locally are read from their checked
//! out submodule directory; repositories reached at distance 2 or deeper are
//! fetched with a shallow clone into a temporary directory under the data root,
//! which is removed once the traversal finishes.

use std::collections::{HashSet, VecDeque};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use unicode_width::UnicodeWidthStr;

use crate::config::Config;
use crate::git::Git;
use crate::paths::Paths;

/// A repository found by the discovery traversal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Discovered {
    /// The pull URL of the repository.
    pub url: String,
    /// The author date (`%aI`) of the repository's newest commit, when it is
    /// reachable; `None` for empty or unreachable repositories.
    pub last_update: Option<String>,
    /// The follow level: `1` is a direct follow, `2` a follow of a follow, and
    /// so on.
    pub distance: usize,
}

/// Traverse the follow graph of the active repository and collect candidates.
///
/// The graph is explored breadth-first starting from the users the active
/// repository follows (distance 1). For each repository its `.gitmodules` is
/// read to discover the repositories it follows, which are enqueued at the next
/// distance. Each repository is visited once (the first time it is seen), so
/// cycles in the follow graph do not loop forever.
///
/// A repository already followed locally is inspected through its checked-out
/// submodule directory; any other repository is shallow-cloned into a temporary
/// directory under the data root (removed before returning) so its `.gitmodules`
/// and last update can be read.
///
/// # Arguments
///
/// * `git` — the git backend.
/// * `paths` — resolved filesystem layout.
/// * `config` — the configuration holding the active repository's follows.
/// * `repo` — the active repository name.
/// * `depth` — the maximum distance to traverse; `None` walks the whole tree.
///
/// # Returns
///
/// The discovered repositories, sorted by distance then URL.
pub fn discover(
    git: &dyn Git,
    paths: &Paths,
    config: &Config,
    repo: &str,
    depth: Option<usize>,
) -> Result<Vec<Discovered>> {
    let repo_cfg = config
        .repo(repo)
        .with_context(|| format!("repository `{repo}` not found"))?;
    let mut cloned: Vec<PathBuf> = Vec::new();
    let result = discover_inner(
        git,
        paths,
        repo,
        repo_cfg.following.values(),
        depth,
        &mut cloned,
    );
    for dir in cloned {
        let _ = std::fs::remove_dir_all(dir);
    }
    result
}

/// The traversal itself, keeping the temporary-clone cleanup out of the way.
fn discover_inner<'a>(
    git: &dyn Git,
    paths: &Paths,
    repo: &str,
    seeds: impl Iterator<Item = &'a String>,
    depth: Option<usize>,
    cloned: &mut Vec<PathBuf>,
) -> Result<Vec<Discovered>> {
    let mut seen = HashSet::new();
    let mut found = Vec::new();
    let mut frontier: VecDeque<(String, usize)> = seeds.map(|url| (url.clone(), 1)).collect();

    while let Some((url, distance)) = frontier.pop_front() {
        if !seen.insert(url.clone()) {
            continue;
        }
        let last_update = match locate_repo_dir(git, paths, repo, &url, cloned)? {
            Some(dir) => {
                    let update = git.last_commit_date(&dir).ok().flatten();
                    if depth.is_none_or(|max| distance < max) {
                    for child in read_gitmodules(&dir)? {
                        frontier.push_back((child, distance + 1));
                    }
                }
                update
            }
            // Unreachable repository: still a candidate, but its last
            // update is unknown and its own follows cannot be read.
            None => None,
        };
        found.push(Discovered {
            url,
            last_update,
            distance,
        });
    }

    found.sort_by(|a, b| a.distance.cmp(&b.distance).then_with(|| a.url.cmp(&b.url)));
    Ok(found)
}

/// Resolve a repository URL to a directory that can be inspected locally.
///
/// Priority: a followed submodule that is checked out under the active
/// timeline's `FOLLOW/` directory, then a URL that is itself a local directory
/// (a plain path or `file://` URL), then a shallow clone into a temporary
/// directory under the data root (recorded in `cloned` for later cleanup).
/// Returns `None` when the repository cannot be inspected at all.
///
/// # Arguments
///
/// * `git` — the git backend used to clone remote repositories.
/// * `paths` — resolved filesystem layout.
/// * `repo` — the active repository name (its `FOLLOW/` directory holds the
///   checked-out submodules).
/// * `url` — the repository's pull URL.
/// * `cloned` — scratch list of temporary clone directories to clean up.
///
/// # Returns
///
/// The directory to inspect, or `None` when the repository is unreachable.
fn locate_repo_dir(
    git: &dyn Git,
    paths: &Paths,
    repo: &str,
    url: &str,
    cloned: &mut Vec<PathBuf>,
) -> Result<Option<PathBuf>> {
    // Already followed: use the checked-out submodule (fastest, offline).
    let submodule = paths.follow(repo).join(crate::ids::user_id(url));
    if submodule.join(".git").exists() {
        return Ok(Some(submodule));
    }

    // A local directory: readable directly, no clone needed.
    if let Some(path) = local_repo_path(url) {
        return Ok(Some(path));
    }

    // Anything else: shallow-clone into a temporary directory.
    let tmp = paths
        .data_root
        .join("tmp")
        .join(format!("discover-{}", crate::ids::user_id(url)));
    match git.clone_repo(url, &tmp) {
        Ok(()) => {
            cloned.push(tmp.clone());
            Ok(Some(tmp))
        }
        Err(_) => Ok(None),
    }
}

/// Interpret a URL as a local directory path when it points at one.
///
/// Both plain paths and `file://` URLs are recognized. `None` is returned for
/// non-local URLs (e.g. `https://…`) and for paths that do not exist.
///
/// # Arguments
///
/// * `url` — the repository's pull URL.
///
/// # Returns
///
/// The local directory, when the URL refers to one.
fn local_repo_path(url: &str) -> Option<PathBuf> {
    let raw = url.strip_prefix("file://").unwrap_or(url);
    let path = PathBuf::from(raw);
    if path.is_dir() {
        Some(path)
    } else {
        None
    }
}

/// Read the URLs of the repositories recorded in a repository's `.gitmodules`.
///
/// Each `[submodule "<name>"]` section's `url` entry names a repository that
/// the owning repository follows. A missing or malformed file yields an empty
/// list.
///
/// # Arguments
///
/// * `dir` — the repository directory.
///
/// # Returns
///
/// The followed URLs.
pub fn read_gitmodules(dir: &Path) -> Result<Vec<String>> {
    let raw = match std::fs::read_to_string(dir.join(".gitmodules")) {
        Ok(raw) => raw,
        Err(_) => return Ok(Vec::new()),
    };
    Ok(parse_gitmodules(&raw))
}

/// Parse submodule URLs out of a `.gitmodules` file.
///
/// # Arguments
///
/// * `text` — the raw `.gitmodules` content.
///
/// # Returns
///
/// The `url` value of every `[submodule "<name>"]` section.
pub fn parse_gitmodules(text: &str) -> Vec<String> {
    let mut urls = Vec::new();
    let mut in_submodule = false;
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('[') && line.ends_with(']') {
            in_submodule = line.starts_with("[submodule");
            continue;
        }
        if in_submodule {
            if let Some((key, value)) = line.split_once('=') {
                if key.trim() == "url" {
                    urls.push(value.trim().trim_matches('"').to_string());
                }
            }
        }
    }
    urls
}

/// Format an optional ISO 8601 date for display, or `-` when it is unknown.
///
/// # Arguments
///
/// * `iso` — the author date of the newest commit, or `None`.
/// * `format` — the `strftime`-style format to render with.
///
/// # Returns
///
/// The formatted date, or `-` for unknown dates.
fn render_date(iso: Option<&str>, format: &str) -> String {
    match iso {
        Some(iso) => crate::commands::list::format_date(iso, format),
        None => "-".to_string(),
    }
}

/// Render the discovered repositories as an aligned table.
///
/// The table has a header row and one row per repository: URL, last update and
/// distance, padded to the widest value of each column.
///
/// # Arguments
///
/// * `rows` — the discovered repositories.
/// * `date_format` — the `strftime`-style format for dates.
///
/// # Returns
///
/// The rendered lines.
pub fn render(rows: &[Discovered], date_format: &str) -> Vec<String> {
    if rows.is_empty() {
        return Vec::new();
    }
    let header_url = "URL";
    let header_date = "LAST UPDATED";
    let header_dist = "DIST";
    let url_w = rows
        .iter()
        .map(|r| r.url.width())
        .chain([header_url.width()])
        .max()
        .unwrap_or(0);
    let date_w = rows
        .iter()
        .map(|r| render_date(r.last_update.as_deref(), date_format).width())
        .chain([header_date.width()])
        .max()
        .unwrap_or(0);
    let mut lines = Vec::with_capacity(rows.len() + 1);
    lines.push(format!(
        "{:<url_w$}  {:<date_w$}  {header_dist}",
        header_url, header_date
    ));
    for row in rows {
        lines.push(format!(
            "{:<url_w$}  {:<date_w$}  {}",
            row.url,
            render_date(row.last_update.as_deref(), date_format),
            row.distance
        ));
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::git::MockGit;
    use tempfile::tempdir;

    /// Build paths and a config where `main` follows `bob` (a real directory
    /// checked out as a submodule under `FOLLOW/<id>`).
    fn setup() -> (Paths, Config, tempfile::TempDir, PathBuf) {
        let dir = tempdir().expect("tempdir");
        let paths = Paths::resolve(
            Some(&dir.path().join("data")),
            Some(&dir.path().join("cfg").join("tl.toml")),
        )
        .expect("paths");
        let mut config = Config::default();
        config.add_repo("main", "p", "u").expect("add");

        // The followed user `bob` lives at `FOLLOW/<sha3(bob url)>`.
        let bob_url = "https://example.com/bob.git";
        let bob_id = crate::ids::user_id(bob_url);
        let bob_dir = paths.follow("main").join(&bob_id);
        std::fs::create_dir_all(&bob_dir).expect("mkdir");
        std::fs::create_dir_all(bob_dir.join(".git")).expect("mkdir .git");
        config
            .repo_mut("main")
            .expect("repo")
            .add_following(&bob_id, bob_url);
        (paths, config, dir, bob_dir)
    }

    fn write_gitmodules(dir: &Path, urls: &[&str]) {
        let mut text = String::new();
        for url in urls {
            let id = crate::ids::user_id(url);
            text.push_str(&format!(
                "[submodule \"{id}\"]\n\tpath = FOLLOW/{id}\n\turl = {url}\n\n"
            ));
        }
        std::fs::write(dir.join(".gitmodules"), text).expect("write .gitmodules");
    }

    #[test]
    fn parses_submodule_urls() {
        let text = "[submodule \"abc\"]\n\tpath = FOLLOW/abc\n\turl = https://example.com/a.git\n\
                    [submodule \"def\"]\n\tpath = FOLLOW/def\n\turl = https://example.com/b.git\n";
        assert_eq!(
            parse_gitmodules(text),
            vec![
                "https://example.com/a.git".to_string(),
                "https://example.com/b.git".to_string()
            ]
        );
    }

    #[test]
    fn parses_ignores_non_submodule_sections() {
        let text = "[submodule \"abc\"]\n\turl = https://example.com/a.git\n\
                    [core]\n\turl = not-a-repo\n";
        assert_eq!(
            parse_gitmodules(text),
            vec!["https://example.com/a.git".to_string()]
        );
    }

    #[test]
    fn discovers_direct_follows() {
        let (paths, config, _dir, bob_dir) = setup();
        let git = MockGit::with_last_commit_date(&bob_dir, Some("2026-01-02T10:00:00+00:00"));
        let found = discover(&git, &paths, &config, "main", None).expect("discover");
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].url, "https://example.com/bob.git");
        assert_eq!(found[0].distance, 1);
        assert_eq!(
            found[0].last_update.as_deref(),
            Some("2026-01-02T10:00:00+00:00")
        );
    }

    #[test]
    fn discovers_follows_of_follows() {
        let (paths, config, _dir, bob_dir) = setup();
        write_gitmodules(&bob_dir, &["https://example.com/carol.git"]);
        let carol_id = crate::ids::user_id("https://example.com/carol.git");
        let carol_dir = paths
            .data_root
            .join("tmp")
            .join(format!("discover-{carol_id}"));
        std::fs::create_dir_all(&carol_dir).expect("mkdir carol");
        write_gitmodules(&carol_dir, &[]);

        let git = MockGit::with_last_commit_date(&carol_dir, Some("2026-01-01T00:00:00+00:00"));
        // The temp clone dir is pre-created so the mock does not need to clone.
        let found = discover(&git, &paths, &config, "main", None).expect("discover");
        assert_eq!(found.len(), 2);
        assert_eq!(found[0].url, "https://example.com/bob.git");
        assert_eq!(found[0].distance, 1);
        assert_eq!(found[1].url, "https://example.com/carol.git");
        assert_eq!(found[1].distance, 2);
    }

    #[test]
    fn depth_bounds_the_traversal() {
        let (paths, config, _dir, bob_dir) = setup();
        write_gitmodules(&bob_dir, &["https://example.com/carol.git"]);
        let found =
            discover(&git_of(&bob_dir), &paths, &config, "main", Some(1)).expect("discover");
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].url, "https://example.com/bob.git");
    }

    #[test]
    fn cycles_are_not_revisited() {
        // Bob follows Carol and Carol follows Bob: the traversal must visit
        // each repository once.
        let (paths, config, _dir, bob_dir) = setup();
        write_gitmodules(&bob_dir, &["https://example.com/carol.git"]);
        let carol_id = crate::ids::user_id("https://example.com/carol.git");
        let carol_dir = paths
            .data_root
            .join("tmp")
            .join(format!("discover-{carol_id}"));
        std::fs::create_dir_all(&carol_dir).expect("mkdir carol");
        write_gitmodules(&carol_dir, &["https://example.com/bob.git"]);

        let found = discover(&git_of(&bob_dir), &paths, &config, "main", None).expect("discover");
        assert_eq!(found.len(), 2);
        assert_eq!(found[0].distance, 1);
        assert_eq!(found[1].distance, 2);
    }

    #[test]
    fn renders_aligned_table() {
        let rows = vec![
            Discovered {
                url: "https://example.com/bob.git".into(),
                last_update: Some("2026-01-02T10:00:00+00:00".into()),
                distance: 1,
            },
            Discovered {
                url: "https://example.com/carol.git".into(),
                last_update: None,
                distance: 2,
            },
        ];
        let lines = render(&rows, "%Y-%m-%d %H:%M:%S");
        assert_eq!(lines.len(), 3);
        assert!(lines[0].starts_with("URL "), "header:\n{lines:?}");
        assert!(lines[1].contains("https://example.com/bob.git"));
        assert!(lines[1].contains("2026-01-02 10:00:00"));
        assert!(lines[1].trim_end().ends_with("1"), "row:\n{}", lines[1]);
        assert!(lines[2].trim_end().ends_with("2"), "row:\n{}", lines[2]);
        assert!(lines[2].contains("  -  "), "unknown date:\n{}", lines[2]);
    }

    #[test]
    fn renders_nothing_when_empty() {
        assert!(render(&[], "%Y-%m-%d").is_empty());
    }

    /// A mock seeded with last-commit dates for the given dirs.
    fn git_of(bob_dir: &Path) -> MockGit {
        MockGit::with_last_commit_date(bob_dir, Some("2026-01-02T10:00:00+00:00"))
    }
}
