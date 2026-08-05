//! Tracks which posts `tl list` has already printed.
//!
//! One `seen.txt` file **per repository** under the data directory holds the
//! message ids of every post the table view has rendered, so the next run can
//! tell new posts from already-seen ones and draw a separator line between
//! them. Because the state is keyed by repository name, `tl list --repo <name>`
//! keeps each repository's seen posts separate. The state lives outside any
//! git repository.

use std::collections::HashSet;
use std::path::PathBuf;

use anyhow::{Context, Result};

use crate::paths::Paths;

/// A per-repository set of message ids already printed by `tl list`.
pub struct Seen {
    repo: String,
    ids: HashSet<String>,
}

impl Seen {
    /// Load the seen set for a repository.
    ///
    /// A missing file (the first run) yields an empty set.
    ///
    /// # Arguments
    ///
    /// * `paths` — resolved filesystem layout.
    /// * `repo` — the repository name (each repository keeps its own state).
    ///
    /// # Returns
    ///
    /// The loaded set.
    pub fn load(paths: &Paths, repo: &str) -> Result<Seen> {
        let mut ids = HashSet::new();
        let path = file(paths, repo);
        if let Ok(raw) = std::fs::read_to_string(&path) {
            for line in raw.lines() {
                let id = line.trim();
                if !id.is_empty() {
                    ids.insert(id.to_string());
                }
            }
        }
        Ok(Seen {
            repo: repo.to_string(),
            ids,
        })
    }

    /// Whether a message id has never been printed by `tl list`.
    ///
    /// # Arguments
    ///
    /// * `message_id` — the post's unique message id.
    ///
    /// # Returns
    ///
    /// `true` when the post is new (not seen yet).
    pub fn is_new(&self, message_id: &str) -> bool {
        !self.ids.contains(message_id)
    }

    /// Record a message id as printed.
    ///
    /// # Arguments
    ///
    /// * `message_id` — the post's unique message id.
    pub fn mark(&mut self, message_id: &str) {
        self.ids.insert(message_id.to_string());
    }

    /// Persist the seen set to disk.
    ///
    /// # Arguments
    ///
    /// * `paths` — resolved filesystem layout.
    ///
    /// # Returns
    ///
    /// `Ok(())` when written.
    pub fn save(&self, paths: &Paths) -> Result<()> {
        let path = file(paths, &self.repo);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("cannot create state dir `{}`", parent.display()))?;
        }
        let mut ids: Vec<&String> = self.ids.iter().collect();
        ids.sort();
        let mut out = String::new();
        for id in ids {
            out.push_str(id);
            out.push('\n');
        }
        std::fs::write(&path, out).with_context(|| format!("cannot write `{}`", path.display()))?;
        Ok(())
    }
}

/// The seen-state file for a repository: `<data>/state/seen-<repo>.txt`.
///
/// # Arguments
///
/// * `paths` — resolved filesystem layout.
/// * `repo` — the repository name.
///
/// # Returns
///
/// The path of the per-repository `seen.txt` file.
fn file(paths: &Paths, repo: &str) -> PathBuf {
    paths
        .data_root
        .join("state")
        .join(format!("seen-{repo}.txt"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn paths_for(dir: &tempfile::TempDir) -> Paths {
        Paths::resolve(
            Some(&dir.path().join("data")),
            Some(&dir.path().join("cfg").join("tl.toml")),
        )
        .expect("paths")
    }

    #[test]
    fn load_empty_when_missing() {
        let dir = tempfile::tempdir().expect("tempdir");
        let paths = paths_for(&dir);
        let seen = Seen::load(&paths, "main").expect("load");
        // Nothing was printed before, so every message id is new.
        assert!(seen.is_new("id-1"));
        assert!(seen.is_new("id-2"));
    }

    #[test]
    fn round_trips_ids() {
        let dir = tempfile::tempdir().expect("tempdir");
        let paths = paths_for(&dir);
        let mut seen = Seen::load(&paths, "main").expect("load");
        assert!(seen.is_new("id-1"));
        seen.mark("id-1");
        seen.mark("id-2");
        seen.save(&paths).expect("save");

        let reloaded = Seen::load(&paths, "main").expect("load");
        assert!(!reloaded.is_new("id-1"));
        assert!(!reloaded.is_new("id-2"));
        assert!(reloaded.is_new("id-3"));
    }

    #[test]
    fn state_is_per_repository() {
        let dir = tempfile::tempdir().expect("tempdir");
        let paths = paths_for(&dir);
        let mut main = Seen::load(&paths, "main").expect("load");
        main.mark("id-1");
        main.save(&paths).expect("save");

        // The `work` repository has its own, empty state.
        let work = Seen::load(&paths, "work").expect("load");
        assert!(work.is_new("id-1"), "other repos must not share seen state");
    }

    #[test]
    fn file_lives_under_state_dir() {
        let dir = tempfile::tempdir().expect("tempdir");
        let paths = paths_for(&dir);
        let mut seen = Seen::load(&paths, "main").expect("load");
        seen.mark("id");
        seen.save(&paths).expect("save");
        assert!(paths
            .data_root
            .join("state")
            .join("seen-main.txt")
            .is_file());
    }
}
