//! Internal cache for data that must never be stored in a timeline.
//!
//! The plaintext of sent direct messages is cached here, outside any git
//! repository, so `tl list` can show the sender their own words. The sender
//! holds no private key for the recipient's message, so without this cache the
//! message could only be displayed as ciphertext. The plaintext is the
//! sender's own input and never leaves the tl data directory; the timeline
//! commits carry only the ciphertext.

use std::path::PathBuf;

use anyhow::{Context, Result};

use crate::paths::Paths;

/// The directory holding the cached plaintext of sent direct messages.
///
/// # Arguments
///
/// * `paths` — resolved filesystem layout.
///
/// # Returns
///
/// The cache directory under the data root.
fn message_dir(paths: &Paths) -> PathBuf {
    paths.data_root.join("cache").join("messages")
}

/// The cache file for one message id.
///
/// The message id (`sha3(repo_url):<commit>`) is turned into a filesystem-safe
/// name by replacing the `:` separator.
///
/// # Arguments
///
/// * `paths` — resolved filesystem layout.
/// * `message_id` — the message id to address.
///
/// # Returns
///
/// The cache file path.
fn message_file(paths: &Paths, message_id: &str) -> PathBuf {
    message_dir(paths).join(message_id.replace(':', "_"))
}

/// Save the plaintext of a sent direct message to the internal cache.
///
/// The file is created with owner-only permissions. A failure is reported to
/// the caller, which may warn without aborting an already-sent message.
///
/// # Arguments
///
/// * `paths` — resolved filesystem layout.
/// * `message_id` — the unique id of the sent message.
/// * `plaintext` — the message text the sender typed.
///
/// # Returns
///
/// `Ok(())` when the plaintext was cached.
pub fn save_message(paths: &Paths, message_id: &str, plaintext: &str) -> Result<()> {
    let dir = message_dir(paths);
    std::fs::create_dir_all(&dir)
        .with_context(|| format!("cannot create cache dir `{}`", dir.display()))?;
    let file = message_file(paths, message_id);
    std::fs::write(&file, plaintext)
        .with_context(|| format!("cannot write message cache `{}`", file.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600))
            .with_context(|| format!("cannot set permissions on `{}`", file.display()))?;
    }
    Ok(())
}

/// Load the cached plaintext of a sent direct message.
///
/// # Arguments
///
/// * `paths` — resolved filesystem layout.
/// * `message_id` — the unique id of the sent message.
///
/// # Returns
///
/// `Some(plaintext)` when the sender's words were cached, `None` otherwise
/// (e.g. a message sent before the cache existed).
pub fn load_message(paths: &Paths, message_id: &str) -> Option<String> {
    std::fs::read_to_string(message_file(paths, message_id)).ok()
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
    fn save_and_load_round_trips() {
        let dir = tempfile::tempdir().expect("tempdir");
        let paths = paths_for(&dir);
        let id = format!(
            "{}:abc123",
            crate::ids::user_id("https://example.com/me.git")
        );
        save_message(&paths, &id, "hola pepe").expect("save");
        assert_eq!(load_message(&paths, &id).as_deref(), Some("hola pepe"));
    }

    #[test]
    fn load_missing_returns_none() {
        let dir = tempfile::tempdir().expect("tempdir");
        let paths = paths_for(&dir);
        assert_eq!(
            load_message(&paths, "deadbeef:abc123"),
            None,
            "no cache file yet"
        );
    }

    #[test]
    fn cache_files_are_under_the_data_root() {
        let dir = tempfile::tempdir().expect("tempdir");
        let paths = paths_for(&dir);
        let id = format!("{}:abc123", crate::ids::user_id("p"));
        save_message(&paths, &id, "hola").expect("save");
        // The plaintext lives in the tl data directory, never in a repo.
        assert!(paths
            .data_root
            .join("cache")
            .join("messages")
            .join(id.replace(':', "_"))
            .is_file());
    }
}
