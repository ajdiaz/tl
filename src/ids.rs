//! User identification based on SHA3-256 digests of repository URLs.
//!
//! Every user timeline is identified by the SHA3-256 hex digest of its pull
//! URL. The digest is used both for the `FOLLOW/<digest>` submodule folder name
//! and as the canonical user key in the configuration file.
//!
//! # Format
//!
//! `user_id(url) = hex( SHA3-256( url ) )` — a 64 character lowercase hex
//! string.

use sha3::{Digest, Sha3_256};

/// Compute the canonical user id for a repository URL.
///
/// The digest is deterministic: the same URL always maps to the same 64
/// character lowercase hex string.
///
/// # Arguments
///
/// * `url` — the repository pull URL to hash.
///
/// # Returns
///
/// The SHA3-256 hex digest of `url`.
pub fn user_id(url: &str) -> String {
    let mut hasher = Sha3_256::new();
    hasher.update(url.as_bytes());
    hex::encode(hasher.finalize())
}

/// Shorten a user id for display purposes.
///
/// Returns the first 12 characters of the digest, which is unambiguous enough
/// for human display while staying compact.
///
/// # Arguments
///
/// * `id` — a full user id (as returned by [`user_id`]).
///
/// # Returns
///
/// The shortened id.
pub fn short_id(id: &str) -> String {
    id.chars().take(12).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_id_is_deterministic() {
        let url = "https://example.com/alice/timeline.git";
        assert_eq!(user_id(url), user_id(url));
    }

    #[test]
    fn user_id_is_64_hex_chars() {
        let id = user_id("https://example.com/alice/timeline.git");
        assert_eq!(id.len(), 64);
        assert!(id.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn different_urls_have_different_ids() {
        assert_ne!(
            user_id("https://a.example.com/x.git"),
            user_id("https://b.example.com/x.git")
        );
    }

    #[test]
    fn known_sha3_256_vector() {
        // SHA3-256("") = a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a
        assert_eq!(
            user_id(""),
            "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"
        );
    }

    #[test]
    fn short_id_is_first_12_chars() {
        let id = user_id("https://example.com/a.git");
        assert_eq!(short_id(&id), &id[..12]);
    }
}
