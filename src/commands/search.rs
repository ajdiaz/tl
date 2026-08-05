//! The `search` command: find posts matching a glob or regular expression.
//!
//! `tl search <PATTERN>` scans the active repository's timeline, every
//! followed timeline and the direct-message branches, printing each post whose
//! text matches the pattern. By default the pattern is a glob (`*` matches any
//! run of characters, `?` a single character); with `--regex` it is a regular
//! expression. Direct messages are matched against their decrypted/cached
//! plaintext — never against the ciphertext — so a message whose plaintext is
//! not available (no private key, or a sent message whose cache is gone)
//! matches nothing.

use anyhow::{Context, Result};

use crate::commands::list;
use crate::config::Config;
use crate::git::{Git, PostKind};
use crate::paths::Paths;

/// Print every post matching a glob or regular expression.
///
/// # Arguments
///
/// * `git` — the git backend to operate on.
/// * `paths` — resolved filesystem layout.
/// * `config` — configuration used to resolve display names.
/// * `repo` — the name of the repository to search.
/// * `pattern` — the glob or regular expression to match.
/// * `regex` — when `true`, treat `pattern` as a regular expression instead of
///   a glob.
///
/// # Returns
///
/// `Ok(())` when the search completed.
pub fn run(
    git: &dyn Git,
    paths: &Paths,
    config: &Config,
    repo: &str,
    pattern: &str,
    regex: bool,
) -> Result<()> {
    let matches = search(git, paths, config, repo, pattern, regex)?;
    let date_format = list::resolve_date_format(None, config);
    let kind_chars = list::KindChars::default();
    let colors = list::TableColors::default();
    let fields = list::Field::defaults();
    let reply_indent = config.list.reply_indent.unwrap_or(2);
    for row in list::render_table(
        &matches,
        &date_format,
        &kind_chars,
        &colors,
        &fields,
        reply_indent,
    ) {
        println!("{row}");
    }
    Ok(())
}

/// Collect every post matching a glob or regular expression.
///
/// The posts come from the same view as `tl list` — the local timeline, every
/// followed timeline and the direct-message branches — each carrying the
/// sequential id shown by `tl list`.
///
/// # Arguments
///
/// * `git` — the git backend to operate on.
/// * `paths` — resolved filesystem layout.
/// * `config` — configuration used to resolve display names.
/// * `repo` — the name of the repository to search.
/// * `pattern` — the glob or regular expression to match.
/// * `regex` — when `true`, treat `pattern` as a regular expression instead of
///   a glob.
///
/// # Returns
///
/// The matching posts, in the order `tl list` shows them.
pub fn search(
    git: &dyn Git,
    paths: &Paths,
    config: &Config,
    repo: &str,
    pattern: &str,
    regex: bool,
) -> Result<Vec<list::Post>> {
    let matcher = Matcher::new(pattern, regex)?;
    let posts = list::run(git, paths, config, repo, list::ListOptions::default())?;
    Ok(posts.into_iter().filter(|p| matcher.matches(p)).collect())
}

/// A compiled search pattern that can be tested against posts.
#[derive(Debug)]
struct Matcher {
    re: regex::Regex,
}

impl Matcher {
    /// Compile a search pattern as a regular expression or a glob.
    ///
    /// # Arguments
    ///
    /// * `pattern` — the raw pattern given on the command line.
    /// * `regex` — when `true`, `pattern` is used verbatim as a regex;
    ///   otherwise it is translated from a glob first.
    ///
    /// # Returns
    ///
    /// The compiled matcher, or an error when the pattern is not a valid
    /// regular expression.
    fn new(pattern: &str, regex: bool) -> Result<Matcher> {
        let source = if regex {
            pattern.to_string()
        } else {
            glob_to_regex(pattern)
        };
        let re = regex::Regex::new(&source)
            .with_context(|| format!("invalid search pattern `{pattern}`"))?;
        Ok(Matcher { re })
    }

    /// Whether a post's searchable text matches the pattern.
    ///
    /// # Arguments
    ///
    /// * `post` — the post to test.
    ///
    /// # Returns
    ///
    /// `true` when the post's text contains a match.
    fn matches(&self, post: &list::Post) -> bool {
        match search_text(post) {
            Some(text) => self.re.is_match(&text),
            None => false,
        }
    }
}

/// The text of a post that the search pattern is matched against.
///
/// Direct messages are matched against their plaintext (decrypted or read back
/// from the cache), never against the ciphertext in the commit subject. A
/// message whose plaintext is not available yields `None` and matches nothing;
/// every other kind matches against its visible message text.
///
/// # Arguments
///
/// * `post` — the post to inspect.
///
/// # Returns
///
/// The searchable text, or `None` when there is nothing to match.
fn search_text(post: &list::Post) -> Option<String> {
    if post.commit.kind() == PostKind::Message {
        post.plaintext.clone()
    } else {
        Some(post.commit.display_message().to_string())
    }
}

/// Translate a glob pattern into an equivalent regular expression.
///
/// `*` matches any run of characters and `?` matches a single character; every
/// other character is matched literally. The expression is left unanchored, so
/// a glob matches any substring of the searched text.
///
/// # Arguments
///
/// * `pattern` — the glob pattern.
///
/// # Returns
///
/// The equivalent regular expression source.
fn glob_to_regex(pattern: &str) -> String {
    let mut out = String::new();
    for c in pattern.chars() {
        match c {
            '*' => out.push_str(".*"),
            '?' => out.push('.'),
            c => {
                if r"\\.^$|+(){}[]".contains(c) {
                    out.push('\\');
                }
                out.push(c);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::git::{Commit, MockGit};
    use tempfile::tempdir;

    fn commit(hash: &str, msg: &str) -> Commit {
        Commit {
            hash: format!("h-{hash}"),
            author: "a".into(),
            date: "2026-08-05T10:00:00+00:00".into(),
            message: msg.into(),
            signed: false,
        }
    }

    fn paths_with_timeline(dir: &tempfile::TempDir) -> Paths {
        let paths = Paths::resolve(
            Some(&dir.path().join("data")),
            Some(&dir.path().join("cfg").join("tl.toml")),
        )
        .expect("paths");
        std::fs::create_dir_all(paths.timeline("main")).expect("mkdir");
        paths
    }

    fn config_for() -> Config {
        let mut config = Config::default();
        config
            .add_repo("main", "https://example.com/me.git", "u")
            .expect("add");
        config
    }

    fn message_post(plaintext: Option<&str>) -> list::Post {
        let id = crate::ids::user_id("https://example.com/bob.git");
        let mut p = list::Post {
            id: 1,
            source: "main".into(),
            repo_url: "https://example.com/me.git".into(),
            depth: 0,
            commit: commit("m1", &format!("message {id} Q0lQSEVSRUQ=")),
            plaintext: plaintext.map(str::to_string),
            follow_label: None,
            signature_valid: None,
        };
        p.commit.message = format!("message {id} Q0lQSEVSRUQ=");
        p
    }

    #[test]
    fn glob_to_regex_translates_wildcards() {
        assert_eq!(glob_to_regex("hello"), "hello");
        assert_eq!(glob_to_regex("h*l"), "h.*l");
        assert_eq!(glob_to_regex("a?c"), "a.c");
        // Regex metacharacters are escaped.
        assert_eq!(glob_to_regex("a.b"), r"a\.b");
        assert_eq!(glob_to_regex("x[y]z"), r"x\[y\]z");
    }

    #[test]
    fn glob_matches_any_substring() {
        let matcher = Matcher::new("hello", false).expect("compile");
        assert!(matcher.re.is_match("say hello there"));
        assert!(matcher.re.is_match("hello"));
        assert!(!matcher.re.is_match("goodbye"));
    }

    #[test]
    fn glob_wildcards_match() {
        let matcher = Matcher::new("h?llo *", false).expect("compile");
        assert!(matcher.re.is_match("hello world"));
        assert!(matcher.re.is_match("hallo moon"));
        assert!(!matcher.re.is_match("hell world"));
    }

    #[test]
    fn regex_pattern_is_used_verbatim() {
        let matcher = Matcher::new(r"h.l+o", true).expect("compile");
        assert!(matcher.re.is_match("hello"));
        assert!(matcher.re.is_match("hillo"));
        assert!(!matcher.re.is_match("hlo"));
    }

    #[test]
    fn invalid_regex_is_reported() {
        let err = Matcher::new("[", true).unwrap_err();
        assert!(
            err.to_string().contains("invalid search pattern"),
            "err:\n{err}"
        );
    }

    #[test]
    fn messages_match_plaintext_not_ciphertext() {
        let msg = message_post(Some("hola bob"));
        // The plaintext matches.
        let plain = Matcher::new("hola", false).expect("compile");
        assert!(plain.matches(&msg));
        // The ciphertext in the subject does not match, even as a glob.
        let cipher = Matcher::new("Q0lQSEVSRUQ=", false).expect("compile");
        assert!(!cipher.matches(&msg));
    }

    #[test]
    fn messages_without_plaintext_match_nothing() {
        let msg = message_post(None);
        let matcher = Matcher::new("Q0lQSEVSRUQ=", false).expect("compile");
        assert!(!matcher.matches(&msg), "no plaintext -> nothing to match");
    }

    #[test]
    fn search_filters_posts_by_text() {
        let dir = tempdir().expect("tempdir");
        let paths = paths_with_timeline(&dir);
        let config = config_for();
        let git = MockGit::with_commits(vec![
            commit("a", "hello world"),
            commit("b", "nothing here"),
        ]);
        let matches = search(&git, &paths, &config, "main", "hello", false).expect("search");
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].commit.message, "hello world");
    }

    #[test]
    fn search_uses_regex_when_requested() {
        let dir = tempdir().expect("tempdir");
        let paths = paths_with_timeline(&dir);
        let config = config_for();
        let git = MockGit::with_commits(vec![commit("a", "hello world"), commit("b", "goodbye")]);
        let matches = search(&git, &paths, &config, "main", r"hell. wor.d", true).expect("search");
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].commit.message, "hello world");
    }

    #[test]
    fn search_requires_timeline() {
        let dir = tempdir().expect("tempdir");
        let paths = Paths::resolve(
            Some(&dir.path().join("data")),
            Some(&dir.path().join("cfg").join("tl.toml")),
        )
        .expect("paths");
        let config = config_for();
        let git = MockGit::new();
        let err = search(&git, &paths, &config, "main", "x", false).unwrap_err();
        assert!(err.to_string().contains("run `tl create`"), "err:\n{err}");
    }
}
