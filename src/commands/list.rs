//! The `list` command: render the aggregated timeline.
//!
//! Collects commits from the local user's timeline plus, unless restricted, from
//! every followed submodule under `FOLLOW/`, then prints them newest-first.
//! Direct messages published with `tl message` are also collected: sent
//! messages live on per-recipient branches in the local timeline, and received
//! messages on a branch named with the local user id in each followed
//! timeline. Received messages are decrypted when the local private key is
//! available in the tl-owned private keyring; otherwise the ciphertext is
//! shown.

use std::path::Path;

use anyhow::{bail, Context, Result};
use base64::Engine;
use unicode_width::UnicodeWidthStr;

use crate::cipher::cipher_for;
use crate::config::Config;
use crate::git::{Commit, Git, PostKind};
use crate::keyring::SigFormat;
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

/// A single rendered post with its origin label and a sequential id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Post {
    /// Sequential id of the post in the timeline (1-based, newest first).
    pub id: usize,
    /// Display name of the timeline the post comes from.
    pub source: String,
    /// Pull URL of the repository the post lives in (used for message ids).
    pub repo_url: String,
    /// Reply nesting depth (0 for top-level posts, 1 for direct replies, …).
    pub depth: usize,
    /// The underlying commit.
    pub commit: Commit,
    /// For direct messages addressed to the local user, the decrypted
    /// plaintext. `None` for every other post, and for messages that could not
    /// be decrypted (no private key available, or a payload not meant for us).
    pub plaintext: Option<String>,
    /// For follow posts, the followed user's display alias (or short user id),
    /// used instead of the literal `follow` word when rendering the message.
    /// `None` for every other kind.
    pub follow_label: Option<String>,
    /// For signed messages, whether the signature verifies: `Some(true)` for a
    /// valid signature, `Some(false)` for an invalid or unverifiable one, and
    /// `None` for unsigned messages (or when verification was not run).
    pub signature_valid: Option<bool>,
}

impl Post {
    /// The unique message id of this post: `sha3(repo_url):commit`.
    ///
    /// # Returns
    ///
    /// The unique message id.
    pub fn message_id(&self) -> String {
        crate::git::message_id(&self.repo_url, &self.commit.hash)
    }

    /// The message text shown in the table: the plaintext for direct messages
    /// (cached when sent, decrypted when received), the followed user's alias
    /// (or short user id) and URL for follows, the ordinary display message for
    /// every other kind. A direct message whose plaintext is not available is
    /// shown as [`MESSAGE_HIDDEN`] — the ciphertext is never displayed.
    ///
    /// # Returns
    ///
    /// The text to display.
    pub fn display_message(&self) -> String {
        if let Some(plain) = &self.plaintext {
            return plain.clone();
        }
        if let Some(label) = &self.follow_label {
            if let Some(url) = crate::git::follow_url(&self.commit.message) {
                return format!("{label} ({url})");
            }
        }
        if self.commit.kind() == crate::git::PostKind::Message {
            return MESSAGE_HIDDEN.to_string();
        }
        self.commit.display_message().to_string()
    }
}

/// Placeholder shown in place of a direct-message ciphertext that cannot be
/// displayed: a sent message whose plaintext was not cached, or a received
/// message that could not be decrypted.
pub const MESSAGE_HIDDEN: &str = "(encrypted message)";

/// Determine the signature validity of a post for the `tl list` validity
/// indicator, or `None` when the post is unsigned.
///
/// Only commits that carry a `gpgsig` header are verified (using the same
/// logic as `tl verify`); unsigned ones return `None` so the ordinary
/// rendering is used. An unverifiable signature — missing author key, missing
/// tool, or an actually invalid signature — yields `Some(false)`.
///
/// # Arguments
///
/// * `git` — the git backend to operate on.
/// * `paths` — resolved filesystem layout.
/// * `config` — configuration holding the signer settings.
/// * `repo` — the name of the repository.
/// * `post` — the post to check.
///
/// # Returns
///
/// `Some(true)` when the signature verifies, `Some(false)` when it is invalid
/// or unverifiable, and `None` when the post is not signed.
pub fn signature_valid(
    git: &dyn Git,
    paths: &Paths,
    config: &Config,
    repo: &str,
    post: &Post,
) -> Option<bool> {
    if !post.commit.signed {
        return None;
    }
    match crate::commands::verify::verify_post(git, paths, config, repo, post) {
        Ok(crate::commands::verify::VerifyStatus::Valid) => Some(true),
        Ok(crate::commands::verify::VerifyStatus::Unsigned) => None,
        Ok(crate::commands::verify::VerifyStatus::Unverified { .. }) => Some(false),
        Err(_) => Some(false),
    }
}

/// The display label of a follow post: the followed user's display alias or,
/// failing that, their short user id. `None` for non-follow commits.
///
/// # Arguments
///
/// * `repo_cfg` — the active repository's configuration (for the alias map).
/// * `commit` — the commit to inspect.
///
/// # Returns
///
/// The label, or `None` when the commit is not a follow.
fn follow_label(repo_cfg: &crate::config::Repo, commit: &Commit) -> Option<String> {
    if commit.kind() != crate::git::PostKind::Follow {
        return None;
    }
    crate::git::follow_url(&commit.message).map(|url| {
        let id = crate::ids::user_id(url);
        repo_cfg.display_name(&id)
    })
}

/// The Unicode characters used to render each message kind in the table, plus
/// the character prefixed to the user column.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KindChars {
    /// Character for ordinary posts.
    pub post: char,
    /// Character for follows.
    pub follow: char,
    /// Character for replies.
    pub reply: char,
    /// Character for reposts.
    pub repost: char,
    /// Character for direct messages.
    pub message: char,
    /// Character for published-key commits.
    pub key: char,
    /// Character shown for a signed message.
    pub signed: char,
    /// Character shown for a signed message whose signature is invalid or
    /// could not be verified.
    pub invalid_signed: char,
    /// Character prefixed to the user name/id in the user column.
    pub user: char,
}

impl Default for KindChars {
    /// `💬` for posts, `✚` for follows, `⤷` for replies, `🔁` for reposts,
    /// `✉` for messages, `🔑` for published keys, `✹` for signed messages,
    /// `✗` for signed messages with an invalid or unverifiable signature, and
    /// `@` for the user column.
    fn default() -> Self {
        KindChars {
            post: '💬',
            follow: '✚',
            reply: '⤷',
            repost: '🔁',
            message: '✉',
            key: '🔑',
            signed: '✹',
            invalid_signed: '✗',
            user: '@',
        }
    }
}

impl KindChars {
    /// Build the character set, overriding the defaults with any given values.
    ///
    /// # Arguments
    ///
    /// * `post` — optional override for posts.
    /// * `follow` — optional override for follows.
    /// * `reply` — optional override for replies.
    /// * `repost` — optional override for reposts.
    /// * `message` — optional override for direct messages.
    /// * `key` — optional override for published-key commits.
    /// * `signed` — optional override for signed messages.
    /// * `invalid_signed` — optional override for signed messages whose
    ///   signature is invalid or unverifiable.
    /// * `user` — optional override for the user column prefix.
    ///
    /// # Returns
    ///
    /// The merged character set.
    #[allow(clippy::too_many_arguments)]
    pub fn from_options(
        post: Option<char>,
        follow: Option<char>,
        reply: Option<char>,
        repost: Option<char>,
        message: Option<char>,
        key: Option<char>,
        signed: Option<char>,
        invalid_signed: Option<char>,
        user: Option<char>,
    ) -> Self {
        let base = KindChars::default();
        KindChars {
            post: post.unwrap_or(base.post),
            follow: follow.unwrap_or(base.follow),
            reply: reply.unwrap_or(base.reply),
            repost: repost.unwrap_or(base.repost),
            message: message.unwrap_or(base.message),
            key: key.unwrap_or(base.key),
            signed: signed.unwrap_or(base.signed),
            invalid_signed: invalid_signed.unwrap_or(base.invalid_signed),
            user: user.unwrap_or(base.user),
        }
    }

    /// The character for a given kind.
    ///
    /// # Arguments
    ///
    /// * `kind` — the message kind.
    ///
    /// # Returns
    ///
    /// The configured character for that kind.
    pub fn char_for(&self, kind: crate::git::PostKind) -> char {
        match kind {
            crate::git::PostKind::Post => self.post,
            crate::git::PostKind::Follow => self.follow,
            crate::git::PostKind::Reply => self.reply,
            crate::git::PostKind::Repost => self.repost,
            crate::git::PostKind::Message => self.message,
            crate::git::PostKind::Key => self.key,
        }
    }
}

/// A selectable column of the `tl list` table output.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Field {
    /// Sequential id (1-based, newest first).
    Id,
    /// Formatted post date.
    Date,
    /// Display name of the timeline the post comes from.
    User,
    /// Message kind: `post`, `follow`, `reply`, `repost`, `message` or `key`.
    Kind,
    /// A single Unicode character representing the message kind.
    KindChar,
    /// The message text (replies hide their parent link).
    Message,
    /// The SHA3 user id of the repository (digest of its pull URL).
    Account,
    /// Full commit hash.
    Commit,
    /// The pull URL of the repository the post lives in.
    Repo,
    /// The unique message id: `sha3(repo_url):commit`.
    MessageId,
    /// For replies and reposts, the id of the message being answered or shared.
    Parent,
}

impl Field {
    /// The default set of fields printed by `tl list`.
    ///
    /// The kind is shown as its Unicode character rather than its name.
    ///
    /// # Returns
    ///
    /// The default columns: id, date, user, kind_char and message.
    pub fn defaults() -> Vec<Field> {
        vec![
            Field::Id,
            Field::Date,
            Field::User,
            Field::KindChar,
            Field::Message,
        ]
    }

    /// Parse a comma-separated field list, e.g. `id,date,user,kind_char,message`.
    ///
    /// Unknown names yield an error listing the valid ones.
    ///
    /// # Arguments
    ///
    /// * `spec` — the comma-separated field names.
    ///
    /// # Returns
    ///
    /// The parsed fields.
    pub fn parse(spec: &str) -> Result<Vec<Field>> {
        spec.split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|name| match name {
                "id" => Ok(Field::Id),
                "date" => Ok(Field::Date),
                "user" => Ok(Field::User),
                "kind" => Ok(Field::Kind),
                "kind_char" => Ok(Field::KindChar),
                "message" => Ok(Field::Message),
                "account" => Ok(Field::Account),
                "commit" => Ok(Field::Commit),
                "repo" => Ok(Field::Repo),
                "message_id" => Ok(Field::MessageId),
                "parent" => Ok(Field::Parent),
                other => Err(anyhow::anyhow!(
                    "unknown field `{other}` (valid: id, date, user, kind, kind_char, message, account, commit, repo, message_id, parent)"
                )),
            })
            .collect()
    }

    /// Render one column value for a post.
    ///
    /// # Arguments
    ///
    /// * `self` — the field to render.
    /// * `post` — the post to read the value from.
    /// * `date_format` — the `strftime` format used for [`Field::Date`].
    /// * `kind_chars` — the characters used for [`Field::KindChar`] and the
    ///   [`Field::User`] column prefix.
    ///
    /// # Returns
    ///
    /// The rendered value.
    pub fn render(&self, post: &Post, date_format: &str, kind_chars: &KindChars) -> String {
        match self {
            Field::Id => format!("{}.", post.id),
            Field::Date => format_date(&post.commit.date, date_format),
            Field::User => format!("{}{}", kind_chars.user, post.source),
            Field::Kind => {
                let base = post.commit.kind().to_string();
                match post.signature_valid {
                    Some(false) => format!("{base}+signed+invalid"),
                    Some(true) => format!("{base}+signed"),
                    None => {
                        if post.commit.signed {
                            format!("{base}+signed")
                        } else {
                            base
                        }
                    }
                }
            }
            Field::KindChar => {
                let kind_char = kind_chars.char_for(post.commit.kind());
                match post.signature_valid {
                    Some(false) => format!("{}{kind_char}", kind_chars.invalid_signed),
                    Some(true) => format!("{}{kind_char}", kind_chars.signed),
                    None => {
                        if post.commit.signed {
                            format!("{}{kind_char}", kind_chars.signed)
                        } else {
                            kind_char.to_string()
                        }
                    }
                }
            }
            Field::Message => post.display_message(),
            Field::Account => crate::ids::user_id(&post.repo_url),
            Field::Commit => post.commit.hash.clone(),
            Field::Repo => post.repo_url.clone(),
            Field::MessageId => post.message_id(),
            Field::Parent => crate::git::parent_id(&post.commit.message)
                .unwrap_or_default()
                .to_string(),
        }
    }
}

/// Per-field ANSI colors for the table output.
///
/// Holds an optional [`crate::color::ColorSpec`] for every selectable field,
/// plus a global switch. When the switch is off (e.g. `--no-color`) cells are
/// returned unpainted. URLs and user mentions found in the message column can
/// additionally be highlighted with their own colors and matching regexes.
/// Mentions that reference a known followed user id are rewritten to that
/// user's alias.
#[derive(Debug, Clone)]
pub struct TableColors {
    enabled: bool,
    specs: std::collections::BTreeMap<Field, crate::color::ColorSpec>,
    /// Color used for the signed kind character (overrides the `KindChar`
    /// field color for signed posts).
    signed: Option<crate::color::ColorSpec>,
    /// Color used to highlight URLs inside the message column.
    url: Option<crate::color::ColorSpec>,
    /// Regex used to find URLs inside the message column.
    url_regex: Option<regex::Regex>,
    /// Color used to highlight user mentions inside the message column.
    mention: Option<crate::color::ColorSpec>,
    /// Regex used to find user mentions inside the message column.
    mention_regex: Option<regex::Regex>,
    /// User id → alias map used to rewrite mentions (from the active repo).
    aliases: std::collections::BTreeMap<String, String>,
}

impl Default for TableColors {
    /// A sensible default palette: ids, kinds, users and accounts are
    /// highlighted, everything else is plain. URLs in messages are underlined
    /// and bright blue by default; the default URL regex matches `http`,
    /// `https` and `file` URLs. Mentions in messages start with `@` by default
    /// and are bright magenta. Colors are disabled until explicitly enabled
    /// (e.g. when stdout is a terminal or `--force-color`).
    fn default() -> Self {
        Self {
            enabled: false,
            specs: {
                let mut s = std::collections::BTreeMap::new();
                s.insert(
                    Field::Id,
                    crate::color::ColorSpec::parse("bold").expect("valid spec"),
                );
                s.insert(
                    Field::User,
                    crate::color::ColorSpec::parse("cyan").expect("valid spec"),
                );
                s.insert(
                    Field::KindChar,
                    crate::color::ColorSpec::parse("yellow,bold").expect("valid spec"),
                );
                s.insert(
                    Field::Account,
                    crate::color::ColorSpec::parse("bright_black").expect("valid spec"),
                );
                s.insert(
                    Field::Commit,
                    crate::color::ColorSpec::parse("yellow").expect("valid spec"),
                );
                s
            },
            signed: crate::color::ColorSpec::parse("green,bold").ok(),
            url: crate::color::ColorSpec::parse("bright_blue,underline").ok(),
            url_regex: regex::Regex::new(r"(https?|file)://[^\s]*[^\s.,;!?()]").ok(),
            mention: crate::color::ColorSpec::parse("bright_magenta").ok(),
            mention_regex: regex::Regex::new(r"@\w+").ok(),
            aliases: std::collections::BTreeMap::new(),
        }
    }
}

impl TableColors {
    /// Toggle whether colors are emitted at all.
    ///
    /// # Arguments
    ///
    /// * `enabled` — whether to paint cells.
    pub fn set_enabled(&mut self, enabled: bool) {
        self.enabled = enabled;
    }

    /// Override the color of a single field.
    ///
    /// # Arguments
    ///
    /// * `field` — the field to color.
    /// * `spec` — the color specification to use.
    pub fn set_field(&mut self, field: Field, spec: crate::color::ColorSpec) {
        self.specs.insert(field, spec);
    }

    /// Override the color of the signed kind character.
    ///
    /// # Arguments
    ///
    /// * `spec` — the color specification to use.
    pub fn set_signed(&mut self, spec: crate::color::ColorSpec) {
        self.signed = Some(spec);
    }

    /// Override the color used to highlight URLs inside the message column.
    ///
    /// # Arguments
    ///
    /// * `spec` — the color specification to use.
    pub fn set_url_color(&mut self, spec: crate::color::ColorSpec) {
        self.url = Some(spec);
    }

    /// Override the regex used to find URLs inside the message column.
    ///
    /// # Arguments
    ///
    /// * `re` — the compiled regex to use.
    pub fn set_url_regex(&mut self, re: regex::Regex) {
        self.url_regex = Some(re);
    }

    /// Override the color used to highlight user mentions inside the message
    /// column.
    ///
    /// # Arguments
    ///
    /// * `spec` — the color specification to use.
    pub fn set_mention_color(&mut self, spec: crate::color::ColorSpec) {
        self.mention = Some(spec);
    }

    /// Override the regex used to find user mentions inside the message column.
    ///
    /// # Arguments
    ///
    /// * `re` — the compiled regex to use.
    pub fn set_mention_regex(&mut self, re: regex::Regex) {
        self.mention_regex = Some(re);
    }

    /// Replace the alias map used to rewrite mentions.
    ///
    /// When a mention in the message references a user id present in this map
    /// it is rewritten to the mapped alias. A mention whose id has no alias is
    /// left intact.
    ///
    /// # Arguments
    ///
    /// * `aliases` — the id → alias map of the active repository.
    pub fn set_aliases<I, K, V>(&mut self, aliases: I)
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<String>,
    {
        self.aliases = aliases
            .into_iter()
            .map(|(k, v)| (k.into(), v.into()))
            .collect();
    }

    /// Resolve the user id carried by a mention back to a display alias.
    ///
    /// A mention is a match of the mention regex, normally an `@` (or the
    /// configured user character) followed by a user id, e.g. `@c52f…`. The
    /// leading prefix character is preserved and only the id is looked up in
    /// the alias map. When no alias exists the mention is returned unchanged.
    ///
    /// # Arguments
    ///
    /// * `mention` — the raw mention text, including its prefix character.
    ///
    /// # Returns
    ///
    /// The alias-prefixed mention, or the original text when the id is unknown.
    fn resolve_mention(&self, mention: &str) -> String {
        let mut chars = mention.chars();
        let Some(prefix) = chars.next() else {
            return mention.to_string();
        };
        let id: String = chars.collect();
        match self.aliases.get(&id) {
            Some(alias) => format!("{prefix}{alias}"),
            None => mention.to_string(),
        }
    }

    /// Paint a message cell, highlighting URLs and user mentions.
    ///
    /// When colors are disabled the text is returned unchanged. When no
    /// highlight color or regex is configured, the message is painted like any
    /// other field. Otherwise each URL matched by the URL regex is painted
    /// with the URL color, each mention matched by the mention regex is
    /// rewritten to its alias (when known) and painted with the mention color,
    /// and the surrounding text is painted with the `message` field color.
    ///
    /// # Arguments
    ///
    /// * `text` — the message cell value.
    ///
    /// # Returns
    ///
    /// The painted text.
    pub fn paint_message(&self, text: &str) -> String {
        if !self.enabled {
            return text.to_string();
        }
        // Collect every highlight span (URLs and mentions) with the color to
        // wrap it in and the text to emit (mentions may be rewritten to an
        // alias). URLs are added first so that any overlapping mention is
        // skipped below.
        let mut spans: Vec<(usize, usize, String)> = Vec::new();
        if let (Some(url_spec), Some(regex)) = (&self.url, &self.url_regex) {
            for m in regex.find_iter(text) {
                spans.push((
                    m.start(),
                    m.end(),
                    url_spec.paint(&text[m.start()..m.end()]),
                ));
            }
        }
        if let (Some(mention_spec), Some(regex)) = (&self.mention, &self.mention_regex) {
            for m in regex.find_iter(text) {
                let resolved = self.resolve_mention(&text[m.start()..m.end()]);
                spans.push((m.start(), m.end(), mention_spec.paint(&resolved)));
            }
        }
        if spans.is_empty() {
            return self.paint(Field::Message, None, text);
        }
        spans.sort_by_key(|(start, ..)| *start);
        let mut out = String::with_capacity(text.len());
        let mut cursor = 0;
        let mut last_end = 0;
        for (start, end, painted) in spans {
            if start < last_end {
                // The span overlaps an earlier highlight (e.g. a mention that
                // collides with a URL); keep the first one.
                continue;
            }
            out.push_str(&self.paint(Field::Message, None, &text[cursor..start]));
            out.push_str(&painted);
            cursor = end;
            last_end = end;
        }
        out.push_str(&self.paint(Field::Message, None, &text[cursor..]));
        out
    }

    /// Paint a cell's value for a field, honouring the enabled switch.
    ///
    /// For the [`Field::KindChar`] of a signed post whose signature verifies
    /// the dedicated signed color is used; invalid or unverifiable signatures
    /// (and unsigned posts) fall back to the field's own color.
    ///
    /// # Arguments
    ///
    /// * `field` — the field the cell belongs to.
    /// * `signature_valid` — `Some(true)` for a valid signature, `Some(false)`
    ///   for an invalid or unverifiable one, `None` when the post is unsigned.
    /// * `text` — the cell value.
    ///
    /// # Returns
    ///
    /// The painted text.
    pub fn paint(&self, field: Field, signature_valid: Option<bool>, text: &str) -> String {
        if !self.enabled {
            return text.to_string();
        }
        if field == Field::KindChar && signature_valid == Some(true) {
            if let Some(spec) = &self.signed {
                return spec.paint(text);
            }
        }
        match self.specs.get(&field) {
            Some(spec) => spec.paint(text),
            None => text.to_string(),
        }
    }
}

/// Render a post as a table row using the given fields.
///
/// The columns are joined by two spaces but are **not** padded, so this is
/// mainly useful for a single row or for tests. Use [`render_table`] to get
/// vertically aligned columns. The reply indent is applied to the message
/// field only, so threads are visually nested without shifting other columns.
///
/// # Arguments
///
/// * `post` — the post to render.
/// * `date_format` — the `strftime` format used for the date field.
/// * `kind_chars` — the characters used for the [`Field::KindChar`] column.
/// * `colors` — the per-field colors to apply.
/// * `fields` — the columns to print, in order.
/// * `reply_indent` — number of spaces to indent each reply nesting level.
///
/// # Returns
///
/// The rendered table row.
pub fn render_row(
    post: &Post,
    date_format: &str,
    kind_chars: &KindChars,
    colors: &TableColors,
    fields: &[Field],
    reply_indent: usize,
) -> String {
    let indent = " ".repeat(post.depth * reply_indent);
    fields
        .iter()
        .map(|f| {
            let mut cell = f.render(post, date_format, kind_chars);
            if *f == Field::Message {
                cell = format!("{indent}{cell}");
            }
            if *f == Field::Message {
                colors.paint_message(&cell)
            } else {
                colors.paint(*f, post.signature_valid, &cell)
            }
        })
        .collect::<Vec<_>>()
        .join("  ")
}

/// Render posts as vertically aligned table rows.
///
/// Every column is padded (left-aligned) to the width of its widest cell, so
/// the fields line up across rows. The last column is left unpadded. Cells
/// are painted with their per-field color. The reply indent is applied to the
/// message field only, so threads nest without shifting the other columns.
///
/// # Arguments
///
/// * `posts` — the posts to render.
/// * `date_format` — the `strftime` format used for the date field.
/// * `kind_chars` — the characters used for the [`Field::KindChar`] column.
/// * `colors` — the per-field colors to apply.
/// * `fields` — the columns to print, in order.
/// * `reply_indent` — number of spaces to indent each reply nesting level.
///
/// # Returns
///
/// One aligned row per post.
pub fn render_table(
    posts: &[Post],
    date_format: &str,
    kind_chars: &KindChars,
    colors: &TableColors,
    fields: &[Field],
    reply_indent: usize,
) -> Vec<String> {
    // Render cells, indenting the message column by the post's reply depth.
    let cells: Vec<Vec<String>> = posts
        .iter()
        .map(|p| {
            let indent = " ".repeat(p.depth * reply_indent);
            fields
                .iter()
                .map(|f| {
                    let mut cell = f.render(p, date_format, kind_chars);
                    if *f == Field::Message {
                        cell = format!("{indent}{cell}");
                    }
                    cell
                })
                .collect()
        })
        .collect();

    // Column widths are measured in terminal display cells (not Unicode
    // scalar count) via `unicode-width`, so wide glyphs occupy two cells and
    // the table stays vertically aligned. The kind column is right-aligned:
    // signed rows show `{signed}{kind}` (e.g. `✹💬`), and unsigned rows get
    // leading spaces in the signed slot so every kind character lines up.
    // Without any signed message the column keeps its natural width.
    let kind_col = fields.iter().position(|f| *f == Field::KindChar);

    let widths: Vec<usize> = (0..fields.len())
        .map(|col| {
            cells
                .iter()
                .map(|row| UnicodeWidthStr::width(row[col].as_str()))
                .max()
                .unwrap_or(0)
        })
        .collect();

    cells
        .iter()
        .enumerate()
        .map(|(row_idx, row)| {
            let signature_valid = posts[row_idx].signature_valid;
            row.iter()
                .enumerate()
                .map(|(col, cell)| {
                    let padded = if col + 1 == fields.len() {
                        cell.clone()
                    } else {
                        let pad = widths[col].saturating_sub(UnicodeWidthStr::width(cell.as_str()));
                        if Some(col) == kind_col {
                            // Reserve the leading space(s) for a missing signed
                            // character so the kind char stays aligned.
                            format!("{}{cell}", " ".repeat(pad))
                        } else {
                            format!("{cell}{}", " ".repeat(pad))
                        }
                    };
                    if fields[col] == Field::Message {
                        colors.paint_message(&padded)
                    } else {
                        colors.paint(fields[col], signature_valid, &padded)
                    }
                })
                .collect::<Vec<_>>()
                .join("  ")
        })
        .collect()
}

/// The horizontal separator drawn between posts already printed by `tl list`
/// and new ones. It is sized to a reasonable fixed width.
///
/// # Returns
///
/// The separator line.
pub fn new_posts_separator() -> String {
    "─".repeat(30)
}

/// The display index (into `posts`) at which to draw the new-posts separator,
/// if any.
///
/// New posts are those `tl list` has not printed before. In the default
/// oldest-first order the newest posts sit at the end, so the line goes before
/// the first new post; with `--reverse` they sit at the top, so the line goes
/// after the last new post. Returns `None` when there is nothing to separate —
/// every post is new (the very first run) or none are.
///
/// # Arguments
///
/// * `posts` — the posts in display order.
/// * `seen` — the per-repository set of already-printed message ids.
/// * `reverse` — whether the list is printed newest-first.
///
/// # Returns
///
/// The row index where the separator should be inserted, or `None`.
pub fn new_posts_boundary(
    posts: &[Post],
    seen: &crate::seen::Seen,
    reverse: bool,
) -> Option<usize> {
    let first_new = posts.iter().position(|p| seen.is_new(&p.message_id()));
    let last_new = posts.iter().rposition(|p| seen.is_new(&p.message_id()));
    match (first_new, last_new) {
        (Some(first), Some(last)) if posts.len() > 1 && (first != 0 || last != posts.len() - 1) => {
            Some(if reverse { last + 1 } else { first })
        }
        _ => None,
    }
}

/// A post serialized as JSON for the `--format json` output.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct JsonPost {
    /// Sequential id of the post in the timeline.
    pub id: usize,
    /// Display name of the timeline the post comes from.
    pub source: String,
    /// The message kind: `post`, `follow`, `reply` or `repost`.
    pub kind: &'static str,
    /// The date, formatted with the effective date format.
    pub date: String,
    /// The message text (replies and reposts hide their parent link).
    pub message: String,
    /// The unique message id of the post.
    pub message_id: String,
    /// For replies and reposts, the id of the message being answered or shared;
    /// absent otherwise.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_id: Option<String>,
}

impl JsonPost {
    /// Build the JSON form of a post.
    ///
    /// # Arguments
    ///
    /// * `post` — the rendered post.
    /// * `date_format` — the `strftime` format used to render the date.
    ///
    /// # Returns
    ///
    /// The JSON-serializable post.
    pub fn from_post(post: Post, date_format: &str) -> Self {
        let message_id = post.message_id();
        let kind = match post.commit.kind() {
            crate::git::PostKind::Post => "post",
            crate::git::PostKind::Follow => "follow",
            crate::git::PostKind::Reply => "reply",
            crate::git::PostKind::Repost => "repost",
            crate::git::PostKind::Message => "message",
            crate::git::PostKind::Key => "key",
        };
        let parent_id = if matches!(
            post.commit.kind(),
            crate::git::PostKind::Reply | crate::git::PostKind::Repost
        ) {
            crate::git::parent_id(&post.commit.message).map(str::to_string)
        } else {
            None
        };
        Self {
            id: post.id,
            source: post.source.clone(),
            kind,
            date: format_date(&post.commit.date, date_format),
            message: post.display_message(),
            message_id,
            parent_id,
        }
    }
}

/// Options that shape how a timeline is rendered.
#[derive(Debug, Clone, Default)]
pub struct ListOptions {
    /// Maximum number of posts to print (`None` means all).
    pub limit: Option<usize>,
    /// When `true`, skip the followed timelines AND the local "follow"
    /// commits, so only the user's own posts and replies are listed.
    pub no_follow: bool,
    /// When `true`, print oldest posts first.
    pub reverse: bool,
    /// When `true`, keep replies whose parent is missing.
    pub show_orphans: bool,
}

/// Render a repository's timeline.
///
/// Replies are threaded directly below the message they answer; replies whose
/// parent is not present in any followed or local timeline are dropped unless
/// `options.show_orphans` is true. Each post is then assigned a sequential id
/// (1-based) in the threaded newest-first order, so the ids are stable
/// regardless of `reverse` or `limit`. These ids can be passed to
/// [`find_by_id`] (or the `reply` command) to refer to a specific post.
///
/// # Arguments
///
/// * `git` — the git backend to operate on.
/// * `paths` — resolved filesystem layout.
/// * `config` — configuration used to resolve display names.
/// * `repo` — the name of the repository to list.
/// * `options` — rendering options (limit, filtering, ordering, orphans).
///
/// # Returns
///
/// The collected posts in display order.
pub fn run(
    git: &dyn Git,
    paths: &Paths,
    config: &Config,
    repo: &str,
    options: ListOptions,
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

    // `--no-follow` hides the followed timelines, which would turn any reply
    // whose parent lives in a followed timeline into an orphan. Imply
    // `show_orphans` so those replies are still printed (rooted, since their
    // parent is intentionally hidden).
    let show_orphans = options.show_orphans || options.no_follow;
    let mut posts = ordered_posts(
        git,
        paths,
        repo_cfg,
        config,
        options.no_follow,
        show_orphans,
        repo,
    )?;
    if options.reverse {
        posts.reverse();
    }
    if let Some(n) = options.limit {
        posts.truncate(n);
    }
    Ok(posts)
}

/// Find a post by its sequential id, or `None` when no such post exists.
///
/// The id is the one printed by [`run`] (1-based, oldest first, over the whole
/// timeline including followed users). Orphan replies are not part of the
/// numbering, matching the default `tl list` output. This lets commands such
/// as `reply` reference a post by the number shown in `tl list`.
///
/// # Arguments
///
/// * `git` — the git backend to operate on.
/// * `paths` — resolved filesystem layout.
/// * `config` — configuration used to resolve display names.
/// * `repo` — the name of the repository to search.
/// * `id` — the sequential post id (1-based).
///
/// # Returns
///
/// The post with the given id, or `None` when not found.
pub fn find_by_id(
    git: &dyn Git,
    paths: &Paths,
    config: &Config,
    repo: &str,
    id: usize,
) -> Result<Option<Post>> {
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
    Ok(
        ordered_posts(git, paths, repo_cfg, config, false, false, repo)?
            .into_iter()
            .find(|p| p.id == id),
    )
}

/// Collect posts, thread replies below their parents, and assign each a
/// sequential 1-based id in the resulting order.
///
/// Replies whose parent message is not present in any local or followed
/// timeline are dropped unless `show_orphans` is true (in which case they are
/// kept and sorted by date like ordinary posts).
///
/// # Arguments
///
/// * `git` — the git backend.
/// * `paths` — resolved filesystem layout.
/// * `repo_cfg` — the active repository's configuration.
/// * `config` — the full configuration (tool programs, for message decryption).
/// * `no_follow` — when `true`, skip followed timelines and the local
///   "follow" commits so only the user's own posts and replies are listed.
/// * `show_orphans` — when `true`, keep replies whose parent is missing.
/// * `repo` — the repository name (used as the local source label).
///
/// # Returns
///
/// The posts, threaded and oldest first, each carrying its sequential id.
fn ordered_posts(
    git: &dyn Git,
    paths: &Paths,
    repo_cfg: &crate::config::Repo,
    config: &Config,
    no_follow: bool,
    show_orphans: bool,
    repo: &str,
) -> Result<Vec<Post>> {
    let mut posts = collect_posts(git, paths, repo_cfg, config, no_follow, repo)?;
    thread_posts(&mut posts, show_orphans);
    for (i, post) in posts.iter_mut().enumerate() {
        post.id = i + 1;
    }
    Ok(posts)
}

/// Thread replies below their parent post, dropping orphans unless requested.
///
/// Every post is keyed by its [`Post::message_id`]; a reply's parent id is
/// parsed from its subject. Posts that are not replies (plus orphan replies
/// when `show_orphans`) become roots, and each reply is emitted directly after
/// its parent in oldest-first order, so a full conversation thread reads top
/// to bottom from the oldest root downward.
///
/// # Arguments
///
/// * `posts` — the collected posts (mutated in place into threaded order).
/// * `show_orphans` — when `true`, keep replies whose parent is missing.
fn thread_posts(posts: &mut Vec<Post>, show_orphans: bool) {
    let mut all = std::mem::take(posts);
    all.sort_by(|a, b| a.commit.date.cmp(&b.commit.date));

    // Map every present message id to its position.
    let by_id: std::collections::HashMap<String, usize> = all
        .iter()
        .enumerate()
        .map(|(i, p)| (p.message_id(), i))
        .collect();

    // Child indices per parent, plus an orphan flag for replies with no parent.
    let mut children: Vec<Vec<usize>> = vec![Vec::new(); all.len()];
    let mut orphan = vec![false; all.len()];
    for (i, post) in all.iter().enumerate() {
        if post.commit.kind() != crate::git::PostKind::Reply {
            continue;
        }
        match crate::git::reply_parent_id(post.commit.message.as_str()) {
            Some(pid) => match by_id.get(pid) {
                Some(&parent) => children[parent].push(i),
                None => orphan[i] = true,
            },
            None => orphan[i] = true,
        }
    }

    // Roots are non-replies plus (when requested) orphan replies.
    let mut threaded = Vec::with_capacity(all.len());
    let mut emitted = vec![false; all.len()];
    for i in 0..all.len() {
        let is_root =
            all[i].commit.kind() != crate::git::PostKind::Reply || (show_orphans && orphan[i]);
        if is_root {
            emit_thread(i, 0, &all, &children, &mut emitted, &mut threaded);
        }
    }
    *posts = threaded;
}

/// Recursively append a post and its (already oldest-first) replies.
///
/// Each reply carries its nesting `depth`, used to indent the table row.
///
/// # Arguments
///
/// * `i` — the index of the post to emit.
/// * `depth` — the nesting depth of this post (0 for roots).
/// * `all` — all collected posts.
/// * `children` — child indices per parent.
/// * `emitted` — which posts have already been placed.
/// * `out` — the threaded output being built.
fn emit_thread(
    i: usize,
    depth: usize,
    all: &[Post],
    children: &[Vec<usize>],
    emitted: &mut [bool],
    out: &mut Vec<Post>,
) {
    if emitted[i] {
        return;
    }
    emitted[i] = true;
    let mut post = all[i].clone();
    post.depth = depth;
    out.push(post);
    for &child in &children[i] {
        emit_thread(child, depth + 1, all, children, emitted, out);
    }
}

/// Collect all posts from a repository's timeline and its followed users.
///
/// The sequential ids are left at `0`; [`ordered_posts`] assigns the real ids
/// after sorting. Each post records the pull URL of the repository it lives in
/// so its unique message id can be computed.
///
/// # Arguments
///
/// * `git` — the git backend.
/// * `paths` — resolved filesystem layout.
/// * `repo_cfg` — the active repository's configuration.
/// * `config` — the full configuration (tool programs, for message decryption).
/// * `no_follow` — when `true`, skip followed timelines and the local
///   "follow" commits so only the user's own posts and replies are listed.
/// * `repo` — the repository name (used as the local source label).
///
/// # Returns
///
/// The collected (unsorted) posts.
fn collect_posts(
    git: &dyn Git,
    paths: &Paths,
    repo_cfg: &crate::config::Repo,
    config: &Config,
    no_follow: bool,
    repo: &str,
) -> Result<Vec<Post>> {
    let mut posts = Vec::new();
    let repo_url = repo_cfg.pull_url.clone();
    for commit in git.log(&paths.timeline(repo))? {
        // `--no-follow` also hides the local "follow" commits, which record
        // the act of following another user. Their kind is `Follow` and they
        // carry no conversation content of their own.
        if no_follow && commit.kind() == crate::git::PostKind::Follow {
            continue;
        }
        let follow_label = follow_label(repo_cfg, &commit);
        posts.push(Post {
            id: 0,
            source: repo.to_string(),
            repo_url: repo_url.clone(),
            depth: 0,
            commit,
            plaintext: None,
            follow_label,
            signature_valid: None,
        });
    }

    // Sent direct messages live on a per-recipient branch named with the
    // followed user's id in the local timeline. They were encrypted for the
    // recipient, so they are never decrypted here; the sender's plaintext is
    // read back from the internal cache (see [`crate::cache`]) instead.
    for id in repo_cfg.following.keys() {
        let timeline = paths.timeline(repo);
        for commit in message_branch_commits(git, &timeline, id, repo)? {
            let message_id = crate::git::message_id(&repo_url, &commit.hash);
            let plaintext = crate::cache::load_message(paths, &message_id);
            posts.push(Post {
                id: 0,
                source: repo.to_string(),
                repo_url: repo_url.clone(),
                depth: 0,
                commit,
                plaintext,
                follow_label: None,
                signature_valid: None,
            });
        }
    }

    if !no_follow {
        let local_id = crate::ids::user_id(&repo_url);
        for dir in list_followed(&paths.follow(repo))? {
            let id = dir
                .file_name()
                .and_then(|s| s.to_str())
                .context("non-UTF-8 submodule folder name")?
                .to_string();
            let source = repo_cfg.display_name(&id);
            let url = repo_cfg
                .followed_url(&id)
                .with_context(|| format!("followed user `{id}` has no URL in the config"))?;
            for commit in git.log(&dir)? {
                let follow_label = follow_label(repo_cfg, &commit);
                posts.push(Post {
                    id: 0,
                    source: source.clone(),
                    repo_url: url.to_string(),
                    depth: 0,
                    commit,
                    plaintext: None,
                    follow_label,
                    signature_valid: None,
                });
            }
            // Received direct messages are addressed to us: they live on a
            // branch named with the local user id inside the followed timeline,
            // and are decrypted when our private key is available.
            for commit in message_branch_commits(git, &dir, &local_id, &source)? {
                let plaintext = crate::git::message_text(&commit.message)
                    .and_then(|payload| decrypt_message(config, paths, payload));
                posts.push(Post {
                    id: 0,
                    source: source.clone(),
                    repo_url: url.to_string(),
                    depth: 0,
                    commit,
                    plaintext,
                    follow_label: None,
                    signature_valid: None,
                });
            }
        }
    }
    Ok(posts)
}

/// Collect the commits of a direct-message branch, skipping any commit that is
/// not a message with a warning on stderr.
///
/// Message branches are expected to hold only `message <id> <payload>`
/// commits; anything else (e.g. a pushed-to branch used for something else, or
/// a manual commit) is not a conversation and is skipped.
///
/// # Arguments
///
/// * `git` — the git backend.
/// * `dir` — the repository directory holding the branch.
/// * `branch` — the branch name (a sha3 user id).
/// * `label` — human-readable label for the branch owner, used in warnings.
///
/// # Returns
///
/// The message commits on the branch, newest first.
fn message_branch_commits(
    git: &dyn Git,
    dir: &Path,
    branch: &str,
    label: &str,
) -> Result<Vec<Commit>> {
    let mut out = Vec::new();
    for commit in git.log_branch(dir, branch)? {
        if commit.kind() != PostKind::Message {
            eprintln!(
                "warning: skipping non-message commit `{}` on message branch of `{label}`",
                commit.hash
            );
            continue;
        }
        out.push(commit);
    }
    Ok(out)
}

/// Decrypt a received direct-message payload when the local private key is
/// available in the tl-owned private keyring.
///
/// Both key formats are tried, in the order their private keyrings are
/// populated. When no private key is present, or decryption fails (wrong key,
/// corrupt payload, missing tool), `None` is returned so the caller shows the
/// raw ciphertext.
///
/// # Arguments
///
/// * `config` — the configuration holding the `gpg`/`pqp` program paths.
/// * `paths` — resolved filesystem layout.
/// * `payload` — the base64-encoded ciphertext from the commit subject.
///
/// # Returns
///
/// The decrypted plaintext, or `None` when it cannot be produced.
fn decrypt_message(config: &Config, paths: &Paths, payload: &str) -> Option<String> {
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(payload.trim())
        .ok()?;
    let candidates = [
        (
            SigFormat::Pgp,
            config.gpg_program(),
            paths.private_keyring(SigFormat::Pgp),
        ),
        (
            SigFormat::Pqp,
            config.sign_program(),
            paths.private_keyring(SigFormat::Pqp),
        ),
    ];
    for (format, program, keyring) in candidates {
        if !dir_has_files(&keyring) {
            continue;
        }
        let cipher = cipher_for(format, program, keyring);
        if let Ok(plain) = cipher.decrypt(&bytes) {
            return String::from_utf8(plain).ok();
        }
    }
    None
}

/// Whether a directory exists and contains at least one entry.
///
/// Used to decide if a private keyring is populated before attempting a
/// decryption, avoiding pointless shell-outs to the crypto tool.
///
/// # Arguments
///
/// * `dir` — the directory to inspect.
///
/// # Returns
///
/// `true` when the directory exists and is not empty.
fn dir_has_files(dir: &Path) -> bool {
    std::fs::read_dir(dir)
        .map(|mut it| it.next().is_some())
        .unwrap_or(false)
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
            signed: false,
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
    fn list_merges_and_sorts_oldest_first() {
        let (paths, config, _dir) = setup(vec!["https://u1.git", "https://u2.git"]);
        let git =
            MockGit::with_commits(vec![commit("01", "oldest-own"), commit("03", "newest-own")]);
        // MockGit returns the same commits for every repo, so the ordering test
        // is driven by the date sort alone.
        let posts = run(&git, &paths, &config, "main", ListOptions::default()).expect("run");
        assert!(posts[0].commit.date <= posts.last().unwrap().commit.date);
        assert!(posts.len() >= 4);
    }

    #[test]
    fn list_ids_are_sequential() {
        let (paths, config, _dir) = setup(vec!["https://u1.git"]);
        let git = MockGit::with_commits(vec![commit("01", "a"), commit("02", "b")]);
        let posts = run(&git, &paths, &config, "main", ListOptions::default()).expect("run");
        for (i, post) in posts.iter().enumerate() {
            assert_eq!(post.id, i + 1);
        }
        assert_eq!(posts[0].id, 1);
        assert_eq!(posts[posts.len() - 1].id, posts.len());
    }

    #[test]
    fn find_by_id_returns_matching_post() {
        let (paths, config, _dir) = setup(vec![]);
        let git = MockGit::with_commits(vec![commit("01", "a"), commit("03", "c")]);
        // The oldest post (date 01) is id 1.
        let post = find_by_id(&git, &paths, &config, "main", 1)
            .expect("run")
            .expect("post");
        assert_eq!(post.commit.date, "2026-01-01T10:00:00+00:00");
        let post = find_by_id(&git, &paths, &config, "main", 2)
            .expect("run")
            .expect("post");
        assert_eq!(post.commit.date, "2026-01-03T10:00:00+00:00");
    }

    #[test]
    fn follow_display_uses_alias_and_url() {
        let url = "https://example.com/bob.git";
        let id = crate::ids::user_id(url);
        let mut repo_cfg = crate::config::Repo::default();
        repo_cfg.add_following(&id, url);
        repo_cfg.set_alias(&id, "bob");
        let commit = Commit {
            hash: "h".into(),
            author: "a".into(),
            date: "2026-01-01T10:00:00+00:00".into(),
            message: format!("follow {url}"),
            signed: false,
        };
        assert_eq!(follow_label(&repo_cfg, &commit).as_deref(), Some("bob"));

        let mut p = post("01", "p", url, &format!("follow {url}"));
        p.follow_label = follow_label(&repo_cfg, &p.commit);
        assert_eq!(p.display_message(), format!("bob ({url})"));
    }

    #[test]
    fn follow_display_uses_short_id_without_alias() {
        let url = "https://example.com/carol.git";
        let id = crate::ids::user_id(url);
        let mut repo_cfg = crate::config::Repo::default();
        repo_cfg.add_following(&id, url);
        let commit = Commit {
            hash: "h".into(),
            author: "a".into(),
            date: "2026-01-01T10:00:00+00:00".into(),
            message: format!("follow {url}"),
            signed: false,
        };
        let short = crate::ids::short_id(&id);
        assert_eq!(
            follow_label(&repo_cfg, &commit).as_deref(),
            Some(short.as_str())
        );

        let mut p = post("01", "p", url, &format!("follow {url}"));
        p.follow_label = follow_label(&repo_cfg, &p.commit);
        assert_eq!(p.display_message(), format!("{short} ({url})"));
    }

    #[test]
    fn find_by_id_returns_none_for_missing() {
        let (paths, config, _dir) = setup(vec![]);
        let git = MockGit::with_commits(vec![commit("01", "a")]);
        assert!(find_by_id(&git, &paths, &config, "main", 99)
            .expect("run")
            .is_none());
    }

    fn post(day: &str, hash: &str, url: &str, msg: &str) -> Post {
        Post {
            id: 0,
            source: "main".into(),
            repo_url: url.into(),
            depth: 0,
            commit: Commit {
                hash: hash.into(),
                author: "a".into(),
                date: format!("2026-01-{day}T10:00:00+00:00"),
                message: msg.into(),
                signed: false,
            },
            plaintext: None,
            follow_label: None,
            signature_valid: None,
        }
    }

    fn reply_to(day: &str, hash: &str, url: &str, parent: &str, text: &str) -> Post {
        let parent_id = crate::git::message_id(url, parent);
        let subject = format!("{}{parent_id} {text}", crate::git::REPLY_PREFIX);
        post(day, hash, url, &subject)
    }

    fn seen_with(paths: &Paths, repo: &str, ids: &[&str]) -> crate::seen::Seen {
        let mut seen = crate::seen::Seen::load(paths, repo).expect("load");
        for id in ids {
            seen.mark(id);
        }
        seen
    }

    #[test]
    fn new_posts_boundary_separates_old_from_new_oldest_first() {
        let dir = tempdir().expect("tempdir");
        let paths = Paths::resolve(
            Some(&dir.path().join("data")),
            Some(&dir.path().join("cfg").join("tl.toml")),
        )
        .expect("paths");
        let url = "https://example.com/a.git";
        let old1 = post("01", "old1", url, "seen before");
        let old2 = post("02", "old2", url, "seen before too");
        let new1 = post("03", "new1", url, "brand new");
        let seen = seen_with(
            &paths,
            "main",
            &[
                &crate::git::message_id(url, "old1"),
                &crate::git::message_id(url, "old2"),
            ],
        );
        let posts = vec![old1, old2, new1];
        // New posts sit at the bottom (oldest-first): the line goes before them.
        assert_eq!(new_posts_boundary(&posts, &seen, false), Some(2));
        // With --reverse the display is newest-first, so the new post is at the
        // top and the line goes after it.
        let reversed = vec![
            post("03", "new1", url, "brand new"),
            post("02", "old2", url, "seen before too"),
            post("01", "old1", url, "seen before"),
        ];
        assert_eq!(new_posts_boundary(&reversed, &seen, true), Some(1));
    }

    #[test]
    fn new_posts_boundary_none_when_all_seen_or_all_new() {
        let dir = tempdir().expect("tempdir");
        let paths = Paths::resolve(
            Some(&dir.path().join("data")),
            Some(&dir.path().join("cfg").join("tl.toml")),
        )
        .expect("paths");
        let url = "https://example.com/a.git";
        let seen_all = seen_with(&paths, "main", &[&crate::git::message_id(url, "old1")]);
        let all_old = vec![post("01", "old1", url, "seen")];
        assert_eq!(new_posts_boundary(&all_old, &seen_all, false), None);
        assert_eq!(new_posts_boundary(&all_old, &seen_all, true), None);

        // First run: nothing was printed before, so every post is new — there
        // is no old/new split to draw yet.
        let nothing = seen_with(&paths, "main", &[]);
        let all_new = vec![post("01", "old1", url, "new")];
        assert_eq!(new_posts_boundary(&all_new, &nothing, false), None);
        assert_eq!(new_posts_boundary(&all_new, &nothing, true), None);
    }

    #[test]
    fn new_posts_boundary_empty_list() {
        let dir = tempdir().expect("tempdir");
        let paths = Paths::resolve(
            Some(&dir.path().join("data")),
            Some(&dir.path().join("cfg").join("tl.toml")),
        )
        .expect("paths");
        let seen = seen_with(&paths, "main", &[]);
        assert_eq!(new_posts_boundary(&[], &seen, false), None);
        assert_eq!(new_posts_boundary(&[], &seen, true), None);
    }

    #[test]
    fn new_posts_separator_is_a_horizontal_line() {
        let line = new_posts_separator();
        assert_eq!(line.chars().count(), 30);
        assert!(line.chars().all(|c| c == '─'));
    }

    #[test]
    fn thread_places_reply_under_parent() {
        let url = "https://example.com/a.git";
        let mut posts = vec![
            post("03", "rep1", url, "reply later"),
            post("01", "orig", url, "original post"),
            reply_to("02", "rep1", url, "orig", "my reply"),
        ];
        thread_posts(&mut posts, false);
        // Original (id-assigned later) then its reply directly below.
        assert_eq!(posts[0].commit.hash, "orig");
        assert_eq!(posts[1].commit.hash, "rep1");
        assert_eq!(posts.len(), 2);
    }

    #[test]
    fn thread_drops_orphan_unless_shown() {
        let url = "https://example.com/a.git";
        let orphan = reply_to("02", "rep1", url, "missing-parent", "hi");
        let base = post("01", "orig", url, "original post");

        let mut dropped = vec![orphan.clone(), base.clone()];
        thread_posts(&mut dropped, false);
        assert_eq!(dropped.len(), 1);
        assert_eq!(dropped[0].commit.hash, "orig");

        let mut shown = vec![orphan.clone(), base.clone()];
        thread_posts(&mut shown, true);
        assert_eq!(shown.len(), 2);
    }

    #[test]
    fn thread_nests_replies_recursively() {
        let url = "https://example.com/a.git";
        let mut posts = vec![
            post("01", "orig", url, "original"),
            reply_to("02", "r1", url, "orig", "first reply"),
            reply_to("03", "r2", url, "r1", "nested reply"),
        ];
        thread_posts(&mut posts, false);
        assert_eq!(posts.len(), 3);
        assert_eq!(posts[0].commit.hash, "orig");
        assert_eq!(posts[1].commit.hash, "r1");
        assert_eq!(posts[2].commit.hash, "r2");
    }

    #[test]
    fn json_post_serializes_post_fields() {
        let url = "https://example.com/a.git";
        let mut p = post("01", "abc", url, "hello world");
        p.id = 7;
        let json = JsonPost::from_post(p.clone(), DEFAULT_DATE_FORMAT);
        assert_eq!(json.id, 7);
        assert_eq!(json.source, "main");
        assert_eq!(json.kind, "post");
        assert_eq!(json.date, "2026-01-01 10:00:00");
        assert_eq!(json.message, "hello world");
        assert_eq!(json.message_id, crate::git::message_id(url, "abc"));
        assert_eq!(json.parent_id, None);

        let value = serde_json::to_value(&json).expect("serialize");
        assert_eq!(value["kind"], "post");
        assert!(value.get("parent_id").is_none());
    }

    #[test]
    fn json_post_exposes_reply_parent() {
        let url = "https://example.com/a.git";
        let p = reply_to("02", "rep", url, "abc", "nice one");
        let json = JsonPost::from_post(p, DEFAULT_DATE_FORMAT);
        assert_eq!(json.kind, "reply");
        assert_eq!(json.message, "nice one");
        assert_eq!(
            json.parent_id.as_deref(),
            Some(crate::git::message_id(url, "abc").as_str())
        );
    }

    #[test]
    fn field_parse_accepts_valid_names() {
        let fields =
            Field::parse("id,date,user,kind,message,account,commit,repo,message_id,parent")
                .expect("parse");
        assert_eq!(fields.len(), 10);
        assert_eq!(fields[0], Field::Id);
        assert_eq!(fields[8], Field::MessageId);
        assert_eq!(fields[9], Field::Parent);
    }

    #[test]
    fn field_parse_handles_whitespace() {
        let fields = Field::parse(" id , message , commit ").expect("parse");
        assert_eq!(fields, vec![Field::Id, Field::Message, Field::Commit]);
    }

    #[test]
    fn field_parse_rejects_unknown() {
        let err = Field::parse("id,bogus").unwrap_err();
        assert!(err.to_string().contains("unknown field"));
    }

    #[test]
    fn render_row_defaults_match_table() {
        let url = "https://example.com/a.git";
        let mut p = post("01", "abc", url, "hello world");
        p.id = 3;
        let row = render_row(
            &p,
            DEFAULT_DATE_FORMAT,
            &KindChars::default(),
            &TableColors::default(),
            &Field::defaults(),
            0,
        );
        assert_eq!(row, "3.  2026-01-01 10:00:00  @main  💬  hello world");
    }

    #[test]
    fn render_row_shows_extra_fields() {
        let url = "https://example.com/a.git";
        let mut p = post("01", "abc123", url, "hi");
        p.id = 1;
        let row = render_row(
            &p,
            DEFAULT_DATE_FORMAT,
            &KindChars::default(),
            &TableColors::default(),
            &Field::parse("id,account,commit,repo,message_id").expect("parse"),
            0,
        );
        let account = crate::ids::user_id(url);
        let expected = format!(
            "1.  {account}  abc123  {url}  {}",
            crate::git::message_id(url, "abc123")
        );
        assert_eq!(row, expected);
    }

    #[test]
    fn render_row_shows_reply_parent() {
        let url = "https://example.com/a.git";
        let p = reply_to("02", "rep", url, "abc", "nice one");
        let row = render_row(
            &p,
            DEFAULT_DATE_FORMAT,
            &KindChars::default(),
            &TableColors::default(),
            &Field::parse("kind,message,parent").expect("parse"),
            0,
        );
        assert_eq!(
            row,
            format!("reply  nice one  {}", crate::git::message_id(url, "abc"))
        );
    }

    #[test]
    fn render_row_shows_kind_chars() {
        let url = "https://example.com/a.git";
        let post_p = post("01", "p1", url, "a post");
        let reply_p = reply_to("02", "r1", url, "p1", "a reply");
        let fields = Field::parse("kind_char").expect("parse");
        let chars = KindChars::default();
        assert_eq!(
            render_row(
                &post_p,
                DEFAULT_DATE_FORMAT,
                &chars,
                &TableColors::default(),
                &fields,
                0
            ),
            "💬"
        );
        assert_eq!(
            render_row(
                &reply_p,
                DEFAULT_DATE_FORMAT,
                &chars,
                &TableColors::default(),
                &fields,
                0
            ),
            "⤷"
        );
        let custom = KindChars::from_options(
            Some('P'),
            Some('F'),
            Some('R'),
            Some('B'),
            None,
            None,
            None,
            None,
            None,
        );
        assert_eq!(
            render_row(
                &post_p,
                DEFAULT_DATE_FORMAT,
                &custom,
                &TableColors::default(),
                &fields,
                0
            ),
            "P"
        );
        assert_eq!(
            render_row(
                &reply_p,
                DEFAULT_DATE_FORMAT,
                &custom,
                &TableColors::default(),
                &fields,
                0
            ),
            "R"
        );
    }

    #[test]
    fn user_char_prefixes_user_column_customizable() {
        let url = "https://example.com/a.git";
        let mut p = post("01", "abc", url, "hello");
        p.id = 1;

        // Default user char prefixes the user column with '@'.
        let row = render_row(
            &p,
            DEFAULT_DATE_FORMAT,
            &KindChars::default(),
            &TableColors::default(),
            &Field::parse("user").expect("parse"),
            0,
        );
        assert_eq!(row, "@main");

        // A custom user char replaces the default prefix.
        let custom =
            KindChars::from_options(None, None, None, None, None, None, None, None, Some('~'));
        let row = render_row(
            &p,
            DEFAULT_DATE_FORMAT,
            &custom,
            &TableColors::default(),
            &Field::parse("user").expect("parse"),
            0,
        );
        assert_eq!(row, "~main");
    }

    #[test]
    fn render_row_shows_signed_kind() {
        let url = "https://example.com/a.git";
        let mut p = post("01", "p1", url, "a post");
        p.commit.signed = true;
        let chars = KindChars::default();
        let colors = TableColors::default();

        // The kind name gains a +signed suffix.
        let row = render_row(
            &p,
            DEFAULT_DATE_FORMAT,
            &chars,
            &colors,
            &Field::parse("kind").expect("parse"),
            0,
        );
        assert_eq!(row, "post+signed");

        // The kind char shows the signed character followed by the kind
        // character, so no information is lost: `✹💬` for a signed post.
        let row = render_row(
            &p,
            DEFAULT_DATE_FORMAT,
            &chars,
            &colors,
            &Field::parse("kind_char").expect("parse"),
            0,
        );
        assert_eq!(row, "✹💬");

        // The signed char is configurable and still precedes the kind char.
        let custom =
            KindChars::from_options(None, None, None, None, None, None, Some('S'), None, None);
        let row = render_row(
            &p,
            DEFAULT_DATE_FORMAT,
            &custom,
            &colors,
            &Field::parse("kind_char").expect("parse"),
            0,
        );
        assert_eq!(row, "S💬");
    }

    #[test]
    fn render_row_distinguishes_valid_and_invalid_signatures() {
        let url = "https://example.com/a.git";
        let chars = KindChars::default();
        let colors = TableColors::default();

        // A valid signature keeps the plain +signed suffix and the signed char.
        let mut valid = post("01", "p1", url, "a post");
        valid.commit.signed = true;
        valid.signature_valid = Some(true);
        let row = render_row(
            &valid,
            DEFAULT_DATE_FORMAT,
            &chars,
            &colors,
            &Field::parse("kind").expect("parse"),
            0,
        );
        assert_eq!(row, "post+signed");
        let row = render_row(
            &valid,
            DEFAULT_DATE_FORMAT,
            &chars,
            &colors,
            &Field::parse("kind_char").expect("parse"),
            0,
        );
        assert_eq!(row, "✹💬");

        // An invalid or unverifiable signature gets its own kind and char.
        let mut invalid = post("02", "p2", url, "a post");
        invalid.commit.signed = true;
        invalid.signature_valid = Some(false);
        let row = render_row(
            &invalid,
            DEFAULT_DATE_FORMAT,
            &chars,
            &colors,
            &Field::parse("kind").expect("parse"),
            0,
        );
        assert_eq!(row, "post+signed+invalid");
        let row = render_row(
            &invalid,
            DEFAULT_DATE_FORMAT,
            &chars,
            &colors,
            &Field::parse("kind_char").expect("parse"),
            0,
        );
        assert_eq!(row, "✗💬");

        // The invalid char is configurable too.
        let custom =
            KindChars::from_options(None, None, None, None, None, None, None, Some('X'), None);
        let row = render_row(
            &invalid,
            DEFAULT_DATE_FORMAT,
            &custom,
            &colors,
            &Field::parse("kind_char").expect("parse"),
            0,
        );
        assert_eq!(row, "X💬");
    }

    #[test]
    fn table_colors_paint_signed_kind_char() {
        let mut colors = TableColors::default();
        colors.set_enabled(true);
        colors.set_signed(crate::color::ColorSpec::parse("green").expect("parse"));
        assert_eq!(
            colors.paint(Field::KindChar, Some(true), "S"),
            "\x1b[38;5;2mS\x1b[0m"
        );
        assert_eq!(
            colors.paint(Field::KindChar, None, "💬"),
            "\x1b[38;5;3;1m💬\x1b[0m"
        );
    }

    #[test]
    fn render_table_aligns_columns() {
        let url = "https://example.com/a.git";
        let mut p1 = post("01", "abc", url, "hello world");
        p1.id = 1;
        let mut p2 = post("02", "longhash", url, "hi");
        p2.id = 2;

        let rows = render_table(
            &[p1, p2],
            DEFAULT_DATE_FORMAT,
            &KindChars::default(),
            &TableColors::default(),
            &Field::parse("id,user,message").expect("parse"),
            0,
        );

        // The id column is width 2 ("1.", "2."), the user column is padded to
        // the width of "@main" (5), and the message column is last/unpadded.
        assert_eq!(rows[0], "1.  @main  hello world");
        assert_eq!(rows[1], "2.  @main  hi");
        // Both user values start at the same column.
        let c0 = rows[0].find("@main").expect("@main in row 0");
        let c1 = rows[1].find("@main").expect("@main in row 1");
        assert_eq!(c0, c1);
    }

    #[test]
    fn render_table_indents_replies_by_depth() {
        let url = "https://example.com/a.git";
        let mut posts = vec![
            post("01", "orig", url, "original"),
            reply_to("02", "r1", url, "orig", "first reply"),
            reply_to("03", "r2", url, "r1", "nested reply"),
        ];
        thread_posts(&mut posts, false);
        for (i, p) in posts.iter_mut().enumerate() {
            p.id = i + 1;
        }
        let fields = Field::parse("id,user,message").expect("parse");
        let colors = TableColors::default();

        // The indent affects only the message column: the id and user columns
        // stay aligned while the message of each reply is pushed right.
        let rows = render_table(
            &posts,
            DEFAULT_DATE_FORMAT,
            &KindChars::default(),
            &colors,
            &fields,
            2,
        );
        assert_eq!(rows[0], "1.  @main  original");
        assert_eq!(rows[1], "2.  @main    first reply");
        assert_eq!(rows[2], "3.  @main      nested reply");
        // The user column is not shifted by the reply indent.
        let c0 = rows[0].find("@main").expect("@main in row 0");
        let c1 = rows[1].find("@main").expect("@main in row 1");
        let c2 = rows[2].find("@main").expect("@main in row 2");
        assert_eq!(c0, c1);
        assert_eq!(c0, c2);

        // Custom indent width.
        let rows = render_table(
            &posts,
            DEFAULT_DATE_FORMAT,
            &KindChars::default(),
            &colors,
            &fields,
            4,
        );
        assert_eq!(rows[1], "2.  @main      first reply");
        assert_eq!(rows[2], "3.  @main          nested reply");
    }

    #[test]
    fn render_table_paints_when_enabled() {
        let url = "https://example.com/a.git";
        let mut p = post("01", "abc", url, "hello world");
        p.id = 1;
        let fields = Field::defaults();

        let mut colors = TableColors::default();
        colors.set_enabled(true);
        colors.set_field(
            Field::User,
            crate::color::ColorSpec::parse("red").expect("parse"),
        );
        let row = render_table(
            &[p.clone()],
            DEFAULT_DATE_FORMAT,
            &KindChars::default(),
            &colors,
            &fields,
            0,
        )
        .pop()
        .expect("row");
        assert!(row.contains("\x1b[38;5;1m"), "row: {row:?}");
        assert!(row.contains("hello world"));

        // Disabled colors leave the row plain.
        let mut plain = TableColors::default();
        plain.set_enabled(false);
        let row = render_table(
            &[p],
            DEFAULT_DATE_FORMAT,
            &KindChars::default(),
            &plain,
            &fields,
            0,
        )
        .pop()
        .expect("row");
        assert!(!row.contains('\x1b'), "row: {row:?}");
    }

    #[test]
    fn table_colors_override_per_field() {
        let mut colors = TableColors::default();
        colors.set_enabled(true);
        colors.set_field(
            Field::Id,
            crate::color::ColorSpec::parse("blue").expect("parse"),
        );
        assert_eq!(colors.paint(Field::Id, None, "1."), "\x1b[38;5;4m1.\x1b[0m");
        // A field with no spec is unchanged.
        assert_eq!(colors.paint(Field::Message, None, "hi"), "hi");
    }

    #[test]
    fn table_colors_default_url_regex_matches_http_file_urls() {
        let mut colors = TableColors::default();
        colors.set_enabled(true);
        // The default URL color highlights http(s) and file URLs and leaves
        // the rest of the message (which has no field color) as-is.
        let painted =
            colors.paint_message("see https://example.com/x, http://y.z and file:///etc/hosts");
        // The URL is wrapped in the default bright-blue, underline spec. A
        // trailing punctuation mark is left outside the highlighted match.
        assert!(
            painted.contains("\x1b[38;5;12;4mhttps://example.com/x\x1b[0m,"),
            "painted: {painted:?}"
        );
        assert!(
            painted.contains("\x1b[38;5;12;4mhttp://y.z\x1b[0m"),
            "painted: {painted:?}"
        );
        assert!(
            painted.contains("\x1b[38;5;12;4mfile:///etc/hosts\x1b[0m"),
            "painted: {painted:?}"
        );
        assert!(painted.contains("and"), "painted: {painted:?}");
    }

    #[test]
    fn table_colors_url_regex_and_color_overridable() {
        let mut colors = TableColors::default();
        colors.set_enabled(true);
        colors.set_url_color(crate::color::ColorSpec::parse("green").expect("parse"));
        colors.set_url_regex(regex::Regex::new(r"@[A-Za-z0-9_]+").expect("regex"));
        let painted = colors.paint_message("ping @alice at @bob");
        assert_eq!(
            painted,
            "ping \x1b[38;5;2m@alice\x1b[0m at \x1b[38;5;2m@bob\x1b[0m"
        );
    }

    #[test]
    fn table_colors_mentions_highlighted_by_default() {
        let mut colors = TableColors::default();
        colors.set_enabled(true);
        let painted = colors.paint_message("hi @c52f5b08 and @nobody here");
        // Unknown ids are left as-is but painted in the default mention color.
        assert!(
            painted.contains("\x1b[38;5;13m@c52f5b08\x1b[0m"),
            "painted: {painted:?}"
        );
        assert!(
            painted.contains("\x1b[38;5;13m@nobody\x1b[0m"),
            "painted: {painted:?}"
        );
        assert!(painted.contains("and"), "painted: {painted:?}");
    }

    #[test]
    fn table_colors_mentions_rewrite_known_aliases() {
        let mut colors = TableColors::default();
        colors.set_enabled(true);
        colors.set_aliases([("c52f5b08e1f0".to_string(), "bob".to_string())]);
        let painted = colors.paint_message("said @c52f5b08e1f0 hello");
        // The known id is rewritten to its alias (keeping the '@' prefix) and
        // painted with the mention color.
        assert_eq!(painted, "said \x1b[38;5;13m@bob\x1b[0m hello");
    }

    #[test]
    fn table_colors_mentions_custom_regex_and_color() {
        let mut colors = TableColors::default();
        colors.set_enabled(true);
        colors.set_mention_color(crate::color::ColorSpec::parse("green").expect("parse"));
        colors.set_mention_regex(regex::Regex::new(r"user_[0-9]+").expect("regex"));
        let painted = colors.paint_message("ping user_42 done");
        assert_eq!(painted, "ping \x1b[38;5;2muser_42\x1b[0m done");
    }

    #[test]
    fn table_colors_paint_message_disabled_returns_text() {
        let colors = TableColors::default(); // disabled by default
        assert_eq!(
            colors.paint_message("https://example.com/x"),
            "https://example.com/x"
        );
    }

    #[test]
    fn table_colors_paint_message_no_url_matches_unchanged() {
        let mut colors = TableColors::default();
        colors.set_enabled(true);
        assert_eq!(colors.paint_message("no url here"), "no url here");
    }

    #[test]
    fn list_no_follow_skips_followed() {
        let (paths, config, _dir) = setup(vec!["https://u1.git"]);
        // Two local commits: a regular "mine" post and a "follow ..." commit
        // (the latter is what `tl follow` records in the local timeline).
        let git = MockGit::with_commits(vec![
            commit("02", "mine"),
            commit("03", "follow https://u1.git"),
        ]);
        let posts = run(
            &git,
            &paths,
            &config,
            "main",
            ListOptions {
                no_follow: true,
                ..ListOptions::default()
            },
        )
        .expect("run");
        // Only the local "mine" post is listed: the followed timeline is
        // skipped AND the local "follow" commit is hidden.
        assert!(posts.iter().all(|p| p.source == "main"));
        assert!(posts.iter().all(|p| p.commit.message == "mine"));
        assert_eq!(posts.len(), 1);
    }

    #[test]
    fn list_limit_truncates() {
        let (paths, config, _dir) = setup(vec!["https://u1.git"]);
        let git = MockGit::with_commits(vec![
            commit("01", "a"),
            commit("02", "b"),
            commit("03", "c"),
        ]);
        let posts = run(
            &git,
            &paths,
            &config,
            "main",
            ListOptions {
                limit: Some(2),
                ..ListOptions::default()
            },
        )
        .expect("run");
        assert_eq!(posts.len(), 2);
    }

    #[test]
    fn list_reverse_flips_to_newest_first() {
        let (paths, config, _dir) = setup(vec![]);
        let git = MockGit::with_commits(vec![commit("01", "a"), commit("03", "c")]);
        // The default is oldest first; --reverse flips it to newest first.
        let posts = run(
            &git,
            &paths,
            &config,
            "main",
            ListOptions {
                reverse: true,
                ..ListOptions::default()
            },
        )
        .expect("run");
        assert_eq!(posts[0].commit.date, "2026-01-03T10:00:00+00:00");
        assert_eq!(posts[1].commit.date, "2026-01-01T10:00:00+00:00");
    }

    #[test]
    fn list_uses_aliases_for_sources() {
        let (paths, config, _dir) = setup(vec!["https://u1.git"]);
        let git = MockGit::with_commits(vec![commit("02", "hi")]);
        let posts = run(&git, &paths, &config, "main", ListOptions::default()).expect("run");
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
        let err = run(&git, &paths, &config, "main", ListOptions::default()).unwrap_err();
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
        let err = run(&git, &paths, &config, "main", ListOptions::default()).unwrap_err();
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

    #[test]
    fn list_includes_sent_messages_from_recipient_branches() {
        let (paths, config, _dir) = setup(vec!["https://u1.git"]);
        let id = crate::ids::user_id("https://u1.git");
        let subject = format!("{}{id} Q0lQSEVSRUQ=", crate::git::MESSAGE_PREFIX);
        let git = MockGit::with_branch(&id, vec![commit("02", &subject)]);
        let posts = run(&git, &paths, &config, "main", ListOptions::default()).expect("run");
        let msg = posts
            .iter()
            .find(|p| p.commit.kind() == crate::git::PostKind::Message)
            .expect("message post");
        // Sent messages live in the local timeline. Without a cached
        // plaintext the table shows the placeholder, never the ciphertext.
        assert_eq!(msg.source, "main");
        assert_eq!(msg.display_message(), MESSAGE_HIDDEN);
    }

    #[test]
    fn list_shows_cached_plaintext_for_sent_messages() {
        let (paths, config, _dir) = setup(vec!["https://u1.git"]);
        let id = crate::ids::user_id("https://u1.git");
        let subject = format!("{}{id} Q0lQSEVSRUQ=", crate::git::MESSAGE_PREFIX);
        let git = MockGit::with_branch(&id, vec![commit("02", &subject)]);

        // The sender's words were cached by `tl message` (outside the repo).
        // The mock `commit` helper prefixes hashes with `h-`.
        let message_id = crate::git::message_id("p", "h-02");
        crate::cache::save_message(&paths, &message_id, "hola u1").expect("cache");

        let posts = run(&git, &paths, &config, "main", ListOptions::default()).expect("run");
        let msg = posts
            .iter()
            .find(|p| p.commit.kind() == crate::git::PostKind::Message)
            .expect("message post");
        assert_eq!(msg.display_message(), "hola u1");
    }

    #[test]
    fn list_decrypts_received_messages_when_private_key_available() {
        let (paths, mut config, dir) = setup(vec!["https://u1.git"]);
        let local_id = crate::ids::user_id("p");
        let payload = base64::engine::general_purpose::STANDARD.encode(b"CIPHERED");
        let subject = format!("{}{local_id} {payload}", crate::git::MESSAGE_PREFIX);
        let git = MockGit::with_branch(&local_id, vec![commit("02", &subject)]);

        // A fake gpg binary plus a populated private keyring.
        let tool = fake_tool(dir.path());
        config.sign.gpg_program = Some(tool.to_string_lossy().into_owned());
        let private = paths.private_keyring(SigFormat::Pgp);
        std::fs::create_dir_all(&private).expect("mkdir");
        std::fs::write(private.join("secret"), b"key").expect("write key");

        let posts = run(&git, &paths, &config, "main", ListOptions::default()).expect("run");
        let msg = posts
            .iter()
            .find(|p| p.commit.kind() == crate::git::PostKind::Message)
            .expect("message post");
        assert_eq!(msg.source, "user0");
        assert_eq!(msg.display_message(), "PLAIN");
    }

    #[test]
    fn list_hides_ciphertext_without_private_key() {
        let (paths, config, _dir) = setup(vec!["https://u1.git"]);
        let local_id = crate::ids::user_id("p");
        let payload = base64::engine::general_purpose::STANDARD.encode(b"CIPHERED");
        let subject = format!("{}{local_id} {payload}", crate::git::MESSAGE_PREFIX);
        let git = MockGit::with_branch(&local_id, vec![commit("02", &subject)]);
        let posts = run(&git, &paths, &config, "main", ListOptions::default()).expect("run");
        let msg = posts
            .iter()
            .find(|p| p.commit.kind() == crate::git::PostKind::Message)
            .expect("message post");
        // A received message that cannot be decrypted shows the placeholder,
        // never the ciphertext.
        assert_eq!(msg.display_message(), MESSAGE_HIDDEN);
    }

    #[test]
    fn list_skips_non_message_commits_on_message_branch() {
        let (paths, config, _dir) = setup(vec!["https://u1.git"]);
        let id = crate::ids::user_id("https://u1.git");
        let subject = format!("{}{id} Q0lQSEVSRUQ=", crate::git::MESSAGE_PREFIX);
        let git = MockGit::with_branch(
            &id,
            vec![commit("02", &subject), commit("03", "not a message")],
        );
        let posts = run(&git, &paths, &config, "main", ListOptions::default()).expect("run");
        let messages: Vec<_> = posts
            .iter()
            .filter(|p| p.commit.kind() == crate::git::PostKind::Message)
            .collect();
        assert_eq!(messages.len(), 1);
        assert_eq!(messages[0].commit.message, subject);
    }

    #[test]
    fn decrypt_message_returns_none_for_unknown_payload() {
        let dir = tempdir().expect("tempdir");
        let paths = Paths::resolve(
            Some(&dir.path().join("data")),
            Some(&dir.path().join("cfg").join("tl.toml")),
        )
        .expect("paths");
        let config = Config::default();
        // No private keyring: nothing to decrypt with.
        assert_eq!(decrypt_message(&config, &paths, "bm90LXZhbGlk"), None);
    }

    /// Write an executable fake `gpg`/`pqp` binary whose decryption prints
    /// `PLAIN` on stdout.
    fn fake_tool(dir: &std::path::Path) -> std::path::PathBuf {
        let path = dir.join("fake-gpg");
        let script = "#!/bin/sh\n\
                      case \" $* \" in\n\
                        *\" --decrypt \"*)\n\
                          printf '%s' 'PLAIN'\n\
                          exit 0 ;;\n\
                      esac\n\
                      printf '%s' 'CIPHERED'\n\
                      exit 0\n";
        std::fs::write(&path, script).expect("write fake tool");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))
                .expect("chmod fake tool");
        }
        path
    }
}
