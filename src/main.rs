//! `tl` — a social network built on top of git.
//!
//! Entry point for the `tl` binary. Parses the command line with `clap`,
//! resolves the filesystem layout and configuration file, and dispatches to the
//! matching command implementation.
//!
//! # Commands
//!
//! * `tl create [--repo <NAME>] --pull-url <URL> --push-url <URL>` — bootstrap
//!   a user timeline repository (the first one created becomes the default).
//! * `tl crypto --pqp|--gpg [--generate]` — generate or inspect keys for the
//!   active repository.
//! * `tl follow <URL> [--alias <NAME>]` — follow another user's timeline.
//! * `tl git <ARGS>...` — run raw `git` commands in the active repository's
//!   timeline, propagating the exit code.
//! * `tl info` — show details about a repository's timeline.
//! * `tl list [--limit <N>] [--no-follow] [--reverse] [--date-format <FMT>]` —
//!   print the timeline, formatting post dates with `FMT` (strftime-style).
//! * `tl post <MESSAGE> [--attach <FILE>]... [--sign]` — publish a post,
//!   optionally attaching files; `--sign` signs it with PQP (key from
//!   `--signer` or the `[sign] key` config).
//! * `tl reply <ID> <MESSAGE> [--attach <FILE>]... [--sign]` — reply to a post.
//! * `tl repost <ID> [--sign]` — share a post on your own timeline,
//!   encapsulating the original message (and its signature) in the repost.
//! * `tl reset` — discard any dirty files in a repository's timeline.
//! * `tl sync` — pull new messages from your remote and followed users.
//! * `tl verify <ID>` — verify the signature of a post.
//!
//! # Global options
//!
//! * `--config <PATH>` — override the configuration file path.
//! * `--data <PATH>` — override the data root directory.
//! * `--repo <NAME>` — the repository to operate on (defaults to the first
//!   created).
//!
//! See the crate-level documentation in `src/lib.rs` for the full reference.

use std::io::IsTerminal;
use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::Result;
use clap::{Args, Parser, Subcommand};

use tl::commands;
use tl::config::Config;
use tl::git::SystemGit;
use tl::paths::Paths;

/// tl — a social network built on top of git.
#[derive(Debug, Parser)]
#[command(name = "tl", version, about, long_about = None)]
struct Cli {
    /// Override the configuration file path.
    #[arg(long, global = true)]
    config: Option<PathBuf>,

    /// Override the data root directory (where the timelines live).
    #[arg(long, global = true)]
    data: Option<PathBuf>,

    /// Name of the repository to use (defaults to the first created).
    #[arg(long, global = true)]
    repo: Option<String>,

    /// Never emit ANSI color codes, even when stdout is a terminal.
    #[arg(long, global = true)]
    no_color: bool,

    /// Always emit ANSI color codes, even when stdout is not a terminal.
    #[arg(long, global = true)]
    force_color: bool,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Create the local user timeline repository.
    Create(CreateArgs),
    /// Generate or inspect keys for the active repository.
    Crypto(CryptoArgs),
    /// Follow another user's timeline.
    Follow(FollowArgs),
    /// Run raw git commands in the active repository's timeline.
    Git(GitArgs),
    /// Show details about the local timeline.
    Info,
    /// List posts from your timeline and the users you follow.
    List(Box<ListArgs>),
    /// Send an encrypted direct message to a followed user.
    Message(MessageArgs),
    /// Publish a new post on your timeline.
    Post(PostArgs),
    /// Reply to a post shown in the timeline.
    Reply(ReplyArgs),
    /// Share a post shown in the timeline on your own timeline.
    Repost(RepostArgs),
    /// Discard any dirty files in a repository's timeline.
    Reset,
    /// Update your local timeline with new messages from your remote and the
    /// users you follow.
    Sync,
    /// Verify the signature of a post.
    Verify(VerifyArgs),
}

#[derive(Debug, Args)]
struct CreateArgs {
    /// URL used to pull the timeline.
    #[arg(long)]
    pull_url: Option<String>,
    /// URL used to push the timeline.
    #[arg(long)]
    push_url: Option<String>,
}

#[derive(Debug, Args)]
struct FollowArgs {
    /// Pull URL of the timeline to follow.
    url: String,
    /// Optional local alias for the followed user.
    #[arg(long)]
    alias: Option<String>,
}

#[derive(Debug, Args)]
struct CryptoArgs {
    /// Use the post-quantum `pqp` key format (ML-DSA / ML-KEM).
    #[arg(long)]
    pqp: bool,
    /// Use the classic OpenPGP `gpg` key format.
    #[arg(long)]
    gpg: bool,
    /// Generate a new keypair, store it in the keyring, publish the public key
    /// in `PUBKEY` inside the timeline, and commit it. Without this flag the
    /// command only reports the current key status.
    #[arg(long)]
    generate: bool,
}

#[derive(Debug, Args)]
struct GitArgs {
    /// Raw arguments passed to `git`, e.g. `log --oneline`.
    #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
    args: Vec<String>,
}

#[derive(Debug, Args)]
struct ListArgs {
    /// Maximum number of posts to print.
    #[arg(long)]
    limit: Option<usize>,
    /// Exclude the followed timelines and the local "follow" commits so only
    /// the user's own posts and replies are listed.
    #[arg(long)]
    no_follow: bool,
    /// Print newest posts first (the default is oldest first).
    #[arg(long)]
    reverse: bool,
    /// strftime-style format for post dates. Overrides `list.date_format` in
    /// the config file.
    #[arg(long)]
    date_format: Option<String>,
    /// Keep replies whose original post is not present in any timeline.
    #[arg(long)]
    show_orphans: bool,
    /// Output format for the timeline: `table` (default) or `json`.
    #[arg(long, value_enum)]
    format: Option<ListFormat>,
    /// Comma-separated fields to print in the table, e.g.
    /// `id,date,user,kind,message,account,commit`.
    #[arg(long)]
    fields: Option<String>,
    /// Character used to render posts in the table.
    #[arg(long)]
    kind_post_char: Option<char>,
    /// Character used to render follows in the table.
    #[arg(long)]
    kind_follow_char: Option<char>,
    /// Character used to render replies in the table.
    #[arg(long)]
    kind_reply_char: Option<char>,
    /// Character used to render reposts in the table.
    #[arg(long)]
    kind_repost_char: Option<char>,
    /// Character used to render direct messages in the table.
    #[arg(long)]
    kind_message_char: Option<char>,
    /// Character used to render published-key commits in the table.
    #[arg(long)]
    kind_key_char: Option<char>,
    /// Character used to render signed messages in the table.
    #[arg(long)]
    kind_signed_char: Option<char>,
    /// Character prefixed to the user name/id in the user column.
    #[arg(long)]
    user_char: Option<char>,
    /// Color for the `id` column (`foreground,background,modifier`).
    #[arg(long)]
    color_id: Option<String>,
    /// Color for the `date` column.
    #[arg(long)]
    color_date: Option<String>,
    /// Color for the `user` column.
    #[arg(long)]
    color_user: Option<String>,
    /// Color for the `kind` column.
    #[arg(long)]
    color_kind: Option<String>,
    /// Color for the `kind_char` column.
    #[arg(long)]
    color_kind_char: Option<String>,
    /// Color for the `message` column.
    #[arg(long)]
    color_message: Option<String>,
    /// Color for the `account` column.
    #[arg(long)]
    color_account: Option<String>,
    /// Color for the `commit` column.
    #[arg(long)]
    color_commit: Option<String>,
    /// Color for the `repo` column.
    #[arg(long)]
    color_repo: Option<String>,
    /// Color for the `message_id` column.
    #[arg(long)]
    color_message_id: Option<String>,
    /// Color for the `parent` column.
    #[arg(long)]
    color_parent: Option<String>,
    /// Color for the signed kind character (`foreground,background,modifier`).
    #[arg(long)]
    color_signed_char: Option<String>,
    /// Color used to highlight URLs found in the message column.
    #[arg(long)]
    color_message_url: Option<String>,
    /// Regex used to match URLs inside the message column.
    #[arg(long)]
    regex_message_url: Option<String>,
    /// Color used to highlight user mentions in the message column.
    #[arg(long)]
    color_mention: Option<String>,
    /// Regex used to match user mentions inside the message column.
    #[arg(long)]
    regex_mention: Option<String>,
    /// Number of spaces to indent each reply nesting level.
    #[arg(long)]
    reply_indent: Option<usize>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
enum ListFormat {
    /// Human-readable table (the default).
    Table,
    /// JSON array of posts.
    Json,
}

#[derive(Debug, Args)]
struct ReplyArgs {
    /// Sequential id of the post to reply to, as shown by `tl list`.
    id: usize,
    /// The reply content (used as the commit message).
    message: String,
    /// File to attach to the reply; may be repeated.
    #[arg(long = "attach")]
    attach: Vec<PathBuf>,
    /// Sign the reply with the PQP key given by `--signer` or `[sign] key`.
    #[arg(long)]
    sign: bool,
    /// PQP key ID or user ID to sign with.
    #[arg(long)]
    signer: Option<String>,
}

#[derive(Debug, Args)]
struct RepostArgs {
    /// Sequential id of the post to share, as shown by `tl list`.
    id: usize,
    /// Sign the repost with the PQP key given by `--signer` or `[sign] key`.
    #[arg(long)]
    sign: bool,
    /// PQP key ID or user ID to sign with.
    #[arg(long)]
    signer: Option<String>,
}

#[derive(Debug, Args)]
struct MessageArgs {
    /// Recipient: the display alias, the SHA3 user id, or the pull URL of a
    /// followed user. The message is encrypted with the recipient's public key
    /// and committed on a branch named with their SHA3 user id.
    recipient: String,
    /// The message text to encrypt and send.
    message: String,
}

#[derive(Debug, Args)]
struct PostArgs {
    /// The post content (used as the commit message).
    message: String,
    /// File to attach to the post; may be repeated.
    #[arg(long = "attach")]
    attach: Vec<PathBuf>,
    /// Sign the post with the PQP key given by `--signer` or `[sign] key`.
    #[arg(long)]
    sign: bool,
    /// PQP key ID or user ID to sign with.
    #[arg(long)]
    signer: Option<String>,
    /// Regex used to find user mentions in the message; matches referencing a
    /// known alias are rewritten to the followed user's sha3 id before the
    /// commit. Default: `@\w+` (the same as `tl list --regex-mention`).
    #[arg(long)]
    regex_mention: Option<String>,
}

#[derive(Debug, Args)]
struct VerifyArgs {
    /// Sequential id of the post to verify, as shown by `tl list`.
    id: usize,
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(err) => {
            eprintln!("error: {err:#}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<ExitCode> {
    let cli = Cli::parse();
    let no_color = cli.no_color;
    let force_color = cli.force_color;
    // Resolve the config file path first (it is independent of the data
    // directory), then load the config so the configured `data_dir` can
    // influence the data root that comes next.
    let config_file = Paths::config_file_path(cli.config.as_deref());
    let mut config = Config::load(&config_file)?;
    let data_override = cli
        .data
        .as_deref()
        .or(config.data_dir.as_deref().map(std::path::Path::new));
    let paths = Paths::resolve(data_override, Some(&config_file))?;

    let git = SystemGit;

    match cli.command {
        Command::Create(args) => {
            // CLI --repo / config default_repo / hard-coded fallback.
            let repo = cli
                .repo
                .as_deref()
                .or(config.default_repo())
                .unwrap_or(DEFAULT_REPO)
                .to_string();
            // CLI flag wins, then the [create] config value, then an error.
            let pull_url = args
                .pull_url
                .as_deref()
                .or(config.create.pull_url.as_deref())
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "--pull-url is required (or set `[create] pull_url` in the config)"
                    )
                })?
                .to_string();
            let push_url = args
                .push_url
                .as_deref()
                .or(config.create.push_url.as_deref())
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "--push-url is required (or set `[create] push_url` in the config)"
                    )
                })?
                .to_string();
            commands::create::run(&git, &paths, &mut config, &repo, &pull_url, &push_url)?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Crypto(args) => {
            let repo = resolve_active_repo(cli.repo.as_deref(), &config)?;
            let format = resolve_crypto_format(args.pqp, args.gpg)?;
            commands::crypto::run(&git, &paths, &config, &repo, format, args.generate)?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Follow(args) => {
            let repo = resolve_active_repo(cli.repo.as_deref(), &config)?;
            commands::follow::run(
                &git,
                &paths,
                &mut config,
                &repo,
                &args.url,
                args.alias.as_deref(),
            )?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Git(args) => {
            let repo = resolve_active_repo(cli.repo.as_deref(), &config)?;
            commands::git::run(&paths, &repo, &args.args)
        }
        Command::Info => {
            let repo = resolve_active_repo(cli.repo.as_deref(), &config)?;
            let info = commands::info::run(&git, &paths, &config, &repo)?;
            println!("repo:       {}", info.repo);
            println!("path:       {}", info.path.display());
            println!("pull url:   {}", info.pull_url.as_deref().unwrap_or("-"));
            println!("push url:   {}", info.push_url.as_deref().unwrap_or("-"));
            println!("id:         {}", info.id);
            println!("messages:   {}", info.messages);
            println!("follows:    {}", info.follows);
            Ok(ExitCode::SUCCESS)
        }
        Command::List(args) => {
            let repo = resolve_active_repo(cli.repo.as_deref(), &config)?;
            // CLI > config > default (false) for every bool flag.
            let show_orphans = args.show_orphans || config.list.show_orphans.unwrap_or(false);
            // `--no-follow` skips the followed timelines and the local "follow"
            // commits so only the user's own posts and replies are listed.
            let no_follow = args.no_follow || config.list.no_follow.unwrap_or(false);
            let reverse = args.reverse || config.list.reverse.unwrap_or(false);
            // CLI > config > default for option values.
            let limit = args.limit.or(config.list.limit);
            let reply_indent = args.reply_indent.or(config.list.reply_indent).unwrap_or(2);
            let format = resolve_list_format(args.format, config.list.format.as_deref())?;
            let fields = match args.fields.as_deref().or(config.list.fields.as_deref()) {
                Some(spec) => commands::list::Field::parse(spec)?,
                None => commands::list::Field::defaults(),
            };
            let options = commands::list::ListOptions {
                limit,
                no_follow,
                reverse,
                show_orphans,
            };
            let posts = commands::list::run(&git, &paths, &config, &repo, options)?;
            let date_format =
                commands::list::resolve_date_format(args.date_format.as_deref(), &config);
            match format {
                ListFormat::Table => {
                    let kind_chars = resolve_kind_chars(&args, &config);
                    let aliases = config
                        .repo(&repo)
                        .map(|r| r.aliases.clone())
                        .unwrap_or_default();
                    let colors =
                        resolve_table_colors(&args, &config, no_color, force_color, &aliases)?;
                    for row in commands::list::render_table(
                        &posts,
                        &date_format,
                        &kind_chars,
                        &colors,
                        &fields,
                        reply_indent,
                    ) {
                        println!("{row}");
                    }
                }
                ListFormat::Json => {
                    let items: Vec<commands::list::JsonPost> = posts
                        .into_iter()
                        .map(|p| commands::list::JsonPost::from_post(p, &date_format))
                        .collect();
                    println!("{}", serde_json::to_string(&items)?);
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::Post(args) => {
            let repo = resolve_active_repo(cli.repo.as_deref(), &config)?;
            // CLI --sign wins, then [post] sign, then false.
            let sign = args.sign || config.post.sign.unwrap_or(false);
            let signer = resolve_signer(sign, args.signer.as_deref(), &config)?;
            let signer: Option<&dyn tl::sign::Signer> =
                signer.as_ref().map(|s| s as &dyn tl::sign::Signer);
            let mention_pattern = args
                .regex_mention
                .as_deref()
                .or(config.post.regex_mention.as_deref())
                .unwrap_or(commands::post::DEFAULT_MENTION_REGEX);
            let mention_regex = regex::Regex::new(mention_pattern)
                .map_err(|e| anyhow::anyhow!("invalid mention regex `{mention_pattern}`: {e}"))?;
            let reverse_aliases: std::collections::BTreeMap<String, String> = config
                .repo(&repo)
                .map(|r| {
                    r.aliases
                        .iter()
                        .map(|(id, alias)| (alias.clone(), id.clone()))
                        .collect()
                })
                .unwrap_or_default();
            let message =
                commands::post::resolve_mentions(&args.message, &mention_regex, &reverse_aliases);
            commands::post::run(&git, &paths, &repo, &message, &args.attach, signer)?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Reply(args) => {
            let repo = resolve_active_repo(cli.repo.as_deref(), &config)?;
            // CLI --sign wins, then [reply] sign, then false.
            let sign = args.sign || config.reply.sign.unwrap_or(false);
            let signer = resolve_signer(sign, args.signer.as_deref(), &config)?
                .map(|s| Box::new(s) as Box<dyn tl::sign::Signer>);
            let options = commands::reply::ReplyOptions {
                id: args.id,
                message: args.message.clone(),
                attachments: args.attach.clone(),
                signer,
            };
            commands::reply::run(&git, &paths, &config, &repo, options)?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Repost(args) => {
            let repo = resolve_active_repo(cli.repo.as_deref(), &config)?;
            // CLI --sign wins, then [repost] sign, then false.
            let sign = args.sign || config.repost.sign.unwrap_or(false);
            let signer = resolve_signer(sign, args.signer.as_deref(), &config)?
                .map(|s| Box::new(s) as Box<dyn tl::sign::Signer>);
            let options = commands::repost::RepostOptions {
                id: args.id,
                signer,
            };
            commands::repost::run(&git, &paths, &config, &repo, options)?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Message(args) => {
            let repo = resolve_active_repo(cli.repo.as_deref(), &config)?;
            commands::message::run(&git, &paths, &config, &repo, &args.recipient, &args.message)?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Reset => {
            let repo = resolve_active_repo(cli.repo.as_deref(), &config)?;
            commands::reset::run(&git, &paths, &repo)?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Sync => {
            let repo = resolve_active_repo(cli.repo.as_deref(), &config)?;
            commands::sync::run(&git, &paths, &config, &repo)?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Verify(args) => {
            let repo = resolve_active_repo(cli.repo.as_deref(), &config)?;
            commands::verify::run(&git, &paths, &config, &repo, args.id)?;
            Ok(ExitCode::SUCCESS)
        }
    }
}

/// Resolve the list output format: CLI flag, then config, then `Table`.
///
/// An unknown config value is reported as an error before any post is listed.
///
/// # Arguments
///
/// * `cli` — the value given on the command line, if any.
/// * `config` — the value read from `[list] format`, if any.
///
/// # Returns
///
/// The effective [`ListFormat`].
fn resolve_list_format(cli: Option<ListFormat>, config: Option<&str>) -> Result<ListFormat> {
    if let Some(fmt) = cli {
        return Ok(fmt);
    }
    match config {
        None => Ok(ListFormat::Table),
        Some("table") => Ok(ListFormat::Table),
        Some("json") => Ok(ListFormat::Json),
        Some(other) => Err(anyhow::anyhow!(
            "invalid `[list] format` value `{other}` (expected `table` or `json`)"
        )),
    }
}

/// Resolve the characters used to render message kinds and the user column in
/// the table.
///
/// The `--kind-X-char` and `--user-char` flags win over the `[list]` config
/// values, which in turn win over the Unicode defaults.
///
/// # Arguments
///
/// * `args` — the parsed `list` arguments.
/// * `config` — the configuration holding possible `[list]` overrides.
///
/// # Returns
///
/// The effective character set.
fn resolve_kind_chars(args: &ListArgs, config: &Config) -> commands::list::KindChars {
    commands::list::KindChars::from_options(
        args.kind_post_char.or(config.list.kind_post_char),
        args.kind_follow_char.or(config.list.kind_follow_char),
        args.kind_reply_char.or(config.list.kind_reply_char),
        args.kind_repost_char.or(config.list.kind_repost_char),
        args.kind_message_char.or(config.kind_message_char()),
        args.kind_key_char.or(config.kind_key_char()),
        args.kind_signed_char.or(config.list.kind_signed_char),
        args.user_char.or(config.list.user_char),
    )
}

/// Resolve the key format requested by `tl crypto`.
///
/// Exactly one of `--pqp` or `--gpg` must be given.
///
/// # Arguments
///
/// * `pqp` — whether `--pqp` was given.
/// * `gpg` — whether `--gpg` was given.
///
/// # Returns
///
/// The requested format, or an error when zero or both flags were given.
fn resolve_crypto_format(pqp: bool, gpg: bool) -> Result<tl::keyring::SigFormat> {
    match (pqp, gpg) {
        (true, false) => Ok(tl::keyring::SigFormat::Pqp),
        (false, true) => Ok(tl::keyring::SigFormat::Pgp),
        (false, false) => Err(anyhow::anyhow!(
            "`tl crypto` requires one of `--pqp` or `--gpg`"
        )),
        (true, true) => Err(anyhow::anyhow!(
            "`tl crypto` accepts only one of `--pqp` or `--gpg`"
        )),
    }
}

/// Resolve the per-field table colors and the master color switch.
///
/// `--no-color` always disables colors; `--force-color` always enables them.
/// Otherwise the `[list] color` config value decides (default: colors only on
/// a terminal).
///
/// # Arguments
///
/// * `args` — the parsed `list` arguments (CLI overrides win).
/// * `config` — the configuration holding `[list]` overrides.
/// * `no_color` — whether `--no-color` was given.
/// * `force_color` — whether `--force-color` was given.
/// * `aliases` — the active repository's id → alias map, used to rewrite
///   user mentions.
///
/// # Returns
///
/// The effective [`commands::list::TableColors`].
fn resolve_table_colors(
    args: &ListArgs,
    config: &Config,
    no_color: bool,
    force_color: bool,
    aliases: &std::collections::BTreeMap<String, String>,
) -> Result<commands::list::TableColors> {
    let mut colors = commands::list::TableColors::default();

    // Config-level per-field colors.
    for (name, spec) in &config.list.colors {
        let field = commands::list::Field::parse(name)?.into_iter().next();
        if let Some(field) = field {
            colors.set_field(field, tl::color::ColorSpec::parse(spec)?);
        }
    }

    // CLI per-field overrides.
    let cli_specs = [
        (args.color_id.as_deref(), commands::list::Field::Id),
        (args.color_date.as_deref(), commands::list::Field::Date),
        (args.color_user.as_deref(), commands::list::Field::User),
        (args.color_kind.as_deref(), commands::list::Field::Kind),
        (
            args.color_kind_char.as_deref(),
            commands::list::Field::KindChar,
        ),
        (
            args.color_message.as_deref(),
            commands::list::Field::Message,
        ),
        (
            args.color_account.as_deref(),
            commands::list::Field::Account,
        ),
        (args.color_commit.as_deref(), commands::list::Field::Commit),
        (args.color_repo.as_deref(), commands::list::Field::Repo),
        (
            args.color_message_id.as_deref(),
            commands::list::Field::MessageId,
        ),
        (args.color_parent.as_deref(), commands::list::Field::Parent),
    ];
    for (spec, field) in cli_specs {
        if let Some(spec) = spec {
            colors.set_field(field, tl::color::ColorSpec::parse(spec)?);
        }
    }
    if let Some(spec) = args
        .color_signed_char
        .as_deref()
        .or(config.list.color_signed_char.as_deref())
    {
        colors.set_signed(tl::color::ColorSpec::parse(spec)?);
    }

    // URL highlighting in the message column: the CLI flag wins over config,
    // and both fall back to the built-in default (bright-blue, underlined).
    let url_spec = args
        .color_message_url
        .as_deref()
        .or(config.list.color_message_url.as_deref());
    if let Some(spec) = url_spec {
        colors.set_url_color(tl::color::ColorSpec::parse(spec)?);
    }
    let url_regex = args
        .regex_message_url
        .as_deref()
        .or(config.list.regex_message_url.as_deref());
    if let Some(pattern) = url_regex {
        let re = regex::Regex::new(pattern)
            .map_err(|e| anyhow::anyhow!("invalid URL regex `{pattern}`: {e}"))?;
        colors.set_url_regex(re);
    }

    // Mention highlighting: color + regex fall back from CLI to config to the
    // built-in default, and the active repository's aliases rewrite known ids.
    let mention_spec = args
        .color_mention
        .as_deref()
        .or(config.list.color_mention.as_deref());
    if let Some(spec) = mention_spec {
        colors.set_mention_color(tl::color::ColorSpec::parse(spec)?);
    }
    let mention_regex = args
        .regex_mention
        .as_deref()
        .or(config.list.regex_mention.as_deref());
    if let Some(pattern) = mention_regex {
        let re = regex::Regex::new(pattern)
            .map_err(|e| anyhow::anyhow!("invalid mention regex `{pattern}`: {e}"))?;
        colors.set_mention_regex(re);
    }
    colors.set_aliases(aliases.iter().map(|(k, v)| (k.clone(), v.clone())));

    let enabled = if no_color {
        false
    } else if force_color {
        true
    } else {
        config.list.color.unwrap_or(true) && std::io::stdout().is_terminal()
    };
    colors.set_enabled(enabled);
    Ok(colors)
}

/// Resolve the signer used by `post` / `reply`, if signing is requested.
///
/// When `sign` is false, returns `None`. Otherwise the key is taken from the
/// `--signer` flag, falling back to the `[sign] key` config value.
///
/// # Arguments
///
/// * `sign` — whether `--sign` was given.
/// * `signer` — the `--signer` flag value, if any.
/// * `config` — the configuration holding the `[sign]` settings.
///
/// # Returns
///
/// The resolved signer, or `None` when not signing.
fn resolve_signer(
    sign: bool,
    signer: Option<&str>,
    config: &Config,
) -> Result<Option<tl::sign::PqpSigner>> {
    if !sign {
        return Ok(None);
    }
    let key = signer.or(config.sign_key()).ok_or_else(|| {
        anyhow::anyhow!("signing requires `--signer` or the `[sign] key` config value")
    })?;
    Ok(Some(tl::sign::PqpSigner::new(config.sign_program(), key)))
}

/// The repository name used by `create` when none is given.
const DEFAULT_REPO: &str = "default";

/// Resolve the active repository name: the `--repo` flag, or the default
/// repository (the first one created) when the flag is absent.
///
/// # Arguments
///
/// * `cli` — the value given on the command line, if any.
/// * `config` — the configuration holding the repositories.
///
/// # Returns
///
/// The name of the repository to use, or an error when none can be determined.
fn resolve_active_repo(cli: Option<&str>, config: &Config) -> Result<String> {
    match cli {
        Some(name) => Ok(name.to_string()),
        None => config
            .default_repo()
            .map(str::to_string)
            .ok_or_else(|| anyhow::anyhow!("no repository found; run `tl create` first")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_active_repo_prefers_cli() {
        let config = Config::default();
        assert_eq!(resolve_active_repo(Some("work"), &config).unwrap(), "work");
    }

    #[test]
    fn resolve_active_repo_falls_back_to_default() {
        let mut config = Config::default();
        config.add_repo("main", "p", "u").expect("add");
        assert_eq!(resolve_active_repo(None, &config).unwrap(), "main");
    }

    #[test]
    fn resolve_active_repo_errors_without_repo() {
        let config = Config::default();
        let err = resolve_active_repo(None, &config).unwrap_err();
        assert!(err.to_string().contains("run `tl create`"));
    }

    #[test]
    fn resolve_list_format_prefers_cli() {
        assert_eq!(
            resolve_list_format(Some(ListFormat::Json), Some("table")).unwrap(),
            ListFormat::Json
        );
    }

    #[test]
    fn resolve_list_format_falls_back_to_config() {
        assert_eq!(
            resolve_list_format(None, Some("json")).unwrap(),
            ListFormat::Json
        );
    }

    #[test]
    fn resolve_list_format_defaults_to_table() {
        assert_eq!(resolve_list_format(None, None).unwrap(), ListFormat::Table);
    }

    #[test]
    fn resolve_list_format_rejects_unknown_config_value() {
        let err = resolve_list_format(None, Some("xml")).unwrap_err();
        assert!(err.to_string().contains("invalid `[list] format`"));
    }

    #[test]
    fn resolve_crypto_format_requires_one_flag() {
        assert_eq!(
            resolve_crypto_format(true, false).unwrap(),
            tl::keyring::SigFormat::Pqp
        );
        assert_eq!(
            resolve_crypto_format(false, true).unwrap(),
            tl::keyring::SigFormat::Pgp
        );
        let err = resolve_crypto_format(false, false).unwrap_err();
        assert!(err
            .to_string()
            .contains("requires one of `--pqp` or `--gpg`"));
        let err = resolve_crypto_format(true, true).unwrap_err();
        assert!(err.to_string().contains("only one of `--pqp` or `--gpg`"));
    }
}
