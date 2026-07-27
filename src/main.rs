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
//! * `tl follow <URL> [--alias <NAME>]` — follow another user's timeline.
//! * `tl git <ARGS>...` — run raw `git` commands in the active repository's
//!   timeline, propagating the exit code.
//! * `tl info` — show details about a repository's timeline.
//! * `tl list [--limit <N>] [--user-only] [--reverse] [--date-format <FMT>]` —
//!   print the timeline, formatting post dates with `FMT` (strftime-style).
//! * `tl post <MESSAGE> [--attach <FILE>]...` — publish a post, optionally
//!   attaching files that are committed together with the message.
//! * `tl reset` — discard any dirty files in a repository's timeline.
//! * `tl sync` — pull new messages from your remote and followed users.
//!
//! # Global options
//!
//! * `--config <PATH>` — override the configuration file path.
//! * `--data <PATH>` — override the data root directory.
//! * `--repo <NAME>` — the repository to operate on (defaults to the first
//!   created).
//!
//! See the crate-level documentation in `src/lib.rs` for the full reference.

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

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Create the local user timeline repository.
    Create(CreateArgs),
    /// Follow another user's timeline.
    Follow(FollowArgs),
    /// Run raw git commands in the active repository's timeline.
    Git(GitArgs),
    /// Show details about the local timeline.
    Info,
    /// List posts from your timeline and the users you follow.
    List(ListArgs),
    /// Publish a new post on your timeline.
    Post(PostArgs),
    /// Reply to a post shown in the timeline.
    Reply(ReplyArgs),
    /// Discard any dirty files in a repository's timeline.
    Reset,
    /// Update your local timeline with new messages from your remote and the
    /// users you follow.
    Sync,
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
    /// Only show posts from your own timeline.
    #[arg(long)]
    user_only: bool,
    /// Print oldest posts first.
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
}

#[derive(Debug, Args)]
struct PostArgs {
    /// The post content (used as the commit message).
    message: String,
    /// File to attach to the post; may be repeated.
    #[arg(long = "attach")]
    attach: Vec<PathBuf>,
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
    let paths = Paths::resolve(cli.data.as_deref(), cli.config.as_deref())?;
    let mut config = Config::load(&paths.config_file)?;

    let git = SystemGit;

    match cli.command {
        Command::Create(args) => {
            let repo = cli.repo.as_deref().unwrap_or(DEFAULT_REPO);
            let pull_url = args
                .pull_url
                .ok_or_else(|| anyhow::anyhow!("--pull-url is required"))?;
            let push_url = args
                .push_url
                .ok_or_else(|| anyhow::anyhow!("--push-url is required"))?;
            commands::create::run(&git, &paths, &mut config, repo, &pull_url, &push_url)?;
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
            let show_orphans = args.show_orphans || config.list.show_orphans.unwrap_or(false);
            let options = commands::list::ListOptions {
                limit: args.limit,
                user_only: args.user_only,
                reverse: args.reverse,
                show_orphans,
            };
            let posts = commands::list::run(&git, &paths, &config, &repo, options)?;
            let date_format =
                commands::list::resolve_date_format(args.date_format.as_deref(), &config);
            match args.format.unwrap_or(ListFormat::Table) {
                ListFormat::Table => {
                    let fields = match args.fields.as_deref() {
                        Some(spec) => commands::list::Field::parse(spec)?,
                        None => commands::list::Field::defaults(),
                    };
                    let kind_chars = resolve_kind_chars(&args, &config);
                    for row in
                        commands::list::render_table(&posts, &date_format, &kind_chars, &fields)
                    {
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
            commands::post::run(&git, &paths, &repo, &args.message, &args.attach)?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Reply(args) => {
            let repo = resolve_active_repo(cli.repo.as_deref(), &config)?;
            commands::reply::run(
                &git,
                &paths,
                &config,
                &repo,
                args.id,
                &args.message,
                &args.attach,
            )?;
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
    }
}

/// Resolve the characters used to render message kinds in the table.
///
/// The `--kind-X-char` flags win over the `[list]` config values, which in
/// turn win over the Unicode defaults.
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
    )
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
}
