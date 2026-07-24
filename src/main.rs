//! `tl` — a social network built on top of git.
//!
//! Entry point for the `tl` binary. Parses the command line with `clap`,
//! resolves the filesystem layout and configuration file, and dispatches to the
//! matching command implementation.
//!
//! # Commands
//!
//! * `tl create --pull-url <URL> --push-url <URL> [--name <NAME>]` — bootstrap
//!   the local user timeline repository.
//! * `tl follow <URL> [--alias <NAME>]` — follow another user's timeline.
//! * `tl info` — show details about the local timeline.
//! * `tl list [--limit <N>] [--user-only] [--reverse] [--date-format <FMT>]` —
//!   print the timeline, formatting post dates with `FMT` (strftime-style).
//! * `tl post <MESSAGE> [--attach <FILE>]...` — publish a post, optionally
//!   attaching files that are committed together with the message.
//! * `tl sync` — pull new messages from your remote and followed users.
//!
//! # Global options
//!
//! * `--config <PATH>` — override the configuration file path.
//! * `--data <PATH>` — override the data root directory.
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

    /// Override the data root directory (where the timeline lives).
    #[arg(long, global = true)]
    data: Option<PathBuf>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Create the local user timeline repository.
    Create(CreateArgs),
    /// Follow another user's timeline.
    Follow(FollowArgs),
    /// Show details about the local timeline.
    Info,
    /// List posts from your timeline and the users you follow.
    List(ListArgs),
    /// Publish a new post on your timeline.
    Post(PostArgs),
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
    /// Optional display name for the local user.
    #[arg(long)]
    name: Option<String>,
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
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err:#}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<()> {
    let cli = Cli::parse();
    let paths = Paths::resolve(cli.data.as_deref(), cli.config.as_deref())?;
    let mut config = Config::load(&paths.config_file)?;

    let git = SystemGit;

    match cli.command {
        Command::Create(args) => {
            let pull_url =
                resolve_url(args.pull_url, config.user.pull_url.as_deref(), "--pull-url")?;
            let push_url =
                resolve_url(args.push_url, config.user.push_url.as_deref(), "--push-url")?;
            commands::create::run(
                &git,
                &paths,
                &mut config,
                &pull_url,
                &push_url,
                args.name.as_deref(),
            )
        }
        Command::Follow(args) => {
            commands::follow::run(&git, &paths, &mut config, &args.url, args.alias.as_deref())
        }
        Command::Info => {
            let info = commands::info::run(&git, &paths, &config)?;
            println!("path:       {}", info.path.display());
            println!("pull url:   {}", info.pull_url.as_deref().unwrap_or("-"));
            println!("push url:   {}", info.push_url.as_deref().unwrap_or("-"));
            println!("id:         {}", info.id);
            println!("name:       {}", info.name.as_deref().unwrap_or("-"));
            println!("messages:   {}", info.messages);
            println!("follows:    {}", info.follows);
            Ok(())
        }
        Command::List(args) => {
            let posts = commands::list::run(
                &git,
                &paths,
                &config,
                args.limit,
                args.user_only,
                args.reverse,
            )?;
            let date_format =
                commands::list::resolve_date_format(args.date_format.as_deref(), &config);
            for post in posts {
                println!(
                    "{}  {:>12}  {}",
                    commands::list::format_date(&post.commit.date, &date_format),
                    post.source,
                    post.commit.message
                );
            }
            Ok(())
        }
        Command::Post(args) => commands::post::run(&git, &paths, &args.message, &args.attach),
        Command::Sync => commands::sync::run(&git, &paths, &config),
    }
}

/// Resolve a URL from the CLI argument or, as a fallback, from the config file.
///
/// Fails when neither source provides a value.
///
/// # Arguments
///
/// * `cli` — the value given on the command line, if any.
/// * `config` — the value stored in the configuration file, if any.
/// * `flag` — the flag name used in the error message.
///
/// # Returns
///
/// The resolved URL string.
fn resolve_url(cli: Option<String>, config: Option<&str>, flag: &str) -> Result<String> {
    match cli {
        Some(url) => Ok(url),
        None => config.map(str::to_string).ok_or_else(|| {
            anyhow::anyhow!("{flag} is required (set it or add it to the config file)")
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_url_prefers_cli() {
        assert_eq!(
            resolve_url(Some("cli".into()), Some("cfg"), "--pull-url").unwrap(),
            "cli"
        );
    }

    #[test]
    fn resolve_url_falls_back_to_config() {
        assert_eq!(resolve_url(None, Some("cfg"), "--pull-url").unwrap(), "cfg");
    }

    #[test]
    fn resolve_url_errors_without_source() {
        let err = resolve_url(None, None, "--push-url").unwrap_err();
        assert!(err.to_string().contains("--push-url is required"));
    }
}
