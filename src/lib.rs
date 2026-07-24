//! # tl — a social network built on top of git
//!
//! `tl` (aka **timeline**) is a command-line application that turns a plain git
//! repository into a micro-blogging platform. Every post is a commit: the commit
//! message is the post content, and any attached document or image becomes the
//! commit content. Following another user creates a git submodule under the
//! `FOLLOW/` folder of your own timeline repository.
//!
//! Timelines are identified by the SHA3-256 digest of their repository URL.
//! Folders on disk and display names are derived from that digest, while the
//! user can define human-friendly aliases in the configuration file (aliases are
//! never stored in the timeline repository itself).
//!
//! This crate provides both the `tl` binary (see [`commands`]) and a small
//! library surface you can embed in other tools.
//!
//! ## Commands
//!
//! ### `create`
//!
//! Creates a local timeline repository for the user. Both a pull (read) and a
//! push (write) URL are required, either from the command line or from the
//! configuration file.
//!
//! ```text
//! tl create --pull-url https://git.example.com/u/alice.git \
//!            --push-url  git@example.com:alice/timeline.git
//! ```
//!
//! Options:
//!
//! * `--pull-url <URL>` — URL used to pull (read) the timeline. If omitted, the
//!   value from the configuration file is used.
//! * `--push-url <URL>` — URL used to push (write) the timeline. If omitted, the
//!   value from the configuration file is used.
//! * `--name <NAME>` — optional display name stored in the configuration file.
//!
//! `create` also sets a repository-local git identity (`user.name` and
//! `user.email`) derived from the user id — the SHA3 digest of the pull URL —
//! so that posting works even without a global git configuration.
//!
//! ### `follow`
//!
//! Follows another user's timeline by adding their repository as a submodule
//! under `FOLLOW/<sha3-of-url>` inside your own timeline, and records the
//! follow as a commit in the timeline.
//!
//! ```text
//! tl follow https://git.example.com/u/bob.git --alias bob
//! ```
//!
//! Options:
//!
//! * `<URL>` — the pull URL of the timeline to follow (required).
//! * `--alias <NAME>` — optional local alias for the followed user, stored in
//!   the configuration file only.
//!
//! ### `info`
//!
//! Shows details about the local timeline: its location on disk, the pull and
//! push URLs, the SHA3 user id, the configured display name, the number of
//! messages in the timeline, and the number of followed users.
//!
//! ```text
//! tl info
//! ```
//!
//! `info` has no options of its own.
//!
//! ### `list`
//!
//! Lists posts from your own timeline and, unless `--user-only` is given, from
//! every timeline you follow. Posts are sorted newest-first by default.
//!
//! ```text
//! tl list --limit 20
//! ```
//!
//! Options:
//!
//! * `--user-only` — only show posts from your own timeline.
//! * `--reverse` — show oldest posts first.
//! * `--limit <N>` — show at most `N` posts.
//! * `--date-format <FMT>` — `strftime`-style format for post dates; defaults
//!   to `%Y-%m-%d %H:%M:%S` (`YYYY-mm-dd HH:MM:ss`). When set in the config
//!   file under `[list] date_format` it is used unless this flag is given, in
//!   which case the flag always wins.
//!
//! ### `post`
//!
//! Publishes a new post on your local timeline by creating a commit whose
//! subject is the message. Files given with `--attach` are copied into a
//! dedicated `ATTACH/<post>/` folder inside the timeline and committed in the
//! same commit as the message, becoming the "content" of the post.
//!
//! ```text
//! tl post "hello world" --attach photo.jpg --attach notes.txt
//! ```
//!
//! Options:
//!
//! * `<MESSAGE>` — the post content (the commit message, required).
//! * `--attach <FILE>` — a file to attach to the post; may be repeated.
//!
//! ### `sync`
//!
//! Updates your local timeline with new messages. First it pulls new commits
//! from your own pull URL (so posts published elsewhere are mirrored locally),
//! then it runs `git submodule update --init --remote` to fetch the newest
//! commits from every timeline you follow.
//!
//! ```text
//! tl sync
//! ```
//!
//! The pull step is skipped gracefully when the remote does not yet have any
//! commits. `sync` has no options of its own.
//!
//! ### Global options
//!
//! * `--config <PATH>` — override the path to the configuration file.
//! * `--data <PATH>` — override the directory that holds the timeline
//!   repository.
//!
//! ## Configuration
//!
//! The configuration file lives at `$XDG_CONFIG_HOME/tl/tl.toml` (or
//! `~/.config/tl/tl.toml`). See [`config`] for the schema. A sample file is
//! shipped at `config/tl.toml.sample` in the repository.
//!
//! ## Storage layout
//!
//! ```text
//! $XDG_DATA_HOME/tl/
//! └── timeline/            # your user timeline (a git repository)
//!     ├── FOLLOW/          # submodules of the users you follow
//!     │   └── <sha3-url>/  # one folder per followed user
//!     └── ATTACH/<post>/   # files attached to a post
//! ```
//!
//! ## Format
//!
//! * User identity: SHA3-256 hex digest of the repository pull URL (64 chars).
//! * Git log format for posts: `%H\x1f%an\x1f%aI\x1f%s` (commit, author, ISO
//!   8601 date, subject).
//!
//! ## License
//!
//! MIT — see `COPYING` in the repository root.

pub mod commands;
pub mod config;
pub mod git;
pub mod ids;
pub mod paths;
