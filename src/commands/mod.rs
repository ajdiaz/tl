//! Command implementations for the `tl` CLI.
//!
//! Each subcommand lives in its own module:
//!
//! * [`create`] — bootstrap the local user timeline repository.
//! * [`crypto`] — generate and inspect keys for the active repository.
//! * [`discover`] — traverse the follow graph and list candidate repositories.
//! * [`follow`] — subscribe to another user's timeline.
//! * [`git`] — run raw git commands in the active repository's timeline.
//! * [`info`] — show details about the local timeline.
//! * [`list`] — render the aggregated timeline.
//! * [`message`] — send an encrypted direct message to a followed user.
//! * [`post`] — publish a message (with optional attachments) on your timeline.
//! * [`reply`] — post a reply to an existing message.
//! * [`repost`] — share an existing message (with its signature) on your
//!   timeline.
//! * [`reset`] — discard any dirty files in a repository's timeline.
//! * [`search`] — find posts matching a glob or regular expression.
//! * [`show`] — print the details of a single post.
//! * [`sync`] — pull new messages from your remote and followed users.
//! * [`verify`] — verify the signature of a post.
//!
//! Commands depend only on the [`crate::git::Git`] trait, the resolved
//! [`crate::paths::Paths`], and the [`crate::config::Config`], which keeps them
//! easy to unit-test with in-memory mocks.

pub mod create;
pub mod crypto;
pub mod discover;
pub mod follow;
pub mod git;
pub mod info;
pub mod list;
pub mod message;
pub mod post;
pub mod reply;
pub mod repost;
pub mod reset;
pub mod search;
pub mod show;
pub mod sync;
pub mod verify;
