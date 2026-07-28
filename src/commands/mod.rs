//! Command implementations for the `tl` CLI.
//!
//! Each subcommand lives in its own module:
//!
//! * [`create`] — bootstrap the local user timeline repository.
//! * [`follow`] — subscribe to another user's timeline.
//! * [`git`] — run raw git commands in the active repository's timeline.
//! * [`info`] — show details about the local timeline.
//! * [`list`] — render the aggregated timeline.
//! * [`post`] — publish a message (with optional attachments) on your timeline.
//! * [`reply`] — post a reply to an existing message.
//! * [`reset`] — discard any dirty files in a repository's timeline.
//! * [`sync`] — pull new messages from your remote and followed users.
//! * [`verify`] — verify the signature of a post.
//!
//! Commands depend only on the [`crate::git::Git`] trait, the resolved
//! [`crate::paths::Paths`], and the [`crate::config::Config`], which keeps them
//! easy to unit-test with in-memory mocks.

pub mod create;
pub mod follow;
pub mod git;
pub mod info;
pub mod list;
pub mod post;
pub mod reply;
pub mod reset;
pub mod sync;
pub mod verify;
