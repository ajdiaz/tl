//! Small shared utilities.
//!
//! Currently a single helper for running external tool binaries resiliently.

use std::io;
use std::process::{Command, Output};
use std::time::Duration;

/// Number of attempts when spawning an external tool.
const MAX_SPAWN_ATTEMPTS: u32 = 5;

/// Run a command, retrying transient `Text file busy` spawn failures.
///
/// A freshly-written executable — such as the fake `pqp`/`gpg` scripts the
/// tests produce — can transiently fail to spawn with `ETXTBSY` under
/// parallel load. Retrying after a short delay lets the file settle.
///
/// # Arguments
///
/// * `build` — a closure producing a fresh [`Command`] for each attempt
///   (a `Command` is consumed by running it).
///
/// # Returns
///
/// The command output, or the first non-transient error.
pub(crate) fn run_retry<F>(build: F) -> io::Result<Output>
where
    F: Fn() -> Command,
{
    let mut attempt = 0;
    loop {
        match build().output() {
            Ok(out) => return Ok(out),
            Err(err)
                if err.kind() == io::ErrorKind::ExecutableFileBusy
                    && attempt < MAX_SPAWN_ATTEMPTS =>
            {
                attempt += 1;
                std::thread::sleep(Duration::from_millis(25 * u64::from(attempt)));
            }
            Err(err) => return Err(err),
        }
    }
}
