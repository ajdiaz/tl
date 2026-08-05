//! Public-key management for verifying other users' posts.
//!
//! `tl verify` checks the `gpgsig` signature embedded in a post. When the
//! author's public key is not available to the default signer, `tl` looks for
//! a `PGPKEY` or `PQPKEY` file in the root of the author's timeline and imports
//! it into a dedicated tl-owned keyring. The [`Keyring`] type knows how to
//! import and verify with both OpenPGP (`gpg`) and post-quantum (`pqp`) tools
//! while keeping the user's own keyrings untouched.

use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{bail, Context, Result};
use tempfile::tempdir;

use crate::paths::Paths;

/// The signature format embedded in a commit's `gpgsig` header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigFormat {
    /// Classic OpenPGP signature, verified with `gpg`.
    Pgp,
    /// Post-quantum PQP signature (ML-DSA), verified with `pqp`.
    Pqp,
}

impl SigFormat {
    /// Detect the format from the `gpgsig` header value.
    ///
    /// PGP signatures are ASCII-armored (`-----BEGIN PGP SIGNATURE-----`);
    /// anything else is treated as a PQP signature.
    ///
    /// # Arguments
    ///
    /// * `signature` — the signature bytes extracted from the commit.
    ///
    /// # Returns
    ///
    /// The detected format.
    pub fn detect(signature: &[u8]) -> SigFormat {
        let text = String::from_utf8_lossy(signature);
        if text.trim_start().starts_with("-----BEGIN PGP") {
            SigFormat::Pgp
        } else {
            SigFormat::Pqp
        }
    }

    /// The name of the public-key file `tl` looks for in an author's timeline.
    ///
    /// # Returns
    ///
    /// `PGPKEY` for PGP and `PQPKEY` for PQP.
    pub fn key_file(self) -> &'static str {
        match self {
            SigFormat::Pgp => "PGPKEY",
            SigFormat::Pqp => "PQPKEY",
        }
    }

    /// The display name of the format.
    ///
    /// # Returns
    ///
    /// `pqp` or `gpg`.
    pub fn name(self) -> &'static str {
        match self {
            SigFormat::Pgp => "gpg",
            SigFormat::Pqp => "pqp",
        }
    }

    /// Parse a tool name (`pqp` or `gpg`) into a format.
    ///
    /// # Arguments
    ///
    /// * `name` — the tool name to parse.
    ///
    /// # Returns
    ///
    /// `Some(format)` when the name matches, `None` otherwise.
    pub fn parse_tool(name: &str) -> Option<SigFormat> {
        match name {
            "pqp" => Some(SigFormat::Pqp),
            "gpg" => Some(SigFormat::Pgp),
            _ => None,
        }
    }
}

/// A tl-owned keyring holding public keys imported from followed timelines.
///
/// Keys are kept in a dedicated directory under the tl data root, separate for
/// each format, so the user's default `gpg` and `pqp` keyrings are never
/// modified.
#[derive(Debug, Clone)]
pub struct Keyring {
    paths: Paths,
}

impl Keyring {
    /// Build a keyring rooted at the tl data directory.
    ///
    /// # Arguments
    ///
    /// * `paths` — the resolved filesystem layout.
    ///
    /// # Returns
    ///
    /// The keyring handle.
    pub fn new(paths: &Paths) -> Self {
        Self {
            paths: paths.clone(),
        }
    }

    /// The directory holding the keys of a given format.
    ///
    /// # Arguments
    ///
    /// * `format` — the signature format.
    ///
    /// # Returns
    ///
    /// The format-specific keyring directory.
    pub fn dir(&self, format: SigFormat) -> PathBuf {
        match format {
            SigFormat::Pgp => self.paths.keyring().join("gpg"),
            SigFormat::Pqp => self.paths.keyring().join("pqp"),
        }
    }

    /// Import a public key into the tl keyring.
    ///
    /// The keyring directory is created on demand. For PGP keys the import is
    /// a non-interactive `gpg --homedir <dir> --batch --import <file>`; for PQP
    /// keys it is `pqp --keyring-path <dir> import --dont-ask-confirmation
    /// <file>`.
    ///
    /// # Arguments
    ///
    /// * `program` — path to the `gpg` or `pqp` binary.
    /// * `format` — the signature format the key belongs to.
    /// * `key_file` — the public-key file to import.
    ///
    /// # Returns
    ///
    /// `Ok(())` when the key was imported.
    pub fn import(&self, program: &str, format: SigFormat, key_file: &Path) -> Result<()> {
        let dir = self.dir(format);
        std::fs::create_dir_all(&dir)
            .with_context(|| format!("cannot create keyring `{}`", dir.display()))?;
        match format {
            SigFormat::Pgp => {
                let status = crate::util::run_retry(|| {
                    let mut cmd = Command::new(program);
                    cmd.arg("--homedir")
                        .arg(&dir)
                        .args(["--batch", "--import"])
                        .arg(key_file);
                    cmd
                })
                .with_context(|| format!("cannot run `{program}`"))?;
                if !status.status.success() {
                    bail!("`{program} --import` failed");
                }
            }
            SigFormat::Pqp => {
                let status = crate::util::run_retry(|| {
                    let mut cmd = Command::new(program);
                    cmd.arg("--keyring-path")
                        .arg(&dir)
                        .args(["import", "--dont-ask-confirmation"])
                        .arg(key_file);
                    cmd
                })
                .with_context(|| format!("cannot run `{program}`"))?;
                if !status.status.success() {
                    bail!("`{program} import` failed");
                }
            }
        }
        Ok(())
    }

    /// Verify a signature using only the tl keyring.
    ///
    /// The signature and payload are written to a temporary directory and
    /// handed to the external tool, so no data is ever stored in the keyring
    /// itself.
    ///
    /// # Arguments
    ///
    /// * `program` — path to the `gpg` or `pqp` binary.
    /// * `format` — the signature format.
    /// * `signature` — the signature bytes.
    /// * `payload` — the data the signature covers.
    ///
    /// # Returns
    ///
    /// `Ok(())` when the signature verifies against a key in the keyring.
    pub fn verify(
        &self,
        program: &str,
        format: SigFormat,
        signature: &[u8],
        payload: &[u8],
    ) -> Result<()> {
        let dir = self.dir(format);
        let tmp = tempdir().context("cannot create temp dir")?;
        let sig_file = tmp.path().join("signature");
        let payload_file = tmp.path().join("payload");
        write_file(&sig_file, signature)?;
        write_file(&payload_file, payload)?;

        let output = match format {
            SigFormat::Pgp => crate::util::run_retry(|| {
                let mut cmd = Command::new(program);
                cmd.arg("--homedir")
                    .arg(&dir)
                    .args(["--batch", "--verify"])
                    .arg(&sig_file)
                    .arg(&payload_file);
                cmd
            }),
            SigFormat::Pqp => crate::util::run_retry(|| {
                let mut cmd = Command::new(program);
                cmd.arg("--keyring-path")
                    .arg(&dir)
                    .arg("verify")
                    .arg(&sig_file)
                    .arg(&payload_file);
                cmd
            }),
        }
        .with_context(|| format!("cannot run `{program}`"))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            bail!("`{program}` verification failed: {}", stderr.trim());
        }
        Ok(())
    }
}

/// Write bytes to a file, failing on any I/O error.
///
/// # Arguments
///
/// * `path` — the destination path.
/// * `data` — the bytes to write.
///
/// # Returns
///
/// `Ok(())` when written.
fn write_file(path: &Path, data: &[u8]) -> Result<()> {
    std::fs::write(path, data).with_context(|| format!("cannot write `{}`", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Write an executable shell script that records its arguments to `log`.
    /// The script mimics `gpg`/`pqp`: imports always succeed (storing a marker
    /// key in the tl keyring), and verification succeeds only when the tl
    /// keyring (`--homedir` / `--keyring-path`) holds at least one key.
    ///
    /// # Arguments
    ///
    /// * `dir` — the directory to write the script into.
    /// * `log` — the file the script appends its arguments to.
    ///
    /// # Returns
    ///
    /// The path of the fake binary.
    fn fake_tool(dir: &std::path::Path, log: &Path) -> PathBuf {
        let path = dir.join("fake-tool");
        let script = format!(
            "#!/bin/sh\n\
             echo \"$@\" >> \"{log}\"\n\
             keydir=\"\"\n\
             prev=\"\"\n\
             for a in \"$@\"; do\n\
               if [ \"$prev\" = \"--keyring-path\" ] || [ \"$prev\" = \"--homedir\" ]; then\n\
                 keydir=\"$a\"\n\
               fi\n\
               prev=\"$a\"\n\
             done\n\
             case \" $* \" in\n\
               *\" import \"*|*\" --import \"*)\n\
                 mkdir -p \"$keydir\"\n\
                 echo \"key\" > \"$keydir/imported-key\"\n\
                 exit 0 ;;\n\
             esac\n\
             if [ -n \"$(ls -A \"$keydir\" 2>/dev/null)\" ]; then exit 0; fi\n\
             echo \"no key available\" >&2\n\
             exit 1\n",
            log = log.display()
        );
        std::fs::write(&path, script).expect("write fake tool");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))
                .expect("chmod fake tool");
        }
        path
    }

    /// The invocation log recorded by the fake tool.
    fn log(path: &Path) -> String {
        std::fs::read_to_string(path).unwrap_or_default()
    }

    fn paths_for(dir: &tempfile::TempDir) -> Paths {
        Paths::resolve(
            Some(&dir.path().join("data")),
            Some(&dir.path().join("cfg").join("tl.toml")),
        )
        .expect("paths")
    }

    fn key_file(dir: &tempfile::TempDir) -> PathBuf {
        let path = dir.path().join("PQPKEY");
        std::fs::write(&path, b"pubkey").expect("write key");
        path
    }

    #[test]
    fn detect_pgp_signatures() {
        assert_eq!(
            SigFormat::detect(b"-----BEGIN PGP SIGNATURE-----\n..."),
            SigFormat::Pgp
        );
        assert_eq!(
            SigFormat::detect(b"-----BEGIN PGP PUBLIC KEY BLOCK-----"),
            SigFormat::Pgp
        );
    }

    #[test]
    fn detect_pqp_signatures() {
        assert_eq!(
            SigFormat::detect(b"ML-DSA+SHA3-256+BASE64::abc=="),
            SigFormat::Pqp
        );
        assert_eq!(SigFormat::detect(b""), SigFormat::Pqp);
    }

    #[test]
    fn key_file_names() {
        assert_eq!(SigFormat::Pgp.key_file(), "PGPKEY");
        assert_eq!(SigFormat::Pqp.key_file(), "PQPKEY");
    }

    #[test]
    fn format_names_and_tools_round_trip() {
        assert_eq!(SigFormat::Pgp.name(), "gpg");
        assert_eq!(SigFormat::Pqp.name(), "pqp");
        assert_eq!(SigFormat::parse_tool("gpg"), Some(SigFormat::Pgp));
        assert_eq!(SigFormat::parse_tool("pqp"), Some(SigFormat::Pqp));
        assert_eq!(SigFormat::parse_tool("ssh"), None);
    }

    #[test]
    fn keyring_dirs_are_format_specific() {
        let dir = tempfile::tempdir().expect("tempdir");
        let paths = paths_for(&dir);
        let keyring = Keyring::new(&paths);
        assert_eq!(keyring.dir(SigFormat::Pgp), paths.keyring().join("gpg"));
        assert_eq!(keyring.dir(SigFormat::Pqp), paths.keyring().join("pqp"));
    }

    #[test]
    fn import_and_verify_calls_pqp_with_tl_keyring() {
        let dir = tempfile::tempdir().expect("tempdir");
        let log_path = dir.path().join("calls.log");
        let program = fake_tool(dir.path(), &log_path);
        let paths = paths_for(&dir);
        let keyring = Keyring::new(&paths);
        let key = key_file(&dir);

        keyring
            .import(program.to_str().unwrap(), SigFormat::Pqp, &key)
            .expect("import");
        keyring
            .verify(
                program.to_str().unwrap(),
                SigFormat::Pqp,
                b"sig",
                b"payload",
            )
            .expect("verify");

        let calls = log(&log_path);
        assert!(
            calls.contains("--keyring-path"),
            "pqp must be pointed at the tl keyring, calls were: {calls}"
        );
        assert!(calls.contains("import"), "calls were: {calls}");
        assert!(
            calls.contains("--dont-ask-confirmation"),
            "calls were: {calls}"
        );
        assert!(calls.contains("verify"), "calls were: {calls}");
        assert!(
            keyring.dir(SigFormat::Pqp).exists(),
            "the tl pqp keyring must be created"
        );
    }

    #[test]
    fn import_and_verify_calls_gpg_with_tl_homedir() {
        let dir = tempfile::tempdir().expect("tempdir");
        let log_path = dir.path().join("calls.log");
        let program = fake_tool(dir.path(), &log_path);
        let paths = paths_for(&dir);
        let keyring = Keyring::new(&paths);
        let key = key_file(&dir);

        keyring
            .import(program.to_str().unwrap(), SigFormat::Pgp, &key)
            .expect("import");
        keyring
            .verify(
                program.to_str().unwrap(),
                SigFormat::Pgp,
                b"sig",
                b"payload",
            )
            .expect("verify");

        let calls = log(&log_path);
        assert!(
            calls.contains("--homedir"),
            "gpg must be pointed at the tl keyring, calls were: {calls}"
        );
        assert!(calls.contains("--import"), "calls were: {calls}");
        assert!(calls.contains("--verify"), "calls were: {calls}");
        assert!(
            keyring.dir(SigFormat::Pgp).exists(),
            "the tl gpg keyring must be created"
        );
    }

    #[test]
    fn verify_fails_without_tl_keyring() {
        let dir = tempfile::tempdir().expect("tempdir");
        let log_path = dir.path().join("calls.log");
        let program = fake_tool(dir.path(), &log_path);
        let paths = paths_for(&dir);
        let keyring = Keyring::new(&paths);

        // The fake tool refuses verification without a tl keyring, simulating
        // an author key that is not present locally.
        let err = keyring
            .verify(
                program.to_str().unwrap(),
                SigFormat::Pqp,
                b"sig",
                b"payload",
            )
            .expect_err("verification must fail without an imported key");
        assert!(err.to_string().contains("verification failed"));
    }
}
