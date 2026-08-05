//! Message signing backed by the external `pqp` or `gpg` tools.
//!
//! [`Signer`] abstracts producing and verifying detached signatures over a
//! payload. The concrete [`PqpSigner`] shells out to the `pqp` binary
//! (ML-DSA / Dilithium) so that `tl` posts can carry a quantum-resistant
//! signature, and [`GpgSigner`] shells out to the `gpg` binary for classic
//! OpenPGP signatures. Both are embedded as a git `gpgsig` header, the same
//! place git stores PGP/SSH signatures.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{bail, Context, Result};
use tempfile::tempdir;

/// Produces and verifies signatures over arbitrary payloads.
pub trait Signer {
    /// Sign `payload`, returning the detached signature bytes.
    ///
    /// # Arguments
    ///
    /// * `payload` — the data to sign.
    ///
    /// # Returns
    ///
    /// The signature.
    fn sign(&self, payload: &[u8]) -> Result<Vec<u8>>;

    /// Verify `signature` against `payload`.
    ///
    /// # Arguments
    ///
    /// * `signature` — the signature to check.
    /// * `payload` — the signed data.
    ///
    /// # Returns
    ///
    /// `Ok(())` when the signature is valid.
    fn verify(&self, signature: &[u8], payload: &[u8]) -> Result<()>;
}

/// A [`Signer`] that delegates to the `pqp` command-line tool.
///
/// All operations run against a tl-owned private keyring (see
/// [`crate::paths::Paths::private_keyring`]) via the global
/// `--keyring-path` flag, so the user's default `pqp` keyring is never
/// touched.
///
/// # Fields
///
/// * `program` — path to the `pqp` binary (default `pqp`).
/// * `key` — the PQP key ID or user ID used to sign.
/// * `keyring` — the tl-owned private keyring holding the key.
#[derive(Debug, Clone)]
pub struct PqpSigner {
    program: String,
    key: String,
    keyring: PathBuf,
}

impl PqpSigner {
    /// Build a signer for the given key.
    ///
    /// # Arguments
    ///
    /// * `program` — path to the `pqp` binary.
    /// * `key` — the PQP key ID or user ID to sign with.
    /// * `keyring` — the tl-owned private keyring holding the key.
    ///
    /// # Returns
    ///
    /// The configured signer.
    pub fn new(program: &str, key: &str, keyring: PathBuf) -> Self {
        Self {
            program: program.to_string(),
            key: key.to_string(),
            keyring,
        }
    }

    /// The configured signing key.
    ///
    /// # Returns
    ///
    /// The key ID or user ID.
    pub fn key(&self) -> &str {
        &self.key
    }
}

impl Signer for PqpSigner {
    fn sign(&self, payload: &[u8]) -> Result<Vec<u8>> {
        let dir = tempdir().context("cannot create temp dir")?;
        let input = dir.path().join("payload");
        let output = dir.path().join("signature");
        write_file(&input, payload)?;

        let program = &self.program;
        let status = crate::util::run_retry(|| {
            let mut cmd = Command::new(program);
            cmd.arg("--keyring-path")
                .arg(&self.keyring)
                .args(["sign", "-u", &self.key, "-o"])
                .arg(&output)
                .args(["--no-passphrase", "--allow-expired"])
                .arg(&input);
            cmd
        })
        .with_context(|| format!("cannot run `{program}`"))?;
        if !status.status.success() {
            bail!("`{program} sign` failed");
        }
        std::fs::read(&output).context("cannot read pqp signature")
    }

    fn verify(&self, signature: &[u8], payload: &[u8]) -> Result<()> {
        let dir = tempdir().context("cannot create temp dir")?;
        let sig_file = dir.path().join("signature");
        let input = dir.path().join("payload");
        write_file(&sig_file, signature)?;
        write_file(&input, payload)?;

        let program = &self.program;
        let output = crate::util::run_retry(|| {
            let mut cmd = Command::new(program);
            cmd.arg("--keyring-path")
                .arg(&self.keyring)
                .arg("verify")
                .arg(&sig_file)
                .arg(&input);
            cmd
        })
        .with_context(|| format!("cannot run `{program}`"))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            bail!("`{} verify` failed: {}", self.program, stderr.trim());
        }
        Ok(())
    }
}

/// A [`Signer`] that delegates to the `gpg` command-line tool.
///
/// Signs with the user's OpenPGP secret key held in the tl-owned private
/// keyring (see [`crate::paths::Paths::private_keyring`]); the user's default
/// keyring is never touched. Signatures are ASCII-armored so they can be
/// stored in a commit's `gpgsig` header.
///
/// # Fields
///
/// * `program` — path to the `gpg` binary (default `gpg`).
/// * `key` — the key ID, fingerprint or user ID used to sign.
/// * `homedir` — the tl-owned private keyring holding the secret key.
#[derive(Debug, Clone)]
pub struct GpgSigner {
    program: String,
    key: String,
    homedir: PathBuf,
}

impl GpgSigner {
    /// Build a gpg-backed signer.
    ///
    /// # Arguments
    ///
    /// * `program` — path to the `gpg` binary.
    /// * `key` — the key ID, fingerprint or user ID to sign with.
    /// * `homedir` — the tl-owned private keyring holding the secret key.
    ///
    /// # Returns
    ///
    /// The configured signer.
    pub fn new(program: &str, key: &str, homedir: PathBuf) -> Self {
        Self {
            program: program.to_string(),
            key: key.to_string(),
            homedir,
        }
    }

    /// The configured signing key.
    ///
    /// # Returns
    ///
    /// The key ID, fingerprint or user ID.
    pub fn key(&self) -> &str {
        &self.key
    }
}

impl Signer for GpgSigner {
    fn sign(&self, payload: &[u8]) -> Result<Vec<u8>> {
        let dir = tempdir().context("cannot create temp dir")?;
        let input = dir.path().join("payload");
        let output = dir.path().join("signature");
        write_file(&input, payload)?;

        let program = &self.program;
        let status = crate::util::run_retry(|| {
            let mut cmd = Command::new(program);
            cmd.arg("--homedir")
                .arg(&self.homedir)
                .args([
                    "--batch",
                    "--yes",
                    "--no-tty",
                    "--pinentry-mode",
                    "loopback",
                    "--passphrase",
                    "",
                    "--armor",
                    "--detach-sign",
                    "--local-user",
                    &self.key,
                    "--output",
                ])
                .arg(&output)
                .arg(&input);
            cmd
        })
        .with_context(|| format!("cannot run `{program}`"))?;
        if !status.status.success() {
            bail!("`{program} --detach-sign` failed");
        }
        std::fs::read(&output).context("cannot read gpg signature")
    }

    fn verify(&self, signature: &[u8], payload: &[u8]) -> Result<()> {
        let dir = tempdir().context("cannot create temp dir")?;
        let sig_file = dir.path().join("signature");
        let input = dir.path().join("payload");
        write_file(&sig_file, signature)?;
        write_file(&input, payload)?;

        let program = &self.program;
        let output = crate::util::run_retry(|| {
            let mut cmd = Command::new(program);
            cmd.arg("--homedir")
                .arg(&self.homedir)
                .args(["--batch", "--no-tty", "--verify"])
                .arg(&sig_file)
                .arg(&input);
            cmd
        })
        .with_context(|| format!("cannot run `{program}`"))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            bail!("`{program} --verify` failed: {}", stderr.trim());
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
    let mut f = std::fs::File::create(path)
        .with_context(|| format!("cannot create `{}`", path.display()))?;
    f.write_all(data)
        .with_context(|| format!("cannot write `{}`", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    /// A signer that echoes a fixed signature and verifies any input.
    pub struct FakeSigner {
        /// The signature bytes returned by [`FakeSigner::sign`].
        pub sig: Vec<u8>,
    }

    impl Signer for FakeSigner {
        fn sign(&self, _payload: &[u8]) -> Result<Vec<u8>> {
            Ok(self.sig.clone())
        }

        fn verify(&self, _signature: &[u8], _payload: &[u8]) -> Result<()> {
            Ok(())
        }
    }

    #[test]
    fn fake_signer_round_trips() {
        let signer = FakeSigner {
            sig: b"sig".to_vec(),
        };
        let sig = signer.sign(b"data").expect("sign");
        assert_eq!(sig, b"sig");
        signer.verify(&sig, b"data").expect("verify");
    }

    /// Write an executable fake `gpg` binary that records its arguments to
    /// `log`. `--detach-sign` writes `ARMORED-SIG` to the `--output` file;
    /// `--verify` always succeeds.
    fn fake_gpg(dir: &Path, log: &Path) -> PathBuf {
        let bin = dir.join("fake-gpg");
        let script = format!(
            "#!/bin/sh\n\
             echo \"$@\" >> \"{log}\"\n\
             out=\"\"\n\
             prev=\"\"\n\
             for a in \"$@\"; do\n\
               if [ \"$prev\" = \"--output\" ]; then out=\"$a\"; fi\n\
               prev=\"$a\"\n\
             done\n\
             case \" $* \" in\n\
               *\" --detach-sign \"*)\n\
                 printf '%s' 'ARMORED-SIG' > \"$out\"\n\
                 exit 0 ;;\n\
               *\" --verify \"*) exit 0 ;;\n\
             esac\n\
             exit 1\n",
            log = log.display()
        );
        std::fs::write(&bin, script).expect("write fake gpg");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755))
                .expect("chmod fake gpg");
        }
        bin
    }

    #[test]
    fn gpg_signer_signs_with_local_user_and_homedir() {
        let dir = tempdir().expect("tempdir");
        let log = dir.path().join("calls.log");
        let program = fake_gpg(dir.path(), &log);
        let homedir = dir.path().join("private-gpg");
        std::fs::create_dir_all(&homedir).expect("mkdir");

        let signer = GpgSigner::new(program.to_str().unwrap(), "ABC123", homedir.clone());
        let sig = signer.sign(b"payload").expect("sign");
        assert_eq!(sig, b"ARMORED-SIG");

        let calls = std::fs::read_to_string(&log).expect("read log");
        assert!(calls.contains("--detach-sign"), "calls:\n{calls}");
        assert!(calls.contains("--local-user"), "calls:\n{calls}");
        assert!(calls.contains("ABC123"), "calls:\n{calls}");
        assert!(calls.contains("--homedir"), "calls:\n{calls}");
        assert!(
            calls.contains(&homedir.display().to_string()),
            "calls:\n{calls}"
        );
    }

    #[test]
    fn gpg_signer_verifies_against_homedir() {
        let dir = tempdir().expect("tempdir");
        let log = dir.path().join("calls.log");
        let program = fake_gpg(dir.path(), &log);
        let homedir = dir.path().join("private-gpg");
        std::fs::create_dir_all(&homedir).expect("mkdir");

        let signer = GpgSigner::new(program.to_str().unwrap(), "ABC123", homedir);
        signer.verify(b"armored", b"payload").expect("verify");
        let calls = std::fs::read_to_string(&log).expect("read log");
        assert!(calls.contains("--verify"), "calls:\n{calls}");
        assert!(calls.contains("--homedir"), "calls:\n{calls}");
    }

    /// Write an executable fake `pqp` binary that records its arguments to
    /// `log`. `sign` writes `PQPSIG` to the `-o` output; `verify` succeeds.
    fn fake_pqp(dir: &Path, log: &Path) -> PathBuf {
        let bin = dir.join("fake-pqp");
        let script = format!(
            "#!/bin/sh\n\
             echo \"$@\" >> \"{log}\"\n\
             out=\"\"\n\
             prev=\"\"\n\
             for a in \"$@\"; do\n\
               if [ \"$prev\" = \"-o\" ]; then out=\"$a\"; fi\n\
               prev=\"$a\"\n\
             done\n\
             case \" $* \" in\n\
               *\" sign \"*)\n\
                 printf '%s' 'PQPSIG' > \"$out\"\n\
                 exit 0 ;;\n\
               *\" verify \"*) exit 0 ;;\n\
             esac\n\
             exit 1\n",
            log = log.display()
        );
        std::fs::write(&bin, script).expect("write fake pqp");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755))
                .expect("chmod fake pqp");
        }
        bin
    }

    #[test]
    fn pqp_signer_signs_and_verifies_against_private_keyring() {
        let dir = tempdir().expect("tempdir");
        let log = dir.path().join("calls.log");
        let program = fake_pqp(dir.path(), &log);
        let keyring = dir.path().join("private-pqp");
        std::fs::create_dir_all(&keyring).expect("mkdir");

        let signer = PqpSigner::new(program.to_str().unwrap(), "KEYID123", keyring.clone());
        let sig = signer.sign(b"payload").expect("sign");
        assert_eq!(sig, b"PQPSIG");
        signer.verify(b"sig", b"payload").expect("verify");

        // The tl-owned private keyring must be passed via `--keyring-path` so
        // the default pqp keyring is never touched.
        let calls = std::fs::read_to_string(&log).expect("read log");
        assert!(calls.contains("--keyring-path"), "calls:\n{calls}");
        assert!(
            calls.contains(&keyring.display().to_string()),
            "calls:\n{calls}"
        );
        assert!(calls.contains("sign"), "calls:\n{calls}");
        assert!(calls.contains("KEYID123"), "calls:\n{calls}");
        assert!(calls.contains("verify"), "calls:\n{calls}");
    }
}
