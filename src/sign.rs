//! Message signing backed by the external `pqp` post-quantum tool.
//!
//! [`Signer`] abstracts producing and verifying detached signatures over a
//! payload. The concrete [`PqpSigner`] shells out to the `pqp` binary
//! (ML-DSA / Dilithium) so that `tl` posts can carry a quantum-resistant
//! signature embedded as a git `gpgsig` header.

use std::io::Write;
use std::path::PathBuf;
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
/// # Fields
///
/// * `program` — path to the `pqp` binary (default `pqp`).
/// * `key` — the PQP key ID or user ID used to sign.
#[derive(Debug, Clone)]
pub struct PqpSigner {
    program: String,
    key: String,
}

impl PqpSigner {
    /// Build a signer for the given key.
    ///
    /// # Arguments
    ///
    /// * `program` — path to the `pqp` binary.
    /// * `key` — the PQP key ID or user ID to sign with.
    ///
    /// # Returns
    ///
    /// The configured signer.
    pub fn new(program: &str, key: &str) -> Self {
        Self {
            program: program.to_string(),
            key: key.to_string(),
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

        let status = Command::new(&self.program)
            .args(["sign", "-u", &self.key, "-o"])
            .arg(&output)
            .args(["--no-passphrase", "--allow-expired"])
            .arg(&input)
            .status()
            .with_context(|| format!("cannot run `{}`", self.program))?;
        if !status.success() {
            bail!("`{} sign` failed", self.program);
        }
        std::fs::read(&output).context("cannot read pqp signature")
    }

    fn verify(&self, signature: &[u8], payload: &[u8]) -> Result<()> {
        let dir = tempdir().context("cannot create temp dir")?;
        let sig_file = dir.path().join("signature");
        let input = dir.path().join("payload");
        write_file(&sig_file, signature)?;
        write_file(&input, payload)?;

        let output = Command::new(&self.program)
            .arg("verify")
            .arg(&sig_file)
            .arg(&input)
            .output()
            .with_context(|| format!("cannot run `{}`", self.program))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            bail!("`{} verify` failed: {}", self.program, stderr.trim());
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
fn write_file(path: &PathBuf, data: &[u8]) -> Result<()> {
    let mut f = std::fs::File::create(path)
        .with_context(|| format!("cannot create `{}`", path.display()))?;
    f.write_all(data)
        .with_context(|| format!("cannot write `{}`", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
