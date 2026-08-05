//! Asymmetric encryption for direct messages.
//!
//! The [`message`](crate::commands::message) command encrypts a message
//! payload with the recipient's public key — a `PGPKEY` or `PQPKEY` file in
//! the root of their followed timeline. The [`Cipher`] trait abstracts
//! encrypting to a public-key file and decrypting with the user's own private
//! key, which the user must place in a tl-owned *private* keyring (see
//! [`crate::paths::Paths::private_keyring`]); `tl` never stores secret keys in
//! a timeline and never recovers them from a message.
//!
//! Two concrete backends are provided, selected by the recipient's key format
//! ([`crate::keyring::SigFormat`]):
//!
//! * [`GpgCipher`] — classic OpenPGP encryption via the `gpg` binary.
//! * [`PqpCipher`] — post-quantum encryption via the `pqp` binary.
//!
//! Neither backend ever touches the user's default `gpg`/`pqp` keyrings. The
//! `gpg` backend hands the recipient's public key file straight to
//! `gpg --recipient-file`; the `pqp` backend imports the recipient's `PQPKEY`
//! into a throwaway keyring and encrypts to it by key id. Decryption always
//! runs against the tl-owned private keyring.

use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{bail, Context, Result};
use tempfile::tempdir;

use crate::keyring::SigFormat;

/// Asymmetric encryption over an arbitrary payload.
pub trait Cipher {
    /// Encrypt `plaintext` for the owner of the public key in `key_file`.
    ///
    /// # Arguments
    ///
    /// * `plaintext` — the data to encrypt.
    /// * `key_file` — the recipient's public key file (`PGPKEY` or `PQPKEY`).
    ///
    /// # Returns
    ///
    /// The ciphertext bytes.
    fn encrypt(&self, plaintext: &[u8], key_file: &std::path::Path) -> Result<Vec<u8>>;

    /// Decrypt `ciphertext` with the user's own private key.
    ///
    /// # Arguments
    ///
    /// * `ciphertext` — the encrypted bytes.
    ///
    /// # Returns
    ///
    /// The decrypted plaintext.
    fn decrypt(&self, ciphertext: &[u8]) -> Result<Vec<u8>>;
}

/// Build the cipher for a given key format, pointed at the given programs and
/// the tl-owned private keyring.
///
/// # Arguments
///
/// * `format` — the recipient's key format.
/// * `program` — the `gpg` or `pqp` binary path for that format.
/// * `private_keyring` — the tl-owned private keyring directory for the format.
///
/// # Returns
///
/// The configured cipher.
pub fn cipher_for(format: SigFormat, program: &str, private_keyring: PathBuf) -> Box<dyn Cipher> {
    match format {
        SigFormat::Pgp => Box::new(GpgCipher::new(program, private_keyring)),
        SigFormat::Pqp => Box::new(PqpCipher::new(program, private_keyring)),
    }
}

/// A [`Cipher`] backed by the `gpg` binary.
///
/// Encryption hands the recipient's public key file straight to
/// `gpg --recipient-file`, so no keyring is touched. Decryption runs
/// `gpg --decrypt` against the tl-owned private keyring homedir.
///
/// # Fields
///
/// * `program` — path to the `gpg` binary.
/// * `homedir` — the tl-owned private keyring holding the user's secret key.
#[derive(Debug, Clone)]
pub struct GpgCipher {
    program: String,
    homedir: PathBuf,
}

impl GpgCipher {
    /// Build a gpg-backed cipher.
    ///
    /// # Arguments
    ///
    /// * `program` — path to the `gpg` binary.
    /// * `homedir` — the private keyring directory used for decryption.
    ///
    /// # Returns
    ///
    /// The configured cipher.
    pub fn new(program: &str, homedir: PathBuf) -> Self {
        Self {
            program: program.to_string(),
            homedir,
        }
    }
}

impl Cipher for GpgCipher {
    fn encrypt(&self, plaintext: &[u8], key_file: &std::path::Path) -> Result<Vec<u8>> {
        let dir = tempdir().context("cannot create temp dir")?;
        let input = dir.path().join("plaintext");
        let cipher_path = dir.path().join("ciphertext");
        write_file(&input, plaintext)?;

        let program = &self.program;
        let out = crate::util::run_retry(|| {
            let mut cmd = Command::new(program);
            cmd.args(["--batch", "--yes", "--no-tty", "--trust-model", "always"])
                .arg("--recipient-file")
                .arg(key_file)
                .arg("--output")
                .arg(&cipher_path)
                .arg(&input);
            cmd
        })
        .with_context(|| format!("cannot run `{program}`"))?;
        if !out.status.success() {
            bail!("`{program} --recipient-file` encryption failed");
        }
        std::fs::read(&cipher_path).context("cannot read ciphertext")
    }

    fn decrypt(&self, ciphertext: &[u8]) -> Result<Vec<u8>> {
        let dir = tempdir().context("cannot create temp dir")?;
        let input = dir.path().join("ciphertext");
        write_file(&input, ciphertext)?;

        let program = &self.program;
        let output = crate::util::run_retry(|| {
            let mut cmd = Command::new(program);
            cmd.arg("--homedir")
                .arg(&self.homedir)
                .args(["--batch", "--yes", "--no-tty", "--decrypt"])
                .arg(&input);
            cmd
        })
        .with_context(|| format!("cannot run `{program}`"))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            bail!("`{program} --decrypt` failed: {}", stderr.trim());
        }
        Ok(output.stdout)
    }
}

/// A [`Cipher`] backed by the `pqp` post-quantum binary.
///
/// Encryption imports the recipient's public key file (`PQPKEY`) into a
/// throwaway keyring, resolves the key id `pqp` assigned to it, and runs
/// `pqp --keyring-path <dir> encrypt --recipient <key-id>` — the `pqp` CLI
/// addresses recipients by key id or user id, not by file. Decryption runs
/// `pqp --keyring-path <dir> decrypt --no-passphrase` against the tl-owned
/// private keyring.
///
/// # Fields
///
/// * `program` — path to the `pqp` binary.
/// * `keyring` — the tl-owned private keyring holding the user's secret key.
#[derive(Debug, Clone)]
pub struct PqpCipher {
    program: String,
    keyring: PathBuf,
}

impl PqpCipher {
    /// Build a pqp-backed cipher.
    ///
    /// # Arguments
    ///
    /// * `program` — path to the `pqp` binary.
    /// * `keyring` — the private keyring directory used for decryption.
    ///
    /// # Returns
    ///
    /// The configured cipher.
    pub fn new(program: &str, keyring: PathBuf) -> Self {
        Self {
            program: program.to_string(),
            keyring,
        }
    }
}

impl Cipher for PqpCipher {
    fn encrypt(&self, plaintext: &[u8], key_file: &std::path::Path) -> Result<Vec<u8>> {
        let dir = tempdir().context("cannot create temp dir")?;
        let input = dir.path().join("plaintext");
        let output = dir.path().join("ciphertext");
        let keyring = dir.path().join("keyring");
        write_file(&input, plaintext)?;

        // `pqp` encrypts to a key in a keyring, never to a raw key file, so
        // the recipient's public key is imported into a dedicated keyring and
        // addressed by the key id `pqp` assigns on import. The tool's chatter
        // is captured and discarded; only errors surface.
        let program = &self.program;
        let import = crate::util::run_retry(|| {
            let mut cmd = Command::new(program);
            cmd.arg("--keyring-path")
                .arg(&keyring)
                .args(["import", "--dont-ask-confirmation"])
                .arg(key_file);
            cmd
        })
        .with_context(|| format!("cannot run `{program}`"))?;
        if !import.status.success() {
            bail!("`{program} import` failed: {}", stderr_text(&import.stderr));
        }
        let recipient = pqp_key_id(&self.program, &keyring)?;

        let encrypt = crate::util::run_retry(|| {
            let mut cmd = Command::new(program);
            cmd.arg("--keyring-path")
                .arg(&keyring)
                .args(["encrypt", "--recipient", &recipient, "--output"])
                .arg(&output)
                .arg(&input);
            cmd
        })
        .with_context(|| format!("cannot run `{program}`"))?;
        if !encrypt.status.success() {
            bail!(
                "`{program} encrypt` failed: {}",
                stderr_text(&encrypt.stderr)
            );
        }
        std::fs::read(&output).context("cannot read ciphertext")
    }

    fn decrypt(&self, ciphertext: &[u8]) -> Result<Vec<u8>> {
        let dir = tempdir().context("cannot create temp dir")?;
        let input = dir.path().join("ciphertext");
        let output = dir.path().join("plaintext");
        write_file(&input, ciphertext)?;

        // `pqp` writes the decrypted payload to the `--output` file rather
        // than stdout; the keys are created without a passphrase, so
        // `--no-passphrase` avoids a TTY prompt. Tool chatter is discarded.
        let program = &self.program;
        let decrypt = crate::util::run_retry(|| {
            let mut cmd = Command::new(program);
            cmd.arg("--keyring-path")
                .arg(&self.keyring)
                .args(["decrypt", "--no-passphrase", "--output"])
                .arg(&output)
                .arg(&input);
            cmd
        })
        .with_context(|| format!("cannot run `{program}`"))?;
        if !decrypt.status.success() {
            bail!(
                "`{program} decrypt` failed: {}",
                stderr_text(&decrypt.stderr)
            );
        }
        std::fs::read(&output).context("cannot read plaintext")
    }
}

/// Trimmed stderr text for error messages, or a placeholder when empty.
///
/// # Arguments
///
/// * `stderr` — the captured standard-error bytes.
///
/// # Returns
///
/// The trimmed error text, or `"no error detail"` when empty.
fn stderr_text(stderr: &[u8]) -> String {
    let text = String::from_utf8_lossy(stderr).trim().to_string();
    if text.is_empty() {
        "no error detail".to_string()
    } else {
        text
    }
}

/// The key id `pqp` assigned to the (single) key in a keyring.
///
/// Used right after importing a recipient's public key into a throwaway
/// keyring: the freshly imported key is the only entry, and `pqp encrypt`
/// needs its id.
///
/// # Arguments
///
/// * `program` — path to the `pqp` binary.
/// * `keyring` — the keyring to list.
///
/// # Returns
///
/// The key id, or an error when `list-keys` fails or reports no key.
fn pqp_key_id(program: &str, keyring: &Path) -> Result<String> {
    let output = crate::util::run_retry(|| {
        let mut cmd = Command::new(program);
        cmd.arg("--keyring-path")
            .arg(keyring)
            .args(["list-keys", "--format", "json"]);
        cmd
    })
    .with_context(|| format!("cannot run `{program}`"))?;
    if !output.status.success() {
        bail!("`{program} list-keys` failed");
    }
    let json: serde_json::Value =
        serde_json::from_slice(&output.stdout).context("cannot parse `pqp list-keys` output")?;
    let key_id = json
        .as_array()
        .and_then(|keys| keys.first())
        .and_then(|key| key.get("key_id"))
        .and_then(|id| id.as_str())
        .ok_or_else(|| {
            anyhow::anyhow!("no key found after importing the recipient's public key")
        })?;
    Ok(key_id.to_string())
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
fn write_file(path: &std::path::Path, data: &[u8]) -> Result<()> {
    std::fs::write(path, data).with_context(|| format!("cannot write `{}`", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    /// Write an executable fake `gpg`/`pqp` binary that records its arguments
    /// to `log`.
    ///
    /// * `import` / `--import` — touch a marker key in the keyring.
    /// * `list-keys` — report a single key `RECIPIENT123` as JSON.
    /// * `encrypt` / `--recipient-file` — write `CIPHERED` to the `--output`
    ///   file.
    /// * `decrypt` (pqp) — write `PLAIN TEXT` to the `--output` file.
    /// * `--decrypt` (gpg) — print `PLAIN TEXT` to stdout.
    ///
    /// The decrypt variants only succeed when the private keyring directory
    /// holds a marker key (simulating a user secret key being present).
    ///
    /// # Arguments
    ///
    /// * `dir` — the directory to write the script into.
    /// * `log` — the file the script appends its arguments to.
    ///
    /// # Returns
    ///
    /// The path of the fake binary.
    fn fake_tool(dir: &Path, log: &Path) -> PathBuf {
        let path = dir.join("fake-tool");
        let script = format!(
            "#!/bin/sh\n\
             echo \"$@\" >> \"{log}\"\n\
             prev=\"\"\n\
             keydir=\"\"\n\
             out=\"\"\n\
             for a in \"$@\"; do\n\
               if [ \"$prev\" = \"--keyring-path\" ] || [ \"$prev\" = \"--homedir\" ]; then\n\
                 keydir=\"$a\"\n\
               fi\n\
               if [ \"$prev\" = \"--output\" ]; then\n\
                 out=\"$a\"\n\
               fi\n\
               prev=\"$a\"\n\
             done\n\
             mkdir -p \"$keydir\"\n\
             case \" $* \" in\n\
               *\" import \"*|*\" --import \"*)\n\
                 echo 'key' > \"$keydir/imported-key\"\n\
                 exit 0 ;;\n\
             esac\n\
             case \" $* \" in\n\
               *\" list-keys \"*)\n\
                 printf '%s' '[{{\"key_id\":\"RECIPIENT123\",\"user_id\":\"u\",\"created_at\":\"2026-08-05T10:00:00+00:00\",\"has_public\":true,\"has_secret\":false,\"type\":\"pub\",\"kem_algorithm\":\"ML-KEM-768\",\"sign_algorithm\":\"ML-DSA-65\",\"compress_algorithm\":\"zstd\",\"expiration_date\":\"2031-08-05\",\"expired\":false,\"fingerprint\":\"fp\"}}]'\n\
                 exit 0 ;;\n\
             esac\n\
             case \" $* \" in\n\
               *\" encrypt \"*|*\" --recipient-file \"*)\n\
                 printf '%s' 'CIPHERED' > \"$out\"\n\
                 exit 0 ;;\n\
             esac\n\
             case \" $* \" in\n\
               *\" decrypt \"*)\n\
                 if [ -n \"$(ls -A \"$keydir\" 2>/dev/null)\" ]; then\n\
                   printf '%s' 'PLAIN TEXT' > \"$out\"\n\
                   exit 0\n\
                 fi\n\
                 echo 'no private key available' >&2\n\
                 exit 1 ;;\n\
             esac\n\
             case \" $* \" in\n\
               *\" --decrypt \"*)\n\
                 if [ -n \"$(ls -A \"$keydir\" 2>/dev/null)\" ]; then\n\
                   printf '%s' 'PLAIN TEXT'\n\
                   exit 0\n\
                 fi\n\
                 echo 'no private key available' >&2\n\
                 exit 1 ;;\n\
             esac\n\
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

    fn key_file(dir: &Path) -> std::path::PathBuf {
        let path = dir.join("PQPKEY");
        std::fs::write(&path, b"pubkey").expect("write key");
        path
    }

    #[test]
    fn pqp_encrypts_by_importing_recipient_key() {
        let dir = tempdir().expect("tempdir");
        let log_path = dir.path().join("calls.log");
        let program = fake_tool(dir.path(), &log_path);
        let cipher = PqpCipher::new(program.to_str().unwrap(), dir.path().join("kr"));
        let key = key_file(dir.path());

        let out = cipher.encrypt(b"hello", &key).expect("encrypt");
        assert_eq!(out, b"CIPHERED");
        let calls = log(&log_path);
        // The recipient key is imported, its id resolved, and encryption
        // addressed by `--recipient` — not by a raw key file.
        assert!(calls.contains("import"), "calls:\n{calls}");
        assert!(calls.contains("list-keys"), "calls:\n{calls}");
        assert!(calls.contains("encrypt"), "calls:\n{calls}");
        assert!(calls.contains("--recipient"), "calls:\n{calls}");
        assert!(calls.contains("RECIPIENT123"), "calls:\n{calls}");
    }

    #[test]
    fn gpg_encrypts_to_recipient_key_file() {
        let dir = tempdir().expect("tempdir");
        let log_path = dir.path().join("calls.log");
        let program = fake_tool(dir.path(), &log_path);
        let cipher = GpgCipher::new(program.to_str().unwrap(), dir.path().join("kr"));
        let key = key_file(dir.path());

        let out = cipher.encrypt(b"hello", &key).expect("encrypt");
        assert_eq!(out, b"CIPHERED");
        let calls = log(&log_path);
        assert!(calls.contains("--recipient-file"), "calls:\n{calls}");
        assert!(calls.contains("--trust-model"), "calls:\n{calls}");
    }

    #[test]
    fn decrypt_requires_private_key_in_keyring() {
        let dir = tempdir().expect("tempdir");
        let log_path = dir.path().join("calls.log");
        let program = fake_tool(dir.path(), &log_path);
        let keyring = dir.path().join("keyring");
        let cipher = PqpCipher::new(program.to_str().unwrap(), keyring.clone());

        // No secret key imported: decryption fails.
        cipher
            .decrypt(b"cipher")
            .expect_err("decrypt without a private key must fail");

        // The user imports their secret key into the tl-owned private keyring.
        std::fs::create_dir_all(&keyring).expect("mkdir");
        std::fs::write(keyring.join("sec-key"), b"secret").expect("write key");

        let plain = cipher.decrypt(b"cipher").expect("decrypt");
        assert_eq!(plain, b"PLAIN TEXT");
        let calls = log(&log_path);
        assert!(calls.contains("decrypt"), "calls:\n{calls}");
        assert!(calls.contains("--keyring-path"), "calls:\n{calls}");
    }

    #[test]
    fn gpg_decrypt_uses_private_homedir() {
        let dir = tempdir().expect("tempdir");
        let log_path = dir.path().join("calls.log");
        let program = fake_tool(dir.path(), &log_path);
        let homedir = dir.path().join("private-gpg");
        let cipher = GpgCipher::new(program.to_str().unwrap(), homedir.clone());

        std::fs::create_dir_all(&homedir).expect("mkdir");
        std::fs::write(homedir.join("secring.gpg"), b"secret").expect("write key");

        let plain = cipher.decrypt(b"cipher").expect("decrypt");
        assert_eq!(plain, b"PLAIN TEXT");
        let calls = log(&log_path);
        assert!(calls.contains("--homedir"), "calls:\n{calls}");
        assert!(calls.contains("--decrypt"), "calls:\n{calls}");
    }
}
