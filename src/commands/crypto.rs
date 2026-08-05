//! The `crypto` command: generate and inspect keys for the active repository.
//!
//! `tl crypto --pqp|--gpg [--generate]` manages the asymmetric keypair of a
//! repository. With `--generate` a new keypair is created and stored in the
//! tl-owned private keyring (see [`crate::paths::Paths::private_keyring`]); the
//! public key is then exported into `PUBKEY` (and the format-specific
//! `PQPKEY`/`PGPKEY`) at the root of the timeline and committed with a `key
//! <key-id>` subject, so other users can fetch it with `tl sync` and use it to
//! send encrypted messages.
//!
//! Without `--generate` the command prints whether the private key is available
//! in the keyring and whether the public key is published, together with key
//! details (key id, user id, algorithm, size, fingerprint) reported by the
//! underlying tool.
//!
//! Key generation delegates to the same external tools used elsewhere: the
//! post-quantum `pqp` binary (`pqp --keyring-path <dir> gen-key --user <id>
//! --no-passphrase`, `pqp --keyring-path <dir> list-keys --format json` and
//! `pqp --keyring-path <dir> export <id> -o <file> --format pqp`) and the
//! classic `gpg` binary (`gpg --homedir <dir> --batch --passphrase ''
//! --quick-gen-key <id> default default never`, `gpg --homedir <dir> --batch
//! --with-colons --list-secret-keys` and `gpg --homedir <dir> --batch --armor
//! --export <id>`).

use std::path::Path;
use std::process::Command;

use anyhow::{bail, Context, Result};
use serde::Deserialize;

use crate::config::Config;
use crate::git::Git;
use crate::keyring::SigFormat;
use crate::paths::Paths;

/// Name of the public-key file committed at the root of the timeline.
pub const PUBKEY_FILE: &str = "PUBKEY";

/// Details about a key present in the tl private keyring.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyInfo {
    /// Key identifier reported by the tool (fingerprint or short key id).
    pub key_id: String,
    /// User id the key was generated for, if reported.
    pub user_id: Option<String>,
    /// Creation date reported by the tool, if any.
    pub created: Option<String>,
    /// Algorithm(s) the key uses, if reported.
    pub algorithm: Option<String>,
    /// Key size in bits, if reported.
    pub size: Option<String>,
    /// Fingerprint reported by the tool, if any.
    pub fingerprint: Option<String>,
    /// Whether the tool reports the key as expired.
    pub expired: bool,
}

/// The key status of one repository and format.
#[derive(Debug, Clone)]
pub struct KeyStatus {
    /// Name of the repository being inspected.
    pub repo: String,
    /// The key format.
    pub format: SigFormat,
    /// The `gpg`/`pqp` program used to inspect the keyring.
    pub program: String,
    /// The private key found in the tl private keyring, if any.
    pub private: Option<KeyInfo>,
    /// Whether a public key is committed in the timeline (`PUBKEY` or the
    /// format-specific key file).
    pub public_published: bool,
}

/// Run the `crypto` command for the active repository.
///
/// # Arguments
///
/// * `git` — the git backend used to commit the published public key.
/// * `paths` — resolved filesystem layout.
/// * `config` — configuration holding the repositories and tool programs.
/// * `repo` — the name of the repository to manage keys for.
/// * `format` — the key format (`pqp` or `gpg`).
/// * `should_generate` — whether to generate a new keypair (`--generate`) or
///   only report the current status.
///
/// # Returns
///
/// `Ok(())` when the command completed.
pub fn run(
    git: &dyn Git,
    paths: &Paths,
    config: &Config,
    repo: &str,
    format: SigFormat,
    should_generate: bool,
) -> Result<()> {
    if should_generate {
        generate(git, paths, config, repo, format)
    } else {
        status(paths, config, repo, format)
    }
}

/// Generate a new keypair for the repository and publish its public key.
///
/// The private key is stored in the tl-owned private keyring for the format;
/// the public key is written to `PUBKEY` and the format-specific file at the
/// root of the timeline and committed with a `key <key-id>` subject.
///
/// # Arguments
///
/// * `git` — the git backend used to commit the published public key.
/// * `paths` — resolved filesystem layout.
/// * `config` — configuration holding the repositories and tool programs.
/// * `repo` — the name of the repository to generate keys for.
/// * `format` — the key format (`pqp` or `gpg`).
///
/// # Returns
///
/// `Ok(())` when the keypair was generated and the public key committed.
pub fn generate(
    git: &dyn Git,
    paths: &Paths,
    config: &Config,
    repo: &str,
    format: SigFormat,
) -> Result<()> {
    let timeline = paths.timeline(repo);
    if !timeline.exists() {
        bail!(
            "no timeline found for repository `{repo}` at `{}`; run `tl create` first",
            timeline.display()
        );
    }
    let repo_cfg = config
        .repo(repo)
        .with_context(|| format!("repository `{repo}` not found in the config"))?;
    // Keys belong to the repository's canonical identity, the sha3 of its pull
    // URL (the same id `create` uses for `user.name`/`user.email`).
    let identity = crate::ids::user_id(&repo_cfg.pull_url);
    let (key_id, public_key) = generate_keypair(config, paths, format, &identity)?;
    publish_public_key(git, paths, repo, format, &key_id, &public_key)?;
    eprintln!(
        "generated `{}` keypair for repository `{repo}`; public key published in `{PUBKEY_FILE}`",
        format_name(format)
    );
    Ok(())
}

/// Report the key status of the repository without modifying anything.
///
/// # Arguments
///
/// * `paths` — resolved filesystem layout.
/// * `config` — configuration holding the repositories and tool programs.
/// * `repo` — the name of the repository to inspect.
/// * `format` — the key format (`pqp` or `gpg`).
///
/// # Returns
///
/// `Ok(())` when the status was printed.
pub fn status(paths: &Paths, config: &Config, repo: &str, format: SigFormat) -> Result<()> {
    let status = inspect(paths, config, repo, format)?;
    print!("{}", render_status(&status));
    Ok(())
}

/// Gather the key status of a repository without printing.
///
/// # Arguments
///
/// * `paths` — resolved filesystem layout.
/// * `config` — configuration holding the repositories and tool programs.
/// * `repo` — the name of the repository to inspect.
/// * `format` — the key format (`pqp` or `gpg`).
///
/// # Returns
///
/// The gathered [`KeyStatus`].
pub fn inspect(paths: &Paths, config: &Config, repo: &str, format: SigFormat) -> Result<KeyStatus> {
    let program = match format {
        SigFormat::Pgp => config.gpg_program(),
        SigFormat::Pqp => config.sign_program(),
    };
    let private = inspect_private_key(config, paths, format)?;
    Ok(KeyStatus {
        repo: repo.to_string(),
        format,
        program: program.to_string(),
        private,
        public_published: public_key_published(paths, repo, format),
    })
}

/// Render the key status as the text printed by `tl crypto`.
///
/// # Arguments
///
/// * `status` — the status to render.
///
/// # Returns
///
/// The formatted status report.
pub fn render_status(status: &KeyStatus) -> String {
    let mut out = String::new();
    out.push_str(&format!("repo:         {}\n", status.repo));
    out.push_str(&format!("format:       {}\n", format_name(status.format)));
    out.push_str(&format!("program:      {}\n", status.program));
    match &status.private {
        Some(info) => {
            out.push_str("private key:  present\n");
            out.push_str(&format!("  key id:     {}\n", info.key_id));
            if let Some(uid) = &info.user_id {
                out.push_str(&format!("  user id:    {uid}\n"));
            }
            if let Some(created) = &info.created {
                out.push_str(&format!("  created:    {created}\n"));
            }
            if let Some(algo) = &info.algorithm {
                out.push_str(&format!("  algorithm:  {algo}\n"));
            }
            if let Some(size) = &info.size {
                out.push_str(&format!("  size:       {size} bits\n"));
            }
            if let Some(fp) = &info.fingerprint {
                out.push_str(&format!("  fingerprint: {fp}\n"));
            }
            if info.expired {
                out.push_str("  status:     expired\n");
            }
        }
        None => out.push_str("private key:  absent\n"),
    }
    out.push_str(&format!(
        "public key:   {}\n",
        if status.public_published {
            "published"
        } else {
            "not published"
        }
    ));
    out
}

/// Generate a keypair into the tl private keyring and export its public key.
///
/// # Arguments
///
/// * `config` — configuration holding the tool programs.
/// * `paths` — resolved filesystem layout (for the private keyring path).
/// * `format` — the key format.
/// * `identity` — the user id the key is generated for.
///
/// # Returns
///
/// The key id and the exported public key bytes.
fn generate_keypair(
    config: &Config,
    paths: &Paths,
    format: SigFormat,
    identity: &str,
) -> Result<(String, Vec<u8>)> {
    match format {
        SigFormat::Pqp => generate_pqp(
            config.sign_program(),
            &paths.private_keyring(format),
            identity,
        ),
        SigFormat::Pgp => generate_gpg(
            config.gpg_program(),
            &paths.private_keyring(format),
            identity,
        ),
    }
}

/// Generate a post-quantum keypair with `pqp` and export its public key.
///
/// # Arguments
///
/// * `program` — path to the `pqp` binary.
/// * `keyring` — the tl private keyring directory for `pqp`.
/// * `identity` — the user id the key is generated for.
///
/// # Returns
///
/// The key id and the exported public key bytes.
fn generate_pqp(program: &str, keyring: &Path, identity: &str) -> Result<(String, Vec<u8>)> {
    std::fs::create_dir_all(keyring)
        .with_context(|| format!("cannot create keyring `{}`", keyring.display()))?;
    let status = crate::util::run_retry(|| {
        let mut cmd = Command::new(program);
        cmd.arg("--keyring-path").arg(keyring).args([
            "gen-key",
            "--user",
            identity,
            "--no-passphrase",
        ]);
        cmd
    })
    .with_context(|| format!("cannot run `{program}`"))?;
    if !status.status.success() {
        bail!("`{program} gen-key` failed");
    }
    let keys = list_pqp_keys(program, keyring).context("cannot list the generated keys")?;
    let key = keys
        .iter()
        .find(|k| k.user_id.as_deref() == Some(identity))
        .or_else(|| keys.first())
        .cloned()
        .context("no key found in the keyring after generation")?;
    let public = export_pqp(program, keyring, &key.key_id)?;
    Ok((key.key_id, public))
}

/// Export a public key from the `pqp` keyring to a file and read it back.
///
/// # Arguments
///
/// * `program` — path to the `pqp` binary.
/// * `keyring` — the tl private keyring directory for `pqp`.
/// * `key_id` — the key to export.
///
/// # Returns
///
/// The exported public key bytes.
fn export_pqp(program: &str, keyring: &Path, key_id: &str) -> Result<Vec<u8>> {
    let tmp = tempfile::tempdir().context("cannot create temp dir")?;
    let out = tmp.path().join("pubkey");
    let status = crate::util::run_retry(|| {
        let mut cmd = Command::new(program);
        cmd.arg("--keyring-path")
            .arg(keyring)
            .args(["export", key_id, "-o"])
            .arg(&out)
            .args(["--format", "pqp"]);
        cmd
    })
    .with_context(|| format!("cannot run `{program}`"))?;
    if !status.status.success() {
        bail!("`{program} export` failed");
    }
    std::fs::read(&out).context("cannot read exported public key")
}

/// Generate an OpenPGP keypair with `gpg` and export its public key.
///
/// # Arguments
///
/// * `program` — path to the `gpg` binary.
/// * `homedir` — the tl private keyring directory for `gpg`.
/// * `identity` — the user id the key is generated for.
///
/// # Returns
///
/// The key id and the exported public key bytes.
fn generate_gpg(program: &str, homedir: &Path, identity: &str) -> Result<(String, Vec<u8>)> {
    std::fs::create_dir_all(homedir)
        .with_context(|| format!("cannot create keyring `{}`", homedir.display()))?;
    let user_id = format!("{identity} <{identity}@tl>");
    let status = crate::util::run_retry(|| {
        let mut cmd = Command::new(program);
        cmd.arg("--homedir").arg(homedir).args([
            "--batch",
            "--pinentry-mode",
            "loopback",
            "--passphrase",
            "",
            "--quick-gen-key",
            &user_id,
            "default",
            "default",
            "never",
        ]);
        cmd
    })
    .with_context(|| format!("cannot run `{program}`"))?;
    if !status.status.success() {
        bail!("`{program} --quick-gen-key` failed");
    }
    let keys = list_gpg_keys(program, homedir).context("cannot list the generated keys")?;
    let key = keys
        .into_iter()
        .next()
        .context("no key found in the keyring after generation")?;
    let export_id = key
        .fingerprint
        .clone()
        .unwrap_or_else(|| key.key_id.clone());
    let public = export_gpg(program, homedir, &export_id)?;
    Ok((key.key_id, public))
}

/// Export a public key from the `gpg` homedir as ASCII armor.
///
/// # Arguments
///
/// * `program` — path to the `gpg` binary.
/// * `homedir` — the tl private keyring directory for `gpg`.
/// * `key_id` — the fingerprint or key id to export.
///
/// # Returns
///
/// The armored public key bytes.
fn export_gpg(program: &str, homedir: &Path, key_id: &str) -> Result<Vec<u8>> {
    let output = crate::util::run_retry(|| {
        let mut cmd = Command::new(program);
        cmd.arg("--homedir")
            .arg(homedir)
            .args(["--batch", "--armor", "--export", key_id]);
        cmd
    })
    .with_context(|| format!("cannot run `{program}`"))?;
    if !output.status.success() {
        bail!("`{program} --export` failed");
    }
    Ok(output.stdout)
}

/// List the keys (with a secret key) in the `pqp` keyring as structured info.
///
/// # Arguments
///
/// * `program` — path to the `pqp` binary.
/// * `keyring` — the tl private keyring directory for `pqp`.
///
/// # Returns
///
/// The keys reported by `pqp list-keys --format json`.
pub fn list_pqp_keys(program: &str, keyring: &Path) -> Result<Vec<KeyInfo>> {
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
    parse_pqp_json(&String::from_utf8_lossy(&output.stdout))
}

/// Parse the `pqp list-keys --format json` output into [`KeyInfo`] entries.
///
/// Only keys that carry a secret key are reported (the public-only keys
/// imported by `tl verify` are of no use for the crypto status). A keyring
/// with no keys is reported by `pqp` as the message `No keys in keyring.`,
/// which parses to an empty vec.
///
/// # Arguments
///
/// * `output` — the raw JSON output.
///
/// # Returns
///
/// The parsed keys.
pub fn parse_pqp_json(output: &str) -> Result<Vec<KeyInfo>> {
    let trimmed = output.trim();
    if trimmed.is_empty() || trimmed.starts_with("No keys") {
        return Ok(Vec::new());
    }
    let keys: Vec<PqpKeyJson> = serde_json::from_str(output)?;
    Ok(keys
        .into_iter()
        .filter(|k| k.has_secret)
        .map(|k| KeyInfo {
            key_id: k.key_id,
            user_id: non_empty(k.user_id),
            created: non_empty(k.created_at),
            algorithm: {
                let kem = k.kem_algorithm;
                let dsa = k.sign_algorithm;
                if kem.is_empty() && dsa.is_empty() {
                    None
                } else {
                    Some(format!("{kem} + {dsa}"))
                }
            },
            size: None,
            fingerprint: non_empty(k.fingerprint),
            expired: k.expired,
        })
        .collect())
}

/// The subset of the `pqp list-keys --format json` fields `tl` consumes.
#[derive(Debug, Deserialize)]
struct PqpKeyJson {
    /// Key id reported by `pqp`.
    key_id: String,
    /// User id the key was generated for.
    #[serde(default)]
    user_id: String,
    /// Creation date.
    #[serde(default)]
    created_at: String,
    /// KEM algorithm (e.g. `ML-KEM-768`).
    #[serde(default)]
    kem_algorithm: String,
    /// Signature algorithm (e.g. `ML-DSA-65`).
    #[serde(default)]
    sign_algorithm: String,
    /// Fingerprint.
    #[serde(default)]
    fingerprint: String,
    /// Whether the key carries a secret key.
    #[serde(default)]
    has_secret: bool,
    /// Whether the key is expired.
    #[serde(default)]
    expired: bool,
}

/// List the secret keys in the `gpg` homedir as structured info.
///
/// # Arguments
///
/// * `program` — path to the `gpg` binary.
/// * `homedir` — the tl private keyring directory for `gpg`.
///
/// # Returns
///
/// The secret keys reported by `gpg --with-colons --list-secret-keys`.
pub fn list_gpg_keys(program: &str, homedir: &Path) -> Result<Vec<KeyInfo>> {
    let output = crate::util::run_retry(|| {
        let mut cmd = Command::new(program);
        cmd.arg("--homedir")
            .arg(homedir)
            .args(["--batch", "--with-colons", "--list-secret-keys"]);
        cmd
    })
    .with_context(|| format!("cannot run `{program}`"))?;
    // An empty keyring makes `gpg` exit non-zero with no stdout.
    if !output.status.success() && output.stdout.is_empty() {
        return Ok(Vec::new());
    }
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!("`{program} --list-secret-keys` failed: {}", stderr.trim());
    }
    Ok(parse_gpg_colons(&String::from_utf8_lossy(&output.stdout)))
}

/// Parse `gpg --with-colons --list-secret-keys` output into [`KeyInfo`] entries.
///
/// Each primary secret key is a `sec` record; the following `fpr` and `uid`
/// records enrich it with the fingerprint and user id.
///
/// # Arguments
///
/// * `output` — the raw colon-separated output.
///
/// # Returns
///
/// The parsed secret keys.
pub fn parse_gpg_colons(output: &str) -> Vec<KeyInfo> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let mut keys: Vec<KeyInfo> = Vec::new();
    let mut current: Option<KeyInfo> = None;
    for line in output.lines() {
        let fields: Vec<&str> = line.split(':').collect();
        match fields.first().copied() {
            Some("sec") | Some("sec#") => {
                if let Some(prev) = current.take() {
                    keys.push(prev);
                }
                current = Some(KeyInfo {
                    key_id: fields.get(4).unwrap_or(&"").to_string(),
                    user_id: None,
                    created: non_empty_str(fields.get(5).unwrap_or(&"")),
                    algorithm: fields.get(3).map(|a| gpg_algo_name(a)),
                    size: non_empty_str(fields.get(2).unwrap_or(&"")),
                    fingerprint: None,
                    expired: fields.get(6).is_some_and(|e| {
                        !e.is_empty() && e.parse::<i64>().map(|t| t < now).unwrap_or(false)
                    }),
                });
            }
            Some("fpr") => {
                if let Some(key) = current.as_mut() {
                    key.fingerprint = non_empty_str(fields.get(9).unwrap_or(&""));
                }
            }
            Some("uid") => {
                if let Some(key) = current.as_mut() {
                    key.user_id = non_empty_str(fields.get(9).unwrap_or(&""));
                }
            }
            _ => {}
        }
    }
    if let Some(prev) = current.take() {
        keys.push(prev);
    }
    keys
}

/// Map a `gpg --with-colons` algorithm code to a human-readable name.
///
/// # Arguments
///
/// * `code` — the numeric algorithm code.
///
/// # Returns
///
/// The algorithm name (the raw code when unknown).
fn gpg_algo_name(code: &str) -> String {
    match code {
        "1" | "8" => "RSA".into(),
        "9" => "RSA-E".into(),
        "16" => "ElGamal".into(),
        "17" => "DSA".into(),
        "18" => "ECDH".into(),
        "19" => "ECDSA".into(),
        "22" => "EdDSA".into(),
        other => other.into(),
    }
}

/// Check whether a public key is committed in the repository's timeline.
///
/// Looks for the [`PUBKEY_FILE`] or the format-specific key file
/// (`PQPKEY`/`PGPKEY`) in the timeline working tree.
///
/// # Arguments
///
/// * `paths` — resolved filesystem layout.
/// * `repo` — the name of the repository to inspect.
/// * `format` — the key format.
///
/// # Returns
///
/// `true` when a public key file is present in the timeline.
fn public_key_published(paths: &Paths, repo: &str, format: SigFormat) -> bool {
    let timeline = paths.timeline(repo);
    timeline.join(PUBKEY_FILE).is_file() || timeline.join(format.key_file()).is_file()
}

/// Inspect the tl private keyring for a key of the given format.
///
/// A keyring directory that does not exist (or a tool that cannot report any
/// key) yields `None`.
///
/// # Arguments
///
/// * `config` — configuration holding the tool programs.
/// * `paths` — resolved filesystem layout.
/// * `format` — the key format.
///
/// # Returns
///
/// The first private key found, if any.
fn inspect_private_key(
    config: &Config,
    paths: &Paths,
    format: SigFormat,
) -> Result<Option<KeyInfo>> {
    let keyring = paths.private_keyring(format);
    if !keyring.exists() {
        return Ok(None);
    }
    let keys = match format {
        SigFormat::Pgp => list_gpg_keys(config.gpg_program(), &keyring)?,
        SigFormat::Pqp => list_pqp_keys(config.sign_program(), &keyring)?,
    };
    Ok(keys.into_iter().next())
}

/// A signing key available for a repository.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepoKey {
    /// Key id reported by the tool (fingerprint or short key id).
    pub key_id: String,
    /// The key format (`pqp` or `gpg`).
    pub format: SigFormat,
}

/// List the signing keys available for a repository.
///
/// A key belongs to a repository when its user id is derived from the
/// repository's pull URL — the identity `tl crypto` generates keys for (`pqp`
/// keys carry it verbatim, `gpg` keys as `"<id> <id>@tl"`). Keys imported with
/// a different identity, or a keyring that does not exist, are skipped.
///
/// # Arguments
///
/// * `paths` — resolved filesystem layout.
/// * `config` — configuration holding the repositories and tool programs.
/// * `repo` — the name of the repository.
///
/// # Returns
///
/// The available signing keys, one per entry in the private keyring.
pub fn repo_keys(paths: &Paths, config: &Config, repo: &str) -> Result<Vec<RepoKey>> {
    let repo_cfg = config
        .repo(repo)
        .with_context(|| format!("repository `{repo}` not found in the config"))?;
    let identity = crate::ids::user_id(&repo_cfg.pull_url);
    let mut keys = Vec::new();
    for format in [SigFormat::Pqp, SigFormat::Pgp] {
        let keyring = paths.private_keyring(format);
        if !keyring.exists() {
            continue;
        }
        let listed = match format {
            SigFormat::Pqp => list_pqp_keys(config.sign_program(), &keyring),
            SigFormat::Pgp => list_gpg_keys(config.gpg_program(), &keyring),
        }?;
        keys.extend(
            listed
                .into_iter()
                .filter(|k| {
                    k.user_id
                        .as_deref()
                        .is_some_and(|u| u.starts_with(&identity))
                })
                .map(|k| RepoKey {
                    key_id: k.key_id,
                    format,
                }),
        );
    }
    Ok(keys)
}

/// Write the public key into the timeline and commit it with a `key` subject.
///
/// The key is stored both as [`PUBKEY_FILE`] and as the format-specific file
/// (`PQPKEY`/`PGPKEY`) so the existing message and verification features find
/// it either way.
///
/// # Arguments
///
/// * `git` — the git backend.
/// * `paths` — resolved filesystem layout.
/// * `repo` — the name of the repository.
/// * `format` — the key format.
/// * `key_id` — the key id placed in the commit subject.
/// * `public_key` — the public key bytes to write.
///
/// # Returns
///
/// `Ok(())` when the key was committed.
fn publish_public_key(
    git: &dyn Git,
    paths: &Paths,
    repo: &str,
    format: SigFormat,
    key_id: &str,
    public_key: &[u8],
) -> Result<()> {
    let timeline = paths.timeline(repo);
    for name in [PUBKEY_FILE, format.key_file()] {
        let path = timeline.join(name);
        std::fs::write(&path, public_key)
            .with_context(|| format!("cannot write `{}`", path.display()))?;
        git.add(&timeline, Path::new(name))?;
    }
    let subject = format!("{}{key_id}", crate::git::KEY_PREFIX);
    git.commit(&timeline, &subject)?;
    Ok(())
}

/// The display name of a key format.
///
/// # Arguments
///
/// * `format` — the key format.
///
/// # Returns
///
/// `pqp` or `gpg`.
fn format_name(format: SigFormat) -> &'static str {
    format.name()
}

/// Turn an empty string into `None`.
fn non_empty(s: String) -> Option<String> {
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

/// Turn an empty `&str` into `None`.
fn non_empty_str(s: &str) -> Option<String> {
    non_empty(s.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::git::MockGit;
    use std::path::PathBuf;
    use tempfile::tempdir;

    fn paths_with_timeline(dir: &tempfile::TempDir, repo: &str) -> Paths {
        let paths = Paths::resolve(
            Some(&dir.path().join("data")),
            Some(&dir.path().join("cfg").join("tl.toml")),
        )
        .expect("paths");
        std::fs::create_dir_all(paths.timeline(repo)).expect("mkdir");
        paths
    }

    fn config_for() -> Config {
        let mut config = Config::default();
        config
            .add_repo("main", "https://example.com/me.git", "u")
            .expect("add");
        config
    }

    /// Write an executable fake `pqp` binary.
    ///
    /// * `gen-key` records the call and touches a marker in the keyring.
    /// * `list-keys --format json` prints the single key given by `identity`.
    /// * `export <id> -o <out>` writes `PUBLIC-KEY-CONTENT` to the output file.
    ///
    /// All invocations are appended to `log`.
    fn fake_pqp(dir: &std::path::Path, log: &std::path::Path, identity: &str) -> PathBuf {
        let path = dir.join("fake-pqp");
        let script = format!(
            "#!/bin/sh\n\
             echo \"$@\" >> \"{log}\"\n\
             keyring=\"\"\n\
             prev=\"\"\n\
             for a in \"$@\"; do\n\
               if [ \"$prev\" = \"--keyring-path\" ]; then keyring=\"$a\"; fi\n\
               prev=\"$a\"\n\
             done\n\
             mkdir -p \"$keyring\"\n\
             case \" $* \" in\n\
               *\" gen-key \"*) printf 'generated' > \"$keyring/KEYID123\" ;;\n\
             esac\n\
             case \" $* \" in\n\
               *\" list-keys \"*)\n\
                 printf '%s' '[{{\"key_id\":\"KEYID123\",\"user_id\":\"{identity}\",\"created_at\":\"2026-08-05T10:00:00+00:00\",\"has_public\":true,\"has_secret\":true,\"type\":\"pub+sec\",\"kem_algorithm\":\"ML-KEM-768\",\"sign_algorithm\":\"ML-DSA-65\",\"compress_algorithm\":\"zstd\",\"expiration_date\":\"2031-08-05\",\"expired\":false,\"fingerprint\":\"f1f2f3f4f5f6f7f8\"}}]'\n\
               ;;\n\
             esac\n\
             case \" $* \" in\n\
               *\" export \"*)\n\
                 out=\"\"\n\
                 prev2=\"\"\n\
                 for a in \"$@\"; do\n\
                   if [ \"$prev2\" = \"-o\" ]; then out=\"$a\"; fi\n\
                   prev2=\"$a\"\n\
                 done\n\
                 printf '%s' 'PUBLIC-KEY-CONTENT' > \"$out\"\n\
               ;;\n\
             esac\n\
             exit 0\n",
            log = log.display(),
            identity = identity
        );
        std::fs::write(&path, script).expect("write fake pqp");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))
                .expect("chmod fake pqp");
        }
        path
    }

    /// Write an executable fake `gpg` binary.
    ///
    /// * `--quick-gen-key` records the call and touches a marker in the homedir.
    /// * `--list-secret-keys` prints a colon-format `sec`/`fpr`/`uid` trio for
    ///   a key with the given `keyid` and `identity`.
    /// * `--export` prints ASCII armor to stdout.
    ///
    /// All invocations are appended to `log`.
    fn fake_gpg(
        dir: &std::path::Path,
        log: &std::path::Path,
        identity: &str,
        keyid: &str,
    ) -> PathBuf {
        let path = dir.join("fake-gpg");
        let script = format!(
            "#!/bin/sh\n\
             echo \"$@\" >> \"{log}\"\n\
             homedir=\"\"\n\
             prev=\"\"\n\
             for a in \"$@\"; do\n\
               if [ \"$prev\" = \"--homedir\" ]; then homedir=\"$a\"; fi\n\
               prev=\"$a\"\n\
             done\n\
             mkdir -p \"$homedir\"\n\
             case \" $* \" in\n\
               *\" --quick-gen-key \"*) printf 'generated' > \"$homedir/secring\" ;;\n\
             esac\n\
             case \" $* \" in\n\
               *\" --list-secret-keys \"*)\n\
                 printf 'sec:u:2537:1:{keyid}:2026-08-05::scESC::::\\n'\n\
                 printf 'fpr:::::::::F0F1F2F3F4F5F6F7F8F9F0F1F2F3F4F5F6F7F8F9F0:\\n'\n\
                 printf 'uid:u::::2026-08-05::::{identity} <{identity}@tl>:\\n'\n\
               ;;\n\
             esac\n\
             case \" $* \" in\n\
               *\" --export \"*)\n\
                 printf -- '-----BEGIN PGP PUBLIC KEY BLOCK-----\\n\\nabc123\\n-----END PGP PUBLIC KEY BLOCK-----\\n'\n\
               ;;\n\
             esac\n\
             exit 0\n",
            log = log.display(),
            keyid = keyid,
            identity = identity
        );
        std::fs::write(&path, script).expect("write fake gpg");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))
                .expect("chmod fake gpg");
        }
        path
    }

    #[test]
    fn pqp_generate_publishes_pubkey_and_commits() {
        let dir = tempdir().expect("tempdir");
        let paths = paths_with_timeline(&dir, "main");
        let mut config = config_for();
        let identity = crate::ids::user_id("https://example.com/me.git");
        let tool = fake_pqp(dir.path(), &dir.path().join("calls.log"), &identity);
        config.sign.program = Some(tool.to_string_lossy().into_owned());

        let git = MockGit::new();
        generate(&git, &paths, &config, "main", SigFormat::Pqp).expect("generate");

        let timeline = paths.timeline("main");
        assert_eq!(
            std::fs::read(timeline.join("PUBKEY")).expect("read PUBKEY"),
            b"PUBLIC-KEY-CONTENT"
        );
        assert_eq!(
            std::fs::read(timeline.join("PQPKEY")).expect("read PQPKEY"),
            b"PUBLIC-KEY-CONTENT"
        );
        let calls = git.calls();
        assert!(
            calls.contains(&format!("add:{}:PUBKEY", timeline.display())),
            "calls:\n{calls:?}"
        );
        assert!(
            calls.contains(&format!("add:{}:PQPKEY", timeline.display())),
            "calls:\n{calls:?}"
        );
        assert!(
            calls.contains(&format!("commit:{}:key KEYID123", timeline.display())),
            "calls:\n{calls:?}"
        );
        // The private key was generated in the tl private keyring.
        assert!(paths
            .private_keyring(SigFormat::Pqp)
            .join("KEYID123")
            .exists());
    }

    #[test]
    fn gpg_generate_publishes_pubkey_and_commits() {
        let dir = tempdir().expect("tempdir");
        let paths = paths_with_timeline(&dir, "main");
        let mut config = config_for();
        let identity = crate::ids::user_id("https://example.com/me.git");
        let tool = fake_gpg(
            dir.path(),
            &dir.path().join("calls.log"),
            &identity,
            "ABC123",
        );
        config.sign.gpg_program = Some(tool.to_string_lossy().into_owned());

        let git = MockGit::new();
        generate(&git, &paths, &config, "main", SigFormat::Pgp).expect("generate");

        let timeline = paths.timeline("main");
        let pubkey = std::fs::read(timeline.join("PUBKEY")).expect("read PUBKEY");
        assert!(String::from_utf8_lossy(&pubkey).contains("BEGIN PGP PUBLIC KEY"));
        assert!(timeline.join("PGPKEY").is_file());
        let calls = git.calls();
        assert!(
            calls
                .iter()
                .any(|c| c.starts_with(&format!("add:{}:", timeline.display()))),
            "calls:\n{calls:?}"
        );
        assert!(
            calls.contains(&format!("commit:{}:key ABC123", timeline.display())),
            "calls:\n{calls:?}"
        );
        assert!(paths
            .private_keyring(SigFormat::Pgp)
            .join("secring")
            .exists());
    }

    #[test]
    fn generate_requires_timeline() {
        let dir = tempdir().expect("tempdir");
        let paths = Paths::resolve(
            Some(&dir.path().join("data")),
            Some(&dir.path().join("cfg").join("tl.toml")),
        )
        .expect("paths");
        let config = config_for();
        let git = MockGit::new();
        let err = generate(&git, &paths, &config, "main", SigFormat::Pqp).unwrap_err();
        assert!(err.to_string().contains("run `tl create`"), "err:\n{err}");
    }

    #[test]
    fn pqp_status_reports_private_key_details() {
        let dir = tempdir().expect("tempdir");
        let paths = paths_with_timeline(&dir, "main");
        let mut config = config_for();
        let identity = crate::ids::user_id("https://example.com/me.git");
        let tool = fake_pqp(dir.path(), &dir.path().join("calls.log"), &identity);
        config.sign.program = Some(tool.to_string_lossy().into_owned());
        std::fs::create_dir_all(paths.private_keyring(SigFormat::Pqp)).expect("mkdir keyring");

        let status = inspect(&paths, &config, "main", SigFormat::Pqp).expect("inspect");
        let private = status.private.as_ref().expect("private key");
        assert_eq!(private.key_id, "KEYID123");
        assert_eq!(private.user_id.as_deref(), Some(identity.as_str()));
        assert_eq!(private.algorithm.as_deref(), Some("ML-KEM-768 + ML-DSA-65"));
        assert_eq!(private.fingerprint.as_deref(), Some("f1f2f3f4f5f6f7f8"));

        let rendered = render_status(&status);
        assert!(rendered.contains("private key:  present"), "{rendered}");
        assert!(
            rendered.contains("algorithm:  ML-KEM-768 + ML-DSA-65"),
            "{rendered}"
        );
        assert!(
            rendered.contains("public key:   not published"),
            "{rendered}"
        );
    }

    #[test]
    fn gpg_status_reports_private_key_details() {
        let dir = tempdir().expect("tempdir");
        let paths = paths_with_timeline(&dir, "main");
        let mut config = config_for();
        let identity = crate::ids::user_id("https://example.com/me.git");
        let tool = fake_gpg(
            dir.path(),
            &dir.path().join("calls.log"),
            &identity,
            "ABC123",
        );
        config.sign.gpg_program = Some(tool.to_string_lossy().into_owned());
        std::fs::create_dir_all(paths.private_keyring(SigFormat::Pgp)).expect("mkdir keyring");

        let status = inspect(&paths, &config, "main", SigFormat::Pgp).expect("inspect");
        let private = status.private.as_ref().expect("private key");
        assert_eq!(private.key_id, "ABC123");
        assert_eq!(private.algorithm.as_deref(), Some("RSA"));
        assert_eq!(private.size.as_deref(), Some("2537"));
        assert_eq!(
            private.fingerprint.as_deref(),
            Some("F0F1F2F3F4F5F6F7F8F9F0F1F2F3F4F5F6F7F8F9F0")
        );

        let rendered = render_status(&status);
        assert!(rendered.contains("private key:  present"), "{rendered}");
        assert!(rendered.contains("algorithm:  RSA"), "{rendered}");
        assert!(rendered.contains("size:       2537 bits"), "{rendered}");
    }

    #[test]
    fn status_reports_absent_private_key() {
        let dir = tempdir().expect("tempdir");
        let paths = paths_with_timeline(&dir, "main");
        let config = config_for();
        // No keyring directory was ever created.
        let status = inspect(&paths, &config, "main", SigFormat::Pqp).expect("inspect");
        assert!(status.private.is_none());
        let rendered = render_status(&status);
        assert!(rendered.contains("private key:  absent"), "{rendered}");
    }

    #[test]
    fn status_detects_published_public_key() {
        let dir = tempdir().expect("tempdir");
        let paths = paths_with_timeline(&dir, "main");

        assert!(!public_key_published(&paths, "main", SigFormat::Pqp));
        std::fs::write(paths.timeline("main").join(PUBKEY_FILE), b"key").expect("write");
        assert!(public_key_published(&paths, "main", SigFormat::Pqp));
        // The format-specific file alone also counts as published.
        std::fs::remove_file(paths.timeline("main").join(PUBKEY_FILE)).expect("remove");
        std::fs::write(paths.timeline("main").join("PGPKEY"), b"key").expect("write");
        assert!(public_key_published(&paths, "main", SigFormat::Pgp));
    }

    #[test]
    fn parse_gpg_colons_extracts_key_fields() {
        let output = "sec:u:2048:1:DEADBEEF:1700000000:1800000000:scESC::::\n\
                      fpr:::::::::DEADBEEF0123456789:\n\
                      uid:u::::1700000000::::Alice <alice@tl>:\n";
        let keys = parse_gpg_colons(output);
        assert_eq!(keys.len(), 1);
        let key = &keys[0];
        assert_eq!(key.key_id, "DEADBEEF");
        assert_eq!(key.algorithm.as_deref(), Some("RSA"));
        assert_eq!(key.size.as_deref(), Some("2048"));
        assert_eq!(key.user_id.as_deref(), Some("Alice <alice@tl>"));
        assert_eq!(key.fingerprint.as_deref(), Some("DEADBEEF0123456789"));
    }

    #[test]
    fn parse_gpg_colons_ignores_public_only_keys() {
        let output = "pub:u:2048:1:DEADBEEF:1700000000::scESC::::\n";
        assert!(parse_gpg_colons(output).is_empty());
    }

    #[test]
    fn parse_pqp_json_filters_public_only_keys() {
        let output = r#"[
            {"key_id":"a","user_id":"u1","has_secret":true,"kem_algorithm":"ML-KEM-512","sign_algorithm":"ML-DSA-44","fingerprint":"f1"},
            {"key_id":"b","user_id":"u2","has_secret":false,"kem_algorithm":"ML-KEM-768","sign_algorithm":"ML-DSA-65","fingerprint":"f2"}
        ]"#;
        let keys = parse_pqp_json(output).expect("parse");
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].key_id, "a");
        assert_eq!(keys[0].algorithm.as_deref(), Some("ML-KEM-512 + ML-DSA-44"));
    }

    #[test]
    fn run_dispatches_generate_and_status() {
        let dir = tempdir().expect("tempdir");
        let paths = paths_with_timeline(&dir, "main");
        let mut config = config_for();
        let identity = crate::ids::user_id("https://example.com/me.git");
        let tool = fake_pqp(dir.path(), &dir.path().join("calls.log"), &identity);
        config.sign.program = Some(tool.to_string_lossy().into_owned());

        let git = MockGit::new();
        // Status: no keyring exists yet → reports absent, no git calls.
        run(&git, &paths, &config, "main", SigFormat::Pqp, false).expect("status");
        assert!(git.calls().is_empty(), "calls:\n{:?}", git.calls());

        // Generate: commits the key.
        run(&git, &paths, &config, "main", SigFormat::Pqp, true).expect("generate");
        let calls = git.calls();
        assert!(
            calls.iter().any(|c| c.starts_with("commit:")),
            "calls:\n{calls:?}"
        );
    }

    #[test]
    fn parse_pqp_json_accepts_empty_keyring() {
        assert!(parse_pqp_json("").expect("parse").is_empty());
        assert!(parse_pqp_json("No keys in keyring.")
            .expect("parse")
            .is_empty());
    }

    #[test]
    fn repo_keys_lists_pqp_keys_for_the_repo() {
        let dir = tempdir().expect("tempdir");
        let paths = paths_with_timeline(&dir, "main");
        let mut config = config_for();
        let identity = crate::ids::user_id("https://example.com/me.git");
        let tool = fake_pqp(dir.path(), &dir.path().join("calls.log"), &identity);
        config.sign.program = Some(tool.to_string_lossy().into_owned());
        // Create the private keyring so the fake `list-keys` runs.
        std::fs::create_dir_all(paths.private_keyring(SigFormat::Pqp)).expect("mkdir keyring");

        let keys = repo_keys(&paths, &config, "main").expect("repo_keys");
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].key_id, "KEYID123");
        assert_eq!(keys[0].format, SigFormat::Pqp);
    }

    #[test]
    fn repo_keys_lists_gpg_keys_for_the_repo() {
        let dir = tempdir().expect("tempdir");
        let paths = paths_with_timeline(&dir, "main");
        let mut config = config_for();
        let identity = crate::ids::user_id("https://example.com/me.git");
        let tool = fake_gpg(
            dir.path(),
            &dir.path().join("calls.log"),
            &identity,
            "ABC123",
        );
        config.sign.gpg_program = Some(tool.to_string_lossy().into_owned());
        std::fs::create_dir_all(paths.private_keyring(SigFormat::Pgp)).expect("mkdir keyring");

        let keys = repo_keys(&paths, &config, "main").expect("repo_keys");
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].key_id, "ABC123");
        assert_eq!(keys[0].format, SigFormat::Pgp);
    }

    #[test]
    fn repo_keys_ignores_keys_with_other_identities() {
        let dir = tempdir().expect("tempdir");
        let paths = paths_with_timeline(&dir, "main");
        let mut config = config_for();
        // The fake keyring holds a key for a *different* identity, so it does
        // not belong to the `main` repository.
        let other = crate::ids::user_id("https://example.com/other.git");
        let tool = fake_pqp(dir.path(), &dir.path().join("calls.log"), &other);
        config.sign.program = Some(tool.to_string_lossy().into_owned());
        std::fs::create_dir_all(paths.private_keyring(SigFormat::Pqp)).expect("mkdir keyring");

        assert!(repo_keys(&paths, &config, "main")
            .expect("repo_keys")
            .is_empty());
    }

    #[test]
    fn repo_keys_empty_without_keyring() {
        let dir = tempdir().expect("tempdir");
        let paths = paths_with_timeline(&dir, "main");
        let config = config_for();
        assert!(repo_keys(&paths, &config, "main")
            .expect("repo_keys")
            .is_empty());
    }

    #[test]
    fn repo_keys_detects_both_formats() {
        let dir = tempdir().expect("tempdir");
        let paths = paths_with_timeline(&dir, "main");
        let mut config = config_for();
        let identity = crate::ids::user_id("https://example.com/me.git");
        let pqp = fake_pqp(dir.path(), &dir.path().join("pqp.log"), &identity);
        let gpg = fake_gpg(dir.path(), &dir.path().join("gpg.log"), &identity, "ABC123");
        config.sign.program = Some(pqp.to_string_lossy().into_owned());
        config.sign.gpg_program = Some(gpg.to_string_lossy().into_owned());
        std::fs::create_dir_all(paths.private_keyring(SigFormat::Pqp)).expect("mkdir pqp");
        std::fs::create_dir_all(paths.private_keyring(SigFormat::Pgp)).expect("mkdir gpg");

        let keys = repo_keys(&paths, &config, "main").expect("repo_keys");
        assert_eq!(keys.len(), 2);
        assert!(
            keys.iter().any(|k| k.format == SigFormat::Pqp),
            "keys:\n{keys:?}"
        );
        assert!(
            keys.iter().any(|k| k.format == SigFormat::Pgp),
            "keys:\n{keys:?}"
        );
    }
}
