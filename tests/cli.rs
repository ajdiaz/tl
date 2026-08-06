//! End-to-end integration tests for the `tl` binary.
//!
//! These tests run the real `tl` binary against real git repositories created
//! in temporary directories. No network is ever touched: "remote" timelines are
//! simulated with local bare repositories, and submodules are added using local
//! paths.

use std::path::{Path, PathBuf};
use std::process::Command;

use tempfile::TempDir;

const BIN: &str = env!("CARGO_BIN_EXE_tl");

/// Run a `tl` command with overridden data/config directories.
fn tl(data: &Path, config: &Path, args: &[&str]) -> std::process::Output {
    Command::new(BIN)
        .arg("--data")
        .arg(data)
        .arg("--config")
        .arg(config)
        .args(args)
        .output()
        .expect("failed to spawn tl")
}

/// Assert that a command succeeded, returning its combined output.
fn ok(data: &Path, config: &Path, args: &[&str]) -> String {
    let out = tl(data, config, args);
    assert!(
        out.status.success(),
        "command {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    let mut s = String::from_utf8_lossy(&out.stdout).into_owned();
    s.push_str(&String::from_utf8_lossy(&out.stderr));
    s
}

/// The timeline directory of the default repository inside `data`.
fn default_timeline(data: &Path) -> PathBuf {
    data.join("repos").join("default").join("timeline")
}

/// Run a git command in a directory.
fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .expect("failed to spawn git");
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// Create a local repository with one commit, simulating a remote user
/// timeline. Returns its path.
fn make_remote_remote(dir: &Path, name: &str, post: &str) -> PathBuf {
    let remote = dir.join(name);
    std::fs::create_dir_all(&remote).expect("mkdir");
    git(&remote, &["init", "--quiet", "-b", "main"]);
    git(&remote, &["config", "user.email", "test@example.com"]);
    git(&remote, &["config", "user.name", name]);
    git(&remote, &["commit", "--allow-empty", "-m", post]);
    remote
}

/// Write a fake `pqp` binary that supports the signing pipeline: `list-keys`
/// reports the given keys for `identity`, `sign` copies its input to the `-o`
/// output, and `verify` always succeeds.
fn fake_pqp_signing(dir: &Path, identity: &str, key_ids: &[&str]) -> PathBuf {
    let keys = key_ids
        .iter()
        .map(|k| {
            format!(
                "{{\"key_id\":\"{k}\",\"user_id\":\"{identity}\",\"created_at\":\"2026-08-05T10:00:00+00:00\",\"has_public\":true,\"has_secret\":true,\"type\":\"pub+sec\",\"kem_algorithm\":\"ML-KEM-768\",\"sign_algorithm\":\"ML-DSA-65\",\"compress_algorithm\":\"zstd\",\"expiration_date\":\"2031-08-05\",\"expired\":false,\"fingerprint\":\"fp{k}\"}}"
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    let json = format!("[{keys}]");
    let bin = dir.join("pqp");
    let script = format!(
        "#!/bin/sh\n\
         case \" $* \" in\n\
           *\" list-keys \"*) printf '%s' '{json}'; exit 0 ;;\n\
         esac\n\
         case \" $* \" in\n\
           *\" sign \"*)\n\
             prev=\"\"\n\
             out=\"\"\n\
             input=\"\"\n\
             for a in \"$@\"; do\n\
               if [ \"$prev\" = \"-o\" ]; then out=\"$a\"; fi\n\
               case \"$a\" in\n\
                 -u|-o|--no-passphrase|--allow-expired|sign) ;;\n\
                 -*) ;;\n\
                 *) input=\"$a\" ;;\n\
               esac\n\
               prev=\"$a\"\n\
             done\n\
             cp \"$input\" \"$out\"\n\
             exit 0 ;;\n\
         esac\n\
         case \" $* \" in\n\
           *\" verify \"*) exit 0 ;;\n\
         esac\n\
         exit 0\n",
        json = json
    );
    std::fs::write(&bin, script).expect("write fake pqp");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    }
    bin
}

/// Write a fake `gpg` binary that supports signing: `--list-secret-keys`
/// reports a key for `identity`, `--detach-sign` writes armored PGP to the
/// `--output` file, `--export` prints armor and `--verify` always succeeds.
fn fake_gpg_signing(dir: &Path, identity: &str) -> PathBuf {
    let bin = dir.join("gpg");
    let script = format!(
        "#!/bin/sh\n\
         case \" $* \" in\n\
           *\" --list-secret-keys \"*)\n\
             printf 'sec:u:2537:1:GPGKEY1:2026-08-05::scESC::::\\n'\n\
             printf 'fpr:::::::::FPGPGKEY1:\\n'\n\
             printf 'uid:u::::2026-08-05::::{identity} <{identity}@tl>:\\n'\n\
             exit 0 ;;\n\
         esac\n\
         case \" $* \" in\n\
           *\" --detach-sign \"*)\n\
             out=\"\"\n\
             prev=\"\"\n\
             for a in \"$@\"; do\n\
               if [ \"$prev\" = \"--output\" ]; then out=\"$a\"; fi\n\
               prev=\"$a\"\n\
             done\n\
             printf '%s' '-----BEGIN PGP SIGNATURE-----\\n\\nabc\\n-----END PGP SIGNATURE-----' > \"$out\"\n\
             exit 0 ;;\n\
         esac\n\
         case \" $* \" in\n\
           *\" --verify \"*) exit 0 ;;\n\
           *\" --export \"*) exit 0 ;;\n\
         esac\n\
         exit 0\n",
        identity = identity
    );
    std::fs::write(&bin, script).expect("write fake gpg");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    }
    bin
}

/// Write a fake `pqp` binary for the message encryption pipeline: `list-keys`
/// reports a recipient key, and `encrypt` writes `CIPHERED` to the `--output`
/// file.
fn fake_pqp_message(dir: &Path) -> PathBuf {
    let bin = dir.join("pqp");
    std::fs::write(
        &bin,
        "#!/bin/sh\n\
         out=\"\"\n\
         prev=\"\"\n\
         for a in \"$@\"; do\n\
           if [ \"$prev\" = \"--output\" ]; then out=\"$a\"; fi\n\
           prev=\"$a\"\n\
         done\n\
         case \" $* \" in\n\
           *\" list-keys \"*)\n\
             printf '%s' '[{\"key_id\":\"RECIPIENT123\",\"user_id\":\"u\",\"created_at\":\"2026-08-05T10:00:00+00:00\",\"has_public\":true,\"has_secret\":false,\"type\":\"pub\",\"kem_algorithm\":\"ML-KEM-768\",\"sign_algorithm\":\"ML-DSA-65\",\"compress_algorithm\":\"zstd\",\"expiration_date\":\"2031-08-05\",\"expired\":false,\"fingerprint\":\"fp\"}]'\n\
             exit 0 ;;\n\
         esac\n\
         case \" $* \" in\n\
           *\" encrypt \"*)\n\
             printf '%s' 'CIPHERED' > \"$out\"\n\
             exit 0 ;;\n\
         esac\n\
         exit 0\n",
    )
    .expect("write fake pqp");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    }
    bin
}

#[test]
fn full_lifecycle_create_follow_list() {
    let dir = TempDir::new().expect("tempdir");
    let data = dir.path().join("data");
    let config = dir.path().join("config").join("tl.toml");

    // Create the local timeline.
    let out = ok(
        &data,
        &config,
        &[
            "create",
            "--pull-url",
            "https://example.com/alice/timeline.git",
            "--push-url",
            "git@example.com:alice/timeline.git",
        ],
    );
    assert!(
        out.contains("timeline `default` created"),
        "create was:\n{out}"
    );

    // create configures a repository-local identity, so commits work without a
    // global git config. Post to the local timeline by committing directly.
    let timeline = default_timeline(&data);
    git(&timeline, &["commit", "--allow-empty", "-m", "hello world"]);

    // Create a remote timeline and follow it.
    let remote = make_remote_remote(dir.path(), "bob", "bob's first post");
    ok(
        &data,
        &config,
        &["follow", &remote.to_string_lossy(), "--alias", "bob"],
    );

    // List should show both alice's and bob's posts.
    let list = ok(&data, &config, &["list"]);
    assert!(list.contains("hello world"), "list was:\n{list}");
    assert!(list.contains("bob's first post"), "list was:\n{list}");
    assert!(list.contains("bob"), "list was:\n{list}");

    // Each message carries a type, shown by default as a Unicode character:
    // follows are ✚, posts are 💬. A follow shows the followed user's alias
    // and URL, not the literal word.
    assert!(list.contains("✚  bob ("), "list was:\n{list}");
    assert!(list.contains("💬  hello world"), "list was:\n{list}");

    // Each post is prefixed with a sequential id usable to reference it later.
    assert!(list.contains("1. "), "list was:\n{list}");
    assert!(list.contains("2. "), "list was:\n{list}");

    // --no-follow hides bob's posts AND the local "follow ..." commit.
    let mine = ok(&data, &config, &["list", "--no-follow"]);
    assert!(mine.contains("hello world"));
    assert!(!mine.contains("bob's first post"), "mine was:\n{mine}");
    assert!(
        !mine.contains("✚"),
        "no-follow should hide follow commits:\n{mine}"
    );
}

#[test]
fn list_requires_create() {
    let dir = TempDir::new().expect("tempdir");
    let data = dir.path().join("data");
    let config = dir.path().join("config").join("tl.toml");
    let out = tl(&data, &config, &["list"]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("tl create"));
}

#[test]
fn follow_requires_create() {
    let dir = TempDir::new().expect("tempdir");
    let data = dir.path().join("data");
    let config = dir.path().join("config").join("tl.toml");
    let out = tl(&data, &config, &["follow", "https://example.com/bob.git"]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("tl create"));
}

#[test]
fn create_twice_same_name_fails() {
    let dir = TempDir::new().expect("tempdir");
    let data = dir.path().join("data");
    let config = dir.path().join("config").join("tl.toml");
    ok(
        &data,
        &config,
        &[
            "create",
            "--repo",
            "work",
            "--pull-url",
            "p",
            "--push-url",
            "q",
        ],
    );
    let out = tl(
        &data,
        &config,
        &[
            "create",
            "--repo",
            "work",
            "--pull-url",
            "p",
            "--push-url",
            "q",
        ],
    );
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("already exists"));
}

#[test]
fn sync_updates_timeline_and_submodules() {
    let dir = TempDir::new().expect("tempdir");
    let data = dir.path().join("data");
    let config = dir.path().join("config").join("tl.toml");

    // Alice's remote timeline, mirroring the local one.
    let alice_remote = make_remote_remote(dir.path(), "alice-remote", "alice remote post");

    // Create the local timeline pulling from alice's remote.
    ok(
        &data,
        &config,
        &[
            "create",
            "--pull-url",
            &alice_remote.to_string_lossy(),
            "--push-url",
            "git@example.com:alice/timeline.git",
        ],
    );

    // Post locally by committing directly (identity comes from create).
    let timeline = default_timeline(&data);
    git(&timeline, &["commit", "--allow-empty", "-m", "local post"]);

    // Follow bob's remote.
    let bob_remote = make_remote_remote(dir.path(), "bob-remote", "bob's first post");
    ok(
        &data,
        &config,
        &["follow", &bob_remote.to_string_lossy(), "--alias", "bob"],
    );

    // New posts land on both remotes while we are offline.
    git(
        &alice_remote,
        &["commit", "--allow-empty", "-m", "alice's new remote post"],
    );
    git(
        &bob_remote,
        &["commit", "--allow-empty", "-m", "bob's second post"],
    );

    // Sync pulls the new posts down.
    let out = ok(&data, &config, &["sync"]);
    assert!(out.contains("timeline is up to date"), "sync was:\n{out}");

    // List shows the pulled local post and the updated submodule posts.
    let list = ok(&data, &config, &["list"]);
    assert!(list.contains("local post"), "list was:\n{list}");
    assert!(
        list.contains("alice's new remote post"),
        "list was:\n{list}"
    );
    assert!(list.contains("bob's second post"), "list was:\n{list}");
}

#[test]
fn post_commits_message_and_attachments() {
    let dir = TempDir::new().expect("tempdir");
    let data = dir.path().join("data");
    let config = dir.path().join("config").join("tl.toml");

    // Create the local timeline.
    ok(
        &data,
        &config,
        &["create", "--pull-url", "p", "--push-url", "q"],
    );
    let timeline = default_timeline(&data);
    // The repository-local identity is derived from the user id.
    let user_id = tl::ids::user_id("p");
    assert_eq!(git(&timeline, &["config", "user.name"]).trim(), user_id);
    assert_eq!(
        git(&timeline, &["config", "user.email"]).trim(),
        format!("{user_id}@tl")
    );

    // A post without attachments is an (empty) commit.
    let out = ok(&data, &config, &["post", "hello world"]);
    assert!(out.contains("posted"), "post was:\n{out}");

    // A post with attachments copies the files into the repo and commits them
    // together with the message.
    let attach = dir.path().join("photo.jpg");
    std::fs::write(&attach, b"jpg-bytes").expect("write");
    let out = ok(
        &data,
        &config,
        &[
            "post",
            "check this out",
            "--attach",
            &attach.to_string_lossy(),
        ],
    );
    assert!(out.contains("posted"), "post was:\n{out}");

    // The message is visible in the timeline.
    let list = ok(&data, &config, &["list"]);
    assert!(list.contains("hello world"), "list was:\n{list}");
    assert!(list.contains("check this out"), "list was:\n{list}");

    // The attachment is tracked in the same commit as the message.
    let files = git(&timeline, &["ls-tree", "-r", "--name-only", "HEAD"]);
    assert!(files.contains("ATTACH/"), "files were:\n{files}");
    let attach_path = files
        .lines()
        .find(|l| l.starts_with("ATTACH/"))
        .expect("ATTACH path in HEAD")
        .to_string();
    let content = git(&timeline, &["show", &format!("HEAD:{attach_path}")]);
    assert_eq!(content, "jpg-bytes");
}

#[test]
fn list_date_format_cli_overrides_config() {
    let dir = TempDir::new().expect("tempdir");
    let data = dir.path().join("data");
    let config = dir.path().join("config").join("tl.toml");

    // Configure a date_format in the config file.
    let cfg_dir = config.parent().unwrap();
    std::fs::create_dir_all(cfg_dir).expect("mkdir");
    std::fs::write(&config, "[list]\ndate_format = \"%Y/%m/%d\"\n").expect("write");

    ok(
        &data,
        &config,
        &["create", "--pull-url", "p", "--push-url", "q"],
    );
    let timeline = default_timeline(&data);
    git(&timeline, &["commit", "--allow-empty", "-m", "dated post"]);

    // Without --date-format, the config value is used.
    let cfg_list = ok(&data, &config, &["list"]);
    assert!(
        cfg_list.contains(&format_date_like("/")),
        "config format not applied:\n{cfg_list}"
    );

    // --date-format always wins over the config value.
    let cli_list = ok(&data, &config, &["list", "--date-format", "%Y-%m-%d"]);
    assert!(
        cli_list.contains(&format_date_like("-")),
        "cli format not applied:\n{cli_list}"
    );
}

/// Return the current date formatted with the given separator, used to match
/// `tl list` output which always renders the current date.
fn format_date_like(sep: &str) -> String {
    let now = time_ymd();
    if sep == "/" {
        format!("{}/{}/{}", now[0], now[1], now[2])
    } else {
        format!("{}-{}-{}", now[0], now[1], now[2])
    }
}

fn time_ymd() -> [String; 3] {
    let out = std::process::Command::new("date")
        .args(["+%Y %m %d"])
        .output()
        .expect("date");
    let s = String::from_utf8_lossy(&out.stdout);
    let mut it = s.split_whitespace();
    [
        it.next().unwrap().to_string(),
        it.next().unwrap().to_string(),
        it.next().unwrap().to_string(),
    ]
}

#[test]
fn post_requires_create() {
    let dir = TempDir::new().expect("tempdir");
    let data = dir.path().join("data");
    let config = dir.path().join("config").join("tl.toml");
    let out = tl(&data, &config, &["post", "hi"]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("tl create"));
}

#[test]
fn sync_requires_create() {
    let dir = TempDir::new().expect("tempdir");
    let data = dir.path().join("data");
    let config = dir.path().join("config").join("tl.toml");
    let out = tl(&data, &config, &["sync"]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("tl create"));
}

#[test]
fn info_shows_timeline_details() {
    let dir = TempDir::new().expect("tempdir");
    let data = dir.path().join("data");
    let config = dir.path().join("config").join("tl.toml");

    let pull_url = "https://example.com/alice/timeline.git";
    ok(
        &data,
        &config,
        &[
            "create",
            "--pull-url",
            pull_url,
            "--push-url",
            "git@example.com:alice.git",
        ],
    );

    // Post two messages.
    let timeline = default_timeline(&data);
    git(&timeline, &["commit", "--allow-empty", "-m", "one"]);
    git(&timeline, &["commit", "--allow-empty", "-m", "two"]);

    // Follow one user.
    let bob = make_remote_remote(dir.path(), "bob", "bob's first post");
    ok(
        &data,
        &config,
        &["follow", &bob.to_string_lossy(), "--alias", "bob"],
    );

    let out = ok(&data, &config, &["info"]);
    assert!(out.contains("repo:"), "info was:\n{out}");
    assert!(out.contains("path:"), "info was:\n{out}");
    assert!(
        out.contains(&timeline.to_string_lossy().to_string()),
        "info was:\n{out}"
    );
    assert!(out.contains(pull_url), "info was:\n{out}");
    assert!(
        out.contains("git@example.com:alice.git"),
        "info was:\n{out}"
    );
    assert!(out.contains("id:"), "info was:\n{out}");
    // Two posts plus the follow commit.
    assert!(out.contains("messages:   3"), "info was:\n{out}");
    assert!(out.contains("follows:    1"), "info was:\n{out}");
}

#[test]
fn info_requires_create() {
    let dir = TempDir::new().expect("tempdir");
    let data = dir.path().join("data");
    let config = dir.path().join("config").join("tl.toml");
    let out = tl(&data, &config, &["info"]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("tl create"));
}

#[test]
fn multiple_repos_and_repo_flag() {
    let dir = TempDir::new().expect("tempdir");
    let data = dir.path().join("data");
    let config = dir.path().join("config").join("tl.toml");

    // Create two named repositories.
    ok(
        &data,
        &config,
        &[
            "create",
            "--repo",
            "main",
            "--pull-url",
            "https://main.git",
            "--push-url",
            "u",
        ],
    );
    ok(
        &data,
        &config,
        &[
            "create",
            "--repo",
            "work",
            "--pull-url",
            "https://work.git",
            "--push-url",
            "u",
        ],
    );

    // Post to the default repo (the first created, "main").
    let main_timeline = data.join("repos").join("main").join("timeline");
    git(
        &main_timeline,
        &["commit", "--allow-empty", "-m", "main post"],
    );
    let list = ok(&data, &config, &["list"]);
    assert!(list.contains("main post"), "list was:\n{list}");

    // Post to the "work" repo via --repo and confirm isolation.
    let work_timeline = data.join("repos").join("work").join("timeline");
    git(
        &work_timeline,
        &["commit", "--allow-empty", "-m", "work post"],
    );
    let work_list = ok(&data, &config, &["list", "--repo", "work"]);
    assert!(
        work_list.contains("work post"),
        "work list was:\n{work_list}"
    );
    assert!(
        !work_list.contains("main post"),
        "work list leaked:\n{work_list}"
    );

    // info on the work repo reports its own pull URL.
    let info = ok(&data, &config, &["info", "--repo", "work"]);
    assert!(info.contains("https://work.git"), "info was:\n{info}");
}

#[test]
fn create_requires_urls() {
    let dir = TempDir::new().expect("tempdir");
    let data = dir.path().join("data");
    let config = dir.path().join("config").join("tl.toml");
    let out = tl(&data, &config, &["create"]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("--pull-url is required"));
}

#[test]
fn unknown_repo_flag_fails() {
    let dir = TempDir::new().expect("tempdir");
    let data = dir.path().join("data");
    let config = dir.path().join("config").join("tl.toml");
    ok(
        &data,
        &config,
        &[
            "create",
            "--repo",
            "main",
            "--pull-url",
            "p",
            "--push-url",
            "q",
        ],
    );
    let out = tl(&data, &config, &["list", "--repo", "nope"]);
    assert!(!out.status.success());
}

#[test]
fn follow_empty_repo_fails_and_leaves_timeline_clean() {
    let dir = TempDir::new().expect("tempdir");
    let data = dir.path().join("data");
    let config = dir.path().join("config").join("tl.toml");

    ok(
        &data,
        &config,
        &["create", "--pull-url", "p", "--push-url", "q"],
    );
    let timeline = default_timeline(&data);

    // An empty remote (no commits) cannot be followed.
    let empty = dir.path().join("empty-remote");
    std::fs::create_dir_all(&empty).expect("mkdir");
    git(&empty, &["init", "--quiet", "-b", "main"]);

    let out = tl(
        &data,
        &config,
        &["follow", &empty.to_string_lossy(), "--alias", "bob"],
    );
    assert!(!out.status.success());

    // The timeline must have no dirty or untracked files after the failure,
    // and it must be possible to retry without a leftover git directory.
    assert_eq!(
        git(&timeline, &["status", "--short"]),
        "",
        "timeline is dirty"
    );
    let retry = tl(
        &data,
        &config,
        &["follow", &empty.to_string_lossy(), "--alias", "bob"],
    );
    assert!(!retry.status.success());
    assert_eq!(
        git(&timeline, &["status", "--short"]),
        "",
        "timeline is dirty after retry"
    );
}

#[test]
fn reset_removes_dirty_files() {
    let dir = TempDir::new().expect("tempdir");
    let data = dir.path().join("data");
    let config = dir.path().join("config").join("tl.toml");

    ok(
        &data,
        &config,
        &["create", "--pull-url", "p", "--push-url", "q"],
    );
    let timeline = default_timeline(&data);

    // Make a committed change and then dirty the working tree.
    git(&timeline, &["commit", "--allow-empty", "-m", "clean post"]);
    std::fs::write(timeline.join("dirty.txt"), "oops").expect("write");
    git(&timeline, &["add", "dirty.txt"]);

    // Confirm the tree is dirty before resetting.
    assert_ne!(
        git(&timeline, &["status", "--short"]),
        "",
        "tree should be dirty"
    );

    let out = ok(&data, &config, &["reset"]);
    assert!(out.contains("reset"), "reset was:\n{out}");

    // After reset the working tree is clean again.
    assert_eq!(
        git(&timeline, &["status", "--short"]),
        "",
        "tree still dirty"
    );
    assert!(
        !timeline.join("dirty.txt").exists(),
        "dirty.txt should be gone"
    );
}

#[test]
fn reset_requires_create() {
    let dir = TempDir::new().expect("tempdir");
    let data = dir.path().join("data");
    let config = dir.path().join("config").join("tl.toml");
    let out = tl(&data, &config, &["reset"]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("tl create"));
}

#[test]
fn reply_is_threaded_under_parent() {
    let dir = TempDir::new().expect("tempdir");
    let data = dir.path().join("data");
    let config = dir.path().join("config").join("tl.toml");
    let timeline = default_timeline(&data);

    ok(
        &data,
        &config,
        &["create", "--pull-url", "https://me.git", "--push-url", "u"],
    );
    ok(&data, &config, &["post", "original question"]);

    // Reply to post id 1.
    let out = ok(&data, &config, &["reply", "1", "great answer"]);
    assert!(out.contains("replied to"), "reply was:\n{out}");

    // The reply is threaded directly below the parent and shown with the
    // "reply" kind. The parent message id (the sha3:commit link) is hidden
    // from the display, so only the reply text is shown.
    let list = ok(&data, &config, &["list"]);
    assert!(list.contains("original question"), "list was:\n{list}");
    assert!(list.contains("⤷    great answer"), "list was:\n{list}");
    assert!(list.contains("great answer"), "list was:\n{list}");
    let orig_pos = list.find("original question").expect("parent in list");
    let reply_pos = list.find("great answer").expect("reply in list");
    assert!(
        reply_pos > orig_pos,
        "reply must come after parent:\n{list}"
    );

    // The parent message id is kept in the raw commit subject (used for
    // threading) even though it is not printed by `tl list`.
    let me_url = "https://me.git";
    let orig_hash = git(&timeline, &["rev-parse", "HEAD~1"]).trim().to_string();
    let parent_id = format!("{}:{orig_hash}", tl::ids::user_id(me_url));
    let raw_subject = git(&timeline, &["log", "--format=%s", "-1"]);
    assert!(
        raw_subject.contains(&parent_id),
        "subject was:\n{raw_subject}"
    );
    assert!(!list.contains(&parent_id), "link must be hidden:\n{list}");
}

#[test]
fn reply_to_missing_id_fails() {
    let dir = TempDir::new().expect("tempdir");
    let data = dir.path().join("data");
    let config = dir.path().join("config").join("tl.toml");
    ok(
        &data,
        &config,
        &["create", "--pull-url", "p", "--push-url", "u"],
    );
    let out = tl(&data, &config, &["reply", "99", "nope"]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("no post with id"));
}

#[test]
fn repost_commits_subject_and_encapsulates_original() {
    let dir = TempDir::new().expect("tempdir");
    let data = dir.path().join("data");
    let config = dir.path().join("config").join("tl.toml");
    let timeline = default_timeline(&data);

    ok(
        &data,
        &config,
        &["create", "--pull-url", "p", "--push-url", "u"],
    );
    ok(&data, &config, &["post", "original post"]);

    // Repost the first message.
    let out = ok(&data, &config, &["repost", "1"]);
    assert!(out.contains("reposted"), "repost was:\n{out}");

    // The repost is listed with its own kind character and shows the original
    // message text; the original message id link is hidden from display.
    let list = ok(&data, &config, &["list"]);
    assert!(list.contains("original post"), "list:\n{list}");
    assert!(list.contains("🔁"), "list:\n{list}");

    // The commit subject references the original message id and text.
    let orig_hash = git(&timeline, &["rev-parse", "HEAD~1"]).trim().to_string();
    let parent_id = format!("{}:{orig_hash}", tl::ids::user_id("p"));
    let subject = git(&timeline, &["log", "--format=%s", "-1"]);
    assert_eq!(
        subject.trim(),
        format!("repost {parent_id} original post"),
        "subject was:\n{subject}"
    );

    // The original commit object was encapsulated verbatim under REPOST/.
    let enc = timeline.join("REPOST").join(&orig_hash).join("original");
    let raw = git(&timeline, &["cat-file", "commit", &orig_hash]);
    assert_eq!(
        std::fs::read(&enc).expect("read encapsulated"),
        raw.as_bytes(),
        "encapsulated original must match the raw commit object"
    );
}

#[test]
fn repost_followed_post_reads_from_submodule() {
    let dir = TempDir::new().expect("tempdir");
    let data = dir.path().join("data");
    let config = dir.path().join("config").join("tl.toml");
    let timeline = default_timeline(&data);

    ok(
        &data,
        &config,
        &["create", "--pull-url", "p", "--push-url", "u"],
    );
    let remote = make_remote_remote(dir.path(), "bob", "bob's first post");
    ok(
        &data,
        &config,
        &["follow", &remote.to_string_lossy(), "--alias", "bob"],
    );

    // Repost bob's post. The local "follow" commit and bob's post can share a
    // timestamp (and thus a sort position), so locate bob's post by its
    // message instead of assuming a fixed id. The original is read from the
    // submodule.
    let list = ok(&data, &config, &["list", "--fields", "id,message"]);
    let bob_line = list
        .lines()
        .find(|l| l.contains("bob's first post"))
        .expect("bob's post is listed");
    let bob_post_id = bob_line.split('.').next().expect("id").trim();
    ok(&data, &config, &["repost", bob_post_id]);
    let bob_id = tl::ids::user_id(&remote.to_string_lossy());
    let sub = timeline.join("FOLLOW").join(&bob_id);
    let bob_hash = git(&sub, &["rev-parse", "HEAD"]).trim().to_string();
    let parent_id = format!("{bob_id}:{bob_hash}");

    let subject = git(&timeline, &["log", "--format=%s", "-1"]);
    assert_eq!(
        subject.trim(),
        format!("repost {parent_id} bob's first post"),
        "subject was:\n{subject}"
    );

    // The encapsulated copy of bob's commit object lives in the local timeline.
    let enc = timeline.join("REPOST").join(&bob_hash).join("original");
    let raw = git(&sub, &["cat-file", "commit", "HEAD"]);
    assert_eq!(
        std::fs::read(&enc).expect("read encapsulated"),
        raw.as_bytes()
    );
}

#[test]
fn repost_to_missing_id_fails() {
    let dir = TempDir::new().expect("tempdir");
    let data = dir.path().join("data");
    let config = dir.path().join("config").join("tl.toml");
    ok(
        &data,
        &config,
        &["create", "--pull-url", "p", "--push-url", "u"],
    );
    let out = tl(&data, &config, &["repost", "99"]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("no post with id"));
}

#[test]
fn repost_verify_checks_encapsulated_signature() {
    let dir = TempDir::new().expect("tempdir");
    let data = dir.path().join("data");
    let config = dir.path().join("config").join("tl.toml");

    // A fake `pqp` binary that reports a repo key, always signs and verifies.
    let identity = tl::ids::user_id("p");
    let fake_bin = fake_pqp_signing(dir.path(), &identity, &["fake-key"]);

    ok(
        &data,
        &config,
        &["create", "--pull-url", "p", "--push-url", "u"],
    );
    std::fs::create_dir_all(data.join("keyring").join("private").join("pqp")).expect("mkdir");
    let cfg_dir = config.parent().unwrap();
    std::fs::create_dir_all(cfg_dir).expect("mkdir");
    std::fs::write(
        &config,
        format!(
            "default_repo = \"default\"\n\n[repos.default]\npull_url = \"p\"\npush_url = \"u\"\n\n[sign]\nprogram = \"{}\"\n",
            fake_bin.display()
        ),
    )
    .expect("write config");

    // Sign a post, then repost it.
    ok(&data, &config, &["post", "--sign", "signed hello"]);
    ok(&data, &config, &["repost", "1"]);

    // The repost commit itself is unsigned; verification reads the
    // encapsulated original (which carries the gpgsig) and verifies it.
    let verified = ok(&data, &config, &["verify", "2"]);
    assert!(verified.contains("valid signature"), "verify:\n{verified}");
}

#[test]
fn list_show_orphans_keeps_dangling_replies() {
    let dir = TempDir::new().expect("tempdir");
    let data = dir.path().join("data");
    let config = dir.path().join("config").join("tl.toml");
    let timeline = default_timeline(&data);

    ok(
        &data,
        &config,
        &["create", "--pull-url", "p", "--push-url", "u"],
    );
    ok(&data, &config, &["post", "a normal post"]);

    // Commit a reply referencing a parent that does not exist in any timeline.
    let bogus_id = format!("{}:deadbeef", tl::ids::user_id("p"));
    git(
        &timeline,
        &[
            "commit",
            "--allow-empty",
            "-m",
            &format!("reply {bogus_id} where is my parent"),
        ],
    );

    // By default the orphan reply is hidden.
    let default = ok(&data, &config, &["list"]);
    assert!(
        !default.contains("where is my parent"),
        "default list:\n{default}"
    );
    assert!(
        default.contains("a normal post"),
        "default list:\n{default}"
    );

    // With --show-orphans it is shown.
    let shown = ok(&data, &config, &["list", "--show-orphans"]);
    assert!(shown.contains("where is my parent"), "shown list:\n{shown}");
}

#[test]
fn git_command_runs_in_timeline() {
    let dir = TempDir::new().expect("tempdir");
    let data = dir.path().join("data");
    let config = dir.path().join("config").join("tl.toml");
    ok(
        &data,
        &config,
        &["create", "--pull-url", "p", "--push-url", "u"],
    );
    ok(&data, &config, &["post", "hello git"]);

    // Raw git commands run inside the timeline directory.
    let out = ok(&data, &config, &["git", "log", "--oneline"]);
    assert!(out.contains("hello git"), "git log was:\n{out}");

    // The active repo is honored via --repo: post to work and confirm the raw
    // git log of each repo only contains its own commit.
    let work = data.join("repos").join("work").join("timeline");
    ok(
        &data,
        &config,
        &[
            "create",
            "--repo",
            "work",
            "--pull-url",
            "p2",
            "--push-url",
            "u",
        ],
    );
    ok(&data, &config, &["--repo", "work", "post", "work post"]);

    let default_log = ok(&data, &config, &["git", "log", "--oneline"]);
    assert!(
        default_log.contains("hello git"),
        "default log:\n{default_log}"
    );
    assert!(
        !default_log.contains("work post"),
        "default log:\n{default_log}"
    );

    let work_log = ok(
        &data,
        &config,
        &["--repo", "work", "git", "log", "--oneline"],
    );
    assert!(work_log.contains("work post"), "work log:\n{work_log}");
    assert!(!work_log.contains("hello git"), "work log:\n{work_log}");
    assert!(work.exists());
}

#[test]
fn git_command_propagates_exit_code() {
    let dir = TempDir::new().expect("tempdir");
    let data = dir.path().join("data");
    let config = dir.path().join("config").join("tl.toml");
    ok(
        &data,
        &config,
        &["create", "--pull-url", "p", "--push-url", "u"],
    );
    ok(&data, &config, &["post", "hello"]);

    // A failing git command makes tl fail with the same non-zero code.
    let out = tl(&data, &config, &["git", "status", "--bad-flag"]);
    assert!(!out.status.success());
}

#[test]
fn git_command_requires_create() {
    let dir = TempDir::new().expect("tempdir");
    let data = dir.path().join("data");
    let config = dir.path().join("config").join("tl.toml");
    let out = tl(&data, &config, &["git", "log"]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("tl create"));
}

#[test]
fn list_json_format_serializes_posts() {
    let dir = TempDir::new().expect("tempdir");
    let data = dir.path().join("data");
    let config = dir.path().join("config").join("tl.toml");
    ok(
        &data,
        &config,
        &["create", "--pull-url", "p", "--push-url", "u"],
    );
    ok(&data, &config, &["post", "json me"]);

    let out = ok(&data, &config, &["list", "--format", "json"]);
    let value: serde_json::Value = serde_json::from_str(out.trim()).expect("valid json");
    let posts = value.as_array().expect("array");
    assert_eq!(posts.len(), 1);
    assert_eq!(posts[0]["kind"], "post");
    assert_eq!(posts[0]["message"], "json me");
    assert_eq!(posts[0]["id"], 1);
    assert!(posts[0].get("parent_id").is_none());

    // The default format stays the table.
    let table = ok(&data, &config, &["list"]);
    assert!(table.contains("json me"));
    assert!(!table.trim_start().starts_with('['));
}

#[test]
fn list_fields_select_columns() {
    let dir = TempDir::new().expect("tempdir");
    let data = dir.path().join("data");
    let config = dir.path().join("config").join("tl.toml");
    ok(
        &data,
        &config,
        &["create", "--pull-url", "https://me.git", "--push-url", "u"],
    );
    ok(&data, &config, &["post", "field post"]);

    // The default table shows id, date, user, kind_char and message.
    let default = ok(&data, &config, &["list"]);
    assert!(default.contains("1."), "default:\n{default}");
    assert!(default.contains("💬  field post"), "default:\n{default}");

    // Custom fields restrict the printed columns; the kind name is available
    // via the `kind` field.
    let custom = ok(&data, &config, &["list", "--fields", "id,kind,message"]);
    assert!(custom.contains("1.  post  field post"), "custom:\n{custom}");
    assert!(
        !custom.contains("https://me.git"),
        "custom leaked repo:\n{custom}"
    );

    // Extra fields like the account id and commit are available.
    let account = tl::ids::user_id("https://me.git");
    let extra = ok(&data, &config, &["list", "--fields", "id,account,commit"]);
    assert!(extra.contains(&account), "extra:\n{extra}");
    assert!(
        !extra.contains("field post"),
        "extra leaked message:\n{extra}"
    );

    // An unknown field is rejected.
    let out = tl(&data, &config, &["list", "--fields", "id,bogus"]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("unknown field"));
}

#[test]
fn list_draws_line_between_seen_and_new_posts() {
    let dir = TempDir::new().expect("tempdir");
    let data = dir.path().join("data");
    let config = dir.path().join("config").join("tl.toml");
    ok(
        &data,
        &config,
        &["create", "--pull-url", "https://me.git", "--push-url", "u"],
    );
    ok(&data, &config, &["post", "first post"]);
    // First run: nothing was printed before, so there is no split to draw.
    let first = ok(&data, &config, &["list"]);
    assert!(first.contains("first post"), "first:\n{first}");
    let line = tl::commands::list::new_posts_separator();
    assert!(
        !first.contains(&line),
        "first run must not draw a line:\n{first}"
    );

    // A brand-new post shows up below a separator separating it from the posts
    // printed on the previous run.
    std::thread::sleep(std::time::Duration::from_secs(1));
    ok(&data, &config, &["post", "second post"]);
    let second = ok(&data, &config, &["list"]);
    assert!(
        second.contains(&line),
        "second run must draw the separator:\n{second}"
    );
    assert!(
        second.find("first post").unwrap() < second.find(&line).unwrap()
            && second.find(&line).unwrap() < second.find("second post").unwrap(),
        "separator must sit between old and new posts:\n{second}"
    );
}

#[test]
fn list_reverse_draws_line_after_new_posts() {
    let dir = TempDir::new().expect("tempdir");
    let data = dir.path().join("data");
    let config = dir.path().join("config").join("tl.toml");
    ok(
        &data,
        &config,
        &["create", "--pull-url", "https://me.git", "--push-url", "u"],
    );
    ok(&data, &config, &["post", "first post"]);
    ok(&data, &config, &["list"]);
    std::thread::sleep(std::time::Duration::from_secs(1));
    ok(&data, &config, &["post", "second post"]);

    // Newest first: the new post sits at the top and the line goes after it.
    let line = tl::commands::list::new_posts_separator();
    let out = ok(&data, &config, &["list", "--reverse"]);
    assert!(
        out.find("second post").unwrap() < out.find(&line).unwrap()
            && out.find(&line).unwrap() < out.find("first post").unwrap(),
        "reverse:\n{out}"
    );
}

#[test]
fn list_no_new_posts_line_disables_the_separator() {
    let dir = TempDir::new().expect("tempdir");
    let data = dir.path().join("data");
    let config = dir.path().join("config").join("tl.toml");
    ok(
        &data,
        &config,
        &["create", "--pull-url", "https://me.git", "--push-url", "u"],
    );
    ok(&data, &config, &["post", "first post"]);
    ok(&data, &config, &["list"]);
    ok(&data, &config, &["post", "second post"]);

    let line = tl::commands::list::new_posts_separator();
    let seen_file = data.join("state").join("seen-default.txt");
    let seen_before = std::fs::read_to_string(&seen_file).expect("seen state written by list");
    let out = ok(&data, &config, &["list", "--no-new-posts-line"]);
    assert!(out.contains("second post"), "out:\n{out}");
    assert!(!out.contains(&line), "flag must suppress the line:\n{out}");
    // The feature is fully off: the flagged run must not have updated the state,
    // so "second post" stays unseen.
    let seen_after = std::fs::read_to_string(&seen_file).expect("seen state");
    assert_eq!(
        seen_after, seen_before,
        "flagged run must not touch seen state"
    );
}

#[test]
fn list_seen_state_is_per_repository() {
    let dir = TempDir::new().expect("tempdir");
    let data = dir.path().join("data");
    let config = dir.path().join("config").join("tl.toml");
    ok(
        &data,
        &config,
        &["create", "--pull-url", "https://me.git", "--push-url", "u"],
    );
    ok(&data, &config, &["post", "first post"]);
    ok(&data, &config, &["list"]);

    // The `work` repository keeps its own seen state: its first post is new.
    ok(
        &data,
        &config,
        &[
            "create",
            "--repo",
            "work",
            "--pull-url",
            "p2",
            "--push-url",
            "u",
        ],
    );
    ok(&data, &config, &["--repo", "work", "post", "work post"]);
    let line = tl::commands::list::new_posts_separator();
    let first = ok(&data, &config, &["list", "--repo", "work"]);
    assert!(!first.contains(&line), "first run of work:\n{first}");

    // A second work post is then separated from the one already printed.
    ok(
        &data,
        &config,
        &["--repo", "work", "post", "second work post"],
    );
    let second = ok(&data, &config, &["list", "--repo", "work"]);
    assert!(second.contains(&line), "second run of work:\n{second}");
}

#[test]
fn list_color_flags_control_ansi() {
    let dir = TempDir::new().expect("tempdir");
    let data = dir.path().join("data");
    let config = dir.path().join("config").join("tl.toml");
    ok(
        &data,
        &config,
        &["create", "--pull-url", "p", "--push-url", "u"],
    );
    ok(&data, &config, &["post", "colorful"]);

    // --force-color emits ANSI codes even though stdout is not a terminal.
    let forced = ok(&data, &config, &["list", "--force-color"]);
    assert!(forced.contains('\x1b'), "forced:\n{forced:?}");

    // --no-color strips them even with --force-color.
    let none = ok(&data, &config, &["list", "--no-color", "--force-color"]);
    assert!(!none.contains('\x1b'), "none:\n{none:?}");
    assert!(none.contains("colorful"), "none:\n{none}");

    // Default (no flags, not a terminal) emits no codes.
    let plain = ok(&data, &config, &["list"]);
    assert!(!plain.contains('\x1b'), "plain:\n{plain:?}");

    // Per-field color override changes the user column color.
    let custom = ok(
        &data,
        &config,
        &["list", "--force-color", "--color-user", "red,bold"],
    );
    assert!(custom.contains("\x1b[38;5;1;1m"), "custom:\n{custom:?}");
}

#[test]
fn list_bad_color_spec_fails() {
    let dir = TempDir::new().expect("tempdir");
    let data = dir.path().join("data");
    let config = dir.path().join("config").join("tl.toml");
    ok(
        &data,
        &config,
        &["create", "--pull-url", "p", "--push-url", "u"],
    );
    ok(&data, &config, &["post", "x"]);
    let out = tl(&data, &config, &["list", "--color-user", "chartreuse"]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("unknown color"));
}

#[test]
fn list_highlights_urls_in_messages() {
    let dir = TempDir::new().expect("tempdir");
    let data = dir.path().join("data");
    let config = dir.path().join("config").join("tl.toml");
    ok(
        &data,
        &config,
        &["create", "--pull-url", "p", "--push-url", "u"],
    );
    ok(&data, &config, &["post", "check https://example.com/x now"]);

    // The default URL color (bright blue + underline) wraps each matched URL.
    let forced = ok(&data, &config, &["list", "--force-color"]);
    assert!(
        forced.contains("\x1b[38;5;12;4mhttps://example.com/x\x1b[0m"),
        "forced:\n{forced:?}"
    );
    assert!(forced.contains("check"), "forced:\n{forced:?}");

    // Without color the URL is left plain.
    let plain = ok(&data, &config, &["list", "--no-color"]);
    assert!(plain.contains("check https://example.com/x now"));

    // A custom regex paints a different pattern.
    let handles = ok(
        &data,
        &config,
        &["list", "--force-color", "--regex-message-url", "example"],
    );
    assert!(
        handles.contains("\x1b[38;5;12;4mexample\x1b[0m"),
        "handles:\n{handles:?}"
    );
}

#[test]
fn list_bad_url_regex_fails() {
    let dir = TempDir::new().expect("tempdir");
    let data = dir.path().join("data");
    let config = dir.path().join("config").join("tl.toml");
    ok(
        &data,
        &config,
        &["create", "--pull-url", "p", "--push-url", "u"],
    );
    ok(&data, &config, &["post", "x"]);
    let out = tl(&data, &config, &["list", "--regex-message-url", "("]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("invalid URL regex"));
}

#[test]
fn list_mentions_highlight_and_resolve_aliases() {
    let dir = TempDir::new().expect("tempdir");
    let data = dir.path().join("data");
    let config = dir.path().join("config").join("tl.toml");
    ok(
        &data,
        &config,
        &["create", "--pull-url", "p", "--push-url", "u"],
    );
    ok(&data, &config, &["post", "hi @c52f5b08e1f0e64c"]);

    // Default mention color wraps every matched mention. The id has no alias
    // so the text is left intact, only the color is applied.
    let forced = ok(
        &data,
        &config,
        &["list", "--force-color", "--fields", "message"],
    );
    assert!(
        forced.contains("\x1b[38;5;13m@c52f5b08e1f0e64c\x1b[0m"),
        "forced:\n{forced:?}"
    );

    // A custom --color-mention replaces the default color.
    let custom = ok(
        &data,
        &config,
        &[
            "list",
            "--force-color",
            "--fields",
            "message",
            "--color-mention",
            "green",
        ],
    );
    assert!(
        custom.contains("\x1b[38;5;2m@c52f5b08e1f0e64c\x1b[0m"),
        "custom:\n{custom:?}"
    );
}

#[test]
fn list_bad_mention_regex_fails() {
    let dir = TempDir::new().expect("tempdir");
    let data = dir.path().join("data");
    let config = dir.path().join("config").join("tl.toml");
    ok(
        &data,
        &config,
        &["create", "--pull-url", "p", "--push-url", "u"],
    );
    ok(&data, &config, &["post", "x"]);
    let out = tl(&data, &config, &["list", "--regex-mention", "("]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("invalid mention regex"));
}

#[test]
fn list_no_follow_excludes_followed_timelines() {
    let dir = TempDir::new().expect("tempdir");
    let data = dir.path().join("data");
    let config = dir.path().join("config").join("tl.toml");
    ok(
        &data,
        &config,
        &["create", "--pull-url", "p", "--push-url", "u"],
    );
    let remote = make_remote_remote(dir.path(), "bob", "bob's first post");
    ok(
        &data,
        &config,
        &["follow", &remote.to_string_lossy(), "--alias", "bob"],
    );
    ok(&data, &config, &["post", "my post"]);

    // Without --no-follow the followed post is visible.
    let all = ok(&data, &config, &["list", "--fields", "message"]);
    assert!(all.contains("bob's first post"), "default:\n{all}");
    assert!(all.contains("my post"), "default:\n{all}");

    // --no-follow hides the followed post AND the local "follow" commit.
    let only_mine = ok(
        &data,
        &config,
        &["list", "--fields", "message", "--no-follow"],
    );
    assert!(only_mine.contains("my post"), "no-follow:\n{only_mine}");
    assert!(
        !only_mine.contains("bob's first post"),
        "followed post leaked:\n{only_mine}"
    );
    assert!(
        !only_mine.contains("follow /tmp"),
        "local follow commit leaked:\n{only_mine}"
    );
}

#[test]
fn list_no_follow_keeps_replies_to_followed_posts() {
    // A reply to a post in a followed timeline must still appear under
    // `--no-follow`, even though the parent post is intentionally hidden.
    // Otherwise the reply silently disappears because it becomes an orphan.
    let dir = TempDir::new().expect("tempdir");
    let data = dir.path().join("data");
    let config = dir.path().join("config").join("tl.toml");
    ok(
        &data,
        &config,
        &["create", "--pull-url", "p", "--push-url", "u"],
    );
    let remote = make_remote_remote(dir.path(), "bob", "bob's first post");
    ok(
        &data,
        &config,
        &["follow", &remote.to_string_lossy(), "--alias", "bob"],
    );

    // Reply to the followed post (id 2 in default oldest-first ordering).
    ok(&data, &config, &["reply", "2", "answering bob"]);

    // Under `--no-follow` the reply is still printed (rooted, since its
    // parent is hidden), not silently dropped as an orphan.
    let out = ok(
        &data,
        &config,
        &["list", "--no-follow", "--fields", "message"],
    );
    assert!(out.contains("answering bob"), "reply lost:\n{out}");
    assert!(
        !out.contains("bob's first post"),
        "followed post leaked:\n{out}"
    );
}

#[test]
fn list_user_char_prefixes_user_column() {
    let dir = TempDir::new().expect("tempdir");
    let data = dir.path().join("data");
    let config = dir.path().join("config").join("tl.toml");
    ok(
        &data,
        &config,
        &["create", "--pull-url", "p", "--push-url", "u"],
    );
    ok(&data, &config, &["post", "hello"]);

    // The default user column is prefixed with '@'.
    let default = ok(&data, &config, &["list", "--fields", "user"]);
    assert!(default.contains("@default"), "default:\n{default:?}");

    // A custom --user-char replaces the default prefix.
    let custom = ok(
        &data,
        &config,
        &["list", "--fields", "user", "--user-char", "!"],
    );
    assert!(custom.contains("!default"), "custom:\n{custom:?}");
    assert!(!custom.contains("@default"), "custom:\n{custom:?}");
}

#[test]
fn list_reply_indent_nests_replies() {
    let dir = TempDir::new().expect("tempdir");
    let data = dir.path().join("data");
    let config = dir.path().join("config").join("tl.toml");
    let timeline = default_timeline(&data);

    ok(
        &data,
        &config,
        &["create", "--pull-url", "p", "--push-url", "u"],
    );
    ok(&data, &config, &["post", "parent post"]);
    ok(&data, &config, &["reply", "1", "a reply"]);

    // Default indent is 2 spaces, applied to the message of the reply only.
    let default = ok(&data, &config, &["list"]);
    let reply_line = default
        .lines()
        .find(|l| l.contains("a reply"))
        .expect("reply line");
    assert!(reply_line.contains("⤷    a reply"), "default:\n{default}");

    // The other columns stay aligned: both rows start with their id.
    let parent_line = default
        .lines()
        .find(|l| l.contains("parent post"))
        .expect("parent line");
    assert!(parent_line.starts_with("1."), "parent: {parent_line:?}");
    assert!(reply_line.starts_with("2."), "reply: {reply_line:?}");

    // --reply-indent overrides the width.
    let wide = ok(&data, &config, &["list", "--reply-indent", "6"]);
    let reply_line = wide
        .lines()
        .find(|l| l.contains("a reply"))
        .expect("reply line");
    assert!(reply_line.contains("⤷        a reply"), "wide:\n{wide}");
    assert!(timeline.exists());
}

#[test]
fn post_sign_embeds_gpgsig_and_verify_reports_valid() {
    let dir = TempDir::new().expect("tempdir");
    let data = dir.path().join("data");
    let config = dir.path().join("config").join("tl.toml");

    // A fake `pqp` binary: `list-keys` reports a key for the repo's identity,
    // "sign" copies the payload to the `-o` output file (so verify trivially
    // passes), "verify" always succeeds. This exercises the full git plumbing
    // + signer auto-discovery without external state.
    let identity = tl::ids::user_id("p");
    let fake_bin = fake_pqp_signing(dir.path(), &identity, &["fake-key"]);

    ok(
        &data,
        &config,
        &["create", "--pull-url", "p", "--push-url", "u"],
    );

    // Give the repository a key in its private keyring.
    std::fs::create_dir_all(data.join("keyring").join("private").join("pqp")).expect("mkdir");

    // Configure the fake signer as the program.
    let cfg_dir = config.parent().unwrap();
    std::fs::create_dir_all(cfg_dir).expect("mkdir");
    std::fs::write(
        &config,
        format!(
            "default_repo = \"default\"\n\n[repos.default]\npull_url = \"p\"\npush_url = \"u\"\n\n[sign]\nprogram = \"{}\"\n",
            fake_bin.display()
        ),
    )
    .expect("write config");

    // Sign a post. The single key in the keyring is discovered automatically.
    let out = ok(&data, &config, &["post", "--sign", "signed hello"]);
    assert!(out.contains("signed"), "post was:\n{out}");

    // The commit carries a gpgsig header.
    let timeline = default_timeline(&data);
    let raw = git(&timeline, &["cat-file", "commit", "HEAD"]);
    assert!(raw.contains("gpgsig"), "commit:\n{raw}");

    // tl verify reports the post is signed (fake verifier accepts).
    let verified = ok(&data, &config, &["verify", "1"]);
    assert!(verified.contains("valid signature"), "verify:\n{verified}");
}

#[test]
fn post_sign_requires_key() {
    let dir = TempDir::new().expect("tempdir");
    let data = dir.path().join("data");
    let config = dir.path().join("config").join("tl.toml");
    ok(
        &data,
        &config,
        &["create", "--pull-url", "p", "--push-url", "u"],
    );
    let out = tl(&data, &config, &["post", "--sign", "no key"]);
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("no key found"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn post_resolves_mentions_to_user_ids() {
    let dir = TempDir::new().expect("tempdir");
    let data = dir.path().join("data");
    let config = dir.path().join("config").join("tl.toml");
    let timeline = default_timeline(&data);

    ok(
        &data,
        &config,
        &["create", "--pull-url", "p", "--push-url", "u"],
    );

    // Follow a user with an alias "bob".
    let bob = make_remote_remote(dir.path(), "bob", "bob's first post");
    let bob_id = tl::ids::user_id(&bob.to_string_lossy());
    ok(
        &data,
        &config,
        &["follow", &bob.to_string_lossy(), "--alias", "bob"],
    );

    // A post with the alias mention gets the mention rewritten to the sha3 id
    // in the commit subject.
    ok(&data, &config, &["post", "hi @bob"]);
    let subject = git(&timeline, &["log", "--format=%s", "-1"]);
    assert!(
        subject.contains(&format!("@{bob_id}")),
        "alias not resolved: {subject:?}"
    );
    assert!(
        !subject.contains("@bob "),
        "alias still present: {subject:?}"
    );

    // An unknown mention is left untouched.
    ok(&data, &config, &["post", "hello @nobody"]);
    let subject2 = git(&timeline, &["log", "--format=%s", "-1"]);
    assert!(
        subject2.contains("hello @nobody"),
        "unknown mention should be left alone: {subject2:?}"
    );

    // A custom --regex-mention overrides the default.
    ok(
        &data,
        &config,
        &["post", "ping @bob", "--regex-mention", r"@\w+"],
    );
    let subject3 = git(&timeline, &["log", "--format=%s", "-1"]);
    assert!(
        subject3.contains(&format!("@{bob_id}")),
        "custom regex did not resolve: {subject3:?}"
    );

    // A malformed --regex-mention is reported before any commit.
    let out = tl(&data, &config, &["post", "x", "--regex-mention", "("]);
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("invalid mention regex"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn list_flags_signed_posts() {
    let dir = TempDir::new().expect("tempdir");
    let data = dir.path().join("data");
    let config = dir.path().join("config").join("tl.toml");
    ok(
        &data,
        &config,
        &["create", "--pull-url", "p", "--push-url", "u"],
    );
    ok(&data, &config, &["post", "plain post"]);
    // Embed a gpgsig header directly to simulate a signed post.
    let timeline = default_timeline(&data);
    let tree = git(&timeline, &["write-tree"]).trim().to_string();
    let parent = git(&timeline, &["rev-parse", "HEAD"]).trim().to_string();
    let unsigned = git(
        &timeline,
        &["commit-tree", &tree, "-p", &parent, "-m", "signed post"],
    )
    .trim()
    .to_string();
    let payload = git(&timeline, &["cat-file", "commit", &unsigned]);
    let sig = "ML-DSA+SHA3-256+BASE64::QUJDREVG";
    let payload_str = payload.clone();
    let blank = payload_str.find("\n\n").expect("blank");
    let head = &payload_str[..blank + 1];
    let body = &payload_str[blank + 1..];
    let signed_content = format!("{head}gpgsig {sig}\n{body}");
    let tmp = dir.path().join("signed-commit.txt");
    std::fs::write(&tmp, &signed_content).expect("write");
    let signed_hash = git(
        &timeline,
        &["hash-object", "-t", "commit", "-w", &tmp.to_string_lossy()],
    )
    .trim()
    .to_string();
    git(&timeline, &["update-ref", "HEAD", &signed_hash]);

    // Default list: the signed post's signature cannot be verified (no key or
    // tool is available), so it shows the invalid-signed character followed by
    // the kind character (`✗💬`). The kind column is sized to 3 cells and the
    // plain post's kind char is padded on the left to line up.
    let list = ok(&data, &config, &["list"]);
    assert!(list.contains("✗💬  signed post"), "list:\n{list}");
    assert!(list.contains(" 💬  plain post"), "list:\n{list}");

    // Kind names append +signed+invalid for unverifiable signatures.
    let names = ok(&data, &config, &["list", "--fields", "id,kind,message"]);
    assert!(names.contains("post+signed+invalid"), "names:\n{names}");
    assert!(names.contains("plain post"), "names:\n{names}");
}

#[test]
fn verify_imports_author_key_from_followed_timeline() {
    let dir = TempDir::new().expect("tempdir");
    let data = dir.path().join("data");
    let config = dir.path().join("config").join("tl.toml");

    // A fake `pqp` binary that records every invocation. It refuses to verify
    // unless pointed at a tl-owned keyring (simulating "the author's key is not
    // available"), and accepts imports and keyring-backed verification.
    let fake_bin = dir.path().join("pqp");
    let log = dir.path().join("pqp.log");
    std::fs::write(
        &fake_bin,
        format!(
            "#!/bin/sh\n\
             echo \"$@\" >> \"{log}\"\n\
             case \" $* \" in\n\
               *\" import \"*) echo \"Imported: ok\"; exit 0 ;;\n\
               *\" --keyring-path \"*) echo \"Verified: ok\"; exit 0 ;;\n\
             esac\n\
             echo \"no key available\" >&2\n\
             exit 1\n",
            log = log.display()
        ),
    )
    .expect("write fake pqp");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&fake_bin, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    }

    // Pre-seed the signer config so `create` preserves it when it saves.
    std::fs::create_dir_all(config.parent().unwrap()).expect("mkdir");
    std::fs::write(
        &config,
        format!("[sign]\nprogram = \"{}\"\n", fake_bin.display()),
    )
    .expect("write config");
    let alice_remote = make_remote_remote(dir.path(), "alice-remote", "alice remote post");
    ok(
        &data,
        &config,
        &[
            "create",
            "--pull-url",
            &alice_remote.to_string_lossy(),
            "--push-url",
            "git@example.com:alice/timeline.git",
        ],
    );

    // A remote timeline owned by "bob" that publishes its post-quantum public
    // key as a `PQPKEY` file in the root and carries a signed post (a commit
    // with a `gpgsig` header).
    let remote = dir.path().join("bob");
    std::fs::create_dir_all(&remote).expect("mkdir");
    git(&remote, &["init", "--quiet", "-b", "main"]);
    git(&remote, &["config", "user.email", "bob@example.com"]);
    git(&remote, &["config", "user.name", "bob"]);
    std::fs::write(remote.join("PQPKEY"), "PQP PUBLIC KEY 1234567890abcdef\n")
        .expect("write PQPKEY");
    git(&remote, &["add", "PQPKEY"]);
    let tree = git(&remote, &["write-tree"]).trim().to_string();
    let unsigned = git(&remote, &["commit-tree", &tree, "-m", "signed from bob"])
        .trim()
        .to_string();
    let payload = git(&remote, &["cat-file", "commit", &unsigned]);
    let sig = "ML-DSA+SHA3-256+BASE64::QUJDREVG";
    let payload_str = payload.clone();
    let blank = payload_str.find("\n\n").expect("blank");
    let head = &payload_str[..blank + 1];
    let body = &payload_str[blank + 1..];
    let signed_content = format!("{head}gpgsig {sig}\n{body}");
    let tmp = dir.path().join("bob-signed-commit.txt");
    std::fs::write(&tmp, &signed_content).expect("write");
    let signed_hash = git(
        &remote,
        &["hash-object", "-t", "commit", "-w", &tmp.to_string_lossy()],
    )
    .trim()
    .to_string();
    git(&remote, &["update-ref", "HEAD", &signed_hash]);

    // Follow bob and fetch, so the PQPKEY is present in the submodule's root.
    ok(
        &data,
        &config,
        &["follow", &remote.to_string_lossy(), "--alias", "bob"],
    );
    ok(&data, &config, &["sync"]);

    // Locate the signed post's sequential id.
    let list = ok(&data, &config, &["list"]);
    let line = list
        .lines()
        .find(|l| l.contains("signed from bob"))
        .expect("signed post in list");
    let id = line.trim_start().split('.').next().unwrap().trim();

    // The first verify attempt has no author key, so tl imports the PQPKEY
    // from bob's timeline and re-verifies against the tl-owned keyring.
    let verified = ok(&data, &config, &["verify", id]);
    assert!(verified.contains("valid signature"), "verify:\n{verified}");

    // The fake pqp must have been called for both import and keyring-backed
    // verification, always against the tl-owned keyring.
    let calls = std::fs::read_to_string(&log).expect("read log");
    assert!(calls.contains("import"), "calls:\n{calls}");
    assert!(calls.contains("--keyring-path"), "calls:\n{calls}");
    assert!(calls.contains("verify"), "calls:\n{calls}");

    // The tl-owned keyring directory was created under the data root.
    assert!(
        data.join("keyring").join("pqp").is_dir(),
        "the tl-owned keyring must be created"
    );
}

#[test]
fn list_config_defaults_apply_when_flag_absent() {
    let dir = TempDir::new().expect("tempdir");
    let data = dir.path().join("data");
    let config = dir.path().join("config").join("tl.toml");
    let timeline = default_timeline(&data);
    let cfg_dir = config.parent().unwrap();
    std::fs::create_dir_all(cfg_dir).expect("mkdir");
    std::fs::write(
        &config,
        "[list]\n\
         limit = 2\n\
         reverse = true\n\
         format = \"json\"\n",
    )
    .expect("write config");
    ok(
        &data,
        &config,
        &["create", "--pull-url", "p", "--push-url", "u"],
    );
    // Create three commits with strictly different dates so the sort is
    // unambiguous (reverse/limit otherwise collapse to the same order).
    git(
        &timeline,
        &[
            "commit",
            "--allow-empty",
            "--date=2026-01-01T10:00:00+00:00",
            "-m",
            "alpha",
        ],
    );
    git(
        &timeline,
        &[
            "commit",
            "--allow-empty",
            "--date=2026-01-02T10:00:00+00:00",
            "-m",
            "beta",
        ],
    );
    git(
        &timeline,
        &[
            "commit",
            "--allow-empty",
            "--date=2026-01-03T10:00:00+00:00",
            "-m",
            "gamma",
        ],
    );

    // Config limit=2 + reverse=true + format=json: the 2 newest (gamma, beta)
    // in newest-first order.
    let json = ok(&data, &config, &["list"]);
    let value: serde_json::Value = serde_json::from_str(json.trim()).expect("valid json");
    let arr = value.as_array().expect("array");
    assert_eq!(arr.len(), 2, "limit config not applied:\n{json}");
    let messages: Vec<String> = arr
        .iter()
        .map(|v| v["message"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(
        messages,
        vec!["gamma".to_string(), "beta".to_string()],
        "reverse config not applied:\n{json}"
    );

    // CLI overrides config: --limit 1 wins over the configured limit=2.
    let cli_limit = ok(&data, &config, &["list", "--limit", "1"]);
    let value: serde_json::Value = serde_json::from_str(cli_limit.trim()).expect("json");
    assert_eq!(
        value.as_array().unwrap().len(),
        1,
        "cli --limit override:\n{cli_limit}"
    );

    // CLI --format table overrides config format=json.
    let table = ok(&data, &config, &["list", "--format", "table"]);
    assert!(
        table.lines().count() >= 2,
        "--format table override failed:\n{table}"
    );
}

#[test]
fn create_uses_config_defaults_for_urls_and_repo() {
    let dir = TempDir::new().expect("tempdir");
    let data = dir.path().join("data");
    let config = dir.path().join("config").join("tl.toml");
    let cfg_dir = config.parent().unwrap();
    std::fs::create_dir_all(cfg_dir).expect("mkdir");
    std::fs::write(
        &config,
        "default_repo = \"alice\"\n\n\
         [create]\n\
         pull_url = \"https://alice.example.com/t.git\"\n\
         push_url = \"git@alice.example.com:t.git\"\n",
    )
    .expect("write config");

    // No CLI flags at all: default_repo, [create] pull_url/push_url apply.
    ok(&data, &config, &["create"]);
    let info = ok(&data, &config, &["info", "--repo", "alice"]);
    assert!(
        info.contains("https://alice.example.com/t.git"),
        "info was:\n{info}"
    );
    assert!(
        info.contains("git@alice.example.com:t.git"),
        "info was:\n{info}"
    );

    // CLI overrides still win.
    ok(
        &data,
        &config,
        &[
            "create",
            "--repo",
            "work",
            "--pull-url",
            "https://work.example.com/t.git",
            "--push-url",
            "git@work.example.com:t.git",
        ],
    );
    let work = ok(&data, &config, &["info", "--repo", "work"]);
    assert!(work.contains("work.example.com"), "info was:\n{work}");
}

#[test]
fn post_and_reply_sign_from_config() {
    let dir = TempDir::new().expect("tempdir");
    let data = dir.path().join("data");
    let config = dir.path().join("config").join("tl.toml");
    let identity = tl::ids::user_id("p");
    let fake_bin = fake_pqp_signing(dir.path(), &identity, &["fake-key"]);
    let cfg_dir = config.parent().unwrap();
    std::fs::create_dir_all(cfg_dir).expect("mkdir");
    std::fs::write(
        &config,
        format!(
            "[post]\nsign = true\n[reply]\nsign = true\n\
             [sign]\nprogram = \"{}\"\n",
            fake_bin.display()
        ),
    )
    .expect("write config");

    ok(
        &data,
        &config,
        &["create", "--pull-url", "p", "--push-url", "u"],
    );
    std::fs::create_dir_all(data.join("keyring").join("private").join("pqp")).expect("mkdir");

    // The post is signed via config ([post] sign) without a CLI --sign.
    let out = ok(&data, &config, &["post", "configured sign"]);
    assert!(out.contains("posted (signed)"), "post was:\n{out}");
    let timeline = default_timeline(&data);
    let raw = git(&timeline, &["cat-file", "commit", "HEAD"]);
    assert!(raw.contains("gpgsig"), "commit:\n{raw}");

    // The reply is also signed via config ([reply] sign).
    let out = ok(&data, &config, &["reply", "1", "configured reply sign"]);
    assert!(out.contains("replied (signed)"), "reply was:\n{out}");
    let raw = git(&timeline, &["cat-file", "commit", "HEAD"]);
    assert!(raw.contains("gpgsig"), "reply commit:\n{raw}");
}

#[test]
fn data_dir_in_config_overrides_xdg() {
    // When --data is absent the config's `data_dir` must be used instead of the
    // XDG default. We set XDG_DATA_HOME to a sentinel path that must NOT be used.
    let dir = TempDir::new().expect("tempdir");
    let xdg = dir.path().join("xdg-should-not-be-used");
    let custom_data = dir.path().join("custom-tl");
    let config = dir.path().join("config").join("tl.toml");
    let cfg_dir = config.parent().unwrap();
    std::fs::create_dir_all(cfg_dir).expect("mkdir");
    std::fs::write(
        &config,
        format!("data_dir = \"{}\"\n", custom_data.display()),
    )
    .expect("write config");

    // Run without --data, with XDG_DATA_HOME pointing elsewhere.
    let out = std::process::Command::new(BIN)
        .arg("--config")
        .arg(&config)
        .env("XDG_DATA_HOME", &xdg)
        .args(["create", "--pull-url", "p", "--push-url", "u"])
        .output()
        .expect("failed to spawn tl");
    assert!(
        out.status.success(),
        "create failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    assert!(
        custom_data
            .join("repos")
            .join("default")
            .join("timeline")
            .is_dir(),
        "the data_dir config should place repos under `<data_dir>/repos`"
    );
    assert!(
        !xdg.join("tl").join("repos").exists(),
        "XDG path was used instead of config data_dir"
    );
}

#[test]
fn message_sends_encrypted_commit_on_recipient_branch() {
    let dir = TempDir::new().expect("tempdir");
    let data = dir.path().join("data");
    let config = dir.path().join("config").join("tl.toml");

    // Bob's remote publishes his PQPKEY at the root of his timeline, so the
    // followed submodule exposes it to `tl message`.
    let bob_remote = make_remote_remote(dir.path(), "bob-remote", "hello from bob");
    std::fs::write(bob_remote.join("PQPKEY"), b"pubkey").expect("write key");
    git(&bob_remote, &["add", "PQPKEY"]);
    git(&bob_remote, &["commit", "-m", "publish key"]);

    ok(
        &data,
        &config,
        &["create", "--pull-url", "p", "--push-url", "u"],
    );
    ok(
        &data,
        &config,
        &["follow", &bob_remote.to_string_lossy(), "--alias", "bob"],
    );

    // The recipient id is the name of the FOLLOW submodule folder.
    let timeline = default_timeline(&data);
    let follow_dir = timeline.join("FOLLOW");
    let bob_id = std::fs::read_dir(&follow_dir)
        .expect("read FOLLOW")
        .next()
        .expect("one follow")
        .expect("entry")
        .file_name()
        .into_string()
        .expect("utf8");

    // A fake `pqp` binary: list-keys reports a recipient key, encrypt writes
    // `CIPHERED` to the `--output` file.
    let fake_bin = fake_pqp_message(dir.path());

    // Point [sign] program at the fake binary (PQPKEY selects the pqp backend).
    let cfg_dir = config.parent().unwrap();
    std::fs::create_dir_all(cfg_dir).expect("mkdir");
    std::fs::write(
        &config,
        format!(
            "default_repo = \"default\"\n\n[repos.default]\npull_url = \"p\"\npush_url = \"u\"\n\n[repos.default.following]\n{bob_id} = \"{bob}\"\n\n[repos.default.aliases]\n{bob_id} = \"bob\"\n\n[sign]\nprogram = \"{fake}\"\n",
            bob = bob_remote.to_string_lossy(),
            fake = fake_bin.display()
        ),
    )
    .expect("write config");

    let out = ok(&data, &config, &["message", &bob_id, "secret hello"]);
    assert!(
        out.contains("encrypted message sent"),
        "message was:\n{out}"
    );

    // The encrypted payload lives on the recipient's branch (base64 of
    // `CIPHERED`), never on HEAD.
    let subject = git(
        &timeline,
        &["log", "--format=%s", "-1", &format!("refs/heads/{bob_id}")],
    );
    assert!(
        subject.contains(&format!("message {bob_id} Q0lQSEVSRUQ=")),
        "subject:\n{subject}"
    );
    let head = git(&timeline, &["log", "--format=%s", "HEAD"]);
    assert!(!head.contains("secret hello"), "HEAD:\n{head}");
}

#[test]
fn message_with_attachments_encrypts_them_into_the_tree() {
    let dir = TempDir::new().expect("tempdir");
    let data = dir.path().join("data");
    let config = dir.path().join("config").join("tl.toml");

    let bob_remote = make_remote_remote(dir.path(), "bob-remote", "hello from bob");
    std::fs::write(bob_remote.join("PQPKEY"), b"pubkey").expect("write key");
    git(&bob_remote, &["add", "PQPKEY"]);
    git(&bob_remote, &["commit", "-m", "publish key"]);

    ok(
        &data,
        &config,
        &["create", "--pull-url", "p", "--push-url", "u"],
    );
    ok(
        &data,
        &config,
        &["follow", &bob_remote.to_string_lossy(), "--alias", "bob"],
    );

    let timeline = default_timeline(&data);
    let bob_id = std::fs::read_dir(timeline.join("FOLLOW"))
        .expect("read FOLLOW")
        .next()
        .expect("one follow")
        .expect("entry")
        .file_name()
        .into_string()
        .expect("utf8");

    let fake_bin = fake_pqp_message(dir.path());
    let cfg_dir = config.parent().unwrap();
    std::fs::create_dir_all(cfg_dir).expect("mkdir");
    std::fs::write(
        &config,
        format!(
            "default_repo = \"default\"\n\n[repos.default]\npull_url = \"p\"\npush_url = \"u\"\n\n[repos.default.following]\n{bob_id} = \"{bob}\"\n\n[repos.default.aliases]\n{bob_id} = \"bob\"\n\n[sign]\nprogram = \"{fake}\"\n",
            bob = bob_remote.to_string_lossy(),
            fake = fake_bin.display()
        ),
    )
    .expect("write config");

    // Two attachments, one of which is a plaintext document.
    let secret = dir.path().join("notes.txt");
    std::fs::write(&secret, b"secret file contents").expect("write notes");
    let photo = dir.path().join("photo.bin");
    std::fs::write(&photo, b"raw photo bytes").expect("write photo");

    let out = ok(
        &data,
        &config,
        &[
            "message",
            &bob_id,
            "secret hello",
            "--attach",
            secret.to_str().unwrap(),
            "--attach",
            photo.to_str().unwrap(),
        ],
    );
    assert!(
        out.contains("encrypted message sent"),
        "message was:\n{out}"
    );

    // The branch commit's tree holds the attachments under ATTACH/, encrypted
    // (the fake pqp writes CIPHERED) — never the plaintext.
    let branch = format!("refs/heads/{bob_id}");
    let tree = git(&timeline, &["rev-parse", &format!("{branch}^{{tree}}")])
        .trim()
        .to_string();
    let root = git(&timeline, &["ls-tree", &tree]);
    assert!(root.contains("ATTACH"), "root tree:\n{root}");

    // Descend into the ATTACH subtree for the encrypted files.
    let attach_tree = git(&timeline, &["ls-tree", &tree])
        .lines()
        .find(|l| l.ends_with("\tATTACH"))
        .and_then(|l| l.split_whitespace().nth(2))
        .expect("ATTACH subtree")
        .to_string();
    let entries = git(&timeline, &["ls-tree", &attach_tree]);
    assert!(entries.contains("notes.txt"), "tree:\n{entries}");
    assert!(entries.contains("photo.bin"), "tree:\n{entries}");

    let blob = git(
        &timeline,
        &["cat-file", "blob", &format!("{attach_tree}:notes.txt")],
    );
    assert_eq!(blob.trim(), "CIPHERED");
    assert!(
        !blob.contains("secret file"),
        "blob leaked plaintext:\n{blob}"
    );
}

#[test]
fn message_requires_recipient_public_key() {
    let dir = TempDir::new().expect("tempdir");
    let data = dir.path().join("data");
    let config = dir.path().join("config").join("tl.toml");

    // Bob publishes no key file at all.
    let bob_remote = make_remote_remote(dir.path(), "bob-remote", "hello from bob");
    ok(
        &data,
        &config,
        &["create", "--pull-url", "p", "--push-url", "u"],
    );
    ok(
        &data,
        &config,
        &["follow", &bob_remote.to_string_lossy(), "--alias", "bob"],
    );

    let timeline = default_timeline(&data);
    let bob_id = std::fs::read_dir(timeline.join("FOLLOW"))
        .expect("read FOLLOW")
        .next()
        .expect("one follow")
        .expect("entry")
        .file_name()
        .into_string()
        .expect("utf8");

    let out = tl(&data, &config, &["message", &bob_id, "secret"]);
    assert!(!out.status.success(), "message should fail without a key");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("no public key"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn message_rejects_unfollowed_recipient() {
    let dir = TempDir::new().expect("tempdir");
    let data = dir.path().join("data");
    let config = dir.path().join("config").join("tl.toml");
    ok(
        &data,
        &config,
        &["create", "--pull-url", "p", "--push-url", "u"],
    );
    let out = tl(&data, &config, &["message", "stranger", "hi"]);
    assert!(!out.status.success(), "message should reject strangers");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("not a followed user"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn message_requires_timeline() {
    let dir = TempDir::new().expect("tempdir");
    let data = dir.path().join("data");
    let config = dir.path().join("config").join("tl.toml");
    let out = tl(&data, &config, &["message", "x", "hi"]);
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("tl create"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn list_decrypts_received_message_from_followed_timeline() {
    let dir = TempDir::new().expect("tempdir");
    let data = dir.path().join("data");
    let config = dir.path().join("config").join("tl.toml");

    let bob_remote = make_remote_remote(dir.path(), "bob-remote", "hello from bob");
    let alice_remote = make_remote_remote(dir.path(), "alice-remote", "alice remote post");
    ok(
        &data,
        &config,
        &[
            "create",
            "--pull-url",
            &alice_remote.to_string_lossy(),
            "--push-url",
            &alice_remote.to_string_lossy(),
        ],
    );
    ok(
        &data,
        &config,
        &["follow", &bob_remote.to_string_lossy(), "--alias", "bob"],
    );

    // Our own user id is the branch name bob addresses messages to.
    let info = ok(&data, &config, &["info"]);
    let me_id = info
        .lines()
        .find_map(|l| l.strip_prefix("id:").map(str::trim))
        .expect("info id")
        .to_string();

    // Bob publishes a message addressed to us on the branch named with our id.
    let empty_tree = "4b825dc642cb6eb9a060e54bf8d69288fbee4904";
    let subject = format!("message {me_id} Q0lQSEVSRUQ=");
    let commit = git(&bob_remote, &["commit-tree", empty_tree, "-m", &subject]);
    git(&bob_remote, &["branch", &me_id, commit.trim()]);

    // Fetch that branch into the followed submodule, as `tl sync` would.
    let timeline = default_timeline(&data);
    let bob_id = std::fs::read_dir(timeline.join("FOLLOW"))
        .expect("read FOLLOW")
        .next()
        .expect("one follow")
        .expect("entry")
        .file_name()
        .into_string()
        .expect("utf8");
    let sub = timeline.join("FOLLOW").join(&bob_id);
    git(
        &sub,
        &[
            "fetch",
            &bob_remote.to_string_lossy(),
            &format!("refs/heads/{me_id}:refs/heads/{me_id}"),
        ],
    );

    // A fake gpg binary that "decrypts" anything to `PLAIN`, plus a populated
    // private keyring so `tl list` attempts the decryption.
    let fake_gpg = dir.path().join("gpg");
    std::fs::write(
        &fake_gpg,
        "#!/bin/sh\ncase \" $* \" in\n  *\" --decrypt \"*)\n    printf '%s' 'PLAIN'\n    exit 0 ;;\nesac\nprintf '%s' 'CIPHERED'\nexit 0\n",
    )
    .expect("write fake gpg");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&fake_gpg, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    }
    let private = data.join("keyring").join("private").join("gpg");
    std::fs::create_dir_all(&private).expect("mkdir");
    std::fs::write(private.join("secret"), b"key").expect("write key");

    let cfg_dir = config.parent().unwrap();
    std::fs::create_dir_all(cfg_dir).expect("mkdir");
    std::fs::write(
        &config,
        format!(
            "default_repo = \"default\"\n\n[repos.default]\npull_url = \"{pull}\"\npush_url = \"{push}\"\n\n[repos.default.following]\n{bob_id} = \"{bob}\"\n\n[repos.default.aliases]\n{bob_id} = \"bob\"\n\n[sign]\ngpg_program = \"{gpg}\"\n",
            pull = alice_remote.to_string_lossy(),
            push = alice_remote.to_string_lossy(),
            bob = bob_remote.to_string_lossy(),
            gpg = fake_gpg.display()
        ),
    )
    .expect("write config");

    let list = ok(&data, &config, &["list", "--fields", "kind,message"]);
    assert!(list.contains("message"), "list was:\n{list}");
    assert!(list.contains("PLAIN"), "list was:\n{list}");
}

#[test]
fn list_shows_sent_message_plaintext() {
    let dir = TempDir::new().expect("tempdir");
    let data = dir.path().join("data");
    let config = dir.path().join("config").join("tl.toml");

    let bob_remote = make_remote_remote(dir.path(), "bob-remote", "hello from bob");
    std::fs::write(bob_remote.join("PQPKEY"), b"pubkey").expect("write key");
    git(&bob_remote, &["add", "PQPKEY"]);
    git(&bob_remote, &["commit", "-m", "publish key"]);

    ok(
        &data,
        &config,
        &["create", "--pull-url", "p", "--push-url", "u"],
    );
    ok(
        &data,
        &config,
        &["follow", &bob_remote.to_string_lossy(), "--alias", "bob"],
    );

    let timeline = default_timeline(&data);
    let bob_id = std::fs::read_dir(timeline.join("FOLLOW"))
        .expect("read FOLLOW")
        .next()
        .expect("one follow")
        .expect("entry")
        .file_name()
        .into_string()
        .expect("utf8");

    let fake_bin = fake_pqp_message(dir.path());

    let cfg_dir = config.parent().unwrap();
    std::fs::create_dir_all(cfg_dir).expect("mkdir");
    std::fs::write(
        &config,
        format!(
            "default_repo = \"default\"\n\n[repos.default]\npull_url = \"p\"\npush_url = \"u\"\n\n[repos.default.following]\n{bob_id} = \"{bob}\"\n\n[repos.default.aliases]\n{bob_id} = \"bob\"\n\n[sign]\nprogram = \"{fake}\"\n",
            bob = bob_remote.to_string_lossy(),
            fake = fake_bin.display()
        ),
    )
    .expect("write config");

    ok(&data, &config, &["message", &bob_id, "secret hello"]);

    // We sent it, so we cannot decrypt it; the plaintext is read back from the
    // internal cache. The ciphertext is never shown in the timeline list.
    let list = ok(&data, &config, &["list", "--fields", "message"]);
    assert!(list.contains("secret hello"), "list was:\n{list}");
    assert!(!list.contains("Q0lQSEVSRUQ="), "list was:\n{list}");
}

#[test]
fn crypto_generate_pqp_publishes_pubkey_and_lists_key_kind() {
    let dir = TempDir::new().expect("tempdir");
    let data = dir.path().join("data");
    let config = dir.path().join("config").join("tl.toml");

    // A fake `pqp` binary: gen-key creates a marker in the keyring,
    // list-keys reports the key as JSON, and export writes the public key.
    let fake_bin = dir.path().join("pqp");
    std::fs::write(
        &fake_bin,
        "#!/bin/sh\n\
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
             printf '%s' '[{\"key_id\":\"KEYID123\",\"user_id\":\"u\",\"created_at\":\"2026-08-05T10:00:00+00:00\",\"has_public\":true,\"has_secret\":true,\"type\":\"pub+sec\",\"kem_algorithm\":\"ML-KEM-768\",\"sign_algorithm\":\"ML-DSA-65\",\"compress_algorithm\":\"zstd\",\"expiration_date\":\"2031-08-05\",\"expired\":false,\"fingerprint\":\"f1f2f3f4f5f6f7f8\"}]'\n\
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
    )
    .expect("write fake pqp");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&fake_bin, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    }

    ok(
        &data,
        &config,
        &["create", "--pull-url", "p", "--push-url", "u"],
    );

    let cfg_dir = config.parent().unwrap();
    std::fs::create_dir_all(cfg_dir).expect("mkdir");
    std::fs::write(
        &config,
        format!(
            "default_repo = \"default\"\n\n[repos.default]\npull_url = \"p\"\npush_url = \"u\"\n\n[sign]\nprogram = \"{}\"\n",
            fake_bin.display()
        ),
    )
    .expect("write config");

    let out = ok(&data, &config, &["crypto", "--pqp", "--generate"]);
    assert!(out.contains("public key published"), "crypto was:\n{out}");

    // The key files are committed and the subject uses the `key` kind.
    let timeline = default_timeline(&data);
    assert_eq!(
        std::fs::read(timeline.join("PUBKEY")).expect("PUBKEY"),
        b"PUBLIC-KEY-CONTENT"
    );
    assert_eq!(
        std::fs::read(timeline.join("PQPKEY")).expect("PQPKEY"),
        b"PUBLIC-KEY-CONTENT"
    );
    let subject = git(&timeline, &["log", "--format=%s", "-1"]);
    assert_eq!(subject.trim(), "key KEYID123");

    // `tl list` shows the commit with the `key` kind and its own char.
    let list = ok(
        &data,
        &config,
        &[
            "list",
            "--fields",
            "id,kind,kind_char,message",
            "--kind-key-char",
            "K",
        ],
    );
    assert!(list.contains("key"), "list was:\n{list}");
    assert!(list.contains("KEYID123"), "list was:\n{list}");
    assert!(list.contains("K"), "list was:\n{list}");

    // The private key was written to the tl private keyring.
    assert!(data
        .join("keyring")
        .join("private")
        .join("pqp")
        .join("KEYID123")
        .exists());
}

#[test]
fn crypto_status_reports_key_presence() {
    let dir = TempDir::new().expect("tempdir");
    let data = dir.path().join("data");
    let config = dir.path().join("config").join("tl.toml");
    ok(
        &data,
        &config,
        &["create", "--pull-url", "p", "--push-url", "u"],
    );

    let out = ok(&data, &config, &["crypto", "--pqp"]);
    assert!(out.contains("repo:         default"), "crypto was:\n{out}");
    assert!(out.contains("format:       pqp"), "crypto was:\n{out}");
    assert!(out.contains("private key:  absent"), "crypto was:\n{out}");
    assert!(
        out.contains("public key:   not published"),
        "crypto was:\n{out}"
    );
}

#[test]
fn crypto_requires_format_flag() {
    let dir = TempDir::new().expect("tempdir");
    let data = dir.path().join("data");
    let config = dir.path().join("config").join("tl.toml");
    ok(
        &data,
        &config,
        &["create", "--pull-url", "p", "--push-url", "u"],
    );
    let out = tl(&data, &config, &["crypto"]);
    assert!(
        !out.status.success(),
        "crypto without a format flag must fail"
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("requires one of `--pqp` or `--gpg`"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn crypto_rejects_both_format_flags() {
    let dir = TempDir::new().expect("tempdir");
    let data = dir.path().join("data");
    let config = dir.path().join("config").join("tl.toml");
    ok(
        &data,
        &config,
        &["create", "--pull-url", "p", "--push-url", "u"],
    );
    let out = tl(&data, &config, &["crypto", "--pqp", "--gpg"]);
    assert!(!out.status.success(), "crypto with both flags must fail");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("only one of `--pqp` or `--gpg`"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn post_signs_with_gpg_key_and_verifies() {
    let dir = TempDir::new().expect("tempdir");
    let data = dir.path().join("data");
    let config = dir.path().join("config").join("tl.toml");

    let identity = tl::ids::user_id("p");
    let fake_gpg = fake_gpg_signing(dir.path(), &identity);

    ok(
        &data,
        &config,
        &["create", "--pull-url", "p", "--push-url", "u"],
    );
    std::fs::create_dir_all(data.join("keyring").join("private").join("gpg")).expect("mkdir");
    let cfg_dir = config.parent().unwrap();
    std::fs::create_dir_all(cfg_dir).expect("mkdir");
    std::fs::write(
        &config,
        format!(
            "default_repo = \"default\"\n\n[repos.default]\npull_url = \"p\"\npush_url = \"u\"\n\n[sign]\ngpg_program = \"{}\"\n",
            fake_gpg.display()
        ),
    )
    .expect("write config");

    // A single gpg key is discovered automatically; no --signer needed.
    let out = ok(&data, &config, &["post", "--sign", "gpg signed hello"]);
    assert!(out.contains("signed"), "post was:\n{out}");

    // The commit carries a gpgsig header with the armored PGP signature.
    let timeline = default_timeline(&data);
    let raw = git(&timeline, &["cat-file", "commit", "HEAD"]);
    assert!(raw.contains("gpgsig"), "commit:\n{raw}");
    assert!(raw.contains("BEGIN PGP SIGNATURE"), "commit:\n{raw}");

    // Our own post verifies against the private keyring.
    let verified = ok(&data, &config, &["verify", "1"]);
    assert!(verified.contains("valid signature"), "verify:\n{verified}");
}

#[test]
fn post_sign_requires_sign_tool_with_both_key_types() {
    let dir = TempDir::new().expect("tempdir");
    let data = dir.path().join("data");
    let config = dir.path().join("config").join("tl.toml");

    let identity = tl::ids::user_id("p");
    let fake_pqp = fake_pqp_signing(dir.path(), &identity, &["KEYID123"]);
    let fake_gpg = fake_gpg_signing(dir.path(), &identity);

    ok(
        &data,
        &config,
        &["create", "--pull-url", "p", "--push-url", "u"],
    );
    std::fs::create_dir_all(data.join("keyring").join("private").join("pqp")).expect("mkdir pqp");
    std::fs::create_dir_all(data.join("keyring").join("private").join("gpg")).expect("mkdir gpg");
    let cfg_dir = config.parent().unwrap();
    std::fs::create_dir_all(cfg_dir).expect("mkdir");
    std::fs::write(
        &config,
        format!(
            "default_repo = \"default\"\n\n[repos.default]\npull_url = \"p\"\npush_url = \"u\"\n\n[sign]\nprogram = \"{}\"\ngpg_program = \"{}\"\n",
            fake_pqp.display(),
            fake_gpg.display()
        ),
    )
    .expect("write config");

    // Both key types exist: --sign-tool is required.
    let out = tl(&data, &config, &["post", "--sign", "which tool?"]);
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("--sign-tool"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn post_sign_with_sign_tool_and_signer_selects_key() {
    let dir = TempDir::new().expect("tempdir");
    let data = dir.path().join("data");
    let config = dir.path().join("config").join("tl.toml");

    let identity = tl::ids::user_id("p");
    let fake_pqp = fake_pqp_signing(dir.path(), &identity, &["KEYID123"]);
    let fake_gpg = fake_gpg_signing(dir.path(), &identity);

    ok(
        &data,
        &config,
        &["create", "--pull-url", "p", "--push-url", "u"],
    );
    std::fs::create_dir_all(data.join("keyring").join("private").join("pqp")).expect("mkdir pqp");
    std::fs::create_dir_all(data.join("keyring").join("private").join("gpg")).expect("mkdir gpg");
    let cfg_dir = config.parent().unwrap();
    std::fs::create_dir_all(cfg_dir).expect("mkdir");
    std::fs::write(
        &config,
        format!(
            "default_repo = \"default\"\n\n[repos.default]\npull_url = \"p\"\npush_url = \"u\"\n\n[sign]\nprogram = \"{}\"\ngpg_program = \"{}\"\n",
            fake_pqp.display(),
            fake_gpg.display()
        ),
    )
    .expect("write config");

    // Multiple keys (one of each type): --sign-tool AND --signer are required.
    let out = ok(
        &data,
        &config,
        &[
            "post",
            "--sign",
            "--sign-tool",
            "gpg",
            "--signer",
            "GPGKEY1",
            "gpg chosen",
        ],
    );
    assert!(out.contains("signed"), "post was:\n{out}");
    let timeline = default_timeline(&data);
    let raw = git(&timeline, &["cat-file", "commit", "HEAD"]);
    assert!(raw.contains("BEGIN PGP SIGNATURE"), "commit:\n{raw}");
}

#[test]
fn post_sign_requires_signer_when_multiple_keys() {
    let dir = TempDir::new().expect("tempdir");
    let data = dir.path().join("data");
    let config = dir.path().join("config").join("tl.toml");

    let identity = tl::ids::user_id("p");
    let fake_pqp = fake_pqp_signing(dir.path(), &identity, &["KEYID123", "KEYID456"]);

    ok(
        &data,
        &config,
        &["create", "--pull-url", "p", "--push-url", "u"],
    );
    std::fs::create_dir_all(data.join("keyring").join("private").join("pqp")).expect("mkdir");
    let cfg_dir = config.parent().unwrap();
    std::fs::create_dir_all(cfg_dir).expect("mkdir");
    std::fs::write(
        &config,
        format!(
            "default_repo = \"default\"\n\n[repos.default]\npull_url = \"p\"\npush_url = \"u\"\n\n[sign]\nprogram = \"{}\"\n",
            fake_pqp.display()
        ),
    )
    .expect("write config");

    let out = tl(&data, &config, &["post", "--sign", "which key?"]);
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("multiple keys"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn post_sign_with_signer_picks_key() {
    let dir = TempDir::new().expect("tempdir");
    let data = dir.path().join("data");
    let config = dir.path().join("config").join("tl.toml");

    let identity = tl::ids::user_id("p");
    let fake_pqp = fake_pqp_signing(dir.path(), &identity, &["KEYID123", "KEYID456"]);

    ok(
        &data,
        &config,
        &["create", "--pull-url", "p", "--push-url", "u"],
    );
    std::fs::create_dir_all(data.join("keyring").join("private").join("pqp")).expect("mkdir");
    let cfg_dir = config.parent().unwrap();
    std::fs::create_dir_all(cfg_dir).expect("mkdir");
    std::fs::write(
        &config,
        format!(
            "default_repo = \"default\"\n\n[repos.default]\npull_url = \"p\"\npush_url = \"u\"\n\n[sign]\nprogram = \"{}\"\n",
            fake_pqp.display()
        ),
    )
    .expect("write config");

    let out = ok(
        &data,
        &config,
        &["post", "--sign", "--signer", "KEYID456", "picked key"],
    );
    assert!(out.contains("signed"), "post was:\n{out}");
    let timeline = default_timeline(&data);
    let raw = git(&timeline, &["cat-file", "commit", "HEAD"]);
    assert!(raw.contains("gpgsig"), "commit:\n{raw}");
}

#[test]
fn show_displays_post_details() {
    let dir = TempDir::new().expect("tempdir");
    let data = dir.path().join("data");
    let config = dir.path().join("config").join("tl.toml");

    ok(
        &data,
        &config,
        &["create", "--pull-url", "p", "--push-url", "u"],
    );
    ok(&data, &config, &["post", "hello from show"]);

    let out = ok(&data, &config, &["show", "1"]);
    assert!(
        out.contains(&format!("{:<18}{}", "id:", "1")),
        "show was:\n{out}"
    );
    assert!(
        out.contains(&format!("{:<18}{}", "kind:", "post")),
        "show was:\n{out}"
    );
    assert!(
        out.contains(&format!("{:<18}{}", "source:", "default")),
        "show was:\n{out}"
    );
    assert!(
        out.contains(&format!("{:<18}{}", "repo:", "p")),
        "show was:\n{out}"
    );
    assert!(
        out.contains(&format!("{:<18}{}", "signed:", "no")),
        "show was:\n{out}"
    );
    assert!(
        out.contains(&format!("{:<18}{}", "verified:", "-")),
        "show was:\n{out}"
    );
    assert!(out.contains("  hello from show"), "show was:\n{out}");

    // The account and message id derive from the repo's sha3 identity.
    let id = tl::ids::user_id("p");
    assert!(
        out.contains(&format!("{:<18}{}", "account:", id)),
        "show was:\n{out}"
    );
    let id_prefix = format!("{id}:");
    assert!(
        out.contains(&format!("{:<18}{}", "message id:", id_prefix)),
        "show was:\n{out}"
    );
}

#[test]
fn show_reports_signed_and_verified() {
    let dir = TempDir::new().expect("tempdir");
    let data = dir.path().join("data");
    let config = dir.path().join("config").join("tl.toml");

    let identity = tl::ids::user_id("p");
    let fake_bin = fake_pqp_signing(dir.path(), &identity, &["fake-key"]);
    ok(
        &data,
        &config,
        &["create", "--pull-url", "p", "--push-url", "u"],
    );
    std::fs::create_dir_all(data.join("keyring").join("private").join("pqp")).expect("mkdir");
    let cfg_dir = config.parent().unwrap();
    std::fs::create_dir_all(cfg_dir).expect("mkdir");
    std::fs::write(
        &config,
        format!(
            "default_repo = \"default\"\n\n[repos.default]\npull_url = \"p\"\npush_url = \"u\"\n\n[sign]\nprogram = \"{}\"\n",
            fake_bin.display()
        ),
    )
    .expect("write config");

    ok(&data, &config, &["post", "--sign", "signed details"]);

    let out = ok(&data, &config, &["show", "1"]);
    assert!(
        out.contains(&format!("{:<18}{}", "kind:", "post")),
        "show was:\n{out}"
    );
    assert!(
        out.contains(&format!("{:<18}{}", "signed:", "yes")),
        "show was:\n{out}"
    );
    assert!(
        out.contains(&format!("{:<18}{}", "verified:", "yes")),
        "show was:\n{out}"
    );
    assert!(out.contains("  signed details"), "show was:\n{out}");
}

#[test]
fn show_requires_existing_id() {
    let dir = TempDir::new().expect("tempdir");
    let data = dir.path().join("data");
    let config = dir.path().join("config").join("tl.toml");
    ok(
        &data,
        &config,
        &["create", "--pull-url", "p", "--push-url", "u"],
    );
    let out = tl(&data, &config, &["show", "99"]);
    assert!(!out.status.success(), "show of a missing id must fail");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("no post with id"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn search_finds_posts_by_glob() {
    let dir = TempDir::new().expect("tempdir");
    let data = dir.path().join("data");
    let config = dir.path().join("config").join("tl.toml");

    ok(
        &data,
        &config,
        &["create", "--pull-url", "p", "--push-url", "u"],
    );
    ok(&data, &config, &["post", "hello world"]);
    ok(&data, &config, &["post", "nothing to see"]);

    // A glob matches any substring.
    let out = ok(&data, &config, &["search", "hello"]);
    assert!(out.contains("hello world"), "search was:\n{out}");
    assert!(!out.contains("nothing to see"), "search was:\n{out}");

    // Wildcards match.
    let out = ok(&data, &config, &["search", "h*l"]);
    assert!(out.contains("hello world"), "search was:\n{out}");
}

#[test]
fn search_supports_regex_flag() {
    let dir = TempDir::new().expect("tempdir");
    let data = dir.path().join("data");
    let config = dir.path().join("config").join("tl.toml");

    ok(
        &data,
        &config,
        &["create", "--pull-url", "p", "--push-url", "u"],
    );
    ok(&data, &config, &["post", "hello world"]);
    ok(&data, &config, &["post", "goodbye"]);

    let out = ok(&data, &config, &["search", "--regex", r"hell. wor.d"]);
    assert!(out.contains("hello world"), "search was:\n{out}");
    assert!(!out.contains("goodbye"), "search was:\n{out}");
}

#[test]
fn search_matches_message_plaintext_not_ciphertext() {
    let dir = TempDir::new().expect("tempdir");
    let data = dir.path().join("data");
    let config = dir.path().join("config").join("tl.toml");

    let bob_remote = make_remote_remote(dir.path(), "bob-remote", "hello from bob");
    std::fs::write(bob_remote.join("PQPKEY"), b"pubkey").expect("write key");
    git(&bob_remote, &["add", "PQPKEY"]);
    git(&bob_remote, &["commit", "-m", "publish key"]);

    ok(
        &data,
        &config,
        &["create", "--pull-url", "p", "--push-url", "u"],
    );
    ok(
        &data,
        &config,
        &["follow", &bob_remote.to_string_lossy(), "--alias", "bob"],
    );

    let timeline = default_timeline(&data);
    let bob_id = std::fs::read_dir(timeline.join("FOLLOW"))
        .expect("read FOLLOW")
        .next()
        .expect("one follow")
        .expect("entry")
        .file_name()
        .into_string()
        .expect("utf8");

    let fake_bin = fake_pqp_message(dir.path());
    let cfg_dir = config.parent().unwrap();
    std::fs::create_dir_all(cfg_dir).expect("mkdir");
    std::fs::write(
        &config,
        format!(
            "default_repo = \"default\"\n\n[repos.default]\npull_url = \"p\"\npush_url = \"u\"\n\n[repos.default.following]\n{bob_id} = \"{bob}\"\n\n[repos.default.aliases]\n{bob_id} = \"bob\"\n\n[sign]\nprogram = \"{fake}\"\n",
            bob = bob_remote.to_string_lossy(),
            fake = fake_bin.display()
        ),
    )
    .expect("write config");

    ok(&data, &config, &["message", &bob_id, "secret hello"]);

    // The expression matches the cached plaintext...
    let out = ok(&data, &config, &["search", "secret hello"]);
    assert!(out.contains("secret hello"), "search was:\n{out}");

    // ...but never the base64 ciphertext committed to the branch.
    let out = ok(&data, &config, &["search", "Q0lQSEVSRUQ="]);
    assert!(!out.contains("Q0lQSEVSRUQ="), "search was:\n{out}");
    assert!(!out.contains("secret hello"), "search was:\n{out}");
}

/// Write a fake `pqp` binary like `fake_pqp_signing` but whose `verify` always
/// fails, so signed posts show up as invalid.
fn fake_pqp_verify_failing(dir: &Path, identity: &str) -> PathBuf {
    let keys = format!(
        "[{{\"key_id\":\"fake-key\",\"user_id\":\"{identity}\",\"created_at\":\"2026-08-05T10:00:00+00:00\",\"has_public\":true,\"has_secret\":true,\"type\":\"pub+sec\",\"kem_algorithm\":\"ML-KEM-768\",\"sign_algorithm\":\"ML-DSA-65\",\"compress_algorithm\":\"zstd\",\"expiration_date\":\"2031-08-05\",\"expired\":false,\"fingerprint\":\"fp\"}}]"
    );
    let bin = dir.join("pqp");
    std::fs::write(
        &bin,
        format!(
            "#!/bin/sh\n\
             case \" $* \" in\n\
               *\" list-keys \"*) printf '%s' '{keys}'; exit 0 ;;\n\
             esac\n\
             case \" $* \" in\n\
               *\" sign \"*)\n\
                 prev=\"\"; out=\"\"; input=\"\"\n\
                 for a in \"$@\"; do\n\
                   if [ \"$prev\" = \"-o\" ]; then out=\"$a\"; fi\n\
                   case \"$a\" in\n\
                     -u|-o|--no-passphrase|--allow-expired|sign) ;;\n\
                     -*) ;;\n\
                     *) input=\"$a\" ;;\n\
                   esac\n\
                   prev=\"$a\"\n\
                 done\n\
                 cp \"$input\" \"$out\"\n\
                 exit 0 ;;\n\
             esac\n\
             exit 1\n"
        ),
    )
    .expect("write fake pqp");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    }
    bin
}

/// Helper that creates a repo, publishes a signing key and runs `tl post --sign`.
fn signed_post_setup(dir: &Path, fake_bin: &Path) -> (PathBuf, PathBuf) {
    let data = dir.join("data");
    let config = dir.join("config").join("tl.toml");
    ok(
        &data,
        &config,
        &["create", "--pull-url", "p", "--push-url", "u"],
    );
    std::fs::create_dir_all(data.join("keyring").join("private").join("pqp")).expect("mkdir");
    let cfg_dir = config.parent().unwrap();
    std::fs::create_dir_all(cfg_dir).expect("mkdir");
    std::fs::write(
        &config,
        format!(
            "default_repo = \"default\"\n\n[repos.default]\npull_url = \"p\"\npush_url = \"u\"\n\n[sign]\nprogram = \"{}\"\n",
            fake_bin.display()
        ),
    )
    .expect("write config");
    (data, config)
}

#[test]
fn list_flags_valid_signatures() {
    let dir = TempDir::new().expect("tempdir");
    let identity = tl::ids::user_id("p");
    let fake_bin = fake_pqp_signing(dir.path(), &identity, &["fake-key"]);
    let (data, config) = signed_post_setup(dir.path(), &fake_bin);

    ok(&data, &config, &["post", "--sign", "valid signed post"]);

    // A verifiable signature keeps the +signed kind and the signed char.
    let out = ok(&data, &config, &["list", "--fields", "kind,kind_char"]);
    assert!(out.contains("post+signed"), "list was:\n{out}");
    assert!(out.contains("✹💬"), "list was:\n{out}");
    assert!(!out.contains("invalid"), "list was:\n{out}");
}

#[test]
fn list_flags_invalid_signatures() {
    let dir = TempDir::new().expect("tempdir");
    let identity = tl::ids::user_id("p");
    let fake_bin = fake_pqp_verify_failing(dir.path(), &identity);
    let (data, config) = signed_post_setup(dir.path(), &fake_bin);

    ok(&data, &config, &["post", "--sign", "invalid signed post"]);

    // An unverifiable signature gets its own kind and char.
    let out = ok(&data, &config, &["list", "--fields", "kind,kind_char"]);
    assert!(out.contains("post+signed+invalid"), "list was:\n{out}");
    assert!(out.contains("✗💬"), "list was:\n{out}");

    // The invalid char is configurable.
    let out = ok(
        &data,
        &config,
        &[
            "list",
            "--fields",
            "kind_char",
            "--kind-invalid-signed-char",
            "X",
        ],
    );
    assert!(out.contains("X💬"), "list was:\n{out}");
}

#[test]
fn follow_post_shows_alias_and_url_not_the_word_follow() {
    let dir = TempDir::new().expect("tempdir");
    let data = dir.path().join("data");
    let config = dir.path().join("config").join("tl.toml");
    ok(
        &data,
        &config,
        &["create", "--pull-url", "p", "--push-url", "u"],
    );
    let remote = make_remote_remote(dir.path(), "bob", "bob's first post");
    ok(
        &data,
        &config,
        &["follow", &remote.to_string_lossy(), "--alias", "bob"],
    );

    // The follow commit shows the alias and the URL, never the literal word.
    let out = ok(&data, &config, &["list", "--fields", "message"]);
    assert!(
        out.contains(&format!("bob ({})", remote.display())),
        "list was:\n{out}"
    );
    assert!(!out.contains("follow "), "list was:\n{out}");

    // Without an alias the short user id is shown instead.
    let remote2 = make_remote_remote(dir.path(), "carol", "carol's first post");
    ok(&data, &config, &["follow", &remote2.to_string_lossy()]);
    let out = ok(&data, &config, &["list", "--fields", "message"]);
    let carol_id = tl::ids::user_id(&remote2.to_string_lossy());
    let short = tl::ids::short_id(&carol_id);
    assert!(
        out.contains(&format!("{short} ({})", remote2.display())),
        "list was:\n{out}"
    );
    assert!(!out.contains("follow "), "list was:\n{out}");
}

/// Create a repo that records a follow of `followed` in its `.gitmodules`.
fn repo_following(dir: &Path, name: &str, followed: &Path) -> PathBuf {
    let repo = make_remote_remote(dir, name, &format!("{name}'s first post"));
    let id = tl::ids::user_id(&followed.to_string_lossy());
    std::fs::create_dir_all(repo.join("FOLLOW").join(&id)).expect("mkdir FOLLOW");
    let gitmodules = format!(
        "[submodule \"{id}\"]\n\tpath = FOLLOW/{id}\n\turl = {}\n",
        followed.display()
    );
    std::fs::write(repo.join(".gitmodules"), gitmodules).expect("write .gitmodules");
    git(&repo, &["add", ".gitmodules"]);
    git(&repo, &["commit", "-m", &format!("follow {name}")]);
    repo
}

#[test]
fn discover_walks_the_follow_tree() {
    let dir = TempDir::new().expect("tempdir");
    let data = dir.path().join("data");
    let config = dir.path().join("config").join("tl.toml");
    ok(
        &data,
        &config,
        &["create", "--pull-url", "p", "--push-url", "u"],
    );

    // bob follows carol: a two-level tree rooted at the local repo.
    let carol = make_remote_remote(dir.path(), "carol", "carol's first post");
    let bob = repo_following(dir.path(), "bob", &carol);
    ok(
        &data,
        &config,
        &["follow", &bob.to_string_lossy(), "--alias", "bob"],
    );

    // discover lists bob (distance 1) then carol (distance 2), with their
    // last update dates.
    let out = ok(&data, &config, &["discover"]);
    assert!(out.contains("URL"), "header missing:\n{out}");
    let bob_url = bob.to_string_lossy();
    let carol_url = carol.to_string_lossy();
    assert!(out.contains(&*bob_url), "bob missing:\n{out}");
    assert!(out.contains(&*carol_url), "carol missing:\n{out}");
    assert!(
        out.find(&*bob_url).unwrap() < out.find(&*carol_url).unwrap(),
        "distance ordering:\n{out}"
    );
}

#[test]
fn discover_depth_and_limit_bound_the_output() {
    let dir = TempDir::new().expect("tempdir");
    let data = dir.path().join("data");
    let config = dir.path().join("config").join("tl.toml");
    ok(
        &data,
        &config,
        &["create", "--pull-url", "p", "--push-url", "u"],
    );

    let carol = make_remote_remote(dir.path(), "carol", "carol's first post");
    let bob = repo_following(dir.path(), "bob", &carol);
    ok(&data, &config, &["follow", &bob.to_string_lossy()]);

    let bob_url = bob.to_string_lossy();
    let carol_url = carol.to_string_lossy();

    // --depth 1 stops at direct follows: carol is not reached.
    let shallow = ok(&data, &config, &["discover", "--depth", "1"]);
    assert!(shallow.contains(&*bob_url), "shallow:\n{shallow}");
    assert!(!shallow.contains(&*carol_url), "shallow:\n{shallow}");

    // --limit 1 prints only the first (nearest) candidate.
    let limited = ok(&data, &config, &["discover", "--limit", "1"]);
    assert!(limited.contains(&*bob_url), "limited:\n{limited}");
    assert!(!limited.contains(&*carol_url), "limited:\n{limited}");
}

#[test]
fn discover_reports_unreachable_repos_with_unknown_update() {
    let dir = TempDir::new().expect("tempdir");
    let data = dir.path().join("data");
    let config = dir.path().join("config").join("tl.toml");
    ok(
        &data,
        &config,
        &["create", "--pull-url", "p", "--push-url", "u"],
    );

    // bob follows a repository that does not exist locally: it is still
    // listed as a candidate, but its last update is unknown ("-").
    let missing = dir.path().join("missing");
    let bob = repo_following(dir.path(), "bob", &missing);
    ok(&data, &config, &["follow", &bob.to_string_lossy()]);

    let out = ok(&data, &config, &["discover"]);
    assert!(
        out.contains(&bob.to_string_lossy().into_owned()),
        "out:\n{out}"
    );
    assert!(
        out.contains(&missing.to_string_lossy().into_owned()),
        "out:\n{out}"
    );
    assert!(out.contains("  -  "), "unknown date marker:\n{out}");
}
