# 📋 tl — a social network built on top of git

> **t**ime**l**ine — your life, versioned. Every post is a commit. Every friend
> is a submodule. Git is the protocol, and the world is your repository.

`tl` is a command-line application that turns a plain git repository into a
micro-blogging platform. There is no server to deploy, no database to tune, and
no proprietary format to lock you in — just git, the same tool that has been
versioning human knowledge for decades.

## 🚀 How it works

The core idea is beautifully simple:

* **Every post is a commit.** The commit message is your post content. Attach a
  document or image and it becomes the commit's content.
* **Every friend is a submodule.** Following someone clones their timeline
  repository into a `FOLLOW/` folder inside your own timeline.
* **Every identity is a hash.** Users and folders are identified by the
  SHA3-256 digest of their repository URL, so you never collide with someone
  else's username.
* **Aliases are only for you.** You can attach friendly aliases to the people
  you follow — they live in your config file and are never pushed to any
  timeline.

## 📁 Storage layout

Everything lives under the `tl/` directory, following the XDG Base Directory
Specification:

```text
$XDG_DATA_HOME/tl/
└── timeline/                # your user timeline (a git repository)
    ├── FOLLOW/              # submodules of the users you follow
    │   └── <sha3-of-url>/   # one folder per followed user
    └── ATTACH/<post>/       # files attached to a post

$XDG_CONFIG_HOME/tl/
└── tl.toml                  # your profile, followed users, and aliases
```

## 🔧 Usage

### ⚙️ Create your timeline

```console
$ tl create --pull-url https://example.com/alice/timeline.git \
            --push-url  git@example.com:alice/timeline.git \
            --name alice
timeline created at `/home/alice/.local/share/tl/timeline`
```

Both a pull and a push URL are required — either on the command line or
pre-set in the config file (see below).

`create` also sets a repository-local git identity derived from your user id
(the SHA3 of the pull URL), so posting works even if you have no global git
configuration.

### 📜 Follow someone

```console
$ tl follow https://example.com/bob/timeline.git --alias bob
now following `bob` (https://example.com/bob/timeline.git)
```

A git submodule is added at `FOLLOW/<sha3-of-url>` and the follow is recorded
as a commit in your timeline, so you can pull updates with a single command.

### 📝 Post a message

```console
$ tl post "hello world"
posted: hello world
```

Attach files to a post and they are committed together with the message:

```console
$ tl post "check this out" --attach photo.jpg --attach notes.txt
posted: check this out
```

Attachments are copied into `ATTACH/<post>/` inside your timeline, so the post
carries its own content — a commit with the message and the files.

### 🔄 Sync your timeline

```console
$ tl sync
timeline is up to date
```

`sync` pulls new commits from your own pull URL into your local timeline and
then runs `git submodule update --init --remote` to fetch the newest messages
from every user you follow. Run it anytime you want to catch up.

### ℹ️ Inspect your timeline

```console
$ tl info
path:       /home/alice/.local/share/tl/timeline
pull url:   https://example.com/alice/timeline.git
push url:   git@example.com:alice/timeline.git
id:         1267de09c2d2285216ba2ab9621b7bcbbe97924cff29d496ec6ec3e4271e8a9c
name:       -
messages:   12
follows:    3
```

Shows everything about your local timeline: its location, pull and push URLs,
your SHA3 user id, display name, message count, and how many users you follow.

### 📋 List your timeline

```console
$ tl list
2026-08-01 15:25:30         alice  hello world 🌍
2026-08-01 15:20:00           bob  check out this cool trick
2026-08-01 15:10:00         alice  first post!
```

By default post dates are rendered as `YYYY-mm-dd HH:MM:ss`. Pass a
`strftime`-style format to change it:

```console
$ tl list --date-format "%Y/%m/%d"
```

Options:

| Option                 | Description                                             |
|------------------------|---------------------------------------------------------|
| `--limit <N>`          | Show at most `N` posts.                                 |
| `--user-only`          | Only show posts from your own timeline.                 |
| `--reverse`            | Print oldest posts first.                               |
| `--date-format <FMT>`  | `strftime`-style format for post dates. Overrides the config value. |

### 🌐 Global options

| Option             | Description                                   |
|--------------------|-----------------------------------------------|
| `--config <PATH>`  | Override the configuration file path.         |
| `--data <PATH>`    | Override the data root directory.             |

## 🧬 Identity

A user id is computed as:

```text
user_id(url) = hex( SHA3-256( url ) )
```

It is deterministic and collision-resistant, so the same URL always resolves to
the same 64-character lowercase hex id — on any machine, forever.

## 📜 Configuration

The config file (`$XDG_CONFIG_HOME/tl/tl.toml`) is where your profile lives:

```toml
[user]
name = "alice"
pull_url = "https://example.com/alice/timeline.git"
push_url = "git@example.com:alice/timeline.git"

[list]
date_format = "%Y-%m-%d %H:%M:%S"

[following]
"<sha3-of-url>" = "https://example.com/bob/timeline.git"

[aliases]
"<sha3-of-url>" = "bob"
```

See `config/tl.toml.sample` for a commented example.

## 🛠️ Building

Requires Rust 2021 edition (1.70+) and `git` on the `PATH`.

```console
$ make            # build the release binary
$ make test       # run the full test suite
$ make lint       # clippy with -D warnings + fmt check
$ make doc        # build the API documentation
$ make install    # install to /usr/local
```

Or with cargo directly:

```console
$ cargo build --release
$ cargo test
```

## 📦 Releases & docs

* Man page: `man/tl.1` (`make man` to regenerate)
* Shell completions: `completions/tl.{bash,zsh,fish}` (`make completions`)
* API docs: `cargo doc --no-deps --open`

## 📋 Testing

The test suite never touches a real network. Unit tests run against an
in-memory git mock, and integration tests exercise the real `git` binary
against local repositories in temporary directories.

## 🔑 License

MIT — see `COPYING` for the full license text.
