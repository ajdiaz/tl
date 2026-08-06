//! # tl — a social network built on top of git
//!
//! `tl` (aka **timeline**) is a command-line application that turns a plain git
//! repository into a micro-blogging platform. Every post is a commit: the commit
//! message is the post content, and any attached document or image becomes the
//! commit content. Following another user creates a git submodule under the
//! `FOLLOW/` folder of your own timeline repository.
//!
//! A single user may maintain several repositories. Each repository has a name
//! — a human-friendly alias for the SHA3 user id — and its own pull and push
//! URLs, followed users, and aliases. All commands operate on one repository,
//! selected with the `--repo <NAME>` flag (defaulting to the first repository
//! created).
//!
//! This crate provides both the `tl` binary (see [`commands`]) and a small
//! library surface you can embed in other tools.
//!
//! ## Commands
//!
//! The available commands are `create`, `crypto`, `follow`, `git`, `info`,
//! `list`, `message`, `post`, `reply`, `repost`, `reset`, `search`, `show`,
//! `sync` and `verify`.
//!
//! ### `create`
//!
//! Creates a local timeline repository for the user. Both a pull (read) and a
//! push (write) URL are required on the command line. The repository is named
//! with the `--repo` flag (defaulting to `default`); the first repository
//! created becomes the default.
//!
//! ```text
//! tl create --repo main --pull-url https://git.example.com/u/alice.git \
//!            --push-url  git@example.com:alice/timeline.git
//! ```
//!
//! Options:
//!
//! * `--pull-url <URL>` — URL used to pull (read) the timeline (required).
//! * `--push-url <URL>` — URL used to push (write) the timeline (required).
//!
//! `create` also sets a repository-local git identity (`user.name` and
//! `user.email`) derived from the user id — the SHA3 digest of the pull URL —
//! so that posting works even without a global git configuration.
//!
//! ### `crypto`
//!
//! Generates or inspects the asymmetric keypair of the active repository, in
//! one of two formats (exactly one of `--pqp` or `--gpg` is required):
//!
//! * `--pqp` — a post-quantum keypair (ML-DSA / ML-KEM) created with the `pqp`
//!   binary from the `[sign] program` config.
//! * `--gpg` — a classic OpenPGP keypair created with the `gpg` binary from the
//!   `[sign] gpg_program` config.
//!
//! With `--generate` a new keypair is generated and stored in the tl-owned
//! private keyring (see [`paths::Paths::private_keyring`]); the public key is
//! then exported into `PUBKEY` (and the format-specific `PQPKEY`/`PGPKEY`) at
//! the root of the timeline and committed with a `key <key-id>` subject, so
//! other users can fetch it via `tl sync` and encrypt direct messages to you.
//! The private key is also what `post` / `reply` / `repost --sign` use to sign
//! your own messages (see `post`).
//!
//! ```text
//! tl crypto --pqp --generate
//! tl crypto --pqp
//! ```
//!
//! Without `--generate` the command prints whether the private key is available
//! in the keyring and whether the public key is published, together with key
//! details (key id, user id, algorithm, size, fingerprint) reported by the
//! underlying tool.
//!
//! Options:
//!
//! * `--pqp` — use the post-quantum `pqp` key format.
//! * `--gpg` — use the classic OpenPGP `gpg` key format.
//! * `--generate` — generate a new keypair, store it in the keyring, publish
//!   the public key in `PUBKEY` inside the timeline, and commit it.
//!
//! ### `follow`
//!
//! Follows another user's timeline by adding their repository as a submodule
//! under `FOLLOW/<sha3-of-url>` inside the active repository's timeline, and
//! records the follow as a commit in the timeline. In `tl list` a follow is
//! shown with the followed user's display alias (or SHA3 user id) and their
//! repository URL, rather than the literal word `follow`.
//!
//! ```text
//! tl follow https://git.example.com/u/bob.git --alias bob
//! ```
//!
//! Options:
//!
//! * `<URL>` — the pull URL of the timeline to follow (required).
//! * `--alias <NAME>` — optional local alias for the followed user, stored in
//!   the configuration file only.
//!
//! ### `discover`
//!
//! Walks the follow graph of the active repository — the users it follows
//! (distance 1), the users they follow (distance 2), and so on — and prints a
//! list of candidate repositories to follow. Every repository found is shown
//! with its pull URL, the last time it was updated (the author date of its
//! newest commit) and its distance (the depth of the follow level) from the
//! local repository. The whole tree is traversed by default; `--depth <N>`
//! bounds the traversal to `N` levels.
//!
//! Repositories already followed are inspected through their checked-out
//! submodule directories; repositories reached deeper in the tree are fetched
//! with a shallow `git clone` into a temporary directory under the data root
//! (removed before the command returns). Each repository is visited once, so
//! cycles in the follow graph do not loop.
//!
//! ```text
//! tl discover --depth 3
//! ```
//!
//! Options:
//!
//! * `--depth <N>` — the maximum distance to traverse (default: the whole
//!   tree). The `[discover] depth` config value is used when the flag is
//!   absent.
//! * `--limit <N>` — print at most `N` repositories. The `[discover] limit`
//!   config value is used when the flag is absent.
//!
//! ### `git`
//!
//! Runs raw `git` commands inside the active repository's timeline, so
//! `tl git log --oneline` behaves like `cd <timeline> && git log --oneline`.
//! The output and exit code of `git` are propagated unchanged, which is useful
//! for inspecting or repairing the underlying repository.
//!
//! ```text
//! tl git log --oneline
//! ```
//!
//! Options:
//!
//! * `<ARGS>...` — the raw arguments passed through to `git`.
//!
//! ### `info`
//!
//! Shows details about the active repository's timeline: its name and location
//! on disk, the pull and push URLs, the SHA3 user id, the number of messages in
//! the timeline, and the number of followed users.
//!
//! ```text
//! tl info
//! ```
//!
//! `info` has no options of its own.
//!
//! ### `list`
//!
//! Lists posts from the active repository's timeline and, unless `--no-follow`
//! is given, from every timeline it follows. Posts are sorted oldest-first by
//! default. Each message shows its type — `post`, `follow`, `reply`, `repost`,
//! `message` or `key` — inferred from the commit subject (a `follow <url>`
//! subject is a follow, a `reply <id> <text>` subject is a reply, a
//! `repost <id> <text>` subject is a repost, a `message <recipient> <payload>`
//! subject is a direct message, and a `key <key-id>` subject is a published
//! public key).
//!
//! Direct messages work over git branches: messages **sent** to a followed user
//! live on a branch named with that user's SHA3 id inside your own timeline
//! (see `message`), and messages **received** from a followed user live on a
//! branch named with your own SHA3 id inside that user's timeline. `tl list`
//! shows both. Received messages are encrypted with the recipient's public key
//! (published as a `PQPKEY`/`PGPKEY` file in their timeline) and are decrypted
//! for display when your private key is available in the repository-owned
//! keyring (see [`keyring`]). Sent messages are shown with the plaintext read
//! back from the internal cache (see [`cache`]) — the sender holds no private
//! key for their own messages, and the plaintext is never stored in a
//! repository. A message whose plaintext is unavailable is shown as a
//! placeholder; the ciphertext is never displayed.
//!
//! Every post is prefixed with a sequential id (1-based, oldest first, over
//! the whole timeline including followed users). The ids are stable regardless
//! of `--reverse` or `--limit`, so they can be passed to
//! [`commands::list::find_by_id`], the `reply` command or the `repost` command
//! to refer to a specific post.
//!
//! Replies are threaded directly below the message they answer. The
//! `reply <sha3>:<commit>` link prefix is hidden from the output and used only
//! to build the thread, so replies display just their text. A reply whose
//! original message is not present in any local or followed timeline is
//! dropped unless `--show-orphans` is given. Reposts are listed as ordinary
//! roots and display the shared message text.
//!
//! ```text
//! tl list --limit 20
//! ```
//!
//! Options:
//!
//! * `--no-follow` — only show posts from your own timeline, hiding followed
//!   timelines and local "follow" commits.
//! * `--reverse` — show newest posts first (the default is oldest first).
//! * `--limit <N>` — show at most `N` posts.
//! * `--date-format <FMT>` — `strftime`-style format for post dates; defaults
//!   to `%Y-%m-%d %H:%M:%S` (`YYYY-mm-dd HH:MM:ss`). When set in the config
//!   file under `[list] date_format` it is used unless this flag is given, in
//!   which case the flag always wins.
//! * `--show-orphans` — keep replies whose original message is missing.
//! * `--format <FMT>` — output format: `table` (default) or `json`. JSON
//!   emits an array of posts with `id`, `source`, `kind`, `date`, `message`,
//!   `message_id`, and (for replies) `parent_id`. For received messages the
//!   `message` field holds the decrypted plaintext when it is available.
//! * `--fields <FIELDS>` — comma-separated columns for the table output.
//!   Defaults to `id,date,user,kind_char,message`; additional fields include
//!   `kind` (the kind name), `account` (SHA3 user id), `commit` (commit hash),
//!   `repo` (pull URL), `message_id` and `parent`. Columns are padded to the
//!   width of their widest value so the table aligns vertically.
//! * `--kind-post-char <C>` / `--kind-follow-char <C>` / `--kind-reply-char <C>`
//!   / `--kind-repost-char <C>` / `--kind-message-char <C>`
//!   / `--kind-key-char <C>` / `--kind-signed-char <C>`
//!   / `--kind-invalid-signed-char <C>` — the Unicode character used to render
//!   each message kind in the table (the `kind_char` field). Defaults are `💬`,
//!   `✚`, `⤷`, `🔁`, `✉` (message), `🔑` (key), `✹` (signed) and `✗`
//!   (invalid/unverifiable signature); the `[list]` config values
//!   `kind_post_char`, `kind_follow_char`, `kind_reply_char`,
//!   `kind_repost_char`, `kind_message_char`, `kind_key_char`,
//!   `kind_signed_char` and `kind_invalid_signed_char` are used when the flags
//!   are absent.
//! * `--user-char <C>` — the character prefixed to the user name/id in the
//!   `user` column (default `@`). The `[list] user_char` config value is used
//!   when the flag is absent.
//!
//! Signed posts are flagged in the table, distinguishing a **valid** signature
//! from an invalid or unverifiable one: the kind name becomes `post+signed`,
//! `follow+signed`, `reply+signed`, `repost+signed`, `message+signed` or
//! `key+signed` when the signature verifies, and `post+signed+invalid` (and so
//! on) when it does not. The `kind_char` column shows the signed character
//! (`✹`) followed by the kind character (e.g. `✹💬`) for a valid signature and
//! the invalid-signed character (`✗`) for an invalid or unverifiable one (e.g.
//! `✗💬`), so the kind is never lost. Validity is checked with the same
//! verification as `tl verify`; an author key that is not available locally is
//! imported automatically.
//!
//! Posts that `tl list` has not printed before are **new posts**, and a
//! horizontal line is drawn in the table separating them from the posts already
//! seen on previous runs. What has been printed is tracked per repository in a
//! `seen.txt` state file under the data directory (`<data>/state/seen-<repo>.txt`,
//! one message id per line, see [`seen`]), so each repository keeps its own
//! state and `tl list --repo <name>` never mixes repos. The very first run has
//! no split (everything is new) and marks the printed posts as seen. In the
//! default oldest-first order the line sits before the new posts; with
//! `--reverse` it sits after them. The `--no-new-posts-line` flag (or the
//! `[list] new_posts_line = false` config value) disables both the line and the
//! seen-state tracking.
//!
//! * `--color-<field> <SPEC>` — the color of a table column, as
//!   `foreground,background,modifier` (e.g. `red,yellow,bold` or
//!   `196,238,underline`). Colors may be named or a 256-color index; modifiers
//!   are `bold`, `dim`, `italic`, `underline`, `blink`, `reverse`, `hidden`,
//!   `strikethrough`. Applies to every field (`id`, `date`, `user`, `kind`,
//!   `kind_char`, `message`, `account`, `commit`, `repo`, `message_id`,
//!   `parent`). See [`color`].
//! * `--reply-indent <N>` — number of spaces to indent each reply nesting
//!   level in the table (default 2). The `[list] reply_indent` config value is
//!   used when the flag is absent.
//! * `--color-signed-char <SPEC>` — the color of the signed kind character
//!   (overrides the `kind_char` column color for signed posts).
//! * `--color-message-url <SPEC>` — the color used to highlight URLs found in
//!   the message column (default `bright_blue,underline`). The `[list]
//!   color_message_url` config value is used when the flag is absent.
//! * `--regex-message-url <REGEX>` — the regular expression used to match URLs
//!   inside the message column; every match is painted with the URL color
//!   (default `(https?|file)://[^\s]*[^\s.,;!?()]`, matching `http://`,
//!   `https://` and `file://` URLs without trailing punctuation). The
//!   `[list] regex_message_url` config value is used when the flag is absent.
//!   A malformed regex is reported before any post is listed.
//! * `--color-mention <SPEC>` — the color used to highlight user mentions
//!   inside the message column (default `bright_magenta`). The `[list]
//!   color_mention` config value is used when the flag is absent.
//! * `--regex-mention <REGEX>` — the regular expression used to match user
//!   mentions inside the message column; every match is painted with the
//!   mention color and, when it references a followed user whose sha3 id has
//!   an alias in the active repository, rewritten to that alias (default
//!   `@\w+`, i.e. a word starting with the user character). The `[list]
//!   regex_mention` config value is used when the flag is absent. A
//!   malformed regex is reported before any post is listed.
//!
//! Colors are emitted only when stdout is a terminal, unless overridden with
//! the global `--force-color` (always emit) or `--no-color` (never emit)
//! flags. Per-field colors can also be configured in the `[list] colors` map
//! and the master switch in `[list] color`.
//!
//! ### `post`
//!
//! Publishes a new post on the active repository's timeline by creating a
//! commit whose subject is the message. Files given with `--attach` are copied
//! into a dedicated `ATTACH/<post>/` folder inside the timeline and committed
//! in the same commit as the message, becoming the "content" of the post.
//!
//! ```text
//! tl post "hello world" --attach photo.jpg --attach notes.txt
//! ```
//!
//! Options:
//!
//! * `<MESSAGE>` — the post content (the commit message, required).
//! * `--attach <FILE>` — a file to attach to the post; may be repeated.
//! * `--sign` — sign the post, embedding the signature in the commit as a
//!   `gpgsig` header. The signing key is discovered from the active
//!   repository's private keyring (see `crypto`); a single key is used
//!   automatically, and `--signer` is only needed when several keys exist. The
//!   tool is `pqp` when only post-quantum keys exist and `gpg` when only
//!   OpenPGP keys exist; `--sign-tool` is required when keys of both types are
//!   present.
//! * `--signer <KEY>` — the key ID to sign with; required when the repository
//!   holds several keys (overrides the `[sign] key` config value).
//! * `--sign-tool <pqp|gpg>` — the signing tool; required when the repository
//!   holds keys of both types (overrides the `[sign] tool` config value).
//! * `--regex-mention <REGEX>` — the regular expression used to find user
//!   mentions in the post message. Every match is reverse-looked-up against
//!   the active repository's alias map; a match that resolves to a known alias
//!   is rewritten to the followed user's sha3 id (preserving the leading
//!   character as a prefix when present) so the commit stores the id, not the
//!   alias. Default `@\w+` (the same as the `tl list --regex-mention`
//!   default). The `[post] regex_mention` config value is used when the flag
//!   is absent. A malformed regex is reported before the post is committed.
//!
//! ### `verify`
//!
//! Verifies the signature of a post shown in `tl list`, identified by its
//! sequential id. The commit's `gpgsig` header is checked with the external
//! `pqp` tool — or `gpg` for OpenPGP signatures — (see [`sign`] and the `[sign]`
//! config section).
//!
//! For a repost, the verified content is the encapsulated original commit
//! stored under `REPOST/<commit>/original` (see the `repost` command): its
//! signature is checked exactly as if the original message itself were being
//! verified.
//!
//! When the author's public key is not present locally, `tl` looks for a
//! `PQPKEY` (or `PGPKEY` for OpenPGP signatures) file in the root of the
//! author's timeline, imports it into the repository-owned keyring under the
//! data directory (see [`keyring`]), and verifies against it — the user's
//! default `pqp` and `gpg` keyrings are never modified. OpenPGP-signed posts
//! are verified with the `gpg` binary from the `[sign] gpg_program` config.
//!
//! ```text
//! tl verify 3
//! ```
//!
//! Options:
//!
//! * `<ID>` — the sequential id of the post to verify.
//!
//! ### `reply`
//!
//! Posts a reply to a message shown in `tl list`, identified by its sequential
//! id. The reply's commit subject is `reply <parent-id> <text>`, where
//! `<parent-id>` is the unique id of the message being answered —
//! `sha3(repo_url):<commit>` — so that `tl list` can thread the reply directly
//! under its parent. The link prefix is hidden when the reply is displayed.
//!
//! ```text
//! tl reply 3 "thanks, that clears it up"
//! ```
//!
//! Options:
//!
//! * `<ID>` — the sequential id of the post to reply to (from `tl list`).
//! * `<MESSAGE>` — the reply content (the commit message, required).
//! * `--attach <FILE>` — a file to attach to the reply; may be repeated.
//! * `--sign` — sign the reply (see `post` for the key/tool discovery rules).
//! * `--signer <KEY>` — the key ID to sign with; required when the repository
//!   holds several keys.
//! * `--sign-tool <pqp|gpg>` — the signing tool; required when the repository
//!   holds keys of both types.
//!
//! ### `repost`
//!
//! Shares a message shown in `tl list` on your own timeline, identified by its
//! sequential id. The repost's commit subject is `repost <id> <text>`, where
//! `<id>` is the unique id of the shared message (`sha3(repo_url):<commit>`).
//!
//! The original message is encapsulated verbatim: its raw commit object — with
//! its `gpgsig` signature header, if any — is copied into
//! `REPOST/<commit>/original` inside the timeline and committed together with
//! the repost subject, so the shared content (and its signature) stays
//! verifiable forever. `tl verify` on a repost checks the signature of the
//! encapsulated original rather than the (possibly unsigned) repost commit.
//!
//! ```text
//! tl repost 4
//! ```
//!
//! Options:
//!
//! * `<ID>` — the sequential id of the post to repost (from `tl list`).
//! * `--sign` — sign the repost itself (see `post` for the key/tool
//!   discovery rules), embedded as a `gpgsig` header.
//! * `--signer <KEY>` — the key ID to sign with; required when the repository
//!   holds several keys.
//! * `--sign-tool <pqp|gpg>` — the signing tool; required when the repository
//!   holds keys of both types.
//!
//! ### `message`
//!
//! Sends an encrypted direct message to a followed user. The recipient is given
//! by their alias, their full SHA3 user id, or their pull URL. The message is
//! encrypted with the recipient's public key — looked up as a `PQPKEY` (or
//! `PGPKEY` for OpenPGP) file in the root of their followed timeline — using
//! the `pqp` or `gpg` binary from the `[sign]` config, base64-encoded, and
//! committed to a branch named with the recipient's SHA3 id inside your own
//! timeline with the subject `message <recipient-id> <ciphertext>`. The branch
//! is exchanged with the recipient by `tl sync`.
//!
//! ```text
//! tl message bob "did you see the announcement?"
//! ```
//!
//! Options:
//!
//! * `<USER>` — the recipient: a followed user's alias, SHA3 id, or pull URL.
//! * `<TEXT>` — the message content (required).
//! * `--attach <FILE>` — a file to attach to the message; may be repeated.
//!   Every attachment is encrypted with the recipient's public key (exactly
//!   like the message text) and stored in the message commit's tree under
//!   `ATTACH/<name>`, so no plaintext file is ever committed.
//!
//! The message is never stored in a commit subject of the main timeline
//! (`HEAD`); it lives only on the recipient's branch, encrypted. To let `tl
//! list` show you your own words later (you have no private key for the
//! recipient's message), the plaintext is cached outside the repository (see
//! [`cache`]); the timeline itself never carries plaintext. A message cannot
//! be sent to a user you do not follow, and sending fails if the recipient
//! publishes no `PQPKEY`/`PGPKEY` in their timeline. Secret keys are never
//! stored in any repository — the recipient imports their private key into the
//! repository-owned keyring manually (see [`keyring`]).
//!
//! **Warning:** the ciphertext is committed to the timeline, which is public —
//! anyone who clones your timeline can read the encrypted message. The
//! confidentiality of a message therefore rests entirely on the strength of
//! the encryption, so choose a strong recipient key. Both post-quantum PQP
//! (ML-DSA / ML-KEM) and classic OpenPGP (via `gpg`) encryption are available;
//! post-quantum is preferred.
//!
//! ### `reset`
//!
//! Discards any dirty files in the active repository's timeline by running
//! `git reset --hard`, resetting the index and working tree to the last commit.
//! Use it to recover from a partially applied follow or other uncommitted
//! changes.
//!
//! ```text
//! tl reset
//! ```
//!
//! `reset` has no options of its own.
//!
//! ### `search`
//!
//! Finds posts whose text matches a pattern, scanning the active repository's
//! timeline, every followed timeline and the direct-message branches. By
//! default the pattern is a glob — `*` matches any run of characters and `?`
//! a single character — matching any substring of a post's text; with `--regex`
//! it is a regular expression instead. Direct messages are matched against
//! their plaintext (decrypted, or read back from the internal cache), never
//! against the ciphertext committed to the branch; a message whose plaintext
//! is not available matches nothing.
//!
//! ```text
//! tl search "hello*"
//! tl search --regex "h.llo w.rld"
//! ```
//!
//! Options:
//!
//! * `<PATTERN>` — the glob (or regular expression with `--regex`) to match.
//! * `--regex` — treat `<PATTERN>` as a regular expression instead of a glob
//!   (the `[search] regex` config value is used when the flag is absent).
//!
//! Matches are printed in the same table format as `tl list`, with their
//! sequential ids, so a result can be passed to `tl show`, `tl reply` or
//! `tl repost`.
//!
//! ### `show`
//!
//! Prints the details of a single post identified by the sequential id shown by
//! `tl list`. The output covers the post's content and its metadata: the
//! message kind, the timeline it came from, its date, author, account (the
//! SHA3 user id of its repository), the repository pull URL, the commit hash,
//! the unique message id, and kind-specific details — the followed URL of a
//! `follow`, the parent of a `reply`/`repost`, the recipient of a `message`,
//! and the published key of a `key`. A direct message also reports its
//! encrypted payload, its plaintext, and where the plaintext came from
//! (`cache` for sent messages, `decrypt` for received ones). The command
//! additionally reports whether the message is signed, whether its signature
//! verifies (the same check `tl verify` performs, including for reposts, which
//! verify their encapsulated original), and prints the raw `gpgsig` signature
//! of signed messages.
//!
//! ```text
//! tl show 17
//! ```
//!
//! Options:
//!
//! * `<ID>` — the sequential id of the post to show (from `tl list`).
//!
//! ### `sync`
//!
//! Updates the active repository's timeline with new messages. First it pulls
//! new commits from the repository's pull URL (so posts published elsewhere are
//! mirrored locally), then it runs `git submodule update --init --remote` to
//! fetch the newest commits from every timeline it follows, and finally it
//! exchanges direct messages with every followed user: it fetches the branch
//! named with your own SHA3 id from each followed timeline (pulling messages
//! they addressed to you) and pushes the branch named with each followed user's
//! SHA3 id (delivering messages you sent them).
//!
//! ```text
//! tl sync
//! ```
//!
//! The pull step is skipped gracefully when the remote does not yet have any
//! commits, and a failed message-branch exchange is reported as a warning
//! without aborting the rest of the sync. `sync` has no options of its own.
//!
//! ### Global options
//!
//! * `--config <PATH>` — override the path to the configuration file.
//! * `--data <PATH>` — override the directory that holds the repositories.
//! * `--repo <NAME>` — the repository to operate on; defaults to the first
//!   created.
//! * `--no-color` — never emit ANSI color codes, even when stdout is a
//!   terminal.
//! * `--force-color` — always emit ANSI color codes, even when stdout is not a
//!   terminal.
//! * `--help` — print help information.
//! * `--version` — print version information.
//!
//! ## Configuration
//!
//! The configuration file lives at `$XDG_CONFIG_HOME/tl/tl.toml` (or
//! `~/.config/tl/tl.toml`). See [`config`] for the schema. A sample file is
//! shipped at `config/tl.toml.sample` in the repository. The `[sign]` section
//! configures the `pqp`/`gpg` program paths, the default signing key and the
//! default signing tool.
//!
//! Every command-line option is also available as a config-file key, with the
//! precedence **CLI flag > config file > built-in default**. Sections:
//!
//! * top-level `default_repo` and `data_dir`
//! * `[repo.<name>]`: `pull_url`, `push_url`, `following` (sha3 user id →
//!   repository URL) and `aliases` (sha3 user id → display alias) — one section
//!   per repository
//! * `[create]`: `pull_url`, `push_url`
//! * `[list]`: `limit`, `no_follow`, `reverse`, `format`, `fields`,
//!   `date_format`, `show_orphans`, `new_posts_line`, kind chars (including
//!   `kind_message_char` and `kind_key_char`), `user_char`, per-field `colors`,
//!   `color`, `color_signed_char`, `reply_indent`, `color_message_url`,
//!   `regex_message_url`, `color_mention`, `regex_mention`
//! * `[post]`: `sign`, `regex_mention`
//! * `[reply]`: `sign`
//! * `[repost]`: `sign`
//! * `[search]`: `regex`
//! * `[discover]`: `depth`, `limit`
//! * `[sign]`: `program`, `key`, `gpg_program`, `tool`
//!
//! ## Storage layout
//!
//! ```text
//! $XDG_DATA_HOME/tl/
//! ├── cache/                 # data that must never be committed
//! │   └── messages/          #   plaintext of sent direct messages
//! ├── keyring/              # keys managed by tl
//! │   ├── gpg/              #   public OpenPGP keys imported from followed timelines
//! │   ├── pqp/              #   public post-quantum keys (keyring-path for `pqp`)
//! │   └── private/          #   private keys imported by the user (never in a repo)
//! │       ├── gpg/          #       OpenPGP private keyring
//! │       └── pqp/          #       post-quantum private keyring
//! └── repos/
//!     └── <name>/              # one folder per repository
//!         └── timeline/        # the repository timeline (a git repository)
//!             ├── FOLLOW/      # submodules of the users you follow
//!             │   └── <sha3-url>/  # one folder per followed user
//!             ├── ATTACH/<post>/   # files attached to a post
//!             ├── REPOST/<commit>/ # encapsulated original of a repost
//!             │   └── original    # the raw shared commit object
//!             ├── PUBKEY           # your public key (published via `tl crypto`)
//!             ├── PQPKEY           #   post-quantum copy of the public key
//!             └── PGPKEY           #   OpenPGP copy of the public key
//! ```
//!
//! Direct messages are stored on git branches inside the timelines, never in
//! the mainline commits: your own timeline keeps a `refs/heads/<sha3-of-user>`
//! branch per followed user (messages you sent them), and each followed
//! timeline keeps a `refs/heads/<your-sha3>` branch with messages addressed to
//! you.
//!
//! ## Format
//!
//! * User identity: SHA3-256 hex digest of the repository pull URL (64 chars).
//! * Repository names are human-friendly aliases for the user id.
//! * Message kinds: a commit subject starting with `follow ` is a [`git::PostKind::Follow`],
//!   a `reply <id> <text>` subject is a [`git::PostKind::Reply`], a
//!   `repost <id> <text>` subject is a [`git::PostKind::Repost`], a
//!   `message <id> <payload>` subject is a [`git::PostKind::Message`], a
//!   `key <key-id>` subject is a [`git::PostKind::Key`], and anything else is
//!   a [`git::PostKind::Post`].
//! * Unique message ids: `sha3(repo_url):<commit>` — see [`git::message_id`].
//!   Replies and reposts reference their original message by this id in the
//!   commit subject.
//! * Direct messages: a `message <recipient-id> <payload>` commit on the
//!   `refs/heads/<recipient-id>` branch of the sender's timeline; the sender's
//!   plaintext is cached under `cache/messages/` and never committed.
//! * Public keys: `PUBKEY` (plus the format-specific `PQPKEY`/`PGPKEY`) at the
//!   timeline root, committed with a `key <key-id>` subject.
//! * Repost encapsulation: `REPOST/<commit>/original` stores the raw commit
//!   object of the shared message, so its signature stays verifiable.
//! * Git log format for posts: `%H\x1f%an\x1f%aI\x1f%s` (commit, author, ISO
//!   8601 date, subject).
//!
//! ## License
//!
//! MIT — see `COPYING` in the repository root.

pub mod cache;
pub mod cipher;
pub mod color;
pub mod commands;
pub mod config;
pub mod git;
pub mod ids;
pub mod keyring;
pub mod paths;
pub mod seen;
pub mod sign;
pub(crate) mod util;
