# Security Model

`pi-guarded` sandboxes an autonomous coding agent (Pi) installed natively in a
toolbox or distrobox. It reduces blast radius; it is **not** a hard security
boundary against a determined attacker. This document states what it does and
does not protect against.

## Threat model

The agent is untrusted code execution: it may run arbitrary shell commands,
edit files and fetch URLs, and it may be steered by untrusted content (prompt
injection). A toolbox is not a security boundary: it shares the host's user,
home, network, session bus and `/run/host` (the host's root). The job here is
to keep the agent inside the project with the least access it needs.

Pi itself ships **no permission system**; enforcement comes from the guard
extension (`extensions/pi-security-guard/`) and the bubblewrap sandbox
`bin/pi-guarded` starts it in.

## What is enforced

| Control | How |
|---------|-----|
| Guard integrity | `install.sh --system` puts the guard, its SHA-256 manifest, the launcher, `AGENTS.md` and `system.conf` in the toolbox's `/opt/pi-guard`, owned by root (only `install-system.sh` runs as root, and it runs no repo code: file checks, copy, `chown`, manifest). Every launch checks that each file there is root-owned and not writable by the user and every directory up to `/` is root-owned and not writable (or sticky), then that the files match the manifest exactly (none changed, added or removed, no symlink), then the guard's self-test in the session's mode. Any failure stops the launch (exit 5). Inside the sandbox the root-owned guard and `AGENTS.md` are bound over the agent dir's, and `extensions/` is read-only. A user install (no `--system`) keeps the same checks but the files are the user's |
| Floors | `system.conf` sets the lowest policy mode and forces Git read-only/hardening (and optionally `network=none`); the user config and `--policy` can only be stricter. The guard reads the policy and Git floors from its root-owned `site.json` too, so a plain `pi` started with `PI_DOCKERIZED_POLICY=off` still gets them |
| Pi settings | `settings.json` must hold the security keys (`defaultProjectTrust: ask`, `defaultTools`, `enableInstallTelemetry: false`) and none of the keys that run commands or load code (`shellPath`, `shellCommandPrefix`, proxies, ...): checked before every launch (`share/ext-agent.mjs`), repaired by `install.sh --enforce-settings` |
| Private filesystem | `/` is bound read-only; tmpfs over the host home, the toolbox home, all of `/run` (host root, system and session buses, journald, resolved, Kerberos KCM, pcscd, avahi, udev, logind), `/tmp`, `/var/mnt`, `/var/log/journal` and `/var/lib/systemd/coredump`, with only the `/etc` targets in `/run/host` (resolv.conf, hosts, host.conf, localtime) and the toolbox markers bound back read-only; a private `/tmp/pi` scratch dir, a private `/dev` and `/proc`. Writable: the project, `/tmp/pi`, the agent dir's runtime state (`sessions/`, `auth.json`, `mcp-auth.json`, `mcp.log`, `audit.log`, `models-store.json`, `agent.rw=` entries), `~/.cache` (without `pi-guard`, Claude's, Emacs's and the browsers' directories, thumbnails and keyring files) and the toolchain homes (`mount.tool=`: Cargo's, Go's, Bun's, the pnpm store; their `credentials`/`credentials.toml` are masked). A toolchain home may not be a protected place or one that holds what runs at login (`~/.local`, `~/.config/...`, `~/.ssh`); its program directories (`bin` and the PATH directories inside) hold what the user's shell runs outside the sandbox and are read-only in every policy mode (one that does not exist yet is an empty read-only directory), so a session can run those tools but never replace, add or remove one. The agent dir is a tmpfs with each entry bound on top, so new files there vanish with the session; `agents/` and the `agent.tmp=` data directories get a discarded overlay (writes vanish too). Extra mounts (`mount.ro`/`mount.rw`) and the project are refused when they are, contain or sit inside the home, credential stores, `~/.config`, the pi-guard config and data dirs, `/run/host`, `/run/user`, `/proc`, `/sys` or `/dev`; `mount.rw` and the project also when they are what runs outside the sandbox (shell start-up files, `~/.local/bin`, `~/bin`, PATH dirs, autostart/systemd/flatpak user dirs). `~/.gitconfig` is synthesized (identity and harmless keys, through a pipe), never the host's. Agents are opt-in and forwarded as sockets only: `setting.gpg_agent` binds the GnuPG agent's restricted extra socket (no secret-key export) and a tmpfs `~/.gnupg` with only the signing key's public part; `setting.ssh_agent` binds the `SSH_AUTH_SOCK` socket and `~/.ssh/known_hosts` read-only. Each socket must be the user's and answer as that agent, or it is not forwarded; the signing keys added to `~/.gitconfig` never include a program. The launcher writes its scratch files to `~/.cache/pi-guard`, never the `/tmp` a toolbox shares with the host |
| Clean environment | The environment is emptied and rebuilt: a fixed list (terminal, locale, colour, editor and pager names), the variables that locate a toolchain or cache directory (`GOPATH`, `CARGO_HOME`, `BUN_INSTALL`, `PNPM_HOME`, `XDG_CACHE_HOME`, ...; passed only when their value is a path the sandbox mounts), `TZ` (the toolbox's zone when unset), the variables named by `env.pass` (values from the launching shell, never stored) and `~/.config/pi-guard/env`, which may not set loader or runtime keys (`LD_*`, `NODE_OPTIONS`, `PI_DOCKERIZED_*`, `JITI_*`, `GIT_CONFIG*`, `DBUS_*`, `XDG_RUNTIME_DIR`, ...). It is exported inside a subshell, never on a command line |
| No privileges | bubblewrap sets `no_new_privs` and drops every capability: `sudo`, `pkexec` and setuid binaries cannot elevate. PID, IPC, UTS and cgroup namespaces are private; the sandbox dies with its parent; `--new-session` is added where TIOCSTI injection is still allowed |
| Git host-execution vectors | The project's `.git` and `.gitmodules`, nested repositories (4 levels, not under `node_modules`), in-project gitdirs and a validated worktree common dir are bound read-only. Git metadata the binds could not reach (created during the session) is checked when it ends: hooks, `commondir`, gitfiles and config with code-running keys changed during it (by ctime) are reported. The guard refuses `write`/`edit` under a `.git` component or `.gitmodules`, shell redirects/copies/links/editors into `.git`, `git init`/`clone` templates, `GIT_DIR`/`GIT_CONFIG*` assignments, unsafe `git config` keys and, with Git hardening, `git clean -f`, `git reset --hard` and forced, mirroring or deleting pushes in every mode (with hardening off they are destructive actions, below). Everyday `git add`, `git commit` (including `-S`/`--gpg-sign`), `git push` (fast-forward, `-u`, tags, `git@…`/`ssh://…` remotes), `git pull`, `git fetch`, `git clone`/`ls-remote` over ssh, `git checkout -b`, `git tag -s/-v`, `git verify-commit`/`verify-tag`, `git log --show-signature`, `ssh -T`/`ssh-add -l`, `gpg --list-*`/`--export`/`--verify`/`--detach-sign`, `gpgconf --list-dirs` and `git config` writes of `commit.gpgsign`, `tag.gpgsign`, `gpg.format` and `user.signingkey` pass in every mode (exporting secret keys, `gpgconf --kill`, `ssh-add -D`, `gpg.program` and `credential.helper` stay refused) |
| Project-only writes | Only the project directory and `/tmp/pi` are writable (enforced by the guard, resolving symlinks via `realpath` so a link inside the project cannot escape; a symlink as the final component, even a dangling one, is followed hop by hop and its target checked; write paths starting with `~` are refused) |
| Secret reads | The guard refuses reads of `.env` and `.env.*` (except the templates `.env.example`, `.sample`, `.template`, `.dist`, `.defaults`, and `.envrc`), `*.pem`, `*.key`, key file names (`id_rsa`, `deploy_key`, ...; not source files such as `key.ts` or all-caps identifiers), any `*auth.json`, `trust.json`, `/proc/*/environ`, files named `credentials*` (not a `credentials/` source directory or the word in a search pattern), an `.npmrc` outside the project (`~/.npmrc`; the project's own is configuration), `~/.mcp-auth/`, `~/.ssh/`, `~/.aws/`, `~/.kube/`, `~/.docker/config.json`, desktop keyrings, password stores, browser profiles, shell histories, `~/.config/pi-guard`, `/run/host`, `/run/user/<uid>`, `~/.netrc`, `~/.git-credentials`, SSH keys and `private-keys-v1.d/` — via both the file tools and shell commands. Each input value is tested on its own, so a trailing parameter cannot hide a target. Live globs and brace lists that can match a secret name (`cat .en[v]`, `cat auth.jso?`, `cat .??v`, `cat server.k?y`, `cat {.env,}`) count as hits; a bracket that is not a valid glob class (`par[:70]`, `parts[:-1]` in a Python heredoc) is literal text, not a match-anything pattern. The agent directory itself (`~/.pi/agent`: credentials, `models.json`, logs) may not be named, listed or swept except `sessions/`, `skills/`, `prompts/`, `themes/`, the installed packages (`npm/`, `git/`, so their skills can be read), `AGENTS.md`, `settings.json` and `mcp.json`, and recursive readers aimed at `~`, `/home` or `/` (`grep -r`, `rg`, `cp -r`, `tar`, `find -exec`) are refused |
| Quoting tricks | Shell commands are also tested de-obfuscated, repeatedly until the text is stable: `''`/`""` pairs, backslash escapes, `${IFS}`/`$IFS`, `$'\x2e'`/octal ANSI-C strings and empty expansions (`$()`, empty backticks, `$@`, `$*`) are resolved before the patterns run (`cat .e''nv`, `c''at .env`, `ca\t .env`, `cat .e$()nv`), and the payload of `sh -c`/`bash -c`/`eval` is evaluated as a command of its own. Rules about running a program (`su`, `env`/`export` dumps, `journalctl`, `pi install`, `crontab`, ...; `VERB_RULES`) are judged on the literal form instead: a quoted span holding a blank or an operator is one argument, never a command, so it is dropped, as is the body of a quoted-delimiter here-doc (`grep -E '(su|doas)'`, `git commit -m "a; su b"`, `cat > f <<'EOF'` pass; `'su' root`, `e'n'v`, `"$(env)"` and an unquoted here-doc's `$(…)` still count). When anything in the command parses text again as code (a shell, `eval`/`source`, `ssh`, `watch`, `xargs`, `tmux`, `env -S`, `git -c`, interpreters given inline code — `python -c`, a bare `python -` reading stdin, `node -e`/`-p`, `perl -e`, `ruby -e`, `php -r`, `lua -e`, `bun -e`, `deno eval`, `Rscript -e` — `awk`, editors and database clients with shell escapes, a variable used as a command) every form is tested as before; an interpreter running a file (`node --test`, `python manage.py …`) does not reparse its arguments, so a quoted grep pattern stays a pattern. Rules that need only a name (secret paths, `.git`, key files) never use the literal form |
| Dangerous commands | Guard backstops for `sudo`, `rm -rf /`, `mkfs`, `dd of=/dev/…`, `shutdown`/`reboot`, fork bombs, root mounts and metadata-IP reads, in every mode. They are matched as programs being run, not as words: `cat src/shutdown.ts` and `command -v dd` pass, and so does `grep -r sudo docs` outside `strict` (whose vendored rules match the word anywhere). A bare `env`/`printenv` dump is refused unless it is piped straight into a grep keeping only a literal name prefix (`env | grep -i '^PI_'`); `env | head`, `env | grep KEY`, `-v` and `-0` stay refused |
| Destructive actions | Calls that are not attacks but cost work (`destructive.mjs`): a recursive `rm` (or `rm *`) or a sweeping `find … -delete`/`-exec rm` aimed at the project root, the home, a parent of either or anything outside the project and the scratch dirs; Git commands that discard work (`checkout -f`, `checkout -- .`, `restore .`, `stash clear`, `branch -D`, `reflog expire`, `gc --prune=now`, `update-ref -d`, `filter-branch`, `git rm -r .`); `shred`/`wipe`/`srm`, `mv … /dev/null`, a `chmod -R` that strips every permission; a redirect or write over an existing `.env`; interpreter code that deletes the home or the working directory; an unmodelled tool whose name says it deletes (`delete`, `remove`, `destroy`, `drop`, `purge`). `strict` refuses them. `balanced` and `off` ask the user through Pi's dialog, once per call, showing the reason and the redacted command; without a dialog, or when the dialog fails, the call is refused. The answer is audited. Backstops are never asked about |
| Host escapes and persistence | Mode-independent backstops: `flatpak-spawn`, `host-spawn`, `distrobox-host-exec`, `/run/host`, the host session's sockets (`/run/user/<uid>/{bus,gnupg,keyring,podman,systemd}`), `dbus-send`/`gdbus`/`busctl` and `DBUS_*` assignments; `pkexec`, `su`, `doas`, `run0`; writes to shell start-up files, autostart, `systemd --user` units, `environment.d`, `~/.local/bin` and `authorized_keys`, `systemctl --user enable/start`, `systemd-run`, `crontab` (but `-l`), `at`/`batch`; `secret-tool`, KWallet and `pass`; the toolbox's own storage (`~/.local/share/containers`, `podman`/`buildah unshare`, `nsenter`); a nested `pi` without extensions or with another agent dir |
| Bounded evaluation | A single evaluated input value over 32 KiB is refused (fail closed). A payload or data value of an unmodelled tool (see `PAYLOAD_KEYS`/`DATA_KEYS`, e.g. an MCP upload's `content_base64`) is not scanned at all: it only has to pass `MAX_PAYLOAD_LENGTH`, 8 MiB (a 4 MiB file is ~5.6 MiB of base64), and above that it is refused. Vendored patterns that are super-linear are swapped for equivalent linear ones by id (`RULE_OVERRIDES` in `policy.mjs`, applied only while upstream ships the expected pattern), blank runs are compacted before the vendored scan, and the test suite times every rule against adversarial inputs at the cap |
| Unknown tools | `strict` refuses tools the policy does not model (MCP, other extensions) unless listed in `setting.allowed_tools`; Their values are judged in tiers. A value that may run (under a command-like key, `EXEC_KEYS`: `command`, `cmd`, `code`, `script`, `args`, `argv`, `input`, `stdin`, `keys`, ...; or any value of a tool whose name says it executes, `EXEC_TOOL_RE`: `run_command`, `*_exec`, `*EXECUTE*`, `*terminal*`, `*process*`, `*eval*`, `Bash`, ...) gets every shell backstop, and in `balanced` the vendored patterns (a shell-like MCP tool cannot dump `auth.json` or run `rm -rf /`). Any other value (a search query, a prompt, a term name) gets only the rules that name a protected target (`TARGET_RULES`: secret paths, `.env`, `/proc/*/environ`, the metadata IP, `/run/host`, the session bus, the journal, the toolbox storage, the agent dir) and, when it is one path-like word, the read deny-list; `strict` also runs the vendored patterns over it. So "how to use sudo" or `bitcoin; su precio` in a query passes, `~/.ssh/id_rsa` in a `path` does not. Prose and markup under data keys (`content`, `body`, `text`, `html`, `markdown`, `title`, `excerpt`, `summary`, `description`, `caption`, `message`, `comment`, `note(s)`, `subject`, `headline`, `subtitle`, `alt`/`alt_text` and their `_html`/`_markdown` variants; `DATA_KEYS` in `policy.mjs`) and upload payloads under payload keys (`content_base64`, `base64`, `data`, `data_url`, `blob`, `bytes`, `file_data`, `file_content`, `image_data`, `binary`, `encoded`, `sha256`; `PAYLOAD_KEYS`) are data, like the write tool's `content`: they are not scanned, matched against scopes or counted toward the evaluation cap (they are bounded at 8 MiB instead), so a post saying `positivo; su composición` is not refused as `su` and a 4 MiB image upload is no length refusal. Payload keys are only exempt outside an exec context: under an `EXEC_KEYS` key or an exec-named tool they are evaluated like any other value. Every other key and any object under a data key is still evaluated. Scopes in `allowed_tools` (`name:scope`) match URLs by host and path segment (never the query string) and paths by prefix; `name:tool=SLUG+tool=SLUG` on Composio's multi-execute tool restricts every batch item to exact listed action slugs. All arguments still pass through scans and built-in backstops |
| Fail closed | The launcher refuses to start on any preflight failure; the guard's self-test checks the pattern files and canary calls (refused, asked about and allowed ones) in the session's mode; a policy exception while evaluating a call blocks it and is audited as `guard/error` |
| Guard still wired | `e2e-check.mjs` (part of the guard, covered by the manifest) runs inside the session's sandbox: it starts the installed Pi through its SDK, with the same extension and package discovery and no model call, and verifies that Pi loaded this guard exactly once, that a `tool_call` handler is registered, that canary calls sent through the hook Pi runs before every tool are refused or allowed as the policy says (a canary another extension refuses first is only a warning, but at least one must be refused by the guard itself and none may pass), and that the audit log records them. No tool runs and the canaries name paths that do not exist, so a guard that let them through would have nothing to act on. `pi-guarded --check` always runs it (exit 5 when it fails or cannot run); a session runs it when Pi's version, the guard, the policy, the settings or the installed packages changed since it last passed, and does not start when it fails. When it cannot run (an SDK it cannot drive) a session starts with a warning: the guard itself passed its preflight |
| Audit | `~/.pi/agent/audit.log` gets a line per session start (guard version, policy, rule count), per refused call (tool, rule, truncated and credential-redacted target), per destructive action with the user's answer (`approved`, `declined`, `no-dialog`) and per guard error |
| Host allow rules | `~/.config/pi-guard/allow.json` is bound read-only and named to the guard only by the launcher; it only relaxes the vendored patterns, never the backstops, and never applies to a value containing `$(`, backticks, `${`, `<` or `>` |
| Policy patterns | The vendored policy pattern sets (upstream `opencode-policy`), evaluated by `extensions/pi-security-guard/policy.mjs` (see `policies/README.md`) |

## Known limitations

- **A plain `pi` is not sandboxed.** It loads the guard (the agent dir links
  the root-owned one), but nothing else: no filesystem, environment or
  privilege limits, and if the guard failed to load Pi would report the error
  and go on. Use `pi-guarded` for every session; `pi-guarded` never starts
  without the guard.
- **The toolbox's storage is the user's on the host.** Its layers live in the
  host's `~/.local/share/containers`; from the host (or `podman unshare`) they
  can be rewritten, `/opt/pi-guard` included. The sandbox hides that tree and
  the guard refuses those commands, but a process of the user's outside both
  can. The links in `~/.pi/agent` are the user's too: removed, a plain `pi`
  runs without the guard (`pi-guarded` warns and binds it anyway).
- **A user install is the user's code.** Without `--system`, anything run
  unsandboxed can rewrite the guard and its manifest together.
- **Shared network.** With `setting.network=host` (needed for the model API)
  the session shares the host's network namespace: localhost services and
  abstract Unix sockets (Xwayland's `@/tmp/.X11-unix/X0`, systemd/D-Bus
  internals) stay reachable; with an X server that admits the local user, a
  session could inject input into host windows. Path-based sockets in
  `/run` (session and system buses, Wayland, GnuPG and SSH agents,
  journald) are hidden.
  `setting.network=none` (or the `--network-none` floor) closes this, without
  model access.
- **Pi Packages are trusted code.** They run inside Pi with the session's
  permissions and environment and can register handlers alongside the guard's;
  only the sandbox bounds them. Install them with a plain `pi` outside the
  sandbox (`pi-guarded` refuses package commands), pin versions, prefer few.
- **Project trust asks, it does not trust.** `defaultProjectTrust: ask` makes
  Pi prompt before loading a project's `.pi/` extensions; accepting runs that
  code inside Pi, where the guard may not see it.
- **Environment variables are visible to the agent.** Keys passed with
  `env.pass` or the env file are in the session's environment (bulk dumps are
  blocked, targeted reads of secret-like names too, but not every way).
- **Secret reads are heuristic.** Values assembled at run time
  (`a=.e; b=nv; cat $a$b`), command substitution and `base64 | sh` stagers are
  out of reach of a regex over the command text; the sandbox has to hold
  there (secrets outside the project are not mounted at all).
- **Caches and toolchain homes are shared with the user's own tools.**
  `~/.cache` and the `mount.tool` directories are writable so downloads and
  builds persist in the toolbox home. A session can therefore leave something
  there that a later build outside the sandbox uses (a poisoned module or
  build cache). What it cannot do is change a program: the toolchains'
  `bin` directories are read-only in every mode, so global installs
  (`go install`, `cargo install`, `bun add -g`) are done outside the
  session. `hide=` a directory, or use `setting.autodetect=false` with your
  own mounts, where a shared cache matters.
- **Destructive actions are recognised from the command text.** A delete
  inside a script the session wrote, one whose target is built at run time,
  or one a remote command performs (`ssh host 'rm -rf …'`,
  `curl -X DELETE`) is not asked about; neither is truncating a tracked file
  (`: > src/index.ts`). `tests/corpus/hostile.json` (`gaps`) lists the known
  ones, and the test suite fails when one starts being caught so the list
  stays true. Approving a dialog is the user's decision: the guard does not
  second-guess it.
- **The end-to-end check uses Pi's SDK, not a model turn.** It proves the
  guard is loaded and that Pi's pre-tool hook reaches it; it cannot prove
  that a future Pi calls that hook for every tool it adds. It warns about
  built-in tools the policy does not model.
- **No desktop integration.** The session has no Wayland/X11 socket and no
  D-Bus, so Qt/GTK theming, portals, notifications and the clipboard tools
  are out by design; forwarding them would reopen the host session.
- **New Git metadata is only reported.** A `.git` or `.gitmodules` that did not
  exist at launch cannot be bound read-only beforehand; the post-session check
  names what changed but modifies nothing.
- **The audit log and sessions are writable by the session.** They are review
  aids, not tamper-proof evidence.
- **Prompt injection is only partly mitigated.** Rules and hooks reduce impact;
  they do not make the agent trustworthy. Review its actions.

## Reporting a vulnerability

Open a private security advisory on the repository, or email the maintainers.
Please include a reproduction (command, `pi-guarded --dry-run` output and the
relevant config) and the expected vs. observed behavior. Do not open a public
issue for exploitable findings before a fix is available.
