# Blueprint — the sandbox (`build_bwrap_args` and around it)

Part of the [Architecture Blueprint](../ARCHITECTURE_BLUEPRINT.md). The
launcher steps before the sandbox are in [LAUNCHER.md](LAUNCHER.md); the
SSH/GnuPG/passwd workarounds, read-only git and dotenv masking are in
[SANDBOX-EXTRAS.md](SANDBOX-EXTRAS.md). Line numbers refer to
`bin/pi-guarded` unless stated.

## 1. Building the `bwrap` command — `build_bwrap_args` (`:2619`) — `[CORE]`

Exact emission order. bwrap applies mounts in that order and the last one wins:

| # | `bwrap` flags | Source → destination | What / why |
|---|---|---|---|
| 1 | `--ro-bind / /` | toolbox root | The whole system read-only: binaries, `/usr`, `/etc`, `/opt/pi-guard` |
| 2 | `--dev /dev` | bwrap's minimal devtmpfs | No block devices or GPU |
| 3 | `--proc /proc` | new procfs of the pid ns | Only sandbox processes are visible, and no foreign `/proc/<pid>/environ` |
| 4 | `--unshare-pid --unshare-ipc --unshare-uts --unshare-cgroup-try` | namespaces | PID, SysV IPC and POSIX mq, hostname and cgroup isolated |
| 5 | `--hostname pi-guarded` | uts | Identifies the session |
| 6 | `--die-with-parent` | | `PR_SET_PDEATHSIG`: if the launcher dies, the sandbox dies |
| 7 | `--cap-drop ALL` | | No capabilities inside the userns. bwrap always sets `no_new_privs` |
| 8 | `--unshare-net` | only with `NETWORK=none` (`:2630`) | No network. By default the network is the toolbox's, which is the host's |
| 9 | `--new-session` | only if `/proc/sys/dev/tty/legacy_tiocsti` ≠ 0 (`:2633`) | Prevents keystroke injection through `TIOCSTI` |
| 10 | `--tmpfs` × (`HIDDEN_ALWAYS` + `HOST_HOME_REAL` + `HOME_REAL` + `hide=` dirs) | (`:2638-2657`) | Hide host, home, `/run` and `/tmp`. Recorded in `HIDDEN_DIRS`. `hide=` files go to `HIDE_FILES` (masked at the end) |
| 11 | `--dir /tmp/pi --perms 0700 --dir /run/user/<uid>` | (`:2660`) | Scratch dir; `XDG_RUNTIME_DIR` with 0700 (GnuPG refuses a looser one) |
| 12 | `--symlink /usr/share/zoneinfo/<TZ> <target of /etc/localtime>`, or `bind_host_file` (`:1910`) for each `/etc/*` pointing to `/run/host/*` (`:2666-2682`) | Toolbx `/etc/resolv.conf`, `hosts`, `localtime`… | DNS, hosts and the time zone keep working under the `/run` tmpfs. A target the host replaced (0 links) is bound from a copy in `STATE_DIR/host-etc/` |
| 13 | `--ro-bind` × `RUN_KEEP` | (`:2684-2686`) | Toolbox markers |
| 14 | `add_ssh_config_binds` (`:1928`) | copies in `STATE_DIR/ssh-config/` → files included by `/etc/ssh/ssh_config` | [SANDBOX-EXTRAS.md §1](SANDBOX-EXTRAS.md) |
| 15 | `add_passwd_bind` (`:1806`) | `STATE_DIR/passwd` → the real target of `/etc/passwd` | [SANDBOX-EXTRAS.md §1](SANDBOX-EXTRAS.md) |
| 16 | `add_agent_binds` (`:1770`) | SSH and GPG sockets, `known_hosts`, `~/.gnupg` | [SANDBOX-EXTRAS.md §1](SANDBOX-EXTRAS.md) |
| 17 | `--tmpfs ~/.pi/agent` + per-entry binds | (`:2700-2745`) | [§2](#2-the-agent-dir--agent-specific) |
| 18 | system mode: `--tmpfs extensions/`, the user's other extensions RO, `--ro-bind /opt/pi-guard/guard …/pi-security-guard`, `--ro-bind /opt/pi-guard/AGENTS.md`, `--remount-ro extensions/` | (`:2747-2766`) | The root-owned guard is the one Pi discovers, whatever the agent dir holds |
| 19 | `hide=` inside the agent dir, again | (`:2768-2795`) | The binds above brought the entries back: hidden on top (a writable entry's dir an empty tmpfs, another an empty read-only one, a file masked). Hiding the agent dir, `settings.json`, `AGENTS.md` or the guard is `die 2` |
| 20 | `--ro-bind-data 9 $HOME/.gitconfig` | fd 9 (synthesized gitconfig) | [§5](#5-environment-exec_clean-and-file-descriptors) |
| 21 | `add_home_mounts` (`:2333`) | `MOUNT_MODE` sorted (parent before child) | [§3](#3-home-mounts--add_home_mounts-2333-mounted_mode-2596-sandbox_visible-2606--core--parity-check) |
| 22 | `add_git_ignore` (`:3015`) | `STATE_DIR/gitignore` → `$HOME/.config/git/ignore` | Copy of the global gitignore (max 256 KiB) |
| 23 | `--ro-bind ~/.config/pi-guard/allow.json` | (`:2805-2808`) when it exists | The guard's extra allow rules, named by `PI_DOCKERIZED_ALLOW_FILE` |
| 24 | `--bind ~/.local/state/pi-guard` | (`:2810-2817`) only an owned directory, not a symlink, canonical | The audit log: the only writable part of `~/.local/state` |
| 25 | `--bind $PROJECT $PROJECT` | (`:2822`) | The project, read-write |
| 26 | `reapply_inside_project` (`:2566`) | | Mounts and `hide` *inside* the project, emitted again after the project bind (which would undo them) |
| 27 | `add_git_readonly` (`:2056`) | `--ro-bind` of `.git`, `.gitmodules` and the top repository's common git dir; a `.git` pointer outside the project and that dir, or protected, stops the launch (exit 2) | [SANDBOX-EXTRAS.md §2](SANDBOX-EXTRAS.md) |
| 28 | `add_file_masks` (`:2954`) | `mask_bind` of visible `HIDE_FILES` and the dotenv files | Last of all: nothing brings them back |
| 29 | `--chdir $PROJECT` | | |

What is **not** used (verified in `build_bwrap_args`):

- `--clearenv`: `exec -c` plus `--setenv` from fd 7 instead.
- An explicit `--unshare-user`: non-setuid bwrap creates the user namespace anyway.
- `--unshare-all`, `--as-pid-1`, `--seccomp`.
- `--uid`/`--gid`: only the user's own uid is mapped, and root's files show as 65534.
- `--sync-fd`, `--block-fd`, `--json-status-fd`.

`seccomp` and `--as-pid-1`: **`[Not implemented]`**.

## 2. The agent dir — `[AGENT-SPECIFIC]`

- **What:** `~/.pi/agent` is mounted as an empty tmpfs and every existing
  entry is bound on top according to its mode:

  | List | Line | Mode | Entries |
  |---|---|---|---|
  | `AGENT_RW_DEFAULT` + `agent.rw` | 70 | `--bind` RW | `sessions auth.json mcp-auth.json mcp.log models-store.json` + what the installer detects (`memory`, `agent-memory`, `subagents.json`, `powerline-footer`, `vibes`, …) |
  | `AGENT_RO_FORCED` | 72 | always RO (an `agent.rw` on them is `die 2`) | `settings.json npm git extensions AGENTS.md mcp.json trust.json models.json bin install skills prompts themes agents workflows` |
  | `AGENT_TMP` / `AGENT_TMP_ALLOWED` | 633-634 | `--overlay-src X --tmp-overlay X` if `overlay_works` (bwrap ≥ 0.10 and overlayfs in a userns); otherwise RO | `agents` by default; `skills prompts themes` allowed (data, not code) |
  | the rest | — | `--ro-bind` | |
  | a linked `AGENT_RO_FORCED` entry (dotfiles) | — | `--ro-bind` of its canonical target at the entry's name (recorded in `AGENT_LINKS`); `check_agent_links` (`:2891`) runs `agent_link_refused` (`:2840`) on each once the mounts are known: a target in the project, one the session writes (an `agent.rw`/default writable or `agent.tmp` entry, a `rw` or `session` mount, the audit dir), `~/.config` itself, a `~/.config/<dir>` `config.ro` refuses (`CONFIG_NEVER`, `pi-guard`), or another protected place outside the agent dir is `die 2` | the file the preflight checked, never a link that dangles in the hidden home or points at something writable |
  | other symlinks | — | `--symlink $(readlink)` | |
  | `*.lock` | — | skipped | stale locks |
  | system mode: `extensions`, `AGENTS.md` | — | from `/opt/pi-guard` (row 18 above) | |

- **Why:** everything a later session (even an unsandboxed `pi`) loads as
  settings, rules or code is read-only, `settings.json` included in every
  mode. Runtime state persists. What Pi creates next to it (lock files,
  `crashes.json`, `tmp/`) lands in the tmpfs and disappears.
- **Note:** `auth.json` and `mcp-auth.json` are readable and writable by any
  process of the session (the login must refresh); the guard refuses a tool
  reading them, and `setting.network=none` is the only bound on a program
  that reads them (THREAT-MODEL §5, credentials).

## 3. Home mounts — `add_home_mounts` (`:2333`), `mounted_mode` (`:2596`), `sandbox_visible` (`:2606`) — `[CORE]` / `[PARITY-CHECK]`

- **What:** collects every home mount in
  `MOUNT_MODE[src]=ro|rw|session|hide|empty|mask` and emits them sorted with
  `LC_ALL=C sort -z`, so a parent goes before its child and the child keeps
  its mode.
- **How:**
  1. **Session caches first:** `clean_stale_session_caches` on every start
     (not in `--dry-run`); `prepare_session_cache` when the effective cache
     mode is `session`.
  2. **`mount.tool`** (toolchain homes): `protected_source` or
     `persistence_fixed … dir` is `die 2`; a missing one under the home is
     created. The home gets `TOOL_HOMES_MODE` (`ro` default, `rw`); its
     `credentials`/`credentials.toml` are `mask`; existing `TOOL_STARTUP`
     files (`env`, `env.sh`, `nvm.sh`, `config`, `config.toml`, …) are `ro`.
  3. **`MOUNT_RO`** (default `~/.local/bin`): ignored when missing (a warning
     for a user entry); protected: a default warns and is skipped, a user
     entry is `die 2`.
  4. **`config.ro` / `config.rw`**: a real directory of the user, not a link,
     canonical; a missing `config.rw` one is created (0700);
     `persistence_target` on a `rw` one is `die 2`.
  5. **`MOUNT_RW`** (default `~/.npm`, `~/.pi-lens`, `~/.cache`): the same,
     plus `persistence_target` (`die 2`, or a warning for a default).
  6. **`setting.cache=session`:** `~/.cache` and `~/.npm` become `session`,
     whatever mount named them; a `mount.rw` inside them still binds the
     toolbox's on top.
  7. **Program directories:** each toolchain home's `bin` and the
     directories of `setting.path` and of the launcher's own `PATH` inside
     it are `ro` (`TOOL_BINS`), or `empty` (tmpfs + `--remount-ro`) when
     missing and the home is `rw`.
  8. **Hidden inside mounts:** `hide=` and `~/.cache/keyring-*`: `hide`
     (tmpfs) when inside a visible mount and not inside a `session` cache.
     Then `~/.cache/{pi-guard,claude-guard,claude,claude-cli-nodejs,emacs,mozilla,chromium,google-chrome,BraveSoftware,microsoft-edge,vivaldi,thumbnails,pre-commit,nvim,zsh,oh-my-zsh,prezto,gitstatus,antidote,dein,fish}`
     (`CACHE_HIDDEN`, `:593`) and `~/.npm/_npx` (`NPM_HIDDEN`, `:598`),
     whether or not they exist, unless their base is a `session` cache or
     hidden: an existing directory is `hide`, an existing regular file
     `mask`, a link only a warning (when its parent is read-write), and a
     missing entry under a read-write parent `hide` (bwrap creates the
     empty mount point in the toolbox's directory, and the session's
     writes to it go to the tmpfs).
  9. **Shell start-up files in `~/.cache`** (`CACHE_STARTUP_GLOB`,
     `p10k-*`, `:605`): when `~/.cache` is read-write, each existing regular
     `p10k-*` file is `ro`, and a missing
     `p10k-instant-prompt-$USER.zsh`, `p10k-dump-$USER.zsh` or their
     `.zwc` is `mask` (an empty read-only file, left behind empty), whether
     or not powerlevel10k is in use: a session cannot create the file the
     next zsh sources first, nor the compiled `.zwc` zsh prefers when it is
     newer (zsh skips an empty one; tested).
- **Why:** a writable toolchain `bin` would let a session replace programs
  the shell runs outside; desktop caches hold native code or private data;
  pre-commit's hook environments, Neovim's byte-compiled Lua and zsh's
  completion dumps and instant prompt are code a terminal, an editor or a
  Git hook outside the sandbox runs later; the launcher's own `STATE_DIR`
  and claude-guard's (`e2e.stamp`, git marks) must not be writable by the
  session.

**Session cache** (`:2232-2327`), active with `setting.cache=session` (the
default under `strict`):

- `prepare_session_cache` (`:2297`): `mktemp -d ~/.cache/pi-guard/session-cache/XXXXXXXXXX`
  (on disk: a build cache can take gigabytes), `owner` = `PID STARTTIME PIDNS`
  (`process_id`, `:2238`, reads field 22 of `/proc/<pid>/stat`), and `cache/`
  and `npm/` inside, each bound over `~/.cache` / `~/.npm`. In `--dry-run`
  nothing is made.
- `clean_stale_session_caches` (`:2269`): removes caches whose owner is
  gone; one from another PID namespace only after a day; one without an
  owner after a minute.
- `own_dir`: `STATE_DIR` and the session-cache base must be real
  directories owned by the user, not links; otherwise nothing is cleaned
  (a warning) and a session cache is not made (`die 5`): a link planted from
  outside a sandbox would turn the cleanup on the home.
- `remove_session_dir` (`:2251`): only a direct child of the base, `chmod -R
  u+rwX` first (Go's module cache is read-only), `rm -rf --one-file-system`,
  links not followed.
- `remove_session_cache` (`:2317`), called by `launcher_exit` (`:2328`).
- **Why:** under strict, nothing a session leaves in a cache (a wheel, a
  ccache object, a Go build artifact) reaches a later build outside.

**`sandbox_visible`:** the mode of the innermost mount that contains a path
(`ro`/`rw` visible); if none, whether it is in the project; if not, whether
it is outside `HIDDEN_DIRS`. Used by `collect_env_pass`, `doctor`, `e2e_run`
and `add_file_masks`.

## 4. Filesystem surface inside the sandbox

Toolbox example: `HOME_REAL=/var/home/u/toolboxes/dev`,
`HOST_HOME_REAL=/var/home/u`, project `/var/home/u/toolboxes/dev/GIT/p`.

| Path in the sandbox | Mode | Source | Justification | Line |
|---|---|---|---|---|
| `/` (everything not listed: `/usr`, `/etc`, `/opt`, `/var`, `/sys`…) | RO | Toolbx root | system binaries and configuration; `/opt/pi-guard` visible and immutable | 2622 |
| `/dev` | minimal devtmpfs | bwrap | no real devices | 2623 |
| `/proc` | procfs of the pid ns | bwrap | sandbox processes only | 2624 |
| `/run` | tmpfs | — | hides `/run/host`, the buses, the host's `/run/user/<uid>` and the podman socket | 317 |
| `/run/.containerenv`, `/run/.toolboxenv`, `/run/.toolbxenv` | RO | Toolbx | toolbox detection | 321 |
| `/run/host/etc/{resolv.conf,hosts,…}` | RO (or a copy) | host via Toolbx | DNS and hosts inside a tmpfs `/run` | 2666-2682 |
| target of `/etc/localtime` | symlink → `/usr/share/zoneinfo/<TZ>` | toolbox | keeps the zone name | 2679 |
| `/run/user/<uid>` | 0700 dir | — | empty `XDG_RUNTIME_DIR` | 2660 |
| `/run/user/<uid>/ssh-agent.socket` | RO socket bind | the agent | opt-in `ssh_agent` | 1772 |
| `/run/user/<uid>/gnupg/S.gpg-agent` | RO bind (*extra* socket) | gpg-agent | opt-in `gpg_agent` | 1776 |
| `/tmp`, `/tmp/pi` | private tmpfs, scratch dir | — | `TMPDIR`; a write root of the guard | 317, 2660 |
| `/var/mnt`, `/var/log/journal`, `/var/lib/systemd/coredump` | tmpfs | — | media, journal and core dumps | 317 |
| `/var/home/u` (real home) | tmpfs | — | fully hidden | 2639 |
| `/var/home/u/toolboxes/dev` (custom home) | tmpfs | — | empty home; only what is mounted on top exists | 2640 |
| `~/.pi/agent` | tmpfs + per-entry binds | custom home | [§2](#2-the-agent-dir--agent-specific) | 2706 |
| `~/.pi/agent/{sessions,auth.json,mcp-auth.json,mcp.log,models-store.json,agent.rw…}` | RW | custom home | runtime state | 70 |
| `~/.pi/agent/{settings.json,npm,git,extensions,AGENTS.md,mcp.json,trust.json,models.json,bin,install,skills,prompts,themes,workflows}` | RO | custom home (system: guard and `AGENTS.md` from `/opt`) | what later sessions load | 72, 2747 |
| `~/.pi/agent/agents` (+ `agent.tmp`) | discarded overlay (or RO) | custom home | packages that rewrite at start | 633, 2737 |
| `~/.gitconfig` | RO (`--ro-bind-data 9`) | generated | identity and harmless keys | 2800 |
| `~/.config/git/ignore` | RO (copy) | `core.excludesFile` | consistent `git status` | 3022 |
| `~/.config/<name>` | RO / RW | `config.ro` / `config.rw` | a package's settings | 2404 |
| `~/.config/pi-guard/allow.json` | RO | the user | extra allow rules | 2805 |
| `~/.local/bin` | RO | custom home | tools; never writable | 571 |
| `~/.cache` | RW (`persist`) / session dir (`session`) | custom home | build caches | 576, 2425 |
| `~/.cache/{pi-guard,claude-guard,claude,…,thumbnails,pre-commit,nvim,zsh,…,fish}`, `~/.npm/_npx`, `~/.cache/keyring-*` | tmpfs | — | own state, the sibling's state, desktop programs, what a shell or editor outside runs; also when missing | 593, 2489, 2497 |
| `~/.cache/p10k-*`; missing `p10k-{instant-prompt,dump}-$USER.zsh{,.zwc}` | RO; empty RO mask | custom home | what the next zsh sources | 605, 2509 |
| `~/.npm`, `~/.pi-lens` | RW / session (`~/.npm`) | custom home | npm cache, pi-lens | 576 |
| `mount.tool` (e.g. `~/.cargo`, `~/go`, `~/.rustup`, `~/.local/share/uv`, `~/.local/share/virtualenvs`) | RO (default) / RW with `bin/` and start-up files RO | custom home | toolchains | 2356-2388 |
| `mount.tool/{credentials,credentials.toml}` | empty RO mask | — | registry tokens | 2382-2384 |
| user or `auto.conf` `mount.ro` / `mount.rw` | RO / RW | validated; `mount.rw` never a launcher `PATH` directory or what holds one | version managers, a cache directory… | 2389-2445 |
| `~/.local/state/pi-guard` | RW | custom home | the audit log | 2815 |
| `~/.ssh/known_hosts` | RO | custom home (never the real one) | SSH host verification | 1721 |
| `~/.gnupg` | 0700 dir + `pubring.gpg` RO (fd 8) | generated | only the public signing key | 1779 |
| real target of `/etc/passwd` | RO (copy) | `STATE_DIR/passwd` | home = `$HOME` for ssh and `getpwuid` | 1806 |
| `Include` files of `/etc/ssh/ssh_config` | RO (copies) | `STATE_DIR/ssh-config/` | correct owner for OpenSSH | 1928 |
| `$PROJECT` | RW | wherever it is | the work | 2822 |
| `$PROJECT/**/.git`, `.gitmodules`, inner gitdirs | RO (`GIT_READONLY`) | project | T-01 | 2056 |
| common repo of a linked worktree | RO | outside the project | T-01 | 2050 |
| `$PROJECT/**/.env*`, `*.env` (not templates) | empty RO mask | — | the dotenv threat | 2954 |
| `hide=` (dir / file) | tmpfs / mask | — | secrets under other names | 2655, 2789 |

What stays **visible read-only** through `--ro-bind / /`: `/sys`, the
toolbox's `/etc`, other directories of `/var/home/*` (if their permissions
allow), and any mount Toolbx brings from the host outside the hidden list.
`pi-guarded --shell -c 'findmnt -R /'` shows the real table.

## 5. Environment, exec_clean and file descriptors

**`read_caller_env` (`:3112`)**: reads `/proc/self/environ` (NUL-separated)
into `CALLER_ENV`, so a launcher variable (`PROJECT`, `TZ_NAME`…) never
stands in for one of the caller, and one the caller exported under such a
name changes nothing. Missing: `die 2`.

**`collect_env_pass` (`:3127`)**: passes `ENV_PASS` (terminal, locale,
editor and pager names, plus `env.pass`) when the caller has them;
`ENV_PASS_PATHS` (`GOPATH`, `CARGO_HOME`, `RUSTUP_HOME`, `XDG_*_HOME`,
`UV_*`, …) only if every directory they name is absolute and visible, or a
session cache.

**`launch_env` (`:3156`)**: builds `LAUNCH_ENV`, the session's whole
environment, nothing exported into the launcher's shell. Precedence (each
step overrides the previous): the project's `.env` (with `dotenv=env`), the
pass-through variables, the env file, then the fixed variables:

| Variable | Value | Source |
|---|---|---|
| `HOME` | `HOME_REAL` | launcher |
| `USER`, `LOGNAME` | `id -un` | launcher |
| `SHELL` | `/bin/bash` | launcher |
| `PATH` | `setting.path` with `~` expanded, no empty elements, plus `~/.pi/agent/bin` | launcher |
| `TMPDIR` | `/tmp/pi` | launcher: what `mktemp` makes is reachable by the file tools |
| `XDG_RUNTIME_DIR` | `/run/user/<uid>` | launcher |
| `TZ` | zone name unless the user passes one | launcher |
| `SSH_AUTH_SOCK` / `GPG_TTY` | the forwarded socket / the caller's tty | opt-in agents |
| `PI_CODING_AGENT_DIR`, `PI_TELEMETRY=0`, `JITI_FS_CACHE=false` | | **[AGENT]** |
| `PI_DOCKERIZED_POLICY`, `PI_DOCKERIZED_ALLOWED_TOOLS`, `PI_DOCKERIZED_GIT_HARDENING`, `PI_DOCKERIZED_AUDIT_FILE` (or `off`), `PI_DOCKERIZED_ALLOW_FILE` | | the guard's inputs; `site.json` floors still win |
| `PI_GUARDED` | `1` | read by `share/AGENTS.md` and the tests |

`DISPLAY`, `WAYLAND_DISPLAY`, `XAUTHORITY`, `DBUS_*` and `SSH_ASKPASS`
never pass: the sandbox has none of those sockets.

**`exec_clean` (`:3236`)**

- **What:** starts bwrap with the session environment without any value
  appearing on a command line.
- **How:** builds `--setenv NAME VALUE` per `LAUNCH_ENV` entry,
  `exec 7< <(printf '%s\0' "${args[@]}")`, then `exec -c "$@"` with an
  empty environment; bwrap gets `--args 7`. Also used by `e2e_run` (behind
  the resolved `timeout`).
- **Why:** `/proc/<pid>/cmdline` is readable by every user of the machine;
  and what bash cannot unset by name (exported functions `BASH_FUNC_x%%`,
  `odd.name=` entries) never reaches the session. `--dry-run` prints the
  names of `LAUNCH_ENV`, never the values.

**Descriptors:**

| fd | Opened in | Content | Consumed by |
|---|---|---|---|
| 7 | `exec_clean` | NUL-separated `--setenv` arguments | `bwrap --args 7` |
| 8 | `main` subshell (`:4038`) / `e2e_run` (`:3802`) | decoded GPG public key | `--ro-bind-data 8 ~/.gnupg/pubring.gpg` |
| 9 | `main` subshell (`:4037`) / `e2e_run` (`:3801`) | `GITCONFIG_DATA` | `--ro-bind-data 9 ~/.gitconfig` |

The gitconfig and the key travel through a pipe, never a file.

## 6. Lifecycle, signals and cleanup (`main`, `:3976-4050`) — `[CORE]` / `[PARITY-CHECK]`

| Mechanism | Where | What / why |
|---|---|---|
| `trap launcher_exit EXIT`, `trap 'exit 129' HUP`, `trap 'exit 143' TERM` | `:3976-3978`, **every mode** | A closed terminal or a TERM goes through `exit`, which runs `launcher_exit`: the Git report and the session cache removal (`prepare_session_cache` sets the same EXIT trap, `:2310`) |
| `trap ':' INT` during the session, `trap - INT` afterwards | `:4033`, `:4042` | A handler, not an ignore: Pi gets `SIGINT` with its default action, and the launcher survives Ctrl-C to report |
| `--die-with-parent` | bwrap | If the launcher dies, bwrap and the whole pid ns die |
| `GIT_MARK` | `:4027-4031`, only with git hardening | `mktemp STATE_DIR/git-mark.*`; marks older than 1440 min are deleted at start |
| `git_watch_report` | `:3302` | `find -cnewer GIT_MARK` over `.git/hooks` and `.git/modules/*/hooks` (the directory itself, of any type: one replaced by a link is named with its target), `.git/hooks/*` (not `.sample`), `.git/config`/`config.worktree` (also under `modules/*`; a config replaced by a link is named and the keys of the file it points at read), `commondir`, gitfiles, `.gitmodules`, submodules. A changed config is read by git itself (`git_config_keys`: `git config --file F --no-includes --list --name-only`, so a key on its section's line counts) and its keys matched against `GIT_RISKY_KEY_RE` (`:3253`: hooks, `hook.*.command`, editors, pagers, `core.fsmonitor`/`sshCommand`/`gitProxy`/`worktree`/`alternateRefsCommand`, credential helpers, `diff.external`, `diff.*.textconv`/`command`, `merge.*.driver`, filters, `gpg.*program`, `gpg.ssh.defaultKeyCommand`, `alias.*`, `submodule.*.update`, `remote.*.uploadpack`/`receivepack`, `trailer.*.cmd`/`command`, `guitool.*.cmd`, the `sendemail.*` commands, `protocol.*.allow`, includes, ...); any other changed config, or one git cannot parse, is listed too. Warns, undoes nothing; removes the mark, so it runs once |
| `clean_stale_session_caches` | `:2269`, every start | Deferred cleanup after a `SIGKILL` |
| `seed_state` with `umask 077` in a subshell | `:1583` | The session keeps the user's umask |

**`[PARITY-CHECK]` against claude:**

- claude traps HUP/TERM only with a session cache, so in `persist` mode a
  closed terminal loses its post-session reports; Pi traps them in every
  mode (DIVERT.md §5).
- claude also reports changes to `~/.claude.json`; Pi has no counterpart
  (`mcp.json` is read-only in the session).
- Pi creates `GIT_MARK` only with git hardening; claude always.

## 7. Network, IPC and namespaces

| Resource | State | Mechanism | Toolbox note |
|---|---|---|---|
| User ns | new (implicit) | non-setuid bwrap | only the user's own uid is mapped; root shows as 65534 |
| PID ns | isolated | `--unshare-pid` | new `/proc`; `kill` cannot reach host processes |
| IPC ns | isolated | `--unshare-ipc` | own SysV shm/sem and mqueue |
| UTS ns | isolated | `--unshare-uts --hostname pi-guarded` | |
| Cgroup ns | isolated if the kernel allows | `--unshare-cgroup-try` | |
| Mount ns | new | bwrap | every bind of [§4](#4-filesystem-surface-inside-the-sandbox) |
| **Net ns** | **shared** by default; isolated with `setting.network=none` or `--network-none` | `--unshare-net` (`:2630`) | Toolbx uses the host network. Services on `localhost` and **abstract UNIX sockets** stay reachable |
| Capabilities | none | `--cap-drop ALL` | |
| `no_new_privs` | on | bwrap | setuid/file caps inert |
| Session / TTY | new session if `legacy_tiocsti≠0` | `--new-session` | mitigates `TIOCSTI` |
| D-Bus session bus | unreachable | `/run` tmpfs + `DBUS_*` filter | |
| The user's podman / docker socket | hidden | `/run` tmpfs | the guard also refuses container escapes and `backstop/container-home` volumes |
| seccomp | **`[Not implemented]`** | — | |
