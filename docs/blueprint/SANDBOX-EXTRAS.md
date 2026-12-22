# Blueprint — sandbox extras (SSH, GnuPG, passwd, read-only git, dotenv)

Part of the [Architecture Blueprint](../ARCHITECTURE_BLUEPRINT.md). The order
in which these binds enter the `bwrap` command is in
[SANDBOX.md §1](SANDBOX.md#1-building-the-bwrap-command--build_bwrap_args-2619--core).
Line numbers refer to `bin/pi-guarded`. User guide:
[INSTALL.md](../INSTALL.md#ssh-and-gnupg-agents-signed-commits-pushes-over-ssh)
and [PI-GUARDED.md](../PI-GUARDED.md#dotenv-files).

## 1. Toolbx workarounds and agents — `[CORE]` / `[PARITY-CHECK]`

### 1.1 SSH agent — `setup_ssh_agent` (`:1685`)

- **What:** opt-in (`setting.ssh_agent=true`). Binds the caller's agent
  socket at `/run/user/<uid>/ssh-agent.socket` (`SSH_SOCK_DEST`, `:1674`).
- **How:**
  - `SSH_AUTH_SOCK` must be set and `ssh-add` installed (else a warning, no
    agent).
  - `user_socket` (`:1678`): a socket owned by the user.
  - `ssh-add -l` behind the resolved `timeout` (`require_timeout`, `:1681`;
    `AGENT_TIMEOUT=3`, `:1676`) must answer 0, or 1 with "has no
    identities".
  - `find_known_hosts` (`:1710`): only `$HOME`'s `~/.ssh/known_hosts`
    (canonical), never the host home's.
  - `add_known_hosts_binds` (`:1721`) binds it read-only into
    `HOME_REAL/.ssh/known_hosts` and, when the passwd bind failed, into the
    passwd home's (`SSH_HOME_REAL`), only into homes the sandbox hides with
    a tmpfs.
- **Why:** git over SSH and signing work without exposing private keys or
  `~/.ssh/config` (which names key files and can run commands).

### 1.2 GnuPG agent — `setup_gpg_agent` (`:1746`)

- **What:** opt-in (`setting.gpg_agent=true`). Binds the agent's **extra**
  socket (`S.gpg-agent.extra`: signing and decryption, no secret-key export,
  no passphrase presets) at `/run/user/<uid>/gnupg/S.gpg-agent`.
- **How:** `gpgconf --launch gpg-agent`; the extra socket must be the
  user's and answer `GETINFO version` within `AGENT_TIMEOUT`. The session's
  `~/.gnupg` is a 0700 dir holding only the signing key's public part,
  bound with `--ro-bind-data 8` (`add_agent_binds`, `:1770`). `GPG_TTY` is
  the caller's terminal.
- **Why:** signing without the keyring.

### 1.3 Commit signing — `git_signing` (`:3034`), `signing_unavailable` (`:3089`)

- **What:** adds `gpg.format`, `user.signingkey` and the
  `commit.gpgsign`/`tag.gpgsign` switches to the synthesized gitconfig, only
  when the agent the format needs is forwarded. Never `gpg.program` or
  `gpg.*.program`.
- **How:** `openpgp`: exports the public key of `user.signingkey` (or the
  email) as base64 for fd 8. `ssh`: a key named by path becomes
  `key::<first line of the .pub>`. Another format, or a missing agent or
  key: signing off; a warning only when the user wants signing and `.git`
  is writable.

### 1.4 Passwd entry — `add_passwd_bind` (`:1806`)

- **What:** in a toolbox with its own home, `/etc/passwd` names the host
  home. ssh takes `~` from `getpwuid`, so it would look for `known_hosts`
  in a hidden home.
- **How:** a copy in `STATE_DIR/passwd` where this user's entry (added from
  `getent` when the file lacks it: systemd-userdb, sss) names `HOME_REAL`,
  written by `mktemp` + `mv`, bound read-only over the **real target** of
  `/etc/passwd`. Before binding, `bwrap --ro-bind / / --ro-bind COPY DEST
  true` tests that the bind works (it fails when `/etc/passwd` is already
  another sandbox's bind of a deleted file); otherwise a warning and ssh
  uses the passwd home. A `$HOME` with `:` or a newline is refused.
- **`[PARITY-CHECK]`:** claude binds without the test (DIVERT.md §5).

### 1.5 System ssh_config — `add_ssh_config_binds` (`:1928`), `ssh_include_files` (`:1867`)

- **What:** inside the user namespace root-owned files show as 65534, and
  OpenSSH refuses an `Include`d file not owned by root or the user ("Bad
  owner or permissions"): every ssh would fail.
- **How:** `ssh_include_files`/`_ssh_includes` (`:1872`) follow the
  `Include` lines of `/etc/ssh/ssh_config` recursively (depth 16, 64 files;
  `~` and token patterns skipped). Each root-owned, not group/other-writable
  file outside the hidden dirs is copied to
  `STATE_DIR/ssh-config/<hash>-<name>` and bound read-only over the
  original. The config itself stays as it is.

### 1.6 Host-linked `/etc` files — `bind_host_file` (`:1910`) — `[PARITY-CHECK]` (Pi only)

- **What:** the toolbox links `/etc/resolv.conf`, `hosts`, `host.conf`, … to
  `/run/host/etc/…`, which the `/run` tmpfs hides; each is bound back.
- **How:** when the host has replaced the file since the toolbox started
  (link count 0: systemd-resolved rewrites `resolv.conf` after a network
  change or a resume), bwrap cannot bind it; its content is copied to
  `STATE_DIR/host-etc/` and the copy is bound. `/etc/localtime` becomes a
  symlink to the zone file instead.

## 2. Read-only git — `add_git_readonly` — `[CORE]`

- **What:** with `setting.git_readonly=true` (default; a floor in a system
  install), the project's Git metadata is bound read-only over the
  read-write project.
- **How:**
  - `find -maxdepth GIT_SCAN_DEPTH` (4, `:219`), `node_modules` pruned:
    every `.git` (dir, gitfile or link) and `.gitmodules`. A gitfile's
    `gitdir:` target and a link's target are added when they lie inside the
    project.
  - The project's own `.git`, its gitdir and `.gitmodules` first, outside
    the cap; then nested `.git` and `.gitmodules` up to `GIT_MOUNT_MAX`
    (64, `:220`), with a warning past it. A `.git` deeper than
    `GIT_SCAN_DEPTH` (looked for down to four more levels) is announced at
    start: it stays writable, and the post-session report covers it.
  - `hidden_in_project` (`:1989`): metadata under a `hide=` directory is
    not bound back, the project's own included (`hide=.git`).
  - Out-of-project gitdirs: a `.git` symlink or gitfile pointing outside
    the project (a linked worktree's `…/worktrees/<name>` and its
    `commondir`, or a separate gitdir) is bound read-only only when its
    target and common git directory lie inside the top repository's own
    common git dir (`git_target_in_repo`, `:2050`) and `protected_source`
    accepts them; a pointer to a missing, non-directory, protected or other
    outside location stops the launch (exit 2) instead of staying
    writable. Never when `hide=` names the project's `.git` (the gitfile is
    masked and the main repository stays hidden).
- **Why:** `.git/hooks`, `.git/config` (`core.fsmonitor`, `core.hooksPath`)
  and `.gitmodules` run code in the user's later `git` outside the sandbox
  (T-01). The guard also refuses writes to a `.git` component and unsafe
  `git config`.
- **Post-session:** `git_watch_report` (`:3302`, see
  [SANDBOX.md §6](SANDBOX.md#6-lifecycle-signals-and-cleanup-main-3976-4050--core--parity-check))
  reports metadata created or changed during the session (hooks, a hooks
  directory or config replaced by a link, every changed config with the
  keys that run a program named, `commondir`, gitfiles, `.gitmodules`),
  the part a bind made at launch cannot cover. It looks four levels deeper
  than the binds (`GIT_SCAN_DEPTH` + 4); a repository deeper still is
  neither bound nor reported (RISKS.md R-19).
  Only with `setting.git_hardening` (the default): the mark it compares
  against is made only then.

### 2.1 The synthesized gitconfig — `synth_gitconfig` (`:2988`)

- **What:** the session's `~/.gitconfig`, built from `GIT_SAFE_KEYS`
  (`:2974`): `user.name`, `user.email`, `init.defaultBranch`,
  `core.autocrlf`, `core.eol`, `pull.rebase`, `pull.ff`, `push.default`,
  `push.autoSetupRemote`, `merge.conflictStyle`; plus
  `core.excludesFile` pointing at the copy `add_git_ignore` (`:3015`) binds
  (max 256 KiB), and the signing keys of §1.3.
- **How:** `gitconfig_add` (`:2979`) strips control characters and escapes
  values; the text travels on fd 9 (`--ro-bind-data 9`), never a file.
- **Why:** never credential helpers, `url.*.insteadOf`, includes, hooks or
  programs.

## 3. Dotenv masking — `find_dotenv_files` (`:2924`), `add_file_masks` (`:2954`) — `[CORE]`

- **What:** the project's dotenv files read as empty in the session unless
  `setting.dotenv=visible`.
- **How:**
  - `dotenv_name` (`:2903`): `.env`, `.env.local`, `.env-prod`, … and the
    `*.env` spelling (`prod.env`, `app.dev.env`); not templates (a suffix
    with `example`, `sample`, `template`, `dist`, `defaults`). Mirrors
    `DOTENV_TAIL`/`ENV_FILE_NAME` in `words.mjs`.
  - `find_dotenv_files`: `find -maxdepth DOTENV_SCAN_DEPTH` (64, `:654`),
    `.git`, `node_modules`, `vendor`, `target`, `.venv`, `venv`, `.tox`,
    `__pycache__` pruned; a link named like one masks the project file it
    points at (never one under `.git/` or outside the project); at most
    `DOTENV_MAX` (2048, `:655`) files, with a warning past it.
  - `add_file_masks`: first the `hide=` files that are visible, then each
    dotenv file with `mask_bind` (`:1616`), **after every other mount**. A
    dotenv file under a `hide=` directory is skipped (a mask would put a
    file back on the tmpfs).
- **Why:** a test runner or script the session starts cannot read what the
  model itself is refused. With `setting.dotenv=env` the values reach the
  session as environment, filtered (see
  [LAUNCHER.md §6](LAUNCHER.md#6-variable-filters--env_key_forbidden-dotenv_key_steers-dotenv_agent_key--core--agent-specific-lists)).
- **Limit:** a dotenv file created during the session is not masked (the
  guard refuses reading it by name).
- **`[PARITY-CHECK]`:** claude bounds the scan at depth 4 and 64 files
  (regular files only, `dist`/`build` pruned, no warning at the cap).
