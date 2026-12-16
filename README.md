# pi-guarded — the Pi security guard, native

Secures a [Pi](https://github.com/earendil-works/pi) (`@earendil-works/pi-coding-agent`)
installed natively in a toolbox or distrobox (Fedora Kinoite, Silverblue and
other immutable hosts): no image, no Docker, nothing in `/usr`.

Two layers, both installed by `install.sh`:

- **`pi-security-guard`** (`extensions/pi-security-guard/`): a Pi extension
  that checks every tool call (bash, read, write, edit, MCP...) against
  backstops and the vendored policy sets (`policies/`) and blocks it, or asks
  you first when it is destructive (a recursive delete of the project or the
  home, discarding Git work...). Pi auto-discovers it, so a plain `pi` loads
  it too.
- **`pi-guarded`** (`bin/pi-guarded`): starts Pi inside a
  [bubblewrap](https://github.com/containers/bubblewrap) sandbox (`bwrap`,
  unprivileged, present in every Fedora toolbox) after checking the guard:

| Protection | How |
|---|---|
| Guard integrity | root-owned install (`--system`), SHA-256 manifest, self-test before every launch (fail closed, exit 5) |
| Guard still wired | end-to-end check: the installed Pi loads the guard and sends its tool calls through it (`--check`, and once after every Pi, guard, settings or package change) |
| Destructive actions | `balanced`/`off`: the guard asks before each one; `strict`: refused |
| Pi settings | security keys checked before every launch (`share/ext-agent.mjs`) |
| Clean environment | rebuilt from nothing; secrets only from `~/.config/pi-guard/env` or by name |
| Private filesystem | tmpfs over the host home, the toolbox home, all of `/run`, `/tmp`, the host's journal and core dumps; writable: the project, `/tmp/pi`, `~/.cache` and the toolchain homes' caches (Go, Cargo, Bun, the pnpm store); their program directories read-only |
| Git metadata | `.git`/`.gitmodules` (nested too, worktrees) bound read-only; post-session check of hooks and config |
| No privileges | `no_new_privs`, all capabilities dropped; `sudo` cannot elevate |

## Layout

```
install.sh              installer (user side; --system adds the root step)
install-system.sh       the only root step: copies a checked stage to /opt/pi-guard
bin/pi-guarded          the launcher
share/                  AGENTS.md (sandbox rules), settings.base.json,
                        ext-agent.mjs, config.example, allow.json.example
extensions/pi-security-guard/   the guard (policy, backstops, destructive
                        actions, self-test, end-to-end check)
policies/               vendored pattern sets (scripts/refresh-policies.sh)
tests/                  guard, settings and install tests; tests/corpus/ holds
                        calls that must pass, be asked about or be refused
```

Requirements in the toolbox: `node` (22+), `bwrap`, `sha256sum`, and Pi
installed with its own installer (`~/.pi/agent/bin/pi`).

## Install

Run it from the shell you use Pi from (its PATH and exported variables are
detected):

```bash
./install.sh --system --dry-run           # what would be detected and changed; writes nothing
./install.sh --system --enforce-settings  # install (sudo asks for the password once), detect, verify
cd ~/GIT/my-project && pi-guarded --check # preflight, what the sandbox will look like, end-to-end check
pi-guarded                                # Pi, sandboxed
```

### System install (`--system`, recommended)

The guard, its manifest, the launcher, `AGENTS.md` and `system.conf` go to the
**toolbox's** `/opt/pi-guard` (the toolbox's own `/opt`, never the
immutable host's), owned by root: without the toolbox's `sudo` password no
process of yours can change them, so the manifest is a real trust anchor.

- Only `install-system.sh` runs as root, and it runs no code from the
  repo: the stage is built and self-tested as you, then root checks it holds
  regular files in the expected layout, copies it, sets `root:root`, `0644`/
  `0755`, writes the manifest and swaps it in.
- Your side gets links: `~/.pi/agent/extensions/pi-security-guard` (so a plain
  `pi` loads the root-owned guard), `~/.local/bin/pi-guarded`
  and, when you have none of your own, `~/.pi/agent/AGENTS.md`.
- `system.conf` holds **floors**: `--policy MODE` (default `balanced`), Git
  hardening (always), Git read-only (`--git-writable` drops this one and
  leaves it to your config), `--network-none`. Your config and `pi-guarded --policy` may be stricter,
  never weaker. The guard reads the policy and Git floors from its
  `site.json` too, so a plain `pi` started with `PI_DOCKERIZED_POLICY=off`
  still gets them.
- Every launch checks that each file is root-owned and not writable by you and
  that every directory up to `/` is root-owned, then the manifest, the
  self-test and the settings.
  Inside the sandbox the root-owned guard and `AGENTS.md` are bound in place
  whatever your agent dir holds; `extensions/` is read-only there.
- A user-mode launcher (or the repo's) hands over to `/opt/pi-guard/bin/pi-guarded`.
- `install.sh --system --uninstall` removes it (sudo again).

### Writable Git, hardening kept

```bash
./install.sh --system --git-writable --enforce-settings
# then, in ~/.config/pi-guard/config:
setting.git_readonly=false
```

`.git` is then writable inside the sandbox, so `git add`, `commit`, `stash`,
`fetch` and `tag` work. Hardening stays a floor: `git clean -f`,
`reset --hard` and forced, mirroring or deleting pushes are refused in every
mode (run them yourself, outside the session), the other commands that
discard work (`checkout -- .`, `restore .`, `stash clear`, `branch -D`, ...)
ask first, the file tools and shell redirects still cannot write into
`.git` (hooks, config), unsafe `git config` keys are refused, and the
post-session check reports hooks and risky config changed during the session.
Commits use your identity: the session's `~/.gitconfig` is synthesized from
your global one, with `user.name`, `user.email` and a few harmless keys
(`init.defaultBranch`, `pull.*`, `push.*`, `core.autocrlf`/`eol`,
`merge.conflictStyle`), never credential helpers, url rewrites or includes.
`GIT_AUTHOR_*`/`GIT_COMMITTER_*` in `~/.config/pi-guard/env` override it.

### SSH and GnuPG agents (signed commits, pushes over SSH)

Off by default: the session sees no agent, and with `commit.gpgsign` set its
commits are unsigned (the launch says so). To sign and push from the session,
in `~/.config/pi-guard/config`:

```ini
setting.gpg_agent=true   # OpenPGP signing (gpg.format=openpgp)
setting.ssh_agent=true   # SSH: pushes over SSH, and gpg.format=ssh signing
```

Only sockets are forwarded, never key files:

- **GnuPG:** the agent's restricted *extra* socket (`gpgconf --list-dirs
  agent-extra-socket`, the one meant for forwarding: sign and decrypt, never
  export a secret key) becomes the session's agent. The session's
  `~/.gnupg` is a private tmpfs holding only the public part of
  `user.signingkey` (or of `user.email`'s key), exported by the launcher. The
  passphrase prompt is the agent's pinentry, outside the sandbox.
- **SSH:** the socket `SSH_AUTH_SOCK` names (keychain, the systemd
  `ssh-agent.socket`, gpg-agent's) is bound to
  `/run/user/<uid>/ssh-agent.socket`, plus `~/.ssh/known_hosts` read-only
  (also under the passwd home when `$HOME` is a toolbox home inside it, since
  OpenSSH expands `~` with the passwd entry). `~/.ssh/config` is not: a
  `Host` alias in a remote URL does not resolve.
- The synthesized `~/.gitconfig` then carries `gpg.format`,
  `user.signingkey` (an SSH key path becomes `key::<public key>`) and
  `commit.gpgsign`/`tag.gpgsign`; never `gpg.program` or `gpg.ssh.program`.
- Each socket must be yours and answer as that agent (`ssh-add -l`,
  `GETINFO version`); otherwise the launch warns and goes on without it, so
  a variable pointing at another socket (the session bus) gets nothing.

A forwarded agent signs and authenticates for the session: while your keys
are loaded (and the passphrase cached), the model can sign anything and push
or connect anywhere those keys reach. It cannot read or copy the keys.

Without `--system` everything is user-owned (below): fine where there is no
`sudo`, but a process of yours outside the sandbox could rewrite the guard and
its manifest together.

The install ends with `pi-guarded --check` in an empty project (the preflight
and the end-to-end check) and by starting Pi in the sandbox (`pi --version`),
to verify the whole chain. It detects, into `~/.config/pi-guard/auto.conf`
(rewritten by every install):

- the PATH directories under the home (mounted read-only) and the tool roots
  their links point into (`~/.local/share/uv` for a linked Python, ...);
  protected ones (`~/.config/...`, `~/.composio`, ...) are listed, not mounted;
- the toolchain homes (`mount.tool=`): `CARGO_HOME` (`~/.cargo`), the first
  `GOPATH` entry (`~/go`), `BUN_INSTALL` (`~/.bun`) and the pnpm store under
  `PNPM_HOME`, when they are under the home and look like that tool's
  directory. They are mounted read-write, their program directories
  read-only, so downloads and builds land in the toolbox home and are still
  there next session (see "Caches and toolchain homes");
- the variables `mcp.json`/`models.json` interpolate (`${WP_TOKEN}`) and the
  exported `*_API_KEY`/`*_API_TOKEN` ones, passed **by name**: values are read
  from the shell that starts `pi-guarded`, never stored;
- the state directories Pi Packages keep in the agent dir (writable).

The site of the guard (`site.json`: this home and its `/home` ↔ `/var/home`
spelling) is detected the same way. Your own `~/.config/pi-guard/config` is
read after `auto.conf` and never rewritten; `setting.autodetect=false` there
ignores `auto.conf`.

It installs:

- `~/.pi/agent/extensions/pi-security-guard/`: the guard, the vendored
  policies and `site.json` (this home, its `/home` ↔ `/var/home` spellings and
  the scratch dir). Auto-discovered, so a plain `pi` loads it too.
- `~/.pi/agent/AGENTS.md`: the sandbox rules (only when absent; `--force-agents`
  replaces it after a backup).
- `~/.local/share/pi-guard/`: the manifest, `ext-agent.mjs` and the reference
  security keys.
- `~/.local/bin/pi-guarded` and `~/.config/pi-guard/config` (never overwritten;
  see `share/config.example`). An optional `~/.config/pi-guard/allow.json`
  (see `share/allow.json.example`) adds allow rules for the guard.

Rerun `./install.sh` (with `--system` if that is how it was installed) after
pulling a new guard; `--uninstall` removes the
guard, the launcher and the manifest.

## Use

```bash
pi-guarded [PI ARGS]          # Pi in the current directory (the project)
pi-guarded --policy strict    # one run in another policy mode
pi-guarded --shell            # bash in the same sandbox, to see what Pi sees
pi-guarded --dry-run          # print the bwrap command
pi-guarded --check            # preflight, mounts and variables, end-to-end check
```

Inside the sandbox the project, `/tmp/pi`, `~/.cache` and the toolchain homes
are writable, plus the agent dir's runtime state (`sessions/`, `auth.json`, `mcp-auth.json`, `mcp.log`,
`audit.log`, `models-store.json` and the `agent.rw=` entries). The agent dir
itself is a tmpfs with each existing entry bound on top, so the lock
directories Pi creates next to `auth.json`/`settings.json`/`trust.json`,
`crashes.json` and `tmp/` work but vanish with the session. `agents/` (and
the `agent.tmp=` entries: data directories only) gets a discarded overlay:
writable in the session, unchanged on disk, so packages that rewrite their
files at every start (rpiv-pi's agent manifest) work without changing what
later sessions load. The home is an
empty tmpfs with what the layers mount (`~/.local/bin`, `~/.npm`,
`~/.pi-lens`, `~/.cache`, the detected tools and toolchain homes) and the
synthesized `~/.gitconfig`.

### Caches and toolchain homes

A toolbox with its own home keeps the host's home clean, so what a session
downloads belongs in that toolbox home, not in a tmpfs lost on exit:

- **`~/.cache`** is mounted read-write (uv, pip, Go's build cache, ccache,
  Playwright, ...). Hidden inside it: `pi-guard`, Claude's, Emacs's and the
  browsers' directories, thumbnails and keyring files.
- **Toolchain homes** (`mount.tool=DIR`: detected by the installer, or yours
  in the config) are mounted read-write: Go's module cache, Cargo's registry
  and Git checkouts, Bun's install cache, the pnpm store. Their token files
  (`credentials`, `credentials.toml`) are masked.
- **Their program directories** (`DIR/bin` and the PATH directories inside)
  hold what your shell also runs *outside* the sandbox, so they are
  **read-only in every policy mode**: the tools run, but a session cannot
  replace, add or remove one (a `bin` that does not exist yet is an empty
  read-only directory). `go install`, `cargo install`, `bun add -g`,
  `bun upgrade`, `pnpm add -g` and `uv tool install` fail there with
  "read-only file system": run them yourself, outside the session.
- **Project-local work is unaffected**, because it writes to the project and
  the caches: `go get`/`build`/`test`/`run`, `go get -tool`,
  `GOBIN=$PWD/bin go install …`; `cargo add`/`build`/`test`,
  `cargo install --root .tools …`; `uv venv`/`add`/`sync`/`run`, `uvx`,
  `python -m venv` with `pip`; `pnpm add`/`install`/`dlx`/`exec`;
  `bun add`/`install`/`x`; `make`, `gcc` (ccache). In `strict` the vendored
  rules also refuse `go install` and `cargo install` wherever they install.
- The variables that say where those directories are reach the session when
  they point at something mounted: `GOPATH`, `GOBIN`, `GOCACHE`,
  `GOMODCACHE`, `CARGO_HOME`, `RUSTUP_HOME`, `BUN_INSTALL`, `PNPM_HOME`,
  `UV_CACHE_DIR`, `XDG_CACHE_HOME`... `pi-guarded --check` lists every mount
  with its mode and the names of the variables passed.

A cache is shared with what you run outside the sandbox: a session can leave
a build artifact there that a later build of yours picks up. Hide a
directory with `hide=`, or set `setting.autodetect=false` and list your own
mounts.

### Destructive actions

Some calls are not attacks but cost work when they go wrong. The guard
recognises them (`destructive.mjs`):

| Action | What counts |
|---|---|
| Recursive deletes | `rm -r` (or `rm *`) aimed at the project root, the home, a parent of either, or anything outside the project and the scratch dirs (`~/.cache/x`, a toolchain home) |
| Sweeping `find` | `find … -delete` / `-exec rm` over the home or outside, or over the whole project with no `-name`-like test |
| Discarding Git work | `checkout -f`, `checkout -- .`, `restore .`, `stash clear`, `branch -D`, `reflog expire`, `gc --prune=now`, `update-ref -d`, `filter-branch`, `git rm -r .` |
| Beyond recovery | `shred`, `wipe`, `srm`; `mv … /dev/null`; `chmod -R` that takes every permission away from the project or the home |
| Overwriting a dotenv | a redirect or the write tool over a `.env` that exists |
| Code that deletes trees | `python -c`/`node -e` deleting the home or the working directory recursively (`shutil.rmtree`, `fs.rmSync`, ...) |
| Tools that delete | a tool the policy does not model whose name says so (`*_delete_*`, `*_remove_*`, `*_destroy_*`, `*_drop_*`, `*_purge_*`) |

- **`balanced`, `off`:** Pi shows a dialog with the reason and the command;
  you approve or decline that one call. Where there is no dialog (print
  mode, RPC) it is refused.
- **`strict`:** refused.
- Deleting something named inside the project is ordinary work and passes:
  `rm -rf node_modules dist`, `find . -name "*.log" -delete`.
- `git clean -f`, `git reset --hard` and forced, mirroring or deleting pushes
  are not asked about: with Git hardening (the default, and a floor of the
  system install) they are refused in every mode.
- The backstops are not negotiable: `rm -rf /`, a secret read or a host
  escape is refused, never asked.

Every answer is in the audit log (`approved`, `declined`, `no-dialog`).

What a toolbox shares with the host and the sandbox does not show: all of
`/run` (the host root at `/run/host`, the session and system buses,
journald, resolved, Kerberos KCM, pcscd, avahi, udev and logind state), `/tmp`
(the host's X11/ICE sockets), `/var/mnt`, the host's journal
(`/var/log/journal`) and core dumps. The `/etc` files a toolbox links into
`/run/host` (`resolv.conf`, `hosts`, `host.conf`, `localtime`) and the
toolbox markers (`/run/.containerenv`, `/run/.toolboxenv`) are bound back
read-only, so DNS and `/etc/hosts` work. The time zone is the toolbox's:
`/etc/localtime` resolves to the same zone file, and `TZ` is set to its name
unless you export your own. Besides the terminal and locale variables, the
session gets the editor and pager names and the directory variables above;
nothing else from your shell (no `DISPLAY`, `WAYLAND_DISPLAY`, `DBUS_*`,
`XDG_RUNTIME_DIR`, and `SSH_AUTH_SOCK` only with a forwarded agent). Nothing the
launcher writes goes to that shared `/tmp`: its scratch files live in
`~/.cache/pi-guard`.

`mount.rw` and the project may not be what runs outside the sandbox: shell
start-up files (`~/.bashrc`, ...), `~/.local/bin`, `~/bin`, the sandbox PATH
directories, `~/.config`, autostart, systemd and flatpak user directories.
Mount those read-only.

Pi Packages, `pi update` and `pi auth login` change Pi itself: run them with a
plain `pi` outside the sandbox (`pi-guarded` refuses them), then
`pi-guarded --check`:

```bash
pi update            # Pi itself (the managed install in ~/.pi/agent/install)
pi update --all      # Pi and its packages
pi install npm:NAME  # a new package
pi-guarded --check
```

Inside the sandbox Pi still tells when a new version or package update is
out. A package the settings name but `~/.pi/agent/npm` does not hold is
reported by the preflight and skipped (Pi cannot install it into the
read-only agent dir). Packages must come from `npm:`, `git:` or `https:`;
a local path in `packages` stops the launch.

### After an update: `pi-guarded --check`

The preflight proves the guard is intact and judges calls correctly. The
end-to-end check proves the Pi that is installed still *asks* it. Inside the
session's sandbox it starts Pi through Pi's own SDK (the same discovery of
extensions and packages; no model is called) and verifies that:

- Pi loaded this guard, once, and a `tool_call` handler is registered;
- canary calls sent through the hook Pi runs before every tool are refused
  (a credential file, a dotenv file, a private key, a write outside the
  project, a write to Git metadata, a destructive action with nobody to
  ask) and ordinary ones pass. No tool runs, and every canary names a path
  that does not exist;
- the audit log records the session start and each refusal;
- Pi has no built-in tool the policy does not model (a warning).

It ends with a summary of the last week of `audit.log`, guard errors
included. `--check` always runs it and fails (exit 5) when it fails or
cannot run. A session runs it once whenever Pi's version, the guard, the
policy, the settings or the installed packages changed since it last passed:
a failure stops the launch; when it cannot run (a Pi whose SDK it cannot
drive) the session starts with a warning. Without a managed Pi install
(`~/.pi/agent/install`) there is no SDK to start and it is skipped.

### The audit log

`~/.pi/agent/audit.log` (JSON lines, credentials redacted) holds a line per
session start (guard version, policy, rule count), per refused call (tool,
rule, target), per destructive action with your answer, and per guard error
(`guard/error`: the call was refused because the guard itself failed). The
state files Pi keeps in the agent dir's tmpfs are lost with the session;
this log is where to look when something misbehaved.

## Limits

- **A plain `pi` loads the guard but is not sandboxed**, and if the guard
  failed to load it would report the error and go on. `pi-guarded` checks the
  manifest and runs the self-test first, so it never starts without it.
- **User install: the guard is code in your account.** A plain `pi` (or
  anything else you run unsandboxed) can change it; `pi-guarded` refuses to
  start on a mismatch, but the manifest is yours too. The system install
  closes this up to the next point.
- **System install: the toolbox's storage is yours on the host.** Its layers
  live in the host's `~/.local/share/containers`; from the host (or `podman
  unshare`) they can be rewritten, `/opt/pi-guard` included. The sandbox
  hides that tree and the guard refuses `~/.local/share/containers`,
  `podman unshare` and `nsenter`, but a process of yours outside both can.
  The link in `~/.pi/agent/extensions` is also yours: removed, a plain `pi`
  runs unguarded (pi-guarded warns, and binds the guard anyway).
- **Pi Packages run inside Pi.** Their code is not a tool call, so the guard
  never sees it; only the sandbox bounds it.
- **Shared network** (`setting.network=host`, needed for the model API): the
  session shares the toolbox's network namespace, which is the host's. Host
  services on localhost and abstract Unix sockets (Xwayland's
  `@/tmp/.X11-unix/X0`, systemd/D-Bus internals listed in `/proc/net/unix`)
  stay reachable. Path-based sockets in `/run` (the session and system
  buses, the Wayland, GnuPG and SSH agents unless forwarded, journald) are hidden. `setting.network=none` closes
  this, without model access; a separate network namespace (`pasta`, from
  the `passt` package, not installed in this toolbox) would close it with
  access.
- **New Git metadata.** A `.gitmodules` or nested `.git` that did not exist at
  launch cannot be bound read-only beforehand: the guard refuses writing it
  and the post-session check reports it.
- **TIOCSTI.** `--new-session` is added only where the kernel still allows
  terminal injection (`dev.tty.legacy_tiocsti=1`); Fedora's default is 0.
  With it, Pi has no controlling terminal: it gets no `SIGWINCH` (no redraw
  on resize) and curses pinentry cannot open `/dev/tty`.
- **Desktop.** No Wayland/X11 socket and no D-Bus: Pi copies through OSC 52
  (the terminal's clipboard), image paste from the clipboard (`wl-paste`)
  and opening a browser do not work. Pasting text into the terminal does.
  Qt/GTK theming is not carried in: Pi is a terminal program and takes its
  colours from the terminal, and no graphical program can start in the
  session.
- **The destructive tier reads the command text.** A delete inside a script
  the session wrote, one built at run time, or one a remote command does
  (`ssh host 'rm -rf …'`, `curl -X DELETE`) is not seen.
  `tests/corpus/hostile.json` lists the known gaps. Commit often.
- **Themes and settings.** `settings.json` is read-only in the session: a
  theme picked there (`/settings`) lasts until Pi exits; set it with a plain
  `pi` or in the file. Light/dark detection works (the terminal's answer,
  then `COLORFGBG`), and `~/.pi/agent/themes` and packages' themes load.

## Development

```bash
bash -n install.sh install-system.sh bin/pi-guarded tests/*.sh scripts/*.sh
uvx --from shellcheck-py shellcheck -x -S warning install.sh install-system.sh bin/pi-guarded tests/*.sh scripts/*.sh
for f in extensions/pi-security-guard/*.mjs share/*.mjs; do node --check "$f"; done
node tests/security-guard.test.mjs
node tests/guard-extension.test.mjs
node tests/ext-agent.test.mjs
bash tests/pi-guarded.test.sh       # skips without usable bwrap
```

The guard keeps the environment names it had in the Docker harness this
project started as (`PI_DOCKERIZED_POLICY`, `PI_DOCKERIZED_TEST`, ...).
Any change to `extensions/pi-security-guard/` or `policies/` bumps
`GUARD_VERSION` in `policy.mjs` (CI checks it on pull requests).
