# Install, verify, update and remove

How to install pi-guarded, what it writes, how to check an install and how
to remove it. The launcher's user guide is [PI-GUARDED.md](PI-GUARDED.md);
what the guard refuses and asks about is [POLICY.md](POLICY.md). How the
installer is built inside: [blueprint/INSTALL-LAYER.md](blueprint/INSTALL-LAYER.md).

## Requirements

In the toolbox: `node` (22+), `bwrap`, `sha256sum`, `timeout` (coreutils),
`find` (findutils), `getent` (glibc), `git`, and Pi installed with its own
installer (`~/.pi/agent/bin/pi`); a system install needs the toolbox's
`sudo` and a git checkout of this repository. `./autoinstall.sh` lists whatever
is missing before it installs anything (an older Node is a warning, not a
stop).

## Install

Run it from the shell you use Pi from (its PATH and exported variables are
detected). The short way is the guided installer, which checks what is
needed, asks where and how to install and shows the command before running
it (see [Guided install and config check](#guided-install-and-config-check-autoinstallsh)):

```bash
./autoinstall.sh                          # guided: checks, questions, then install.sh
./autoinstall.sh --diff                   # your ~/.config/pi-guard against the defaults; writes nothing
```

Or call the installer yourself:

```bash
./install.sh --system --dry-run           # what would be detected and changed; writes nothing
./install.sh --system --enforce-settings  # install (sudo asks for the password once), detect, verify
cd ~/GIT/my-project && pi-guarded --check # preflight, what the sandbox will look like, end-to-end check
pi-guarded                                # Pi, sandboxed
```

### Guided install and config check (`autoinstall.sh`)

`autoinstall.sh` installs nothing itself: it runs `install.sh` with the
options you give or answer, and `install-system.sh` stays the only root
step. `./autoinstall.sh --help` lists everything.

| Option | What it does |
|---|---|
| *(none, in a terminal)* | Guided: asks the mode, the floors and what to do with `settings.json`/`AGENTS.md`, shows the `install.sh` command, runs it when you confirm |
| `--system` / `--user` | Root-owned install in `/opt/pi-guard` (recommended) / user-owned, no root. Neither: the mode already installed |
| `--policy M`, `--git-writable`, `--network-none` | The system floors, as in `install.sh --system` (`M`: `strict`, `balanced`, `off`; `none` is `off`) |
| `--enforce-settings`, `--force-agents` | Write the security keys into `settings.json` / replace `AGENTS.md` with the sandbox rules |
| `--dry-run` | Detect and check, write nothing |
| `--uninstall` | Remove the guard, the launcher and `auto.conf` (asks first in a terminal; your config and env file are kept) |
| `--diff` | The configuration report below |
| `--check` | Verify the installed guard: runs `install.sh --check` (see [Verify an install](#verify-an-install---check)); takes only `--system` |
| `-y`, `--yes` / `--no-color` | No confirmation / plain output |

Before an install it lists every requirement that is missing (Node, a
working `bwrap`, `sha256sum`, `timeout`, `find`, `getent`, `git`, Pi's agent
dir and its `bin/pi`, `sudo` for `--system`) in one go, and when
a system install would change the floors of the installed `system.conf`
(a `--policy strict` you chose earlier, say) it shows the change and asks.
A yes/no question left without input (a closed or exhausted stdin) is
answered no. Exit status: 0 done, 1 an error (its own, such as `install.sh` not found,
or `install.sh`'s), 2 wrong usage, 3 a requirement is missing.

**`./autoinstall.sh --diff`** compares what you have with the defaults of
the checkout, section by section, and writes nothing (you make the changes
by hand: the files are yours):

| Section | Compared with | Reports |
|---|---|---|
| `config` | `share/config.example` and the launcher's defaults | **MISSING** keys the template documents and your file does not mention (added since it was created), **NOT ACCEPTED** lines the launcher stops at (every line its parser refuses, with its reason, and every `env.pass`, `agent.rw` and `agent.tmp` entry it refuses; mount and `hide` targets are judged when the launcher runs: `pi-guarded --check`), **OUTDATED** comments that show an older default, **CUSTOM** values that differ from the default (your choices, nothing to do) |
| `auto.conf` | what an install would detect now | lines a reinstall would add or remove |
| `env` | the launcher's rules | the variable names (never a value), names it refuses, lines that are not `KEY=VALUE`, a mode other than 600 |
| `allow.json` | the guard's own loader | rules it loads and rules it skips |
| installation | this checkout | guard version and files, the launcher, `settings.json`, `AGENTS.md`, the system floors |

It ends with a summary and the next steps, and exits 0 when there is
nothing to add or update, 1 otherwise. After pulling a new version it is the
quick way to see which settings are new (`setting.tool_homes`, for one).

### System install (`--system`, recommended)

The guard, its manifest, the launcher, `AGENTS.md` and `system.conf` go to the
**toolbox's** `/opt/pi-guard` (the toolbox's own `/opt`, never the
immutable host's), owned by root: without the toolbox's `sudo` password no
process of yours can change them, so the manifest is a real trust anchor.

- Only `install-system.sh` runs as root, and it runs no other code from the
  repo: the stage is built and self-tested as you, then root checks it holds
  regular files in the expected layout, copies it, sets `root:root`, `0644`/
  `0755`, writes the manifest and swaps it in.
- **Only committed code reaches root.** A session working on this
  repository could have edited what gets installed (its `.git` is
  read-only, so it cannot commit the change). Before staging, and again
  before `sudo`, `install.sh` checks with git (its system and global
  configuration ignored, no fsmonitor, hooks, pager or filters run) that the
  checkout is the top of its repository and that `install.sh`,
  `install-system.sh`, `bin/`, `extensions/`, `policies/` and `share/` are
  byte for byte its last commit: a modified, deleted, staged-but-uncommitted,
  untracked or ignored file there, a link, a directory that is no git
  checkout, a missing `git` or a repository git refuses (`safe.directory`)
  stops it before anything changes. Root then runs a copy of
  `install-system.sh` taken from that commit (`git cat-file`), written to a
  private file in `~/.cache/pi-guard` (never the shared `/tmp`), whose
  sha256 is printed; never the file in the checkout. `--uninstall` needs the
  git checkout too (root runs the committed copy), not a clean tree.
- Your side gets links: `~/.pi/agent/extensions/pi-security-guard` (so a plain
  `pi` loads the root-owned guard), `~/.local/bin/pi-guarded`
  and, when you have none of your own, `~/.pi/agent/AGENTS.md`.
- `system.conf` holds **floors**: `--policy MODE` (default `balanced`;
  `strict`, `balanced`, `off`, with `none` as the alias of `off`), Git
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

Without `--system` everything is user-owned (see
[What gets installed](#what-gets-installed)): fine where there is no `sudo`,
but a process of yours outside the sandbox could rewrite the guard and its
manifest together. A user install has no floors: `system.conf` exists only in
a system install ([DIVERT.md](../DIVERT.md) §5).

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
Your global ignore file (`core.excludesFile`, or `~/.config/git/ignore`)
reaches the session as a read-only copy, so `git status` and `git add -A`
leave out there what they leave out outside; nothing else of `~/.config/git`
is shown (`config.ro=git` is refused: its `config` and `credentials` hold
helpers and tokens).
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
  (when `$HOME` is a toolbox home inside the passwd home, OpenSSH expands
  `~` with the passwd entry: the file is bound under the passwd home only
  when the session's passwd entry could not name `$HOME`). `~/.ssh/config` is not: a
  `Host` alias in a remote URL does not resolve.
- The synthesized `~/.gitconfig` then carries `gpg.format`,
  `user.signingkey` (an SSH key path becomes `key::<public key>`) and
  `commit.gpgsign`/`tag.gpgsign`; never `gpg.program` or `gpg.ssh.program`.
- Each socket must be yours and answer as that agent (`ssh-add -l`,
  `GETINFO version`, probed with the `timeout` the preflight resolved, never
  one from `PATH`); otherwise the launch warns and goes on without it, so
  a variable pointing at another socket (the session bus) gets nothing.

A forwarded agent signs and authenticates for the session: while your keys
are loaded (and the passphrase cached), the model can sign anything and push
or connect anywhere those keys reach. It cannot read or copy the keys.

## What the installer detects

The install ends with `pi-guarded --check` in an empty project (the preflight
and the end-to-end check) and by starting Pi in the sandbox (`pi --version`),
to verify the whole chain. It detects, into `~/.config/pi-guard/auto.conf`
(rewritten by every install):

- the PATH directories under the home (mounted read-only) and the tool roots
  their links point into (`~/.local/share/uv` for a linked Python, ...);
  protected ones (`~/.config/...`, `~/.composio`, ...) are listed, not mounted;
- the toolchain homes (`mount.tool=`): `CARGO_HOME` (`~/.cargo`),
  `RUSTUP_HOME` (`~/.rustup`), the first `GOPATH` entry (`~/go`),
  `BUN_INSTALL` (`~/.bun`), uv's data directory, the pnpm store under
  `PNPM_HOME`, when they are under the home and look like that tool's
  directory, and, when `pipenv` is installed, the directory it keeps its
  virtualenvs in (`WORKON_HOME`, by default `~/.local/share/virtualenvs`).
  Nothing detected is mounted read-write. They are mounted read-only, so what is installed runs and a
  session writes nothing there; `setting.tool_homes=rw` lets it download and
  build into them (see [Caches and toolchain homes](PI-GUARDED.md#caches-and-toolchain-homes));
- the version managers (pyenv, nvm, volta, mise, asdf, sdkman), mounted
  read-only so the interpreters they installed run;
- what each installed Pi package needs (see [Pi packages](PI-GUARDED.md#pi-packages)):
  the agent-dir entries it writes (`agent.rw=`), its settings directory under
  `~/.config` (`config.ro=`/`config.rw=`) and the variables it reads, by name;
- the variables `mcp.json`/`models.json` interpolate (`${WP_TOKEN}`) and the
  exported `*_API_KEY`/`*_API_TOKEN` ones, passed **by name**: values are read
  from the shell that starts `pi-guarded`, never stored;
- the state directories Pi Packages keep in the agent dir (writable),
  except what the launcher keeps read-only (its `AGENT_RO_FORCED` list:
  `npm/`, `git/`, `extensions/`, `bin/`, `install/`, `skills/`, `prompts/`,
  `themes/`, `agents/`, `workflows/`) and what it already makes writable.

The site of the guard (`site.json`: this home and its `/home` ↔ `/var/home`
spelling) is detected the same way. Your own `~/.config/pi-guard/config` is
read after `auto.conf` and never rewritten; `setting.autodetect=false` there
ignores `auto.conf`. `./install.sh --print-auto-conf` prints what an install
would write to `auto.conf` now, and nothing else (`autoinstall.sh --diff`
uses it).

## What gets installed

- `~/.pi/agent/extensions/pi-security-guard/`: the guard, the vendored
  policies and `site.json` (this home, its `/home` ↔ `/var/home` spellings and
  the scratch dir). Auto-discovered, so a plain `pi` loads it too. (With
  `--system`: a link to `/opt/pi-guard/guard`.)
- `~/.pi/agent/AGENTS.md`: the sandbox rules (only when absent; `--force-agents`
  replaces it after a backup).
- `~/.local/share/pi-guard/`: the manifest, `ext-agent.mjs` and the reference
  security keys (with `--system`: in `/opt/pi-guard`).
- `~/.local/bin/pi-guarded` and `~/.config/pi-guard/config` (never overwritten;
  see `share/config.example`). An optional `~/.config/pi-guard/allow.json`
  (see `share/allow.json.example` and [POLICY.md](POLICY.md#extra-allow-rules-allowjson))
  adds allow rules for the guard.
- `~/.config/pi-guard/env`: created once (mode 600, a comment line only)
  for the `KEY=VALUE` secrets of the session, then kept.
- `~/.pi/agent/settings.json`: created with the security keys when missing;
  with `--enforce-settings` an existing one gets them (backup in
  `settings.json.bak`).

## Verify an install (`--check`)

```bash
./install.sh --system --check     # or ./install.sh --check for a user install
./autoinstall.sh --check          # the same, through the guided front end
```

A read-only verification of what is installed against its manifest and this
checkout. It changes nothing and exits 1 on any problem (each one printed as
`PROBLEM:`), 0 when the install is intact. It checks:

- system install: the launcher's own lock check (every file root-owned and
  writable by nobody else, no writable directory up to `/`), the manifest,
  the launcher, `AGENTS.md`, that `system.conf` holds only lines
  `install.sh` writes, and that `~/.pi/agent/extensions/pi-security-guard`
  and `~/.local/bin/pi-guarded` link to `/opt/pi-guard`;
- user install: the manifest and that the guard directory has no writable
  entry;
- both: `ext-agent.mjs` and `settings.base.json` against the checkout;
- both: the guard's self-test in every policy mode, that its `site.json`
  names this home, every guard and policy file against the checkout (an
  older or edited install shows here), the launcher on `PATH`, that
  `settings.json` keeps the security keys, and that `bwrap`, `timeout`,
  `sha256sum` and `git` are installed.

`pi-guarded --check` is the other half: it proves the chain in a real
sandbox ([PI-GUARDED.md](PI-GUARDED.md#after-an-update-pi-guarded---check)).

## Update and remove

Rerun `./install.sh` (with `--system` if that is how it was installed; or
`./autoinstall.sh --system`) after pulling a new guard, and
`./autoinstall.sh --diff` to see what your config lacks since; `--uninstall`
removes the guard, the launcher and the manifest.

- `./install.sh [--system] --dry-run` detects and checks and writes nothing:
  the install mode, `system.conf`, `site.json`, `auto.conf`, what would
  happen to `settings.json` and `AGENTS.md`. With `--uninstall` it lists what
  would be removed.
- `./install.sh [--system] --uninstall` removes the guard, the launcher,
  `auto.conf` and `~/.local/share/pi-guard` (and the `AGENTS.md` link of a
  system install); with `--system` also `/opt/pi-guard`, through `sudo`
  (the committed `install-system.sh`, so only from the git checkout). It
  keeps your `config`, `env`, `AGENTS.md` and `settings.json`.
- After a Pi update or a new package, run `pi-guarded --check`
  ([PI-GUARDED.md](PI-GUARDED.md#updating-pi-and-its-packages)).

**Never run the installer against your real home while developing:** see
[CONTRIBUTING.md](../CONTRIBUTING.md).
