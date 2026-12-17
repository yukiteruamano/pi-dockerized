# pi-guarded — the Pi security guard, native

Secures a [Pi](https://github.com/earendil-works/pi) (`@earendil-works/pi-coding-agent`)
installed natively in a toolbox or distrobox (Fedora Kinoite, Silverblue and
other immutable hosts): no image, no Docker, nothing in `/usr`.

Two layers, both installed by `install.sh`:

- **`pi-security-guard`** (`extensions/pi-security-guard/`): a Pi extension
  that checks every tool call (bash, read, write, edit, MCP, extension tools)
  of every session of the Pi process, subagents included, against backstops
  and the vendored policy sets (`policies/`). It refuses what destroys, leaks
  or escapes, asks you first where the call is ordinary work you should see
  (a destructive action, a push, a download piped into a shell; under
  `strict`, every command and write), and records both in an audit log. Pi
  auto-discovers it, so a plain `pi` loads it too.
- **`pi-guarded`** (`bin/pi-guarded`): starts Pi inside a
  [bubblewrap](https://github.com/containers/bubblewrap) sandbox (`bwrap`,
  unprivileged, present in every Fedora toolbox) after checking the guard:

| Protection | How |
|---|---|
| Guard integrity | root-owned install (`--system`), SHA-256 manifest, self-test before every launch (fail closed, exit 5) |
| Guard still wired | end-to-end check: the installed Pi loads the guard and sends its tool calls through it (`--check`, and once after every Pi, guard, settings or package change) |
| Every session | a process-wide hook judges sessions started without extensions too (isolated subagents); where it cannot be installed, starting a subagent is refused |
| Questions | destructive actions, `git push`/`rebase`, a download piped into a shell, writes to the project's `.pi/`: asked per call; `strict` asks about every command and write and refuses uploads; no dialog means refused |
| Audit | every refusal and every answered question, with its rule: `pi-guarded --audit` |
| Dotenv files | the project's `.env*` read as empty in the session; values reach programs only through the environment you chose |
| Pi settings | security keys checked before every launch (`share/ext-agent.mjs`) |
| Clean environment | rebuilt from nothing; secrets only from `~/.config/pi-guard/env` or by name |
| Private filesystem | tmpfs over the host home, the toolbox home, all of `/run`, `/tmp`, the host's journal and core dumps; writable: the project, `/tmp/pi` and `~/.cache`; the toolchain homes (Go, Cargo, Bun, the pnpm store) read-only unless `setting.tool_homes=rw`, their program directories read-only always |
| Git metadata | `.git`/`.gitmodules` (nested too, worktrees) bound read-only; post-session check of hooks and config |
| No privileges | `no_new_privs`, all capabilities dropped; `sudo` cannot elevate |

## Layout

```
autoinstall.sh          guided front end of install.sh: checks what an install
                        needs, asks, runs it; --diff compares your config
                        with the defaults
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
docs/                   THREAT-MODEL.md (threats, status, evidence) and
                        GUARD-RULES.md (every rule id a refusal can name)
```

Requirements in the toolbox: `node` (22+), `bwrap`, `sha256sum`, and Pi
installed with its own installer (`~/.pi/agent/bin/pi`).

## Install

Run it from the shell you use Pi from (its PATH and exported variables are
detected). The short way is the guided installer, which checks what is
needed, asks where and how to install and shows the command before running
it (see "Guided install and config check"):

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
| `--policy M`, `--git-writable`, `--network-none` | The system floors, as in `install.sh --system` |
| `--enforce-settings`, `--force-agents` | Write the security keys into `settings.json` / replace `AGENTS.md` with the sandbox rules |
| `--dry-run` | Detect and check, write nothing |
| `--uninstall` | Remove the guard, the launcher and `auto.conf` (asks first in a terminal; your config and env file are kept) |
| `--diff` | The configuration report below |
| `-y`, `--yes` / `--no-color` | No confirmation / plain output |

Before an install it lists every requirement that is missing (Node, a
working `bwrap`, Pi's agent dir, `sudo` for `--system`) in one go, and when
a system install would change the floors of the installed `system.conf`
(a `--policy strict` you chose earlier, say) it shows the change and asks.
Exit status: 0 done, 2 wrong usage, 3 a requirement is missing, otherwise
`install.sh`'s own.

**`./autoinstall.sh --diff`** compares what you have with the defaults of
the checkout, section by section, and writes nothing (you make the changes
by hand: the files are yours):

| Section | Compared with | Reports |
|---|---|---|
| `config` | `share/config.example` and the launcher's defaults | **MISSING** keys the template documents and your file does not mention (added since it was created), **NOT ACCEPTED** lines the launcher stops at (every one, with its reason), **OUTDATED** comments that show an older default, **CUSTOM** values that differ from the default (your choices, nothing to do) |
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
- the toolchain homes (`mount.tool=`): `CARGO_HOME` (`~/.cargo`),
  `RUSTUP_HOME` (`~/.rustup`), the first `GOPATH` entry (`~/go`),
  `BUN_INSTALL` (`~/.bun`), uv's data directory and the pnpm store under
  `PNPM_HOME`, when they are under the home and look like that tool's
  directory. They are mounted read-only, so what is installed runs and a
  session writes nothing there; `setting.tool_homes=rw` lets it download and
  build into them (see "Caches and toolchain homes");
- the version managers (pyenv, nvm, volta, mise, asdf, sdkman), mounted
  read-only so the interpreters they installed run;
- what each installed Pi package needs (see "Pi packages"): the agent-dir
  entries it writes (`agent.rw=`), its settings directory under `~/.config`
  (`config.ro=`/`config.rw=`) and the variables it reads, by name;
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

Rerun `./install.sh` (with `--system` if that is how it was installed; or
`./autoinstall.sh --system`) after pulling a new guard, and
`./autoinstall.sh --diff` to see what your config lacks since; `--uninstall`
removes the guard, the launcher and the manifest.

## Use

```bash
pi-guarded [PI ARGS]          # Pi in the current directory (the project)
pi-guarded --policy strict    # one run in another policy mode
pi-guarded --shell            # bash in the same sandbox, to see what Pi sees
pi-guarded --dry-run          # print the bwrap command
pi-guarded --check            # preflight, mounts and variables, diagnostics, end-to-end check
pi-guarded --audit            # what the guard refused or asked about (--since 7d, --rule ID, --json)
```

Inside the sandbox the project, `/tmp/pi` and `~/.cache` are writable (the
toolchain homes too with `setting.tool_homes=rw`), plus the agent dir's runtime state (`sessions/`, `auth.json`,
`mcp-auth.json`, `mcp.log`, `models-store.json` and the `agent.rw=` entries:
the installer adds `memory`, `agent-memory`, `subagents.json`,
`powerline-footer` and `vibes` for the packages that use them). The agent dir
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

### Which home

The session's home is `$HOME` as the toolbox sets it: a toolbox with its own
home (`HOME=/var/home/you/toolboxes/dev`), another one with another home, or
the default toolbox whose home is the host's. Nothing is hard-coded:

- every path of the installer, the launcher and the guard derives from
  `$HOME` (and `XDG_CONFIG_HOME`/`XDG_DATA_HOME` when set), with the
  `/home` ↔ `/var/home` spellings of an immutable host resolved;
- when the passwd entry names another home (the host's), that one is hidden
  behind a tmpfs and its dot-directories are never mountable; the session
  gets a passwd entry of its own naming the sandbox home, so `ssh`, `git`
  and every program agree with `$HOME`;
- when `$HOME` *is* the passwd home (a default toolbox), the same protected
  list applies to it (credential stores, browser profiles, start-up files,
  history), and what you mount is judged against it;
- the session writes only to the project, `/tmp/pi`, `~/.cache`, the listed
  state entries and, with `setting.tool_homes=rw`, the toolchain homes:
  nothing lands in the host home.

### Dotenv files

The project's dotenv files (`.env`, `.env.local`, `.env.production`,
`.env-prod`, ...; not the templates: a name with `example`, `sample`,
`template`, `dist` or `defaults` in its suffix, such as `.env.example` or
`.env.local.example`) are bound as empty files in the session, nested ones
too (they read as empty for `cat`, a dotenv loader and Git): a
test runner or a script the session starts cannot read what the model itself
is refused. `setting.dotenv` in the config chooses:

| Value | The files | The values |
|---|---|---|
| `mask` (default) | read as empty | only what `~/.config/pi-guard/env` and `env.pass=` give |
| `env` | read as empty | also the `KEY=VALUE` lines of the project's `.env`, as environment. What you pass yourself wins (`env.pass=`, then the env file). Names that steer the sandbox, the runtime or where the agent and its tools connect (`PATH`, `NODE_*`, `GIT_*`, proxies, a provider's `*_BASE_URL`) are left out and listed at start: put those in the env file if the session needs them |
| `visible` | as they are | the guard still refuses the model reading them |

A dotenv file is `.env`, `.env.local`, `.env-prod` and the like, and the
`*.env` spelling (`prod.env`, `docker/app.dev.env`), anywhere in the project
tree (dependency directories such as `node_modules` are not searched);
templates (`.env.example`, `example.env`) stay readable. A link named like
one masks the project file it points at. A file created during the session
is not masked: the guard refuses to read it by name. Work that needs the real
files (running the app against its `.env`) is done outside the session, in
the toolbox.

`hide=FILE` masks any other file the same way, and `hide=DIR` empties a
directory, also inside the agent directory (`hide=~/.pi/agent/sessions/old`);
the agent directory itself, its `settings.json`, `AGENTS.md` and the guard
cannot be hidden.

### Pi packages

Packages run inside Pi, so the sandbox has to show each one what it needs
and nothing else. `install.sh` reads the installed packages and writes the
lines into `auto.conf`; `pi-guarded --check` has a section per package that
says what it will and will not find.

| Package | In the sandbox |
|---|---|
| `pi-memory` | `agent.rw=memory`; `PI_MEMORY_*` by name; `qmd` when it is on PATH (index in `~/.cache/qmd`). Its tools are data: a memory can say anything |
| `@tintinweb/pi-subagents` | `agent.rw=agent-memory`, `agent.rw=subagents.json`. Every subagent session is judged, isolated ones too; its questions reach your dialog, labelled. Worktree isolation needs `setting.git_readonly=false` |
| `@juicesharp/rpiv-ask-user-question` | its questions are text, never judged as commands; settings read-only |
| `rpiv-todo`, `rpiv-btw`, `rpiv-args` | data only; `rpiv-args` runs the shell embedded in a skill itself (not a tool call: the sandbox bounds it) |
| `rpiv-advisor`, `rpiv-i18n`, `rpiv-pi`, `@dietrichgebert/ponytail` | `config.rw=`: `/advisor`, the locale, `/rpiv-models` and ponytail's settings are saved and kept |
| `rpiv-workflow` | `config.ro=`: its configuration is TypeScript that Pi imports, so it is never writable in a session; the project's `.rpiv/workflows/` is asked about |
| `rpiv-web-tools` | provider keys through the env file or `env.pass=` (`BRAVE_API_KEY`, `TAVILY_API_KEY`, ...); its `config.json` holds keys in clear text, so it is shown read-only and the model is refused reading it. In `strict`, `web_search`/`web_fetch` are asked about |
| `pi-powerline-footer` | `agent.rw=powerline-footer`, `agent.rw=vibes`; shell history stays hidden |

Things that change Pi itself stay outside the session, with a plain `pi`:
installing or updating packages (`/rpiv-setup`), `/powerline` and `/vibe`
presets that write `settings.json`, saving keys with `/web-tools`, editing
user-scope agents with `/agents`. `config.ro=NAME` in your config takes back
a detected `config.rw=NAME`.

### Policy modes

| | `balanced` (default) | `strict` | `off` (`none`) |
|---|---|---|---|
| Backstops (secrets, host escapes, persistence, system destruction, Git metadata) | refused | refused | refused |
| Vendored pattern sets | its selection refuses | its selection refuses, the rest becomes the reason of a question | not loaded |
| Destructive actions | asked | refused | asked |
| `git push`, `git rebase` | asked | asked | asked |
| A download piped into a shell; writes to the project's `.pi/`, `.agents/` | asked | refused | asked |
| Uploads of local data (a request body or file sent with a downloader, a copy to a remote, ...) | allowed | refused | allowed |
| Any other shell command, write or unmodelled tool | allowed | asked | allowed |
| Reading and searching | allowed | allowed | allowed |

A question is Pi's dialog with the reason, the rule and the command;
approving covers that one call. Under `strict` a tool (never the shell) can
be approved for the rest of the session, and `setting.allowed_tools` lists
tools that are not asked about. Where nobody can be asked (print mode, RPC,
a subagent whose parent has no dialog) a question is a refusal. Every
refusal ends with its rule, `[pi-guard-21:backstop/persistence]`;
`docs/GUARD-RULES.md` lists them all.

Text is not a command: a commit message, a search pattern, what `echo`
writes into a file, the body of a quoted here-document, the content of the
`write` and `edit` tools, a question, a todo or a memory entry can name a
privilege tool, a destructive command or a credential file without being
refused. The same text handed to a shell or an interpreter is judged as the
command it becomes.

### Caches and toolchain homes

A toolbox with its own home keeps the host's home clean, so what a session
downloads belongs in that toolbox home, not in a tmpfs lost on exit:

- **`~/.cache` and `~/.npm`** (uv, pip, Go's build cache, ccache,
  Playwright, npm's downloads, ...) follow `setting.cache`:
  - `persist` (default under `balanced` and `off`): the toolbox's own,
    mounted read-write, so nothing is downloaded or compiled twice. Hidden
    inside `~/.cache`: `pi-guard`, Claude's, Emacs's and the browsers'
    directories, thumbnails and keyring files.
  - `session` (default under `strict`): each session gets empty ones. They
    are made on disk when it starts (in `~/.cache/pi-guard/session-cache/`,
    which no session sees; on disk because a build cache can take
    gigabytes) and deleted when it ends, also after `--check`, an error or
    Ctrl+C. A launcher that is killed (a closed terminal) cannot delete
    its own: the next `pi-guarded` start does, once that process is gone.
    Starting and closing stay quick; what costs is the cold start of every
    build tool, each session (uv, pip, Go, Playwright, ccache download and
    compile again).

  `setting.cache=session` or `=persist` in `~/.config/pi-guard/config`
  overrides the default in every policy mode, and `pi-guarded --check` says
  which one is in effect (`Cache:`). With `session`, one directory can stay
  the toolbox's: `mount.rw=~/.cache/pypoetry`. Caches inside the project
  (`target/`, `node_modules/`, `.cache/`) are the project's files and stay
  either way.
- **Toolchain homes** (`mount.tool=DIR`: detected by the installer, or yours
  in the config) are mounted **read-only by default, in every policy mode**:
  Go's module cache, Cargo's registry and Git checkouts, Bun's install cache,
  the pnpm store, rustup's toolchains. What is installed runs, and building
  and testing work with what is already downloaded; a session leaves nothing
  there for a later build of yours to pick up. A new dependency (`cargo add`,
  `cargo fetch`, `go get`, `go mod download`, `bun install` of a package that
  is not in the cache) or toolchain (`rustup toolchain install`,
  `uv python install`) fails with "read-only file system": fetch it yourself,
  outside the session, and go on. Their token files (`credentials`,
  `credentials.toml`) are masked.
- **`setting.tool_homes=rw`** (one line in `~/.config/pi-guard/config`, any
  policy mode) mounts them read-write: those downloads then work inside the
  session and persist. To open only a download cache and keep the rest
  read-only, leave the setting alone and name the directory:
  `mount.rw=~/.cargo/registry`, `mount.rw=~/go/pkg`. `pi-guarded --check`
  shows which of the two is in effect (`Tools:`).
- **Their program directories** (`DIR/bin` and the PATH directories inside)
  hold what your shell also runs *outside* the sandbox, so they are
  **read-only whatever `setting.tool_homes` says**: the tools run, but a session cannot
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
The same dialog asks about a `git push` or `git rebase`, a download piped
into a shell and a write to what later Pi sessions load from the project
(see "Policy modes").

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
- the process-wide hook is in place and a session started without
  extensions (as an isolated subagent is) gets the same refusals;
- Pi has no built-in tool the policy does not model (a warning).

Before it, `--check` prints diagnostics that stop nothing: tools on PATH the
sandbox will not show, languages the project uses without their toolchain, a
virtualenv outside the mounts, variables `mcp.json` interpolates that are
not passed, the dotenv mode, and a section per installed Pi package. Each
line names the config line that fixes it.

It ends with a summary of the last week of the audit log, guard errors
included. `--check` always runs it and fails (exit 5) when it fails or
cannot run. A session runs it once whenever Pi's version, the guard, the
policy, the settings or the installed packages changed since it last passed:
a failure stops the launch; when it cannot run (a Pi whose SDK it cannot
drive) the session starts with a warning. Without a managed Pi install
(`~/.pi/agent/install`) there is no SDK to start and it is skipped.

### The audit log

`~/.local/state/pi-guard/audit.jsonl` (JSON lines, credentials redacted,
`0600`, rotated to `.1` at 5 MiB) holds a line per call the guard refused or
asked about (verdict, your answer, rule, reason, tool, session, whether a
subagent made it, project, the redacted input), per session start (guard
version, policy, whether every session is covered) and per guard warning.
Calls that simply pass are not logged, nor is an approved blanket question
of `strict`. The model cannot read or change the log: tool calls naming it
are refused.

```bash
pi-guarded --audit                       # summary: verdicts, answers, rules ranked, guard starts
pi-guarded --audit --since 7d            # 30m, 12h, 7d or an ISO date
pi-guarded --audit --rule backstop/secret-path --verdict deny
pi-guarded --audit --tool bash --project ~/GIT/app --subagents
pi-guarded --audit --json                # the matching lines
pi-guarded --audit --export-corpus       # refused commands in the corpus format, to fix a false positive
```

A refusal of ordinary work is a bug: the rule in the log, the command and
`--export-corpus` are what a fix needs (`CONTRIBUTING.md`). The state files
Pi keeps in the agent dir's tmpfs are lost with the session; this log is
where to look when something misbehaved. `PI_DOCKERIZED_AUDIT_FILE` names
another file for a plain `pi` (`off` turns it off).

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
  never sees it; only the sandbox bounds it. The same goes for the shell
  they run themselves (the commands embedded in a skill, a workflow's gates)
  and for bash-mode lines you type.
- **Write now, run later.** A script written by the `write` tool, a
  here-document or `echo` is text when it is written and `bash script.sh`
  when it runs: its content is not read again. The sandbox bounds it;
  `strict` asks about every command.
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
bash -n install.sh install-system.sh autoinstall.sh bin/pi-guarded tests/*.sh scripts/*.sh
uvx --from shellcheck-py shellcheck -x -S warning install.sh install-system.sh autoinstall.sh bin/pi-guarded tests/*.sh scripts/*.sh
for f in extensions/pi-security-guard/*.mjs share/*.mjs; do node --check "$f"; done
node tests/security-guard.test.mjs
node tests/guard-extension.test.mjs
node tests/ext-agent.test.mjs
node tests/threat-matrix.test.mjs   # docs/THREAT-MODEL.md and GUARD-RULES.md against the guard and the tests
bash tests/pi-guarded.test.sh       # skips without usable bwrap
```

The guard keeps the environment names it had in the Docker harness this
project started as (`PI_DOCKERIZED_POLICY`, `PI_DOCKERIZED_TEST`, ...).
Any change to `extensions/pi-security-guard/` or `policies/` bumps
`GUARD_VERSION` in `policy.mjs` (CI checks it on pull requests).
