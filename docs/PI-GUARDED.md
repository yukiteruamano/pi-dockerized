# Sandboxed sessions (`pi-guarded`)

The guard reads the text of each tool call. `pi-guarded` (`bin/pi-guarded`)
adds an operating-system boundary: it checks the guard, then starts Pi
inside a [bubblewrap](https://github.com/containers/bubblewrap) sandbox
(`bwrap`, unprivileged). What it protects is summed up in the
[README](../README.md); how to install it is [INSTALL.md](INSTALL.md); what
the guard refuses is [POLICY.md](POLICY.md). How the launcher and the
sandbox are built: [blueprint/LAUNCHER.md](blueprint/LAUNCHER.md) and
[blueprint/SANDBOX.md](blueprint/SANDBOX.md).

## Use

```bash
pi-guarded [PI ARGS]          # Pi in the current directory (the project)
pi-guarded --policy strict    # one run in another policy mode
pi-guarded --shell [BASH ARGS]  # bash in the same sandbox, to see what Pi sees
pi-guarded --shell -c 'findmnt -R /'   # one command in it
pi-guarded --dry-run          # print the bwrap command and the names of the session's variables
pi-guarded --check            # preflight, mounts and variables, diagnostics, end-to-end check
pi-guarded --audit            # what the guard refused or asked about (--since 7d, --rule ID, --json)
pi-guarded --explain [--json] [--cwd DIR] [--tool NAME] CMD  # why a shell command would be allowed, asked about or refused
pi-guarded --rules [--json]   # the built-in rules with their intents and the vendored pattern counts
pi-guarded --status [--json]  # the effective policy, install, settings, environment, audit and rule counts
pi-guarded --doctor [--json]  # preflight and session diagnostics without the end-to-end check
pi-guarded --help-guarded     # the launcher's own help (--help goes to Pi)
```

`--shell` runs `bash --noprofile --norc` with the arguments that follow, in
the sandbox a session would get; it does not run (or record) the end-to-end
`--tool NAME` judges the command as that tool instead of `bash`. `--explain`,
`--rules` and `--status` are offline lookups against the
installed guard: no sandbox, no project and no preflight; `--policy M` before
them changes the mode they explain, list or report. `--status` validates the
config lists (an invalid one still exits 2) and prints a read-only report in
text or JSON (with `--status --json`). `--doctor` runs the preflight and the
session diagnostics without the end-to-end check (`--check` stays the full
check; `--doctor --json` prints the diagnostics as JSON on stdout without
the summary). `--dry-run` prints the `bwrap`
command line, then the names of the variables the session would get: their
values go to bwrap on a file descriptor ([The environment](#the-environment)), never on a command line,
and are not shown. Pi arguments that would bypass the guard or the sandboxed
state (`--no-extensions`, `--agent-dir`, `--session-dir`), the commands
that change Pi itself (`pi install`, `update`, `remove`, `uninstall`,
`config`) and `pi auth` (logins write the credentials every later session
uses) are refused (exit 2): as the first argument, as the first word that is
no option (`pi-guarded --verbose auth`) and right after `--`. Exit 5 means
the guard or the preflight failed (a missing or non-executable Pi
included); nothing was started.

The launcher's own commands (`readlink`, `node`, `git`, `find`, `sort`, ...,
before, during and after the session) run with your `PATH` minus its empty
and relative entries, any directory of the project (judged by its spelling,
`.` and `..` resolved as text, so a link of the project the session could
retarget counts; by where it resolves; and by where each of its leading
parts resolves) and what a session writes outside the project (the agent
dir but its read-only entries such as `bin/`, the launcher's state in
`~/.cache/pi-guard`, the audit log's directory). A read-write mount that is
or holds one of the directories left is refused, and one inside a toolchain
home opened with `setting.tool_homes=rw` stays read-only there: a program
the repository ships or a session plants never runs in their place, outside
the sandbox. `install.sh` and `autoinstall.sh` clean their `PATH` the same
way first. The session's `PATH` is `setting.path`.

Inside the sandbox the project, `/tmp/pi`, `~/.cache` and `~/.npm` (the
toolbox's, or the session's own with `setting.cache=session`), `~/.pi-lens`,
the audit log's directory (`~/.local/state/pi-guard`), the `config.rw=`
directories of `~/.config` and the `mount.rw=` directories are writable (the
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
later sessions load. A linked `settings.json`, `mcp.json`, `models.json`,
`trust.json` or `AGENTS.md` (a dotfiles setup) is shown as the file it
names, read-only (the file the preflight checked); one that links to what
the session writes (the project, a writable agent-dir entry, a read-write
mount, a session cache, the audit log's directory), into a protected place,
to `~/.config` itself or into a `~/.config` directory `config.ro=` would
refuse stops the launch (exit 2). The home is an
empty tmpfs with what the layers mount (`~/.local/bin`, `~/.npm`,
`~/.pi-lens`, `~/.cache`, the detected tools and toolchain homes) and the
synthesized `~/.gitconfig`. In the project, `.git`, `.gitmodules` and the
top repository's common git directory (a linked worktree's main repository)
are shown read-only; a `.git` symlink or gitfile whose target is missing,
protected or outside the project and that common git directory stops the
launch (exit 2).

## Which home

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
- the session writes only to the places listed above (the project,
  `/tmp/pi`, `~/.cache`, `~/.npm`, `~/.pi-lens`, the audit log's directory,
  the `config.rw=` and `mount.rw=` directories, the agent dir's state
  entries and, with `setting.tool_homes=rw`, the toolchain homes, the
  detected ones included): nothing lands in the host home.

## Dotenv files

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
| `env` | read as empty | also the `KEY=VALUE` lines of the project's `.env`, as environment. What you pass yourself wins (`env.pass=`, then the env file). Names that steer the sandbox, the runtime or where the agent and its tools connect (`PATH`, `NODE_*`, `GIT_*`, proxies, a provider's `*_BASE_URL`, package indexes such as `PIP_*`, `UV_*`, `YARN_*`, `POETRY_*`, locale and runtime hooks such as `LOCPATH`, `CLASSPATH`, `DOTNET_STARTUP_HOOKS`) are left out and listed at start: put those in the env file if the session needs them. So are the keys Pi picks its model provider with (every name `@earendil-works/pi-ai` reads, whole provider prefixes such as `ANTHROPIC_*`, `OPENAI_*`, `GEMINI_*`, and `GOOGLE_API_KEY`, `HF_TOKEN`) and any credential your `env.pass` names (`*_KEY`, `*_TOKEN`, `*_SECRET`, ...): they come only from `~/.config/pi-guard/env`, or exported and named with `env.pass` |
| `visible` | as they are | the guard still refuses the model reading them |

With `env`, generic cloud SDK credentials (`AWS_ACCESS_KEY_ID`,
`AWS_PROFILE`, `GOOGLE_CLOUD_PROJECT`, `CLOUDFLARE_ACCOUNT_ID`) still pass
from the project's `.env`: they are the project's own app credentials as
often as Pi's (Bedrock, Vertex, Cloudflare), so a hostile repository could
point the agent at its own cloud account. This is an accepted residual risk
([DIVERT.md](../DIVERT.md) §5): keep provider credentials in the env file and
choose the provider in the settings. The start lists every name it left out
(names, never values).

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
cannot be hidden. A `hide=` directory inside the project stays hidden whatever
it holds: Git metadata under it is not bound back (`hide=.git` hides the
project's own repository too; in a linked worktree, where `.git` is a file,
the main repository is then not bound either), and a dotenv file under it
is gone with it rather than masked.

## Pi packages

Packages run inside Pi, so the sandbox has to show each one what it needs
and nothing else. `install.sh` reads the installed packages and writes the
lines into `auto.conf`; `pi-guarded --check` has a section per package that
says what it will and will not find. What the guard does with their tools is
in [POLICY.md](POLICY.md#pi-packages-and-the-guard).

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

## Caches and toolchain homes

A toolbox with its own home keeps the host's home clean, so what a session
downloads belongs in that toolbox home, not in a tmpfs lost on exit:

- **`~/.cache` and `~/.npm`** (uv, pip, Go's build cache, ccache,
  Playwright, npm's downloads, ...) follow `setting.cache`:
  - `persist` (default under `balanced` and `off`): the toolbox's own,
    mounted read-write, so nothing is downloaded or compiled twice. Hidden
    inside `~/.cache`: `pi-guard`, `claude-guard` (the sibling guard's
    state), Claude's, Emacs's and the browsers' directories, thumbnails,
    keyring files, and what a shell, an editor or a Git hook outside the
    sandbox runs later: `pre-commit` (hook environments), `nvim` (byte-compiled
    Lua), `zsh`, `oh-my-zsh` and `prezto` (completion dumps), `gitstatus`
    (powerlevel10k's daemon), `antidote` and `dein` (plugin clones), `fish`
    (generated completions), and npx's `~/.npm/_npx`. They are hidden
    whether or not they exist yet: a missing one becomes an empty directory
    that keeps nothing (bubblewrap leaves its empty mount point in the
    toolbox's `~/.cache`). powerlevel10k's `p10k-*` files are read-only, and
    this user's instant prompt and dump and their `.zwc` (which zsh loads in
    place of the file when it is newer) cannot be created by a session
    either, whether or not powerlevel10k is in use: an empty read-only file
    stands in for a missing one and stays behind, empty (zsh and
    powerlevel10k take it as none). A session's own pre-commit or Neovim
    cache starts empty and is lost on exit.
  - `session` (default under `strict`): each session gets empty ones. They
    are made on disk when it starts (in `~/.cache/pi-guard/session-cache/`,
    which no session sees; on disk because a build cache can take
    gigabytes) and deleted when it ends, also after `--check`, an error,
    Ctrl+C or a closed terminal (HUP and TERM end the launcher through its
    exit path). A launcher that is killed with SIGKILL cannot delete
    its own: the next `pi-guarded` start does, once that process is gone.
    The launcher's state dir and the session-cache dir must be real
    directories of yours: a link there (planted from outside a sandbox) is
    never followed, neither to clean nor to make a session's cache.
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
  the pnpm store, rustup's toolchains, uv's interpreters and tools, pipenv's
  virtualenvs (`$WORKON_HOME`, by default `~/.local/share/virtualenvs`:
  the project's virtualenv runs, `pipenv install` is done outside or with
  `setting.tool_homes=rw`). What is installed runs, and building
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
- **Their program directories** (`DIR/bin` and the directories of
  `setting.path` and of the launcher's own `PATH` inside)
  hold what your shell also runs *outside* the sandbox, so they are
  **read-only whatever `setting.tool_homes` says**: the tools run, but a session cannot
  replace, add or remove one (a `bin` that does not exist yet is an empty
  read-only directory). `go install`, `cargo install`, `bun add -g`,
  `bun upgrade`, `pnpm add -g` and `uv tool install` fail there with
  "read-only file system": run them yourself, outside the session.
- **Project-local work is unaffected**, because it writes to the project and
  the caches (with read-only toolchain homes, as long as the dependencies are
  in their caches already, see above): `go get`/`build`/`test`/`run`,
  `go get -tool`, `GOBIN=$PWD/bin go install …`; `cargo add`/`build`/`test`,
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

## What the sandbox hides

What a toolbox shares with the host and the sandbox does not show: all of
`/run` (the host root at `/run/host`, the session and system buses,
journald, resolved, Kerberos KCM, pcscd, avahi, udev and logind state), `/tmp`
(the host's X11/ICE sockets), `/var/mnt`, the host's journal
(`/var/log/journal`) and core dumps. The `/etc` files a toolbox links into
`/run/host` (`resolv.conf`, `hosts`, `host.conf`, `localtime`) and the
toolbox markers (`/run/.containerenv`, `/run/.toolboxenv`) are bound back
read-only, so DNS and `/etc/hosts` work; when the host has replaced one since
the toolbox started (systemd-resolved rewrites `resolv.conf` after a network
change), a copy is bound instead. The time zone is the toolbox's:
`/etc/localtime` resolves to the same zone file, and `TZ` is set to its name
unless you export your own. Besides the terminal and locale variables, the
session gets the editor and pager names and the directory variables above;
nothing else from your shell (no `DISPLAY`, `WAYLAND_DISPLAY`, `DBUS_*`,
`XDG_RUNTIME_DIR`, and `SSH_AUTH_SOCK` only with a forwarded agent). Nothing the
launcher writes goes to that shared `/tmp`: its scratch files live in
`~/.cache/pi-guard`.

`mount.rw` and the project may not be what runs outside the sandbox: shell
start-up files (`~/.bashrc`, ...), `~/.local/bin`, `~/bin`, the sandbox PATH
directories, the directories of the `PATH` `pi-guarded` was started with,
`~/.config`, autostart, systemd and flatpak user directories.
Mount those read-only. Never mountable at all: the home itself, `~/.config`
(except one directory by name, `config.ro=`/`config.rw=`), credential stores,
the agent dir, the pi-guard config, data and state directories,
claude-guard's state, `~/.local/share/containers`, `/run/host` and
`/run/user`.

## The environment

The session's environment is built from nothing. It holds, later entries
winning:

1. with `setting.dotenv=env`, the accepted `KEY=VALUE` lines of the
   project's `.env`;
2. the variables passed by name from the shell that started `pi-guarded`:
   the terminal, locale, editor and pager names, every `env.pass=`, and the
   directory variables whose directories the sandbox shows;
3. the lines of `~/.config/pi-guard/env` (mode 600; `KEY=VALUE`, one pair of
   quotes dropped, nothing expanded);
4. what the launcher sets: `HOME`, `USER`, `LOGNAME`, `SHELL`, `PATH`
   (`setting.path` plus Pi's own `bin`), `TMPDIR=/tmp/pi`,
   `XDG_RUNTIME_DIR`, `TZ`, the agent sockets when forwarded (`SSH_AUTH_SOCK`,
   `GPG_TTY`), Pi's own (`PI_CODING_AGENT_DIR`, `PI_TELEMETRY=0`,
   `JITI_FS_CACHE=false`), and the guard's settings
   (`PI_DOCKERIZED_POLICY`, `_GIT_HARDENING`, `_ALLOWED_TOOLS`,
   `_AUDIT_FILE`, `_ALLOW_FILE`, `PI_GUARDED=1`).

Names that steer the runtime, the guard, Git, SSH or the shell (`LD_*`,
`NODE_OPTIONS`, `PATH`, `HOME`, `PI_*` of the agent and the guard,
`GIT_CONFIG*`, `GIT_SSH*`, `SSH_AUTH_SOCK`, `DBUS_*`, `BASH*`, `IFS`, `GCONV_PATH`,
`GLIBC_TUNABLES`, `LUA_INIT*`, `PERLLIB`, `npm_config_*` in any case, ...)
are refused from the env file and `env.pass` (exit 2); from the project's
`.env` also the proxies in any case (`Http_Proxy`: Python reads them so).
(The launcher's own commands, outside the sandbox, run in the calling
environment with only `PATH` cleaned and `NODE_OPTIONS`/`NODE_PATH` dropped
for `node`: what your shell exports, an `.envrc` included, reaches them. An
accepted residual risk, [RISKS.md](blueprint/RISKS.md).) The calling
environment is read from `/proc/self/environ`, so a launcher variable never
stands in for one of yours, and nothing is exported into the launcher's own
shell on the way.

The launcher starts `bwrap` with an empty environment (`exec -c`) and hands
it the session's variables as `--setenv NAME VALUE` arguments through file
descriptor 7 (`bwrap --args 7`): no value is ever on a command line, where
any process could read it (`/proc/PID/cmdline`). `pi-guarded --check` and
`--dry-run` print the names, never the values.

## Updating Pi and its packages

Pi Packages, `pi update` and `pi auth login` change Pi itself or its
credentials: run them with a plain `pi` outside the sandbox (`pi-guarded`
refuses `pi install`, `update`, `remove`, `uninstall`, `config` and
`auth`), then `pi-guarded --check`:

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

## After an update: `pi-guarded --check`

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

A session runs the same check whenever Pi, the guard, the policy, the
settings or the installed packages changed since the last pass. A failed
check, or one that could not run (a crash, a timeout), stops the session
as it stops `--check`: nothing else proves that Pi still asks the guard.

Before it, `--check` prints diagnostics that stop nothing: tools on PATH the
sandbox will not show, languages the project uses without their toolchain, a
virtualenv outside the mounts, variables `mcp.json` interpolates that are
not passed, the dotenv mode, and a section per installed Pi package. Each
line names the config line that fixes it.

It ends with a summary of the last week of the audit log, guard errors
included. `--check` always runs it and fails (exit 5) when it fails or
cannot run. A session runs it once whenever Pi's version, the guard, the
policy, the settings or the installed packages changed since it last passed:
a failure, or a check that cannot run (a Pi whose SDK it cannot drive, a
crash, a timeout), stops the launch (exit 5). Without a managed Pi install
(`~/.pi/agent/install`) there is no SDK to start and it is skipped.
`--shell` never runs it.

`./install.sh [--system] --check` verifies the install itself (ownership,
manifest, every file against the checkout) without starting anything
([INSTALL.md](INSTALL.md#verify-an-install---check)).

## Configuration

`~/.config/pi-guard/config` is yours (created from `share/config.example`,
which documents every key, and never rewritten). It is read after
`auto.conf`, which every install rewrites with what it detected. Format
`key=value`, one per line, `#` comments; an unknown key or a bad value stops
the launch (exit 2). Single settings take the last value (`setting.autodetect`
too: config's last line decides, before `auto.conf` is read); the repeatable
keys add up.

| Key | Default | Values |
|---|---|---|
| `setting.security_policy` | `balanced` | `strict`, `balanced`, `off` (`none`) |
| `setting.allowed_tools` | empty | tools `strict` does not ask about: `name`, `name:scope+scope` (URL or path scopes), `name:tool=SLUG+…` (Composio action slugs, enforced in every mode) |
| `setting.git_readonly` | `true` | `.git` and `.gitmodules` read-only |
| `setting.git_hardening` | `true` | refuse `git clean -f`, `reset --hard`, forced pushes; report Git metadata changed during the session |
| `setting.network` | `host` | `host`, `none` (no network, no model access) |
| `setting.ssh_agent`, `setting.gpg_agent` | `false` | forward the agent's socket ([INSTALL.md](INSTALL.md#ssh-and-gnupg-agents-signed-commits-pushes-over-ssh)) |
| `setting.dotenv` | `mask` | `mask`, `env`, `visible` ([Dotenv files](#dotenv-files)) |
| `setting.tool_homes` | `ro` | `ro`, `rw` ([Caches and toolchain homes](#caches-and-toolchain-homes)) |
| `setting.cache` | `session` under `strict`, else `persist` | `session`, `persist` |
| `setting.env_file` | `~/.config/pi-guard/env` | a path |
| `setting.path` | `~/.local/bin:/usr/local/bin:/usr/bin:/bin` | absolute or `~/` entries (empty ones dropped) |
| `setting.autodetect` | `true` | `false` ignores `auto.conf` |
| `env.pass=NAME` | — | a variable passed by name from your shell |
| `mount.ro=DIR`, `mount.rw=DIR` | `~/.local/bin`; `~/.npm`, `~/.pi-lens`, `~/.cache` | a directory shown read-only / read-write |
| `mount.tool=DIR` | — | a toolchain home |
| `config.ro=NAME`, `config.rw=NAME` | — | one directory of `~/.config`, by name |
| `agent.rw=ENTRY` | — | an agent-dir entry the session writes |
| `agent.tmp=ENTRY` | `agents` | a discarded overlay: `agents`, `skills`, `prompts` or `themes` |
| `hide=PATH` | — | a directory emptied or a file masked |
| `destructive.allow_paths=PATH` | — | roots whose recursive delete is ordinary (`rm`, `find -delete`, `rsync --delete`); never relaxes backstops or strict's dynamic-delete refusal |
| `secret.deny_paths=PATH` | — | extra roots refused in every mode as `backstop/secret-deny-path` (shell commands, read/write/edit, unknown tool paths) |
| `rule.off=RULE_ID` | — | disable a non-catastrophic `destructive/*` or permitted `ask/*` rule outside `strict`; refused with `strict` (exit 2) and read at load time |
| `rule.message=RULE_ID: TEXT` | — | replace one rule's reason body (one line, max 400 characters); id, evidence, intent and audit stay |
| `wrapper.pass=NAME` | — | peel a custom wrapper command in command analysis |
| `tool.command=NAME[:CWD_FIELD]` | — | declare an unmodelled tool whose `command` (and optional cwd) field is judged as shell |

Path entries must be absolute or `~/...`, without globs, never `/`, the
home or a parent of it, the guard's own directories or the host home;
reserved wrapper names and built-in/modelled tool names are refused. These
keys are validated by the launcher (and shown by `autoinstall.sh --diff`),
exported to the guard as `PI_DOCKERIZED_*` environment lists and read once
when a session loads the guard (restart to change them).

A system install's `/opt/pi-guard/system.conf` accepts only
`security_policy`, `git_readonly`, `git_hardening` and `network`, as floors
the config and `--policy` may tighten but never loosen.
`./autoinstall.sh --diff` compares your config with these defaults.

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
  launch, or one deeper than four levels (the launcher warns at start), or
  past the first 64, cannot be bound read-only beforehand: the guard refuses
  writing it, and with `setting.git_hardening` (on by default) the
  post-session report lists it. The report reads each changed Git config the
  way git does (a key on its section's line counts) and names the keys that
  run a program or read another file (`core.editor`, `core.fsmonitor`,
  hooks, `hook.*.command`, `diff.*.textconv`, `merge.*.driver`, filters,
  `alias.*`, `include.path`, `protocol.*.allow`, `trailer.*.cmd`, ...); any
  other changed config is listed too. A config or a hooks directory that
  became a link is named as such, and the config's keys are read where it
  points. The report looks four levels deeper than the binds (eight in
  all): a repository deeper still is neither bound nor reported.
- **The terminal.** The session writes to your terminal: escape sequences
  reach it (OSC 52 sets the clipboard, OSC 8 makes links, and a terminal
  with remote control enabled, like kitty's, may accept commands). Keep
  remote control off for the terminal you run `pi-guarded` in.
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
- **Generic cloud credentials from the project's `.env`** pass with
  `setting.dotenv=env` (see [Dotenv files](#dotenv-files)).

The accepted residual risks, with their reasons, are in
[THREAT-MODEL.md](THREAT-MODEL.md) §5 and
[blueprint/RISKS.md](blueprint/RISKS.md).
