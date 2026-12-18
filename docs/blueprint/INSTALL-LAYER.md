# Blueprint — install layer (`install.sh`, `install-system.sh`, `autoinstall.sh`, `share/`)

Part of the [Architecture Blueprint](../ARCHITECTURE_BLUEPRINT.md). Each
entry follows the triad **What** / **How** / **Why**. User-facing install
guide: [docs/INSTALL.md](../INSTALL.md).

## 1. Installer (`install.sh`)

### 1.1 Globals and options (`install.sh:58-131`)

- **What:** decides the action (install, `--check`, `--dry-run`,
  `--print-auto-conf`, `--uninstall`) and the mode (`--system` or user), and
  sets the paths every later step uses.
- **How:**
  - Paths derive from the caller's environment: `AGENT_DIR` from
    `PI_CODING_AGENT_DIR` or `~/.pi/agent`, `DATA_DIR` from `XDG_DATA_HOME`,
    `CONFIG_DIR` from `XDG_CONFIG_HOME`, `BIN_DIR=~/.local/bin`,
    `SCRATCH_DIR=/tmp/pi`.
  - `HOST_HOME_REAL` is computed by sourcing the launcher (`bin/pi-guarded`
    stays sourceable for that), so installer and launcher agree on the host
    home.
  - Test seam: `PI_GUARD_SYSTEM_DIR` replaces `/opt/pi-guard` only with
    `PI_DOCKERIZED_TEST=1` and a non-root caller (`:76`).
  - The floors (`--policy`, `--git-writable`, `--network-none`) require
    `--system` (`:124-126`); `--check` takes no other option but `--system`
    (`:127-131`).
- **Why:** the user side must be installed from the shell Pi runs in (its
  `PATH` and exported variables are detected), and the root step must not
  depend on that environment.

| Option | Effect | Why |
|---|---|---|
| `--system` | stage + `install-system.sh` through `sudo`; the user side gets links | root ownership makes the manifest a trust anchor |
| `--policy MODE` | `setting.security_policy` floor in `system.conf` and `minPolicy` in `site.json` | the mode floor reaches a plain `pi` too |
| `--git-writable` | leaves `setting.git_readonly=true` out of `system.conf` | the user config decides about a writable `.git` |
| `--network-none` | `setting.network=none` floor | no network in any session |
| `--enforce-settings` | `ext-agent.mjs enforce` over an existing `settings.json` (backup) | the launcher refuses settings that loosen the sandbox |
| `--force-agents` | replaces (or links) `~/.pi/agent/AGENTS.md` after a backup | the user's own rules are kept by default |
| `--dry-run` | prints mode, `system.conf`, `site.json`, `auto.conf`, the settings plan; writes nothing (with `--uninstall`: what would be removed) | |
| `--print-auto-conf` | `detect_auto_conf` on stdout, nothing else | `autoinstall.sh --diff` compares it with `auto.conf` |
| `--check` | `do_check`: read-only verification, exit 1 on a problem | §1.6 |
| `--uninstall` | removes the user side (and `/opt/pi-guard` with `--system`) | keeps `config`, `env`, `AGENTS.md`, `settings.json` |

### 1.2 Prerequisites (`:303-331`) — `[CORE]` + `[AGENT-SPECIFIC]`

- **What:** `node bwrap sha256sum find getent` on `PATH`; the agent dir;
  a managed Pi at `~/.pi/agent/bin/pi`; `bwrap --ro-bind / / --unshare-user
  true` must succeed.
- **How:** `is_protected` (`:316`), `env_name_ok` (`:321`) and `tool_home_ok`
  (`:328`) run in subshells that source the launcher and call
  `protected_source`, `env_key_forbidden` and `persistence_fixed`.
- **Why:** the installer never proposes a mount or a variable the launcher
  would refuse.

### 1.3 Detection: `site_json` (`:342`) and `detect_auto_conf` (`:388`) — `[CORE]` + `[AGENT-SPECIFIC]`

**`site_json`**

- **What:** the guard's `site.json`: `agentHome` (this home, canonical),
  `agentHomeAliases` (`$HOME` as spelled, `/home` ↔ `/var/home`),
  `scratchDir` (`/tmp/pi`), and, in a system install, `minPolicy` (the
  `--policy` floor) and `gitHardening: true`.
- **Why:** the guard matches paths against every spelling of its agent dir,
  and a plain `pi` started with `PI_DOCKERIZED_POLICY=off` still gets the
  floors (`site.mjs`, `effectivePolicy`).

**`detect_auto_conf`** writes `auto.conf` (rewritten by every install):

| Detection | Key written | Detail |
|---|---|---|
| Toolchain homes: cargo, rustup, go (first `GOPATH` entry), bun, uv's data dir, the pnpm store | `mount.tool=` | under the home, looks like that tool's directory, passes `tool_home_ok` |
| Version managers: pyenv, nvm, volta, mise, asdf, sdkman | `mount.ro=` | only when the manager's marker directory exists |
| pipenv virtualenvs | `mount.rw=` | the directory it keeps every project's venv in |
| `PATH` | `setting.path=`, `mount.ro=` | home directories mounted read-only, with the tool roots their links point into (`install_root`, `:374`); hidden places dropped; protected ones listed as `# Not mounted` |
| rw/PATH clash | rw → ro | a writable mount may hold no PATH directory |
| Variables | `env.pass=` | what `mcp.json`/`models.json` interpolate and the exported `*_API_KEY`/`*_TOKEN`; refused names are commented out |
| Pi packages' state | `agent.rw=` | every unknown directory of the agent dir, plus what installed packages will write (`memory`, `agent-memory`, …) |
| Pi packages' settings | `config.rw=` / `config.ro=` | one directory of `~/.config` per package: plain preferences `rw`; code or keys (`rpiv-workflow`, `rpiv-web-tools`) `ro` |

- **Why:** the sandbox shows only what is mounted. This detection makes
  toolchains, MCP servers and packages work without hand-editing the config.
- **`[PARITY-CHECK]`:** the variable source is Pi's (`mcp.json`,
  `models.json`) where claude reads `~/.claude.json`; `agent.rw` and
  `config.ro/rw` have no claude counterpart.

### 1.4 `build_guard` (`:700`) and the stage — `[CORE]`

- **What:** copies `extensions/pi-security-guard/*.{ts,mjs,json}` and the
  vendored policies into a directory, writes `site.json`, runs
  `selftest.mjs` in `strict`, `balanced` and `off`; any failure stops the
  install ("nothing installed").
- **How (system):** the stage is `mktemp -d ~/.cache/pi-guard/stage.*`
  (never the shared `/tmp`); it gets the guard, `bin/pi-guarded`,
  `ext-agent.mjs`, `settings.base.json`, `AGENTS.md`, `system.conf` and
  `stage.sha256` (written next to the stage first so it does not list
  itself), then `run_system install STAGE` (`:144`).
- **How (user):** the stage is a hidden directory in
  `~/.pi/agent/extensions/`, made read-only (`chmod -R a-w`), then renamed
  over the old guard; the manifest goes to `~/.local/share/pi-guard/`.
- **Why:** what root installs was built and self-tested by the user first;
  root only copies and checks files.

### 1.5 `system_conf` (`:687`) — floors — `[CORE]` / `[PARITY-CHECK]`

- **What:** `setting.security_policy=MODE`, `setting.git_readonly=true`
  (unless `--git-writable`), `setting.git_hardening=true` (always),
  `setting.network=none` (with `--network-none`).
- **Why:** root-owned floors the user config cannot lower; read by the
  launcher (`load_system_floors`) and, through `site.json`, by the guard.
- **`[PARITY-CHECK]`:** claude keeps the mode in `policy-mode` and accepts
  `--git-hardening-optional`; Pi has neither, and has no floors in a user
  install ([DIVERT.md](../../DIVERT.md) §5).

### 1.6 `do_check` (`:233`) — read-only verification

- **What:** verifies the installed guard and changes nothing; every problem
  is a `PROBLEM:` line, exit 1 when there is one.
- **How:**
  - System install: the launcher's `lock_check` (sourced), `check_manifest`
    (`:193`: the file list equals the manifest, `sha256sum --strict -c`, no
    symlink), `check_guard`, `check_same` of the launcher and `AGENTS.md`,
    `system.conf` limited to the lines `install.sh` writes, and the
    `extensions/pi-security-guard` and `~/.local/bin/pi-guarded` links.
  - User install: `check_manifest` against `~/.local/share/pi-guard`, no
    writable entry in the guard, `check_guard`, `check_same` of
    `ext-agent.mjs` and `settings.base.json`.
  - `check_guard` (`:214`): self-test in every mode, `site.json` names this
    home, every guard and policy file equals the checkout's.
  - Both: the launcher on `PATH`, `ext-agent.mjs check` of `settings.json`,
    and `bwrap`, `timeout`, `sha256sum` installed.
- **Why:** verification independent of the launcher, with no sandbox and no
  root.
- **`[PARITY-CHECK]`:** claude's `install.sh check` also runs four smoke
  calls of its hooks and re-renders the managed policy; Pi's compares
  `ext-agent.mjs` and `settings.base.json` instead (each checks what it
  installs, DIVERT.md §5). Run inside a sandbox, root's files show as uid
  65534 and the lock check fails.

### 1.7 Main flow (`:775-928`)

| Step | Lines | What |
|---|---|---|
| 1s / 1 | 784 / 815 | the guard: staged and handed to root (system) or staged and swapped in (user) |
| 2s / 2 | 808 / 831 | links to `/opt/pi-guard` (system: a user guard is removed first) or the support files and the launcher copy (user) |
| 3 | 844 | `auto.conf` (via a temp file, 0600), `config` from `config.example` and `env` (0600) once |
| 4 | 863 | `AGENTS.md`: linked to `/opt/pi-guard/AGENTS.md` (system) or written (user) when absent, identical, or `--force-agents` (backup kept) |
| 5 | 885 | `settings.json`: `seed` when missing; `enforce` with `--enforce-settings` (backup) or a warning that the launcher will refuse it |
| 6 | 905 | verify: `pi-guarded --check` and `pi-guarded --version` in `~/.cache/pi-guard/verify.*`; a failure is a warning with the relevant log lines |

- **`[PARITY-CHECK]`:** the verification directory is in the toolbox home's
  `~/.cache/pi-guard` (claude uses `${TMPDIR:-/tmp}`); `resolve_project`
  admits exactly that empty `verify.*` directory.

### 1.8 Uninstall (`:163-184`)

- **What:** removes `~/.pi/agent/extensions/pi-security-guard`,
  `~/.local/share/pi-guard`, `~/.local/bin/pi-guarded`, `auto.conf` and the
  `AGENTS.md` link (only when it points at `/opt/pi-guard`); with `--system`
  `install-system.sh uninstall`. With `--dry-run` it only lists.
- **Note:** without `--system` an existing `/opt/pi-guard` is reported, not
  removed.

## 2. The root step (`install-system.sh`) — `[CORE]`

| Function | Line | What | Why |
|---|---|---|---|
| top | 15-37 | `SYSTEM_DIR=/opt/pi-guard`; `REQUIRED` file list; refuses a non-root caller unless the test seam; `PATH=/usr/sbin:/usr/bin:/sbin:/bin` | runs as root: nothing from the caller's `PATH` |
| `check_tree` | 44 | only regular files and directories, the `REQUIRED` files present, the guard's `*.ts/*.mjs/*.json` at the top of `guard/`, its policies in `guard/policies/`, nothing else at any depth | a stage cannot smuggle a file, a link or a directory |
| `check_digests` | 70 | the copy holds exactly what `stage.sha256` lists, with those contents | a stage swapped for a link during `cp` fails here |
| `install_tree` | 88 | `cp -R --no-preserve=all` into a new temp dir beside `/opt/pi-guard`, `check_tree` again, `check_digests`, `chown -R root:root`, dirs 0755, files 0644, launcher 0755, `manifest.sha256` (0444), then `mv --exchange -T` (two renames on coreutils < 9.5) | there is never a moment without `/opt/pi-guard`, and the old tree goes |
| `uninstall` | 133 | removes `/opt/pi-guard` and a leftover `.old` | |

- **Why:** the root step runs no code from the repository or the stage: no
  `node`, no sourcing, no self-test; only file checks and coreutils.
- **`[PARITY-CHECK]`:** claude's `install.sh install` runs as root and
  renders its managed policy with Node under `sudo`.

## 3. Guided front end (`autoinstall.sh`) — `[CORE]` (≠ claude)

- **What:** installs nothing itself. It parses the same options as
  `install.sh` plus `--user`, `--diff`, `--check`, `-y`, `--no-color`, and
  either runs `install.sh` or reports.
- **How:**
  - `preflight` (`:318`): every missing requirement at once (Node ≥ 22, a
    working `bwrap`, the agent dir and managed Pi, `sudo` for `--system`);
    exit 3.
  - `guided` (`:908`): without arguments in a terminal, asks the mode, the
    floors, what to do with `settings.json` and `AGENTS.md`.
  - The main flow (`:951`): `--check` execs `install.sh [--system] --check`;
    a system install that would change the floors of the installed
    `system.conf` (`installed_floors`, `:291`) shows the change and asks;
    the `install.sh` command is printed before it runs; `--uninstall` shows
    `--dry-run` first and asks.
  - `--diff` (`report`, `:875`): `load_defaults` (`:387`) sources the
    launcher for `setting_defaults` and `CONFIG_LIST_KEYS`; `report_config`
    (`:506`) checks each line with the launcher's own `load_config_file`;
    `report_auto_conf` (`:604`) compares with `install.sh --print-auto-conf`;
    `report_env` (`:660`) shows names only; `report_allow` (`:721`) runs the
    guard's `compile`; `report_install` (`:782`) compares the installed
    guard, launcher and settings with the checkout. Exit 0 nothing to do,
    1 differences.
- **Why:** one place answers "what does my install lack", from the
  launcher's own definitions, so the report cannot drift from what the
  launcher accepts (`tests/pi-guarded.test.sh` checks `setting_defaults`,
  `CONFIG_LIST_KEYS` and `share/config.example` agree).
- **`[PARITY-CHECK]`:** claude's `autoinstall.sh` (133 lines) is a shortcut
  for install + user + `--check`.

## 4. `share/` — `[AGENT-SPECIFIC]`

| File | What | Used by |
|---|---|---|
| `settings.base.json` | the security keys: `defaultTools`, `defaultProjectTrust=ask`, `enableInstallTelemetry=false` | `ext-agent.mjs` |
| `ext-agent.mjs` | `seed` (create `settings.json`), `enforce` (reapply the keys, drop keys that run commands or load code), `check` (exit 1 unless the keys hold), `missing` (npm packages the settings name that `npm/` lacks) | installer (seed/enforce), launcher preflight (check, missing), `install.sh --check` |
| `AGENTS.md` | the sandbox rules for the model | `~/.pi/agent/AGENTS.md`, or bound from `/opt/pi-guard/AGENTS.md` in every system-mode session |
| `config.example` | the user config template, the default of every key | installed once as `~/.config/pi-guard/config`; `autoinstall.sh --diff` |
| `allow.json.example` | the shape of an extra allow rule | documentation |

- **`[PARITY-CHECK]`:** claude's counterpart of `settings.base.json` +
  `ext-agent.mjs` is the managed policy in `/etc/claude-code`
  (`managed-settings.json`, `CLAUDE.md`), enforced by Claude Code itself.
  Pi has no managed-settings layer: the launcher refuses to start with
  settings that loosen the sandbox, and inside the sandbox `settings.json`
  is read-only.
