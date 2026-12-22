# Blueprint — install layer (`install.sh`, `install-system.sh`, `autoinstall.sh`, `share/`)

Part of the [Architecture Blueprint](../ARCHITECTURE_BLUEPRINT.md). Each
entry follows the triad **What** / **How** / **Why**. User-facing install
guide: [docs/INSTALL.md](../INSTALL.md).

## 1. Installer (`install.sh`)

### 1.1 Globals and options (`install.sh:59-220`)

- **What:** decides the action (install, `--check`, `--dry-run`,
  `--print-auto-conf`, `--uninstall`) and the mode (`--system` or user), and
  sets the paths every later step uses.
- **How:**
  - First thing (`:59-87`), with builtins only, it sources the launcher with
    `PI_GUARD_PATH_ONLY=1`, which runs `sanitize_path` and returns: no
    command of the installer comes from the project's or a session-writable
    `PATH` entry (`autoinstall.sh` does the same, `AUTO_HERE`). For
    `--check` and `--print-auto-conf` the installed launcher is sourced when
    there is one, falling back to the checkout.
  - Paths derive from the caller's environment: `AGENT_DIR` from
    `PI_CODING_AGENT_DIR` or `~/.pi/agent`, `DATA_DIR` from `XDG_DATA_HOME`,
    `CONFIG_DIR` from `XDG_CONFIG_HOME`, `BIN_DIR=~/.local/bin`,
    `SCRATCH_DIR=/tmp/pi`.
  - `HOST_HOME_REAL` is computed by sourcing the launcher (`bin/pi-guarded`
    stays sourceable for that), so installer and launcher agree on the host
    home.
  - Test seam: `PI_GUARD_SYSTEM_DIR` replaces `/opt/pi-guard` only with
    `PI_DOCKERIZED_TEST=1` and a non-root caller (`:107-113`);
    `PI_GUARD_TEST_ROOT_STEP=1` makes such a test run the real root-step
    checks too.
  - The floors (`--policy`, `--git-writable`, `--network-none`) require
    `--system` (`:198-200`); `--check` takes no other option but `--system`
    (`:201-205`). Usage errors exit 2 (`usage_error`, `:136`); other stops
    exit 1 (`:132`).
- **Why:** the user side must be installed from the shell Pi runs in (its
  `PATH` and exported variables are detected), and the root step must not
  depend on that environment.

| Option | Effect | Why |
|---|---|---|
| `--system` | stage + the committed `install-system.sh` through `sudo`, from a clean git checkout (§1.4); the user side gets links | root ownership makes the manifest a trust anchor |
| `--policy MODE` | `setting.security_policy` floor in `system.conf` and `minPolicy` in `site.json` | the mode floor reaches a plain `pi` too |
| `--git-writable` | leaves `setting.git_readonly=true` out of `system.conf` | the user config decides about a writable `.git` |
| `--network-none` | `setting.network=none` floor | no network in any session |
| `--enforce-settings` | `ext-agent.mjs enforce` over an existing `settings.json` (backup) | the launcher refuses settings that loosen the sandbox |
| `--force-agents` | replaces (or links) `~/.pi/agent/AGENTS.md` after a backup | the user's own rules are kept by default |
| `--dry-run` | prints mode, `system.conf`, `site.json`, `auto.conf`, the settings plan; writes nothing (with `--uninstall`: what would be removed) | |
| `--print-auto-conf` | `detect_auto_conf` on stdout, nothing else | `autoinstall.sh --diff` compares it with `auto.conf` |
| `--check` | `do_check`: read-only verification, exit 1 on a problem | §1.6 |
| `--uninstall` | removes the user side (and `/opt/pi-guard` with `--system`) | keeps `config`, `env`, `AGENTS.md`, `settings.json` |

### 1.2 Prerequisites (`:646-690`) — `[CORE]` + `[AGENT-SPECIFIC]`

- **What:** `node bwrap sha256sum timeout find getent git` on `PATH`; the agent dir;
  a managed Pi at `~/.pi/agent/bin/pi`; `bwrap --ro-bind / / --unshare-user
  true` must succeed.
- **How:** `is_protected` (`:659`), `env_name_ok` (`:664`) and `tool_home_ok`
  (`:671`) run in subshells that source the launcher and call
  `protected_source`, `env_key_forbidden` and `persistence_fixed`.
- **Why:** the installer never proposes a mount or a variable the launcher
  would refuse.

### 1.3 Detection: `site_json` (`:696`) and `detect_auto_conf` (`:742`) — `[CORE]` + `[AGENT-SPECIFIC]`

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
| Toolchain homes: cargo, rustup, go (first `GOPATH` entry), bun, uv's data dir, the pnpm store, pipenv's virtualenvs (`WORKON_HOME`, default `~/.local/share/virtualenvs`, when `pipenv` is on `PATH`) | `mount.tool=` | under the home, looks like that tool's directory (pipenv: the directory, made when missing), passes `tool_home_ok`, not inside another toolchain home |
| Version managers: pyenv, nvm, volta, mise, asdf, sdkman | `mount.ro=` | only when the manager's marker directory exists |
| `PATH` | `setting.path=`, `mount.ro=` | home directories mounted read-only, with the tool roots their links point into (`install_root`, `:728`); hidden places dropped; protected ones listed as `# Not mounted` |
| Variables | `env.pass=` | what `mcp.json`/`models.json` interpolate and the exported `*_API_KEY`/`*_API_TOKEN`; refused names are commented out |
| Pi packages' state | `agent.rw=` | every directory of the agent dir the launcher neither keeps read-only (`AGENT_RO_FORCED`, read from the launcher itself: `workflows/`, `skills/`, …) nor already makes writable (`AGENT_RW_DEFAULT`), plus what installed packages will write (`memory`, `agent-memory`, …) |
| Pi packages' settings | `config.rw=` / `config.ro=` | one directory of `~/.config` per package: plain preferences `rw`; code or keys (`rpiv-workflow`, `rpiv-web-tools`) `ro` |

- **Why:** the sandbox shows only what is mounted. This detection makes
  toolchains, MCP servers and packages work without hand-editing the config.
- **`[PARITY-CHECK]`:** the variable source is Pi's (`mcp.json`,
  `models.json`) where claude reads `~/.claude.json`; `agent.rw` and
  `config.ro/rw` have no claude counterpart.

### 1.4 `build_guard` (`:1080`) and the stage — `[CORE]`

- **What:** copies `extensions/pi-security-guard/*.{ts,mjs,json}` and the
  vendored policies into a directory, writes `site.json`, runs
  `selftest.mjs` in `strict`, `balanced` and `off`; any failure stops the
  install ("nothing installed").
- **How (system):** the stage is `mktemp -d ~/.cache/pi-guard/stage.*`
  (never the shared `/tmp`); it gets the guard, `bin/pi-guarded`,
  `ext-agent.mjs`, `settings.base.json`, `AGENTS.md`, `system.conf` and
  `stage.sha256` (written next to the stage first so it does not list
  itself), then `run_system install STAGE` (`:397`).
- **The root step (`:231-499`):** a session working on this repository could
  have edited what gets installed (its `.git` is read-only, so it cannot
  commit the change). So only committed code reaches root:
  - `safe_git` (`:245`) runs git with no system or global config
    (`GIT_CONFIG_NOSYSTEM`, `GIT_CONFIG_GLOBAL=/dev/null`, `HOME` and
    `XDG_CONFIG_HOME` pointed nowhere), the caller's `GIT_*` variables
    dropped, no replace objects, no pager, `core.fsmonitor` and
    `core.hooksPath` emptied, untracked cache off: the repository's own
    config can make it run nothing.
  - `root_step_repo` (`:260`): `git` present, `rev-parse --show-toplevel`
    equal to `REPO_ROOT` (not a checkout nested in another repository, not
    a directory git refuses through `safe.directory`), and a `HEAD` commit.
    Any failure stops the install.
  - `root_step_check` (`:271`), over `ROOT_STEP_PATHS` (`install.sh`,
    `install-system.sh`, `bin/`, `extensions/`, `policies/`, `share/`): no
    untracked or ignored file there (`ls-files --others`); every `HEAD`
    entry a regular file of mode 100644/100755; the index lists exactly
    `HEAD`'s entries (no staged-but-uncommitted change); each working file
    hashes (`hash-object --no-filters`) to its `HEAD` blob. It prints the
    commit.
  - `stage_matches_head` (`:321`) and `verify_staged_root_step` (`:340`)
    compare every staged file with `HEAD`'s blob again after staging,
    closing the check-to-use window.
  - `root_step_script` (`:381`) writes `HEAD`'s `install-system.sh` (`git
    cat-file blob`) to a private `mktemp` file in `~/.cache/pi-guard`
    (0500) and prints its sha256; `run_system` (`:397`) runs that copy
    through `sudo` and deletes it. The checkout's own file never runs as
    root.
  - `root_step_early` (`:479`) runs the same checks before anything is
    staged or removed; `run_system` repeats them right before `sudo`.
    `--uninstall` needs only `root_step_repo` (a clean tree is not
    required to remove).
- **How (user):** the stage is a hidden directory in
  `~/.pi/agent/extensions/`, made read-only (`chmod -R a-w`), then swapped in
  with `swap_in_tree` (`:448`: the old guard is moved aside to `.old.<pid>`,
  restored if the move fails, and removed only after the new tree is in
  place); the manifest goes to `~/.local/share/pi-guard/`. Links are made
  with `replace_with_link` (`:431`) the same way.
- **Why:** what root installs was built and self-tested by the user first;
  root only copies and checks files.

### 1.5 `system_conf` (`:1067`) — floors — `[CORE]` / `[PARITY-CHECK]`

- **What:** `setting.security_policy=MODE`, `setting.git_readonly=true`
  (unless `--git-writable`), `setting.git_hardening=true` (always),
  `setting.network=none` (with `--network-none`).
- **Why:** root-owned floors the user config cannot lower; read by the
  launcher (`load_system_floors`) through the shared `system_conf_floors`
  parser (`none` is `off`), which `install.sh` and `autoinstall.sh` reuse,
  and, through `site.json`, by the guard.
- **`[PARITY-CHECK]`:** claude keeps the mode in `policy-mode` and accepts
  `--git-hardening-optional`; Pi has neither, and has no floors in a user
  install ([DIVERT.md](../../DIVERT.md) §5).

### 1.6 `do_check` (`:565`) — read-only verification

- **What:** verifies the installed guard and changes nothing; every problem
  is a `PROBLEM:` line, exit 1 when there is one.
- **How:**
  - System install: the launcher's `lock_check` (sourced), `check_manifest`
    (`:507`: the file list equals the manifest, `sha256sum --strict -c`, no
    symlink), `check_guard`, `check_same` of the launcher, `AGENTS.md`,
    `ext-agent.mjs` and `settings.base.json`, `system.conf` parsed through
    the launcher's own `system_conf_floors` (accepted floors only; a false
    git floor it never writes is a problem), and the
    `extensions/pi-security-guard` and `~/.local/bin/pi-guarded` links.
  - User install: `check_manifest` against `~/.local/share/pi-guard`, no
    writable entry in the guard, `check_guard`, `check_same` of
    `ext-agent.mjs` and `settings.base.json`, and `check_support_manifest`
    (`:524`: the support files against their own manifest).
  - `check_guard` (`:546`): self-test in every mode, `site.json` names this
    home, every guard and policy file equals the checkout's.
  - Both: the launcher on `PATH`, `ext-agent.mjs check` of `settings.json`,
    and `bwrap`, `timeout`, `sha256sum`, `git` installed.
- **Why:** verification independent of the launcher, with no sandbox and no
  root.
- **`[PARITY-CHECK]`:** claude's `install.sh check` also runs four smoke
  calls of its hooks and re-renders the managed policy; Pi's compares
  `ext-agent.mjs` and `settings.base.json` instead (each checks what it
  installs, DIVERT.md §5). Run inside a sandbox, root's files show as uid
  65534 and the lock check fails.

### 1.7 Main flow (`:1114-1340`)

| Step | Lines | What |
|---|---|---|
| 1s / 1 | 1163 / 1213 | the guard: staged and handed to root (system) or staged and swapped in (user) |
| 2s / 2 | 1187 / 1209 / 1234 | links to `/opt/pi-guard` (system: a user guard is removed first) or the support files and the launcher copy (user) |
| 3 | 1244 | `auto.conf` (via a temp file, 0600), `config` from `config.example` and `env` (0600) once; `backup_file` (`:1268`) keeps a first `.bak` |
| 4 | 1275 | `AGENTS.md`: linked to `/opt/pi-guard/AGENTS.md` (system) or linked/written (user) when absent, identical, or `--force-agents` (backup kept) |
| 5 | 1297 | `settings.json`: `seed` when missing; `enforce` with `--enforce-settings` (backup) or a warning that the launcher will refuse it |
| 6 | 1317 | verify: `pi-guarded --check` and `pi-guarded --version` in `~/.cache/pi-guard/verify.*`; a failure is a warning with the relevant log lines |

- **`[PARITY-CHECK]`:** the verification directory is in the toolbox home's
  `~/.cache/pi-guard` (claude uses `${TMPDIR:-/tmp}`); `resolve_project`
  admits exactly that empty `verify.*` directory.

### 1.8 Uninstall (`:465-499`)

- **What:** removes `~/.pi/agent/extensions/pi-security-guard`,
  `~/.local/share/pi-guard`, `~/.local/bin/pi-guarded`, `auto.conf` and the
  `AGENTS.md` link (only when it points at `/opt/pi-guard`); with `--system`
  the committed `install-system.sh uninstall` (after `root_step_repo`,
  before anything is removed). With `--dry-run` it only lists.
- **Note:** without `--system` an existing `/opt/pi-guard` is reported, not
  removed.

## 2. The root step (`install-system.sh`) — `[CORE]`

| Function | Line | What | Why |
|---|---|---|---|
| top | 16-37 | `SYSTEM_DIR=/opt/pi-guard`; `REQUIRED` file list (the config validator `guard/guard-config-check.mjs` included); refuses a non-root caller unless the test seam; `PATH=/usr/sbin:/usr/bin:/sbin:/bin` | runs as root: nothing from the caller's `PATH` |
| `check_tree` | 44 | only regular files and directories, the `REQUIRED` files present, the guard's `*.ts/*.mjs/*.json` at the top of `guard/`, its policies in `guard/policies/`, nothing else at any depth | a stage cannot smuggle a file, a link or a directory |
| `check_digests` | 70 | the copy holds exactly what `stage.sha256` lists, with those contents | a stage swapped for a link during `cp` fails here |
| `remove_tree` | 82 | removes a tree (made writable first under the test seam) | |
| `install_tree` | 88 | `cp -R --no-preserve=all` into a new temp dir beside `/opt/pi-guard`, `check_tree` again, `check_digests`, `chown -R root:root`, dirs 0755, files 0644, launcher 0755, `manifest.sha256` (0444), then `mv --exchange -T`; on older coreutils two renames (`.old`) with the old tree restored if the second rename fails (`cannot move the new tree into`) | there is never a moment without `/opt/pi-guard`, a failed move restores the old tree, and the old tree goes |
| `uninstall` (a `case` branch) | 140-143 | `remove_tree` of `/opt/pi-guard` and a leftover `.old` | |

- **Why:** the root step runs no code from the repository or the stage: no
  `node`, no sourcing, no self-test; only file checks and coreutils.
- **`[PARITY-CHECK]`:** claude's `install.sh install` runs as root and
  renders its managed policy with Node under `sudo`.

## 3. Guided front end (`autoinstall.sh`) — `[CORE]` (≠ claude)

- **What:** installs nothing itself. It parses the same options as
  `install.sh` plus `--user`, `--diff`, `--check`, `-y`, `--no-color`, and
  either runs `install.sh` or reports.
- **How:**
  - `preflight` (`:407`): every missing requirement at once (Node, a
    working `bwrap`, `sha256sum`, `timeout`, `find`, `getent`, `git`, the
    agent dir and managed Pi, `sudo` for `--system`); exit 3. A Node older
    than 22 is a warning, not a missing requirement.
  - `guided` (`:1091`): without arguments in a terminal, asks the mode, the
    floors, what to do with `settings.json` and `AGENTS.md`.
  - The main flow (`:1134-1250`): `--check` execs `install.sh [--system] --check`;
    a system install that would change the floors of the installed
    `system.conf` (`installed_floors`, `:375`, reading them through the
    launcher's `system_conf_floors`) shows the change and asks; `--diff`
    rejects install-only options (`:1140`);
    the `install.sh` command is printed before it runs; `--uninstall` shows
    `--dry-run` first and asks.
  - `--diff` (`report`, `:1058`): `load_defaults` (`:478`) sources the
    launcher for `setting_defaults` and `CONFIG_LIST_KEYS`; `report_config`
    (`:596`) checks the file through `config_problems` (`:567`, the
    launcher's own `config_file_problems`), then the file's `env.pass`,
    `agent.rw` and `agent.tmp`
    entries with its `config_list_problems` (mount and `hide` targets are
    judged when the launcher runs);
    `report_auto_conf` (`:695`) compares with `install.sh --print-auto-conf`;
    `report_env` (`:751`) shows names only; `report_allow` (`:813`) runs the
    guard's `compile`; `report_install` (`:896`) compares the installed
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
