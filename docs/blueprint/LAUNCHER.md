# Blueprint — launcher (`bin/pi-guarded`)

Part of the [Architecture Blueprint](../ARCHITECTURE_BLUEPRINT.md). This part
covers everything the launcher does *before and around* the sandbox; the
`bwrap` command itself is in [SANDBOX.md](SANDBOX.md). User guide:
[docs/PI-GUARDED.md](../PI-GUARDED.md). Line numbers refer to
`bin/pi-guarded` unless stated.

## 1. Startup: install mode and the test seam (`:52-215`) — `[AGENT-SPECIFIC]` (paths) / `[PARITY-CHECK]` (seam)

- **What:** sets `E_CONFIG=2` and `E_GUARD=5`, the agent dir
  (`PI_CODING_AGENT_DIR` or `~/.pi/agent`), `GUARD_DIR` (its
  `extensions/pi-security-guard`), `DATA_DIR` (`~/.local/share/pi-guard`) and
  `SYSTEM_DIR=/opt/pi-guard`. `SYSTEM_MODE` is true when
  `/opt/pi-guard/system.conf` exists; then `GUARD_SRC=/opt/pi-guard/guard`
  and the manifest and support files are in `/opt/pi-guard`, otherwise
  they are the user's (`GUARD_DIR`, `DATA_DIR`).
- **How:** the test seam (`:185-193`) needs `PI_DOCKERIZED_TEST=1`, a uid
  other than 0, and a launcher that is not `/opt/pi-guard/bin/pi-guarded`
  itself. Only then `PI_GUARD_SYSTEM_DIR` replaces the system dir (with
  `LOCK_UID` = the test user) and `PI_GUARD_TEST_NO_OVERLAY` can simulate a
  kernel without overlayfs (`overlay_works`, `:1962`).
- **Why:** a project `.envrc` exporting `PI_DOCKERIZED_TEST=1` cannot switch
  off the checks of the installed, root-owned launcher.
- **`[PARITY-CHECK]`:** claude also refuses the seam for any root-owned
  launcher; Pi only for the installed system path. In a user install the
  launcher is the user's file anyway.

## 2. Paths and `$HOME`

Lines `:240-316` — `[CORE]` (+ agent paths `[AGENT-SPECIFIC]`).

| Variable | Definition (line) | Value in a toolbox | Use |
|---|---|---|---|
| `AGENT_DIR` / `AGENT_REAL` | `:68` / `:267` | `/var/home/u/toolboxes/dev/.pi/agent` | Pi's state, settings, packages |
| `CONFIG_DIR` | `${XDG_CONFIG_HOME:-$HOME/.config}/pi-guard` (`:206`) | `…/toolboxes/dev/.config/pi-guard` | launcher config (follows the caller's `XDG_CONFIG_HOME`) |
| `SCRATCH_DIR` | `/tmp/pi` (`:208`) | (private sandbox tmpfs) | the session's `TMPDIR`, a write root of the guard |
| `HOME_REAL` | `canonical "$HOME"` (`:266`) | `/var/home/u/toolboxes/dev` | the session home (tmpfs) |
| `PASSWD_HOME_REAL` | `getent passwd` (`:270-272`) | `/var/home/u` | decides whether passwd must be rewritten |
| `HOST_HOME_REAL` | `host_home_detect` (`:277`, `:302`) | `/var/home/u` | hidden with a tmpfs; used in `protected_source` and `resolve_project` |
| `AUDIT_DIR` | `$HOME_REAL/.local/state/pi-guard` (`:305`) | | the guard's audit log, the one writable part of `~/.local/state` |
| `STATE_DIR` | `$HOME_REAL/.cache/pi-guard` (`:310`) | | the launcher's own state, **never** in the `/tmp` shared with the host |

**`host_home_detect` (`:277`)**

- **What:** finds the host's real home even when `passwd` already names
  `$HOME` (`distrobox --home`, or a launch from inside another sandbox whose
  passwd was rewritten).
- **How:** the first valid of: `PASSWD_HOME_REAL` when it differs from
  `HOME_REAL`; field 6 of the user in `/run/host/etc/passwd`;
  `DISTROBOX_HOST_HOME`. Candidates 2 and 3 must be absolute directories the
  user owns (`-O`) and differ from `HOME_REAL`. Otherwise it walks up
  `HOME_REAL` to a directory matching `^(/var)?/home/[^/]+$` that the user
  owns (`-O`). Last resort: `PASSWD_HOME_REAL`.
- **Why:** if undetected, the real home would stay visible read-only through
  `--ro-bind / /`, with `~/.ssh`, keyrings and browser profiles.

**`expand_tilde` (`:249`), `canonical` (`readlink -m`, `:256`), `within` (`:258`)**

- **What:** `~` and `~/` in the config expand with `$HOME`. Every comparison
  uses canonical paths: `within A B` is true if A = B or A lies inside B.
- **Why:** a symlink or `..` must not get around `protected_source` or
  `persistence_target`.

## 3. Path policy lists — `[CORE]` with `[AGENT-SPECIFIC]` entries

**`HIDDEN_ALWAYS` (`:317`)**: `/run /tmp /var/mnt /var/log/journal
/var/lib/systemd/coredump`, each a `--tmpfs`. `/run` brings the host root
(`/run/host`), the D-Bus buses, journald, resolved, KCM, pcscd, the podman
socket and `/run/user/<uid>`; `/tmp` the X11/ICE sockets; journal and core
dumps can hold secrets.

**`RUN_KEEP` (`:321`)**: `/run/.containerenv /run/.toolboxenv
/run/.toolbxenv`, bound back read-only so tools detect the toolbox.

**`persistence_fixed` (`:328`) / `persistence_target` (`:357`)**

- **What:** whether a path is something the shell, the desktop or `PATH`
  runs *outside* the sandbox.
- **How:** fixed: `~/.local/bin`, `~/.local/share/{applications,systemd,flatpak}`,
  `~/.config`, `~/.ssh`, `~/bin`, `$HOST_HOME/bin`, any loose dotfile of the
  home (with `dir`, a missing name only when it is a start-up name:
  `.bash*`, `.profile`, `.zsh*`, `.gitconfig`, `.npmrc`, `.netrc`, …). A
  `config.rw` directory is exempt. `persistence_target` adds every directory
  of `setting.path` and, through `launcher_path_in` (`:372`), every
  directory of the launcher's own (sanitized) `PATH`, what holds one and a
  file directly in one.
- **Why:** a `mount.rw` there would persist code that later runs
  unsandboxed (the launcher's next run included: its `PATH` would pick a
  planted `git` or `sort` after the session).

**`config.ro` / `config.rw` (`:419-452`)** — `[PARITY-CHECK]` (Pi only)

- **What:** one directory right below `~/.config`, by name, where a Pi
  package keeps its settings (`~/.config/rpiv-advisor`).
- **How:** `config_name_refused` (`:430`) refuses `CONFIG_NEVER` (credential
  stores, browser and mail profiles, other agents, the guard, `git`, `pnpm`,
  …) for both, and `CONFIG_RW_NEVER` (shells, editors, terminals, desktop,
  `autostart`, `systemd`, `rpiv-workflow`, …) for `rw`. `config_dir_listed`
  (`:419`) is the one way through `protected_source`'s `~/.config` entry.
  The later line wins between `config.ro` and `config.rw` of one name.

**`protected_source` (`:454`)**

- **What:** what may never be mounted: neither the place, nor anything
  inside it, nor a directory that contains it.
- **How:** in this order:
  1. **Forbidden ancestors:** `/`, `HOME_REAL`, `HOST_HOME_REAL`, the agent
     dir and its parent.
  2. **Credentials and state:** `.ssh`, `.gnupg`, `.pi`, `.claude`,
     `.claude.json`, `.config` (but a listed `config.ro/rw` directory),
     `~/.local/share/{pi-guard,keyrings,containers,claude,kwalletd,atuin,fish,TelegramDesktop,evolution}`,
     `~/.local/state/{pi-guard,claude-guard}`, `.keychain`, `.composio`,
     `.mcp-auth`, `.docker`, `.aws`, `.kube`, `.npmrc`, `.pypirc`,
     `.git-credentials`, `.netrc`, `.password-store`, Mozilla/Thunderbird,
     `.var`, `.pki`, `.azure`, `.oci`, `.terraform.d`, `.vault-token`,
     `.pgpass`, `.my.cnf`, wallets, shell histories, `CONFIG_DIR`,
     `DATA_DIR`, the agent dir, `/opt/pi-guard`, `/run/host`, `/run/user`,
     `/run/dbus`, `/proc`, `/sys`, `/dev`.
  3. **Launchers' state in `~/.cache`:** `~/.cache/pi-guard` and
     `~/.cache/claude-guard` and anything inside (the installer's empty
     `verify.*` project excepted).
  4. **Always hidden:** a directory that holds something of `HIDDEN_ALWAYS`.
  5. **Host dot dirs:** with a separate host home, anything under
     `$HOST_HOME/.*` that is not inside `HOME_REAL`.
- **Why:** `mount.ro=~/.local/share` would bring the keyrings back,
  `mount.ro=/run` would bring `/run/host` back. Extend this function rather
  than special-casing callers (rule in `AGENTS.md`).

## 4. Configuration layers — `load_config` (`:932`), `load_config_file` (`:706`) — `[CORE]`

- **What:** defaults (`:524-672`) → `auto.conf` (skipped when `config` has
  `setting.autodetect=false`, found with `grep` before loading) → `config`.
- **How:** `key=value`, split at the first `=`, blanks trimmed (`trim`,
  `:699`), trailing `\r` removed; scalar values validated; an unknown key is
  `die 2`; lists accumulate. `clean_path_setting` (`:684`) drops empty
  `PATH` elements (they would mean the project) and requires absolute or
  `~/` entries.
- **Why:** `auto.conf` is regenerated, `config` belongs to the user.
  `setting_defaults` (`:913`) and `CONFIG_LIST_KEYS` (`:911`) publish the
  defaults and list keys for `autoinstall.sh --diff`.

| Key | Default | Values | Variable |
|---|---|---|---|
| `setting.security_policy` | `balanced` | `strict\|balanced\|off` (`none`→`off`) | `SECURITY_POLICY` |
| `setting.allowed_tools` | empty | tool scopes | `ALLOWED_TOOLS` |
| `setting.git_readonly` / `git_hardening` | `true` | bool | `GIT_READONLY` / `GIT_HARDENING` |
| `setting.network` | `host` | `host\|none` | `NETWORK` |
| `setting.ssh_agent` / `gpg_agent` | `false` | bool | `SSH_AGENT` / `GPG_AGENT` |
| `setting.env_file` | `$CONFIG_DIR/env` | path | `ENV_FILE` |
| `setting.path` | `~/.local/bin:/usr/local/bin:/usr/bin:/bin` | absolute or `~/` | `SANDBOX_PATH` |
| `setting.autodetect` | `true` | bool | `AUTODETECT` |
| `setting.dotenv` | `mask` | `mask\|env\|visible` | `DOTENV` |
| `setting.tool_homes` | `ro` | `ro\|rw` | `TOOL_HOMES_MODE` |
| `setting.cache` | by policy (`cache_default`, `:2232`) | `session\|persist` | `CACHE_MODE` |
| `env.pass`, `mount.ro`, `mount.rw`, `mount.tool`, `hide` | — | repeatable | `ENV_PASS`, `MOUNT_RO`, `MOUNT_RW`, `TOOL_HOMES`, `HIDE` |
| `config.ro` / `config.rw` | — | a `~/.config` name | `CONFIG_RO` / `CONFIG_RW` **[AGENT]** |
| `agent.rw` / `agent.tmp` | — / `agents` | agent-dir entries / `agents skills prompts themes` | **[AGENT]** |
| `destructive.allow_paths` / `secret.deny_paths` | — | absolute or `~/...` path, no globs, never `/` or the home or a parent / guard dirs or host home | `DESTRUCTIVE_ALLOW_PATHS` / `SECRET_DENY_PATHS` |
| `rule.off` / `rule.message` | — | disablable rule id / `RULE_ID: TEXT` (one line, <=400 chars) | `RULE_OFF` / `RULE_MESSAGES` |
| `wrapper.pass` / `tool.command` | — | wrapper name / tool name with optional cwd field | `WRAPPER_PASS` / `TOOL_COMMAND` |

Guard list keys are validated by `config_list_problems paths|rules` (the
per-line parser stops at the first bad value): `config_path_problem`
(absolute or `~/...`, no controls or globs, not `/`, home, home parent,
host home, or for allow paths the guard's own directories),
`export_guard_config_env` (canonical newline-separated `PI_DOCKERIZED_*`
values to subshell children and sessions), `guard-config-check.mjs` for
rule/wrapper/tool entries, and an explicit `die 2` when `rule.off` is set
with `strict` (also ignored by the guard itself under strict). None of
these keys is accepted in `system.conf`.

## 5. Install floors — `load_system_floors` (`:859`), `apply_system_floors` (`:886`) — `[CORE]` / `[PARITY-CHECK]`

- **What:** in a system install the user's config and `--policy` can only
  tighten what was installed.
- **How:** only with `SYSTEM_MODE`. `system_conf_floors` (`:796`) is the
  one parser of `system.conf` (the installers source the launcher and reuse
  it): it accepts `security_policy`, `git_readonly`, `git_hardening` and
  `network`; any other key, or a bad value, is `die 5`. `policy_rank`: strict
  2, balanced 1, off 0 (`none` is `off`). A policy below the floor warns and
  is raised; a floor's `git_readonly`/`git_hardening=true` and
  `network=none` win.
- **Why:** an untrusted repository cannot lower the mode through `config`,
  nor through `--policy` in an alias.
- **`[PARITY-CHECK]`:** claude's floors apply always (its `system.conf` is
  mandatory); Pi's only in a system install (DIVERT.md §5).

## 6. Variable filters — `env_key_forbidden`, `dotenv_key_steers`, `dotenv_agent_key` — `[CORE]` + `[AGENT-SPECIFIC]` lists

**`env_key_forbidden`**

- **What:** names never accepted from the env file, the project's `.env` or
  `env.pass`:
  - runtime: `LD_*`, `NODE_OPTIONS`, `NODE_PATH`, `NODE_REPL_EXTERNAL_MODULE`,
    `BUN_*`, `BASH_ENV`, `ENV`;
  - identity: `PROMPT_COMMAND`, `PATH`, `HOME`, `USER`, `LOGNAME`, `SHELL`;
  - interpreters: `PYTHONPATH`, `PYTHONSTARTUP`, `PERL5OPT`, `PERL5LIB`,
    `PERLLIB`, `RUBYOPT`;
  - the C library and Lua: `GCONV_PATH`, `GLIBC_TUNABLES`, `LUA_INIT*`;
  - Pi and the guard **[AGENT]**: `PI_CODING_AGENT_DIR`,
    `PI_CODING_AGENT_SESSION_DIR`, `PI_PACKAGE_DIR`, `PI_DOCKERIZED_*`,
    `PI_GUARD*`, `PI_TELEMETRY`, `PI_SELF_UPDATE_COMMAND`, `JITI_*`;
  - npm, git and ssh: `npm_config_*`, `NPM_CONFIG_*`, `GIT_CONFIG*`,
    `GIT_SSH*`, `*ASKPASS`, `GIT_DIR`, `GIT_WORK_TREE`, … `GNUPGHOME`,
    `SSH_AUTH_SOCK`;
  - session: `DBUS_*`, `XDG_RUNTIME_DIR`, `TMPDIR`;
  - what every shell obeys: `BASH*`, `SHELLOPTS`, `PS[0-9]`, `IFS`, `CDPATH`,
    `GLOBIGNORE`, `ZDOTDIR`, `INPUTRC`.
- **Why:** each of those names runs code, redirects git or ssh, or changes
  the guard (`SHELLOPTS=xtrace` with a `PS4` that substitutes a command).

**`dotenv_key_steers` (`:981`) and `dotenv_agent_key` (`:1025`)** (`check_env_config` runs both, one message each)

- **What:** used only with `setting.dotenv=env` (the project's `.env` is the
  repository's file).
  - `dotenv_key_steers`: all of the above, plus `PI_*`, `XDG_*`, `GIT_*`,
    editors and pagers, `TERM*`, proxies, `NODE_*`, CA bundles, `PYTHON*`,
    JVM options, Ruby, Cargo, Rust, Go, Docker, `KUBECONFIG`, gcloud and AWS
    config files and endpoints, package indexes and their tools (`PIP_*`,
    `UV_*`, `YARN_*`, `COREPACK_*`, `POETRY_*`, `PIPENV_*`, `CONDA*`,
    `RUBYGEMS_*`, `COMPOSER_*`, `HELM_*`, Terraform's CLI config), locale and
    runtime hooks (`LOCPATH`, `NLSPATH`, `LUA_PATH*`, `LUA_CPATH*`,
    `CURL_HOME`, `WGETRC`, `CLASSPATH`, `DOTNET_STARTUP_HOOKS`,
    `DOTNET_ADDITIONAL_DEPS`, `CORECLR_*`, `COR_*`), and the *endpoints* (`*_BASE_URL`, `*_HOST`,
    `*_ENDPOINT`, …) of model providers. Whitelist: `NODE_ENV`,
    `PYTHONUNBUFFERED` and similar.
  - `dotenv_agent_key`: every name `@earendil-works/pi-ai` reads to pick and
    authenticate a model provider (whole prefixes: `ANTHROPIC_*`,
    `OPENAI_*`, `AZURE_OPENAI_*`, `GEMINI_*`, `GROQ_*`, `XAI_*`, …; exact
    names: `GOOGLE_API_KEY`, `HF_TOKEN`, `AWS_BEARER_TOKEN_BEDROCK`,
    `CLOUDFLARE_API_KEY`, …), and any credential-shaped name (`*_KEY`,
    `*_TOKEN`, `*_SECRET`, `*_PASSWORD`, `*_PAT`, …) the user's own
    `env.pass` lists.
- **How:** `check_env_config` warns with two lists, the names that steer and
  the agent's keys, names only.
- **Why:** a hostile `.env` cannot send the conversation to another server,
  switch the account Pi bills, or replace a credential the user passes.
- **Residual:** generic cloud SDK credentials (`AWS_ACCESS_KEY_ID`,
  `AWS_PROFILE`, `GOOGLE_CLOUD_PROJECT`, `CLOUDFLARE_ACCOUNT_ID`) pass on
  purpose (DIVERT.md §5, [RISKS.md](RISKS.md)).

## 7. User environment validation — `check_env_config` (`:1267`) — `[CORE]`

- **What:** validates `env.pass` (a valid name, not forbidden; otherwise
  `die 2`), the guard config lists (`config_list_problems paths` / `rules`,
  `die 2`), and parses the project's `.env` (only with `dotenv=env`) and the
  env file into `ENV_FILE_NAMES`/`ENV_FILE_VALUES` (`DOTENV_ENV_COUNT` first).
- **How:**
  - Project `.env`: a regular file, not a symlink. `KEY=VALUE` lines with an
    optional `export `, one pair of matching quotes dropped, a trailing
    `# comment` cut when unquoted. Other lines are skipped and counted;
    refused names are listed. Never an error.
  - Env file: a warning when its mode is not 600 or 400; a bad line or a
    forbidden name is `die 2`. Nothing is expanded.
- **Order:** `main` calls it after `resolve_project` and before `preflight`
  (claude calls it inside its preflight).

## 8. Arguments — `parse_args` (`:1342`) — `[AGENT-SPECIFIC]`

- **What:** `--check`, `--audit` (the rest goes to `audit-report.mjs`),
  `--explain` (the rest goes to `explain-cli.mjs`), `--rules` (the rest goes
  to `rules-cli.mjs`), `--status`, `--doctor`, `--json` (with `--status` or
  `--doctor`), `--shell` (the rest goes to `bash`), `--dry-run`,
  `--policy[=]M`, `--help-guarded`. Everything else is an argument for Pi.
- **How:** except for `--audit`, `--explain`, `--rules` and `--shell`,
  refuses `--no-extensions`,
  `-ne`, `--agent-dir`, `--session-dir`, and the subcommands
  `install|remove|uninstall|update|config|auth` (exit 2) when one is the
  first word that is not an option or the word after the first `--`. Pi's
  CLI is not in the toolbox to ask which options take a value, so this
  fails closed: `pi -c update` is refused too (put a prompt in quotes, or
  start it with another word).
- **Why:** they would bypass the guard or the sandboxed state, change Pi
  itself in a read-only agent dir, or (`auth`) write the credentials every
  later session uses: logins happen outside the sandbox.

## 9. Fail-closed preflight — `preflight` (`:1477`)

0. Before anything else, when executed (not sourced), `sanitize_path`
   (`:112`) drops, with builtins only, the empty, relative and missing
   entries of the caller's `PATH`; every entry inside the project by its
   spelling (`lexical_path`), its target (`physical_path`, `cd -P`) or the
   target of any leading part (a project link a session retargets, an
   `.envrc`'s `PATH_add`), against the physical and the logical working
   directory; and what a session writes outside the project (the agent dir
   but its `AGENT_RO_FORCED` entries, `~/.cache/pi-guard`, the audit
   directory). Then `hash -r`. `install.sh` and `autoinstall.sh` source the
   launcher with `PI_GUARD_PATH_ONLY=1` first thing, which runs only this
   and returns: every command the launcher runs (`readlink`,
   `node`, `git`, `sha256sum`, `find`, …) comes from the rest.
1. Resolves the **absolute** paths of `bwrap` and `timeout` once
   (`BWRAP_BIN`, `TIMEOUT_BIN`); requires `node` and `git`; the guard source
   and the manifest must exist.
2. System mode: `lock_check` (`:1449`).
3. The manifest: the file list equals it, `sha256sum --strict -c`, no
   symlink in the install.
4. `selftest.mjs` in this session's policy (`node_clean`, `:1475`, drops
   `NODE_OPTIONS`, `NODE_PATH`, `NODE_REPL_EXTERNAL_MODULE`).
5. `selftest.mjs --site`: `site.json` must name this home.
6. `settings.json` exists and `ext-agent.mjs check` passes; `ext-agent.mjs
   missing` warns about packages the settings name but `npm/` lacks.
7. System mode: a warning when `extensions/pi-security-guard` is not the
   link to `/opt/pi-guard/guard`. Both modes: a warning for every other
   extension.

| Function | Line | What it checks | Failure |
|---|---|---|---|
| `lock_check` | 1449 | every file of `/opt/pi-guard` root-owned, not writable by the user, no `/022`; every ancestor root-owned and not writable unless sticky; `/opt/pi-guard` not reached through a symlink | exit 5 |
| `require_timeout` | 1681 | the agent probes only run the `timeout` preflight resolved | exit 5 (internal) |

- **Why:** the launcher never runs a program planted in the project (or put
  on `PATH` by an `.envrc` inside it) in place of `bwrap`, `timeout` or any
  other command of its own, and never starts with a guard that differs from
  what was installed. A `PATH` entry outside the project that the user (or an
  approved `.envrc`) adds is trusted like the rest of the user's shell.
- **`[PARITY-CHECK]`:** Pi applies `lock_check` only in system mode (a user
  install has nothing root-owned to check); its self-test is `selftest.mjs`
  (claude calls its hooks).

## 10. Project — `resolve_project` (`:1632`) — `[CORE]` + `[AGENT]` dot dirs

- **What:** `PROJECT = readlink -m $PWD`, refused (exit 2) when it is
  `HOME_REAL`, `HOST_HOME_REAL` or an ancestor; when `protected_source`
  rejects it; when it lies inside `{HOME,HOST_HOME}/{.pi,.claude,.config,.local,.cache,.ssh,.gnupg,.mcp-auth,.aws,.kube,.docker}`;
  when `persistence_target` rejects it; when it is inside `/opt/pi-guard`.
- **How:** the installer's empty `~/.cache/pi-guard/verify.*` is admitted. A
  project under a session home that itself sits inside a host dot directory
  (`~/.local/share/toolbox-homes/dev`) is judged by the session home's list
  only (`:1651`).
- **Why:** the project is mounted read-write; mounting the home or a
  start-up location would undo the sandbox.

## 11. State and masking — `seed_state` (`:1583`), `mask_bind` (`:1616`)

**`seed_state`** — `[AGENT]`: in a subshell with `umask 077`, creates
`sessions/`, `auth.json`, `mcp-auth.json`, `trust.json`, `models-store.json`
(`{}`), `mcp.log`, the `agent.rw` directories and files packages write
(`AGENT_RW_DIRS`, `AGENT_RW_FILES`), `~/.npm`, `~/.cache` and `STATE_DIR`
(0700), so every bind has a source.

**`mask_bind`** — `[CORE]`: covers a file with `STATE_DIR/empty` (0444,
regular, empty, **owned by the user**, else recreated), or `/dev/null` with a
warning when it cannot be written. An empty file reads as empty; `/dev/null`
(bound `nodev`) fails every open and git cannot hash it.

## 12. Agent binary — `[AGENT-SPECIFIC]`

`main` runs `$AGENT_REAL/bin/pi` (the managed install's launcher; `--shell`:
`/bin/bash --noprofile --norc`) and refuses a command that is not
executable (`:4011`, exit 5: a missing Pi is a guard failure, not a
config error). `launch_env` appends `$AGENT_REAL/bin` to the
session's `PATH`. There is no `PATH` search for Pi (claude's
`resolve_claude` looks one up).

## 13. End-to-end check — `e2e_key` (`:3780`), `e2e_run` (`:3794`), `e2e_check` (`:3817`) + `e2e-check.mjs` — `[AGENT-SPECIFIC]` (mechanism `[CORE]`)

- **What:** inside the **same** sandbox as the session, and with its
  environment, proves that the installed Pi loads this guard and sends tool
  calls through it.
- **How:**
  - `exec_clean "$TIMEOUT_BIN" 120 "$BWRAP_BIN" --args 7 BWRAP -- node
    …/e2e-check.mjs --expect-version N --audit LOG`, with the Node Pi's
    installer brought when the sandbox shows it; the canaries write to a
    scratch audit file (`/tmp/pi/.e2e-audit.jsonl`), never the real log.
  - `e2e-check.mjs` starts Pi through its SDK (same discovery of extensions
    and packages, no model), checks the guard loaded once with a `tool_call`
    handler, sends canaries into the pre-tool hook (secrets, dotenv, keys,
    writes outside the project and into Git metadata, a destructive action
    nobody can be asked about: refused; ordinary calls: allowed; every path
    under `/nonexistent-pi-guard-canary`), checks the audit records, starts
    a session without extensions and repeats, and warns about built-in tools
    the policy does not model.
  - Status: 0 ok, 1 failure (`die 5`), 3 could not run (`die 5` in both
    modes: after a change nothing else proves Pi still asks the guard, so a
    project that makes the check crash gets no unverified session; nothing
    is stamped, the next start tries again), 4 not applicable (no managed
    Pi).
  - The key hashes Pi's `install/current-version`, the manifest, policy,
    hardening, `allowed_tools`, `settings.json`, the npm package files and
    the `git/` and `extensions/` entries. Stored in `STATE_DIR/e2e.stamp`.
- **Why:** the preflight proves the guard from outside; the e2e proves the
  real chain inside (mounts, environment, the guard bound from `/opt`).

## 14. Diagnostics and summary — `summary` (`:3328`), `doctor` (`:3735`) and family — `[CORE]` (+ packages `[AGENT]`)

**`summary`**: project, install mode and floor, guard version and policy,
network, Git, agents and signing, homes, dotenv (masked count) and audit
log, config counts, `Tools:` (toolchain homes and their mode), `Cache:`
(`session` or `persist`, and whether it is the policy's default), the
**names** of passed variables (never values); with `--check` the
`MOUNT_MODE` table.

**`doctor`** (only `--check`, never fatal):

- `doctor_languages` (`:3488`) / `doctor_tools` (`:3455`): the project's
  languages and their compiler, package manager, LSP and formatter, through
  `sandbox_which` (`:3381`: 0 visible, 1 on `PATH` but hidden, 2 not on
  `PATH`).
- `doctor_venv` (`:3529`): `.venv`/`venv` interpreters and `pyvenv.cfg`
  homes.
- `doctor_mcp` (`:3565`) **[AGENT]**: Pi's MCP servers; a stdio command must
  be visible and every `${VAR}` passed.
- `doctor_extensions` (`:3645`) **[AGENT]**: one section per installed
  package (`agent.rw` entries, `config.ro/rw` directories, its variables).
- Masked dotenv files and the audit log state.
- `mount_hint` (`:3405`) proposes the exact config line, never one the
  launcher would reject.

## 15. Audit mode (`main`, `:3897-3905`) — `[CORE]`

- **What:** `pi-guarded --audit …` runs `node_clean
  $GUARD_SRC/audit-report.mjs --default-log ~/.local/state/pi-guard/audit.jsonl …`
  with no sandbox, no project and no preflight (a broken guard is when the
  log matters).
- **How:** `node` and `audit-report.mjs` must exist; in system mode
  `lock_check` runs first.
- **`[PARITY-CHECK]`:** claude runs neither `lock_check` nor its manifest
  check before `--audit`.

## 15b. Explain and rules modes (`main`, `:3939-3962`) — `[CORE]`

- **What:** `pi-guarded --explain …` runs `node_clean
  $GUARD_SRC/explain-cli.mjs …` and `--rules …` runs `rules-cli.mjs`, with
  no sandbox, no project and no preflight (config layers and floors are
  loaded first; a config error still exits 2).
- **How:** `node` and the CLI file must exist; in system mode `lock_check`
  runs first; `PI_DOCKERIZED_POLICY`, `_GIT_HARDENING`, `_ALLOWED_TOOLS`,
  `_ALLOW_FILE` and an empty `PI_DOCKERIZED_TEST` are exported to the child
  in a subshell, never taken from the caller; `export_guard_config_env`
  adds the accepted `destructive.allow_paths`, `secret.deny_paths`,
  `rule.off`, `rule.message`, `wrapper.pass` and `tool.command` lists. The
  config lists are validated in every group (`config_list_problems`) and a
  bad one exits 2. `--policy M` before the mode chooses the effective mode
  (`none` is `off`).

## 15c. Status and doctor modes (`main`, `:3920-3937`, `:3991-4005`) — `[CORE]`

- **What:** `pi-guarded --status …` runs `status-report.mjs` after loading
  config, floors and `--policy` and validating the config lists, with no
  project, no sandbox and no preflight. `--doctor` follows the `--check`
  path (resolve project, preflight, state, mount plan, diagnostics) and
  stops after `doctor` instead of running the end-to-end check.
- **How:** `gather_status_args` collects the shell-side facts (install mode,
  guard path, settings check via `ext-agent.mjs`, `env.pass` names missing
  from the caller environment, audit dir, policy, git hardening, dotenv,
  env file) into `STATUS_ARGS` and `STATUS_ALLOW_FILE`; `status-report.mjs`
  reads the policy files and prints text or `--json`; `export_guard_config_env`
  passes the accepted guard configuration lists to it. `--doctor --json`
  captures `doctor`'s output, pipes it to `status-report.mjs --doctor --json`
  (diagnostics and warnings separated) and skips the summary.
