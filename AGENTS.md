# Agent Guidelines for pi-guarded

## Project Overview

Secures a native [Pi](https://github.com/earendil-works/pi)
(`@earendil-works/pi-coding-agent`) installed in a toolbox/distrobox on an
immutable host (Fedora Kinoite/Silverblue): no Docker, nothing in `/usr`. Two
layers: the `pi-security-guard` Pi extension (checks every tool call) and the
`pi-guarded` launcher (preflight checks, then Pi inside a bubblewrap sandbox).
Source is Bash, one TypeScript extension with dependency-free `.mjs` logic,
vendored JSON policy data and Node/Bash tests. No package manager, no build
step.

**Key files:**
- `install.sh` — the installer, run as the user. `--system` (recommended)
  stages and self-tests everything in `/tmp`, then runs `install-system.sh`
  through `sudo`, and links the user side to `/opt/pi-guard`
  (`~/.pi/agent/extensions/pi-security-guard`, `~/.local/bin/pi-guarded`,
  `~/.pi/agent/AGENTS.md` when absent). Without it everything is user-owned
  under `$HOME` (guard in the agent dir, manifest and support files in
  `~/.local/share/pi-guard`, launcher in `~/.local/bin`). Both modes detect
  `~/.config/pi-guard/auto.conf` (PATH, mounts, toolchain homes, pipenv's
  virtualenvs included, as `mount.tool`, `env.pass`, `agent.rw`), write the guard's `site.json`,
  seed/enforce `settings.json` and verify with `pi-guarded --check` and by
  starting Pi in the sandbox. `--dry-run` writes nothing; `--uninstall` removes it;
  `--print-auto-conf` prints the detection and nothing else (for `autoinstall.sh --diff`);
  `--check` (alone, or with `--system`) verifies the install read-only and
  changes nothing (exit 1 on a problem). `--system` installs only from a
  git checkout whose install files (`install.sh`, `install-system.sh`,
  `bin/`, `extensions/`, `policies/`, `share/`) equal `HEAD`
  (`root_step_check`, through `safe_git`), and has root run `HEAD`'s
  `install-system.sh` from a private copy in `~/.cache/pi-guard`
  (`root_step_script`), printing its sha256. Like `autoinstall.sh`, it
  first sources the launcher with `PI_GUARD_PATH_ONLY=1` (`sanitize_path`
  only).
- `autoinstall.sh` — the guided front end of `install.sh` (installs nothing
  itself): lists the missing requirements, asks (mode, floors, settings,
  AGENTS.md) when run without arguments in a terminal, shows a floor change
  of the installed `system.conf` before it happens, runs `install.sh`.
  `--diff` is a read-only report: the user's `config` against
  `share/config.example` and the launcher's `setting_defaults` (missing,
  not accepted by `load_config_file`, outdated comment, custom), `auto.conf`
  against `install.sh --print-auto-conf`, the env file by name only (never a
  value), `allow.json` through the guard's `compile`, and the installed
  guard, launcher and settings against the checkout. Exit 0 nothing to do,
  1 differences, 2 usage, 3 a requirement is missing.
- `install-system.sh` — the only root step: checks a stage holds only regular
  files in the expected layout, copies it to `/opt/pi-guard`, `root:root`,
  `0644`/`0755`, writes `manifest.sha256`, swaps it in. Runs no repo code.
- `bin/pi-guarded` — the launcher (also sourced by `install.sh` for its
  refusal lists; `main` runs only when executed). When executed it first
  cleans `PATH` (`sanitize_path`: empty, relative and missing entries,
  those inside the project by spelling or target, and those a session
  writes outside it dropped). Loads config layers
  (`auto.conf` → `config`) and the `system.conf` floors, checks root ownership
  (system mode), the manifest, the self-test and the settings, then builds the
  `bwrap` command (tmpfs homes and `/run/*`, home mounts through `MOUNT_MODE`
  in `add_home_mounts` — `~/.cache` and `~/.npm` the toolbox's
  (`setting.cache=persist`) or a session's own, made and deleted by
  `prepare_session_cache`/`remove_session_cache` (EXIT trap) and, after a
  killed launcher, `clean_stale_session_caches`; toolchain homes read-only
  in every policy mode unless `setting.tool_homes=rw`, their `bin`
  read-only either way —, agent dir as tmpfs with per-entry binds (and
  the `hide` entries inside it on top),
  read-only Git metadata (a `.git` symlink/gitfile or `commondir` outside the
  project and the top repository's common git dir is refused by
  `git_target_in_repo`, exit 2; one `system_conf_floors` parser shared with
  the installers, `none` -> `off`), masks as an empty regular file (`mask_bind`),
  environment built as the `LAUNCH_ENV` list from the caller's environment
  (`CALLER_ENV`), never exported into the launcher's shell, with the time zone and the
  variables of `collect_env_pass`), runs the guard's end-to-end check in that
  sandbox (`--check` always; a session when `e2e_key` changed; a check that
  fails or cannot run stops either) and, with Git hardening, reports Git
  changes after the session. `config_list_problems` judges `env.pass`,
  `agent.rw` and `agent.tmp` for the launcher and `autoinstall.sh --diff`
  alike (`config_file_problems` for a single config file); exit 2 config
  errors, exit 5 guard/preflight failures.
- `share/` — what the installer copies: `AGENTS.md` (sandbox rules for the
  model), `settings.base.json` (the settings' security keys), `ext-agent.mjs`
  (seed/enforce/check them; defaults to the `settings.base.json` next to it),
  `config.example` (the user config template), `allow.json.example`.
- `extensions/pi-security-guard/` — the guard: `index.ts` (Pi `tool_call`
  handler, questions, allow file), `process.mjs` (the process-wide hook that
  judges sessions started without extensions, and the one dialog),
  `policy.mjs` (evaluation, `modeOptions`, `GUARD_VERSION`; verdicts: allow,
  block, or `{ask}`, `blanket` for the strict question), `rules.mjs` (rule
  catalog metadata and action intents), `explain.mjs` / `explain-cli.mjs` /
  `rules-cli.mjs` / `rule-sets.mjs` (`pi-guarded --explain`, `--rules`),
  `guard-env.mjs` (launcher→guard config env validation), `guard-config-check.mjs`
  (launcher validation CLI), `deny-path.mjs` (`secret.deny_paths` matching),
  `status-report.mjs` (`--status`, `--doctor --json`), `disk.mjs` (disk
  destruction), `budget.mjs` (per-call analysis budget), `lex.mjs`, `awk.mjs`,
  `pipelines.mjs`, `interpreters.mjs`, `derived.mjs` (derived commands from
  awk, xargs/parallel and interpreter inline code), `dynamic.mjs` (dynamic
  execution for strict), `backstops.mjs`
  (mode-independent deny-lists in named groups: `named()`, `ruleId()`; text
  a command only carries: `blankGitMessages`, `blankDataWords`), `words.mjs`
  (word-level reading of a command; the canonical `SHELL_NAMES`/
  `INTERPRETER_NAMES`/`MULTICALL`/`DEFERRED_RUNNERS`/`WRAPPERS` vocabularies
  every layer imports, `commandIndex`/`runnerCommandIndex`, `MAX_DYNAMIC`),
  `destructive.mjs` (actions asked about
  in `balanced`/`off`, refused in `strict`), `questions.mjs` (push, rebase,
  pipe-to-shell, decode-exec, the project's `.pi/`; uploads strict refuses), `tools.mjs`
  (the modelled tools of Pi and its packages; local paths of any other
  tool), `audit.mjs` (the audit log) and `audit-report.mjs` (its reader,
  `pi-guarded --audit`), `shell.mjs` (de-obfuscation),
  `scope.mjs` (`allowed_tools` scopes), `site.mjs` (`site.json`: agent home +
  aliases, scratch dir, `minPolicy`/`gitHardening` floors), `selftest.mjs`
  (fail-closed boot check; `--site`, `--version`), `e2e-check.mjs` (run in
  the sandbox: the installed Pi loads the guard and its pre-tool hook reaches
  it; canaries must be harmless if let through), `balanced-excluded.json`.
- `policies/` — vendored opencode-policy pattern sets;
  `scripts/refresh-policies.sh` refreshes them.
- `tests/` — `security-guard.test.mjs` (policy, and the corpus),
  `guard-config.test.mjs` (configured allow/deny paths, `rule.off`/`rule.message`,
  wrappers, declared command tools), `audit-fixes.test.mjs` (guard 27 security-audit
  regression probes), `audit-fixes-28.test.mjs`, `audit-fixes-29.test.mjs` and
  `audit-fixes-30.test.mjs` (the guard 28–30 audit-hardening suites),
  `guard-extension.test.mjs` (wiring), `ext-agent.test.mjs` (settings),
  `explain.test.mjs`, `rules-catalog.test.mjs`, `rules-cli.test.mjs` and
  `status-report.test.mjs` (offline lookups and the rule catalog),
  `pi-guarded.test.sh` (installer, sandbox and end-to-end check, user and
  system mode; skips without usable bwrap), `threat-matrix.test.mjs` (the
  docs below against the guard and the tests), `residual-risk.test.mjs`
  (`docs/residual-risk.json`, `docs/RESIDUAL-RISK.md`, `docs/blueprint/RISKS.md`
  and the `gaps` of `hostile.json`), `corpus/benign.json` (calls
  that must pass, and the few kept refused with their reason),
  `corpus/hostile.json` (must be refused, asked about, and known gaps),
  `corpus/tools.json` (calls of the installed packages' tools) and
  `corpus/parity.json` (claude-dockerized's guard corpora translated to Pi,
  every case in every mode; `divergence` cases must still differ).
  `run-all.sh` runs every suite and lists the skipped ones.
- `docs/` — `INSTALL.md` (installing, `--check`, update and removal),
  `PI-GUARDED.md` (the launcher: use, homes, dotenv files, caches, config
  keys, limits), `POLICY.md` (policy modes, destructive actions, packages,
  `allow.json`, guard configuration, the audit log),
  `RESIDUAL-RISK.md` + `residual-risk.json` (accepted residual risks and
  known gaps, with bounds and tests), `THREAT-MODEL.md` (threats, status,
  evidence), `GUARD-RULES.md` (every rule id), `ARCHITECTURE_BLUEPRINT.md`
  and `blueprint/` (how the code works, with function names; parity with
  claude-dockerized and the residual risks).
- `README.md`, `SECURITY.md`, `CONTRIBUTING.md`, `CHANGELOG.md`,
  `DIVERT.md` (every deliberate difference from claude-dockerized, and why).

## Secrets: gitleaks

> **No secret, token or `.env` value ever enters Git.** gitleaks guards it:
> `.github/workflows/security.yml` scans the new commits of every push and
> pull request and the full history weekly, and fails on any finding. Run it
> locally before every commit (it is installed in the toolbox):
>
> ```bash
> gitleaks git --no-banner --redact .   # every commit
> gitleaks dir --no-banner --redact .   # the working tree, before committing
> ```
>
> - Never commit `.env*` (except `.env.example`), `~/.config/pi-guard/env`,
>   `auth.json`, `mcp-auth.json`, `*.pem`, `*.key`, tokens or credentials;
>   provider keys travel only through the env file or `env.pass` (by name).
> - A finding is a real leak until proven otherwise: rotate the secret and
>   rewrite the history; do not just silence it.
> - Fake values in tests are the only exception: mark the line with a
>   `gitleaks:allow` comment, and list a historical finding's fingerprint in
>   `.gitleaksignore` with the reason.

## Build / Test / Lint Commands

```bash
./install.sh --system [--policy M] [--git-writable] [--network-none] [--enforce-settings] [--force-agents]
./install.sh [--enforce-settings] [--force-agents]   # user-owned, no root
./install.sh [--system] --dry-run | --uninstall
./install.sh [--system] --check                      # verify the install, change nothing
./autoinstall.sh [--system|--user] [the install.sh options] [--yes]   # guided without arguments
./autoinstall.sh --diff | --check | --help
pi-guarded [--check|--shell|--dry-run|--policy M] [PI ARGS]

# Validation
bash -n install.sh install-system.sh autoinstall.sh bin/pi-guarded scripts/*.sh tests/*.sh
uvx --from shellcheck-py shellcheck -x -S warning install.sh install-system.sh autoinstall.sh bin/pi-guarded scripts/*.sh tests/*.sh
for f in extensions/pi-security-guard/*.mjs share/*.mjs; do node --check "$f"; done
bash tests/run-all.sh            # every suite below; or one by one:
node tests/security-guard.test.mjs
node tests/guard-extension.test.mjs
node tests/ext-agent.test.mjs
node tests/threat-matrix.test.mjs
bash tests/pi-guarded.test.sh
gitleaks git --no-banner --redact . && gitleaks dir --no-banner --redact .
```

CI (`.github/workflows/ci.yml`) runs `bash -n`, ShellCheck, the guard tests
(Node 22, 24, 26), the install/sandbox test and, on pull requests and pushes
to master, the GUARD_VERSION-increase check. `security.yml` runs gitleaks
(see "Secrets: gitleaks" above).
Actions are pinned by commit SHA. `shellcheck` is not installed in the
toolbox: use `uvx --from shellcheck-py shellcheck`.

**Never run the installer against the real home while developing.** Tests use
a throwaway `HOME`; `install.sh` honors `XDG_CONFIG_HOME`/`XDG_DATA_HOME`, so
unset them: `env -u XDG_CONFIG_HOME -u XDG_DATA_HOME HOME=<scratch> ./install.sh`.
The real install needs the user's `sudo` password; never run it unasked.

## Code Style Guidelines

- Every executable script starts with `#!/bin/bash` and `set -e`.
- Quote variables, `$()` not backticks, declare and assign separately
  (SC2155), arrays for command arguments (the `bwrap` command is the `BWRAP`
  array; never build it as a string), `read -r`.
- Functions `snake_case`, constants `UPPER_SNAKE`, locals `lower_snake`.
- Errors: `die CODE "message"` (launcher) / `die "message"` (installers) on
  stderr; warnings on stderr.
- `rule.off`/`rule.message`/`wrapper.pass`/`tool.command` apply only to
disablable or declared entries (validated by the launcher and the guard);
  `rule.off` is refused with strict and never disables backstops,
  `destructive/rm`, `find-delete`, `git`, `dotenv-overwrite`, `code-delete` or
  strict-denied asks. `destructive.allow_paths` never relaxes backstops or
  secret rules; `secret.deny_paths` only adds refusals.
- `bin/pi-guarded` must stay sourceable: top level only defines variables and
  functions.
- `install-system.sh` runs as root: no `node`, no sourcing, nothing from the
  stage but file checks and coreutils; `PATH` is reset.
- Test seams (`PI_GUARD_SYSTEM_DIR`, `PI_DOCKERIZED_SITE_FILE` — and only
  for a guard with no `site.json` next to it —, `PI_DOCKERIZED_BASE_SETTINGS`,
  `PI_GUARD_TEST_NO_OVERLAY`, and `PI_GUARD_ASSUME_TTY` for the questions of
  `autoinstall.sh`) are honored only with `PI_DOCKERIZED_TEST=1`; the
  root-ownership seam is never honored for root.
- `autoinstall.sh` never installs or detects on its own: it calls
  `install.sh`, and takes defaults and accepted keys from the launcher
  (`setting_defaults`, `CONFIG_LIST_KEYS`, `load_config_file`,
  `env_key_forbidden`). `--diff` writes nothing and prints no value of the
  env file.

## Config Format

INI-style `key=value`, read in layers: launcher defaults → `auto.conf`
(detected, rewritten by every install; skipped with `setting.autodetect=false`
in `config`) → `~/.config/pi-guard/config` (the user's, never rewritten) →
`/opt/pi-guard/system.conf` floors (system mode). Keys: `setting.security_policy`,
`setting.allowed_tools`, `setting.git_readonly`, `setting.git_hardening`,
`setting.network` (`host|none`), `setting.ssh_agent`, `setting.gpg_agent`
(opt-in agent sockets), `setting.dotenv` (`mask|env|visible`),
`setting.tool_homes` (`ro|rw`, default `ro` in every policy mode),
`setting.cache` (`session|persist`: `~/.cache` and `~/.npm`; default
`session` under `strict`, `persist` otherwise),
`setting.env_file`, `setting.path`, `setting.autodetect`, and the repeatable
`env.pass`, `mount.ro`, `mount.rw`, `mount.tool` (toolchain homes),
`config.ro`, `config.rw` (one directory of `~/.config` by name), `agent.rw`
(never an `AGENT_RO_FORCED` entry; the installer reads that list from the
launcher), `agent.tmp`, `hide` (a directory or a file), plus the guard
configuration lists `destructive.allow_paths`, `secret.deny_paths`,
`rule.off`, `rule.message`, `wrapper.pass`, `tool.command` (validated by the
launcher, exported as `PI_DOCKERIZED_*` and read once by the guard at load;
`rule.off` refused with strict). A new key goes into
`load_config_file`, into `setting_defaults` or `CONFIG_LIST_KEYS` (what
`autoinstall.sh --diff` compares with) and into `share/config.example`; the
install test checks the three agree. `system.conf` accepts only `security_policy`,
`git_readonly`, `git_hardening` and `network`. Secrets only via
`~/.config/pi-guard/env` (or `env.pass` by name); `env_key_forbidden` refuses
loader/runtime keys.

## Security Rules

- The guard is the source of truth for tool-call policy; bump `GUARD_VERSION`
  in `policy.mjs` with any change to `extensions/pi-security-guard/` or
  `policies/` (CI enforces it). The guard keeps its historical
  `PI_DOCKERIZED_*` environment names.
- Fail closed: a guard that differs from its manifest, is not root-owned
  (system mode), fails its self-test or its end-to-end check, or settings
  that loosen the sandbox stop the launch. A destructive action nobody can be
  asked about is refused.
- A false positive is fixed in the guard with a corpus entry
  (`tests/corpus/benign.json`) and a hostile neighbour that still fails;
  backstops are never turned into questions.
- Every rule has an id, a row in `docs/GUARD-RULES.md` and a threat in
  `docs/THREAT-MODEL.md`; a tool added to `tools.mjs` has its source read and
  an entry in `tests/corpus/tools.json` (`tests/threat-matrix.test.mjs` and
  the policy suite enforce both).
- The guard judges every session of the Pi process (`process.mjs`); the
  audit log (`~/.local/state/pi-guard/audit.jsonl`) is written by the guard
  only and never shown to the model.
- `protected_source` (launcher) is the only gate for mounts and the project,
  and `persistence_target` for read-write ones (`persistence_fixed` for
  toolchain homes, whose PATH directories are handled as `TOOL_BINS`; it also
  refuses a read-write mount over the launcher's own `PATH`,
  `launcher_path_in`): extend their lists rather than special-casing
  callers. `HIDDEN_ALWAYS` lists what a toolbox shares
  with the host and the sandbox never shows (all of `/run`, `/tmp`, the
  host's journal and core dumps). The launcher and installer write scratch
  files only to `~/.cache/pi-guard`, never the shared `/tmp`. Never mount the home,
  `~/.config`, credential stores, the pi-guard config/data dirs,
  `~/.local/share/containers`, `/run/host` or `/run/user`.
- File tools and shell redirects never write to a `.git` component or
  `.gitmodules`; unsafe `git config` writes stay blocked in every mode.
- Never commit `.env`, `auth.json`, `*.pem`, `*.key` or credentials; gitleaks
  must pass locally and in CI (see "Secrets: gitleaks").
- Prefer a policy mode or `~/.config/pi-guard/allow.json` over editing the
  vendored `policies/*.json`; refresh those with `scripts/refresh-policies.sh`.
