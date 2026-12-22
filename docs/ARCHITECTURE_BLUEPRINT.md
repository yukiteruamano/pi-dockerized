# Architecture Blueprint — pi-dockerized (`solo-guard`)

> Technical dissection of `pi-security-guard` / `pi-guarded`, written to keep
> this project in sync with its sibling `claude-dockerized` (`claude-guard` /
> `claude-guarded`), whose `docs/ARCHITECTURE_BLUEPRINT.md` is the mirror of
> this one. Reference document: it changes no behavior.

| Item | Value |
|---|---|
| Branch / tree analysed | `solo-guard`, release 0.2.1-solo-guard (guard 30; see [CHANGELOG.md](../CHANGELOG.md)) |
| Guard | `extensions/pi-security-guard/`, `GUARD_VERSION = 30` (`policy.mjs:114`; the value at release is in CHANGELOG.md) |
| Policy data | `policies/VERSION` = `2` (vendored opencode-policy, `.upstream-version`; `unsafe-tool-patterns.json` 255 rules, `prompt-injection-patterns.json` 27, local `allow-patterns.json` 2) |
| Launcher | `bin/pi-guarded`, 4051 lines, 125 functions |
| Sibling compared | `claude-dockerized` `solo-guard` @ `de275c6` (code of `2a72ae3`: bash hook v22, file hook v16) |
| Date of the analysis | 2026-12-18 (metadata and module sizes refreshed for v0.2.1-solo-guard, 2026-12-22) |

Line numbers in the body have drifted across releases (some were refreshed
for guard 30); the function and module names are authoritative — search for
the name. Module sizes in the component map are current for guard 30. What
the code does not let us assert is marked **`[To be verified]`**.

User-facing documentation lives elsewhere: [README.md](../README.md),
[INSTALL.md](INSTALL.md), [POLICY.md](POLICY.md),
[PI-GUARDED.md](PI-GUARDED.md), [THREAT-MODEL.md](THREAT-MODEL.md),
[GUARD-RULES.md](GUARD-RULES.md); the intended differences from the sibling
are [DIVERT.md](../DIVERT.md).

## Parts

| Part | Content |
|---|---|
| This file | Premises, tag legend, component map, isolation layers, lifecycle and install flow |
| [blueprint/INSTALL-LAYER.md](blueprint/INSTALL-LAYER.md) | `install.sh` (install, `--check`, `--dry-run`, `--print-auto-conf`, uninstall), `install-system.sh`, `autoinstall.sh`, `share/` |
| [blueprint/LAUNCHER.md](blueprint/LAUNCHER.md) | `bin/pi-guarded`: paths and `$HOME`, config layers, floors, env filters, preflight, project, e2e, diagnostics |
| [blueprint/SANDBOX.md](blueprint/SANDBOX.md) | The `bwrap` command flag by flag, the agent dir, home mounts and caches, environment and fds, lifecycle and signals, filesystem surface, namespaces |
| [blueprint/SANDBOX-EXTRAS.md](blueprint/SANDBOX-EXTRAS.md) | SSH, GnuPG, passwd and ssh_config workarounds; read-only git; dotenv masking |
| [blueprint/GUARD.md](blueprint/GUARD.md) | The Pi extension (`tool_call` handler, process-wide hook, evaluation order, modules) and tests/CI |
| [blueprint/PARITY.md](blueprint/PARITY.md) | `[CORE]` / `[AGENT-SPECIFIC]` / `[PARITY-CHECK]` classification against `claude-guarded`, drift in both directions, Toolbx vs bare host |
| [blueprint/RISKS.md](blueprint/RISKS.md) | The residual risks (THREAT-MODEL §5, DIVERT.md) with the code that bounds each; the registry is `docs/residual-risk.json` + `docs/RESIDUAL-RISK.md` |

---

## 0. Execution premises and conventions

### 0.1 The three premises

1. **Toolbx.** Pi and the guard are installed *inside* a Toolbx (or
   distrobox) container (rootless podman). That container shares with the
   host the network, `/tmp` and the real home (mounted at the same path),
   and exposes the host root at `/run/host`. Its `/etc` links several files
   to `/run/host/etc/…` (resolv.conf, hosts, localtime…). The container's
   uid 0 is the host user.
2. **Custom `$HOME`.** Inside the toolbox `HOME` may be e.g.
   `/var/home/u/toolboxes/dev`, while the container's `/etc/passwd` entry
   still names the real home `/var/home/u`. The code handles **three
   homes** (see [LAUNCHER.md §2](blueprint/LAUNCHER.md#2-paths-and-home)):

   | Name in the code | Typical value in a toolbox | Source |
   |---|---|---|
   | `HOME_REAL` (`bin/pi-guarded:266`) | `/var/home/u/toolboxes/dev` | `readlink -m "$HOME"` (the caller's environment) |
   | `PASSWD_HOME_REAL` (`:270-272`) | `/var/home/u` | `getent passwd $(id -un)` field 6 |
   | `HOST_HOME_REAL` (`:302`, `host_home_detect` `:277`) | `/var/home/u` | passwd ≠ HOME → `/run/host/etc/passwd` → `DISTROBOX_HOST_HOME` → walk up to `^(/var)?/home/[^/]+$` |

   Inside the sandbox `HOME` is `HOME_REAL` again (`launch_env`, `:3156`).
   The visible `passwd` is rewritten so it names `HOME_REAL` as well
   (`add_passwd_bind`, `:1806`).
3. **bubblewrap.** Pi finally runs as
   `bwrap --args 7 <BWRAP…> -- ~/.pi/agent/bin/pi …`, unprivileged. bwrap is
   not setuid on Fedora, so it creates its own user namespace in which only
   the user's uid is mapped. `--clearenv` is not used: the environment is
   emptied with `exec -c` and rebuilt from `--setenv` arguments read from
   fd 7 ([SANDBOX.md §5](blueprint/SANDBOX.md#5-environment-exec_clean-and-file-descriptors)).

### 0.2 Sync tags (see [PARITY.md](blueprint/PARITY.md))

| Tag | Meaning |
|---|---|
| **`[CORE]`** | Agent-agnostic logic. Should be identical (names aside) in `pi-guarded` and `claude-guarded`. |
| **`[AGENT-SPECIFIC]`** | Exists because of how Pi works: the agent dir `~/.pi/agent`, `settings.json` and its packages, the extension API (`tool_call`, `_beforeToolCall`), `site.json`, `PI_*`/`JITI_*` variables. |
| **`[PARITY-CHECK]`** | A subtle decision, workaround or exception to audit by hand in the sibling, because it may have drifted. |

---

## 1. Component map and overall flow

### 1.1 Project files

| File | Responsibility (one line) | Class |
|---|---|---|
| `install.sh` (1340) | The installer, run as the user. `--system` stages and self-tests everything from a checkout equal to its last commit, hands it to the committed `install-system.sh` (a private copy) through `sudo`, links the user side; without it installs user-owned. Detects `auto.conf` and `site.json`, seeds/enforces `settings.json`, verifies. Also `--check`, `--dry-run`, `--print-auto-conf`, `--uninstall` | CORE + AGENT |
| `install-system.sh` (146) | The only root step: checks the stage (layout, regular files, digests), copies it to `/opt/pi-guard`, `root:root` `0644`/`0755`, writes the manifest, swaps it in with `mv --exchange` (or two renames with a restore of `.old` if the second fails). Runs no repo code | CORE |
| `autoinstall.sh` (1245) | Guided front end of `install.sh` (prerequisites, questions, floor-change confirmation) and `--diff` (read-only report of the user config against the defaults); `--check` runs `install.sh --check` | CORE (≠ claude) |
| `bin/pi-guarded` (4051) | Launcher: config layers, floors, fail-closed preflight, `bwrap` construction, clean environment on fd 7, e2e, diagnostics, post-session Git report, offline `--explain`/`--rules`/`--status`/`--doctor`/`--audit`. Sourceable (the installers reuse its lists) | CORE + AGENT |
| `extensions/pi-security-guard/index.ts` (406) | The Pi extension: loads the rule sets, registers `tool_call`, asks, audits, fails closed | AGENT (mechanism) |
| `extensions/pi-security-guard/process.mjs` (274) | Process-wide hook over `AgentSession.prototype._beforeToolCall` (sessions without extensions), the one dialog | AGENT |
| `extensions/pi-security-guard/policy.mjs` (2516) | `evaluateToolCall` (result `intent`, `evidence.segment`; optional `trace`; `budget`; configured `destructiveAllowPaths`, `secretDenyPaths`, `disabledRules`, `ruleMessages`, `transparentWrappers`, `commandTools`), `modeOptions`, rule loading and selection, path rules, `GUARD_VERSION` | CORE (engine) + AGENT (tools) |
| `extensions/pi-security-guard/rules.mjs` (612) | Rule catalog metadata and action intents (`INTENTS`, `INTENT_FOOTERS`, `intentForRule`, `footerForIntent`) | CORE |
| `extensions/pi-security-guard/explain.mjs` (209), `explain-cli.mjs` (80), `rules-cli.mjs` (118), `rule-sets.mjs` (50), `status-report.mjs` (238) | Offline lookups: `--explain` trace, `--rules` listing, `--status`/`--doctor --json` report; shared rule-set loading | CORE |
| `extensions/pi-security-guard/disk.mjs` (212) | `diskDestroy`: wipefs/sgdisk/parted/diskutil detection (backstop/disk-destroy) | CORE |
| `extensions/pi-security-guard/guard-env.mjs` (239), `guard-config-check.mjs` (69), `deny-path.mjs` (975) | Launcher→guard config environment (`readGuardConfigEnv`, path/rule/wrapper/tool validators); launcher validation CLI; deny-path matching for shell words and local paths (`backstop/secret-deny-path`) | CORE |
| `extensions/pi-security-guard/budget.mjs` (57), `derived.mjs` (98), `lex.mjs` (324), `awk.mjs` (1006), `pipelines.mjs` (506), `interpreters.mjs` (2501), `dynamic.mjs` (217) | Per-call analysis budget; derived shell commands from wrappers, awk (`system`/pipes), xargs/parallel, interpreter inline code and heredocs; dynamic execution detection (strict) | CORE |
| `backstops.mjs` (3076), `words.mjs` (1314), `shell.mjs` (2088) | Mode-independent deny-lists in named groups; word-level reading of a command and the shared command-name vocabulary; de-obfuscation | CORE |
| `destructive.mjs` (1489), `questions.mjs` (896) | Actions asked about (refused in strict), including Git/rsync/dynamic-delete; push/rebase/pipe-to-shell/decode-exec/`.pi/` questions and strict's uploads | CORE |
| `tools.mjs` (200), `scope.mjs` (313) | Modelled tools of Pi and its packages, local paths of any other tool; `allowed_tools` scopes | AGENT / CORE |
| `site.mjs` (139), `audit.mjs` (237), `audit-report.mjs` (301) | `site.json` (home, aliases, scratch dir, floors); the audit log; its reader | CORE |
| `selftest.mjs` (620), `e2e-check.mjs` (461) | Boot self-test (`--site`, `--version`); end-to-end check run inside the sandbox | AGENT (mechanism CORE) |
| `balanced-excluded.json` | The vendored rule ids `balanced` drops (105, grouped with reasons) | CORE |
| `policies/*.json`, `VERSION`, `.upstream-*`, `README.md`, `LICENSE.opencode-policy` | Vendored patterns + local allow rules; `scripts/refresh-policies.sh` refreshes them | CORE |
| `share/AGENTS.md` (270) | Sandbox rules for the model (`~/.pi/agent/AGENTS.md`, or `/opt/pi-guard/AGENTS.md`) | AGENT (content mostly CORE) |
| `share/settings.base.json`, `share/ext-agent.mjs` (413) | The settings' security keys; `seed`/`enforce`/`check`/`missing` | AGENT |
| `share/config.example` (241), `share/allow.json.example` | User config template; allow-rule example | CORE + AGENT |
| `tests/*.test.{mjs,sh}`, `tests/run-all.sh`, `tests/corpus/*.json` | Policy, guard-config (`destructive.allow_paths`, `secret.deny_paths`, `rule.off`/`rule.message`, `wrapper.pass`, `tool.command`), wiring, settings, threat matrix, explain/rules/status CLIs, installer and sandbox suites; benign/hostile/tools/parity corpora | CORE |
| `.github/workflows/ci.yml`, `security.yml` | Syntax, ShellCheck, suites (Node 22/24/26), install/sandbox, GUARD_VERSION bump; gitleaks | CORE |
| `docs/*.md`, `README.md`, `SECURITY.md`, `CONTRIBUTING.md`, `AGENTS.md`, `CHANGELOG.md`, `DIVERT.md` | Documentation | — |

What gets installed, and where (system mode):

```
/opt/pi-guard/                      (root:root; dirs 0755, files 0644, launcher 0755)
├── guard/                          index.ts, *.mjs, *.json, site.json
│   └── policies/                   unsafe-tool-patterns, prompt-injection-patterns, allow-patterns .json, VERSION
├── bin/pi-guarded
├── ext-agent.mjs  settings.base.json
├── AGENTS.md
├── system.conf                     floors: security_policy, git_readonly, git_hardening, network
└── manifest.sha256                 (0444)
~/.pi/agent/extensions/pi-security-guard -> /opt/pi-guard/guard
~/.local/bin/pi-guarded              -> /opt/pi-guard/bin/pi-guarded
~/.pi/agent/AGENTS.md                -> /opt/pi-guard/AGENTS.md   (only when the user had none, or --force-agents)
~/.config/pi-guard/{config (0600), env (0600), auto.conf (0600, rewritten), allow.json (optional)}   (dir 0700)
~/.cache/pi-guard/                   (STATE_DIR 0700: empty, passwd, ssh-config/, host-etc/, gitignore, e2e.stamp, git-mark.*, session-cache/, stage.*, verify.*)
~/.local/state/pi-guard/audit.jsonl  (the guard's audit log, dir 0700)
```

User mode: the guard is a read-only directory at
`~/.pi/agent/extensions/pi-security-guard/`, the manifest, `ext-agent.mjs`
and `settings.base.json` are in `~/.local/share/pi-guard/`, and the launcher
is a copy in `~/.local/bin/`. There is no `system.conf` (no floors).

### 1.2 Isolation layers

```
┌────────────────────────────── HOST (Fedora Atomic) ───────────────────────────────┐
│ real home: /var/home/u   (/home -> /var/home)                                      │
│ ┌──────────────────────── TOOLBX (rootless podman, host network) ────────────────┐ │
│ │ HOME=/var/home/u/toolboxes/dev   passwd: u -> /var/home/u                       │ │
│ │ /run/host = host root · shared /tmp · /etc/* -> /run/host/etc/*                 │ │
│ │ /opt/pi-guard  (container root = u on the host)                                 │ │
│ │ ┌──────────── pi-guarded (bash, outside the sandbox) ────────────────────────┐  │ │
│ │ │ config → floors → preflight → bwrap args → env (fd 7) → exec -c bwrap      │  │ │
│ │ │ ┌──────────── bwrap (userns, pid/ipc/uts/cgroup ns, cap-drop ALL) ──────┐  │  │ │
│ │ │ │ / ro · $HOME tmpfs · host home tmpfs · /run,/tmp tmpfs · project rw    │  │  │ │
│ │ │ │ agent dir: tmpfs + per-entry binds; guard + AGENTS.md from /opt RO     │  │  │ │
│ │ │ │ Pi ──(tool_call / _beforeToolCall)──> pi-security-guard (in process)   │  │  │ │
│ │ │ │      └─> bash/read/write/MCP… (when the guard allows / the user agrees)│  │  │ │
│ │ │ └────────────────────────────────────────────────────────────────────────┘  │  │ │
│ │ │ post-session: git_watch_report, session cache removal (EXIT trap)            │  │ │
│ │ └──────────────────────────────────────────────────────────────────────────────┘  │ │
│ └──────────────────────────────────────────────────────────────────────────────────┘ │
└──────────────────────────────────────────────────────────────────────────────────────┘
```

There are two independent defenses:

- **The guard.** Always on, also for a plain `pi` without a sandbox (Pi
  auto-discovers the extension). It judges the text of every tool call,
  inside the Pi process.
- **`pi-guarded`.** Optional. Puts an operating-system boundary (bwrap)
  around the session, and refuses to start when the guard is not intact.

Unlike claude-guard, whose hooks are separate root-owned processes, Pi's
guard runs in the agent's own process: an extension or package loaded into
the same process is no boundary against it (`process.mjs` header; THREAT-MODEL
§1 puts a compromised package out of scope).

### 1.3 Full lifecycle (`main`, `bin/pi-guarded:3888`)

```mermaid
flowchart TD
    A["User on the host: toolbox enter dev"] --> B["Toolbx: HOME=/var/home/u/toolboxes/dev"]
    B --> C["pi-guarded ARGS via the ~/.local/bin link"]
    C --> C0["sanitize_path: drop relative PATH entries, those inside the project and those a session writes"]
    C0 --> D{"system install and this is not /opt/pi-guard/bin/pi-guarded? L3891"}
    D -- "yes: a user or repo copy" --> D2["exec the installed copy"]
    D -- "no" --> E["parse_args L1342: --check, --shell, --dry-run, --policy, --audit; refuses --no-extensions, --agent-dir, --session-dir, pi install/update/remove/uninstall/config/auth"]
    E -- "--audit" --> AU["node, audit-report.mjs present, lock_check in system mode; node_clean audit-report.mjs ARGS; exit"]
    E --> F["load_config: auto.conf, config → load_system_floors → --policy → apply_system_floors"]
    F --> G["resolve_project L1632: canonical PWD; refuses homes, protected places, dot dirs, PATH, the install"]
    G --> H["check_env_config L1267 → preflight L1477: absolute bwrap and timeout, node, git, lock_check, manifest, selftest, site.json, settings"]
    H --> I["seed_state → setup_ssh_agent → setup_gpg_agent → synth_gitconfig"]
    I --> J["trap launcher_exit EXIT; HUP → exit 129; TERM → exit 143"]
    J --> K["build_bwrap_args L2619 (add_home_mounts: stale session caches, prepare_session_cache)"]
    K --> L["collect_env_pass → summary"]
    L -- "--check" --> CK["doctor → e2e_check always → preflight passed → exit 0"]
    L -- "--dry-run" --> DR["printf %q bwrap --args 7 … ; variable names only → exit 0"]
    L --> M["run only: e2e_check changed"]
    M --> N["GIT_MARK=mktemp when git hardening; trap : INT"]
    N --> O["subshell: exec 9< gitconfig; exec 8< gpg pubkey; launch_env; exec_clean → exec -c bwrap --args 7 BWRAP -- pi ARGS"]
    O --> P["Sandbox: Pi + pi-security-guard"]
    P --> Q["bwrap ends with a status"]
    Q --> R["trap - INT; git_watch_report"]
    R --> S["return status → EXIT trap: launcher_exit (Git report once, session cache removed)"]
```

Step by step, in the real order of `main`:

0. **PATH.** `sanitize_path` (`:112`) drops the empty, relative and missing
   entries of the caller's `PATH`, those inside the project (by spelling
   and by target) and those a session can write outside it, before any
   command runs ([LAUNCHER.md §9](blueprint/LAUNCHER.md#9-fail-closed-preflight--preflight-1477)).
1. **Hand-over.** In a system install, a launcher that is not
   `/opt/pi-guard/bin/pi-guarded` `exec`s that one (`:3891-3893`). A repo or
   user copy never starts a sandbox with its own code.
2. **Arguments.** `parse_args` (`:1342`); `--help-guarded` prints the header.
3. **Audit mode.** `--audit` reads the log with the installed reader, after
   `lock_check` in system mode; no sandbox, no project, no preflight
   (`:3897-3905`).
4. **Configuration and floors.** `load_config`, `load_system_floors`, then
   `--policy`, then `apply_system_floors`.
5. **Project and environment config.** `resolve_project`, then
   `check_env_config` (env.pass names, the env file, the project's `.env`
   with `setting.dotenv=env`).
6. **Preflight.** `preflight`: any integrity failure is exit 5.
7. **Preparation.** `seed_state`, SSH and GPG agents (opt-in),
   `synth_gitconfig`.
8. **Exit traps.** `EXIT` → `launcher_exit`; `HUP`/`TERM` → `exit 129/143`,
   in every mode (`:3976-3978`).
9. **Sandbox.** `build_bwrap_args` (which reaps stale session caches and
   makes this session's, under `setting.cache=session`), `collect_env_pass`,
   `summary`.
10. **Early exits.** `--check` runs `doctor` + `e2e_check always` and exits.
    `--dry-run` prints the command and the variable names and exits.
11. **e2e.** `e2e_check changed`, only in `run` mode (never for `--shell`);
    a check that fails or cannot run stops the launch (exit 5).
12. **Run.** Git mark (with hardening), `trap ':' INT`, the subshell with
    `exec_clean` → bwrap.
13. **Reports and exit.** `git_watch_report` (with hardening); the bwrap status is the
    launcher's status; the `EXIT` trap removes the session cache.

### 1.4 Install flow (`install.sh --system`)

```mermaid
flowchart LR
    U["user in the toolbox"] -->|"./install.sh --system"| I0["sanitize_path (the launcher sourced with PI_GUARD_PATH_ONLY=1)"]
    I0 --> I1["prerequisites: node, bwrap (a test sandbox), sha256sum, timeout, find, getent, git, the agent dir, ~/.pi/agent/bin/pi"]
    I1 --> I1b["root_step_check: the checkout is its git top level and install.sh, install-system.sh, bin/, extensions/, policies/, share/ equal HEAD (safe_git)"]
    I1b --> I2["stage in ~/.cache/pi-guard/stage.*: build_guard (copy + site.json + selftest in 3 modes), launcher, share files, AGENTS.md, system.conf, stage.sha256"]
    I2 --> I2b["root_step_check again; root_step_script: HEAD's install-system.sh to a private copy, print its sha256"]
    I2b --> I3["sudo (the copy) install STAGE: check_tree, cp -R, check_tree, check_digests, chown, chmod, manifest, mv --exchange"]
    I3 --> I4["selftest of /opt/pi-guard/guard as the user"]
    I4 --> I5["links: extensions/pi-security-guard, ~/.local/bin/pi-guarded"]
    I5 --> I6["auto.conf (detect_auto_conf), config and env once, AGENTS.md link, settings.json (seed / enforce)"]
    I6 --> I7["verify: pi-guarded --check and pi --version in ~/.cache/pi-guard/verify.*"]
```

Details of each stage: [INSTALL-LAYER.md](blueprint/INSTALL-LAYER.md),
[LAUNCHER.md](blueprint/LAUNCHER.md), [SANDBOX.md](blueprint/SANDBOX.md),
[GUARD.md](blueprint/GUARD.md).
