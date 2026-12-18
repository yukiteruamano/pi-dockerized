# Blueprint — parity with `claude-dockerized`

Part of the [Architecture Blueprint](../ARCHITECTURE_BLUEPRINT.md). Tags are
defined in the index (§0.2). This page is the mirror of claude-dockerized's
`docs/blueprint/PARITY.md`: the same components, seen from Pi. The intended
differences, with their reasons, are listed in [DIVERT.md](../../DIVERT.md);
a difference that is in neither is a bug in one of the two.

## 1. Classification for synchronization

Legend of the "State vs claude" column:

| Mark | Meaning |
|---|---|
| **=** | identical except names |
| **≈** | minor differences |
| **≠** | real divergence |
| **A** | only in pi |
| **B** | only in claude |

Pi line numbers are from `bin/pi-guarded` (2988 lines) in the working tree
of `solo-guard` on top of `215c4eb` (guard 23, release 0.1.0-solo-guard).
Claude line numbers are from `bin/claude-guarded` at `2a72ae3` (the code of
`de275c6`), as its own PARITY.md gives them.

### 1.1 Launcher

| Component (`pi-guarded`) | Line | Class | claude-guarded | State | Sync note |
|---|---|---|---|---|---|
| `strip_ctl`/`info`/`warn`/`die`, `expand_tilde`/`canonical`/`within` | 107-134 | CORE | 113-134 | = | |
| `host_home_detect` | 147 | CORE | 147-181 | ≈ | Pi checks `-O` on every candidate and on the walk, inline (claude: `host_home_walk`) |
| `HIDDEN_ALWAYS`, `RUN_KEEP` | 187-191 | CORE | 192-196 | = | |
| `persistence_fixed` | 198 | PARITY-CHECK | 204 | ≠ | Pi exempts a `config.rw` directory; claude adds `~/.local/share/claude`, `CLAUDE_REAL` and `.claude.json` |
| `persistence_target` | 224 | CORE | 228 | = | |
| `config_dir_listed`/`config_name_refused`, `config.ro`/`config.rw` | 245-303 | PARITY-CHECK | — | A | Pi's packages keep their settings in `~/.config/<package>` (DIVERT.md §5) |
| `protected_source` | 307 | PARITY-CHECK | 244 | ≈ | Pi protects its own state and claude-guard's (`~/.local/state/{pi-guard,claude-guard}`, `~/.local/share/claude`, `~/.cache/{pi-guard,claude-guard}`). Claude's list does not name `~/.local/{state,share}/pi-guard` |
| Config layers (`load_config*`, `trim`, `bool_setting`, `clean_path_setting`) | 491-692 | CORE | 414-518 | = | |
| `setting_defaults`, `CONFIG_LIST_KEYS` | 664-680 | CORE | — | A | The defaults `autoinstall.sh --diff` compares with; a test keeps them in step with `load_config_file` and `share/config.example` |
| Policy word (`none`→`off`) | 539 (inline) | PARITY-CHECK | 422 (`policy_value`, `off`→`none`) | ≈ | Canonical word `off` (Pi) vs `none` (claude); both accept the other |
| `load_system_floors`/`apply_system_floors` | 607-662 | PARITY-CHECK | 528-580 | ≠ | Pi: floors only in a system install (`[ "$SYSTEM_MODE" = true ] \|\| return 0`, L608). Claude: always, `system.conf` mandatory (DIVERT.md §5) |
| `setting.tool_homes` (`TOOL_HOMES_MODE`, default `ro`) | 479, 1623-1645 | CORE | 393, 486, 1623-1747 | = | `bin/` and start-up files read-only under `rw` in both |
| `setting.cache`: `cache_default`, `process_id`, `remove_session_dir`, `clean_stale_session_caches`, `prepare_session_cache`, `remove_session_cache`, `launcher_exit` | 1514-1604 | CORE / PARITY-CHECK | 585, 946-1019 | ≈ | Same defaults (`session` under strict) and same deletion of read-only trees. Pi's owner holds the PID namespace and stale caches are reaped on every start (§1.3) |
| `env_key_forbidden` | 693 | CORE (+ AGENT names) | 593 | ≈ | Common part identical; `PI_*`/`JITI_*` vs `CLAUDE_*` |
| `dotenv_key_forbidden` = `dotenv_key_steers` + `dotenv_agent_key` | 718-785 | PARITY-CHECK | 622 | ≈ | **Fixed:** Pi refuses every name `@earendil-works/pi-ai` reads (whole provider prefixes, `GOOGLE_API_KEY`, `HF_TOKEN`, …). Pi also refuses a credential-shaped name the user's `env.pass` lists (A). Generic cloud credentials pass in both (DIVERT.md §5) |
| `check_env_config` | 786 | CORE | 658 | = | Pi calls it from `main`, before `preflight`; claude inside its preflight |
| `parse_args` | 865 | AGENT-SPECIFIC | 735 | ≠ | Each agent refuses its own flags (Pi: `--no-extensions`, `-ne`, `--agent-dir`, `--session-dir`, and `install\|remove\|uninstall\|update\|config`, L896). `--shell [BASH ARGS]` in both |
| `lock_check` | 913 | PARITY-CHECK | 782 | ≠ | Pi: only in system mode, and also before `--audit` (L2899-2908) |
| Manifest check | inline in `preflight` | CORE | 814 (`verify_manifest`) | ≈ | Claude also checks `managed.sha256` and the wiring |
| Self-test | inline (`selftest.mjs`) | AGENT-SPECIFIC | 843-863 (`hook_rc`/`self_test`) | ≠ | |
| `preflight` | 941 | CORE + AGENT | 869 | ≠ | Pi: `git`, `settings.json` (`ext-agent.mjs check`), missing packages, extra extensions. Claude: `~/.claude.json`, `CLAUDE_CONFIG_DIR`, autoupdate. Both resolve absolute `BWRAP_BIN` and `TIMEOUT_BIN` |
| `seed_state` | 1020 | AGENT-SPECIFIC | 899 | ≠ | |
| `mask_bind` | 1053 | CORE | 920 | = | **Fixed:** Pi checks `-O` on `STATE_DIR/empty` |
| `resolve_project` | 1069 | CORE + AGENT | 1022 | ≠ | Pi adds `.pi`, the `verify.*` exception, and accepts a project under a session home nested in a host dot directory (L1088) |
| `setup_ssh_agent`/`setup_gpg_agent` | 1122/1183 | PARITY-CHECK | 1063/1099 | = | **Fixed:** Pi runs the absolute `TIMEOUT_BIN` (`require_timeout`, L1118) |
| `find_known_hosts`/`add_known_hosts_binds`/`add_agent_binds`/`user_socket` | 1115-1220 | CORE | 1061-1158 | = | |
| `overlay_works` | 1399 | CORE | 1173 | ≈ | Test seam in both: Pi's `PI_GUARD_TEST_NO_OVERLAY` simulates a missing overlay (DIVERT.md §5) |
| `add_git_readonly`/`add_worktree_common`/`hidden_in_project` | 1412-1512 | CORE | 1182-1275 | = | **Fixed:** Pi applies `hide` to the root `.git` too |
| Agent dir (tmpfs + per-entry binds; system mode: guard and `AGENTS.md` from `/opt`) | 1886-1942 (inline) | AGENT-SPECIFIC | 1282 (`add_claude_dir`) | ≠ | Pi: `settings.json` always read-only; the guard is mounted inside the agent dir |
| `hide=` inside the agent dir | 1950-1972 (inline) | PARITY-CHECK | — | A | Pi re-applies `hide` on top of the agent binds and refuses hiding the agent dir, `settings.json`, `AGENTS.md` or the guard (DIVERT.md §5) |
| `add_passwd_bind` | 1243 | PARITY-CHECK | 1341 | ≈ | Pi tests the bind first (`bwrap --ro-bind / / --ro-bind passwd dest true`, L1272); claude does not |
| `ssh_include_files`/`add_ssh_config_binds` | 1304-1398 | CORE | 1397-1457 | = | |
| `bind_host_file` (an `/etc` link target the host replaced) | 1347, used at L1871 | PARITY-CHECK | — (`ro_bind`, L1526) | A | Pi binds a copy from `~/.cache/pi-guard/host-etc` when the target has 0 links (DIVERT.md §5) |
| `build_bwrap_args` (base flags, tmpfs, `/etc`→`/run/host`, TZ, order) | 1809 | CORE | 1459 | ≈ | Only the agent binds, `bind_host_file` and the agent-dir `hide` differ; `add_git_ignore` sits elsewhere (Pi L1979) |
| `dotenv_name` | 2007 | CORE | 1573-1587 | = | `.env*` and `name.env`, same template words |
| `find_dotenv_files` | 2028 | PARITY-CHECK | 1588-1599 | ≠ | Pi: depth 64, 2048 files, follows a link to a file of the project (never into `.git`), deduplicates, does not prune `dist`/`build`, warns at the cap. Claude: depth 4, 64 files, regular files only, prunes `dist`/`build`, stops silently |
| `add_file_masks` | 2058 | CORE | 1604 | = | **Fixed:** Pi skips a dotenv file under a `hide=` directory, as claude does |
| `add_home_mounts` | 1606 | PARITY-CHECK | 1623 | ≈ | **Fixed:** `CACHE_HIDDEN` (L422) holds `claude-guard`, as claude's holds `pi-guard`. Pi has `config.ro/rw` |
| `reapply_inside_project`/`mounted_mode`/`sandbox_visible` | 1760-1808 | CORE | 1752-1804 | ≈ | Pi has a `session` mode in `MOUNT_MODE` |
| Agent binary | 2946 (`$AGENT_REAL/bin/pi`) | AGENT-SPECIFIC | 1809 (`resolve_claude`) | ≠ | |
| `synth_gitconfig`/`git_signing`/`GIT_SAFE_KEYS` | 2078-2205 | CORE | 1837-1955 | = | |
| `read_caller_env`/`collect_env_pass` | 2211-2254 | CORE | 1973-2014 | ≈ | Pi also passes a toolchain variable that names a session cache |
| `launch_env` | 2255 | CORE + AGENT | 2018 | ≠ | Each agent's own guard variables |
| `exec_clean` (fd 7, `exec -c`) | 2322 | **PARITY-CHECK (security)** | 2085 | = | **Fixed:** `exec 7< <(printf '%s\0' …); exec -c "$@"`; no value on any argv |
| `git_watch_reason`/`git_watch_report` | 2336-2373 | CORE | 2098-2134 | = | Pi creates `GIT_MARK` only with git hardening |
| `claude_json_*` | — | AGENT-SPECIFIC | 2140-2175 | B | Pi keeps `mcp.json` read-only in the session |
| `summary` | 2374 | CORE + AGENT | 2177 | ≈ | Pi prints the tool-home and cache mode (`Tools:`, `Cache:`) |
| `doctor*`, `sandbox_which`, `mount_hint`, `project_has` | 2421-2823 | CORE (+ MCP AGENT) | 2220-2491 | ≈ | Pi: per-package diagnostics (`doctor_extensions`) |
| `e2e_key`/`e2e_run`/`e2e_check` | 2824-2889 | AGENT (mechanism CORE) | 2505-2561 | ≠ | |
| `main`: traps, reports, `--audit`, `--shell`, `--dry-run` | 2890 | PARITY-CHECK | 2564 | ≈ | **Fixed:** HUP/TERM trapped in every mode (claude: only with a session cache; DIVERT.md §5). Pi's `--dry-run` prints `bwrap --args 7 …` and the variable names (A); claude's prints the command without them |

### 1.2 Installer, policy and guard

| Component | Class | State vs claude | Note |
|---|---|---|---|
| Root step: `install-system.sh` (`check_tree`, `check_digests`, `install_tree` with `mv --exchange`) | CORE | ≠ | Pi's root step runs no repository code; claude's `install.sh install` renders its managed policy with Node under `sudo` |
| `site.json` (`agentHome`, aliases, `scratchDir`, `minPolicy`, `gitHardening`) | PARITY-CHECK | ≠ | Claude's `homes` file and `policy-mode` |
| `system.conf` (keys) | PARITY-CHECK | ≠ | Pi includes `security_policy`; no `--git-hardening-optional` |
| `detect_auto_conf` (toolchains, version managers, pipenv, PATH, rw→ro) | CORE | ≈ | Variable source `mcp.json`/`models.json` vs `~/.claude.json`; Pi adds `agent.rw` and `config.ro/rw` for packages |
| `install.sh --print-auto-conf` | CORE | A | Used by `autoinstall.sh --diff` |
| `install.sh --check` (`do_check`) | CORE | ≈ | **New in Pi.** Pi compares `ext-agent.mjs` and `settings.base.json` with the checkout; claude runs smoke calls of its hooks and re-renders the managed policy (DIVERT.md §5) |
| `autoinstall.sh` | CORE | ≠ | Pi: guided front end and `--diff`, `--check`; claude: 133 lines, install + user + `--check` |
| `tests/run-all.sh` | CORE | = | **New in Pi:** runs every suite, counts `SKIP ` lines, `--verbose`, `--no-skip` |
| `share/settings.base.json` + `ext-agent.mjs` + `AGENTS.md` | AGENT-SPECIFIC | — | Claude: `managed-settings.json`, renderer, `/etc/claude-code`, `CLAUDE.md` |
| Guard mechanism: extension (`tool_call`) + process-wide hook (`_beforeToolCall`) | AGENT-SPECIFIC | — | Claude: two Bash hooks run as root-owned processes ([GUARD.md](GUARD.md)) |
| Guard rules (shell reading, backstops, destructive tier, questions, read/write targets) | CORE | ≈ | Kept in step by `tests/corpus/parity.json`: claude's `guard-corpus.json` and `everyday-corpus.json` translated to Pi's tools and paths, 1234 cases run in every mode; Pi must be as strict on the hostile ones and no stricter on the allowed ones. The 34 cases marked `divergence` must still differ, each one listed in DIVERT.md §1-4 |
| `policies/` (vendored opencode-policy) | CORE | ≈ | Pi: `VERSION` 2 + `.upstream-version` + `scripts/refresh-policies.sh`; claude: `VERSION` 3 |
| Audit log (format, redaction, 5 MiB rotation, 2000 characters) | CORE | ≈ | Location `…/pi-guard/` vs `…/claude-guard/`; override by environment variable (Pi) vs file (claude); Pi's entries carry the user's `answer` |
| Threat ids | PARITY-CHECK | ≠ | Pi only: T-50…T-58; claude only: T-03, T-04, T-08, T-17 |
| `CHANGELOG.md` | — | A | Claude relies on commit messages |

### 1.3 Drift in each direction

**Claude → Pi: fixed in this release** (listed as missing in claude's
PARITY.md at `de275c6`; see CHANGELOG.md, 0.1.0-solo-guard):

1. `exec_clean` through fd 7 with no values on argv.
2. `claude-guard` in `CACHE_HIDDEN`; `protected_source` covers
   claude-guard's state and Claude's data.
3. The absolute `TIMEOUT_BIN` in the SSH/GPG agent probes.
4. A complete `dotenv_key_forbidden` for provider keys (`dotenv_agent_key`).
5. HUP/TERM traps, in every mode (`launcher_exit`). The question claude's
   page left open (whether bash runs the `EXIT` trap on an untrapped
   `SIGHUP`) no longer matters: HUP is trapped.
6. The container-home rules: `backstop/container-home` refuses the home, a
   credential store or a start-up file given to a container as a volume.
7. Also aligned: `mask_bind` checks ownership (`-O`); `hide=` covers the
   root `.git` and the dotenv files under a hidden directory; the overlay
   test seam; `install.sh --check`; `tests/run-all.sh`; `--dry-run` without
   values.

**Still only in claude** (B): `claude_json_*` reports (Pi has no writable
counterpart).

**Pi → Claude: still missing in claude** (from claude's PARITY.md, items
not marked done there):

1. `config.ro`/`config.rw`.
2. The passwd bind test.
3. `bind_host_file`.
4. `hide=` inside the agent dir, applied after the entry binds.
5. The whole-tree dotenv scan (depth 64, 2048 files, links into the
   project, a warning at the cap).
6. Session cache ownership with the PID namespace, and reaping on every
   start.
7. A project under a session home nested in a host dot directory.
8. `lock_check` before `--audit`.
9. The `answer` field in the log.
10. A minimal root step with `mv --exchange`.
11. Ids T-53…T-58.
12. `~/.local/{state,share}/pi-guard` in `protected_source`.
13. `autoinstall.sh --diff`, `install.sh --print-auto-conf` and
    `setting_defaults`.
14. A credential named by `env.pass` refused from the project's `.env`.
15. The guard's false-positive fixes, measured through `parity.json`.

What claude-dockerized should check is its own business; this list only
records what Pi has that claude's page did not mark as ported.

## 2. Behavior differences: Toolbx vs bare host

| Aspect | In Toolbx (custom `$HOME`) | On the host (`$HOME` = passwd) | Code |
|---|---|---|---|
| `HOST_HOME_REAL` | real home ≠ `HOME_REAL`: **two** tmpfs | equal to `HOME_REAL`: one tmpfs | `:147`, `:1828-1830` |
| `add_passwd_bind` | passwd copy with home = `$HOME`, after a test bind | does nothing | `:1243` |
| Real-home dot dirs in `protected_source` | refused as a block | not applicable (the explicit list protects) | `:307` |
| `/etc/*` → `/run/host/*` | bound again, TZ by name; a target the host replaced is bound from a copy | usually no links to `/run/host` | `:1864-1873`, `bind_host_file` `:1347` |
| `RUN_KEEP` | markers mounted | they do not exist | `:1874` |
| ssh `known_hosts` | the toolbox's (thanks to the passwd copy); outside the sandbox ssh uses the real home's | the home's | `:1147` |
| gpg-agent socket | shared with the host (THREAT-MODEL §5) | its own | — |
| `site.json` homes | toolbox home + `/home`↔`/var/home` aliases | one home (+ alias with ostree) | `install.sh` `site_json` (`:342`) |
| `install.sh --check` / "root-owned" | root = the host user (rootless) | real root | `lock_check` (`:913`) |
| Network | the host's (Toolbx `--network host`) | the host's | `:1820` |
| `/tmp` | shared with the host, hidden in the sandbox | the host's, hidden in the sandbox | `:187` |
| A toolbox home inside a host dot directory (`~/.local/share/toolbox-homes/dev`) | a project under it is accepted (judged by the session home's list) | not applicable | `resolve_project` `:1088` |
