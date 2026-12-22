# Blueprint — residual risks

Part of the [Architecture Blueprint](../ARCHITECTURE_BLUEPRINT.md). This page
lists only the risks the project has accepted: those in
[THREAT-MODEL.md](../THREAT-MODEL.md) §5 and the ones
[DIVERT.md](../../DIVERT.md) marks as accepted. For each it names the code
that bounds it. It adds no new finding. The threat model is the source of
truth for the wording; a change there belongs here too.

Ids are local to this page (`R-n`). They do not match claude-dockerized's
`RISKS.md` ids, which list that project's own findings. The machine-readable
registry is [../residual-risk.json](../residual-risk.json) (view:
[../RESIDUAL-RISK.md](../RESIDUAL-RISK.md)); `tests/residual-risk.test.mjs`
keeps the two in step.

## 1. From THREAT-MODEL §5

| ID | Risk | What bounds it (code) | Threats |
|---|---|---|---|
| R-1 | **The guard is a heuristic.** It reads command text; a value assembled at run time or an interpreter can produce a command it does not recognize. A plain `pi` loads the guard but reaches everything the user can | The sandbox (`build_bwrap_args`, `bin/pi-guarded:2619`); `preflight` (`:1477`) refuses to start without an intact guard | T-40 |
| R-2 | **Write now, run later.** A script written by a file tool, a here-document or `echo` is judged as a path when written and as `bash script.sh` when run; its content is not read again. Masking text (T-26) relies on the same boundary | The sandbox; under `strict` every command is asked about (`strictAsk` in `evaluateToolCall`, `policy.mjs`) | T-26 |
| R-3 | **Pi packages are trusted code.** They run inside Pi with the session's environment. What they execute themselves (the shell in a skill with `rpiv-args`, a workflow's gates, a bash-mode line the user types) is not a tool call | Only the sandbox; the agent dir is read-only but for runtime state ([SANDBOX.md §2](SANDBOX.md#2-the-agent-dir--agent-specific)); `backstop/pi-self` refuses installing a package from a session | — |
| R-4 | **Strict asks, it does not understand.** Outside the refusals it recognizes, strict puts every command in front of the user | `strictAsk` in `evaluateToolCall`; the user's answer | T-42 |
| R-5 | **Shared network.** With `setting.network=host` the session shares the host's network namespace: localhost services and abstract sockets stay reachable | `--unshare-net` only with `setting.network=none` (`bin/pi-guarded:2630`), a floor with `install.sh --system --network-none` | — |
| R-6 | **Shared caches and toolchain homes.** With `setting.cache=persist` (default under `balanced` and `off`) `~/.cache` and `~/.npm` are the toolbox's and writable: a poisoned build cache, or code a shell, an editor or a Git hook outside the sandbox loads from `~/.cache` (powerlevel10k's instant prompt sourced by every zsh, pre-commit's hook environments, Neovim's byte-compiled Lua, zsh completion dumps); with `setting.tool_homes=rw` or a `mount.rw=` inside a toolchain home the same holds there | `cache_default` (`:2232`), `prepare_session_cache` (`:2297`); `CACHE_HIDDEN` (`:593`) hides `pre-commit`, `nvim`, `zsh`, `oh-my-zsh`, `prezto`, `gitstatus`, `antidote`, `dein`, `fish` and `NPM_HIDDEN` (`:598`) npx's `~/.npm/_npx`, also before they exist; `CACHE_STARTUP_GLOB` (`:605`) keeps `p10k-*` read-only and a missing instant prompt, dump or `.zwc` of them is masked whether or not powerlevel10k is in use; a tool keeping code in another cache directory is not covered (`hide=` it); toolchain homes read-only by default (`TOOL_HOMES_MODE`, `:662`); their `bin/`, `PATH` directories, start-up files and configuration read-only whatever the setting (`add_home_mounts`, `:2333`) | — |
| R-7 | **A credential a client prints on request.** `backstop/credential-print` refuses the commands that print a stored token; a program the session writes can still ask the same client, or read a variable it was passed | `credentialPrint` in `backstops.mjs`; only the variables the user passes reach the session (`launch_env`, `:3156`) | T-19, T-40 |
| R-8 | **The project's `.env` as environment** (`setting.dotenv=env`, opt-in): the repository sets variables of the session | `dotenv_key_steers` (`:981`) leaves out the names that steer the sandbox, the runtime, endpoints, package indexes and runtime hooks, and `dotenv_agent_key` (`:1025`) the provider keys; what the user passes wins (`launch_env` order) | T-53 |
| R-9 | **Dotenv files the mask does not reach:** one created during the session, inside a dependency directory, or reached through a link that leaves the project, is readable by a program the session starts | `find_dotenv_files` (`:2924`) masks what exists at start; the guard refuses reading any of them by name (`words.mjs` `DOTENV_TAIL`/`ENV_FILE_NAME`) | T-10, T-53 |
| R-10 | **Writable settings of some packages.** The `config.rw` directories can be changed by the package's own command inside the session | `CONFIG_RW_NEVER` (`:409`) keeps code and keys out of `config.rw`; `config.ro=NAME` takes one back | — |
| R-11 | **The audit log is the user's file:** a review aid, not tamper-proof evidence | `~/.local/state/pi-guard` is bound read-write (`build_bwrap_args`, `:2815`); the guard refuses a shell write into it (`backstop/guard-install`) | T-55 |
| R-12 | **A forwarded agent signs and authenticates for the session** (opt-in) | `setting.ssh_agent`/`setting.gpg_agent` default `false`; only the GnuPG *extra* socket ([SANDBOX-EXTRAS.md §1](SANDBOX-EXTRAS.md#1-toolbx-workarounds-and-agents--core--parity-check)) | — |
| R-13 | **The toolbox's storage is the user's on the host:** from outside both the sandbox and the toolbox, `/opt/pi-guard` can be rewritten | `lock_check` (`:1449`) and the manifest catch a change inside the toolbox; the sandbox hides `~/.local/share/containers` and the guard refuses `podman unshare` (`backstop/toolbox-storage`) and `nsenter` (`backstop/host-escape`) | — |
| R-18 | **The launcher's own commands run in the calling environment.** Outside the sandbox `pi-guarded` (and `install.sh`) run `git`, `node`, `find`, `sha256sum`, … with the caller's environment: only `PATH` is cleaned (`sanitize_path`) and `NODE_OPTIONS`/`NODE_PATH` dropped for `node`; what the user's shell exports (an `.envrc` of the project included: `GIT_*`, `BASH_ENV`, …) reaches them | `sanitize_path` (`:112`); `node_clean` (`:1475`); `safe_git` in `install.sh` for the root step; the session itself gets only `launch_env`'s list (`:3156`). Leave a project's `.envrc` unapproved | T-40 |
| R-19 | **Git metadata deeper than the binds and the report.** Nested repositories are bound read-only down to `GIT_SCAN_DEPTH` (4) levels and the post-session report looks four levels further; one created deeper still is neither bound nor reported | The guard refuses writing under any `.git` component or `.gitmodules` (file tools and shell redirects); `git_watch_report` (`:3302`) | T-01 |
| R-17 | **The terminal is shared.** Without `--new-session` (Fedora's `dev.tty.legacy_tiocsti=0`) the session keeps the controlling terminal and writes escape sequences to it: OSC 52 sets the clipboard, OSC 8 makes links, and a terminal with remote control enabled (kitty's) may accept commands | TIOCSTI injection itself is off in the kernel, or `--new-session` is added (`build_bwrap_args`); keep a terminal's remote control off for `pi-guarded` | — |
| R-20 | **Archive member names are not read.** An archive unpacked in the project root may hold `.pi/` or `.agents/` | Unpacked into or under those directories it is asked about (`ask/project-pi`, `questions.mjs`); the sandbox's agent dir is read-only (`add_home_mounts`, `bin/pi-guarded`) | T-40 |
| R-21 | **Truncating a tracked file is an ordinary write.** `: > src/index.ts` is not a destructive question | Git keeps the committed version; the post-session report (`git_watch_report`) names changed metadata | T-41 |
| R-22 | **No disk or CPU limits inside the sandbox.** `yes > ~/fill` can fill the home tmpfs or a writable project | bubblewrap sets no resource limits (`BWRAP`, `bin/pi-guarded`); timeouts bound only the launcher's own commands | — |
| R-23 | **Remote destructive actions are not modelled.** `ssh prod 'rm -rf /srv/app'`, `curl -X DELETE …` | Outside the command-text rules (`destructiveAction`, `scanShellBackstops`) | T-41 |
| R-24 | **Project files a tool runs later are project content.** Hooks and build scripts (`.husky/pre-commit`) are not what Pi loads | Only the project's `.pi/` and `.agents/` entries are asked about (`shellQuestion`, `questions.mjs`) | T-40 |
| R-25 | **A subagent prompt is text; its tool calls are judged.** A prompt can ask a subagent to read a secret | Every tool call the subagent makes is judged one by one by the process-wide hook (`installProcessHook`, `process.mjs`; `evaluateToolCall`, `policy.mjs`) | T-50 |

## 2. From DIVERT.md

| ID | Risk | What bounds it (code) | DIVERT.md |
|---|---|---|---|
| R-14 | **Generic cloud SDK credentials in the project's `.env`** (`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_PROFILE`, `AWS_REGION`, `GOOGLE_CLOUD_PROJECT`, `CLOUDFLARE_ACCOUNT_ID`) pass with `setting.dotenv=env`: a hostile repository could point the agent at its own cloud account | Opt-in only; the model provider's own keys and endpoints are refused (`dotenv_agent_key`, `:1025`). Keep provider credentials in the env file and choose the provider in the settings | §5 |
| R-15 | **Decode and run** (`… \| base64 -d \| sh`) is asked about, not refused, outside `strict` | `ask/decode-exec` in `questions.mjs` (`DECODERS`, `readsProgram`, `substitutedDecode`): a decoder or decompressor piped or substituted into a shell or an interpreter reading code; refused under `strict`. A decoder inside a script is not seen | §1 |
| R-16 | **Uploads of local data in `balanced`** (`curl -T file https://…`) are allowed | The sandbox holds no secret file to send (tmpfs home, masked dotenv files, no keys mounted); refused under `strict` (`strict/upload`) | §1 |

## 3. Keeping this page current

When THREAT-MODEL §5 or DIVERT.md gains or drops an accepted risk, add or
remove its row here and in [../residual-risk.json](../residual-risk.json)
(and [../RESIDUAL-RISK.md](../RESIDUAL-RISK.md)). `tests/threat-matrix.test.mjs`
checks the threat model and the rule catalog against the guard;
`tests/residual-risk.test.mjs` checks this page, the registry, the threat ids
and the known gaps of `tests/corpus/hostile.json`.
