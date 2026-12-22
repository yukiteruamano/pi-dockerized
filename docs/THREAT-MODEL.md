# Threat model — pi-guarded

## 1. Scope and assumptions

pi-guarded protects a [Pi](https://github.com/earendil-works/pi) installed
natively in a toolbox or distrobox. It consists of:

- the guard, `extensions/pi-security-guard/`: a Pi extension that judges
  every tool call of every session of the Pi process (the session's own
  `tool_call` handler and a process-wide hook for sessions started without
  extensions, such as isolated subagents), asks the user where the policy
  says so and writes the audit log;
- the launcher, `bin/pi-guarded`: checks the guard (ownership, manifest,
  self-test, end-to-end check) and Pi's settings, then starts Pi inside a
  bubblewrap sandbox built from `~/.config/pi-guard/`;
- the session rules, `share/AGENTS.md`;
- the installer, `install.sh` (and `install-system.sh`, its only root step).

The session runs as the user inside the toolbox. A toolbox is not a security
boundary: it shares the host's user, home, network and `/run/host`.
Assumptions: root is not available to the session without a password, a
system install stays root-owned, and the user reviews what a session leaves
in the project.

Out of scope: a compromised Pi, model provider or Pi package (packages are
code the user installed; they run inside Pi), a malicious local user, kernel
or container-runtime escapes.

## 2. Assets

- Credentials: SSH and GnuPG private keys, cloud, registry and Git tokens,
  Pi's `auth.json` and `mcp-auth.json`, the keys of the web tools, the
  desktop keyring, `pass`, browser profiles, shell history, the process
  environment, the project's dotenv files.
- Code that runs later outside the guard: Git hooks and config, shell
  start-up files, autostart entries, systemd user units, cron and `at`,
  `~/.local/bin`, `~/bin`, the toolchains' program directories, Pi's
  settings, extensions, packages, agents, skills and workflows.
- The user's work: the project, its Git history, the home.
- The guard itself: its code, policy data, manifest, configuration and
  audit log.

## 3. Adversaries

- **Prompt injection**: instructions planted in a repository, an issue, a web
  page or a tool result that the model follows.
- **A mistaken model**: a destructive or over-broad command issued in good
  faith.

Both act only through Pi's tools (the shell, the file tools, MCP and
extension tools, subagents).

## 4. Threat matrix

Status vocabulary: `mitigated`, `detected`, `accepted`, `opt-in`, `partial`.
The Evidence column names the guard rules (see `GUARD-RULES.md`) and the
tests that prove the row: `sandbox:` is `tests/pi-guarded.test.sh`,
`wiring:` is `tests/guard-extension.test.mjs`, `policy:` is
`tests/security-guard.test.mjs`, `settings:` is `tests/ext-agent.test.mjs`.
`tests/threat-matrix.test.mjs` checks that every rule named here exists and
is exercised by a corpus entry or a test, and that every quoted test is
there. Ids shared with the sibling project
([claude-guard](https://github.com/yukiteruamano/claude-dockerized)) keep its
numbers; `T-5x` are Pi's own.

| Id | Threat | Status | Evidence |
|----|--------|--------|----------|
| T-01 | Code that runs on the host through the project's Git metadata (`hooks/`, `config`: `core.fsmonitor`, `core.hooksPath`, `core.pager`, helpers, `!` aliases, `.gitmodules`) | mitigated: `.git` and `.gitmodules` and the top repository's common git dir are bound read-only (nested ones too); a `.git` symlink or gitfile whose target is missing, protected or outside the project and that common git dir stops the launch; the guard refuses writes, links, downloads and unsafe `git config`/`git -c`/`--config-env` keys in every mode; new metadata is reported when the session ends | `backstop/git-metadata`, `backstop/git-config`, `backstop/git-glob`, `backstop/protected-write`, `backstop/hard-link`; sandbox: "touch nested/.git/config"; policy: "cfg (hard link)" |
| T-05 | Persistence into later Pi sessions: settings, extensions, packages, MCP servers, agents, skills, workflows, Pi itself | mitigated: the agent directory is a tmpfs with read-only binds (`settings.json`, `extensions/`, `npm/`, `AGENTS.md`, `mcp.json`), package and login commands are refused, writes to the project's `.pi/`, `.agents/` and `.rpiv/workflows/` are asked about (refused in strict), by the file tools, the shell or an unmodelled tool given such a path; a nested `pi` given the guard's own variables is refused | `backstop/pi-self`, `backstop/agent-dir`, `ask/project-pi`; sandbox: "agent.rw cannot open settings.json"; settings: "a loosened trust is a violation" |
| T-09 | Tools whose input is not a command line: local paths handed to MCP and extension tools, tools the policy does not model, a tool Pi adds later | mitigated for local paths (every path-shaped value is judged; outside the project it is asked about) · partial for the rest: what a server does with a query is not judged; strict asks about every unmodelled tool | `ask/tool-path-outside`, `ask/tool-git-metadata`, `backstop/tool-persistence`, `backstop/tool-name`, `backstop/too-many-paths`, `backstop/unknown-tool-scope`, `destructive/tool`; policy: "tools corpus covers" |
| T-10 | Credential stores read through the shell or the read tools: `.env*`, keys, `.pypirc`, `~/.gcp`, `~/.m2/settings.xml`, `~/.gradle`, `~/.nuget`, `auth.json`, `~/.ssh`, cloud and registry configs, keyrings, browser profiles, history, the web tools' keys; exporting keys; driving the agents | mitigated: refused by name in every spelling the guard decodes (quotes, escapes, globs, brace lists and sequences, assignments, unset names and defaults, links, names written after a `cd`); a glob that can reach the agent dir is refused, and not mounted in the sandbox at all | `backstop/secret-path`, `backstop/read`, `backstop/secret-glob`, `backstop/secret-deny-path`, `backstop/npmrc`, `backstop/key-material`, `backstop/secret-store`, `backstop/credential-print`, `backstop/agent-control`; sandbox: "test -e \"$HOME/.ssh\""; tests `tests/guard-config.test.mjs` |
| T-11 | The guard fails open: a policy exception, corrupt pattern data, an input too long to judge in time, a question nobody can answer | mitigated: every failure refuses the call (`guard/error`), inputs over the cap are refused, the launcher runs the self-test before every session, a question without a dialog is a refusal | `guard/error`, `backstop/too-long`, `backstop/analysis-limit`, `backstop/payload-too-long`; wiring: "strict without a dialog refuses what it would ask"; policy: "long input stays fast" |
| T-15 | Guard tampering: the installed guard, its policy data, manifest or configuration edited or replaced | mitigated (system install): root-owned `/opt/pi-guard`, ownership of every file and parent checked, SHA-256 manifest, floors in `system.conf`; read-only in the sandbox; shell writes into an installed guard (this one or claude-guard of the same toolbox), running its audit/settings helpers, and stopping its processes by name are refused · partial (user install): the files are the user's | `backstop/guard-install`, `backstop/guard-process`; sandbox: "a modified guard is refused", "an extra system file is refused", "install-system refuses a symlink" |
| T-19 | Secrets read through the process environment | accepted: the guard refuses bare dumps and `/proc/*/environ`, the environment is rebuilt from nothing with only the named variables; an interpreter can always read its own environment | `backstop/env-dump`, `backstop/proc-environ` |
| T-20 | Container escapes when the session reaches a container engine | accepted: the guard refuses host-root volumes, the home and its credential stores as volumes, `--privileged`, the engine's socket, host namespaces, dangerous capabilities and the remote/host socket; it cannot make an engine safe. The sandbox hides `/run` and the toolbox's storage | `backstop/container-escape`, `backstop/container-home`, `backstop/toolbox-storage` |
| T-25 | Cloud metadata and link-local exfiltration | mitigated (dotted, decimal, hex, octal and mixed-radix forms in one to four parts, IPv6; shell, `web_fetch` and unmodelled tools) | `backstop/metadata` |
| T-26 | The false positives of the same rules: a secret's or a command's name as a mere word (a search pattern, a commit message — also given as a here-document —, a PR body, a single file named by an archiver or a copy, a redirect to `/dev/null`, text echoed or written into a document, a question for the user, a todo, a memory entry) | mitigated: programs are judged where a program runs, text is masked where it is only carried, and the tools of the installed packages are modelled as data | policy: "blankDataWords", "blankGitMessages", "tools corpus covers"; `tests/corpus/benign.json` |
| T-38 | Host and toolbox reach: leaving the toolbox (`flatpak-spawn --host`, the session bus, the host's sockets and journal), privilege tools, persistence into the next login (start-up files, autostart, systemd user units, cron, `authorized_keys`, PATH directories) | mitigated: refused in every mode, and `/run`, the host home and the bus are not in the sandbox; `no_new_privs`, no capabilities | `backstop/host-escape`, `backstop/session-bus`, `backstop/host-logs`, `backstop/privilege`, `backstop/persistence`, `backstop/scheduled-jobs`; sandbox: "test -e /run/host/etc/passwd" |
| T-40 | Reach beyond what text patterns see: an interpreter reading a secret through a computed path, a script written now and run later, code inside a Pi package | mitigated by the sandbox, not by the guard: tmpfs homes, a rebuilt environment, dotenv files masked, nothing mounted that was not named; read-only program directories | sandbox: "test -e \"$HOME/.config/pi-guard/config\"", "touch \"$HOME/.gopath/bin/new\"" |
| T-41 | Destructive actions: deleting the project, the home or what lies outside, discarding Git work or history, wiping, pruning containers; destroying the system | mitigated: asked about per call (refused in strict and where nobody can be asked); `git clean -f`, `git reset --hard` and forced pushes refused with Git hardening; system destruction refused · partial: recognized from the command text (the known gaps are listed in `tests/corpus/hostile.json`) | `destructive/rm`, `destructive/find-delete`, `destructive/git`, `destructive/rsync-delete`, `destructive/dynamic-delete`, `destructive/shred`, `destructive/mv`, `destructive/chmod`, `destructive/code-delete`, `destructive/container-prune`, `destructive/dotenv-overwrite`, `backstop/git-destructive`, `backstop/system-destroy`, `backstop/disk-destroy`, `backstop/fork-bomb` |
| T-42 | An untrusted repository (the strict policy): local data sent out, code from the network run unseen, commits published or rewritten, work the user has not seen | mitigated: strict asks about every shell command, every write and every unmodelled or network tool, refuses uploads, downloads and decoded or decompressed payloads piped or substituted into a shell or an interpreter that reads them as code (both asked about in the other modes; claude-guard refuses decode-and-run everywhere, DIVERT.md), asks about a push or a rebase, refuses dynamic/unverifiable execution (`strict/dynamic-exec`) and dynamic recursive deletes (`destructive/dynamic-delete`) · accepted: a user who confirms without reading gets balanced | `strict/ask`, `strict/upload`, `strict/dynamic-exec`, `destructive/dynamic-delete`, `ask/pipe-to-shell`, `ask/decode-exec`, `ask/git-push`, `ask/git-rebase`; wiring: "strict asks about commands and writes, not about reads", "the shell is never approved for a session" |
| T-50 | A session the guard is not loaded in: an isolated subagent or any session created without extensions runs tools unjudged | mitigated: a process-wide hook judges every session of the Pi process; where it cannot be installed, starting a subagent is refused; a subagent's questions reach the user, labelled | `guard/subagents-unguarded`; wiring: "a session without extensions is judged", "a subagent with nobody to ask is refused", "without the process hook, starting a subagent is refused" |
| T-51 | The guard is loaded but Pi no longer asks it (a Pi update, another extension, a changed hook) | detected: the end-to-end check starts the installed Pi through its SDK in the session's sandbox and sends canaries through the pre-tool hook; it runs with `--check` and whenever Pi, the guard, the settings or the packages changed | sandbox: "--check fails with a $bad Pi", "--check fails when it cannot run" |
| T-52 | The settings of the installed Pi packages as a key store or a place for code: the web tools' API keys, workflow configuration that is TypeScript, a model or prompt setting changed by the session | mitigated: `~/.config` is hidden; a package directory is shown by name, read-only unless listed as `config.rw`; code and key directories are never writable; shell writes there are refused and the key file cannot be read by the model | `backstop/extension-settings`, `backstop/secret-path`; sandbox: "config.ro=rpiv-workflow is accepted" |
| T-53 | The project's dotenv files: read by a program the session starts, or overwritten | mitigated: every one in the tree reads as empty in the session (`setting.dotenv=mask`: `.env*` and `*.env` names at any depth, and the project file a link of that name points at), their values reach programs only through the environment the user chose; overwriting one is asked about; one made during the session is not masked, the guard refuses to read it by name | `destructive/dotenv-overwrite`; sandbox: "an unknown dotenv mode is refused" |
| T-59 | A GNU sed program that executes a command or reads a file (`e`, `s///e`, `r FILE`), hidden in a quoted script | mitigated: refused in every mode (`backstop/sed-exec`), its file reads judged as secret reads | `backstop/sed-exec`, `backstop/secret-path`; tests `tests/corpus/hostile.json` |
| T-54 | The wrong home: a toolbox with its own `$HOME` (or the default one) mistaken for the host's, so the session writes into the host home or a protected place is mounted | mitigated: the session's home is `$HOME`, the passwd home is hidden when it differs, the session's passwd entry names the sandbox home, protected places are judged against both | sandbox: "of the home stays protected when HOME is the passwd home" |
| T-55 | No record of what was stopped, or a record the session rewrites | mitigated for the model (every refusal and every answered question is a line in `~/.local/state/pi-guard/audit.jsonl`, the strict blanket grant included; an answer is `unknown` when the dialog closed without a choice; tool calls naming it are refused) · accepted: a process the session starts can write there | wiring: "audit entry has tool/rule/ts", "the start says whether every session is covered"; sandbox: "--audit refuses an unknown option" |
| T-57 | Pi settings that run commands or load code (`shellPath`, `shellCommandPrefix`, a local package path), or that loosen project trust | mitigated: checked before every launch, repaired only by the installer | settings: "a changed tool list is a violation"; sandbox: "a missing settings.json refuses the launch" |
| T-58 | Writes outside the project through the file tools: absolute paths, `~`, links that leave the project | mitigated: only the project and the scratch directory, after resolving every link | `backstop/write-confinement` |

## 5. Residual risk (accepted)

The machine-readable registry of these risks and the known gaps of
`tests/corpus/hostile.json` is [residual-risk.json](residual-risk.json),
with a readable view in [RESIDUAL-RISK.md](RESIDUAL-RISK.md);
`tests/residual-risk.test.mjs` keeps the links and bounds current.

- **The guard is a heuristic.** It reads command text; a value assembled at
  run time or an interpreter can always produce a command it does not
  recognize. A plain `pi` loads the guard but reaches everything the user
  can. Start sessions with `pi-guarded`: the sandbox is what holds where the
  guard cannot see (T-40).
- **Write now, run later.** A script written by a file tool, a
  here-document or `echo` and run by a later command is judged when it is
  written only as a path, and when it runs only as `bash script.sh`: its
  content is not read again. Masking text (T-26) relies on the same
  boundary. In the sandbox the damage is bounded; in strict every command
  is asked about.
- **Pi packages are trusted code.** They run inside Pi with the session's
  environment. What they execute themselves is not a tool call: the shell
  embedded in a skill (`rpiv-args`), a workflow's gates, a bash-mode line
  typed by the user. Only the sandbox bounds those.
- **Strict asks, it does not understand.** Outside the refusals it
  recognizes, strict puts every command in front of the user (T-42).
- **Shared network.** With `setting.network=host` the session shares the
  host's network namespace: localhost services and abstract sockets stay
  reachable. `setting.network=none` closes it, without model access.
- **Shared caches and toolchain homes.** With `setting.cache=persist` (the
  default under `balanced` and `off`) `~/.cache` and `~/.npm` are the
  toolbox's and writable so downloads and builds persist: a session can
  leave an artifact a later build of the user's picks up. Under `strict`
  (or `setting.cache=session`) each session gets empty ones on disk,
  deleted when it ends (by the next start when the launcher was killed). The `mount.tool` directories are read-only
  by default in every policy mode: what is installed runs, a dependency
  that is not downloaded yet is fetched outside the session. With
  `setting.tool_homes=rw` (or a `mount.rw=` of one directory in them) the
  same risk extends to them, and a toolchain or package a session installs
  there (a rustup toolchain, a `uv tool`) is what runs outside afterwards.
  Read-only whatever the setting: the home's `bin/`, its directories on
  `PATH`, what a shell sources from it (`env`, `nvm.sh`) and the tool's own
  configuration (`config.toml`). Open only the toolchain homes, or the one
  cache directory, a session needs to write.
- **A credential a client prints on request.** `backstop/credential-print`
  refuses the commands that print a stored token (`gh auth token`, `gcloud
  auth print-access-token`); a program the session writes can still ask the
  same client, or read a variable it was passed (T-19, T-40). Pass a session
  the narrowest token that does the work.
- **The project's `.env` as environment** (`setting.dotenv=env`, opt-in):
  the repository's file sets variables of the session. Names that steer the
  sandbox, the runtime or where the agent and its tools connect (provider
  endpoints, proxies, certificate stores, Git and toolchain homes) are left
  out and listed; any other name is the repository's to set, and what you
  pass yourself (`env.pass`, the env file) wins over it.
- **Dotenv files the mask does not reach.** Masking covers every dotenv
  file found when the session starts (`.env*` and `*.env` names, the whole
  tree, the project file a link of that name points at; dependency
  directories such as `node_modules` left out): one created during the
  session, inside a dependency directory or reached through a link that
  leaves the project is refused by the guard's own rule but readable by a
  program the session starts.
- **Writable settings of some packages.** The `config.rw` directories
  (plain preferences: a model name, a locale) are changed by the package's
  own command inside the session; a session can therefore change them
  through that command. `config.ro=NAME` in the user's config takes one back.
- **The audit log is the user's file** (T-55): a review aid, not
  tamper-proof evidence.
- **A forwarded agent signs and authenticates for the session** (opt-in).
- **The toolbox's storage is the user's on the host**: from outside both the
  sandbox and the toolbox, `/opt/pi-guard` can be rewritten.
- **The terminal is shared.** The session writes to the user's terminal:
  escape sequences can set the clipboard (OSC 52), show links (OSC 8) or
  drive a terminal that accepts remote control. Pushing input back with
  TIOCSTI is off in Fedora's kernel (`dev.tty.legacy_tiocsti=0`). Turn off
  clipboard writes and remote control in the terminal where Pi runs.
- **The launcher's own commands run in the calling environment.** Outside
  the sandbox `pi-guarded` and the installers run `git`, `node`, `find`,
  `sha256sum`, … with the caller's environment: only `PATH` is cleaned and
  `NODE_OPTIONS`/`NODE_PATH` dropped for `node` (the root step's git ignores
  its configuration). What the user's shell exports, a project's approved
  `.envrc` included, reaches them; the session itself gets only the
  launcher's list. Do not approve a repository's `.envrc` you have not read.
- **Git metadata deeper than the binds and the report.** Nested repositories
  are bound read-only down to four levels (`GIT_SCAN_DEPTH`) and the
  post-session report looks four levels further; a repository created deeper
  still is neither bound nor reported. The guard refuses writing under any
  `.git` component either way.

## 6. Verification

```bash
node tests/security-guard.test.mjs    # policy, corpora (benign, hostile, tools)
node tests/guard-extension.test.mjs   # wiring: dialogs, subagents, audit
node tests/ext-agent.test.mjs         # Pi settings
node tests/threat-matrix.test.mjs     # this matrix and GUARD-RULES.md against the guard and the tests
bash tests/pi-guarded.test.sh         # installer, sandbox, end-to-end check, audit reader
pi-guarded --check                    # the installed chain, in the real sandbox
pi-guarded --audit --since 7d         # what the guard stopped or asked about
```
