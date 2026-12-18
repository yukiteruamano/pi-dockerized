# Blueprint — the guard, tests and CI

Part of the [Architecture Blueprint](../ARCHITECTURE_BLUEPRINT.md). The rule
catalog is [docs/GUARD-RULES.md](../GUARD-RULES.md) and the user-facing
summary is [docs/POLICY.md](../POLICY.md); read both before changing a rule.
Paths are relative to `extensions/pi-security-guard/` unless stated.

claude-dockerized's counterpart is `HOOKS.md`: two Bash hooks that Claude
Code runs as separate root-owned processes. Pi has no hook processes; its
guard is an extension that runs inside the agent's process. The mechanism
is `[AGENT-SPECIFIC]`; the rules are `[CORE]` and kept in step through
`tests/corpus/parity.json` and [DIVERT.md](../../DIVERT.md).

## 1. Loading — `index.ts` — `[AGENT-SPECIFIC]`

- **What:** the extension Pi discovers in `~/.pi/agent/extensions/pi-security-guard`
  (a link to `/opt/pi-guard/guard` in a system install; in the sandbox the
  root-owned copy is bound there).
- **How:**
  - Settings from the environment (`:107-115`): `PI_DOCKERIZED_POLICY`
    (default `balanced`; `effectivePolicy` of `site.mjs` raises it to the
    `minPolicy` floor; `none` is `off`, an unknown word is `balanced`),
    `PI_DOCKERIZED_GIT_HARDENING` (`effectiveGitHardening`: a floor of
    `site.json` wins), `PI_DOCKERIZED_ALLOW_FILE`, `PI_DOCKERIZED_ALLOWED_TOOLS`
    and the audit file.
  - Rule sets loaded once per module (`:179-190`): the vendored unsafe and
    prompt-injection patterns, filtered by mode (`selectRules`; `balanced`
    drops the ids of `balanced-excluded.json`), the strict review rules
    (`reviewRules`), the vendored allow patterns plus `allow.json`.
  - The default export (`:266`) installs the process-wide hook (§2),
    records a `start` event in the audit log once per process, keeps the UI
    on `session_start`, answers `project_trust` with `{ trusted: "no" }`
    under `strict` (`:301`: an untrusted repository does not load its own
    extensions, MCP servers, skills or settings), and registers
    `tool_call` (`:304`).
- **`judge` (`:202`):** never throws.
  - Refuses a subagent tool (`SPAWN_TOOLS`) when the process-wide hook is
    missing (`guard/subagents-unguarded`).
  - Calls `evaluateToolCall` with `modeOptions(POLICY_MODE)`.
  - A refusal is audited and returned as `{ block: true, reason }`, the
    reason tagged `[pi-guard-<GUARD_VERSION>:<rule>]` (`tagged`, `:198`).
  - A question goes to `askUser` (§2); the blanket strict question can be
    answered for the rest of the session per tool (`sessionKey`, never for
    the shell). Declined, or no dialog: refused with a reason that tells
    the model not to retry.
  - Any exception: refused as `guard/error` (fail closed).

## 2. Every session of the process — `process.mjs` — `[AGENT-SPECIFIC]`

- **What:** Pi runs extensions per session, and a session can be created
  without them (`pi-subagents`' isolated agents use `noExtensions`). Such a
  session has no `tool_call` handler of the guard.
- **How:** `installProcessHook` (`:142`) wraps
  `AgentSession.prototype._beforeToolCall` of the SDK Pi hands its
  extensions. The wrapper runs the original first (the `tool_call`
  handlers, which may still change the input), then judges the final input
  with the first guard's `judge`. `coveredByHook` (`:55`) lets the guard's
  own handler skip a call the wrapper will judge, so a call is judged once.
  Errors in the wrapper refuse the call.
- **State:** on `globalThis` under `Symbol.for("pi-security-guard.process")`
  (`processState`, `:35`), because Pi loads an extension module once per
  session with its own scope. It holds the judge, the covered inputs, the
  session approvals and one dialog queue: `askUser` (`:94`) puts a
  subagent's question to the user through the session that has a UI, one
  dialog at a time, labelled (`isSubSession`, `:83`).
- **Limit:** `_beforeToolCall` is not a documented API. When it is missing,
  the handler still judges sessions that load the guard, the tools that
  start a subagent are refused, and the launcher's end-to-end check (a
  canary in a session without extensions) stops the launch. Extensions run
  in the same process with the user's permissions: this state is no
  boundary against them (THREAT-MODEL §1).

## 3. Evaluation order — `evaluateToolCall` (`policy.mjs:1327`) — `[CORE]` engine, `[AGENT-SPECIFIC]` tools

Verdicts: `undefined` (allow), `{ block, reason, rule }` (refuse), or
`{ ask, reason, rule }` (question; `blanket` and `sessionKey` mark strict's).
`modeOptions` (`:146`): `strict` → `unknownTools: "ask"`,
`destructive: "block"`; otherwise `"scan"` and `"ask"`.

| # | Step | Code | Rule ids |
|---|---|---|---|
| 1 | A tool name that is not a non-empty string is refused | `:1350` | `backstop/tool-name` |
| 2 | Write roots: the session's directory (never `/`) plus `EXTRA_WRITE_ROOTS` (`:348`: the scratch dir, the agent data dirs, the subagents' scratch dir) | `:1359-1362` | |
| 3 | **Modelled tools** (`toolModel`, `tools.mjs:74`): `allowed_tools` scope check, then `evaluateModelled` (`:1268`): any value over 8 MiB refused, URL fields over 32 KiB refused, local paths (`localPaths`) through `scanToolPaths`, a `network` tool asked about under `strict` | `:1364-1369` | `backstop/payload-too-long`, `backstop/too-long`, `strict/ask` |
| 4 | Input strings; `allowed_tools` scopes (`toolApproval`; a Composio slug outside the list is refused in every mode) | `:1371-1378` | `backstop/unknown-tool-scope` |
| 5 | Size: one value over `MAX_PAYLOAD_LENGTH` (8 MiB, `:100`), then each judged value or the joined total over `MAX_EVAL_LENGTH` (32 KiB, `:94`); shell values compacted and data here-documents blanked first (`dataHereDoc`); an unknown tool's data and payload values bounded by size only | `:1389-1431` | `backstop/too-long`, `backstop/payload-too-long` |
| 6 | Vendored unsafe patterns (`scanVendored`, `:553`) over what may run: for the shell, the text it only carries is blanked (`carriedTextBlanked`: commit messages, search patterns, what `echo` writes); `allow-patterns.json` and `allow.json` may let a match through (`isAllowed`, `allowRemainder`; never a remainder with `; & \| \n` backquotes, redirections or `$(`/`${`, `NOT_ALLOWABLE`, `:271`) | `:1452-1460` | `policy/<id>` |
| 7 | Prompt-injection patterns, shell only, over the literal form | `:1468-1474` | `policy/<id>` |
| 8 | Shell backstops (`scanShellBackstops`, `:597`): de-obfuscation variants (`shell.mjs`), `DENY_BASH` groups, credential printing, Git hardening, dotenv and secret words, nested commands; for an unknown tool, the same over values that may run, target rules (`scanTargets`) over the rest, and only the address of a remote URL | `:1476-1494` | `backstop/*` |
| 9 | Read targets (`scanReadTargets`, `:957`) and the grep tool's `glob` | `:1496-1507` | `backstop/read`, `backstop/secret-glob`, … |
| 10 | Write targets (`scanWriteTargets`, `:1033`): inside the write roots, not `.git`/`.gitmodules`, not a protected or persistence path, links resolved (`resolveWriteTarget`) | `:1509-1512` | `backstop/write-confinement`, `backstop/git-metadata`, `backstop/protected-write`, `backstop/persistence` |
| 11 | From here the first question wins (`raise`); strict turns marked questions into refusals. Local paths of an unknown tool | `:1514-1527` | `ask/tool-path-outside`, `ask/tool-git-metadata` |
| 12 | Destructive actions (`destructiveAction`, `destructive.mjs:300`): asked about, refused under `strict` | `:1529-1546` | `destructive/*` |
| 13 | Other questions: `shellQuestion` (`questions.mjs:277`: push, rebase, pipe-to-shell, decode-exec, the project's `.pi/`; uploads refused under `strict`) and `writeQuestion` (`:54`) | `:1548-1564` | `ask/*`, `strict/upload` |
| 14 | `strict`: every shell command, every write to the project (not the scratch dir), an unmodelled tool unless `allowed_tools` approves it, and a read a vendored rule flags, are asked about | `:1566-1582` | `strict/ask` |

## 4. Modules — `[CORE]` unless marked

| Module | Lines | Main exports | Role |
|---|---|---|---|
| `policy.mjs` | 1600 | `GUARD_VERSION` (`:87`), `modeOptions`, `compile`, `selectRules`, `reviewRules`, `isAllowed`, `allowRemainder`, `evaluateToolCall` | Evaluation, rule loading, path rules, size limits |
| `backstops.mjs` | 1761 | `named()` groups in `DENY_BASH` (`:312`), `RULE_IDS`/`ruleId` (`:298-307`), `credentialPrint` (`:954`), `gitDestructive` (`:1134`), `blankGitMessages` (`:1225`), `blankDataWords` (`:1330`), `AGENT_HOMES`/`AGENT_DIR` (`:1573`) | Mode-independent deny-lists; `pi-self` (`:507`) **[AGENT]** |
| `words.mjs` | 349 | `segments`, `words`, `commandIndex`, `grepPatternIndex`, `DOTENV_TAIL`, `ENV_FILE_NAME`, `envFileWord` | Word-level reading of a command, wrappers, dotenv names |
| `shell.mjs` | 469 | `normalizeShell`, `decodeAnsiC`, `stripEmptyExpansions`, `assignedForm`, `dequote`, `expandBraces`, `shellVariants`, `dataHereDoc`, `nestedCommands`, `literalForm` | De-obfuscation |
| `destructive.mjs` | 327 | `targetKind`, `destructiveAction` | Deletes, overwrites, container prunes, destructive Git |
| `questions.mjs` | 279 | `projectPiPath`, `writeQuestion`, `shellQuestion` | Questions; strict's upload refusals |
| `tools.mjs` | 140 | `TOOL_MODELS` (kinds `data`, `sandbox`, `agent`, `network`), `TOOL_PATTERNS` (GitHub MCP search tools), `SPAWN_TOOLS`, `TOOL_SCRATCH_DIRS`, `localPaths` | **[AGENT]** the tools of Pi and its packages |
| `scope.mjs` | 145 | `normalizeLexical`, `allowedScope`, `inScope` | `allowed_tools` scopes |
| `site.mjs` | 104 | `SITE`, `effectivePolicy`, `effectiveGitHardening` | `site.json`: agent home and aliases, scratch dir, floors |
| `audit.mjs` | 164 | `auditFile`, `auditRedact`, `auditEntry`, `writeAudit` | JSONL log, redaction, input capped at 2000 characters, rotation at 5 MiB |
| `audit-report.mjs` | 282 | — | `pi-guarded --audit`: `--since`, `--verdict`, `--answer`, `--mode`, `--rule`, `--tool`, `--project`, `--subagents`, `--top`, `--json`, `--export-corpus`, `--log` |
| `selftest.mjs` | 282 | — | Boot check of the installed guard; `--site` (site.json names this home), `--version` |
| `e2e-check.mjs` | 406 | — | **[AGENT]** run inside the sandbox by the launcher; exit 0 ok, 1 failed, 3 inconclusive, 4 not applicable |
| `balanced-excluded.json` | — | — | 104 vendored ids `balanced` drops, grouped with reasons |
| `../../policies/*.json` | — | — | Vendored opencode-policy sets (`VERSION` 2) and local allow patterns; `scripts/refresh-policies.sh` |

## 5. Tests and CI — `[CORE]`

| Suite | What it covers |
|---|---|
| `tests/security-guard.test.mjs` | The policy: unit cases, `tests/corpus/benign.json` (must pass, and the few kept refused with their reason), `hostile.json` (must be refused or asked; known gaps), `tools.json` (calls of the installed packages' tools), and `parity.json` (`:2537`) |
| `tests/corpus/parity.json` | claude-dockerized's guard corpora (`guard-corpus.json`, `everyday-corpus.json`) translated to Pi's tools and paths: 1234 cases with `expect.{strict,balanced,off}`, 34 marked `divergence` that must still differ (DIVERT.md) |
| `tests/guard-extension.test.mjs` | The wiring: handler registration, the process-wide hook, questions, the audit log, the self-test |
| `tests/ext-agent.test.mjs` | `share/ext-agent.mjs` seed/enforce/check/missing |
| `tests/threat-matrix.test.mjs` | `docs/THREAT-MODEL.md` and `docs/GUARD-RULES.md` against the guard and the tests: every rule id has a row, every threat has evidence |
| `tests/pi-guarded.test.sh` | Installer (user and system mode through the test seam), launcher, sandbox and end-to-end check; skips without a usable bwrap |
| `tests/run-all.sh` | Runs every `tests/*.test.mjs` and `tests/*.test.sh`; counts and lists `SKIP ` lines; `--verbose`, `--no-skip` |

CI (`.github/workflows/ci.yml`): `shell` (bash -n, ShellCheck, advisory
actionlint), `policy` ("Security guard": guard syntax, the four Node suites
and the install/sandbox suite, on Node 22, 24 and 26) and `guard-version`
(on pull requests and pushes to master, `GUARD_VERSION` must increase with
any change to the guard or `policies/`). `security.yml` runs gitleaks on
every push and pull request and weekly over the whole history. Actions are
pinned by commit SHA.

**Test seams**, honoured only with `PI_DOCKERIZED_TEST=1`:
`PI_DOCKERIZED_SITE_FILE` (`site.mjs:42`), `PI_DOCKERIZED_BASE_SETTINGS`
(`share/ext-agent.mjs:43`), `PI_GUARD_SYSTEM_DIR` and
`PI_GUARD_TEST_NO_OVERLAY` (launcher and installers, never for root),
`PI_GUARD_ASSUME_TTY` (`autoinstall.sh`).
