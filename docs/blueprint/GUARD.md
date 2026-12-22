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
  - Settings from the environment (`:115-128`): `PI_DOCKERIZED_POLICY`
    (default `balanced`; `effectivePolicy` of `site.mjs` raises it to the
    `minPolicy` floor; `none` is `off`, an unknown word is `balanced`),
    `PI_DOCKERIZED_GIT_HARDENING` (`effectiveGitHardening`: a floor of
    `site.json` wins), `PI_DOCKERIZED_ALLOW_FILE`, `PI_DOCKERIZED_ALLOWED_TOOLS`
    and the audit file. Guard configuration (`guard-env.mjs`,
    `readGuardConfigEnv`) is read once at module load from
    `PI_DOCKERIZED_DESTRUCTIVE_ALLOW_PATHS`, `_SECRET_DENY_PATHS`,
    `_DISABLED_RULES`, `_RULE_MESSAGES`, `_TRANSPARENT_WRAPPERS` and
    `_COMMAND_TOOLS`, validated without throwing, and passed to
    `evaluateToolCall` (paths absolute only; disablable rule ids; parsed
    messages; non-reserved wrappers; command-tool specs).
  - Rule sets loaded once per module (`:207-221`): the vendored unsafe and
    prompt-injection patterns, filtered by mode (`selectRules`; `balanced`
    drops the ids of `balanced-excluded.json`), the strict review rules
    (`reviewRules`), the vendored allow patterns plus `allow.json`.
  - The default export (`:361`) installs the process-wide hook (§2),
    records a `start` event in the audit log once per process, keeps the UI
    on `session_start`, answers `project_trust` with `{ trusted: "no" }`
    under `strict` (`:397`: an untrusted repository does not load its own
    extensions, MCP servers, skills or settings), and registers
    `tool_call` (`:400`).
- **`judge` (`:257`):** never throws.
  - Refuses a subagent tool (`SPAWN_TOOLS`) when the process-wide hook is
    missing (`guard/subagents-unguarded`).
  - Calls `evaluateToolCall` with `modeOptions(POLICY_MODE)`.
  - A refusal is audited (with its `rule` and `intent`) and returned as
    `{ block: true, reason }`; the reason is tagged
    `[pi-guard-<GUARD_VERSION>:<rule>]` (`tagged`), shows a redacted
    `Segment:` when the rule fired on a nested form, any load-time
    `Config warning:`, and ends with the rule's action-intent footer
    (`rules.mjs`: `INTENT_FOOTERS`/`intentForRule`).
  - A question goes to `askUser` (§2); the blanket strict question can be
    answered for the rest of the session per tool (`sessionKey`, never for
    the shell). Declined, or no dialog: refused with a reason that tells
    the model not to retry and the rule's footer.
  - Load-time warnings (`warn`: a missing pattern file, a skipped rule, a
    broken or missing allow file, a bad `balanced-excluded.json` entry) are
    kept in memory, included in the audit `start`
    entry's `warnings`, and repeated as a `Config warning:` line in the
    next refusal or question message.
  - Any exception: refused as `guard/error` (fail closed).

## 2. Every session of the process — `process.mjs` — `[AGENT-SPECIFIC]`

- **What:** Pi runs extensions per session, and a session can be created
  without them (`pi-subagents`' isolated agents use `noExtensions`). Such a
  session has no `tool_call` handler of the guard.
- **How:** `installProcessHook` (`:185`) wraps
  `AgentSession.prototype._beforeToolCall` of the SDK Pi hands its
  extensions. The wrapper runs the original first (the `tool_call`
  handlers, which may still change the input), then judges the final input
  with the first guard's `judge`. `coveredByHook` (`:68`) lets the guard's
  own handler skip a call the wrapper will judge, so a call is judged once.
  Errors in the wrapper refuse the call.
- **State:** on `globalThis` under `Symbol.for("pi-security-guard.process")`
  (`processState`, `:45`), because Pi loads an extension module once per
  session with its own scope. It holds the judge, the covered inputs, the
  session approvals and one dialog queue: `askUser` (`:132`) puts a
  subagent's question to the user through the session that has a UI, one
  dialog at a time, labelled (`isSubSession`, `:120`).
- **Limit:** `_beforeToolCall` is not a documented API. When it is missing,
  the handler still judges sessions that load the guard, the tools that
  start a subagent are refused, and the launcher's end-to-end check (a
  canary in a session without extensions) stops the launch. Extensions run
  in the same process with the user's permissions: this state is no
  boundary against them (THREAT-MODEL §1).

## 3. Evaluation order — `evaluateToolCall` (`policy.mjs:2488`) — `[CORE]` engine, `[AGENT-SPECIFIC]` tools

Verdicts: `undefined` (allow), `{ block, reason, rule, intent }` (refuse,
with `evidence: { segment }` from `scanShellBackstops` when a nested form
matched), or `{ ask, reason, rule, intent }` (question; `blanket` and
`sessionKey` mark strict's).
`rules.mjs` holds the metadata and action intent of every built-in rule
(`tests/rules-catalog.test.mjs` checks it against `docs/GUARD-RULES.md`).
`modeOptions` (`:173`): `strict` → `unknownTools: "ask"`,
`destructive: "block"`; otherwise `"scan"` and `"ask"`.
`rule.off` (filtered by `isDisablable`: only non-catastrophic
`destructive/*` and permitted `ask/*`) suppresses those verdicts outside
`strict`, modelled tools and the `tool.command` cwd question included; `rule.message` replaces the reason text while keeping the rule
id, evidence, intent and audit entry; `wrapper.pass` wrappers are peeled by
`deriveCommands`; `tool.command` tools have their `command` field judged as
shell (optional cwd field when inside the writable roots);
`destructive.allow_paths` expands `targetKind`; `secret.deny_paths` adds
`backstop/secret-deny-path` to shell, read/write/edit and unknown-tool path
scans.

| # | Step | Code | Rule ids |
|---|---|---|---|
| 1 | A tool name that is not a non-empty string is refused | `evaluateToolCall` | `backstop/tool-name` |
| 2 | Write roots: the session's directory (never `/`) plus `EXTRA_WRITE_ROOTS` (`:444`: the scratch dir, the agent data dirs, the subagents' scratch dir) | `evaluateToolCall` | |
| 3 | **Modelled tools** (`toolModel`, `tools.mjs:74`): `allowed_tools` scope check, then `evaluateModelled` (`:1809`): any value over 8 MiB refused, URL fields over 32 KiB refused, local paths (`localPathsBounded`, a truncated walk refused) through `scanToolPaths` (`:1715`, including configured `secret.deny_paths`), `rule.off` applied to the hit, a `network` tool asked about under `strict` | `evaluateToolCall` | `backstop/payload-too-long`, `backstop/too-long`, `strict/ask` |
| 4 | Input strings; `allowed_tools` scopes (`toolApproval`; a Composio slug outside the list is refused in every mode) | `evaluateToolCall` | `backstop/unknown-tool-scope` |
| 5 | Size: one value over `MAX_PAYLOAD_LENGTH` (8 MiB, `:127`), then each judged value or the joined total over `MAX_EVAL_LENGTH` (32 KiB, `:121`); shell values compacted and data here-documents blanked first (`dataHereDoc`); an unknown tool's data and payload values bounded by size only | `evaluateToolCall` | `backstop/too-long`, `backstop/payload-too-long` |
| 6 | Vendored unsafe patterns (`scanVendored`, `:686`; a top-level `A.*B.*C` is searched in linear time, `linearDotStars`) over what may run (never the paths and patterns of Pi's file tools, `fileToolStrings`): for the shell, the text it only carries is blanked (`carriedTextBlanked`: commit messages, search patterns, what `echo` writes); `allow-patterns.json` and `allow.json` may let a match through (`isAllowed`, `allowRemainder`; never a remainder with `; & \| \n` backquotes, redirections or `$(`/`${`, `NOT_ALLOWABLE`, `:367`) | `evaluateToolCall` | `pi-policy/<id>` |
| 7 | Prompt-injection patterns, shell only, over the literal form | `evaluateToolCall` | `pi-policy/<id>` |
| 8 | Shell backstops (`scanShellBackstops`, `:1024`): configured `secret.deny_paths` (as `backstop/secret-deny-path`), de-obfuscation variants (`shell.mjs`; also `assignedForm`, `expansionForms`, `cdResolvedForm`; each nested form once per call, at most 256 forms or 256 KiB, `freshForms`, then `backstop/too-long`), `DENY_BASH` groups, credential printing, Git hardening, dotenv and secret words, nested commands; derived commands from `wrapper.pass` wrappers, awk, xargs/parallel and interpreters; for an unknown tool, the same over values that may run (`command` of a declared `tool.command` tool included), target rules (`scanTargets`) over the rest, and only the address of a remote URL | `evaluateToolCall` | `backstop/*` |
| 9 | Read targets (`scanReadTargets`, `:1474`; also the `edit` tool's path, and the names `secretNamed` judges) with configured deny paths, and the grep tool's `glob` | `evaluateToolCall` | `backstop/read`, `backstop/secret-glob`, `backstop/secret-deny-path`, … |
| 10 | Write targets (`scanWriteTargets`, `:1532`): configured deny paths, inside the write roots, not `.git`/`.gitmodules`, not a protected or persistence path, links resolved (`resolveWriteTarget`) | `evaluateToolCall` | `backstop/write-confinement`, `backstop/protected-write`, `backstop/secret-deny-path`, `backstop/hard-link` |
| 11 | From here the first question wins (`raise`); strict turns marked questions into refusals (and ignores `rule.off`). Local paths of an unknown tool (`scanToolPaths`, `:1715`: deny paths, git metadata and `.gitmodules`, the project's `.pi/`, outside the project) | `evaluateToolCall` | `ask/tool-path-outside`, `ask/tool-git-metadata`, `ask/project-pi`, `backstop/secret-deny-path` |
| 12 | Destructive actions (`destructiveAction`, `destructive.mjs:1448`): asked about, refused under `strict`; recursive deletes inside `destructive.allow_paths` allowed, disabled rules skipped outside `strict` | `evaluateToolCall` | `destructive/*` |
| 13 | Other questions: `shellQuestion` (`questions.mjs:894`: push, rebase, pipe-to-shell, decode-exec, the project's `.pi/`; uploads refused under `strict`) and `writeQuestion` (`:94`) | `evaluateToolCall` | `ask/*`, `strict/upload` |
| 14 | `strict`: every shell command, every write to the project (not the scratch dir), an unmodelled tool unless `allowed_tools` approves it, and a modelled read-only tool (not Pi's read and search tools) a vendored rule flags, are asked about; a vendored rule `balanced` leaves out names the reason | `evaluateToolCall` | `strict/ask`, `review/<id>` |

## 4. Modules — `[CORE]` unless marked

| Module | Lines | Main exports | Role |
|---|---|---|---|
| `policy.mjs` | 2516 | `GUARD_VERSION` (`:114`), `modeOptions` (`:173`), `compile` (`linearDotStars`, `cachedRegExp`), `selectRules`, `reviewRules`, `isAllowed`, `allowRemainder`, `evaluateToolCall`, `loadBalancedExcluded`, `BALANCED_EXCLUDED_WARNINGS`, `redact` | Evaluation, rule loading, path rules, size limits |
| `rules.mjs` | 612 | `INTENTS`, `INTENT_FOOTERS`, `buildRuleCatalog`, `RULE_CATALOG`, `RULE_CATALOG_IDS`, `ruleMeta`, `intentForRule`, `footerForIntent`, `isKnownRule`, `isDisablable`, `STRICT_DENY_ASKS` | Rule metadata, action intents and disablable policy |
| `guard-env.mjs` | 239 | `readGuardConfigEnv`, `parseRuleMessage`, `parseCommandTool`, `wrapperProblem`, `RESERVED_WRAPPERS`, `cleanPath`, `homeRoots`, `realOrLexical` | Launcher→guard configuration environment validation |
| `guard-config-check.mjs` | 69 | — | Launcher validation CLI for `rule.off`, `rule.message`, `wrapper.pass`, `tool.command` |
| `deny-path.mjs` | 975 | `pathInDeny`, `denyPathInCommand` | Configured `secret.deny_paths` matching for shell words and local paths |
| `explain.mjs` | 209 | `explainCall`, `formatExplanation` | Offline explanation (`--explain`): same `evaluateToolCall` with trace, policy files, allow file |
| `rule-sets.mjs` | 50 | `loadRuleSets` | Vendored policy files and host allow file loaded for a mode; shared by explain, rules and status |
| `disk.mjs` | 212 | `diskDestroy` | wipefs/sgdisk/parted/diskutil detection (`backstop/disk-destroy`) |
| `budget.mjs` | 57 | `LIMITS`, `createBudget` | Per-call analysis budget (`backstop/analysis-limit`) |
| `lex.mjs`, `derived.mjs`, `dynamic.mjs` | 324 / 98 / 217 | `lexCommand`, `quoteWord`, `joinWords`; `deriveCommands`; `dynamicExecReason`, `POSITIONAL_PAYLOAD` | Quote-aware lexer (heredoc aware); derived commands hidden in awk, xargs/parallel and interpreter code; dynamic shell execution for strict |
| `awk.mjs` | 1006 | `extractAwk` | awk `system()`, output pipes and `getline` commands extraction, dynamic system() |
| `pipelines.mjs` | 506 | `extractPipelines` | xargs / GNU parallel child commands and dynamic recursive deletes/shells |
| `interpreters.mjs` | 2501 | `extractInterpreters`, `analyzeInterpreterCode` | Python/Node/Ruby/Perl/PHP/Lua/R inline code and heredocs: `os.system`, `subprocess.*`, `child_process.*`, static literal/list commands, dynamic exec |
| `explain-cli.mjs`, `rules-cli.mjs` | 80 / 118 | — | `pi-guarded --explain [--tool NAME]` and `--rules` entry points (JSON / human, usage errors exit 2) |
| `status-report.mjs` | 238 | — | `pi-guarded --status` and `--doctor --json` report (facts from launcher arguments, rule counts, diagnostics from stdin; read-only) |
| `backstops.mjs` | 3076 | `named()` groups in `DENY_BASH`, `RULE_IDS`/`ruleId` (`:436`/`:450`), `WRITE_RULES`/`writeRuleExcused`/`protectedWrite` (what a command writes into git metadata, start-up files, extension settings, a guard), `credentialPrint` (`:1522`), `gitDestructive` (`:1993`), `blankGitMessages` (`:2121`), `blankDataWords` (`:2446`), `AGENT_HOMES`/`AGENT_DIR` (`:2863`), `secretNamed` | Mode-independent deny-lists; `pi-self` (`:826`) **[AGENT]** |
| `words.mjs` | 1314 | `segments`, `words`, `commandIndex`/`runnerCommandIndex`, `SHELL_NAMES`/`SHELL_NAME`, `INTERPRETER_NAMES`/`INTERPRETER_NAME`, `MULTICALL`, `DEFERRED_RUNNERS`, `WRAPPERS`, `MAX_DYNAMIC`, `blankCommand`, `grepPatternIndex`, `DOTENV_TAIL`, `ENV_FILE_NAME`, `envFileWord`, `secretFileKind` (key and secrets-store names), `writtenTargets` (the paths a command writes), `sedWriteFiles`, `sedScriptReads`, `sedScriptExec` | Word-level reading of a command, shared command-name vocabularies, wrappers, dotenv names, outputs of writers |
| `shell.mjs` | 2088 | `normalizeShell`, `decodeAnsiC`, `stripEmptyExpansions`, `assignedForm`, `expansionForms`, `cdResolvedForm`, `cdParts`, `commandWrites`, `dequote`, `expandBraces`, `shellVariants`, `dataHereDoc`, `nestedCommands`, `freshForms`, `literalForm`, `argumentForm`, `globForm` | De-obfuscation |
| `destructive.mjs` | 1489 | `targetKind`, `destructiveAction` | Deletes, overwrites, container prunes, destructive Git, rsync --delete, dynamic recursive deletes |
| `questions.mjs` | 896 | `projectPiPath`, `writeQuestion`, `shellQuestion`/`shellQuestions` (`ask/project-pi` through `writtenTargets`, per `cd` through `cdParts`; runner payloads re-tokenised) (pipe-to-shell and decode-exec read through `readsProgram`) | Questions; strict's upload refusals |
| `tools.mjs` | 200 | `TOOL_MODELS` (kinds `data`, `sandbox`, `agent`, `network`), `TOOL_PATTERNS` (GitHub MCP search tools), `toolModel`, `SPAWN_TOOLS`, `TOOL_SCRATCH_DIRS`, `MAX_TOOL_PATHS`, `localPathsBounded` | **[AGENT]** the tools of Pi and its packages |
| `scope.mjs` | 313 | `normalizeLexical`, `allowedScope`, `inScope`, `resolveWriteTarget`, `piToolPath` | `allowed_tools` scopes and shared path helpers |
| `site.mjs` | 139 | `SITE`, `POLICY_MODES`, `POLICY_MODE_NAMES`, `policyModeName`, `effectivePolicy`, `effectiveGitHardening` | `site.json`: agent home and aliases, scratch dir, floors |
| `audit.mjs` | 237 | `auditFile`, `defaultAuditFile`, `auditRedact`, `auditEntry`, `writeAudit`, `usableAuditDir`, `usableAuditFile` | JSONL log (with `intent`), redaction, input capped at 2000 characters, rotation at 5 MiB (one previous archive `.1`/`.2`) |
| `audit-report.mjs` | 282 | — | `pi-guarded --audit`: `--since`, `--verdict`, `--answer`, `--mode`, `--rule`, `--tool`, `--project`, `--subagents`, `--top`, `--json`, `--export-corpus`, `--log` |
| `selftest.mjs` | 620 | — | Boot check of the installed guard; `--site` (site.json names this home), `--version`; unknown arguments exit 2 |
| `e2e-check.mjs` | 461 | — | **[AGENT]** run inside the sandbox by the launcher; exit 0 ok, 1 failed, 3 inconclusive, 4 not applicable |
| `balanced-excluded.json` | — | — | 105 vendored ids `balanced` drops, grouped with reasons |
| `../../policies/*.json` | — | — | Vendored opencode-policy sets (`VERSION` 2) and local allow patterns; `scripts/refresh-policies.sh` |

## 5. Tests and CI — `[CORE]`

| Suite | What it covers |
|---|---|
| `tests/security-guard.test.mjs` | The policy: unit cases, `tests/corpus/benign.json` (must pass, and the few kept refused with their reason), `hostile.json` (must be refused or asked; known gaps), `tools.json` (calls of the installed packages' tools), and `parity.json` (`:2616`) |
| `tests/corpus/parity.json` | claude-dockerized's guard corpora (`guard-corpus.json`, `everyday-corpus.json`) translated to Pi's tools and paths: 1234 cases with `expect.{strict,balanced,off}`, 35 marked `divergence` that must still differ (DIVERT.md) |
| `tests/guard-extension.test.mjs` | The wiring: handler registration, the process-wide hook, questions, the audit log, the self-test |
| `tests/ext-agent.test.mjs` | `share/ext-agent.mjs` seed/enforce/check/missing |
| `tests/guard-config.test.mjs` | Launcher→guard configuration: path/rule/wrapper/tool parsing and validation, `destructive.allow_paths` and `secret.deny_paths`, `rule.off`/`rule.message`, `wrapper.pass`, `tool.command` |
| `tests/explain.test.mjs`, `tests/rules-cli.test.mjs`, `tests/status-report.test.mjs` | Offline `--explain` (including `--tool`), `--rules`, `--status`/`--doctor --json` |
| `tests/rules-catalog.test.mjs` | `rules.mjs` rule metadata against `docs/GUARD-RULES.md` (ids, intents, footers) |
| `tests/residual-risk.test.mjs` | `docs/residual-risk.json`, `docs/RESIDUAL-RISK.md`, `docs/blueprint/RISKS.md`, threats and the `gaps` refs of `tests/corpus/hostile.json` against the code |
| `tests/audit-fixes.test.mjs` | Guard 27 audit-fix regressions: quoted operands, symlinks, `cd ..`, multiple questions, interpreter/awk escapes, nested shell options, deny paths, git inline config/helpers |
| `tests/audit-fixes-28.test.mjs`, `tests/audit-fixes-29.test.mjs`, `tests/audit-fixes-30.test.mjs` | Guard 28–30 audit-hardening regressions: shared command vocabulary and wrapper/runner peel, shell extraction, interpreter inline code, destructive/dotenv/paths, evaluator config and disabled rules, budget/derived fail-closed, dialog/session cache, audit/status/e2e, launcher config and `none` alias, ext-agent and refresh-policies, CLI parity |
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
`PI_DOCKERIZED_SITE_FILE` (`site.mjs:60`), `PI_DOCKERIZED_BASE_SETTINGS`
(`share/ext-agent.mjs:45`), `PI_GUARD_SYSTEM_DIR` and
`PI_GUARD_TEST_NO_OVERLAY` (launcher and installers, never for root),
`PI_GUARD_ASSUME_TTY` (`autoinstall.sh:298`).
