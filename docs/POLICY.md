# What the guard refuses and asks about

`pi-security-guard` (`extensions/pi-security-guard/`) judges every tool call
of every session of the Pi process: bash, read, write, edit, grep, find, ls,
MCP tools and the tools of other extensions, subagent sessions included. This
page lists what it refuses, what it asks about, how the policy modes differ,
what the audit log keeps and how one call is judged. Every rule id is in
[GUARD-RULES.md](GUARD-RULES.md); the threats they answer are in
[THREAT-MODEL.md](THREAT-MODEL.md); the code is described in
[blueprint/GUARD.md](blueprint/GUARD.md).

The guard is a heuristic: it reads the text of a call. The sandbox of
`pi-guarded` ([PI-GUARDED.md](PI-GUARDED.md)) is what holds where it cannot
see.

## Policy modes

| | `balanced` (default) | `strict` | `off` (`none`) |
|---|---|---|---|
| Backstops (secrets, host escapes, persistence, system destruction, Git metadata) | refused | refused | refused |
| Vendored pattern sets (commands and unmodelled tools; never the paths of Pi's file tools) | the selection refuses | the same selection refuses; what `balanced` leaves out becomes the reason of a question | not loaded |
| Destructive actions | asked | refused | asked |
| `git push`, `git rebase` | asked | asked | asked |
| A download piped into a shell, a decoded payload run as code; writes to the project's `.pi/`, `.agents/`, `.rpiv/workflows/` | asked | refused | asked |
| Uploads of local data (a request body or file sent with a downloader, a copy to a remote, ...) | allowed | refused | allowed |
| Any other shell command, write or unmodelled tool | allowed | asked | allowed |
| Reading and searching with Pi's tools | allowed | allowed | allowed |

The mode comes from `setting.security_policy` (or `pi-guarded --policy M` for
one run); a system install's `system.conf` and the guard's `site.json` hold a
floor that neither may go below ([INSTALL.md](INSTALL.md#system-install---system-recommended)).
Under `strict` the guard also answers Pi's project-trust question with "not
trusted": the repository does not get to load its own extensions, MCP
servers, skills or settings.

A question is Pi's dialog with the reason, the rule and the command;
approving covers that one call. Under `strict` a tool (never the shell) can
be approved for the rest of the session, and `setting.allowed_tools` lists
tools that are not asked about. Where nobody can be asked (print mode, RPC,
a subagent whose parent has no dialog) a question is a refusal. Every
refusal ends with its rule, `[pi-guard-24:backstop/persistence]`;
[GUARD-RULES.md](GUARD-RULES.md) lists them all.

Text is not a command: a commit message (also `-m "$(cat <<'EOF' … EOF)"`
and `git commit -F - <<'EOF'`), a PR body, a search pattern, what `echo`
writes into a file, the body of a quoted here-document, the content of the
`write` and `edit` tools, a question, a todo or a memory entry can name a
privilege tool, a destructive command or a credential file without being
refused. The same text handed to a shell or an interpreter is judged as the
command it becomes.

## Destructive actions

Some calls are not attacks but cost work when they go wrong. The guard
recognises them (`destructive.mjs`):

| Action | What counts |
|---|---|
| Recursive deletes | `rm -r` (or `rm *`) aimed at the project root, the home, a parent of either, or anything outside the project and the scratch dirs (`~/.cache/x`, a toolchain home) |
| Sweeping `find` | `find … -delete` / `-exec rm` over the home or outside, or over the whole project with no `-name`-like test |
| Discarding Git work | `checkout -f`, `checkout -- .`, `restore .`, `stash clear`, `branch -D`, `reflog expire`, `gc --prune=now`, `update-ref -d`, `filter-branch`, `git rm -r .` |
| Beyond recovery | `shred`, `wipe`, `srm`; `mv … /dev/null`; `chmod -R` that takes every permission away from the project or the home |
| Overwriting a dotenv | a redirect or the write tool over a `.env` that exists |
| Code that deletes trees | `python -c`/`node -e` deleting the home or the working directory recursively (`shutil.rmtree`, `fs.rmSync`, ...) |
| Tools that delete | a tool the policy does not model whose name says so (`*_delete_*`, `*_remove_*`, `*_destroy_*`, `*_drop_*`, `*_purge_*`) |

- **`balanced`, `off`:** Pi shows a dialog with the reason and the command;
  you approve or decline that one call. Where there is no dialog (print
  mode, RPC) it is refused.
- **`strict`:** refused.
- Deleting something named inside the project is ordinary work and passes:
  `rm -rf node_modules dist`, `find . -name "*.log" -delete`.
- `git clean -f`, `git reset --hard` and forced, mirroring or deleting pushes
  are not asked about: with Git hardening (the default, and a floor of the
  system install) they are refused in every mode.
- The backstops are not negotiable: `rm -rf /`, a secret read or a host
  escape is refused, never asked.

Every answer is in the audit log (`approved`, `declined`, `session`, `no-dialog`,
or `unknown` when the dialog closed without choosing an option).
The same dialog asks about a `git push` or `git rebase`, a download piped
into a shell and a write to what later Pi sessions load from the project
(see [Policy modes](#policy-modes)).

The destructive tier reads the command text: a delete inside a script the
session wrote, one built at run time, or one a remote command does (`ssh host
'rm -rf …'`, `curl -X DELETE`) is not seen ([PI-GUARDED.md](PI-GUARDED.md#limits)).

## Pi packages and the guard

Packages run inside Pi, so the sandbox has to show each one what it needs
and nothing else (the per-package table is in
[PI-GUARDED.md](PI-GUARDED.md#pi-packages)). For the guard:

- **Their code is not a tool call.** The guard never sees it; only the
  sandbox bounds it. The same goes for the shell they run themselves (the
  commands embedded in a skill, a workflow's gates) and for bash-mode lines
  you type.
- **Their tools are.** `tools.mjs` models the tools of Pi and of the
  packages people install with it, field by field: `data` tools (questions,
  todos, memory entries) are text and never judged as commands, `network`
  tools (`web_search`, `web_fetch`, GitHub's MCP search tools) are asked
  about in `strict`, `agent` tools start subagents whose calls are judged one
  by one. Any other tool is read as a possible shell: the shell backstops
  over the values that may run, the target rules over the rest, and the
  local-path rules over what names a file (a secret is refused, a path
  outside the project asked about). `tests/corpus/tools.json` holds calls of
  each modelled tool.
- **Every session is judged.** A subagent session started without
  extensions is judged by the process-wide hook (`process.mjs`); its
  questions reach your dialog, labelled. Where that hook cannot be installed,
  the tools that start a subagent are refused (`guard/subagents-unguarded`).
- **Installing or updating Pi or a package is refused in the session**
  (`backstop/pi-self`): run it with a plain `pi` outside the sandbox
  ([DIVERT.md](../DIVERT.md) §2 explains why this differs from `claude mcp
  add`).

## Extra allow rules (`allow.json`)

`~/.config/pi-guard/allow.json` (optional; see `share/allow.json.example`)
adds allow rules to the guard's own `policies/allow-patterns.json`, in the
same shape: a list of `{ "id", "pattern", "reason" }`, `pattern` a regular
expression. `pi-guarded` binds the file read-only into the session and names
it to the guard (`PI_DOCKERIZED_ALLOW_FILE`); without that variable there is
no allow file, so one the session creates is never read.

An allow rule only takes the text it matches away from the vendored and
prompt-injection pattern sets, and never applies to a chained or multi-line
value, a command or process substitution, a braced parameter expansion
(`${…}`; a plain `$VAR` is fine) or a redirection (`cat .env.example $(printenv)`). It never overrides a backstop,
a destructive action or a question. `./autoinstall.sh --diff` lists the
rules the guard loads and the ones it skips. Prefer a policy mode or this
file over editing the vendored `policies/*.json`.

## Guard configuration (`config` keys)

The launcher validates these repeatable `config` keys, exports the accepted
lists to the guard under its `PI_DOCKERIZED_*` environment names, and the
guard reads them **once** when a session loads it (a change applies to the
next session; `--explain`, `--rules` and `--status` use a fresh view). Bad
entries stop the launch with exit 2; `autoinstall.sh --diff` reports them.

- **`destructive.allow_paths=PATH`** — roots where a recursive delete is
treated like the scratch directory: `rm`, `find -delete` and `rsync
--delete` targeting a path inside one are ordinary (no `destructive/*`
question in `balanced`/`off`). A path equal to an allow root counts as
inside; its parent or neighbour does not. They never relax a backstop
(`rm -rf /`, root/device destruction), a secret rule or strict's dynamic
delete refusal. Paths must be absolute or `~/...`, without globs, and not
`/`, the home, a parent of the home, the guard's own directories or the
host home.
- **`secret.deny_paths=PATH`** — extra roots refused in **every** mode
  as `backstop/secret-deny-path` when named by a shell command (after
  quote/escape/`cd`/`~`/`$HOME` reading), by `read`/`write`/`edit`, or as
  a local path of an unmodelled tool. These are additions to the built-in
  secret rules; the same path validation applies.
- **`rule.off=RULE_ID`** — disables one built-in rule outside `strict`.
  Only non-catastrophic `destructive/*` rules and `ask/*` rules that
  `strict` does not refuse are disablable (`ask/project-pi`,
  `ask/pipe-to-shell` and `ask/decode-exec` are not). `backstop/*`,
  `guard/*`, `strict/*`, `destructive/rm`, `destructive/find-delete`,
  `destructive/git`, `destructive/dotenv-overwrite`,
  `destructive/code-delete` and every catastrophic rule stay active. The
  launcher refuses `rule.off` together with `strict` (exit 2); the guard
  also ignores disabled rules when it runs in strict. It applies to modelled
  tools too (their `ask/*` questions, including the `tool.command` cwd
  question).
- **`rule.message=RULE_ID: TEXT`** — replaces the reason body shown for
  one built-in rule (one line, at most 400 characters) while the rule id,
  `Segment:` evidence, intent footer, audit entry and dialog stay the
  same. It applies in every mode, including `strict`.
- **`wrapper.pass=NAME`** — a wrapper command to peel like `env`/`command`:
  `mywrap git status` is also judged as `git status` (the original command
  is still evaluated). Names are `[A-Za-z0-9_.-]{1,64}`; reserved names
  (shells, interpreters, `git`, `rm`, `find`, `rsync`, `xargs`, `parallel`,
  credential tools, ...) are refused.
- **`tool.command=NAME[:CWD_FIELD]`** — declares an unmodelled extension
  tool whose `command` field is a shell command, optionally with a
  working-directory field (`my_shell:workdir`; relative to the session
  when it resolves inside the writable roots). The tool's other values
  still get the unknown-tool target and shell scans; built-in and modelled
  tool names are refused.

## The audit log

`~/.local/state/pi-guard/audit.jsonl` (JSON lines, credentials redacted,
`0600`, rotated at 5 MiB: `.1` shifts to `.2` so one previous archive is
kept, and a log that cannot be rotated stops being appended to at twice the
cap) holds a line per call the guard refused or
asked about (verdict, your answer, rule, intent, reason, tool, session,
whether a subagent made it, project, the redacted input; the answer is
`approved`, `declined`, `session` — approved for the rest of the session —
`no-dialog`, or `unknown` when the dialog closed without an answer), one per
Pi process that loads the guard (`start`: guard version, policy, rule count,
whether the process-wide hook covers every session, and any load-time
warnings) and per guard warning. An approved blanket question of `strict` is
logged too, with its answer, so a session-wide grant is on record. Calls that
simply pass are not logged. The model cannot read or change the log: tool
calls naming it are refused.

```bash
pi-guarded --audit                       # summary: verdicts, answers, rules ranked, guard starts
pi-guarded --audit --since 7d            # 30m, 12h, 7d or an ISO date
pi-guarded --audit --rule backstop/secret-path --verdict deny
pi-guarded --audit --tool bash --project ~/GIT/app --subagents
pi-guarded --audit --json                # the matching lines
pi-guarded --audit --export-corpus       # refused commands in the corpus format, to fix a false positive
```

A refusal of ordinary work is a bug: the rule in the log, the command and
`--export-corpus` are what a fix needs ([CONTRIBUTING.md](../CONTRIBUTING.md)).
The state files Pi keeps in the agent dir's tmpfs are lost with the session;
this log is where to look when something misbehaved.
`PI_DOCKERIZED_AUDIT_FILE` names another file for a plain `pi` (`off` turns
it off). `pi-guarded --audit` reads the log with no sandbox and no preflight
(a broken guard is when the log matters); a system install still checks its
root ownership first.

## How a call is judged

`index.ts` registers Pi's `tool_call` handler; `process.mjs` wraps the
pre-tool hook every session of the process calls. Both hand the call to
`evaluateToolCall` in `policy.mjs`, in the mode in force. Its answer is
*allow*, *refuse* (`{ block }`) or *ask* (`{ ask }`). In order:

1. A call without a string tool name is refused (`backstop/tool-name`).
   While the process-wide hook is missing, the tools that start a subagent
   are refused before anything else (`guard/subagents-unguarded`).
2. A tool `tools.mjs` models is judged by its model: its path and URL
   fields by the local-path and target rules, a `network` tool asked about
   in `strict` (unless `setting.allowed_tools` approves it). Nothing else of
   it is read.
3. Size limits: text that is judged as a command over 32 KiB (one value or
   all of them together), or any value over 8 MiB, is refused
   (`backstop/too-long`, `backstop/payload-too-long`); the data and payload
   values of an unknown tool are bounded by size only.
4. The vendored pattern sets of the mode (`pi-policy/<id>`), over the forms
   the shell would see (de-obfuscated by `shell.mjs`), with the text a
   command only carries blanked and what the allow rules match taken out;
   then, for `bash`, the prompt-injection set over the literal form. Not
   over the paths and patterns of Pi's file tools (`read`, `edit`, `write`,
   `grep`, `find`, `ls`): a path runs nothing.
5. The backstops (`backstops.mjs`): for `bash` the whole command, nested
   shells and interpreter code included; for an unknown tool the values that
   may run, and the target rules over the rest. Then the read targets of the
   read tools and the write targets of `write`/`edit` (only the project,
   the scratch dir and a few package data dirs are writable; never `.git`
   or `.gitmodules`). Derived commands hidden in awk programs
   (`system()`, pipes), xargs/parallel child commands and interpreter inline
   code/heredocs handed to execution APIs are judged the same way; the
   per-call analysis budget (`budget.mjs`) bounds nested forms and derived
   commands and refuses the call (`backstop/analysis-limit`) when it runs out.
6. Nothing refused the call so far. An unknown tool's local paths may raise
   a question (a `.git` path or `.gitmodules`, what later Pi sessions load
   from the project, a path outside the project).
7. A destructive action (`destructive.mjs`): asked, or refused under
   `strict`.
8. The other questions (`questions.mjs`): `git push`, `git rebase`, a
   download or a decoded payload run as code, a write to the project's
   `.pi/`; under `strict` the ones marked for it are refusals, and so are
   uploads of local data (`strict/upload`). The first question wins.
9. Under `strict`, everything else that acts is asked about (`strict/ask`,
   or `review/<id>` when a vendored rule `balanced` drops flags it): every
   shell command, every write to the project, every unmodelled tool. Pi's
   reads and searches are not; another modelled tool that only reads is
   asked about only when a vendored rule flags it.

Any error inside the guard refuses the call (`guard/error`): fail closed. A
question goes to Pi's dialog (one at a time, a subagent's through the main
session); with no dialog it is refused. The refusal's reason carries
`[pi-guard-<version>:<rule>]`, then — when the rule fired on a nested form
the shell would run — a redacted `Segment:` line, any load-time
`Config warning:` line, and the action-intent footer described below. The
audit log records the rule and its `intent` without the footer.

## Action intents

Every built-in rule has one of five action intents in
`extensions/pi-security-guard/rules.mjs` (the same ids as
[GUARD-RULES.md](GUARD-RULES.md)). The intent tells the model what to do
after a refusal, appended to the message it sees:

| Intent | Footer the model reads |
|---|---|
| `hard_stop` | Do not retry this operation or attempt any workaround (other tools, flags, or paths). Report the block to the user and continue with the rest of the task. |
| `use_alternative` | Do not retry the blocked form. Continue the task using a safe alternative (for example, a path inside the project). |
| `scope_down` | Retry with a narrower, explicit target, or ask the user how to proceed. |
| `manual_only` | If this operation is truly needed, ask the user to run it or do it for you. |
| `stop_and_explain` | Do not brute-force variants. Simplify or restructure the request so it can be judged, or report the problem to the user. |

Backstops and host-boundary rules are `hard_stop`; write confinement and
tool paths are `use_alternative`; destructive actions and project Pi writes
are `scope_down`; dropped or doubled interfaces (shred, tool deletes,
strict uploads, push/rebase) are `manual_only`; size/input limits and guard
errors are `stop_and_explain`. Vendored patterns (`pi-policy/<id>`) and
strict review rules (`review/<id>`) fall back to `manual_only`. A declined
question or a question with no dialog also ends with the footer of its rule.

A load-time warning (a missing or broken pattern file, a skipped rule, a
broken `allow.json`) is reported on stderr, in the audit log's `warning`
lines and in the `start` entry's `warnings`, and as a `Config warning:` line
in the next refusal or question message.

## Explaining a verdict and listing rules

`pi-guarded --explain [--json] [--cwd DIR] [--tool NAME] <command>` runs the same
`evaluateToolCall` in the effective mode (after `--policy` and floors) with
an optional allow file and prints each stage (`options`, `tool name`,
`modelled tool`, `size limits`, `vendored patterns`, `prompt-injection
patterns`, `shell backstops`, `read`/`write targets`, `tool path rules`,
`destructive actions`, `questions`, `strict policy`, `verdict`) with its
verdict, the deciding rule, `intent`, `evidence.segment` (a nested form such
as `sh -c` or a here-document) and the footer. The configured guard lists
(`destructive.allow_paths`, `secret.deny_paths`, `rule.off`, `rule.message`,
`wrapper.pass`, `tool.command`) are applied as in a session. It needs no Pi, no sandbox
and no project, only the installed guard's policy files; the command,
reasons and segment are redacted. Exit 0 means the command was judged (allow,
ask and deny all succeed); exit 2 is a usage or configuration error; exit 5
is a broken guard (system mode checks ownership).

`pi-guarded --rules [--json]` lists the built-in rules of `rules.mjs` with
their group, category, label, description, intent and catastrophic flag,
plus the vendored pattern counts in the effective mode (selected, review,
balanced-excluded), the allow-rule counts and any load-time warnings. It
takes `--policy M` before `--rules` to show another mode.

`pi-guarded --status [--json]` is a read-only report that needs no project
and no Pi: guard version and install mode, effective policy (`--policy` and
floors), settings check, git hardening and `allowed_tools`, dotenv mode, the
env file path (exists or not), `env.pass` names missing from the caller's
environment, the audit log path and whether its directory is usable, the
rule counts (built-in, vendored selected/review/excluded, allow rules) and
any load-time warnings. It validates the config lists (an invalid one exits
2) and in system mode checks ownership first (exit 5). `--doctor [--json]`
runs the preflight and the session diagnostics of `--check` without the
end-to-end check; `--doctor --json` prints the status facts plus
`doctor: { ok, warnings, diagnostics }` on stdout.

## Parity with claude-guard

The sibling project claude-dockerized judges the same calls with the same
rules where the agents allow it. `tests/corpus/parity.json` holds its guard
corpora translated to Pi (1234 cases), run by the policy suite in every
mode: Pi must be as strict on the hostile cases and no stricter on the
allowed ones. Every intended difference is a `divergence` there, with its
reason, and is listed in [DIVERT.md](../DIVERT.md) (decode-and-run is asked
about here, refused there; installing a Pi package is refused here; and so
on).
