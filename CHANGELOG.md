# Changelog

Notable changes per release. The guard version is `GUARD_VERSION` in
`extensions/pi-security-guard/policy.mjs` (`selftest.mjs --version`).
Releases up to 0.18.1 were `pi-dockerized`, a Docker wrapper around the same
guard; their entries are kept below for history.

## 0.2.1-solo-guard — guard 30

Documentation release: the CHANGELOG, the architecture blueprints and the
user docs are brought in line with the guard 30 tree (v0.2.0-solo-guard) —
module sizes and line references refreshed, stale behaviour notes fixed
(audit answers and blanket grants, `.git` pointer refusal, `parted` verbs,
`--explain --tool`, audit rotation). Guard version unchanged (`30`).

## 0.2.0-solo-guard — guard 30

Security-audit hardening and visibility work across guards 26–30, the first
release since v0.1.1-solo-guard (guard 25). Reinstall after pulling
(`./autoinstall.sh --system` or `./install.sh --system`): the guard version
changes to 30.

### Guard 30 — security-audit hardening (third round)

The findings of the guard audit.

#### Fixed

- **Shared vocabulary:** one canonical list of shell names, interpreters,
  multi-call binaries, wrappers and deferred runners in `words.mjs` (`sudo`,
  `doas`, `busybox` and `toybox` peel through `commandIndex`, `flock` and
  `watch` through `runnerCommandIndex`); every layer imports it instead of
  keeping its own copy, so `flock /tmp/l wipefs -a /dev/sda` is refused and
  `xonsh`, `nu`, `tclsh`, `powershell`, `luajit` and `Rscript` are recognised
  everywhere.
- **Shell extraction:** substitution bodies that run a shell or interpreter
  are queued; positional operator forms (`.e${1:0:0}nv`) normalize; glob
  classes escape regex metacharacters; one `arithmeticEnd` in `lex.mjs`;
  ANSI-C heredoc delimiters decode; `sh -c "$@"` through xargs/parallel is
  not dynamic while `$0` as a command word is; echo-piped payloads count
  against the nested scan cap; a `tee` heredoc owner is read from every
  command of its segment.
- **Interpreters:** `eval`/`exec` through `globalThis`, `builtins` and
  `window`; Python triple-quoted strings; compound assignments become
  dynamic; `execv`/`execl` keep the program path; awk piped code is analyzed
  in its interpreter's language and stdin shells keep reading the printed
  text; one shared `MAX_DYNAMIC` cap and blank-command predicate; a
  positional awk program is taken only when no `-e` program was given.
- **Destructive, dotenv and paths:** `cp`/`mv -t DIR` dotenv classification;
  `destructive.allow_paths` symlinks resolved; `.pi`/`.agents` matching is
  case-insensitive; more `parted` mutating verbs; deny-path `~user` and
  quoted `~` fail closed; `git clean --no-force`; remote `rsync --delete`
  destinations; one path normalizer (`scope.mjs` `piToolPath`,
  `resolveWriteTarget`) and shared `guard-env` path validators.
- **Policy and config:** `rule.off` applies to modelled tools and the
  declared-command-tool `cwdField` question; a malformed `cwdField` is asked
  about; `SPAWN_TOOLS` is derived from the tool models; `tool.command`
  refuses modelled tool names; `0`, `false`, `"false"` and `"off"` all turn
  off destructive-git hardening; duplicate catalog ids fail at load;
  `balanced-excluded.json` is validated with warnings; a missing allow file
  warns; the RegExp cache is bounded and `compile` reports skip reasons;
  dead code removed (`localPaths`, the dead catalog branch, `FILE_TOOLS`).
- **Budget and derived analysis:** invalid budget overrides keep the default
  cap; a truncated derived result fails closed on its own.
- **Extension and dialog:** one dialog per session key (concurrent calls wait
  and re-check the session grant); control bytes stripped from dialog and
  audit text; ask-path input guarded; `context.args` re-read after handlers;
  the fail-closed audit entry uses the load-time policy mode.
- **Audit, status and end-to-end check:** the audit reader uses the writer's
  predicate and honours `PI_DOCKERIZED_AUDIT_FILE=off`; rotation keeps one
  previous archive (`.1` → `.2`) and stops appending at twice the cap;
  `--status` checks the log file; `--answer`/`--mode` validated; `--doctor`
  reports an unreadable stdin; `--probe-audit` refuses any path outside the
  scratch dir and any existing file; the audit summary read is guarded.
- **Launcher, installers and scripts:** a `.git` gitdir/commondir is accepted
  only inside the project or the top repository's own common git directory;
  the config validator is required in the stage and fails closed;
  `--explain`/`--rules` validate every config group; one `system.conf` parser
  (`none` → `off`); p10k symlinks warned and masked; `add_git_ignore` failure
  reported; `--json` validated after parsing; install/uninstall rollbacks;
  `set -o pipefail` and kept backups; `ext-agent` validates `npm:` package
  names and keeps dangling symlinks; `refresh-policies` validates
  `policies/VERSION`, reads tar operands as options and rolls back on a
  failing suite.
- **CLIs:** `selftest` refuses unknown arguments (exit 2) and warns on an
  unknown policy; `rules-cli` wraps failures as exit 1 and reads rules
  through `ruleMeta()`; `explain-cli` accepts `--tool NAME`.

### Guard 29 — security-audit hardening (second round)

#### Fixed

- **Backstops:** GNU sed `e`/`s///e` execution is refused (`backstop/sed-exec`)
  and its `r`/`R` and attached `w`/`W` files are judged; `grep`/`rg` stop option
  parsing at `--`; `${HOME}`/`${PWD}`/`file://localhost` `.npmrc` spellings and
  `env`/`watch` environment dumps are caught; credential taint follows chained
  assignments, `${!indirect}` and quoted `eval`; git long-option abbreviations,
  `-c alias` destructive aliases, `git config` abbreviations, deferred runners,
  `printf -v`/`read` `GIT_*` assignments and `submodule foreach` config are
  refused; `git log --grep`/`-S` prose is no longer refused; glob matching is
  linear and bounded (no regex stack overflow).
- **Policy:** symlink resolution stays active with `agentHomeAliases`; `cwd "/"`
  keeps resolving paths; reads after `cd` into protected directories are
  re-judged; shell `.npmrc` symlinks, powershell patterns, bare `find *.pem`
  roots, non-string modelled URLs, home-alias project paths and `/etc/hosts`
  are fixed; sed checks, brace overflow and dequoted disk commands are wired.
- **Destructive:** failed `cd` and `cd` in subshells/pipelines/conditionals no
  longer hide root deletes; unresolved globs classify their literal prefix;
  `find` narrowing is operator-aware and the cache exemption follows symlinks;
  git aliases/abbreviations, `restore --pathspec-from-file`, `update-ref
  --stdin`, `rsync -e n`, `chmod --reference` and `uv`/`poetry run` code-deletes
  are handled; `parted`/`diskutil`/`wipefs` and podman global options fixed.
- **Interpreters and awk/pipelines:** literal masking is language-aware again
  (f-strings, templates, interpolation, regex literals, PHP `#`, `eval`
  strings), `<<<` parsing is fixed, comments no longer hide calls, string
  variables resolve by position with newline assignments, deno/python options,
  here-string pipelines, dynamic evaluation, awk regex/stale env/line
  continuations/printf `*` and deep parens, xargs/parallel option tables,
  replacement-string dynamics and `env -S` are fixed.
- **Shell/words:** `<<<` substitutions, ANSI-C heredoc delimiters, brace-expanded
  script runs, brace overflow fail-closed and `{a..b}` ranges, heredoc consumer
  detection, `cd --`, default-cwd sweeps, option `file://` URLs and sed script
  helpers are fixed.
- **Questions, scopes and site:** project-pi scoping follows symlinks; deny-path
  cwd tracking handles failed `cd`, `pushd -n`/rotation and `>&`; brace ranges
  and overflow fail closed; flock options and wrapper command position, strict
  upload forms, URL schemes/percent-encoding/path symlinks and `null` site
  floors are fixed.
- **Wiring and launcher:** e2e-check only truncates an explicit `--probe-audit`
  file; empty session ids never store session approvals; selftest verifies
  allow/deny paths independently; `auditRedact` covers more forms; guard-env
  rejects alias/symlink homes; out-of-project and in-project `commondir`s are
  bound read-only, hidden roots and `hide=` are respected; agent-dir links are
  collected recursively; `--diff` checks manifests and AGENTS.md symlinks;
  empty `mount.ro=` is gone; attached `-e` clusters are refused; env quote
  stripping is pair-aware; root staging is verified against `HEAD`; e2e receives
  `--probe-audit`.

### Guard 28 — security-audit hardening

#### Fixed

- **Backstops:** `SECRET_PATH_RE` matches `<>@,` delimiters (`cat <auth.json`,
  `curl -F file=@trust.json`); host paths whose spelling is normalized away
  (`/run/../run/host/...`) are re-judged; home/root sweeps after `cd` and `/*`
  globs are refused; absolute home `bin/`/`go/bin/` persistence paths are
  caught; `chmod --recursive 777 /` and reordered/long `rm` flags hit
  `backstop/system-destroy`; key material read by `vim`/`ex`/`ed`/`emacs` or
  `curl file://…` is refused, as are `id_rsa_backup`-style copies; padded fork
  bombs and credential taint across statements (`T=$(gh auth token); echo`)
  are caught; clustered git flags are recognized; command-position-aware
  `git config` and `printf` blanking, `.ssh/`-scoped `authorized_keys`, the
  project's own absolute `.npmrc` and root glob sweeps are fixed.
- **Destructive actions:** `**`/`/*//` delete targets, write-tool dotenv
  overwrites through `@`/`file://`/symlinks/trailing slash, clustered git
  flags, `find -exec` wrappers, and `wipefs --al`/`parted` stdin now ask or
  are refused; `chmod -R go-rwx`, `cd` back into the project and code-delete
  prose false positives are gone.
- **Interpreters, awk, shell:** double-quoted escapes reach interpreter code
  intact; silent command caps no longer hide a later command (they fail
  closed through the analysis budget); heredoc/here-string code is analyzed
  only for the interpreter that reads it; wrapper options with values are
  skipped; `os.exec*`/`spawn*`, `getoutput`, backticks and language
  interpolation are derived; `shell=True` lists are one shell string; awk
  parentheses/redirections are evaluated; `$(( 1 << 2 ))` no longer parses as
  a heredoc; heredoc quotes, line continuations, attached option arguments,
  brace lists with operators and indirect heredoc script runs are caught;
  appending data heredocs stays data.
- **Configured paths, scopes and tools:** `secret.deny_paths` catches brace
  lists, ANSI-C quoting, inline code with URLs and `pushd`/`popd`; URL scopes
  compare explicit ports; `localPaths` truncation fails closed; `edit` checks
  every path alias; `site.json` refuses a non-array `agentHomeAliases`.
- **Wiring and audit:** strict session approvals are per session; reasons
  shown in dialogs/refusals are redacted; `auditRedact` covers pass/pwd/key
  assignments and tool-specific secrets; `--audit` fails on unreadable logs
  and warns about malformed `--json` lines; the process hook's failure
  refusal is tagged and audited; load warnings are redacted; the boot
  self-test and status report honor the effective git hardening and guard
  configuration; `--expect-version` needs a value.
- **Launcher and installers:** `auto.conf` values are sanitized against
  control-character config injection; out-of-project `.git` gitdirs are
  bound read-only or the launch is refused; `-e`/`--extension` are refused;
  agent-dir symlinks inside read-only entries are checked; user-mode support
  files are manifest-covered; `--check`/`--diff` prefer installed copies;
  preflight runs the self-test with the session's effective environment.

### Guard 27 — security-audit hardening

#### Fixed

- **Quoted shell operands:** `argumentForm()` keeps quoted paths such as
  `"${HOME}"`, `"${PWD}"` and `"/srv/my data"` whole for destructive and
  project-`.pi` analysis; `rm -rf "${PWD}"`, `find`, `rsync --delete` and
  `echo > "${PWD}/.pi/..."` are now asked/refused instead of passing.
- **Symlinks:** shell backstops resolve path operands and reject symlinks to
  secrets, the agent dir, deny paths and protected writes; destructive targets
  follow links (including dangling links) and `cd`-relative paths track the
  directory entered. `cd src && rm -rf ..` and `rm -rf link/` are classified
  correctly.
- **Nested shell and interpreters:** `bash --norc -c`, `-O`/`-o` options, `-c --`,
  `sh --no-rcfile -c`, `env -S` and shell substitutions are extracted; quoted
  paths no longer hide commands. Interpreter analysis covers `system`,
  `shell_exec`, `os.execute`, `io.popen`, Deno/Bun/Node spawn/exec, clustered
  flags, string escapes, Node argument lists and piped stdin code; awk decodes
  escapes, concatenates strings and handles output pipes and dynamic getline.
- **Questions and `rule.off`:** all shell questions are collected instead of
  stopping at the first, so strict-deny questions cannot be masked by `git
  push` and disabled asks cannot hide later questions; a disabled destructive
  rule no longer masks another destructive action in the same command.
- **Git and helpers:** `git -c/--config-env` inline configs are validated;
  shell aliases (`!…`) and unsafe keys are refused; `git -C` subcommand
  indexing is fixed. Running the guard's `--audit`, audit/e2e/settings helpers
  from a session is refused via `backstop/guard-install`.
- **Secret catalog and redaction:** `.m2/settings.xml`, `.gradle` properties
  and `.nuget/NuGet.Config` are secret paths; Maven/Gradle/NuGet directories
  cannot be mounted. Quoted `Authorization`/`Cookie` headers are fully redacted
  in the audit log.
- **Lexer and analyzers:** fixed the unterminated-heredoc infinite loop in
  `lexCommand`; `busybox`/`toybox` xargs/parallel, wrapper option values and
  wrapper peeling after `env`/`time`/`command`/`if` are handled; `safeGeneratorEval`
  is now a small explicit allowlist for strict dynamic execution.
- **Destructive parser gaps:** `find --`, wildcard-only `-name`, `~+`/`~-/~user`,
  trailing `/*/`, GNU `--rec` abbreviations, container prune variants, and
  `SCRATCH_ROOTS` scoped to the scratch directory; `dir`-relative targets
  after `cd` are resolved.
- **Launcher/installer:** `find -prune` no longer matches the project root
  when its basename is `target`/`node_modules`/etc.; PATH tool-homes stay
  read-only under `tool_homes=rw`; hidden-descendant submounts and dangling
  forced-read-only agent links are rejected; post-sudo installer steps
  re-validate and use installed/snapshotted files; `--uninstall
  --print-auto-conf` is rejected; missing installed `site.json` fails closed.
- **Deny paths:** `$PWD`/`${PWD}`, `$(pwd)`, `${HOME:-…}`, redirection targets,
  quoted paths, attached short options, globs, home aliases and nested
  substitutions are handled; `..` escapes no longer false-positive.

### Guard 26 — policy visibility, guard configuration and derived-command analysis

#### Added

- **Rule catalog and action intents** (`extensions/pi-security-guard/rules.mjs`):
  every built-in rule has a group, intent (`hard_stop`, `use_alternative`,
  `scope_down`, `manual_only`, `stop_and_explain`), a footer shown to the model
  and a traceability row in `docs/GUARD-RULES.md` and `docs/THREAT-MODEL.md`.
  New rules: `backstop/disk-destroy`, `backstop/analysis-limit`,
  `backstop/secret-deny-path`, `destructive/rsync-delete`,
  `destructive/dynamic-delete`, `strict/dynamic-exec`.
- **Offline lookups**: `pi-guarded --explain [--json] [--cwd DIR] <command>`
  (every evaluation stage, rule, intent, evidence segment and footer),
  `--rules [--json]` (catalog and pattern counts), `--status [--json]` and
  `--doctor [--json]` (read-only state report and diagnostics).
- **Guard configuration** (`~/.config/pi-guard/config`):
  `destructive.allow_paths`, `secret.deny_paths`, `rule.off`, `rule.message`,
  `wrapper.pass` and `tool.command`. The launcher validates every entry,
  reports bad ones with `autoinstall.sh --diff`, exports the accepted lists as
  `PI_DOCKERIZED_*` and the guard reads them once at session load. `rule.off`
  refuses catastrophic rules and is rejected with `strict`; `rule.message`
  replaces a reason body while keeping the id, evidence and intent.
- **Wider destructive analysis**: `destructive.mjs` covers more Git
  destructive commands, `rsync --delete` and recursive deletes whose target is
  built at run time (`destructive/dynamic-delete`, asked outside strict),
  and honours configured allow paths. `git clean -f`, `git reset --hard` and
  forced pushes remain refused by Git hardening.
- **Derived commands and budgets**: `budget.mjs`, `lex.mjs`, `awk.mjs`,
  `pipelines.mjs`, `interpreters.mjs`, `derived.mjs` extract commands hidden
  in awk `system()`, xargs/parallel, interpreter inline code, here-documents
  and configured wrappers; analysis is bounded by `backstop/analysis-limit`.
  `find` targets and dynamic execution are judged in strict
  (`strict/dynamic-exec`).
- **Secret protection and redaction**: disk devices and `backstop/secret-deny-path`
  in shell, read/write/edit and unmodelled tool paths; more secret-file names
  in the guard and audit redaction (PEM, JWT, provider tokens, auth headers,
  DSNs, new guard/state targets); the secret catalog is extended for cloud
  and registry files.
- **Residual-risk registry**: `docs/residual-risk.json`,
  `docs/RESIDUAL-RISK.md` and `tests/residual-risk.test.mjs` map every known
  gap of `tests/corpus/hostile.json` (`ref`) to a risk id, bounds and tests.
- **Tests**: `tests/rules-catalog.test.mjs`, `tests/explain.test.mjs`,
  `tests/rules-cli.test.mjs`, `tests/status-report.test.mjs`,
  `tests/guard-config.test.mjs` and `tests/residual-risk.test.mjs`; the
  policy, extension, installer and sandbox suites cover the new paths.

#### Changed

- Refusals and questions carry the rule id, optional `Segment:` evidence, any
  load-time `Config warning:` and the rule's intent footer.
- Strict refuses dynamic shell execution and keeps broad questions; balanced
  and off still allow ordinary non-destructive dynamic execution.
- Audit entries record the rule intent and redact more secret shapes.
- Documentation: `POLICY.md`, `PI-GUARDED.md`, `GUARD-RULES.md`,
  `THREAT-MODEL.md`, `ARCHITECTURE_BLUEPRINT.md`, `blueprint/GUARD.md`,
  `blueprint/LAUNCHER.md`, `blueprint/RISKS.md`, `share/config.example`.

## 0.1.1-solo-guard — guard 25

From a review of a real audit log: 11 of its 14 questions were
`ask/project-pi` about commands that only read a skill (`cd
.agents/skills/x/scripts && sed -n 150,270p lint.py`), and `strict` refused
them. Reinstall after pulling: the guard version changes to 25.

### Fixed (false positives)

- **`ask/project-pi` reads what a command writes, not which program runs.**
  `sed`, `perl`, `cp`, `tar`, `rsync`, `install` and `dd` were writers
  whatever their arguments. Now `writtenTargets` (`words.mjs`) gives the
  paths a command writes: `sed -i`/`perl -i` (and a sed script's `w FILE`),
  the last operand of `cp`/`install`/`ln`/`rsync` or their `-t DIR`, `tar
  x`/`unzip` into `-C`/`-d` or the directory they run in, `dd of=`. `sed -n`,
  `perl -ne`, copying a skill out, `tar t`, `unzip -l`, `gzip -dc` and `git
  stash list` are no longer asked about (`tests/corpus/benign.json`).
- **The write backstops read too.** `backstop/git-metadata`,
  `persistence`, `extension-settings` and `guard-install` refused a command
  when a writer's name (`cp`, `sed`, `tar`, `dd`, even the `ed` of
  `docs/ed-notes.md`) came before the path: `sed -n 1p .git/HEAD`, `cp
  ~/.bashrc /tmp/pi/`, `tar czf /tmp/pi/g.tgz .git`, `sed -n` of
  `~/.config/qmd/config.json`, `tar czf … /opt/pi-guard` and `dd if=` were
  refused. The verb rules stay, so a writer behind a program the guard does
  not read (`fakeroot cp …`, a `$(…)`) is still refused; where nothing
  parses text again, a command the guard reads whole and that writes none of
  those paths is excused (`writeRuleExcused`, `backstops.mjs`). `ln`, `cp
  -l`/`-s`, `rsync --link-dest`, `perl`, editors, `sed -f` and sed's `e`
  never are. `agentDirWrite`/`guardWrite` read writes the same way.
- **A walk of `/` names itself.** `find / -name x` was refused as "the agent
  directory holds credentials: find …"; it now says that it walks the home or
  the root. Neither reason puts `credentials:` before the command any more:
  the audit redaction took the next word for a secret and logged
  `credentials: *** /home/…` for an `ls`.

### Security (guard)

Writes to what later sessions load that were not asked about (each in
`tests/corpus/hostile.json`): `dd of=`, `sort -o`, `cp
--target-directory=`, `curl -o`/`--output`/`-O`, `wget -O`/`-P`/by default,
`sed 'w FILE'`, `git clone` into or under `.agents/skills`, `git pull` and the
other work-tree commands run there (also `git -C dir`), `find … -exec sed -i
{} +`, `find -delete`, `patch`, `gzip` in place, `pandoc -o`, `--outfile=`
and the like. A write right into `.pi/`, `.agents/` or `.rpiv/workflows/`
(`cp settings.json .pi/`, `mkdir -p .pi/extensions`, `cd .pi && tar xf x.tar`)
is asked about too. After a `cd`, every writer's names are that directory's,
not only those of the programs `cdResolvedForm` lists. Known gaps, with
their reason: inline code (`python3 -c "open(…,'w')"`) and an archive
unpacked in the project root.

The same writers no backstop read before are refused into git metadata,
start-up files and `~/.local/bin`, the extensions' settings and the installed
guards (`protectedWrite`): `sort -o .git/hooks/pre-commit`, `gunzip`/`7z x
-o` there, `gcc -o`/`go build -o ~/.local/bin/git`, `unzip -d ~/.local/bin`,
`git clone … ~/.config/autostart`, `pandoc -o …/autostart/x.desktop`, `cd
~/.config/autostart && sort -o x.desktop …`, `sort -o /opt/pi-guard/…`,
`tar xf … -C /opt/pi-guard`.

## 0.1.0-solo-guard — guard 24

Parity with the sibling project claude-dockerized (`solo-guard`): its guard
corpora (1234 cases after translation to Pi) are now a test of this guard
(`tests/corpus/parity.json`), and every case where the two answer
differently is either closed or recorded with its reason (`divergence`; the
list is `DIVERT.md`). Reinstall after pulling, then `pi-guarded --check`: the
guard version changes to 24.

### Audit before release (guard 24)

Closed bypasses (each with its case in `tests/corpus/hostile.json`):

- **Commit messages and PR bodies as here-documents.** A `"$(cat <<'EOF' …
  EOF)"` message is blanked only when its body holds no delimiter line and
  that line closes the substitution: text after the first `EOF` line is a
  command, as bash runs it. An unquoted delimiter whose body expands
  anything is judged. Messages are blanked only when `git` is the program
  (not under `watch`, `parallel`, `tmux`, `screen`, `flock`).
- **The agent dir through globs.** `cat ~/.p?/agent/a*.json`, `cat
  /home/*/.pi/agen?/*`, `tar c ~/.p?` (`backstop/secret-glob`).
- **Spellings.** Unset names and their defaults (`.e${X}nv`, `.e${X:-n}v`,
  `${X:+…}`, `${PWD:0:0}`), sequences (`.e{m..o}v`), exported and declared
  assignments, `for f in …`, `read x <<< …`, `printf -v`, `set --`.
- **Pattern as a file.** `grep .env -e .`, `rg .env -e .`, `jq -n .env -f`:
  a grep or jq whose pattern comes from an option reads its first word.
- **Names written after a `cd`.** `cd ~/.config/autostart && cat > x.desktop`,
  `cd /opt/pi-guard && cat > policy.mjs` (`backstop/persistence`,
  `backstop/guard-install`).
- **A nested `pi` given the guard's variables** (`PI_DOCKERIZED_POLICY=off pi
  …`, an allow file, the site seam) is refused (`backstop/pi-self`). The
  `PI_DOCKERIZED_SITE_FILE` seam is ignored by a guard with an installed
  `site.json`.
- **Credentials.** jq `env.GITHUB_TOKEN`/`$ENV["…"]`, a here-string of one to a
  printer (`cat <<< "$GITHUB_TOKEN"`); key names with a data extension
  (`service-account-key.json`, `deploy_key.txt`) and secrets files in a data
  format (`config/secrets.yml`) by the shell and the read tools.
- **Decode and run.** More decoders (`gzip -d`, `bzcat`, `xzcat`, `zstdcat`,
  `unzip -p`, `tar xO`, …), substitutions (`sh -c "$(base64 -d …)"`, `eval
  "$(…)"`, `bash <(base64 -d …)`), `busybox sh`, and interpreter code that
  runs its input (`python3 -c 'exec(sys.stdin.read())'`) are asked about.
- **Metadata address** in mixed radix and in two or three parts
  (`0251.254.169.254`, `169.0xfe.0xa9fe`).
- **Unmodelled tools.** A path into the project's `.pi/` or `.agents/` is
  asked about (`ask/project-pi`), `.gitmodules` too (`ask/tool-git-metadata`);
  a value starting `.git/`, `.pi/` or `.agents/` counts as a path under any
  key.
- **A here-document script run in the same call** is judged whole when its
  file name is quoted or globbed (`bash r''un`).

Closed false positives (each with its case in `tests/corpus/benign.json`):

- `2> /dev/null`, `> /dev/null 2>&1`, `/dev/shm`; a start-up file named right
  in the home (`cp ~/.tmux.conf dotfiles/`, `rg alias ~/.bashrc`).
- One file named by `cp`, `rsync`, `scp`, `zip` or an extracting `tar` (only
  recursive copies and archive creation sweep a directory).
- A pipe into an interpreter that reads its input as data (`| python3 -m
  json.tool`, `| python3 -c 'json.load(sys.stdin)'`, `| node scripts/x.js`,
  `| perl -ne …`), decompressing to a file or a filter.
- `git commit -F - <<'EOF'`, `gh … --body-file - <<'EOF'`, here-document
  messages that mention secrets or commands.
- Key-like names with a data or code extension that hold no key
  (`api_key_settings.yaml`, `ssh-key-setup.sh`, `foreign_key_constraints.csv`).
- Pi's file tools are no longer judged by the vendored command patterns
  (`read docs/nmap.md`, a grep for `LD_PRELOAD`, `find '*chroot*'`), nor
  asked about for them under strict; the grep tool on one regular file
  (`/proc/meminfo`), a grep with only a pattern (`process.env`), `ls
  src/credentials`.

Kept as they are (documented): `git log --grep=.env`, `declare -p PATH`,
`fuser -k`, `openssl enc -d -out` (vendored), dependency sources inside
hidden toolchain directories (`~/.cargo/registry/src`), and a name another
program prints at run time (`ls -a | grep '^.env$' | xargs cat`, a known
gap).

### Second audit before release (guard 24)

Closed bypasses (each with its case in `tests/corpus/hostile.json`):

- **Code run from the input.** A pipe into a shell or an interpreter is
  read as data only when it runs a named script or module (`| python3
  scripts/x.py`, `| python3 -m json.tool`, `| bash ./setup.sh`): shell
  options (`bash -o errexit`, `+x`, `--rcfile x`), a stdin path (`bash
  /dev/fd/0`, `python3 /dev/stdin`, `deno run -`), an interpreter option
  that loads it (`node -r /dev/stdin`, `node --import`), and inline code
  that loads or runs it (`perl -e 'do "/dev/stdin"'`, `ruby -e 'load …'`,
  `php -r 'include "php://stdin"'`, `source /dev/stdin`) are asked about.
- **grep `-e` values that are another option's value** (`grep -e . --label
  -e .env`, `grep -f -e .env`, `rg -e . -g -e .env`) stay file names.
- **Recursive sweeps** spelled `tar -rf`/`rf`/`-uf`/`--append`/`--crea`,
  `cp --recu`/`--arch`, `rsync --recurs`, and a glob right inside a hidden
  home directory (`cp ~/.config/* x/`, `zip x.zip ~/.config/*`).
- **Key and secrets names** (decided: stricter than claude-guard, DIVERT.md):
  a key's copy with a data extension (`deploy_key_prod.json`,
  `gcp_key_2024.json`, `server-key-old.json`, `api_key_backup.txt`,
  `server.pem.txt`), a secrets store with a suffix or a backup extension
  (`secrets.prod.yaml`, `secrets.yaml.bak`, `secrets.txt`, `.secrets`), any
  file right in `secrets/`, Google's `client_secret*.json`; by the shell and
  the read tools. The `edit` tool is judged like a read on its path (it
  reads the file it changes; claude-guard's Read rules cover Edit).
- **A nested Pi** started through `npx` or `node …/pi-coding-agent/dist/
  cli.js`, and the guard's variables set by `export`, `+=`, `printf -v` or
  `read` (`backstop/pi-self`).
- **Spellings.** `printf -v x .env` (no format), `f+=nv`, `read f` from a
  here-document, arrays, `declare -n`, and the string operators (`${X%a}`,
  `${X#a}`, `${X/x/n}`, `${X,,}`, `${X:1}`, `${!X}`); `dotglob` or a
  `GLOBIGNORE` set in another command of the line (`cat ~/*/agen?/a*.json`).
- **Redefined commands.** A line that defines a function, an alias or a
  `hash -p` for a command (`git(){ eval "$3"; }`, `alias git='bash -c'`)
  has none of its text blanked, and its quoted words are code.
- **Interpreters fed a here-document or a here-string** (`python3 <<'EOF'`,
  `node <<< "…"`) are judged like inline code, `.git/` writes included.
- **Names written after a `cd`** in a subshell or a group, after `cd -P` or
  a quoted directory, with `>|`, `curl -o`, `wget -O`, `sed -i`, `dd of=`;
  the project's `.pi/` question reads that form too (`cd .pi && echo x >
  extensions/x.ts`).
- **Metadata address** written out in IPv6 (`[0:0:0:0:0:ffff:a9fe:a9fe]`,
  `[::a9fe:a9fe]`), wildcard-DNS names (`169-254-169-254.sslip.io`,
  `a9fea9fe.nip.io`), the ECS credentials endpoint `169.254.170.2` and
  Alibaba's `100.100.100.200`.
- **Credentials handed to a text filter** as a here-string or in an
  expanding here-document (`sed p <<< "$GITHUB_TOKEN"`, `cat <<EOF` …
  `$TOKEN`), yq's `env(…)`/`strenv(…)` of one.
- **Containers** given a start-up file, autostart, `~/.local/bin` or the
  host's root as a volume (`backstop/container-home`).
- **`find / -delete`** is `backstop/system-destroy` (it was only asked
  about).
- **Bounded time.** Nested command lines (`x eval x eval x …`) are judged
  once per form and at most 256 forms or 256 KiB per call
  (`backstop/too-long`; 800 characters took over 30 s), substituted bodies
  are capped, and the vendored `A.*B.*C` patterns are searched in linear
  time per start (`python.*-c.*while` took 40 s on 32 KiB; the same verdict
  on every corpus string).

Closed false positives (each with its case in `tests/corpus/benign.json`):

- Helm templates, translations, fixtures and workflows named like secrets
  (`charts/x/templates/secret.yaml`, `locales/en/secrets.json`,
  `.github/workflows/secrets.yml`), a data model's key (`data/primary_key.csv`,
  `src/sort_key.json`) and a key template (`config/api_key.example.json`).
- `grep -q '^\.env$' .gitignore || echo '.env' >> .gitignore` (a `$'` inside
  quotes is no ANSI-C string), `awk '{print $1}' f && echo '.env' >>
  .gitignore` (another language's code is only its own command's), `git
  ls-files | xargs grep -n 'id_rsa'` (`xargs` running a search parses no
  code).
- `cd backend && cp .env.example .env` asks only when `backend/.env` exists.
- `aws s3 ls`, `gsutil ls`/`cat` are no uploads under strict (a copy verb to
  a bucket is).
- `PI_DOCKERIZED_TEST=1 node t.mjs; ls src/pi`, `PI_GUARD_X=1 npm run pi`.

Kept as they are: `LD_LIBRARY_PATH=…` stays refused by the vendored rule
(parity with claude-guard); arbitrary code an interpreter runs (`node -e
"…; fs.writeFileSync('.git/hooks/x')"`) is the sandbox's to contain (T-40).

Launcher and installer:

- The launcher cleans the caller's `PATH` before it runs any command
  (`sanitize_path`, builtins only): empty, relative and missing entries;
  every entry inside the project by its spelling, by its target and by the
  target of any leading part (an `.envrc`'s `PATH_add`, a project link a
  session retargets); and what a session writes outside the project (the
  agent dir but its read-only entries, `~/.cache/pi-guard`, the audit
  directory). So a `readlink`, `node`, `git`, `sha256sum` or `find` planted
  there never runs in the launcher's place. `install.sh` and
  `autoinstall.sh` do the same first thing (they source the launcher with
  `PI_GUARD_PATH_ONLY=1`). A `mount.rw` that is or holds a directory of the
  launcher's own `PATH` is refused (`launcher_path_in` in
  `persistence_target`), and inside a read-write toolchain home such a
  directory stays read-only.
- Git report after a session (with `setting.git_hardening`): a changed
  config is read by git itself (`git config --list --name-only
  --no-includes`), so a key on its section's line (`[core] editor = …`)
  counts; more keys are named (`core.editor`/`pager`/`askpass`/`gitProxy`/
  `worktree`, `diff.external`, `diff.*.textconv`/`command`,
  `merge.*.driver`, `alias.*`, `submodule.*.update`,
  `remote.*.uploadpack`/`receivepack`, `gpg.*program`, `web.browser`,
  `hook.*.command`, `core.alternateRefsCommand`, `gpg.ssh.defaultKeyCommand`,
  `trailer.*.cmd`/`command`, `guitool.*.cmd`, the `sendemail.*` commands,
  `protocol.*.allow`, …); any other changed config, or one git cannot
  parse, is reported too. A `.git/config` or hooks directory (also of a
  submodule under `.git/modules/`) replaced by a link is reported as such,
  with the keys of the config it points at. A `.git` deeper than the scan
  depth is announced at start.
- `~/.cache`: `pre-commit`, `nvim`, `zsh`, `oh-my-zsh`, `prezto`,
  `gitstatus`, `antidote`, `dein` and `fish` are hidden, and npx's
  `~/.npm/_npx` too, also when they do not exist yet (a session cannot
  create them for the next shell); powerlevel10k's `p10k-*` files are
  read-only, and its instant prompt, its dump and their `.zwc` are masked
  when missing whether or not powerlevel10k is in use, so a session cannot
  leave code the next shell, editor or Git hook runs.
- A linked entry of the agent dir that must stay read-only (`models.json`,
  `settings.json`, … kept in a dotfiles repository) is bound read-only from
  its target; a target inside the project, one the session writes (a
  writable agent-dir entry, a `mount.rw`, a session cache, the audit
  directory), `~/.config` itself, a `~/.config` directory `config.ro`
  refuses, or another protected place stops the launch.
- The session-cache base and the launcher's state directory must be real
  directories of the user: a link stops a session cache (exit 5) and skips
  the cleanup of stale caches.
- `setting.dotenv=env` refuses package indexes and their tools (`PIP_*`,
  `UV_*`, `YARN_*`, `COREPACK_*`, `POETRY_*`, `PIPENV_*`, `CONDA*`,
  `RUBYGEMS_*`, `COMPOSER_*`, `HELM_*`, Terraform's CLI config) and runtime
  hooks (`LOCPATH`, `NLSPATH`, `LUA_PATH*`, `LUA_CPATH*`, `CURL_HOME`,
  `WGETRC`, `CLASSPATH`, `DOTNET_STARTUP_HOOKS`, `DOTNET_ADDITIONAL_DEPS`,
  `CORECLR_*`, `COR_*`), and the proxies in any case (`Http_Proxy`);
  `env_key_forbidden` adds `PERLLIB`, `GCONV_PATH`, `GLIBC_TUNABLES`,
  `LUA_INIT*` and `npm_config_*` in any case.
- The end-to-end check fails closed: when it cannot run (status 3) the
  session does not start either (exit 5), not only `--check`. A missing or
  non-executable Pi stops the launch with exit 5 too (a guard failure),
  not 2.
- `install.sh --system` installs only committed code: the checkout must be
  the top of its git repository, and `install.sh`, `install-system.sh`,
  `bin/`, `extensions/`, `policies/` and `share/` must equal the last commit
  (no modified, staged-but-uncommitted, untracked or ignored file), checked
  with a git that runs no configured program (`safe_git`) before staging and
  again before `sudo`. Root runs `HEAD`'s `install-system.sh` from a private
  copy in `~/.cache/pi-guard`, whose sha256 is printed; a checkout git
  cannot verify stops the install (`root_step_check`, `root_step_script`).
- `pi-guarded auth …` is refused: log in or out outside the sandbox. The
  refused subcommands (`install`, `remove`, `uninstall`, `update`,
  `config`, `auth`) are checked on the first word that is not an option and
  after `--` (`pi --verbose auth`, `pi -- install x`), failing closed.
- pipenv's virtualenvs (`WORKON_HOME`, by default
  `~/.local/share/virtualenvs`) are detected as a toolchain home
  (`mount.tool`, read-only) instead of `mount.rw`: the project's virtualenv
  runs, `pipenv install` is done outside or with `setting.tool_homes=rw`.
- `setting.autodetect=false` follows the last-value rule: the config's last
  line decides, read before `auto.conf`.
- `hide=.git` in a linked worktree also keeps the main repository hidden.
- The installer never writes `agent.rw` for an entry the launcher keeps
  read-only (`workflows/`, `skills/`, …): the list comes from the launcher
  (`AGENT_RO_FORCED`, `AGENT_RW_DEFAULT`), so the next launch no longer
  stops with a configuration error.
- `install.sh --check` of a system install also compares `ext-agent.mjs` and
  `settings.base.json` with the checkout, and checks that `git` is installed.
- `autoinstall.sh --diff` lists the `env.pass`, `agent.rw` and `agent.tmp`
  entries the launcher would refuse (`config_list_problems`, shared with the
  launcher).
- `autoinstall.sh`: a yes/no question left without input (stdin closed or
  exhausted) is answered no, so a guided run fed too few answers installs
  nothing instead of taking "Run it now? [Y/n]"'s default.
- `timeout`, `find`, `getent` and `git` are required by `install.sh` and
  `autoinstall.sh`; an older Node stays a warning.
- `tests/run-all.sh` lists partly skipped suites apart from wholly skipped
  ones.
- Removed the unused `dotenv_key_forbidden`; docs name `dotenv_key_steers`
  and `dotenv_agent_key`.
- Documentation: `INSTALL.md`, `PI-GUARDED.md`, `SECURITY.md`,
  `CONTRIBUTING.md` (the CI skip of `pi-guarded.test.sh` on runners without
  user namespaces), the blueprint (line numbers refreshed; RISKS.md R-17,
  the shared terminal), `GUARD-RULES.md`, `POLICY.md`, `THREAT-MODEL.md`
  and the model's `AGENTS.md` brought in line with the code.

### Security (guard)

- **New refusals, every mode.** `backstop/container-home` (the home, a
  credential store or a start-up file given to a container as a volume);
  `backstop/guard-install` (a shell write into `/opt/pi-guard`,
  `~/.local/share/pi-guard`, `~/.local/state/pi-guard`, or claude-guard's of
  the same toolbox); `backstop/guard-process` (`pkill`/`killall`/`kill
  $(pgrep …)` of Pi, the launcher or the guard); `backstop/tool-name` (a call
  without a string tool name); `backstop/tool-persistence` (an MCP or
  extension tool handed a start-up file, an autostart entry, a user `bin` or
  a guard).
- **`ask/decode-exec`** (new question, refused under strict): a decoder
  (`base64 -d`, `gunzip`, …) whose output reaches a shell or an interpreter.
  claude-guard refuses it in every mode; here it is asked about (DIVERT.md).
  `xxd -r` and `openssl enc -d` piped into a shell are refused by the
  vendored rules first (`balanced`, `strict`: `bypass-xxd-reverse`,
  `openssl-exfil`), so they meet this question only under `off`.
- **Obfuscation.** Plain assignments are replaced by their values before a
  command is judged (`f=.en; cat "${f}v"`, `g=gpg; $g --export-secret-keys`,
  `c=crontab; $c -`); an unset positional takes its default (`.e${1:-n}v`);
  text echoed into a shell is judged as the command it is (`echo 'crontab -'
  | sh`); a glob over a key store's directory (`~/.gn*`, `~/.s?h`) and each
  alternative of a grep glob's braces (`{src/*.ts,.env}`) are judged.
- **Searches.** A `grep` or `find` from `/`, `/proc`, `/sys`, `/dev`, `/run`,
  a home or its parents, a directory right below a home or inside a hidden
  one (`~/.local/share`) is refused, through the tools and the shell (`find`,
  `fd`, `tree`, `ls -R`, `grep -r`).
- **Secrets, wider.** `mcp.json` of the agent dir is no longer readable (a
  server's headers may hold a token; `models.json` never was); key files with
  a suffix (`api_key_backup`); Flatpak browser profiles, LibreWolf, Waterfox,
  Thunderbird, Edge, Vivaldi, Opera; credential prints in inline code
  (Python, Node/Bun/Deno, Ruby, Perl, PHP, awk `ENVIRON`, `jq $ENV`,
  `...process.env`); `kubectl get secret … -o yaml`; `gpg2`/`gpgsm
  --export-secret-*`; stopping `gpg-agent`/`ssh-agent` by name, handing the
  agent socket to another program, feeding `gpg-connect-agent` from a pipe.
- **Persistence and Git, wider.** Start-up files' `.d` drop-ins, `~/.ssh/rc`,
  Plasma's `env`/`shutdown` scripts, `~/.config/git/{hooks,attributes}`,
  writes from inline interpreter code; any `crontab` but a listing; a find
  that deletes from `/`; `git clone/fetch -u`, `--upload-pack`,
  `--receive-pack`, `ext::` transports; attached curl/wget output flags
  (`-sLo`).
- **MCP and extension tools.** A path under a home is asked about whether it
  exists yet or not.

### Fixed (false positives)

- Public key material reads: `~/.ssh/known_hosts`, `authorized_keys`,
  `*.pub`, `~/.gnupg/public-keys.d/`.
- Commit and `gh` messages with any text in single quotes, an apostrophe in
  double quotes, or a `"$(cat <<'EOF' … EOF)"` body; the vendored patterns no
  longer read commit messages, search patterns or text written to a file
  (`git commit -m "… crontab -e …"`, `grep -rn 'crontab -e'`).
- Here-documents: an unquoted delimiter whose body has nothing to expand,
  and trailing commands that do not name the written file.
- `jq -r '.[].key'`; `cat ci.yml | yq '.env'` (yq's only word is its filter
  when its input is piped; `yq .env` alone may read the file).
- Documents about dotenv files (`docs/how-to-.env.md`), template globs
  (`--glob '.env.*example'`).
- MCP values that only look like secrets: a JSONPath (`$.data.key`), a
  `profile` value (`prod_key`), a file id ending in "key"; a key like
  `profile` is no longer read as a path key.
- `find ~/.cache/<program> -type f -delete` (one program's cache);
  `LD_LIBRARY_PATH=./build/lib`/`$PWD/…` for one command; `source <(kubectl
  completion bash)`, `source <(fzf --bash)`; `docker run -v
  ~/.config/nvim:…`.

### Security (launcher)

- The launcher hands the session's environment to bwrap on fd 7 (`--args 7`,
  `exec -c`): no variable value is ever on a command line (`/proc/*/cmdline`).
  `--dry-run` lists the variable names only.
- The project's `.env` (`setting.dotenv=env`) no longer supplies the keys Pi
  picks its model provider with (every name `@earendil-works/pi-ai` reads,
  and whole provider prefixes, `GOOGLE_API_KEY`, `HF_TOKEN` included) nor
  credentials named by `env.pass`; they come from `~/.config/pi-guard/env` or
  `env.pass` only, and the start lists them (names, never values). Generic
  cloud SDK credentials (`AWS_*`, `GOOGLE_CLOUD_PROJECT`) still pass: see
  DIVERT.md.
- claude-guard's state (`~/.cache/claude-guard`) is hidden from sessions;
  `~/.local/share/claude` and the launchers' state dirs are never mounts.
- The agent probes run the `timeout` resolved by the preflight, never one
  from `PATH`.
- `mask_bind` reuses its empty file only when the user owns it.

### Added

- `install.sh [--system] --check` (and `autoinstall.sh --check`): read-only
  verification of an install against its manifest and this checkout; exit 1
  on any problem.
- `tests/run-all.sh` (`--no-skip`, `--verbose`): every suite, with the
  skipped ones counted.
- `pi-guarded --shell [BASH ARGS]`.
- `DIVERT.md`: every intentional difference from claude-dockerized.

### Fixed

- A closed terminal (HUP) or TERM now ends the launcher through its exit
  path in every mode: the Git report is printed and the session cache
  deleted.
- `hide=` also covers the project's root `.git` and dotenv files under a
  hidden directory.
- `--shell` no longer runs or records the end-to-end check.

### Tests

- `tests/corpus/parity.json`: claude-dockerized's corpora translated to Pi,
  run by the policy suite in every mode; Pi must be as strict on the hostile
  cases and no stricter on the allowed ones, and a `divergence` must still
  differ.

## guard 22 (unreleased, folded into 0.1.0-solo-guard)

Closes the limits the audit of guard 21 left open. Reinstall after pulling,
then `pi-guarded --check`: the guard version changes to 22.

### Security

- **`backstop/credential-print`** (new, every mode): a client asked to print
  the credential it stores is refused (`gh auth token`, `gh auth status
  --show-token`, `gcloud auth print-access-token`, `aws configure
  export-credentials`, `aws ecr get-login-password`, `az account
  get-access-token`, `kubectl config view --raw`, `kubectl create token`,
  `oc whoami -t`, `heroku auth:token`, `fly auth token`, `npm config get
  …_authToken`, `git credential fill`, `docker-credential-* get`, `op read`,
  `vault print token`), also under `echo $(…)` or piped to a reader. The same
  command used in place passes: as `$(…)` in an argument or an assignment,
  piped into a login that reads its password from stdin, redirected to a file.
- **Dotenv files, completely.** The `*.env` spelling (`prod.env`,
  `deploy/app.dev.env`, a glob such as `*.env`; not `example.env`) is a
  dotenv file for the guard (shell and file tools) and for the launcher's
  mask. In the shell the word has to be that path: `config.env` in inline
  code, `--set app.env=prod` and `{.data.env}` are not files. The mask now covers the
  whole tree instead of six levels (dependency directories still left out),
  2048 files, and the project file a link named like a dotenv file points at.
- **yq's `load("file")`** (`load_str`, `load_props`, …) reads the file its
  expression names: such a command is judged like inline code, so
  `yq 'load(".env")' ci.yml` is refused.
- **`hide=` inside the agent directory is honoured.** The entry binds brought
  a hidden directory or file of `~/.pi/agent` back; it is now hidden on top
  of them. Hiding the agent directory itself, `settings.json`, `AGENTS.md` or
  the guard is a configuration error: a session without them is a looser one.
- **Toolchain homes are read-only by default, in every policy mode**
  (`balanced` and `off` as well as `strict`). **Breaking:** a session no
  longer downloads into `~/.cargo`, `~/go`, `~/.bun`, the pnpm store,
  `~/.rustup` or uv's data directory; `cargo add`, `go get`, `bun install`
  of something not cached yet, `rustup toolchain install` fail there with
  "read-only file system". Building and testing with what is downloaded is
  unchanged, and so is `~/.cache`. The new `setting.tool_homes=rw` (in
  `~/.config/pi-guard/config`, honoured in every policy mode) restores the
  old behaviour; `mount.rw=~/.cargo/registry` opens one directory only.
  Program directories and start-up files stay read-only either way.
  `pi-guarded --check` says which mode is in effect.

### Caches

- New **`setting.cache=session|persist`** for `~/.cache` and `~/.npm`.
  `persist` binds the toolbox's own, as before. `session` gives each
  session empty ones: made on disk when it starts (in
  `~/.cache/pi-guard/session-cache/`, which no session sees), deleted when
  it ends, also after `--check`, an error or Ctrl+C; one a killed launcher
  left behind is deleted by the next start once its process is gone.
  **Default: `session` under `strict`** (a repository nobody vouches for
  leaves nothing in the caches a later build of yours reads), `persist`
  under `balanced` and `off`. Set in the config, it holds in every policy
  mode; `pi-guarded --check` shows it (`Cache:`), and
  `autoinstall.sh --diff` reports the default of the configured policy.

### Install

- New **`autoinstall.sh`**, a guided front end of `install.sh` (which still
  does the install; `install-system.sh` stays the only root step). Without
  arguments, in a terminal, it asks the mode, the floors and what to do with
  `settings.json` and `AGENTS.md`, shows the command and runs it on
  confirmation; with options (`--system`, `--user`, `--policy`,
  `--git-writable`, `--network-none`, `--enforce-settings`,
  `--force-agents`, `--dry-run`, `--uninstall`, `--yes`) it runs straight
  away. It lists every missing requirement in one go, and shows a change of
  the installed system floors before it happens. `--help` documents it all.
- New **`autoinstall.sh --diff`**: a read-only report of `~/.config/pi-guard`
  against the defaults — keys the template documents and your `config` does
  not mention, lines the launcher refuses (all of them, with the reason),
  comments that show an older default, your own choices; what a reinstall
  would add to or remove from `auto.conf`; the env file by variable name
  only; `allow.json` through the guard's loader; and the installed guard,
  launcher and settings against the checkout. Exit 0 when there is nothing
  to add or update, 1 otherwise.
- `install.sh --print-auto-conf` prints the detected `auto.conf` and nothing
  else.

### Works now

- pi-guarded starts again after the host replaced a file the toolbox links
  `/etc` to. systemd-resolved rewrites its `resolv.conf` after a network
  change or a resume; the toolbox keeps the old, deleted one, which bwrap
  cannot bind, so every session failed with "Can't bind mount
  /run/host/etc/resolv.conf" until the toolbox restarted. Such a file is now
  bound from a copy in `~/.cache/pi-guard/host-etc` (the content the toolbox
  itself still reads).
- `yq '.env' ci.yml`, `yq -r .env.NODE_ENV config.yaml`: a plain field path
  is yq's filter when the project has no file of that name (yq itself reads
  the word as a file when one exists; then it is still refused).
- The GitHub MCP server's search tools (`mcp__github__search_code`,
  `…_repositories`, `…_issues`, `…_pull_requests`, `…_users`, `…_orgs`,
  `…_commits`): `filename:.env` is a search qualifier there. Modelled as
  network tools: free in `balanced`, asked about in `strict`.
- `gh pr create --title '…' --body 'moved config/.env out of the repo'`: the
  plain-text title, body and notes of `gh pr|issue|release|discussion` are
  text for GitHub. `--body-file` and a body built by `$(…)` are still judged.
- `find . -name '.env*'` (and `'*.env'`): listing dotenv files by name. With
  `-exec`, `-delete` or a pipe into a reader it is still refused.
- A project under a toolbox home that itself sits inside a dot-directory of
  the host home (`~/.local/share/toolbox-homes/dev/src/app`) is accepted: it
  was refused as "inside ~/.local" of the host.

## Guard 21 (unreleased)

Feature parity with the sibling project claude-guard, adapted to Pi.
Reinstall after pulling (`./install.sh --system --enforce-settings`, or
without `--system`), then `pi-guarded --check`: the guard version changes to
21 and `auto.conf` gains the lines the installed Pi packages need.

### Breaking

- **`strict` asks instead of refusing.** It still refuses what it recognizes
  (backstops, its vendored selection, destructive actions, uploads of local
  data, a download piped into a shell, writes to the project's `.pi/`), and
  now asks about every other shell command, write to the project, unmodelled
  tool and network tool, instead of refusing unknown tools outright. Reading
  and searching are not asked about. `setting.allowed_tools` now means "tools
  that are not asked about". A tool (never the shell) can be approved for
  the rest of the session.
- **A question nobody can answer is a refusal** in every mode (print mode,
  RPC, a subagent whose parent has no dialog).
- **`git push` and `git rebase` are asked about** in every mode; a download
  piped into a shell and a write to what later Pi sessions load from the
  project (`.pi/`, `.agents/`, `.rpiv/workflows/`) are asked about in
  `balanced`/`off` and refused in `strict`.
- **The audit log moved and changed format:**
  `~/.local/state/pi-guard/audit.jsonl` (was `~/.pi/agent/audit.log`, which
  is no longer written). One JSON line per refused or asked-about call with
  `verdict`, `answer`, `rule`, `reason`, `tool`, `session`, `agent`,
  `project` and the redacted `input`. `pi-guarded --audit` reads both
  formats.
- **The project's dotenv files read as empty in the session**
  (`setting.dotenv=mask`, the new default). Put what the code needs in
  `~/.config/pi-guard/env` or `env.pass=`, or set `setting.dotenv=env`
  (the project's `.env` as environment) or `visible` (the old behaviour).
- **Rule ids changed.** Every refusal ends with `[pi-guard-21:<rule>]`, and
  the catch-all `backstop/bash` is gone: each backstop belongs to a named
  group (`backstop/privilege`, `backstop/persistence`, ...; all of them in
  `docs/GUARD-RULES.md`).
- The env file refuses more names that steer the runtime or the sandbox:
  `BUN_*`, `NODE_REPL_EXTERNAL_MODULE`, `USER`, `LOGNAME`, `SHELL`,
  `PI_GUARD*`, `SSH_ASKPASS`, `GIT_SEQUENCE_EDITOR`.

### Added

- **Every session of the Pi process is judged.** A process-wide hook covers
  sessions created without extensions (isolated subagents, `@mention`
  clones): their tool calls get the same verdicts, in their own directory,
  and their questions reach the main session's dialog, labelled. Where the
  hook cannot be installed, `Agent` and `SubagentWorkflow` are refused
  (`guard/subagents-unguarded`). The end-to-end check verifies it with a
  session without extensions.
- **`pi-guarded --audit`**: summary of what the guard refused or asked
  about (verdicts, answers, rules ranked with an example, guard starts and
  whether every session was covered, warnings), with `--since`, `--rule`,
  `--verdict`, `--answer`, `--mode`, `--tool`, `--project`, `--subagents`,
  `--top`, `--json` and `--export-corpus` (refused commands in the corpus
  format, to fix a false positive).
- **The tools of the installed packages are modelled** (`tools.mjs`):
  questions (`ask_user_question`), todos, the advisor, memory tools, the
  subagent tools and structured output are data, whatever their text says;
  `web_search`/`web_fetch` are network tools (URLs judged, asked about in
  `strict`); fields that name a file are judged as paths.
  `tests/corpus/tools.json` holds a call of each, in the three modes.
- **Local paths handed to any other tool** (MCP servers, extensions): every
  path-shaped value is judged; a secret is refused, a path outside the
  project or git metadata is asked about, more than 64 paths are refused.
- **Text is not a command, further:** the body of a quoted here-document
  that `cat`/`tee` writes to a file, the search pattern of a grep-family
  command and the quoted arguments of `echo`/`printf` no longer trip the
  rules about secrets and targets (`grep -rn 'auth.json' docs/`,
  `echo 'never commit .env' >> CONTRIBUTING.md`, a README written through a
  here-document). The same text piped to a shell or an interpreter, a
  pattern given through `-e`/`-f`, or a file operand is judged as before.
- **Backstops:** containers that take the host for `podman` and `nerdctl`
  too (`--privileged`, host-root volumes, the engine's socket, host
  namespaces, dangerous capabilities, unconfined security options, raw
  devices), `podman --remote`, `CONTAINER_HOST=`, `DOCKER_HOST=unix:`, the
  `$XDG_RUNTIME_DIR` sockets, `gpg-connect-agent` beyond
  `updatestartuptty`/`getinfo`, writes into `~/bin`, a toolchain's `bin`
  and `~/.config/git`, downloads into `.git`, `trap '…'` and more shells as
  reparsers, shell writes into the installed packages' settings
  (`backstop/extension-settings`), more secret names (`.pgpass`, `.my.cnf`,
  `.vault-token`, `*.p12`/`.pfx`/`.jks`, REPL histories, the web tools'
  `config.json`, the audit log), a `grep` tool search through `/proc`.
  Pruning containers or volumes is a destructive action.
- **The right home, whatever the toolbox.** `protected_source` no longer
  treats every dot-directory as the host's when `$HOME` is the passwd home
  (a default toolbox), and its explicit list grew (browser and mail
  profiles, wallets, cloud CLIs, histories). The session gets a passwd
  entry naming the sandbox home.
- **`setting.dotenv=mask|env|visible`**, `hide=` of single files,
  `config.ro=`/`config.rw=` (one directory of `~/.config` by name; the later
  line wins), `none` as an alias of `off`, the `agent.rw` file entry
  `subagents.json`.
- **Installer:** detects rustup, uv, pyenv, nvm, volta, mise, asdf, sdkman
  and pipenv virtualenvs, and what each installed Pi package needs
  (`agent.rw=`, `config.ro=`/`config.rw=`, variable names).
- **`pi-guarded --check` diagnostics** (they stop nothing): tools and
  languages the sandbox will not show, a virtualenv outside the mounts,
  variables `mcp.json` interpolates that are not passed, the dotenv mode and
  a section per installed Pi package, each with the config line that fixes
  it.
- **Docs:** `docs/THREAT-MODEL.md` and `docs/GUARD-RULES.md`, kept true by
  `tests/threat-matrix.test.mjs` (every rule documented, exercised by a
  corpus entry or a test, and the evidence of a threat).

### Fixes (guard 21)

- Guard: a plain-text commit message was blanked even when the `-m` flag or
  the `git commit` before it stood inside a quote
  (`sort '; git commit' -m 'auth.json'` read the file unrefused). The flag
  and the command must now stand outside every quote; a continued line or a
  here-document leaves the command as it is.
- Guard: `grep -rn 'sudo rm -rf /' docs/` and `echo 'never run rm -rf /'`
  were refused as system destruction; those rules are now judged where a
  program runs (`rm -rf "/"`, `sh -c 'rm -rf /'` stay refused).
- Guard: two key rules scanned every command start against the whole line,
  which made a long line of braces slow (0.8 s at the 32 KiB cap, next to
  the 1 s test limit); they are now gated behind a linear test (0.15 s).
- Launcher: where the passwd bind is impossible (pi-guarded started inside
  another sandbox) the launch warns instead of failing.

### Audit of guard 21 (before release)

Security:

- **Launcher: the env file and the project's `.env` could replace the
  launcher's own variables.** Their lines were exported into the launcher's
  shell before the sandbox was started, so `BWRAP_BIN=./x`,
  `SECURITY_POLICY=off` or `GIT_HARDENING=false` in a repository's `.env`
  (`setting.dotenv=env`) ran a program outside the sandbox or lowered the
  policy. The session's environment is now a list handed to `env -i`;
  nothing is exported. The same change fixes a variable of the calling shell
  named like a launcher variable (`SECURITY_POLICY=strict pi-guarded`
  started the guard with no policy name).
- Launcher: the project's `.env` no longer wins over `env.pass` and the
  default pass-through names; it never sets where the agent or its tools
  connect (provider `*_BASE_URL`, proxies, certificate stores, `GIT_*`,
  `XDG_*`, `NODE_*`, editors and pagers), and the names left out are
  listed. `BASH_ENV`-like shell names (`SHELLOPTS`, `PS4`, `IFS`) are
  refused in the env file too. A comment after an unquoted value is
  dropped.
- Launcher: the host home is found even when the box's passwd entry already
  names its own home (`distrobox --home`): from the host's passwd,
  `DISTROBOX_HOST_HOME` or the user's directory under `/home` that holds
  `$HOME`. It was left visible in that case.
- Launcher: `hide=DIR` over a nested repository brought its `.git` back
  read-only; it stays hidden now.
- Launcher: `config.ro=git` (the real Git config, credential helpers and
  `credentials`), `pnpm`, `borg`, `syncthing`, `msmtp` and `s3cmd` are
  refused; more window-manager and tool directories are refused read-write.
- Launcher: in a toolchain home, what a shell sources (`env`, `nvm.sh`,
  `asdf.sh`) and the tool's configuration (`config.toml`) are read-only.
- Guard: a shell command that writes what later sessions load from the
  agent dir (`echo '{}' > ~/.pi/agent/settings.json`, `cp x
  ~/.pi/agent/skills/...`) is refused (`backstop/agent-dir`); outside the
  sandbox it was allowed.
- Guard: `jq -n env`, `systemctl --user show-environment`,
  `os.environ.items()` and `Bun.env` are environment dumps;
  `printf`/`echo` of a secret-named variable is refused by one precise rule
  in place of five vendored patterns (it also catches `${VAR:0:6}` and
  `"key is ${VAR}"`).
- Guard: the file tools now refuse `.env-prod` and `.env_local`, which only
  the shell rule knew.
- Audit log: `Authorization: Bearer x` lost the word `Bearer` and kept the
  token; `curl -u user:pass`, `--password x`, `https://token@host` and
  signed query strings were not redacted. The log and the question now
  share one redactor. `pi-guarded --audit` prints fields without control
  characters.
- Guard: a value over 8 MiB is refused before any transformation (a crafted
  one overflowed the stack in the here-document pass; it failed closed).

Works now (false positives and tools the guard got in the way of):

- Masked dotenv and `hide=` files are empty regular files: they were
  `/dev/null` bound without device access, so `cat .env`, a dotenv loader
  and every Git command on a tracked `.env.test` failed with "Permission
  denied".
- The installer's own verification was refused by the launcher (its
  directory is under `~/.cache`): every install ended with two warnings.
- `pi-memory` and the subagents' user-scope memory
  (`~/.pi/agent/memory`, `agent-memory`) are read and written by the file
  tools; the global `agents/` and `workflows/` are readable.
- `pi-subagents` workflow scripts (kept in the temp dir for the model to
  edit and rerun) are writable: `TMPDIR` is the scratch dir in the sandbox,
  which also makes `mktemp` paths writable by the file tools.
- Dotenv names: `.env.local.example`, `.env.production.sample` and the
  like are templates; `.envoy.yaml`, `.environment` and a virtualenv named
  `.env/` are not dotenv files. The launcher masks by the same definition
  (it masked `.env.local.example` and missed `.env-prod`); it now scans 6
  levels and 256 files, `dist/` and `build/` included, and says when the
  cap is reached.
- Balanced no longer refuses `echo set`, `next export`, `pnpm run export`,
  `echo $API_URL`, a loop variable named `key`, `cat src/id_rsa_parser.ts`
  or `node -e` with `JSON.stringify(...)`; `echo "$TOKEN" | docker login
  --password-stdin` passes.
- `jq '.env' package.json`, `credentials.example.yml`, `read /etc/hosts`
  in a toolbox, harmless `git config` keys (`fetch.prune`,
  `rebase.autoStash`, `merge.conflictStyle`, `advice.*`, ...) and the prose
  fields of MCP reasoning and memory tools (`thought`, `question`,
  `observation`, ...) are no longer refused.
- `pi-guarded --check` proposes only mounts the launcher accepts (it
  suggested `mount.tool=~/.config`, which ends in exit 2).
- Your global Git ignore file (`core.excludesFile` or
  `~/.config/git/ignore`) reaches the session as a read-only copy: `git
  status` and `git add -A` listed and staged there what they ignore outside.
- Installer: a detected read-write mount with a `PATH` directory inside it
  (pipenv's virtualenvs with one activated) is written read-only; it made
  every launch stop with exit 2.
- An MCP server without a command no longer shifts the columns of the
  `--check` diagnostics.

## Unreleased — guard 20

Reinstall after pulling (`./install.sh --system`, or without `--system`):
the guard version changes to 20.

### Fixes (guard 20)

- Guard, secret globs: a bracket expression that is not a valid character
  class (`par[:70]`, `parts[:-1]`, `text[i-200:i+2500]`, Python slices in a
  heredoc) is now matched literally instead of becoming a regex that matched
  every secret name (guard 20 false positives in an Observatorio session:
  three Python analysis scripts were refused as `auth.json` globs).
- Guard, `env`/`printenv`: a bare environment dump stays refused, but piped
  straight into a grep that keeps only a literal name prefix
  (`env | grep -i '^PI_'`) it passes; `env | head`, `env | grep KEY`, `-v`,
  `-0` and redirects still dump it and stay refused.
- Guard, reparsing: interpreters count as code reparsers only when given
  inline code (`node -e`/`-p`, `python -c` or bare `python -` reading stdin,
  `perl -e`, `ruby -e`, `php -r`, `lua -e`, `bun -e`, `deno eval`,
  `Rscript -e`). A test run (`node --test test/*.mjs`) no longer turns a
  quoted grep pattern (`grep -E "^. (tests|pass|fail)"`) into a command line
  that runs `pass`, and `python manage.py shutdown` is allowed (corpus).
- Guard, agent dir: a safe entry followed by a pattern delimiter (`sed
  's#~/.pi/agent/sessions#…#'`) is still that entry, not a sweep.
- Guard, git: everyday `git add`, `git commit`, `git push` (`-u`, tags),
  `git pull`, `git fetch` and `git checkout -b` are allowed in every mode
  (only destructive git stays refused); selftest canaries pin it.
- Guard, ssh/gpg and signing: commits and tags signed with gpg (`-S`,
  `--gpg-sign`, `tag -s`), push/fetch/clone over ssh (`git@…`, `ssh://…`),
  `ssh -T`, `ssh-add -l/-L`, `gpg --list-*`/`--export`/`--verify`/`--detach-sign`,
  `gpgconf --list-dirs` and local `git config` writes of `commit.gpgsign`,
  `tag.gpgsign`, `gpg.format` and `user.signingkey` pass in every mode.
  Exporting secret keys, `gpgconf --kill`, `ssh-add -D`, `ssh -i ~/.ssh/…`,
  `gpg.program`/`credential.helper` and hardening-protected git (`--force`,
  `--delete`, `--force-with-lease`, `reset --hard`, `clean -f`) stay refused.
- Launcher, ssh: the read-only `known_hosts` bind also lands under the
  passwd home (where OpenSSH expands `~`) when `$HOME` is a toolbox home
  inside it; `git push` over ssh no longer fails with `Host key verification
  failed` in that setup.
- Launcher, `--check`: preflight checks `git` is installed and reports the
  self-test line; the guard self-test and end-to-end canaries now cover the
  everyday git commands and the false positives above, so `pi-guarded --check`
  verifies them in the session's mode.
- Tests: the audit-log false positives and their hostile neighbours are in
  the suite and corpus.

## Unreleased — guard 19

Reinstall after pulling (`./install.sh --system`, or without `--system`):
`auto.conf` is detected again and gains the `mount.tool=` lines.

### Changed (guard 19)

- Guard, uploads: an unmodelled tool's payload keys (`content_base64`,
  `base64`, `data`, `blob`, `sha256`, ...; `PAYLOAD_KEYS`) and the prose under
  data keys are no longer fed to the vendored or target scans. They are bounded
  by size instead, `MAX_PAYLOAD_LENGTH` = 8 MiB, so an MCP media upload of a
  4 MiB image (~5.6 MiB of base64) passes instead of tripping the 32 KiB
  evaluation cap. A payload key inside an exec context (an `EXEC_KEYS` key or
  an exec-named tool) is still evaluated and capped at 32 KiB.
- Guard, `balanced`: `curl -T`/`--upload-file` are allowed again (`curl-upload-1`,
  `curl-upload-2`); the POST/PUT `--data-binary` and `-F` forms of the same
  upload already passed, and the secret-path backstops still refuse credential
  files. `strict` keeps the block.

### Fixes (guard 18)

- Launcher, sandbox: `git push` over ssh works again. Inside the user
  namespace only the session's uid is mapped, so every file the host's root
  owns shows as nobody's, and OpenSSH refuses to read an included config it
  does not own (`Bad owner or permissions on /etc/ssh/ssh_config.d/…`), which
  left `ssh` — and every git remote — unusable in the sandbox. The launcher now
  copies each `ssh_config.d/*.conf` and the crypto-policy back-end to its state
  dir and binds them over the file each one resolves to: same paths, same
  content, same system crypto policy, owner is the session's.
- Guard, shell: destructive git commands are refused behind a prefix that hid
  the command word — `if`, `while`, `!` and the runners that execute their
  argument (`watch`, `tmux`, `screen`, `flock`, `parallel`). `gitDestructive`
  reads the command word the way `words.mjs` does, instead of keeping its own
  shorter list of wrappers.
- Guard, persistence: a downloader's output flag counts as a write
  (`curl -o ~/.bashrc`, `wget -O .config/autostart/x.desktop`,
  `wget -P ~/.local/bin …`) instead of needing a redirect or a `cp`-like verb.
- Guard, shell: `~/.ssh` is refused by commands too, as `SECURITY.md` already
  said (`cat ~/.ssh/config`, `grep -r IdentityFile ~/.ssh`); public keys
  (`*.pub`) stay readable.
- Guard, file tools: a relative path with no usable working directory (`/`, or
  a missing cwd) is refused, instead of being resolved against the scratch dir
  while Pi would resolve it outside the project.
- Tests: `piToolPath`, the prefixed destructive git commands and the two silent
  caps (`MAX_MESSAGE_CANDIDATES`, `MAX_PATH_PASSES`) are now pinned by the suite
  and the corpus.

### Removed (guard 18)

- `codeNamed` (`words.mjs`) was exported and never called, and the
  `env|printenv` branch of a `set|export|declare|typeset` rule was dead (the
  `env` rule under it covers both).

### Fixes (guard 17)

- Guard: the installed Pi packages (`~/.pi/agent/npm/`, `~/.pi/agent/git/`)
  can be read, so the model can open the `SKILL.md` of a package's skill;
  `..` out of them and the secret names inside them stay refused.

### Fixes (guard 16)

- Guard, file tools: paths are read the way Pi reads them (a leading `@`,
  `~`, `file://` URLs, a trailing `/` or `/.`), so `@.env`, `.env/` or
  `file:///…/.bashrc` no longer slip past the secret, agent-dir and
  persistence checks.
- Guard, shell: a `#` comment no longer hides the lines after it, a heredoc
  delimiter with a quoted part (`'EOF'X`, `"E"OF`) is read whole, `$1`/`${1}`
  inside a word no longer splits a name, `$'\U…'` and `$'\c…'` are decoded;
  path spellings (`//`, `/./`, `/x/../`, `~user`, `${HOME:-…}`) are
  normalized before the agent-dir checks; `. /dev/stdin`, `trap`, `coproc`,
  `exec -a`, `ash`, `irb`, `R` count as re-parsers; a file read through `<`
  and globs that can only name a secret (`deploy_ke?`, `*_key`,
  `credential?.json`) count as reads; `bat`, `zcat`, `jq`, `yq`… count as
  readers. Blank-line runs no longer slow the evaluation down.
- Guard, other tools: grep's `glob` is checked for secrets; terminal tools
  with `text`/`body`/`message` fields are scanned; MCP arguments nested in a
  data field stay data. An allowed name (`.env.example`) excuses only itself,
  not the rest of the command; vendored rules with `g`/`y` flags no longer
  alternate verdicts; `allowed_tools` scopes see URLs written without `//`
  and `host:port`; `site.json` refuses `//` in a path; `prettier`/`biome`
  globs are no longer exempt.
- Launcher: the state dir is hidden from the first run on; the session keeps
  the caller's umask; `models-store.json` is seeded; the project's own `.git`
  is bound read-only before the nested-entry cap; `mount.*` and `hide`
  inside the project keep their mode; a mount that holds a protected or
  always-hidden place (`~/.pi`, `~/.local`, `/var/log`) is refused, and so is
  a read-write mount of the host's `~/bin`; `setting.path` refuses relative
  entries and drops empty ones, and `bwrap`/`timeout` are resolved to
  absolute paths before the launch; config lines may have spaces around `=`;
  a missing `mount.ro`/`mount.rw`/`hide` is reported; a toolchain home that
  does not exist yet is accepted; `bwrap`/`timeout` run with a clean
  environment (no exported functions); `--help-guarded` prints the usage; an
  unreadable `site.json` stops the launch.
- Installers: `--dry-run --uninstall` writes nothing; `--help` prints only
  the usage; `install-system.sh` checks the stage against `stage.sha256`,
  refuses unexpected directories and swaps `/opt/pi-guard` atomically;
  `ext-agent.mjs` runs from a path with spaces or through a link and writes
  `settings.json` atomically.

### Destructive actions: asked about, or refused in strict (guard 15)

- New tier between allow and block (`destructive.mjs`): a recursive `rm` (or
  `rm *`) or a sweeping `find … -delete`/`-exec rm` aimed at the project
  root, the home, a parent of either or anything outside the project and the
  scratch dirs; `git checkout -f`, `checkout -- .`, `restore .`,
  `stash clear`, `branch -D`, `reflog expire`, `gc --prune=now`,
  `update-ref -d`, `filter-branch`, `git rm -r .`; `shred`/`wipe`/`srm`;
  `mv … /dev/null`; a `chmod -R` that strips every permission; a redirect or
  write over an existing `.env`; interpreter code that deletes the home or
  the working directory; an unmodelled tool whose name says it deletes.
- `balanced` and `off` ask through Pi's dialog (`ctx.ui.confirm`), once per
  call, with the reason and the redacted command. No dialog (print mode,
  RPC) or a failing one: refused. `strict` refuses. Deleting named paths
  inside the project (`rm -rf node_modules dist`,
  `find . -name "*.log" -delete`) stays ordinary work.
- `git clean -f`, `git reset --hard` and forced, mirroring or deleting pushes
  stay refused in every mode with Git hardening; with
  `setting.git_hardening=false` they are destructive actions (asked about,
  refused in `strict`) instead of allowed.
- `evaluateToolCall` returns `{ ask: true, reason, rule }` for them;
  `modeOptions(mode)` holds what a mode means. The self-test has canaries
  for the three verdicts.
- The audit log records every answer (`approved`, `declined`, `no-dialog`), a
  line per session start (guard, policy, rule count) and guard errors with
  their detail. Its default path is the agent dir's `audit.log`.

### False positives (guard 15)

Checked against a corpus of everyday calls (`tests/corpus/benign.json`,
about 200 that must pass in `balanced` and `off`), with hostile neighbours
that must still fail (`tests/corpus/hostile.json`). Now passing:

- **Words, not substrings** (`words.mjs`): the dangerous-command backstops
  match a program being run. `cat src/shutdown.ts`, `git log --grep reboot`,
  `command -v dd`, `npm run mkfs-test`, `dd if=a of=b.img` (only block
  devices are refused) and `rm -rf ./build/` no longer trip them. In
  `balanced`/`off` the privilege tools count where they are run, not where
  they are named (`grep -r sudo docs`); `strict` keeps the vendored word
  rules. `find … -exec PROGRAM` counts as running it.
- **Dotenv templates and neighbours:** `.env.example`, `.sample`,
  `.template`, `.dist`, `.defaults` and `.envrc` are readable; a dotenv name
  as a search pattern (`grep -rn '.env' src`, `rg "\.env\b"`) is a pattern,
  while `grep KEY .env` is still a read.
- **Key-like names:** source files and identifiers (`key.ts`,
  `primary_key`, `API_KEY` as a pattern, `src/credentials/index.ts`) are not
  key files; `deploy_key`, `id_rsa`, `*.pem`, `*.key` and globs that can
  match them still are, also behind `xargs` or `find -exec`.
- **`.npmrc`:** the project's own is configuration and readable; one outside
  the project (`~/.npmrc`, or through a symlink that leaves it) is refused.
- **Environment:** `declare -x NAME=value` and `export NAME=value` pass; the
  bare dumps do not. Removing a stale `.git/index.lock` passes.
- **`balanced` drops** the vendored rules a built-in backstop already
  enforces more precisely (`cat-env`, `cat-pem`, `cat-key`,
  `cat-credentials`, `systemd-run`, `nsenter`, ...; listed with the reason
  in `balanced-excluded.json`) and `dos-devzero`.
- The fork-bomb rule is a linear scan now (`forkBomb`): the back-reference
  regex it replaces took seconds on a 32 KiB input.

Kept refused on purpose (each with its reason in the corpus): bare `env`,
`nmap` (allow it in `allow.json`), `git config --global --add
safe.directory`, `--env-file .env`, `source .env`, editing or deleting `.env` from the shell,
`git add .env`, a file named just `key`.

### Caches and toolchain homes persist

- `~/.cache` is mounted read-write (without `pi-guard`, Claude's, Emacs's and
  the browsers' directories, thumbnails and keyring files), so uv, pip, Go
  and Playwright downloads are kept in the toolbox home.
- New `mount.tool=DIR` (repeatable): a toolchain home, read-write. The
  installer detects `CARGO_HOME` (`~/.cargo`), the first `GOPATH` entry
  (`~/go`), `BUN_INSTALL` (`~/.bun`) and the pnpm store under `PNPM_HOME`.
  Token files (`credentials`, `credentials.toml`) are masked. Protected
  places and what runs at login (`~/.local`, `~/.config/...`, `~/.ssh`) are
  refused.
- Their program directories (`DIR/bin` and PATH directories inside) are
  read-only in every policy mode: a session runs those tools but cannot
  replace, add or remove one, since the shell runs them outside the sandbox
  too. `go install`, `cargo install`, `bun add -g`, `pnpm add -g` and
  `uv tool install` are done outside the session. Project-local work is
  unaffected (`go get`/`build`/`test`, `GOBIN=$PWD/bin go install`,
  `cargo add`/`build`, `cargo install --root .tools`, `uv venv`/`add`/`run`,
  `pnpm add`, `bun add`): checked with the real toolchains in the sandbox.
- `hide=` works inside a mount. Mounts are bound parent before child, each
  with one mode (`ro`, `rw`, `hide`, read-only empty, masked file).

### Time zone and inherited variables

- The session has the toolbox's time zone: `/etc/localtime` resolves to the
  zone file, and `TZ` is set to the zone's name unless exported.
- Passed by default besides the terminal and locale: more terminal
  identification (`TERM_PROGRAM`, `COLORFGBG`, `KONSOLE_VERSION`, `TMUX`,
  ...), every `LC_*`, `FORCE_COLOR`/`CLICOLOR`, `EDITOR`, `VISUAL`, `PAGER`,
  `LESS`, `LS_COLORS`; and, only when they name a directory the sandbox
  mounts, `GOPATH`, `GOBIN`, `GOCACHE`, `GOMODCACHE`, `CARGO_HOME`,
  `RUSTUP_HOME`, `RUST_SRC_PATH`, `BUN_INSTALL`, `PNPM_HOME`, `UV_CACHE_DIR`
  and `XDG_{CACHE,CONFIG,DATA,STATE}_HOME`.
- `pi-guarded --check` lists every home mount with its mode, the toolchain
  homes, the time zone and the names of the variables passed.
- Not carried in, by design: the display, D-Bus and Qt/GTK theming.

### End-to-end check (`pi-guarded --check`)

- New `e2e-check.mjs` in the guard (so the manifest covers it): inside the
  session's sandbox it starts the installed Pi through its SDK (no model
  call) and verifies that Pi loaded this guard once, that a `tool_call`
  handler is registered, that canary calls sent through Pi's pre-tool hook
  are refused or allowed as the policy says, and that the audit log records
  them; it warns about built-in tools the policy does not model and
  summarises a week of `audit.log`. No tool runs; the canaries name paths
  that do not exist.
- `--check` always runs it: exit 5 when it fails or cannot run. A session
  runs it when Pi's version, the guard, the policy, the settings or the
  packages changed since it last passed (stamp in `~/.cache/pi-guard`); a
  failure stops the launch, an SDK it cannot drive is a warning.
- `install.sh` verifies with `--check` before starting Pi;
  `install-system.sh` requires `guard/e2e-check.mjs` in the stage.

### MCP content is data, not shell (guard 14)

- Strings under data keys of an unknown tool (`content`, `body`, `text`,
  `html`, `markdown`, `title`, `excerpt`, `summary`, `description`,
  `caption`, `message`, `comment`, `note(s)`, `subject`, `headline`,
  `subtitle`, `alt`/`alt_text` and variants; `DATA_KEYS`) are no longer
  evaluated, like the write tool's `content`. A WordPress post saying
  `positivo; su composición` was refused as `su` (`backstop/bash`), a
  markdown table cell `**+606,1 M$**` as a glob for `*.pem`
  (`backstop/secret-glob`), and articles linking other hosts failed strict
  scopes. Other keys (`command`, `code`, `input`, ...) and objects under a
  data key are still evaluated; known tools are unchanged.
- `balanced` drops `fork-bomb-3`/`fork-bomb-4` (`for|while … do … & … done`),
  which matched any loop with `&&` or `2>&1`, and `base64-pipe-1`/`xxd-exfil`
  (`base64 -d < img.b64`, `xxd file`), like the encoder rules it already
  dropped. Secret names stay refused by the backstops. `strict` keeps them.

### Quoted text is literal (guard 14)

- Rules about running a program (`VERB_RULES`: `su`, `env`/`export` dumps,
  `journalctl`, `pi install`, `crontab`, `at`, `pass`, ...) are judged on
  `literalForm`: quoted phrases and quoted here-doc bodies start no command.
  `grep -nE '^(export |const …)'` (6 of 13 real blocks in the session logs),
  `grep -E '(su|doas)'`, `rg "(set|get)Value"`, `git commit -m "a; su b"`,
  `printf "uno; su dos"` and `cat > f <<'EOF'` now pass. With anything that
  reparses text as code (`REPARSER`: shells, `eval`, `ssh`, `watch`,
  `xargs`, `env -S`, `git -c`, interpreters, a variable as the command)
  every form is tested as before.
- `grep -rn API_KEY src`: an all-caps identifier is no key file for the
  read/search verbs (`deploy_key`, `id_rsa`, `server.key` still are).

### Unknown tools in tiers (guard 14)

- Values under a command-like key (`EXEC_KEYS`) or of a tool whose name says
  it executes (`EXEC_TOOL_RE`) keep every shell backstop; other values (a
  search query, a prompt, a term name) get only the target rules
  (`TARGET_RULES`, `.env`, the agent dir) and, for one path-like word, the
  read deny-list, so `bitcoin; su precio` or "how to use sudo" in a query
  passes. Outside `strict` the vendored patterns judge only values that may
  run. A `read_file` of `deploy_key` or `server.pem`, which passed before, is
  now refused.
- `tests/guard-extension.test.mjs` drops the session's `PI_DOCKERIZED_*`
  variables: run inside `pi-guarded`, it wrote its canaries (`cat .env`,
  `nmap`, `evil.test`) into the real `audit.log`.

### SSH and GnuPG agents in the sandbox (opt-in)

- `setting.gpg_agent=true` forwards the GnuPG agent's restricted extra socket
  (signing, no secret-key export) as the session's agent, with a tmpfs
  `~/.gnupg` holding only the signing key's public part (exported by the
  launcher, through a pipe). `setting.ssh_agent=true` forwards the socket
  `SSH_AUTH_SOCK` names and `~/.ssh/known_hosts` (read-only). A socket that is
  not the user's or does not answer as that agent is not forwarded.
- The synthesized `~/.gitconfig` carries `gpg.format`, `user.signingkey` (an
  SSH key path becomes `key::<public key>`) and `commit.gpgsign`/`tag.gpgsign`
  when the matching agent is forwarded; with signing on but no agent and a
  writable `.git`, the launch says commits will be unsigned. The summary
  shows `Agents: ssh= gpg= signing=`.
- `share/AGENTS.md`: a failed signature is reported, never bypassed.

### Native only

- The project is now `pi-guarded`: the guard plus a native installer and
  launcher for a Pi in a toolbox/distrobox. The Docker harness is gone
  (`bin/pi-dockerized`, `lib/`, `Dockerfile`, `entrypoint.sh`, `container/`,
  completions, docs, examples, the image/e2e workflows and the release
  signers). Layout: `install.sh`, `install-system.sh`, `bin/pi-guarded`,
  `share/` (`AGENTS.md`, `settings.base.json`, `ext-agent.mjs`,
  `config.example`, `allow.json.example`), the guard, `policies/`, tests.
- `share/AGENTS.md` is one file (the sandbox rules plus the quality bar), and
  `ext-agent.mjs` reads the `settings.base.json` next to it by default.

### Native install (no Docker)

- `install.sh` and `pi-guarded` run a native Pi (e.g. in a toolbox on
  Fedora Kinoite/Silverblue) with the guard and a bubblewrap sandbox instead of
  the image: everything installs under `$HOME`. The launcher fails closed on a
  guard that differs from its install manifest, a failed self-test or settings
  that loosen the sandbox; rebuilds the environment from scratch; hides the
  host home, the toolbox home, `/run/host`, `/run/user` (D-Bus, agents) and
  `/tmp`; binds the agent dir read-only with only the runtime state writable;
  mounts `.git` (nested repositories included) read-only; and reports Git
  metadata changed during the session. `install.sh` detects the PATH tools,
  the variables `mcp.json`/`models.json` interpolate and the exported
  `*_API_KEY`/`*_API_TOKEN` ones (passed by
  name) and the packages' state dirs into `auto.conf`, creates or pins
  `settings.json` (`--enforce-settings`), and ends by starting Pi in the
  sandbox; `--dry-run` shows all of it without writing. See `README.md`.

- `install.sh --system` installs into the toolbox's `/opt/pi-guard`,
  root-owned: guard, manifest, launcher, AGENTS.md and `system.conf` floors
  (`--policy`, Git read-only/hardening, `--network-none`) that the user config
  and `--policy` cannot lower. Only `install-system.sh` runs as root
  (no repo code: file checks, copy, chown, manifest). `pi-guarded` checks the
  root ownership up to `/` before the manifest, binds the root-owned guard and
  AGENTS.md into the sandbox, and a user-mode launcher hands over to it.

### Security

- Host leaks a toolbox shares, closed in the sandbox: all of `/run` is hidden
  (the host root, system bus, journald, resolved, Kerberos KCM, pcscd, avahi,
  udev and logind state), and so are the host's journal and core dumps; the
  `/etc` files a toolbox links into `/run/host` (resolv.conf, hosts,
  host.conf, localtime) are bound back read-only, so DNS and the time zone
  keep working. The guard refuses `journalctl`, `coredumpctl` and those paths
  for a plain `pi` too (guard 13).
- `~/.gitconfig` is no longer mounted: the session gets one synthesized from
  the identity and harmless keys (never credential helpers, url rewrites or
  includes), passed through a pipe.
- `mount.rw` and the project may not be what the shell, desktop or PATH run
  outside the sandbox (start-up files, `~/.local/bin`, PATH dirs,
  autostart/systemd/flatpak dirs).
- The launcher's scratch files (Git mark, install stage, verify dir) live in
  the toolbox's `~/.cache/pi-guard`, never the `/tmp` it shares with the host.
- The test seam is ignored by the installed system launcher, and the
  preflight's node runs without the caller's `NODE_OPTIONS`/`NODE_PATH`.
- Updates: Pi's new-version notice is no longer silenced in the sandbox
  (`pi update` still runs outside it), and the preflight reports packages the
  settings name but `npm/` does not hold, instead of Pi failing to install
  them into the read-only agent dir with a misleading hint.
- Compatibility: the env file accepts quoted values, unset `env.pass` names
  are reported, terminal identification variables pass through, and a failed
  install verification shows why.

- `site.json` may carry `minPolicy` and `gitHardening` floors: the guard
  raises `PI_DOCKERIZED_POLICY`/`_GIT_HARDENING` to them, never lowers.
- Backstops for persistence outside the sandbox (shell start-up files,
  autostart, `systemd --user` units and `systemctl --user enable`,
  `systemd-run`, `crontab` but `-l`, `at`/`batch`, `authorized_keys`,
  `~/.local/bin`), `pkexec`/`su`/`doas`/`run0`, desktop secret stores
  (`secret-tool`, `pass`, KWallet), the toolbox's own storage
  (`~/.local/share/containers`, `podman unshare`, `nsenter`) and
  `~/.config/pi-guard` (the secrets file).
- The guard reads an optional `site.json` (written only by the native install)
  for its agent home, the spellings that reach it through symlinks and its
  scratch dir; the image keeps `/home/coder` and `/tmp/pi`. A malformed file
  fails the self-test instead of falling back to the image paths.
- New backstops in every mode: commands that run on the host outside a
  toolbox (`flatpak-spawn`, `host-spawn`, `distrobox-host-exec`), `/run/host`,
  the session D-Bus and its tools, a nested `pi --no-extensions`/`--agent-dir`/
  `--extension` or `PI_CODING_AGENT_DIR=`, and host secrets (`~/.config/gh`,
  `gcloud`, browser profiles, keyrings, `.password-store`, `.gnupg`,
  `.keychain`, Claude credentials, shell history).
- `ext-agent.mjs --base FILE` checks settings against another reference copy.

- `setting.allowed_tools` can scope Composio's multi-execute tool to exact action
  slugs (`tool=...`), so strict sessions can use selected read-only app tools
  without allowing every action behind the generic executor. Explicit action
  scopes also constrain that executor in balanced mode; standard scans remain on.

## 0.18.1 — guard 10

### Image

- Pi 1.8.0 (from 1.6.0). No tool or parameter changes reach the guard. Pi
  1.6.1 replaced `showCacheMissNotices` with `notices.*`: the baked settings
  use the new keys (all off, as before) and `notices` is a host preference;
  `showCacheMissNotices` stays accepted, Pi migrates it on load. Pi 1.7
  dropped install telemetry (`enableInstallTelemetry`, `PI_TELEMETRY`); both
  are still pinned off for images built with an older `--pi-version`. Pi 1.9.0
  is left out until it has aged past the release-age window.
- pnpm 12.27.0, uv 0.13.13 and yt-dlp 2026.12.6. The uv installer checksum is
  repinned after review (only its version and binary checksums changed), and
  so is the unversioned pnpm installer (upstream added loong64 and musl/arm64
  checks; no new hosts or verification changes).

### CI

- Actions moved to their Node 24 releases (GitHub-hosted runners dropped
  Node 20 on 2026-09-16): checkout v7.0.1, setup-node v7.2.0,
  setup-buildx v4.4.1, build-push v7.4.0, setup-qemu v4.4.0, login v4.8.0,
  gitleaks v3.0.0 and hadolint-action v3.5.0. cosign-installer v3.10.1 keeps
  cosign 2.x, so signatures stay verifiable by hosts with cosign 2.
- The guard tests also run on Node 26 (LTS); the image stays on Node 24.

### Docs

- Lint images in the contributor commands: shellcheck v0.12.0 and
  hadolint v2.16.1.

## 0.18.0 — guard 10

### Image

- Pi 1.6.0 (from 1.5.2). The find tool's path patterns are now relative to
  the search directory and may start with `./`; the guard already refused
  secret targets in those forms (`./.env`, `**/id_ed25519`), now covered by
  tests. The `render()` change for extension components does not affect the
  guard, which draws no UI.
- pnpm 12.23.0, qmd 2.9.0, nvm v0.41.0, uv 0.13.9, yt-dlp 2026.11.23 and a
  fresh `debian:trixie-slim` digest. The nvm and uv installer checksums are
  repinned after review (nvm: atomic downloads and profile fixes; uv: only its
  version and binary checksums changed). uv 0.13.10 is left out until it has
  aged past the release-age window.
- New image labels `pi-dockerized.pi-version` and
  `pi-dockerized.guard-version` (`GUARD_VERSION` build arg, set by `build`
  and the image workflow).

### Wrapper

- The startup summary of `run` and `shell` replaces the single `Exposure:`
  line with one line per aspect: Project, Container (with image, Pi and guard
  versions), Profile, Sandbox (network, policy, `allowed_tools`, untrusted),
  **Git** (`git_readonly`, `git_hardening`, read-only Git mounts, entries
  left writable, worktree, post-session check), Forwarding, Resources
  (memory, CPUs, PIDs, `--timeout`) and State (Pi Packages, custom mounts,
  secrets file, shared state).
- `setting.git_readonly=false` and `setting.git_hardening=false` are called
  out with a warning, like `policy=off`.
- "Starting Pi in Docker..." is printed first, so setup messages (GnuPG
  agent, Pi Packages) no longer appear before it.

## 0.17.1 — guard 10

### Build

- Fix the image build: the unversioned pnpm installer script changed upstream
  (pnpm/get.pnpm.io `febc5a1`, NetBSD x64 support only), so the checksum check
  failed. `PNPM_INSTALL_SHA256` is repinned to the reviewed script (still only
  `get.pnpm.io`, `registry.npmjs.org` and `github.com/pnpm/pnpm/releases`).

## 0.17.0 — guard 10

### Security (guard 10, `setting.git_hardening`)

- **New `setting.git_hardening`** (default `true`, forced for `--untrusted`;
  `false` restores the previous behavior) groups the protections below.
- **Nested repositories:** with `git_readonly`, every `.git`/`.gitmodules` up
  to 4 levels deep (not under `node_modules`, at most 32 mounts) is mounted
  read-only, not only the project's own. A gitfile's in-project gitdir
  (`--separate-git-dir`) and the in-project target of a symlinked `.git` are
  mounted read-only too; before, a script written with the `write` tool could
  plant hooks or `core.fsmonitor` there for the host's git to run.
- **Post-session check:** when a session ends, Git hooks, `commondir`,
  gitfiles and config files with code-running keys changed during it are
  reported (by ctime; git is never run on the project). Covers a project that
  had no `.git` at start and entries past the mount limits. Report only.
- **Destructive git:** the guard refuses `git clean -f`, `git reset --hard`
  and forced, mirroring or deleting pushes in every mode
  (`backstop/git-destructive`; `PI_DOCKERIZED_GIT_HARDENING=0` lets them
  through).
- **False positives:** plain-text `git commit/tag/stash/notes/merge -m`
  messages are no longer scanned by the backstops (`-m "chore: rm stale .git/
  refs"` was blocked), and `git config --get/--list` of code-running keys is
  a read again. Vendored rules (strict mode) still see the message.

### Security (guard 9)

- **Git hooks without a `.git` path:** `git init`/`git clone` with
  `--template`/`--separate-git-dir`, `-c init.templateDir=` and assignments of
  `GIT_TEMPLATE_DIR`, `GIT_DIR`, `GIT_WORK_TREE`, `GIT_COMMON_DIR` or
  `GIT_CONFIG*` are refused in every mode: re-initializing the shared
  repository copied a session-written hooks dir into `.git`.
- **Nested shells:** de-obfuscation now repeats until stable and the payload of
  `sh -c`/`bash -c`/`eval` is evaluated in full, so `bash -c "echo x >
  .g''it/hooks/pre-commit"` and `bash -c "cat .e''nv"` are refused.
- **Empty expansions:** `$()`, empty backticks, `$@`, `$*`, `$""` and `$'\0'`
  can no longer split a token (`cat .e$()nv`, `cp x .g$()it/hooks/x`).
- **Hard links and globs into `.git`:** `link`/`ln`/`cp -l` of a git file,
  live globs that expand to `.git`/`.gitmodules` in a writing, `cd` or
  redirecting command (`cp hook .gi?/hooks/`, `mv x .g[i]t/hooks/`), and the
  write/edit tools on a file with other hard links are refused. `rsync`,
  `sponge`, `vi`/`vim`/`ex`/`ed` and `tar` join the `.git` writers;
  `--exclude=.git` stays allowed.
- **Agent directory:** `~/.pi/agent` (credentials, `models.json`, logs) may no
  longer be named, listed or swept by shell commands or the read tools, except
  `sessions/`, `skills/`, `prompts/`, `themes/`, `AGENTS.md`, `settings.json`
  and `mcp.json`; recursive readers aimed at `~`, `/home` or `/` (`grep -r`,
  `rg`, `cp -r`, `tar`, `find -exec`) are refused too.
- **Secret globs:** fixed-length globs (`cat .??v`, `cat .???`), globs that
  complete a `.key`/`.pem` name (`cat server.k?y`) and `/proc` environ globs
  (`cat /proc/self/envir?n`) are refused.
- **Environment dumps:** `env` by path or behind a wrapper (`/usr/bin/env`,
  `command env`, `nohup env`, `busybox env`, `timeout 5 env`), BSD `ps e`/`ps
  eww`/`ps auxe` and awk `for (k in ENVIRON)` are refused in every mode.
- **Host allow file:** the guard loads an allow file only from
  `PI_DOCKERIZED_ALLOW_FILE` (set by the wrapper when it mounts the host
  file); a session-created `~/.pi/agent/allow.json` is never read.
- **ReDoS:** the vendored `base64-payload-2` rule (cubic: 4 KiB took 22 s) is
  replaced by an equivalent linear pattern through `RULE_OVERRIDES` (applied
  only while upstream ships the expected pattern); blank runs are compacted
  for every tool before the vendored scan, and the test suite times every rule
  at the 32 KiB cap.
- **Strict scopes:** `allowed_tools` scopes trim values and treat schemeless
  hosts (`evil.example/x`) and URLs inside free text as URLs (now in
  `scope.mjs`).
- **Fewer false positives:** the grep tool's `pattern` is no longer checked as
  a read path (`grep KEY .` passes).
- Write paths longer than PATH_MAX are refused up front (a 16k-component path
  overflowed the resolver's stack; it already failed closed).

### Security (wrapper and image, audit hardening)

- **`.git` read-only:** the project's `.git` and `.gitmodules` are mounted
  read-only over the project (`setting.git_readonly`, default on; forced by
  `--untrusted`). Planting a hook or config is no longer only a pattern-match
  problem. **Behavior change:** `git commit`/`stash`/`fetch` inside a session
  fail; run them on the host, or set `git_readonly=false` for trusted work.
- **Compat skills only:** `~/.claude` and `~/.agents` are no longer mounted
  whole (Claude Code keeps its OAuth login and transcripts in `~/.claude`);
  only their `skills/` subtrees, validated like a custom mount.
- **Saved trust is read-only:** `trust.json` is mounted read-only, so a session
  cannot pre-approve the `.pi/` extensions it plants for the next one. New
  `config trust [path|edit]` edits it on the host.
- **Session store pinned:** sessions run with `PI_CODING_AGENT_SESSION_DIR`, so
  a project `.pi/settings.json` `sessionDir` (read before trust) cannot move
  transcripts into the repository or break the `--untrusted` separation.
- **Guard code cache:** `JITI_FS_CACHE=false` (image, entrypoint and session):
  a forged transpile-cache entry in `$TMPDIR` could replace the guard on
  `/reload` without touching a root-owned file.
- **No setuid binaries:** setuid/setgid bits are stripped at build and asserted
  by the build and the smoke test. Inspection containers (smoke test, version
  probes, `pull --no-verify`) run with no network, no capabilities and
  `no-new-privileges`.
- **Socket-holding mounts:** `/tmp`, `/var/tmp` (and ancestors), their socket
  directories (`.X11-unix`, `tmux-*`, `ssh-*`, `vscode-*`), container VM homes
  (`~/.colima`, `~/.rd`, `~/.lima`, `~/.orbstack`) and any source holding a
  socket within three levels are refused as projects or mounts.
- **Worktree pointers:** a worktree common dir inside the project (swappable
  for a symlink before `docker run`) is never mounted, and a FIFO back-pointer
  no longer hangs the wrapper.
- **Pi Packages:** the installer has its own npm cache (`home/.npm-ext`, never
  mounted into sessions) and revalidates registry metadata; the packages
  settings accept only `npm:`/`git:`/`https:` sources whose filters stay inside
  the package, and no top-level `skills`/`prompts`/`themes` paths.
- **Secrets file:** also refuses every `LD_*`, `PROMPT_COMMAND`, `PYTHONPATH`,
  `PERL5OPT`, `RUBYOPT`, `PI_CODING_AGENT_SESSION_DIR`, `PI_PACKAGE_DIR`,
  `JITI_*`, `npm_config_*`, `GIT_CONFIG*`, `GIT_SSH_COMMAND` and the other Git
  redirections, `GNUPGHOME` and `SSH_AUTH_SOCK`.
- **Config roots:** `PI_CONFIG_ROOT`, `CONFIG_DIR`, `CONFIG_FILE`, `PI_HOME`
  and `EXT_AGENT_DIR` are read from the environment only in test mode: a
  project `.envrc` can no longer point the wrapper at a planted config.
- **Updates verified by default:** `setting.verify_updates` now defaults to
  `true` and `.github/release-signers` lists the maintainer's key; `update
  --no-verify` skips the check once. **Behavior change:** import the key
  first (`gpg --recv-keys BFCA2A05676373836813F60CD708154C84164B94`).
  `install.sh` with `PI_DOCKERIZED_VERIFY=1` stages a fresh clone and removes
  it when unsigned (a re-run used to run it unverified), and refuses to run a
  reused unsigned checkout.
- **Output hygiene:** `run --list`, `ps` and the incoming commits of `update`
  are stripped of control characters (C1 included); `--json` output drops
  them; `run --list` skips symlinks/FIFOs in `sessions/` and reads a bounded
  prefix of each file.
- **macOS:** path canonicalization no longer needs `readlink -m` (the mount
  checks used to see the literal path) and path comparisons fold case.
- Release images are built without the layer cache; the build fails if pnpm
  stops honoring `PNPM_CONFIG_MINIMUM_RELEASE_AGE`; the entrypoint resolves the
  diagnostics path before skipping its checks; completions are not written to
  rc files when the install path holds shell metacharacters; config backups
  are trimmed correctly in paths with spaces.
- Docs: `SECURITY.md` names the `--network host` abstract-socket exposure
  (X11/D-Bus) and drops the stale `monkey` note.

### Security (guard 8)

- **Credential store:** `pi auth login`/`pi auth logout` (new in Pi 1.5.1) are
  blocked in sessions: `auth.json` is bind-mounted read-write, so a session
  could log the user out or plant foreign credentials. Reading auth status
  stays allowed; the user logs in from the host (`pi-dockerized auth`).
- **Fewer false positives:** common English words ending in "key" (`monkey`,
  `hockey`, `hotkey`, `turnkey`, …) no longer trip the bare-`*key` secret
  backstops: `cat monkey.py` and reading `hotkey` pass, while `apikey`,
  `deploy_key`, `server.key` and `monkey.key` stay blocked. Only the exact
  word is exempt. Regression tests cover both directions.
- **Process cap:** containers now run with `--pids-limit` (default 4096,
  `setting.pids_limit`, `unlimited` to disable). The balanced policy drops the
  fork-bomb patterns on purpose; the kernel now enforces the bound instead.
- **Audit:** `audit`/`audit --summary` end with a hint (stderr) saying which
  rules accept host allow rules (`pi-policy/*`) and which are built-in
  backstops (`backstop/*`).

### Fixed (concurrent sessions with SSH/GnuPG forwarding)

- **GnuPG:** every session now mirrors the public keyring into its own
  directory (`home/.gnupg-sessions/<wrapper PID>/`, removed when it ends)
  instead of one shared `home/.gnupg`. Starting a second session used to
  delete the running session's agent link and keyboxd socket in the shared
  mirror (signing broke there, transiently or for good), and lock files from
  one container could block gpg in another. Mirrors of dead sessions are
  cleaned at the next start. The old `home/.gnupg` is no longer used and can
  be deleted.
- **Relay:** stale-relay cleanup judged an entry by its socat PID, which is
  written after the entry is created, so a session starting at the same time
  could delete another's fresh relay socket. An entry is now live while the
  wrapper that created it or its socat runs; a leftover entry with the same
  PID (reboot) is replaced instead of making socat fail.
- SSH needed no change: the agent socket is shared as-is (ssh-agent serves
  concurrent clients) and `~/.ssh/config`/`known_hosts` are read-only.

### Changed (profile layout — automatic migration)

- **Every profile now lives in `~/.config/pi-dockerized/profiles/<name>/`,
  `default` included.** The default profile used to share the config root
  with `profiles/`; its config, secrets file, state tree, relay dir and
  backups now sit in `profiles/default/` like any other profile, and the root
  `config` keeps only routing (`setting.default_profile`, `profile.map.*`).
- **Migration:** the first run of the new wrapper (any command; `update` and
  `upgrade` trigger it right after pulling) moves the old default profile into
  `profiles/default`, keeps `default_profile`/`profile.map` in the root config
  (commented out in the profile's copy), rewrites `setting.env_file` when it
  pointed at the old location, and keeps your comments, mounts and backups.
  It is resumable (staged in `profiles/.default.migrating`, renamed into place
  only when complete), stays on one filesystem so running sessions keep their
  mounts, and never reads secrets. `profile check default` reports anything
  left behind in the root. Downgrading to 0.16 after the migration would see
  an empty default profile: move `profiles/default/*` back to the root first.
- `config set default_profile NAME` writes the root config from any profile
  and refuses a profile that does not exist; `profile root [path|edit]` opens
  the routing config. `uninstall --purge-config` deletes the active profile
  only; with `--all-profiles` it deletes the whole config root.

### Added (multi-account profiles)

- `profile` command: every profile operation in one place — `list`,
  `create NAME`, `remove NAME [--yes]`, `show [NAME] [--sources]`,
  `path [NAME]`, `check [NAME]`, `fix [NAME]` and `run NAME [RUN ARGS]`
  (= `--profile NAME run`). Profiles are created explicitly, and any other
  command naming an unknown profile fails (exit 3), so a typo in `--profile`
  can never silently run a session on a fresh empty profile with default
  settings. `remove` refuses while the profile has running sessions and asks
  for confirmation (a symlinked alias loses only the link).
- `profile check NAME` audits the whole profile: directory (real, owned,
  private, not an alias of another), config file (present, `0600`, valid
  entries, no root-only routing lines), secrets file (inside the profile, no
  sandbox-controlling keys), state tree, and for `default` the routing to
  missing profiles. `profile fix NAME` repairs structure and permissions,
  comments out root-only lines after a backup, points `env_file` at the
  profile's own `env` when it borrowed another one, then checks again. Secrets
  are never read or copied.
- No duplicate profiles: names that differ only by case or `-`/`_` are
  refused (also for `--profile NAME install`), creation is an atomic `mkdir`,
  and `profile list` flags look-alikes and stray entries.
- Separate secrets per profile: a profile's config template names its own
  `env` file, and every profile (`default` included) refuses an `env_file`
  outside its own directory.
- **Named profiles that already exist keep working as-is** — the existence
  check is on the profile directory, which every earlier flow (`run`,
  `install`, `config set`) created; one without a `config` file still warns
  and runs on defaults, as before (a regression test pins this). Only scripts
  that relied on `--profile NAME run` auto-creating a profile on first use
  must now call `pi-dockerized profile create NAME` (or `--profile NAME
  install`) first.
- `setting.default_profile` (root config only): the profile used when
  `--profile` is not given; `--profile default` names the default profile and
  escapes it.
- `profile.map.<key>=<path>:<profile>` (root config only): sessions started in
  a mapped directory re-exec under that profile (longest path wins, explicit
  `--profile` always takes precedence, `default` maps back to the root
  profile). Host-side only by design: a file inside a repository must never
  choose which account/keys it gets.
- Sessions carry a `pi-dockerized.profile` label; `ps` (and `ps --json`) show
  the profile column.
- Shell completions (bash and zsh) rewritten to cover the whole CLI: every
  command and its flags, `config` subcommands with per-setting values
  (`config set network <TAB>` → `host bridge`, booleans, policies, profile
  names, files for `env_file`), `profile` subcommands with profile names,
  `install --only` comma lists, `--pi-version latest`, and the session flags
  after `profile run NAME`. The command is found even after
  `--profile NAME`. A contract test keeps both files in sync with the help
  text and `SETTING_KEYS`.
- Fixed the zsh completion for `run`/`shell`/`exec`/`models`: a missing line
  continuation made zsh execute `'--timeout[...]'` as a command, breaking
  completion with an error instead of offering the session flags. Reload the
  shell (`exec zsh` / new terminal) after upgrading so the fixed functions
  load.

### Security (guard 7)

Fixes from a full audit; every confirmed bypass has a regression test.

- **Git host execution:** `write`/`edit` refuse anything under a `.git` path
  component (including `commondir`, `modules/*/config`, `config.worktree` and a
  `.git` gitfile) and `.gitmodules`, case-insensitively. The shell backstop
  refuses redirects, file verbs and one-liners into `.git` (tolerating
  `.git//hooks` and `.git/./hooks`), `cd`/`pushd .git` and `git -C .git`.
  `git config` writes are limited to `user.name/email`, `init.defaultBranch`,
  `pull.rebase/ff`, `push.default/autoSetupRemote`, `core.autocrlf/eol` and
  `color.*`; `include.*`, `diff.external`, `filter.*`, `gpg.ssh.program` and
  similar are refused, also through `git -c`.
- **Symlinks:** a symlink as the final component of a write path (dangling
  included) is followed hop by hop and its target checked; loops are refused.
  Write paths starting with `~` are refused.
- **Secrets:** `mcp-auth.json`, `trust.json` and any `*auth.json` are blocked
  from the shell too; the read tool refuses `/proc/*/environ` in every mode.
  `env -0`, `printenv -0`, `$(printenv)`, `/proc/self/task/*/environ` and
  `json.dumps(os.environ)`-style dumps are blocked. Bare `$IFS`, brace lists
  and globs aimed at secret names (`cat .en[v]`, `cat auth.jso?`) are caught.
- **Allow-lists:** neither the built-in allow patterns nor the host
  `allow.json` apply to values containing `$(`, backticks, `${`, `<` or `>`
  (`cat .env.example $(printenv)` used to bypass every vendored rule).
- **Unknown tools:** MCP/package tools go through the shell backstops in every
  mode. `allowed_tools` scopes match URLs by host and path segment and paths by
  prefix, never as a substring of the input (review non-URL scopes).
- **Performance:** worst-case inputs at the 32 KiB cap scan in milliseconds
  (previously up to 5 s, one rule over 100 s).
- **Packages settings:** `shellPath`, `shellCommandPrefix`, `npmCommand`,
  `externalEditor`, `httpProxy` and `extensions` are refused in the Pi Packages
  `settings.json`.

### Security (wrapper and image)

- **Immutable guard:** the guard, `AGENTS.md`, settings, `mcp.json`, `skills/`,
  `prompts/` and `themes/` are now root-owned in the image, and `/home/coder`,
  `~/.pi` and `~/.pi/agent` are `root:coder 1775`. Before, they were owned by
  `coder` (uid 1000, usually the session uid), so a session could `chmod` the
  guard writable or rename it away. `container/lock-check.sh` enforces this at
  build time, in the entrypoint (exit 5) and in `doctor`. Images built before
  this change fail the check: rebuild.
- **Project directory:** it now goes through the same gate as custom mounts.
  `run ~/.ssh`, `run ~/.config/pi-dockerized`, `run /run` and similar are
  refused, and a symlinked `$HOME` is recognized.
- **Mount policy:** sources in, containing or above socket directories (`/run`,
  `/var/run`, `$XDG_RUNTIME_DIR`) or under `/proc`, `/sys`, `/dev` are refused;
  targets may neither contain nor sit inside system paths (`/usr`, `/etc`
  files such as `ld.so.preload`, `/bin/sh`) or the agent dir.
- **`--untrusted`:** only `--policy strict` is accepted, `allowed_tools` is
  cleared, and no shared state is mounted (`mcp.json`, `mcp-auth.json`,
  `trust.json`, `mcp.log`, `.npm`, `.cache/qmd`, `.pi-lens`, `~/.claude`,
  `~/.agents`, worktree git dir). `prompts/`/`themes/` are read-only and
  transcripts go to `sessions-untrusted/`.
- **Git worktrees:** the common dir is mounted only when it points back at the
  project and passes the mount checks; never for `--untrusted`.
- **Secrets file:** loader/runtime keys (`LD_*`, `NODE_OPTIONS`, `PATH`,
  `PI_DOCKERIZED_*`, …) are refused. Edits are staged next to the file instead
  of `/tmp/pi`, which is only used when owned by the user with safe permissions.
- **GnuPG relay:** `GPG_RELAY_DIR`, `GPG_AGENT_SOCKET` and
  `GPG_AGENT_EXTRA_SOCKET` are honored only in tests (an env var could make the
  stale-relay cleanup delete arbitrary directories); cleanup runs only with GPG
  enabled and only removes relay dirs. Mirror writes refuse symlinks.
- **`audit`** strips control characters from the container-written log.
- **Updates:** `update --verify` merges exactly the verified commit (no second
  fetch) and, when `.github/release-signers` exists, requires a listed signer.
  `install.sh` honors `PI_DOCKERIZED_VERIFY=1`. The image is built by the
  updated wrapper, so it carries the new version label.
- **Images:** `pull` verifies the signature against `image.yml` at a `vX.Y.Z`
  tag only and refuses older images unless `--allow-downgrade`. CI pushes by
  digest, smoke-tests amd64 and arm64 as pushed, signs and only then tags;
  non-release runs publish `dev-<sha>`. `rollback` can be repeated, and a
  same-image promotion keeps the real `:previous`.
- **Supply chain:** pnpm refuses npm releases younger than 24 h; yt-dlp is
  pinned; the Docker apt key is checked by fingerprint; the pnpm installer is
  required to verify its tarball signature. `refresh-policies.sh` validates all
  files before copying and pins the upstream integrity.
- **CI:** the `GUARD_VERSION` check also runs on pushes to master and requires
  the number to increase.
- **Install/uninstall:** `uninstall` removes only the lines the installer wrote,
  `--purge-config` keeps other profiles unless `--all-profiles`, and only
  deletes directories named `pi-dockerized` (or a profile in it).
- `exec -` refuses prompts over 120000 bytes (they are passed in argv).

### Build

- Version bump: pnpm 12.16.1, uv 0.13.6, Debian `trixie-slim` base digest
  refreshed (pinned by manifest-list digest, amd64 + arm64). The unversioned
  pnpm installer script changed upstream, so `PNPM_INSTALL_SHA256` is repinned
  to the reviewed script (still only `get.pnpm.io`, `registry.npmjs.org` and
  `github.com/pnpm/pnpm/releases`). Node.js stays on 24: the new active LTS
  (26) can break qmd's native modules (`better-sqlite3`, `node-llama-cpp`) and
  the image has no build toolchain for a node-gyp fallback.
- Fix the image build on the 12.16 line: that release moved the global virtual
  store into the content-addressable store (`$PNPM_HOME/store/v11/links`) and
  installed pnpm itself there too, so the BuildKit cache mount on
  `$PNPM_HOME/store` (qmd and pi layers) hid the target of the
  `$PNPM_HOME/bin/pnpm` shim and the build failed with `exec: ... not found`
  (exit 127). `PNPM_CONFIG_VIRTUAL_STORE_TYPE=project` keeps global installs
  under `$PNPM_HOME/global`, which is part of the image, while the cache mount
  still avoids re-downloading.
- Pi 1.5.2 (from 1.4.0). Pi 1.5.0 added `selfUpdateCommand` and
  `PI_SELF_UPDATE_COMMAND`, a command `pi update` runs; `extensions update`
  runs `pi update`, so the key is refused in the Pi Packages `settings.json`
  (dropped by `enforce`, fails the entrypoint check) and the variable in the
  secrets file. Sessions still block `pi update` through the guard.

### Security (guard 6)

- Evaluation cap raised from 16 KiB to 32 KiB per value (and joined total),
  measured: realistic 32 KiB inputs scan in milliseconds with the current
  pattern sets. The quadratic worst case grows with the cap; MCP/unknown
  tools keep the same cap (no per-tool bypass).

### Security (guard 5)

- Scoped strict allowlist: `setting.allowed_tools` entries can be `name` (as
  before) or `name:scope+scope`, restricting an unknown tool to inputs
  containing a scope (`mcp_fetch:example.com`). Out-of-scope calls are blocked
  as `backstop/unknown-tool-scope`.
- Guard evaluation caps each value at 16 KiB (not just the joined total), so
  one huge field can no longer reach the quadratic matchers; compiled patterns
  are shared across loads.
- Forwarded SSH/GPG sockets must be owned by you, enforced at the mount site.
- `scripts/refresh-policies.sh` verifies the tarball against the registry's
  `dist.integrity` (fail-closed, `--no-verify` to skip) and records the
  upstream version in `policies/.upstream-version`.
- Sessions warn (never block) when the project contains credential-looking
  files (`.env`, `*.pem`, keys), listed by name in the `Exposure:` output.

### Added

- `run --resume [ID]` / `run --list`: resume Pi sessions (`--session`/
  `--resume` passthrough) and list local ones without a container.
- `run`/`shell`/`exec` take `--timeout` (e.g. `5m`); refusal (not silence)
  when `timeout(1)` is missing.
- `ps --json` (one object per line) and `stats --json` (local session files).
- `config get <key> --source` and `config show --sources` (config file/default).
- `doctor --fix`: host-state repair via `config sync`, then diagnose as usual.
- `audit --explain [N]`: what rule fired, why, and how to proceed.
- `build --fresh` (pull a newer base), build timestamp label with a >90-day
  staleness warning, best-effort local SBOM on promote, and a stricter smoke
  test (no `sudo`, loose host settings rejected).
- `update`/`upgrade` roll the code back after a failed rebuild (never with a
  dirty worktree, never non-interactively without `--yes`).
- `stop --all` asks for confirmation (`--yes`/`--force` for scripts) and
  suggests similar names for unknown sessions.
- `exec`/`models` separate dash-leading input with `--` so it cannot parse as
  a Pi flag (trailing Pi flags keep working).
- Stable exit codes: 2 usage/project, 3 config, 4 Docker/image, 5 guard refusal.
- Config backups: every write keeps a timestamped copy (last 5).
- Docs: `docs/config-reference.md`, `docs/troubleshooting.md`, validated
  `examples/{mcp,allow,settings}.json.example`, issue/PR templates, and a
  weekly Docker e2e workflow.

### Changed

- Guard block messages now say `pi-policy/<id>` (was `opencode-policy/<id>`);
  remaining `opencode-policy` mentions refer to the upstream package only.
- Fuzz corpus for shell de-obfuscation locked in as regression tests.
- Completions cover the new flags and no longer break with `--profile`; CI
  gains advisory `shfmt`/`actionlint` steps.

### Removed (breaking)

- `pi-dockerized.sh`, `setup.sh`, `run-simple.sh` are deleted (were deprecated
  compat shims slated for v1.0). Use `bin/pi-dockerized` on PATH
  (`pi-dockerized install` sets it up).

## 0.16.0 — guard 4

### Security

- **Mount policy.** Custom mounts can no longer expose `$HOME` (or a parent),
  `~/.ssh`, `~/.gnupg`, `~/.aws`, `~/.kube`, `~/.docker`, `~/.config/gcloud`,
  `~/.config/gh`, `~/.netrc`, `~/.git-credentials`, the wrapper's own config
  directory (secrets file, all profiles) or the Docker socket. Sources are
  checked on the literal and symlink-resolved path; relative host paths are
  refused; container targets that would hide system paths or sit inside the
  baked agent directory are refused; the project mount gets the same container
  path check (`~/etc` used to land on `/etc`). Sources are bound with
  `--mount`, so a missing source is skipped with a warning instead of being
  created by Docker as a root-owned directory.
- **Guard: Git host-execution vectors.** `.git/hooks/**`, `.git/config`,
  `.git/info/attributes` and `.gitmodules` cannot be written, and shell commands
  setting `core.hooksPath`, `core.fsmonitor`, `core.sshCommand`, `core.editor`,
  `core.pager`, `core.askpass`, `credential.helper` or `gpg.program` are blocked.
- **Guard: de-obfuscation.** Commands are matched after removing quotes and
  backslash escapes and decoding `$'\x..'`/octal strings.
- **Guard: bounded evaluation.** A value over 16 KiB is refused; 100 KiB used to
  stall the guard for ~50 s on some patterns.
- **Guard: contents are data.** `write`/`edit` only check their path fields, so
  writing docs or tests that mention `rm -rf /` or `.env` works; `DENY_READ` is
  applied per value, so a trailing parameter cannot hide a target.
- **Guard: more credential stores** (`.git-credentials`, `.netrc`, `.aws`,
  `.kube`, `.docker/config.json`).
- **Guard: unknown tools.** `strict` refuses tools the policy does not model
  unless listed in `setting.allowed_tools`; `balanced` scans their values.
- **Fail closed.** `entrypoint.sh` runs `selftest.mjs` (pattern files present and
  non-empty, canary calls) before every container command; a policy exception
  blocks the call; missing/invalid pattern files and rules are reported on
  stderr instead of silently disabling rules.
- **Audit log** (`pi-dockerized audit`) and **host allow rules**
  (`config allow edit`, mounted read-only).
- **Test hooks** that run commands (`GPG_AGENT_PROBE_CMD`, `GPG_AGENT_LAUNCH_CMD`,
  `GPG_RELAY_CMD`) require `PI_DOCKERIZED_TEST=1`.
- Output hygiene: control characters are stripped from printed values, errors
  and warnings go to stderr, no more `echo -e` on user data.
- State tree `0700`, token files `0600`.
- Image: digest-pinned base, SHA-256-checked nvm/uv/pnpm installers, Node major
  and qmd pinned, Docker CLI only when `setting.docker_socket` is on, OCI labels.
- `update` lists incoming commits and can require a signed upstream head
  (`--verify` / `setting.verify_updates`); it keeps the pinned Pi release unless
  `--pi-version` is given.

### Changed (breaking): extensions are host-managed

- Extensions are no longer installed at image build time and `install-extensions`
  is gone. Only Pi Packages installed with the official `pi install` are
  supported (no custom or hand-written extensions, no local paths). They live on
  the host in `home/.pi/ext-agent/` (Pi's `settings.json`, `npm/`, `git/`),
  survive rebuilds, and sessions mount them read-only over the agent's own once
  something is installed (never for `--untrusted`). The guard stays baked.
- `pi-dockerized extensions list|install|remove|update|path|edit` run the real
  `pi list|install|remove|update` in a throwaway container (bridge network,
  read-write ext-agent dir, no secrets file, no project, npm install scripts off
  unless `--allow-scripts`) through the baked `container/ext-install.sh`.
- Since Pi writes the `settings.json` sessions then use, `container/ext-agent.mjs`
  seeds it from the image's defaults, reapplies the security keys
  (`defaultProjectTrust`, `sessionDir`, `defaultTools`, `enableInstallTelemetry`)
  after every Pi command, and `entrypoint.sh` refuses to start a session whose
  settings loosen them. The image smoke test checks that the official `pi list`
  reads a seeded ext-agent directory.
- To migrate: run `pi-dockerized extensions install <source>` for each line you
  had in `install-extensions`.

### Added

- Commands: `shell`, `ps`, `stop`, `audit`, `pull`, `rollback`, `uninstall`,
  `config get|set|allow|profiles`.
- Session flags `--untrusted`, `--policy`, `--network`, `--dir`; an `Exposure:`
  summary before every project session.
- Profiles (`--profile NAME`): separate config, secrets file, MCP servers,
  sessions and audit log.
- `exec` reads the prompt from stdin (`-` or a pipe), takes `--dir` and returns
  Pi's exit code.
- Image lifecycle: candidate build → smoke test → promote, `:previous` kept,
  `<wrapper>-guard<N>` tags, drift warnings; signed multi-arch images published
  by CI (`image.yml`) and verified by `pull`.
- qmd (`@tobilu/qmd`, pinned) in the image, with its index/models persisted in
  `home/.cache/qmd`.
- `scripts/refresh-policies.sh`, Renovate config, gitleaks/Trivy workflow,
  `selftest.mjs`, `balanced-excluded.json` (grouped, with reasons, validated
  against the vendored IDs).

### Changed

- **Project trust is `ask`, not `never`.** The baked and pinned
  `defaultProjectTrust` is now `ask`: interactive sessions prompt before loading
  a project's `.pi/` resources; print/exec sessions still skip them. Existing
  host `settings.json` files that say `never` fail the start check until that
  key is changed to `"ask"`.
- **Host-managed `settings.json`.** The host file (seeded once from the baked
  defaults, now documented in `container/settings.base.json`) is mounted
  read-only. It may hold only preference keys (`PREFERENCE_KEYS` in
  `ext-agent.mjs`); packages, extensions, skills, prompts, themes, command
  settings, proxy and telemetry keys, and any change to the security keys stop
  the session at start. While Pi Packages are installed, their settings file is
  mounted instead and the host preferences are not applied.
- **Host-managed Pi data.** `prompts/` and `themes/` are mounted read-write from
  the host (`~/.config/pi-dockerized/home/.pi/agent/`), `models.json` read-only
  (not mounted with `--untrusted`), and `~/.pi-lens` is persisted on the host so
  pi-lens state survives restarts.
- **Baked global `AGENTS.md`.** `container/AGENTS.md` again forbids system-wide
  installs and no longer claims extensions are fixed at build time (Pi Packages
  are host-managed); a guard test keeps it consistent with the guard's write
  root and size limit.
- The wrapper is split into `lib/cmd/*` and `lib/install/*`; `bin/pi-dockerized`
  only dispatches. Diagnostics moved to `container/doctor.sh` and
  `container/auth-check.sh`.
- The config loader reads the file once, reports unknown settings/invalid
  values with line numbers, and no longer drops a last line without a newline;
  `save_config` edits in place and keeps comments and unknown entries.
- The guard version is `GUARD_VERSION` in `policy.mjs` (was a comment in
  `index.ts`); `version` and `doctor` read it from the image.
- `build`/`update` tag through `promote_image`; `clean` removes every tag.
- CI actions are pinned by commit SHA; the guard tests run on Node 22 and 24.
- Entry point no longer sources NVM when `node` is already on `PATH`.

### Deprecated

- `pi-dockerized.sh`, `setup.sh`, `run-simple.sh` print a removal notice; they
  will be removed in v1.0.

### Not done / known gaps

- Keeping provider API keys out of the container environment (credential
  injecting proxy) is not implemented.
- The published image is built without the Docker CLI; build locally with
  `setting.docker_socket=true` if you need it.
