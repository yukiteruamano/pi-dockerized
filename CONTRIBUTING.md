# Contributing

Thanks for helping improve `pi-guarded`. The project is Bash (the installer
and the launcher), a small TypeScript security extension
(`extensions/pi-security-guard/`) with dependency-free policy logic, and
vendored JSON policy data. No package manager, no build step.

## Before you start

Work in a toolbox/distrobox with Pi installed (`~/.pi/agent/bin/pi`), `node`
22+, `bwrap`, `sha256sum`, `timeout`, `find`, `getent` and `git`. Never test the installer against your real home:
every test uses a throwaway `HOME` (see `tests/pi-guarded.test.sh`), and
`install.sh` honors `XDG_CONFIG_HOME`/`XDG_DATA_HOME`, so unset them too:

```bash
env -u XDG_CONFIG_HOME -u XDG_DATA_HOME HOME="$(mktemp -d)" ./install.sh --dry-run
```

## Checks (run before opening a PR)

```bash
bash -n install.sh install-system.sh autoinstall.sh bin/pi-guarded tests/*.sh scripts/*.sh
uvx --from shellcheck-py shellcheck -x -S warning install.sh install-system.sh autoinstall.sh bin/pi-guarded tests/*.sh scripts/*.sh
for f in extensions/pi-security-guard/*.mjs share/*.mjs; do node --check "$f"; done
node tests/security-guard.test.mjs
node tests/guard-extension.test.mjs
node tests/ext-agent.test.mjs
node tests/threat-matrix.test.mjs   # docs/THREAT-MODEL.md and GUARD-RULES.md against the guard
bash tests/pi-guarded.test.sh       # skips without usable bwrap
bash tests/run-all.sh               # all of the above suites, skipped ones listed (--no-skip fails on them)
gitleaks git --no-banner --redact . && gitleaks dir --no-banner --redact .   # no secrets
```

CI runs the same checks. On a runner where `bwrap` cannot create user
namespaces (Ubuntu's AppArmor restriction on unprivileged ones, for one)
`tests/pi-guarded.test.sh` prints `SKIP pi-guarded tests: ...` and exits 0:
the installer and sandbox tests did not run there. Look for that line in
the CI log, and run the suite locally in a toolbox before a release.

## Style

- Executable scripts start with `#!/bin/bash` + `set -e`; quote variables, use
  `$()` and arrays for command arguments (never build a command as a string).
- `bin/pi-guarded` is also sourced by `install.sh` (for its refusal lists):
  keep its top level free of side effects other than variable definitions.
- `install-system.sh` runs as root: it must never run code from the stage or
  the repo (no `node`, no sourcing), only file checks and coreutils.
- Test seams (`PI_GUARD_SYSTEM_DIR`, `PI_DOCKERIZED_SITE_FILE`, ...) are
  honored only with `PI_DOCKERIZED_TEST=1`, and the root-ownership seam never
  for root.
- Keep security the priority: never weaken a deny rule without a documented
  reason and a test.

## Security layer changes

- **`extensions/pi-security-guard/` is the source of truth.** `index.ts` wires
  the Pi `tool_call` handler (rule loading, audit log, fail-closed wrapper);
  `policy.mjs` holds the pure, testable evaluation; `backstops.mjs` the built-in
  deny-lists; `words.mjs` the word-level reading of a command (which word is
  the program, which a pattern, which a file); `destructive.mjs` the actions
  that are asked about (or refused in `strict`); `questions.mjs` the other
  questions (push, rebase, a download piped into a shell, the project's
  `.pi/`) and the uploads strict refuses; `tools.mjs` the tools of Pi and of
  the installed packages the policy models, and the local paths any other
  tool names; `process.mjs` the process-wide hook (sessions without
  extensions) and the one dialog; `audit.mjs` the audit log and
  `audit-report.mjs` its reader (`pi-guarded --audit`); `shell.mjs` the
  de-obfuscation; `scope.mjs` the `allowed_tools` scopes; `site.mjs` the
  install's `site.json` (home, scratch dir, floors); `selftest.mjs` the boot
  check; `e2e-check.mjs` the end-to-end check against the installed Pi (its
  canaries must stay harmless if they were ever let through: paths that do
  not exist, never a real delete); `balanced-excluded.json` what the
  `balanced` mode drops (with reasons). **Bump `GUARD_VERSION` in `policy.mjs` when the
  guard or `policies/` change** — CI fails a pull request that touches them
  without raising it.
- **`policies/*.json` are vendored verbatim** from upstream opencode-policy
  (`policies/README.md`); refresh them with `scripts/refresh-policies.sh`.
  For local relaxations prefer a policy mode, `~/.config/pi-guard/allow.json`
  or `policies/allow-patterns.json` over editing the vendored files.
- Add a case to `tests/security-guard.test.mjs` for every new deny/allow
  behavior — both that the dangerous thing is blocked and that normal
  development is not. Wiring (audit, allow file, unknown tools, the
  destructive-action dialog, self-test) is covered by
  `tests/guard-extension.test.mjs`; the sandbox, the installer and the
  end-to-end check by `tests/pi-guarded.test.sh`.
- **`tests/corpus/` is the false-positive budget.** `benign.json` holds everyday
  development calls that must pass in `balanced` and `off` (`allow`) and the
  few that stay refused on purpose, each with its reason (`kept`);
  `hostile.json` what must be refused in every mode (`block`), by the
  vendored rules (`vendored`), asked about (`ask`), and the gaps the guard
  knowingly does not see (`gaps`: the suite fails when one starts being
  caught, so move it). A false positive is fixed by adding the call to
  `benign.json` first; never loosen a rule without a hostile neighbour in
  `hostile.json` that still fails. No real names, hosts or variable names
  from your sessions go into the corpus. `pi-guarded --audit --export-corpus`
  writes what your sessions were refused in that format, with the project
  path replaced: read it before adding anything from it. `tools.json` holds
  calls of the installed packages' tools, by what they do with their input
  (`data`, `network`, `agent`, `refused`); a tool added to `tools.mjs` needs
  an entry there and its source read.
- **Every rule has a name and a reason.** A new rule gets an id
  (`named("id", …)` in `backstops.mjs`, `found("id", …)` in
  `destructive.mjs`/`questions.mjs`), a row in `docs/GUARD-RULES.md` and a
  threat it answers in `docs/THREAT-MODEL.md`;
  `tests/threat-matrix.test.mjs` fails otherwise, and when a rule has no
  corpus entry or test.
- `share/ext-agent.mjs` keeps the settings' security keys intact. If you add a
  key to `share/settings.base.json` that is part of the sandbox, add it to
  `SECURITY_KEYS` there.

## Docs

Update the user docs (`README.md`, `docs/INSTALL.md`, `docs/POLICY.md`,
`docs/PI-GUARDED.md`; `SECURITY.md` where relevant) and `CHANGELOG.md` for
user-visible changes; new config keys go to `share/config.example` (and the
table in `docs/PI-GUARDED.md`), new rules to `docs/GUARD-RULES.md`, new
threats and accepted risks to `docs/THREAT-MODEL.md` (and
`docs/blueprint/RISKS.md`), a deliberate difference from claude-dockerized
to `DIVERT.md`. A change to a function the blueprint names
(`docs/ARCHITECTURE_BLUEPRINT.md`, `docs/blueprint/`) updates it there too.
