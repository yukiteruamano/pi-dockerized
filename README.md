# pi-guarded — the Pi security guard, native

Secures a [Pi](https://github.com/earendil-works/pi) (`@earendil-works/pi-coding-agent`)
installed natively in a toolbox or distrobox (Fedora Kinoite, Silverblue and
other immutable hosts): no image, no Docker, nothing in `/usr`.

Two layers, both installed by `install.sh`:

- **`pi-security-guard`** (`extensions/pi-security-guard/`): a Pi extension
  that checks every tool call (bash, read, write, edit, MCP, extension tools)
  of every session of the Pi process, subagents included, against backstops
  and the vendored policy sets (`policies/`). It refuses what destroys, leaks
  or escapes, asks you first where the call is ordinary work you should see
  (a destructive action, a push, a download piped into a shell; under
  `strict`, every command and write), and records both in an audit log. Pi
  auto-discovers it, so a plain `pi` loads it too.
- **`pi-guarded`** (`bin/pi-guarded`): starts Pi inside a
  [bubblewrap](https://github.com/containers/bubblewrap) sandbox (`bwrap`,
  unprivileged, present in every Fedora toolbox) after checking the guard:

| Protection | How |
|---|---|
| Guard integrity | root-owned install (`--system`), SHA-256 manifest, self-test before every launch (fail closed, exit 5) |
| Guard still wired | end-to-end check: the installed Pi loads the guard and sends its tool calls through it (`--check`, and once after every Pi, guard, settings or package change) |
| Every session | a process-wide hook judges sessions started without extensions too (isolated subagents); where it cannot be installed, starting a subagent is refused |
| Questions | destructive actions, `git push`/`rebase`, a download piped into a shell, decoded text run as code, writes to the project's `.pi/`, `.agents/` and `.rpiv/workflows/`: asked per call; `strict` asks about every command and write and refuses uploads; no dialog means refused |
| Audit | every refusal and every answered question, with its rule (the strict blanket question included, granted or refused): `pi-guarded --audit` |
| Dotenv files | the project's `.env*` read as empty in the session; values reach programs only through the environment you chose |
| Pi settings | security keys checked before every launch (`share/ext-agent.mjs`) |
| Clean environment | rebuilt from nothing and handed to bwrap on a file descriptor (no value on any command line); secrets only from `~/.config/pi-guard/env` or by name |
| Private filesystem | tmpfs over the host home, the toolbox home, all of `/run`, `/tmp`, the host's journal and core dumps; writable: the project, `/tmp/pi`, `~/.cache` and `~/.npm` (without what a shell or editor outside runs), `~/.pi-lens`, the audit directory, the agent dir's runtime state and `agent.rw` entries, `config.rw` directories and `mount.rw`; the toolchain homes (Go, Cargo, rustup, Bun, uv, the pnpm store, pipenv's virtualenvs) read-only unless `setting.tool_homes=rw`, their program directories read-only always |
| Git metadata | `.git`/`.gitmodules` (nested too, worktrees) bound read-only; post-session check of hooks and config |
| No privileges | `no_new_privs`, all capabilities dropped; `sudo` cannot elevate |

> **The guard is a heuristic; the sandbox is the boundary.** A plain `pi`
> loads the guard but is not sandboxed: it reaches whatever your user can,
> and the guard reads command text. Start sessions with `pi-guarded`, and
> read [SECURITY.md](SECURITY.md) and the limits in
> [docs/PI-GUARDED.md](docs/PI-GUARDED.md#limits) before relying on either.

## Policy modes

| Mode | For | Behaviour |
|---|---|---|
| `balanced` (default) | your own work | refuses secrets, host escapes, persistence and system destruction; asks before destructive actions, pushes, rebases, a download piped into a shell and decoded text run as code |
| `strict` | repositories you do not trust | also refuses destructive actions and uploads of local data, and asks before every other command, write and unmodelled tool |
| `off` (`none`) | debugging | only the built-in backstops and the questions; no vendored pattern sets |

The full table, the destructive actions and the audit log:
[docs/POLICY.md](docs/POLICY.md).

## Quick start

Requirements in the toolbox: `node` (22+), `bwrap`, `sha256sum`, `timeout`,
`find`, `getent`, `git`, and Pi installed with its own installer
(`~/.pi/agent/bin/pi`); `--system` needs `sudo` and a git checkout of this
repository. Run the installer
from the shell you use Pi from:

```bash
./autoinstall.sh                          # guided: checks, questions, then install.sh
./install.sh --system --dry-run           # or by hand: what would be detected and changed
./install.sh --system --enforce-settings  # install (sudo asks for the password once), detect, verify
./install.sh --system --check             # verify the install later; changes nothing
cd ~/GIT/my-project && pi-guarded --check # preflight, what the sandbox will look like, end-to-end check
pi-guarded                                # Pi, sandboxed
pi-guarded --audit                        # what the guard refused or asked about
```

After `git pull`, rerun `./autoinstall.sh --system` (or `./install.sh
--system`), then `./autoinstall.sh --diff` to see what your config lacks.
Remove it with `./install.sh --system --uninstall`. Details:
[docs/INSTALL.md](docs/INSTALL.md).

## Documentation

| Document | Contents |
|---|---|
| [docs/INSTALL.md](docs/INSTALL.md) | requirements, `autoinstall.sh`, system and user installs, writable Git, SSH and GnuPG agents, what gets installed, `--check`, update and uninstall |
| [docs/PI-GUARDED.md](docs/PI-GUARDED.md) | the launcher: use, which home, dotenv files, Pi packages, caches and toolchain homes, the environment, `--check` after an update, config keys, limits |
| [docs/POLICY.md](docs/POLICY.md) | policy modes, destructive actions, Pi packages and the guard, `allow.json`, the audit log, how a call is judged |
| [docs/GUARD-RULES.md](docs/GUARD-RULES.md) | every rule id a refusal or a question can name |
| [SECURITY.md](SECURITY.md) | what is enforced, how to report a vulnerability |
| [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md) | assets, adversaries, threat matrix, residual risk |
| [docs/RESIDUAL-RISK.md](docs/RESIDUAL-RISK.md) | accepted residual risks and known gaps, with their bounds and tests (JSON: `docs/residual-risk.json`) |
| [docs/ARCHITECTURE_BLUEPRINT.md](docs/ARCHITECTURE_BLUEPRINT.md) | how it is built, part by part, and its parity with claude-dockerized |
| [DIVERT.md](DIVERT.md) | every intentional difference from claude-dockerized |
| [CHANGELOG.md](CHANGELOG.md) | changes per release and guard version |
| [CONTRIBUTING.md](CONTRIBUTING.md), [AGENTS.md](AGENTS.md) | development workflow, checks, code style |

## Development

```bash
bash tests/run-all.sh      # every suite (Node.js 22+); --no-skip, --verbose
```

One by one, with the syntax checks:

```bash
bash -n install.sh install-system.sh autoinstall.sh bin/pi-guarded tests/*.sh scripts/*.sh
uvx --from shellcheck-py shellcheck -x -S warning install.sh install-system.sh autoinstall.sh bin/pi-guarded tests/*.sh scripts/*.sh
for f in extensions/pi-security-guard/*.mjs share/*.mjs; do node --check "$f"; done
node tests/security-guard.test.mjs  # policy, corpora (benign, hostile, tools, parity)
node tests/guard-extension.test.mjs
node tests/ext-agent.test.mjs
node tests/threat-matrix.test.mjs   # docs/THREAT-MODEL.md and GUARD-RULES.md against the guard and the tests
node tests/residual-risk.test.mjs   # residual-risk.json, RESIDUAL-RISK.md and hostile.json gaps against the code
node tests/guard-config.test.mjs    # configured allow/deny paths, rule.off/rule.message, wrappers, command tools
node tests/rules-catalog.test.mjs   # rule catalog ids and intents against docs/GUARD-RULES.md
node tests/explain.test.mjs && node tests/rules-cli.test.mjs && node tests/status-report.test.mjs
node tests/audit-fixes.test.mjs && node tests/audit-fixes-28.test.mjs && node tests/audit-fixes-29.test.mjs && node tests/audit-fixes-30.test.mjs
bash tests/pi-guarded.test.sh       # skips without usable bwrap
```

The guard keeps the environment names it had in the Docker harness this
project started as (`PI_DOCKERIZED_POLICY`, `PI_DOCKERIZED_TEST`, ...).
Any change to `extensions/pi-security-guard/` or `policies/` bumps
`GUARD_VERSION` in `policy.mjs` (CI checks it on pull requests and pushes to master). See
[CONTRIBUTING.md](CONTRIBUTING.md) for the individual checks and
[AGENTS.md](AGENTS.md) for the file map and code style.

## License

See [LICENSE](LICENSE). The vendored policy patterns are MIT-licensed by
their authors ([policies/LICENSE.opencode-policy](policies/LICENSE.opencode-policy)).
