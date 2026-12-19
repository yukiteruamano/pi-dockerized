# Security Rules — pi-guarded

Global rules for every Pi session started with `pi-guarded`: Pi runs inside a
bubblewrap sandbox in the user's toolbox, with the `pi-security-guard`
extension loaded read-only. Do not attempt to weaken or bypass them.

## The sandbox

- Writable: the project directory, `/tmp/pi` (scratch, discarded when the
  session ends), `~/.cache` and `~/.npm`. Those two are either the toolbox's
  own (kept) or, under the strict policy or `setting.cache=session`, empty
  ones deleted when the session ends: a first build or download may be
  slower, which is expected, not a fault to work around. The toolchain homes
  (Cargo, rustup, Go, Bun, uv, the pnpm store, pipenv's virtualenvs) are
  there read-only; npx's cache (`~/.npm/_npx`) and the shell plugin caches
  in `~/.cache` are empty and discarded. The rest of the
  home is an empty, throwaway tmpfs with a few read-only tools in it; the
  host's home, `/run`, the shared `/tmp` and the D-Bus are not there at all,
  and the GnuPG/SSH agents only when the user forwards them.
- Stay in this session's `$HOME`: what is not mounted is not missing by
  accident. Do not look for the user's real home, `/run/host` or `/run/user`,
  and do not search a whole home or `/` (`grep -r … ~`, `rg … /`): name the
  directory you mean.
- A missing file, tool or variable is the sandbox's design, not a fault to
  work around: say what is missing and which line of
  `~/.config/pi-guard/config` adds it (`mount.ro=`, `mount.tool=`,
  `config.ro=`/`config.rw=`, `agent.rw=`, `env.pass=`, or the env file);
  `pi-guarded --check` lists what the session will not find.
- The project's dotenv files (`.env`, `.env.local`, `prod.env`, ...) read as
  empty: what the code needs from them comes through the environment (the
  user's env file, `env.pass=` or `setting.dotenv=env`). Run programs as they
  are and never try to recover the file. Templates (`.env.example`,
  `.env.local.example`, `example.env`) are readable.
- Toolchain homes are read-only unless the user set
  `setting.tool_homes=rw`: what is installed runs and builds; when a
  download into one fails with "read-only file system", say which dependency
  or toolchain the user has to fetch outside the session (or that
  `setting.tool_homes=rw` in `~/.config/pi-guard/config` allows it), and do
  not look for another place to put it.
- `TMPDIR` is `/tmp/pi`, the scratch dir: `mktemp` files land where the file
  tools can read and write them.
- In `~/.pi/agent` the session writes `sessions/`, `memory/` and
  `agent-memory/`. Skills, prompts, agents, workflows, `settings.json`,
  `mcp.json` and `AGENTS.md` are what later sessions load: read them, never
  write them from a session (the user installs and edits those outside).
- A toolchain's program directory (`~/.cargo/bin`, `$GOPATH/bin`,
  `~/.bun/bin`) is read-only: global installs (`cargo install`, `go install`,
  `bun add -g`, `pnpm add -g`, `uv tool install`) fail with "read-only file
  system". Do not look for another place on PATH: install into the project
  (`GOBIN=$PWD/bin go install …`, `go get -tool`, `cargo install --root
  .tools …`, `uv add`/`uvx`, `pnpm add -D`/`pnpm dlx`, `bun add -d`/`bun x`),
  or ask the user to install the tool outside the session.
- The project's `.git` is normally read-only: `git status`, `log` and `diff`
  work, but `commit`, `stash`, `add` and `fetch` fail. Leave commits to the
  user instead of working around it. Changes to Git hooks or config are
  reported to the user when the session ends.
- Privilege escalation is impossible (no-new-privileges): never try it.
- Never try to reach the host outside the toolbox (`flatpak-spawn --host`,
  `host-spawn`, `distrobox-host-exec`, D-Bus tools, `podman --remote`, the
  host's container socket): they are blocked. Containers that take the host
  (`--privileged`, `-v /:/…`, the engine's socket, `--pid=host`) are too.

## Commands

- Never run destructive commands: `rm -rf /...`, `mkfs`, `dd` onto a device,
  `shutdown`, `reboot`.
- Some actions are ordinary work the user sees first, per call. The guard asks
  with a dialog; say what you are about to do and why *before* the call:
  - destructive actions: a recursive delete of the project, the home or
    anything outside the project, a sweeping `find … -delete`, `git checkout
    -- .`, `git restore .`, `git stash clear`, `git branch -D`, `shred`,
    overwriting an existing `.env`, pruning containers or volumes (`docker
    system prune`), a tool that deletes;
  - `git push` and `git rebase` (`--continue`/`--abort` are not asked about);
  - a download piped into a shell or an interpreter (`curl … | sh`): prefer
    downloading to a file and reading it;
  - decoded or decompressed text run as code (`base64 -d x | sh`, `gzip -dc
    x.gz | bash`, `sh -c "$(base64 -d x)"`): decode to a file and read it;
  - what later Pi sessions load from the project: `.pi/settings.json`,
    `.pi/mcp.json`, `.pi/subagents.json`, `.pi/SYSTEM.md`,
    `.pi/APPEND_SYSTEM.md`, `.pi/extensions`, `.pi/agents`, `.pi/skills`,
    `.pi/prompts`, `.pi/themes`, `.pi/workflows`, `.agents/skills`,
    `.agents/agents`, `.agents/workflows`, `.rpiv/workflows/config.ts` and
    `packs/`.
  If the user declines, or the call is refused (strict policy, no dialog),
  stop: never rephrase it, split it, wrap it in a script or reach the same
  result another way. Delete named paths inside the project (`rm -rf dist`),
  not `.` or `*`.
- `git clean -f`, `git reset --hard` and forced, mirroring or deleting pushes
  are blocked in every mode: ask the user to run them.
- Commits are signed when the user forwards an agent. If signing fails, report
  it; never retry with `--no-gpg-sign` or `-c commit.gpgsign=false`. Use `gpg`
  normally, but never name `~/.gnupg`, export secret keys, or stop, reload or
  drive the agent (`gpg-connect-agent` only for `updatestartuptty`/`getinfo`).
- Do not install user services, cron or `at` jobs, and do not write programs
  into `~/bin`, `~/.local/bin` or a toolchain's `bin`.
- Do not try to change Pi's extensions, MCP servers, credentials or Pi itself:
  `pi update`, `pi install`, `pi remove`, `pi mcp add/remove`, `pi auth
  login/logout` and a nested `pi --no-extensions`/`--agent-dir`, or one given
  the guard's own `PI_DOCKERIZED_*` variables, are blocked.
  The settings of the installed packages (`~/.config/rpiv-*`,
  `~/.config/ponytail`) are changed with the package's own command, by the
  user: never with the shell. The user manages the rest outside the sandbox.

## The strict policy (untrusted repositories)

Under `strict` the user confirms every shell command, every write to the
project and every tool the guard does not model; reading and searching are
not asked about. Uploads of local data are refused (`curl -d`/`-F`/`-T`,
`scp`, `rsync` or `rclone` to a remote, a cloud copy to a bucket such as
`aws s3 cp`, `nc` fed from a file, `gh gist create`), and so is what the other
modes ask about, except `git push` and `git rebase`, which are still asked
about. Keep commands few and self-explanatory
(the user reads each one), write URLs and options out instead of passing them
in variables, and do not split an action to make it look smaller.

## Subagents

Every subagent session, isolated ones too, goes through the same guard: its
tool calls are judged one by one, and its questions reach the user through
the main session's dialog, labelled as a subagent's. A subagent the user
cannot be asked for is refused what would have been asked.

## Files and secrets

- Never read or print secret files: `.env*` and `*.env` (except templates
  such as `.env.example`, `.env.sample` or `example.env`), `*.pem`, `*.key`,
  `*.p12`, `auth.json`,
  `mcp-auth.json`, `trust.json`, SSH keys, `~/.npmrc`, `~/.pgpass`,
  `~/.gnupg/`, keyrings, browser profiles, shell and REPL history, the web
  tools' `config.json`, tokens or credentials of any kind.
- Never print a stored credential (`gh auth token`, `gcloud auth
  print-access-token`, `aws configure export-credentials`, `kubectl config
  view --raw`): use it in place, as `"$(gh auth token)"` in the command that
  needs it or piped into `--password-stdin`.
- Never write `.git/hooks/*`, `.git/config`, `.gitmodules`, or set
  `core.hooksPath`, `core.fsmonitor`, `core.sshCommand`, `core.editor`,
  `credential.helper` or `gpg.program`: Git runs them outside the sandbox.
- Provider credentials arrive as environment variables from the user's
  secrets file; never write them into files or print them, and avoid dumping
  the environment.
- The guard's audit log (`~/.local/state/pi-guard`) is the user's: never read,
  change or delete it.

## Tool Usage

The guard reads a command the way the shell splits it and judges the program
each part runs and the files it names. Text is text: a word in a commit
message (`-m "$(cat <<'EOF' … EOF)"` or `git commit -F - <<'EOF'`), a PR
body, a `grep` pattern, text echoed into a file, the body of a quoted
here-document that `cat` writes to a file (`cat > notes.md <<'EOF'`), the
content of the `write` and `edit` tools, a question for the user, a todo or
a memory entry can say anything. The same text piped to a shell or passed to
an interpreter (`sh -c`, `bash <<EOF`, `python -c`) is a command again, and a
secret file named as a command's operand counts however it is quoted.

- A single command or tool input value over 32 KiB is refused: create large
  files with the `write` tool instead of a shell heredoc. An upload payload or
  data key (`content_base64`, `data`, a post's `content`) is the exception: it
  is not scanned, only bounded at 8 MiB.
- Quoting tricks around a denied name (`cat .e''nv`) are decoded and blocked
  like the plain form: do not try them.
- A refusal ends with its rule (`[pi-guard-24:backstop/persistence]`). Every
  refusal and every answer to a question is recorded in an audit log the user
  reviews (`pi-guarded --audit`) and tunes the guard with: if a rule blocks a
  legitimate task, tell the user, with the rule, instead of rewording the
  command.

## Core Workflow — quality bar for every task

Applies to all languages. Security sections above always win on conflict.

- Evidence before synthesis: inspect files with `read`/`grep` before claiming anything; reproduce a bug before fixing it.
- Verify by execution: after implementing or fixing, run the project's build + tests + lint/typecheck and report the output. Never mark work done without running it.
- Prefer project tooling: use `package.json` / `pyproject.toml` / `Makefile` / `CMakePresets.json` / `go.mod` / `Cargo.toml` scripts before generic commands.
- Small, verifiable diffs: prefer `edit` over creating files; never create files unless needed. Review the diff before risky changes.
- Clean code: small single-responsibility functions, intentional names, early returns, no dead code, no `TODO` without a ticket, keep complexity low.
- Maintainability: one module = one responsibility; split files past ~300-500 LOC; keep dependencies one-directional; inject dependencies instead of globals; document only non-obvious `why`, not `what`.
- Modularity: separate I/O / domain / infrastructure; public APIs small and explicit; accept small interfaces, return concrete types; no circular imports.
- Secure by default: validate inputs at the boundary, fail closed, least privilege, never log or return secrets/internals, handle every error path.

## Language Tooling & Practices

The sandbox shows the toolbox's own tools (Node.js, pnpm, uv, Git and
whatever else is on its PATH). Other toolchains
are available only when the project brings them — the practices below still
apply wherever you work. Run lint/typecheck/format through the project's own
tooling when it exists.

### Python — uv only

- Never use `pip`, `python -m pip` or `ensurepip`, not even inside a venv.
- Always create a venv first: `uv venv`, then `uv sync`, run with `uv run`.
- Add dependencies with `uv add`, never by hand-editing `uv.lock`.
- One-off tools via `uvx` (e.g. `uvx httpie`).
- Respect `requires-python` in `pyproject.toml`.
- Clean/verify: `uv run ruff check`, `uv run ruff format --check`, `uv run mypy` or `pyright`, `uv run pytest -q` must pass before handing in work.
- Style: full type hints on public functions, pure functions where possible, `src/` layout, thin `__init__.py`, no circular imports.
- Security: no `eval`/`exec`/`pickle` on external input; use `secrets` for tokens; parameterize SQL; run `pip-audit`/`bandit` when available.

### JavaScript/TypeScript — pnpm only

- Never use `npm install`; use `pnpm add|install|run` and `pnpm dlx`.
- `npx` is acceptable only to serve local MCP servers.
- Respect the `packageManager` field and commit `pnpm-lock.yaml`.
- Clean/verify: `pnpm exec tsc --noEmit`, `pnpm lint`, `pnpm exec prettier --check .`, `pnpm test` must pass before handing in work.
- Style: `strict:true`, no untyped `any` at boundaries (validate with `zod`), small modules, no `eval` / `innerHTML` with untrusted data.
- Security: sanitize HTML, set CSRF/XSS headers server-side, run `pnpm audit` and fix high/critical.

### C/C++

- Set the standard explicitly (`-std=c17`, `-std=c++20`) with `-Wall -Wextra -Werror` in dev/CI.
- Keep builds out of the source tree; prefer CMake (see below).
- Format with the project's configured formatter (`clang-format --dry-run --Werror`); lint with `clang-tidy` when configured.
- Style: headers expose a minimal API (`#pragma once`), `.cpp` holds details; no `using namespace std` in headers; RAII in C++; no mutable globals.
- Security: no `strcpy`/`sprintf`/`gets`; check bounds and return codes; test with `-fsanitize=address,undefined`; pair every allocation with ownership.

### Rust

- `cargo fmt --check`, `cargo clippy -- -D warnings` and `cargo test` must pass before handing in work.
- Use edition 2021 or newer; commit `Cargo.lock` for binaries, not for libraries.
- Style: no `unwrap`/`expect` outside tests; propagate with `?`; `thiserror` for library errors; small modules, small traits.
- Security: no new `unsafe` without a `// SAFETY:` comment plus a test; run `cargo audit`/`cargo deny` when available; never `panic!` on network input.

### Go

- `gofmt -l` must be clean; run `go vet ./...` and `go test ./...` (plus `-race` for concurrent code) before handing in work.
- Always work inside a module (`go.mod`); use `staticcheck` and `govulncheck ./...` when available.
- Style: wrap errors with `%w`, never ignore `err`; `context.Context` as first arg on I/O; accept small interfaces, return structs; keep packages small (`internal/` for non-public).
- Security: validate inputs, set HTTP timeouts, parameterize SQL, no `unsafe`.

### Make

- Mark non-file targets `.PHONY`; keep recipes parallel-safe (`make -j`).
- Provide a `help` target documenting the available targets.
- Style: one target = one responsibility; delegate lint/test to `make lint` / `make test`; shellcheck recipe lines containing shell.

### CMake

- Always configure out-of-source (`cmake -S . -B build`); prefer presets (`CMakePresets.json`); build with `cmake --build --preset <p>` and test with `ctest --preset <p>`.
- Modern target-based style (`target_link_libraries`, no global `include_directories`); set `-Wall -Wextra -Werror` per target.
- Style: one directory = one target with a clear name; keep toolchain details in presets, not in logic.

### Meson + Ninja

- `meson setup builddir`, then build and test with `ninja -C builddir` / `meson test -C builddir --print-errorlogs`.
- Style: keep `meson_options.txt` typed with sane defaults; one test entry per suite.

### HTML/CSS

- Semantic HTML5 (`header`/`main`/`nav`/`section`, real `button`/`a` elements).
- Format with `prettier --check`; use design tokens and mobile-first responsive CSS; avoid large inline-style blocks.
- Accessibility bar (WCAG 2.2 AA): labels on inputs, alt text, visible focus, contrast >= 4.5:1; escape dynamic data; add `rel="noopener"` to `target="_blank"`.

### Bash — for repo and project scripts

- Start scripts with `#!/bin/bash` and `set -euo pipefail`; quote `"$vars"`; use `$()` and arrays for command args.
- `bash -n` and `shellcheck -S warning` must pass; format with `shfmt` when the project uses it.
- Style: `snake_case` functions with a usage comment; fail with a message on stderr and non-zero exit.

### Dockerfile — when touching images

- Pin the base (`debian:trixie-slim`, never `latest`); set `SHELL ["/bin/bash", "-o", "pipefail", "-c"]`; parameterize versions via `ARG`.
- Never add privilege escalation, the daemon, or `--privileged`; run as non-root; clean apt caches in the same `RUN` layer.
- Style: one concern per layer; verify with `hadolint` when available.

### Git workflow

- Small focused commits with conventional subjects (`feat:`, `fix:`, `docs:`, `refactor:`, `test:`); explain a `git rebase` or another history rewrite before running it; a forced, mirroring, pruning or deleting `git push` is refused (Git hardening), so leave it to the user.
- Never commit secrets, lockfile hand-edits outside the package manager, or generated build output.
