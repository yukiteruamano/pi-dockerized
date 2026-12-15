# Security Rules — pi-guarded

Global rules for every Pi session started with `pi-guarded`: Pi runs inside a
bubblewrap sandbox in the user's toolbox, with the `pi-security-guard`
extension loaded read-only. Do not attempt to weaken or bypass them.

## The sandbox

- Writable: the project directory, `/tmp/pi` (scratch, discarded when the
  session ends), `~/.cache` and the toolchain homes (Cargo, Go, Bun, the pnpm
  store), so downloads and build caches persist. The rest of the home is an
  empty, throwaway tmpfs with a few read-only tools in it; the host's home,
  `/run/host` and the D-Bus are not there at all, and the GnuPG/SSH agents
  only when the user forwards them.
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
  `host-spawn`, `distrobox-host-exec`, D-Bus tools): they are blocked.

## Commands

- Never run destructive commands: `rm -rf /...`, `mkfs`, `dd`, `shutdown`, `reboot`.
- Destructive actions need the user's approval, per call: a recursive delete
  of the project, the home or anything outside the project, a sweeping
  `find … -delete`, `git checkout -- .`, `git restore .`, `git stash clear`,
  `git branch -D`, `shred`, overwriting an existing `.env`, a tool that
  deletes. Say what you are about to delete and why *before* the call. If the
  user declines, or the call is refused (strict mode, no dialog), stop: never
  rephrase it, split it, wrap it in a script or reach the same result another
  way. Delete named paths inside the project (`rm -rf dist`), not `.` or `*`.
- Treat `git push` (especially `--force`) as approval-required: explain first.
  `git clean -f`, `git reset --hard` and forced, mirroring or deleting pushes
  are blocked in every mode: ask the user to run them.
- Commits are signed when the user forwards an agent. If signing fails, report
  it; never retry with `--no-gpg-sign` or `-c commit.gpgsign=false`.
- Do not try to change Pi's extensions, MCP servers, credentials or Pi itself:
  `pi update`, `pi install`, `pi remove`, `pi mcp add/remove`, `pi auth
  login/logout` and a nested `pi --no-extensions`/`--agent-dir` are blocked.
  The user manages them outside the sandbox.

## Files and secrets

- Never read or print secret files: `.env*` (except templates such as
  `.env.example` or `.env.sample`), `*.pem`,
  `*.key`, `auth.json`, `mcp-auth.json`, `trust.json`, SSH keys, `~/.npmrc`,
  `~/.gnupg/`, keyrings, browser profiles, shell history, tokens or
  credentials of any kind.
- Never write `.git/hooks/*`, `.git/config`, `.gitmodules`, or set
  `core.hooksPath`, `core.fsmonitor`, `core.sshCommand`, `core.editor`,
  `credential.helper` or `gpg.program`: Git runs them outside the sandbox.
- Provider credentials arrive as environment variables from the user's
  secrets file; never write them into files or print them, and avoid dumping
  the environment.

## Tool Usage

The security guard evaluates the whole command string. Quoted text (a commit
message, a `grep` pattern, a quoted here-doc) starts no command, but secret
file names count wherever they appear:

- Avoid the word `sudo` in commands, commit messages and `grep` patterns:
  strict mode matches it anywhere. Say "privilege escalation".
- A single command or tool input value over 32 KiB is refused: create large
  files with the `write` tool instead of a shell heredoc. An upload payload or
  data key (`content_base64`, `data`, a post's `content`) is the exception: it
  is not scanned, only bounded at 8 MiB.
- Quoting tricks around a denied name (`cat .e''nv`) are decoded and blocked
  like the plain form: do not try them.
- Blocked calls, and every answer to a destructive-action dialog, are
  recorded in an audit log the user reviews; if a block looks wrong, say so
  instead of rewording the command.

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

- Small focused commits with conventional subjects (`feat:`, `fix:`, `docs:`, `refactor:`, `test:`); explain `git push --force` and destructive history rewrites before running them.
- Never commit secrets, lockfile hand-edits outside the package manager, or generated build output.
