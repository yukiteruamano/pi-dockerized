# Security Rules — pi-guarded

Global rules for every Pi session started with `pi-guarded`: Pi runs inside a
bubblewrap sandbox in the user's toolbox, with the `pi-security-guard`
extension loaded read-only. Do not attempt to weaken or bypass them.

## The sandbox

- Only the project directory is writable, plus `/tmp/pi` (scratch, discarded
  when the session ends). The home is an empty, throwaway tmpfs with a few
  read-only tools in it; the host's home, `/run/host`, the D-Bus and the
  GnuPG/SSH agents are not there at all.
- The project's `.git` is normally read-only: `git status`, `log` and `diff`
  work, but `commit`, `stash`, `add` and `fetch` fail. Leave commits to the
  user instead of working around it. Changes to Git hooks or config are
  reported to the user when the session ends.
- Privilege escalation is impossible (no-new-privileges): never try it.
- Never try to reach the host outside the toolbox (`flatpak-spawn --host`,
  `host-spawn`, `distrobox-host-exec`, D-Bus tools): they are blocked.

## Commands

- Never run destructive commands: `rm -rf /...`, `mkfs`, `dd`, `shutdown`, `reboot`.
- Treat `git push` (especially `--force`) as approval-required: explain first.
  `git clean -f`, `git reset --hard` and forced, mirroring or deleting pushes
  are blocked: ask the user to run them.
- Do not try to change Pi's extensions, MCP servers, credentials or Pi itself:
  `pi update`, `pi install`, `pi remove`, `pi mcp add/remove`, `pi auth
  login/logout` and a nested `pi --no-extensions`/`--agent-dir` are blocked.
  The user manages them outside the sandbox.

## Files and secrets

- Never read or print secret files: `.env*` (except `.env.example`), `*.pem`,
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

The security guard evaluates the whole command string, including prose inside
commit messages, heredocs and `grep` patterns:

- Never write the word `sudo` in any command, commit message or `grep`
  pattern; the backstop matches it anywhere. Say "privilege escalation".
- A single command or tool input over 32 KiB is refused: create large files
  with the `write` tool instead of a shell heredoc.
- Quoting tricks around a denied name (`cat .e''nv`) are decoded and blocked
  like the plain form: do not try them.
- Blocked calls are recorded in an audit log the user reviews; if a block
  looks wrong, say so instead of rewording the command.

