# Security Model

`pi-dockerized` sandboxes an autonomous coding agent (Pi). It reduces blast
radius; it is **not** a hard security boundary against a determined attacker.
This document states what it does and does not protect against.

## Threat model

The agent is untrusted code execution: it may run arbitrary shell commands,
edit files, and fetch URLs, and it may be steered by untrusted content (prompt
injection). The wrapper's job is to keep that activity inside a container with
the least access it needs to be useful.

Pi itself ships **no permission system**; enforcement is provided entirely by the
baked security extension (`extensions/pi-security-guard/`).

## What is enforced

| Control | How |
|---------|-----|
| Non-root execution | Image has no `sudo` (no binary, no sudoers); the wrapper starts the container with `--user <host uid>:<host gid>`, `--cap-drop=ALL` and `--security-opt no-new-privileges:true`. `entrypoint.sh` performs no privilege changes |
| Immutable guard and extensions | The guard is baked into the image together with `AGENTS.md`, `settings.json`, `mcp.json`, `skills/`, `prompts/` and `themes/`, all **root-owned** and read-only (the session runs as the host uid, often `1000` = `coder`, and an owner could chmod its files back). Every directory above the guard (`/home/coder`, `~/.pi`, `~/.pi/agent`) is `root:coder 1775`: the session can create the entries Pi needs but, with the sticky bit, cannot rename or delete a root-owned one. `entrypoint.sh` refuses to start (exit 5) when this lock does not hold (`lock-check.sh`), and `doctor` reports it. Pi Packages are installed on the host with the official `pi install` (`pi-dockerized extensions`) and mounted read-only (`settings.json`, `npm/`, `git/`), so the agent cannot add, remove or update them; `mcp.json`, `models.json`, `skills/` and the host `settings.json` are likewise mounted read-only from the host. The host `settings.json` is validated at every start: its security keys must match the baked ones and it may hold only preference keys (no packages, extensions, skills, prompts, themes, command, proxy or telemetry settings). `prompts/` and `themes/` are mounted **read-write** as data: a session can change prompt templates that later sessions load, so review them on the host. The writable state (`sessions/`, `auth.json`, `mcp-auth.json`, `mcp.log`) is bind-mounted read-write from the host; `trust.json` (saved project-trust decisions) is read-only, so a session cannot pre-approve the `.pi/` extensions it plants (edit it with `config trust edit`). Extensions are transpiled in memory (`JITI_FS_CACHE=false`): an on-disk cache in the session-writable `$TMPDIR` could replace the guard's code on `/reload`. The image keeps no setuid/setgid binaries. A session-created `~/.pi/agent/allow.json` is never read: the guard loads the allow file only when the wrapper names the mounted host one. `pi update`/`pi install`/`pi mcp add/remove` are additionally blocked by the guard |
| Read-only MCP config | `mcp.json` and `trust.json` are mounted **read-only** from the host; only OAuth tokens (`mcp-auth.json`) are writable. Sessions run with `PI_CODING_AGENT_SESSION_DIR` pinned, so a project `.pi/settings.json` `sessionDir` (read before trust is decided) cannot move transcripts into the repository |
| Project-only writes | Only the project directory and `/tmp/pi` are writable (enforced by the guard, resolving symlinks via `realpath` so a link inside the project cannot escape; a symlink as the final component, even a dangling one, is followed hop by hop and its target checked; write paths starting with `~` are refused) |
| Secret reads | The guard refuses reads of `.env` (except `.env.example`), `*.pem`, `*.key`, key-like names, any `*auth.json`, `trust.json`, `/proc/*/environ`, `credentials*`, `~/.npmrc`, `~/.mcp-auth/`, `~/.ssh/`, `~/.aws/`, `~/.kube/`, `~/.docker/config.json`, `~/.netrc`, `~/.git-credentials`, SSH keys and `private-keys-v1.d/` — via both the file tools and shell commands. Each input value is tested on its own, so a trailing parameter cannot hide a target. Live globs and brace lists that can match a secret name (`cat .en[v]`, `cat auth.jso?`, `cat .??v`, `cat server.k?y`, `cat {.env,}`) count as hits. The agent directory itself (`~/.pi/agent`: credentials, `models.json`, logs) may not be named, listed or swept except `sessions/`, `skills/`, `prompts/`, `themes/`, `AGENTS.md`, `settings.json` and `mcp.json`, and recursive readers aimed at `~`, `/home` or `/` (`grep -r`, `rg`, `cp -r`, `tar`, `find -exec`) are refused |
| Quoting tricks | Shell commands are also tested de-obfuscated, repeatedly until the text is stable: `''`/`""` pairs, backslash escapes, `${IFS}`/`$IFS`, `$'\x2e'`/octal ANSI-C strings and empty expansions (`$()`, empty backticks, `$@`, `$*`) are resolved before the patterns run (`cat .e''nv`, `c''at .env`, `ca\t .env`, `cat .e$()nv`), and the payload of `sh -c`/`bash -c`/`eval` is evaluated as a command of its own |
| Dangerous commands | Guard backstops for `sudo`, `rm -rf /`, `mkfs`, `dd of=/dev/…`, `shutdown`/`reboot`, root mounts and metadata-IP reads |
| Git host-execution vectors | The project directory is shared with the host, so planting a Git hook is a sandbox escape. Structurally, the project's `.git` and `.gitmodules` are mounted **read-only** over the project (`setting.git_readonly`, default on; forced for `--untrusted`): no command can write hooks or config there, and hard links into it fail across the mount (commit, stash and fetch from the host). With `setting.git_hardening` (default on; forced for `--untrusted`) the same read-only mount covers nested repositories (`.git`/`.gitmodules` up to 4 levels deep, not under `node_modules`, at most 32 mounts) and the in-project directory a gitfile names or a symlinked `.git` points to; names that cannot be passed safely to Docker (both `,` and `:`) or past the limits are reported at start. Git metadata a session could still write (a project with no `.git` at start, entries past the limits, `git_readonly=false`) is checked when the session ends: hooks, `commondir`, gitfiles and config files with code-running keys changed during it (by ctime, which a session cannot backdate) are reported by path and key name, without running git on the project. The guard also refuses `git clean -f`, `git reset --hard` and forced, mirroring or deleting pushes in every mode. The guard adds: `write`/`edit` cannot touch anything under a `.git` component (including `commondir`, `modules/*/config`, `config.worktree` and a `.git` gitfile) or `.gitmodules` (case-insensitive, symlinks resolved). Shell commands that redirect, copy, move, link (`ln`, `link`, `cp -l`), sync (`rsync`, `sponge`, `tar`) or edit (`vi`, `ed`, ...) into a `.git` path (also as `.git//hooks`, `.git/./hooks` or a glob such as `.gi?/hooks`), `cd`/`pushd` into it and `git -C .git` are blocked, as are `git init`/`clone` with `--template`/`--separate-git-dir`, `-c init.templateDir` and `GIT_TEMPLATE_DIR`/`GIT_DIR`/`GIT_CONFIG*` assignments; `write`/`edit` refuse a file that has other hard links. `git config` writes are limited to harmless keys (`user.name/email`, `init.defaultBranch`, `pull.rebase/ff`, `push.default/autoSetupRemote`, `core.autocrlf/eol`, `color.*`); `--file`, `--edit`, section edits and `git -c` with code-running keys (`include.*`, `diff.external`, `filter.*`, `gpg.ssh.program`, …) are blocked |
| Bounded evaluation | A single input value over 32 KiB is refused (fail closed). Vendored patterns that are super-linear are swapped for equivalent linear ones by id (`RULE_OVERRIDES` in `policy.mjs`, applied only while upstream ships the expected pattern), blank runs are compacted before the vendored scan, and the test suite times every rule against adversarial inputs at the cap |
| Unknown tools | `strict` refuses tools the policy does not model (MCP, other extensions) unless listed in `setting.allowed_tools`; `balanced` scans their values with the vendored patterns. In every mode their string values also go through the shell backstops (a shell-like MCP tool cannot dump `auth.json` or run `rm -rf /`). Scopes in `allowed_tools` (`name:scope`) match URLs by host and path segment (never the query string) and paths by prefix; `name:tool=SLUG+tool=SLUG` on Composio's multi-execute tool restricts every batch item to exact listed action slugs. All arguments still pass through scans and built-in backstops |
| Fail closed | `entrypoint.sh` runs the guard's self-test (pattern files present and non-empty, canary calls judged correctly) before every container command and refuses to start otherwise; a policy exception while evaluating a call blocks it |
| Mount policy | Custom mounts **and the project directory** are validated on the literal and the symlink-resolved path (against both the literal and the canonical `$HOME`): never `$HOME` or a parent, `~/.ssh`, `~/.gnupg`, `~/.aws`, `~/.kube`, `~/.docker`, `~/.config/{gcloud,gh}`, `~/.netrc`, `~/.git-credentials`, the wrapper's config root (secrets file, every profile), `PI_HOME`, `/proc`, `/sys`, `/dev`, or anything that is, contains or sits inside a socket directory (`/run`, `/var/run`, `$XDG_RUNTIME_DIR`, Docker/Podman/containerd sockets, the container VM homes `~/.colima`, `~/.rd`, `~/.lima`, `~/.orbstack`; removable media under `/run/media/<user>/` stays allowed). `/tmp` and `/var/tmp` (and their ancestors) are refused, as are their socket directories (`.X11-unix`, `tmux-*`, `ssh-*`, `vscode-*`, ...); a source holding a socket within three levels is refused too. On macOS, paths are resolved without `readlink -m` and compared case-insensitively. Targets must be absolute and may neither contain nor sit inside a system path (`/etc`, `/usr`, `/bin`, …; CA-certificate directories excepted) or the baked agent directory. The project mount gets the same container-path check (`~/etc` would otherwise land on `/etc`). A git-worktree common dir is mounted only when it lies outside the project and its `worktrees/<name>/gitdir` (a regular file) points back at the project, after the same checks, and never for `--untrusted`. Compat skills mount only `~/.claude/skills` and `~/.agents/skills` (never the whole directories, which hold Claude Code's login and transcripts). The secrets file may not set loader/runtime keys (`LD_*`, `NODE_OPTIONS`, `NODE_PATH`, `BASH_ENV`, `ENV`, `PROMPT_COMMAND`, `PYTHONPATH`, `PERL5OPT`, `RUBYOPT`, `PATH`, `HOME`, `PI_CODING_AGENT_DIR`, `PI_CODING_AGENT_SESSION_DIR`, `PI_PACKAGE_DIR`, `PI_DOCKERIZED_*`, `PI_SKIP_VERSION_CHECK`, `PI_TELEMETRY`, `JITI_*`, `npm_config_*`, `GIT_CONFIG*`, `GIT_SSH_COMMAND` and the other Git redirections, `GNUPGHOME`, `SSH_AUTH_SOCK`): the run is refused. The config roots (`PI_CONFIG_ROOT`, `CONFIG_DIR`, `PI_HOME`, ...) are taken from the environment only in test mode, so a project `.envrc` cannot point the wrapper at a planted config. Sources are bound with `--mount`, so a missing path fails or is skipped rather than being created as a root-owned directory |
| Audit | Every blocked call is appended (tool, rule, truncated and credential-redacted target) to `audit.log`; `pi-dockerized audit` reviews it |
| Host allow rules | `allow.json` is mounted read-only (and named to the guard only then) and only relaxes the vendored patterns, never the backstops; neither it nor the built-in allow-list applies to a value containing `$(`, backticks, `${`, `<` or `>`; it is not mounted for `--untrusted` sessions |
| Image integrity | The base image is pinned by digest, the nvm/uv/pnpm installers by SHA-256 (the installers verify their own binaries), the Docker apt key by fingerprint, Node by major, and Pi, qmd and yt-dlp by version. Their npm dependencies have no lockfile; pnpm refuses any release younger than 24 h (`PNPM_CONFIG_MINIMUM_RELEASE_AGE`). New images are smoke-tested before they replace the current one (which is kept for `rollback`). Prebuilt images are pushed by digest, smoke-tested per platform (amd64, arm64) as pushed, signed keyless with cosign and only then tagged, with provenance and an SBOM; only `vX.Y.Z` tag runs publish release tags (other runs publish `dev-<sha>`). `pull` verifies the signature of the digest it pulled against `image.yml` at a `vX.Y.Z` tag, and refuses an image older than the current one or this checkout (wrapper or guard version) unless `--allow-downgrade` |
| Update verification | `update` lists the incoming commits first and, by default (`setting.verify_updates=true`; `--no-verify` skips it once), requires a valid signature on the upstream head (`git verify-commit`) from a key listed in `.github/release-signers` (fingerprints, read from the pre-update checkout; import the maintainer's key first). Exactly the verified commit is merged (`git merge --ff-only <rev>`, no second fetch), and the image is built by the freshly updated wrapper. `install.sh` applies the same check with `PI_DOCKERIZED_VERIFY=1`: a fresh clone is staged and removed when unsigned, and a reused checkout must be signed before any of its code runs |
| Output hygiene | Control characters (C0 and C1) are stripped from everything the wrapper prints, including `audit`, `run --list`, `ps` and the incoming commit list of `update` (the container writes `audit.log`, `sessions/` and container labels; a directory, config value or log line cannot inject terminal escapes); `--json` output drops them; `run --list` reads only regular files and a bounded prefix of each; errors and warnings go to stderr |
| Private state | The state tree is `0700` and its token files `0600`. Secrets-file edits are staged next to the file and renamed into place (never in a shared temp dir); `/tmp/pi` is only used as `TMPDIR` when it is owned by the user and not group/other-writable |
| Policy patterns | The vendored policy pattern sets (upstream `opencode-policy`), evaluated by `extensions/pi-security-guard/policy.mjs` (see `policies/README.md`) |
| SSH agent forwarding (opt-in) | `setting.ssh_agent_support=true` forwards only `SSH_AUTH_SOCK` and mounts `~/.ssh/config`/`known_hosts` read-only; private keys (`id_*`, `*.pem`, `*.key`) are never mounted, and a custom mount of `~/.ssh` is refused |
| GnuPG agent forwarding (opt-in) | `setting.gpg_agent_support=true` mirrors only the public keyring (`pubring.kbx` / `public-keys.d`) and forwards the host `gpg-agent` socket (preferring the restricted `S.gpg-agent.extra`); `private-keys-v1.d/` is never copied or mounted, and a custom mount of `~/.gnupg` is refused |
| No self-update | `PI_SKIP_VERSION_CHECK=1` and the guard block `pi update` |
| Credential store | `pi auth login`/`pi auth logout` are blocked in sessions: `auth.json` is bind-mounted read-write, so a session could otherwise log the user out or plant foreign credentials. Log in from the host |
| Process cap | Containers run with `--pids-limit` (default 4096, `setting.pids_limit`): fork bombs hit the kernel limit, not a pattern match |
| Profile isolation | Each `--profile` has its own config, secrets file, keys and state under `~/.config/pi-dockerized/profiles/`; profiles are created explicitly (an unknown profile is an error, so a typo cannot run on a fresh default-config profile), and the project→profile mapping (`profile.map.*`) lives only in the host's root config, never in the repository |

## Known limitations

- **Docker socket is opt-in but root-equivalent.** With
  `setting.docker_socket=true` the container gets the host Docker socket, which
  allows mounting `/` and escaping to host root. It is **off by default**, and
  the image only contains the Docker CLI when built with it on. A custom mount
  of the socket is refused.
- **`--network host` (the default).** The container shares the host network
  namespace, so it can reach host services and the internet without
  restrictions, including abstract Unix sockets such as `@/tmp/.X11-unix/X0`
  and D-Bus: with an X server that admits the local user (`xhost
  +SI:localuser:$USER`, common under Xwayland) and the same uid, a session
  can inject keystrokes into host windows. Use `--network bridge`
  (`setting.network=bridge`, forced by `--untrusted`) for untrusted code.
- **No read-only root filesystem.** `--cap-drop=ALL` and `no-new-privileges` are
  set, but the rootfs stays writable; adding `--read-only` with tmpfs mounts is
  future hardening work.
- **SSH/GPG agent forwarding are signing oracles.** While enabled, the container
  can authenticate/sign with the host agents (never reading the private keys).
  Destructive agent operations (`ssh-add -D/-d/-x/-X/-e`) and host-agent control
  (`gpgconf --kill/--reload`) are blocked. **Off by default.**
- **Agent sockets are bind-mounted, not created.** A stale/missing source fails
  instead of Docker creating a directory at the host socket path.
- **GPG needs a mirrored public keyring.** Without `pubring.kbx` /
  `public-keys.d/pubring.db`, signed commits fail; the wrapper warns and
  `pi-dockerized doctor` reports it.
- **GPG socket relay.** Setups that cannot bind a socket under `/run/user/<uid>/
  gnupg` relay the restricted `S.gpg-agent.extra` through a socket on a normal
  filesystem (`socat`, under the wrapper config dir) for the session.
- **Concurrent sessions.** Each session gets its own relay and its own public
  GnuPG mirror (`home/.gnupg-sessions/<wrapper PID>/`), removed when it ends:
  the container writes its keyboxd socket, agent link and lock files there, so
  a starting session can no longer clear those of a running one. Stale entries
  are cleaned only once the wrapper that created them is gone. The SSH agent
  socket is shared as-is (the agent serves many clients); `~/.ssh/config` and
  `known_hosts` are read-only.
- **The guard is baked; extensions are not.** Editing the guard has no effect
  until `pi-dockerized build` (or `update`). Extensions live on the host and
  apply to the next session, no rebuild.
- **Pi Packages are trusted code.** They run inside Pi with the session's full
  permissions, including the provider keys in its environment, and can register
  handlers alongside the guard's; a malicious or compromised one can defeat the
  guard. They are mounted read-only, so a *session* cannot add or alter them,
  but nothing vets what you install: pin versions, review sources, prefer few.
  `extensions install` runs the official `pi install` in a throwaway container
  with no secrets, project or session state, on the bridge network, and npm
  install scripts are off by default (`--allow-scripts` opts in). `--untrusted`
  sessions load none.
- **The packages' `settings.json` is Pi-written and host-editable.** Sessions
  mount it in place of the baked one, so its security keys
  (`defaultProjectTrust`, `sessionDir`, `defaultTools`, `enableInstallTelemetry`)
  are seeded from the image, reapplied after every Pi command and checked by
  `entrypoint.sh` before every session (fail closed). Everything else in it
  (packages, theme, model, ...) is yours.
- **Skills are read-only.** `skills/` is mounted read-only from the host, so a
  session cannot add or change skills (which instruct the model). Edit them on
  the host and review what you install.
- **Project trust asks, it does not trust.** The baked `settings.json` sets
  `defaultProjectTrust: "ask"`. Interactive sessions prompt before loading
  project `.pi/` extensions, MCP servers, skills and prompts; `exec`/print
  sessions skip them. A project extension is code that runs inside the Pi
  process, so accepting the prompt for an untrusted repository means running
  that code (the container limits its reach, but the guard may not see it).
  Trust only repositories you wrote or reviewed.
- **MCP OAuth tokens and trust decisions are read-write.** `mcp-auth.json` and
  `trust.json` (which stores `/trust` decisions) persist on the host:
  `mcp-auth.json` is read-write (sign-in), `trust.json` read-only (a `/trust`
  inside a session does not persist; use `config trust edit`). The guard
  blocks reads of `mcp-auth.json` and `trust.json` (file tools and shell) and
  writes outside the project and `/tmp/pi`. `--untrusted` sessions mount
  neither.
- **Environment variables in the container are visible to the agent.** Provider
  keys from the secrets file end up in the container environment and in
  `docker inspect` on the host. Keep unrelated host secrets out of the env file.
- **Inline secrets in `mcp.json` abort the run.** MCP credentials must use
  `${VAR}` references; literal `apiKey`/`token`/`secret`/`password` values are
  rejected by the wrapper and reported by `doctor`.
- **Secret reads are heuristic.** Quoting, escaping, `$IFS`, brace lists and
  secret-matching globs are resolved, but values assembled at run time (`a=.e; b=nv; cat $a$b`), command substitution
  and `base64 | sh` stagers are out of reach of a regex over the command text;
  the container boundary has to hold there (for `.git`, the read-only mount
  does). The bare `*key` heuristic exempts common words (`monkey`, `hotkey`)
  but may still block other names ending in "key".
- **Git metadata the read-only mounts do not reach is only reported.** A
  script the session writes (file contents are not scanned) can still create
  a `.git` in a project that had none, or write a nested repository deeper
  than 4 levels, under `node_modules` or past 32 mounts. The post-session
  check names what changed but modifies nothing, and it is off with
  `setting.git_hardening=false`; review the reported paths before running git
  there on the host. Plain-text git commit/tag messages are not scanned by
  the backstops (they cannot run anything); messages with quotes, `$`,
  backticks, separators or redirections still are.
- **The audit log is writable by the session.** It is a review aid, not
  tamper-proof evidence. The same holds for `sessions/`.
- **Test hooks.** `GPG_AGENT_PROBE_CMD`, `GPG_AGENT_LAUNCH_CMD` and
  `GPG_RELAY_CMD` run arbitrary commands, and `GPG_RELAY_DIR`,
  `GPG_AGENT_SOCKET` and `GPG_AGENT_EXTRA_SOCKET` pick paths the wrapper
  deletes or forwards; all are honored only with `PI_DOCKERIZED_TEST=1`. The
  relay dir is pinned under the config dir, and stale-relay cleanup removes
  only directories holding nothing but a `pid` file and `relay.sock`.
- **`--untrusted` is a profile, not a proof.** It forces `strict` (any other
  `--policy` is refused), clears `allowed_tools` and shares no reusable state
  with trusted sessions: no `mcp.json`, `mcp-auth.json`, `trust.json`,
  `mcp.log`, `.npm`, `.cache/qmd`, `.pi-lens`, compat skills,
  `models.json`, `allow.json`, Pi Packages or worktree git dir; `prompts/` and
  `themes/` are read-only and transcripts go to a separate `sessions-untrusted/`.
  The project directory is still mounted read-write, `auth.json` stays
  read-write (provider OAuth refresh) and the secrets file (provider keys)
  still reaches the container environment.
- **Bare environment dumps are denied.** `env`, `printenv`, `set`, `export`,
  `declare`, `typeset` with no arguments (plus `-p`/`-x`/`compgen -e|-v`) are
  blocked in every mode; scoped uses (`printenv PATH`, `env FOO=1 cmd`,
  `set -e`) stay allowed. Targeted reads of secret-like names are denied.
- **Bulk interpreter dumps are denied, member access stays allowed.**
  `console.log(process.env)`, `print(os.environ)`, `puts ENV`, `print %ENV`,
  `print_r($_ENV)` and `Deno.env.toObject()` are blocked; single-variable reads
  (`process.env.PATH`, `os.environ.get("X")`) stay allowed. Staged copies remain
  a documented residual.
- **Destructive root targets and proc/metadata/docker-escape backstops are
  mode-independent.** `rm -rf /|/*`, `/..` traversals, `chmod 777 /`, `chown /`,
  `mkfs`, `dd of=/dev/…`, `/proc/*/environ`, the cloud metadata IP and
  `docker -v /:/`, `--volume /:/`, `--mount …,source=/,…`, `--privileged` are
  blocked even with `setting.security_policy=off`.
- **Git exfiltration over key material is denied.** `show`/`cat-file` of key
  paths, `log -p`, non-`--stat` `diff`, `grep` and `archive` over
  `*.key`/`*.pem`/key-like names are blocked; ordinary git metadata is allowed.
- **Write confinement depends on the guard.** The guard is baked root-owned and
  read-only in root-owned sticky directories, so a session cannot edit, rename
  or replace it, and the boot self-test stops the container when it is
  damaged. Shell commands that write outside the project (`> /etc/x`) are not
  confined by the guard; the image filesystem permissions are what stop them.
- **The toolchain belongs to the session user.** With the common host uid
  `1000` (= `coder`), `~/.nvm` and the pnpm global directory (Pi's own code)
  are owned by the session user, so a session can alter them for later
  processes in the same container (`--rm` discards that at exit). A nested
  `pi` started from the shell is not watched by the outer session's guard; the
  container boundary is what holds there.
- **New releases wait a day.** The 24 h release-age gate also applies to a Pi
  version passed with `update --pi-version`; a release younger than that fails
  the build until it ages.
- **Prompt injection is only partly mitigated.** Rules and hooks reduce impact;
  they do not make the agent trustworthy. Review its actions.

## Native install (`pi-guarded`)

`native/` runs the same guard for a Pi installed in a toolbox or distrobox,
with bubblewrap in place of the container (see `native/README.md`). The guard
learns the host's agent home from `site.json`; the launcher fails closed on a
guard that differs from its install manifest, a failed self-test or loosening
settings. Differences from the image: the guard files are owned by the user
(read-only only inside the sandbox, so an unsandboxed `pi` can change them and
the next launch refuses), and the network namespace is the host's unless
`setting.network=none`, so abstract Unix sockets and localhost services stay
reachable. `--system` moves the guard, its manifest, the launcher and the
`system.conf` floors into the toolbox's `/etc/pi-guard`, root-owned (checked
up to `/` at every launch): then only the toolbox's `sudo` password, or the
toolbox's storage rewritten from the host (`~/.local/share/containers`,
hidden from the sandbox and refused by the guard), can change them.

## Reporting a vulnerability

Open a private security advisory on the repository, or email the maintainers.
Please include a reproduction (command, `DRY_RUN=true` output, and container
configuration) and the expected vs. observed behavior. Do not open a public
issue for exploitable findings before a fix is available.
