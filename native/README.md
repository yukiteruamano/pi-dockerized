# pi-guarded — the guard without Docker

For a Pi installed natively in a toolbox or distrobox (Fedora Kinoite,
Silverblue and other immutable hosts), where building and running the image
is not wanted. Everything installs under `$HOME`; nothing goes to `/usr`.

The guard is the same `extensions/pi-security-guard/` the image bakes in. What
the image adds around it is rebuilt with [bubblewrap](https://github.com/containers/bubblewrap)
(`bwrap`, unprivileged), which every Fedora toolbox already has:

| Image                                   | Native (`pi-guarded`)                                             |
|-----------------------------------------|-------------------------------------------------------------------|
| Guard root-owned, `lock-check.sh`       | Agent dir bound read-only; guard checked against a SHA-256 manifest |
| `entrypoint.sh` self-test, settings check | Same checks before every launch (fail closed, exit 5)          |
| `--env-file` only                       | Environment rebuilt from nothing + `~/.config/pi-guard/env`        |
| `.git` read-only mounts                 | The same binds (nested repositories, in-project gitdirs, worktree) |
| Container filesystem                    | tmpfs over the host home, the toolbox home, `/run/host`, `/run/user`, `/run/dbus`, `/tmp` |
| `cap-drop=ALL`, `no-new-privileges`     | bubblewrap (always `no_new_privs`; `sudo` cannot elevate)          |
| Post-session Git check                  | The same check                                                     |

## Install

Run it from the shell you use Pi from (its PATH and exported variables are
detected):

```bash
native/install.sh --system --dry-run           # what would be detected and changed; writes nothing
native/install.sh --system --enforce-settings  # install (sudo asks for the password once), detect, verify
cd ~/GIT/my-project && pi-guarded --check      # preflight + what the sandbox will look like
pi-guarded                                     # Pi, sandboxed
```

### System install (`--system`, recommended)

The guard, its manifest, the launcher, `AGENTS.md` and `system.conf` go to the
**toolbox's** `/etc/pi-guard` (the container's own `/etc`, never the
immutable host's), owned by root: without the toolbox's `sudo` password no
process of yours can change them, so the manifest is a real trust anchor.

- Only `native/install-system.sh` runs as root, and it runs no code from the
  repo: the stage is built and self-tested as you, then root checks it holds
  regular files in the expected layout, copies it, sets `root:root`, `0644`/
  `0755`, writes the manifest and swaps it in.
- Your side gets links: `~/.pi/agent/extensions/pi-security-guard` (so a plain
  `pi` and every subagent load the root-owned guard), `~/.local/bin/pi-guarded`
  and, when you have none of your own, `~/.pi/agent/AGENTS.md`.
- `system.conf` holds **floors**: `--policy MODE` (default `balanced`), Git
  read-only and hardening (`--git-writable` leaves `.git` to your config),
  `--network-none`. Your config and `pi-guarded --policy` may be stricter,
  never weaker. The guard reads the policy and Git floors from its
  `site.json` too, so a plain `pi` started with `PI_DOCKERIZED_POLICY=off`
  still gets them.
- Every launch checks that each file is root-owned and not writable by you and
  that every directory up to `/` is root-owned (as `container/lock-check.sh`
  does in the image), then the manifest, the self-test and the settings.
  Inside the sandbox the root-owned guard and `AGENTS.md` are bound in place
  whatever your agent dir holds; `extensions/` is read-only there.
- A user-mode launcher (or the repo's) hands over to `/etc/pi-guard/bin/pi-guarded`.
- `native/install.sh --system --uninstall` removes it (sudo again).

Without `--system` everything is user-owned (below): fine where there is no
`sudo`, but a process of yours outside the sandbox could rewrite the guard and
its manifest together.

The install ends by starting Pi in the sandbox (`pi --version`) to verify the
whole chain. It detects, into `~/.config/pi-guard/auto.conf` (rewritten by
every install):

- the PATH directories under the home (mounted read-only) and the tool roots
  their links point into (`~/.local/share/uv` for a linked Python, ...);
  protected ones (`~/.config/...`, `~/.composio`, ...) are listed, not mounted;
- the variables `mcp.json`/`models.json` interpolate (`${WP_TOKEN}`) and the
  exported `*_API_KEY`/`*_API_TOKEN` ones, passed **by name**: values are read
  from the shell that starts `pi-guarded`, never stored;
- the state directories Pi Packages keep in the agent dir (writable).

The site of the guard (`site.json`: this home and its `/home` ↔ `/var/home`
spelling) is detected the same way. Your own `~/.config/pi-guard/config` is
read after `auto.conf` and never rewritten; `setting.autodetect=false` there
ignores `auto.conf`.

It installs:

- `~/.pi/agent/extensions/pi-security-guard/`: the guard, the vendored
  policies and `site.json` (this home, its `/home` ↔ `/var/home` spellings and
  the scratch dir). Auto-discovered, so a plain `pi` and every subagent load
  it too.
- `~/.pi/agent/AGENTS.md`: the sandbox rules (only when absent; `--force-agents`
  replaces it after a backup).
- `~/.local/share/pi-guard/`: the manifest, `ext-agent.mjs` and the reference
  security keys.
- `~/.local/bin/pi-guarded` and `~/.config/pi-guard/config` (never overwritten;
  see `config.example`).

Rerun `native/install.sh` after pulling a new guard; `--uninstall` removes the
guard, the launcher and the manifest.

## Use

```bash
pi-guarded [PI ARGS]          # Pi in the current directory (the project)
pi-guarded --policy strict    # one run in another policy mode
pi-guarded --shell            # bash in the same sandbox, to see what Pi sees
pi-guarded --dry-run          # print the bwrap command
```

Inside the sandbox only the project and `/tmp/pi` are writable, plus the agent
dir's runtime state (`sessions/`, `auth.json`, `mcp-auth.json`, `mcp.log`,
`audit.log`, `models-store.json` and the `agent.rw=` entries). The agent dir
itself is a tmpfs with each existing entry bound on top, so the lock
directories Pi creates next to `auth.json`/`settings.json`/`trust.json`,
`crashes.json` and `tmp/` work but vanish with the session. The home is an
empty tmpfs with what the layers mount (`~/.local/bin`, `~/.gitconfig`,
`~/.npm`, `~/.pi-lens`, the detected tools).

Pi Packages, `pi update` and `pi auth login` change Pi itself: run them with a
plain `pi` outside the sandbox (`pi-guarded` refuses them), then
`pi-guarded --check`. Blocked calls are in `~/.pi/agent/audit.log`.

## Limits

- **A plain `pi` loads the guard but is not sandboxed**, and if the guard
  failed to load it would report the error and go on. `pi-guarded` checks the
  manifest and runs the self-test first, so it never starts without it.
- **User install: the guard is code in your account.** A plain `pi` (or
  anything else you run unsandboxed) can change it; `pi-guarded` refuses to
  start on a mismatch, but the manifest is yours too. The system install
  closes this up to the next point.
- **System install: the toolbox's storage is yours on the host.** Its layers
  live in the host's `~/.local/share/containers`; from the host (or `podman
  unshare`) they can be rewritten, `/etc/pi-guard` included. The sandbox
  hides that tree and the guard refuses `~/.local/share/containers`,
  `podman unshare` and `nsenter`, but a process of yours outside both can.
  The link in `~/.pi/agent/extensions` is also yours: removed, a plain `pi`
  runs unguarded (pi-guarded warns, and binds the guard anyway).
- **Pi Packages run inside Pi.** Their code is not a tool call, so the guard
  never sees it; only the sandbox bounds it.
- **Shared network** (`setting.network=host`, needed for the model API): the
  session shares the toolbox's network namespace, which is the host's. Host
  services on localhost and abstract Unix sockets (Xwayland's
  `@/tmp/.X11-unix/X0`, systemd/D-Bus internals listed in `/proc/net/unix`)
  stay reachable. Path-based sockets in `/run/user` (the session bus, the
  Wayland, GnuPG and SSH agents) are hidden. `setting.network=none` closes
  this, without model access; a separate network namespace (e.g. `pasta`)
  would close it with access.
- **New Git metadata.** A `.gitmodules` or nested `.git` that did not exist at
  launch cannot be bound read-only beforehand: the guard refuses writing it
  and the post-session check reports it.
- **TIOCSTI.** `--new-session` is added only where the kernel still allows
  terminal injection (`dev.tty.legacy_tiocsti=1`); Fedora's default is 0.
