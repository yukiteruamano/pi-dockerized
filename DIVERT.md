# Divergences from claude-dockerized

pi-guarded and claude-dockerized (`claude-guarded`, branch `solo-guard`) are
sibling projects by the same author: the same threat model, the same sandbox
and, where the agents allow it, the same guard rules. This file lists every
place where pi-guarded deliberately answers differently, and why. Anything
not listed here is meant to behave the same; a difference that is not listed
is a bug in one of the two.

How the guards are kept in step: `tests/corpus/parity.json` holds
claude-dockerized's guard corpora (`guard-corpus.json`, `everyday-corpus.json`)
translated to Pi's tools and paths, and the policy suite runs every case in
every mode. Pi must be as strict as claude-guard on the hostile cases and no
stricter on the allowed ones; each case marked `divergence` must still
differ, so a divergence that quietly closes is noticed too. claude-dockerized
keeps the mirror of this file in `docs/blueprint/PARITY.md`.

Modes: claude-guard's `none` is Pi's `off`. In `strict`, Pi's blanket
question (every shell command and every write is asked about) counts as
claude-guard's `ask`.

## 1. Decisions of the project

| Divergence | pi-guarded | claude-dockerized | Why |
|---|---|---|---|
| Decode and run (`echo … \| base64 -d \| sh`, `base64 -d p.b64 \| python3`, `gunzip -c x.gz \| sh`) | asked about (`ask/decode-exec`), refused under `strict` | refused in every mode | The user's decision for 0.1.0: decoding a payload and running it is how some installers ship; it is asked about like a download piped into a shell. The forms the guard recognises are asked about: a decoder or decompressor piped (through filters too) into a shell or an interpreter that reads its program from the input, or substituted into one. A decoder inside a script, or a name built at run time, is not seen, as in claude-guard. |
| Uploads of local data in `balanced` (`curl -T file https://…`, `curl -sT/tmp/x …`) | allowed; refused under `strict` (`strict/upload`) | a few spellings refused in every mode | The sandbox holds no secret file to send (the home is a tmpfs, dotenv files read as empty, keys are not mounted); `strict` is the mode for untrusted repositories. |
| Unresolved recursive delete targets (`rm -rf "$tmp"`, `find "$dir" -delete`, `xargs rm -rf`, `rsync --delete src/ "$dest"`) | asked about in `balanced`/`off` (`destructive/dynamic-delete`), refused in `strict`; bounded default expansions (`${TARGET:-debug}`) and scratch/project-inside paths stay allowed; `rm -rf /` is a hard backstop | allowed by its standard mode (blocked only under strict/paranoid) | The user's decision: a recursive delete whose target is built at run time is dangerous enough to confirm in balanced, while static deletes inside the project remain ordinary work. `strict` refuses it fail-closed. |

## 2. What Pi is or lacks

| Divergence | pi-guarded | claude-dockerized | Why |
|---|---|---|---|
| Installing an extension or an MCP server (`pi install …`) | refused (`backstop/pi-self`) | `claude mcp add` is asked about | A Pi package is code that runs inside the agent process at the next start, with the user's rights and the guard's own memory; an MCP server is a separate process. Install packages outside the sandbox. |
| The user settings (`~/.pi/agent/settings.json`) | refused: the agent dir is outside the write roots and read-only in the sandbox (`backstop/write-confinement`, `backstop/agent-dir`) | `~/.claude/settings.json` is asked about | Pi's settings name the shell it runs and the packages it loads (`shellPath`, `packages`); the launcher checks them before every session and only the installer repairs them. |
| The project settings (`.pi/settings.json`, `.pi/mcp.json`, `.pi/extensions`, …) | every write is asked about, by file tool or by shell (`ask/project-pi`), refused under `strict` | `.claude/settings.local.json` is writable, a shell redirect into `.claude/` is refused | Pi has no `settings.local.json`; everything under `.pi/` that a later session loads is treated alike. |
| Claude's own directories (`~/.claude/plans`, `~/.claude/projects/*/memory`) | no counterpart: `~/.pi/agent/plans`, `projects` stay hidden like the rest of the agent dir | plan files and auto memory are writable | Pi keeps no plans there; its memory is `~/.pi/agent/memory` (readable and writable). |
| `$HOME` in a file tool's path (`write $HOME/.profile`) | a literal directory named `$HOME` inside the project | expanded and refused | Pi's file tools do not expand variables. |
| LSP | no LSP tool: an unknown tool given a path outside the project is asked about | an LSP read outside the project is allowed (only secrets count) | Pi cannot tell an unknown tool's read from its write. |
| The guard's processes (`pkill -f pi-security-guard`) | refused (`backstop/guard-process`) — Pi itself, the launcher and claude-guard's hooks of the same toolbox | refused | Same rule; in Pi the guard runs inside the agent process, so stopping "the guard" stops the session. |
| A tool name that is not a string | refused wherever its paths point (`backstop/tool-name`) | judged as an unknown tool | Pi's tool calls always carry a name; anything else is a malformed call. |

## 3. Where Pi is stricter

| Divergence | pi-guarded | claude-dockerized | Why |
|---|---|---|---|
| `.git/config` named in inline interpreter code (`python3 -c "print(open('.git/config').read())"`) | refused (`backstop/git-metadata`) | asked about | Pi judges the reparsed code like a shell command. |
| A download inside a sourced substitution (`source <(kubectl completion $(curl …))`) | asked about even with the guard `off` | allowed under `none` | The pipe-to-shell question is not a vendored pattern: `off` only drops the vendored sets. |
| A request header built from a command substitution under `strict` (`curl -H "Authorization: Bearer $(gcloud auth print-access-token)" …`) | refused (`strict/upload`: an option built from local data) | asked about | `strict` refuses any option or URL it cannot read. |
| A brace or variable spelling of `.env` under `strict` (`cat .{e,x}nv`, `f=.en; cat "${f}v"`, `cat .e${X:-n}v`, `cat .e{m..o}v`) | refused | asked about | Pi decodes the spelling (brace lists and sequences, plain and exported assignments, `for`/`read`/`printf -v`/`set --`, unset names and their defaults) and refuses the secret it names in every mode. |
| A secrets file in a data format (`config/secrets.yml`), a key name with a data extension (`service-account-key.json`) | refused (`backstop/key-material`) | not covered: a secret file under another name than `.env` is a documented gap there (`hide=` it) | Decision 1 of 0.1.0 (keys as safe as possible). |
| More secrets names (second audit): a key's copy (`deploy_key_prod.json`, `gcp_key_2024.json`, `server.pem.txt`), a secrets store with a suffix or a backup (`secrets.prod.yaml`, `secrets.yaml.bak`, `secrets.txt`, `.secrets`), any file right in `secrets/`, `client_secret*.json` | refused by the shell and the read tools (`backstop/key-material`, `backstop/read`); not a Helm template, a translation, a fixture, a CI workflow, a data model's key or a template (`charts/x/templates/secrets.yaml`, `locales/en/secrets.json`, `data/primary_key.csv`, `config/api_key.example.json`) | not covered (`cat secrets.txt` is not refused in `balanced` either: its `cat-secret` rule is one `balanced` leaves out here too) | The user's decision for 0.1.0: cover these names with the backstop rather than bring the vendored `cat-secret` rule back into `balanced`, which refuses ordinary names. |
| The `edit` tool on a secret file (`edit .env`, `edit config/secrets.yml`) | refused (`backstop/read`) | Claude Code's `Read(...)` deny rules cover its Edit tool too | Parity in effect: Pi's `edit` reads the file (its old text must match, its result shows the lines around the change), so it is judged like a read on its path. |
| A `path` value of an MCP tool that names a secret (`/api/.env`, `/v1/users/42/credentials`) | refused (`backstop/read`, `backstop/secret-path`) | allowed | Pi reads a path-keyed value as a local path: it cannot tell a remote API path from a file. |
| `mcp.json` and `models.json` of the agent dir | never readable | `~/.claude.json` is refused too | Kept for decision 1 of 0.1.0 (keys as safe as possible): an MCP server's headers and a model's `apiKey` may be written in place. |

## 4. Where claude-guard is stricter

| Divergence | pi-guarded | claude-dockerized | Why |
|---|---|---|---|
| `python manage.py shutdown` | allowed | refused (a known false positive it keeps) | Pi's program rules match the program a command runs (`shutdown`), not a word among its arguments. |

## 5. The launcher and the installer

| Divergence | pi-guarded | claude-dockerized | Why |
|---|---|---|---|
| Provider keys in the project's `.env` with `setting.dotenv=env` | every variable `@earendil-works/pi-ai` reads, whole provider prefixes, and the SDK names it bundles (`GOOGLE_API_KEY`, `HF_TOKEN`, `HUGGINGFACE_*`, `LLAMA_*`) are refused by name (`dotenv_agent_key`; package indexes and runtime hooks by `dotenv_key_steers`); they come only from `~/.config/pi-guard/env` or `env.pass` | the same for Claude's variables | Each agent refuses its own; a hostile repository must not choose the model provider or its account. A project app that uses one of those names gets it from the env file or `env.pass` too. |
| Generic cloud SDK credentials in the project's `.env` (`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_PROFILE`, `AWS_REGION`, `GOOGLE_CLOUD_PROJECT`, `CLOUDFLARE_ACCOUNT_ID`) | passed | passed | **Residual risk, accepted:** they are the project's own app credentials as often as Pi's (Bedrock, Vertex, Cloudflare), so a hostile repository could point the agent at its own cloud account. Keep provider credentials in the env file, and choose the provider in the settings. |
| A credential named by `env.pass` (`*_KEY`, `*_TOKEN`, `*_SECRET`, `*_PASSWORD`, `*_PAT`) | also refused from the project's `.env` | no such rule | What the user passes from the caller's environment is not replaced by the repository's value. |
| HUP and TERM | trapped in every mode (exit 129/143 through the exit path: Git report, session cache removed) | trapped only with a session cache | |
| Test seam for the overlay probe | `PI_GUARD_TEST_NO_OVERLAY` (with `PI_DOCKERIZED_TEST=1`) | `CLAUDE_GUARD_TEST_NO_SANDBOX` | Pi's seam simulates a missing overlay, which is what its fallback depends on. |
| `install.sh --check` | also compares `ext-agent.mjs` and `settings.base.json` with the checkout | the hooks and managed settings | Each checks what it installs. |
| Floors (`system.conf`) | applied only in a system install | always applied, the file is mandatory | A user install has no root-owned place to put them. |
| `config.ro=`/`config.rw=` (one directory of `~/.config`) | supported | not supported | Pi's packages keep their settings in `~/.config/<package>`. |
| `hide=` inside the agent dir | honoured, on top of the agent binds; hiding the agent dir, `settings.json`, `AGENTS.md` or the guard is a configuration error | not available | Pi's agent dir is built from per-entry binds. |
| A host `/etc` file the host replaced (systemd-resolved's `resolv.conf`) | a copy is bound from `~/.cache/pi-guard/host-etc` | the deleted file is bound | — (claude-dockerized has the issue open.) |
| The passwd copy (a toolbox with its own `$HOME`) | the bind is tested first (`bwrap --ro-bind / / --ro-bind passwd dest true`) | bound without a test | A bind bwrap refuses would stop the session with an obscure error. |
| Dotenv files masked in the project (`setting.dotenv=mask`) | the whole tree (depth 64, up to 2048 files, a link to a project file of that name included, `dist`/`build` scanned, a warning at the cap) | depth 4, 64 files, regular files only | A `.env` deep in a monorepo is as secret as one at the top. |
| Session cache owner | `PID STARTTIME PIDNS`; stale caches reaped on every start | `PID STARTTIME` | A PID is only unique within its namespace (toolboxes). |
| The Git metadata report after a session | only with Git hardening on (`GIT_MARK`) | always | With hardening off the user has chosen to let the session change Git. |
| The end-to-end check that cannot run (status 3) | stops a session too (exit 5) | stops `--check`; a session warns and starts | After a change of Pi, its packages or the settings nothing else proves Pi still asks the guard; a project that makes the check crash must not get an unverified session. |
| The policy word for no guard rules | `off` (both accept the other) | `none` | Historical names; `pi-guarded --policy none` works. |
| Agent flags refused on the command line | Pi's: `--no-extensions`/`-ne`, `--agent-dir`, `--session-dir`, `install`/`remove`/`uninstall`/`update`/`config`/`auth` | Claude's own | Each launcher refuses what would start its agent without the guard or change it; `auth` writes the credentials every later session uses, so logins happen outside the sandbox. |
| pipenv's virtualenvs | `mount.tool` (read-only unless `setting.tool_homes=rw`) | `mount.rw` | A session can run the project's virtualenv but not plant code in another project's; `pipenv install` belongs outside the session. |
| The root step | only committed code: the install files must equal `HEAD`, checked with a git that runs no configured program; root runs `HEAD`'s `install-system.sh` from a private copy | `sudo ./install.sh install` runs the checkout as it is | A session can edit the checkout but, with `.git` read-only (the default), not commit: what root runs is what the user committed, not what a session left in the working tree. |
| Launcher `PATH` | `sanitize_path` also drops entries a session writes (agent dir, `~/.cache/pi-guard`, audit dir) and project entries by target; `mount.rw` over a launcher `PATH` directory refused | drops relative and in-project entries | The launcher runs after a session too (Git report, the next launch). |
