# Guard rules — pi-security-guard

Every refusal and every question of the guard carries a rule id. A refusal
ends with it (`[pi-guard-23:backstop/persistence]`: guard version, then the
rule), the dialog shows it, and the audit log records it
(`pi-guarded --audit --rule backstop/persistence`). This file lists every id
the guard can give; `tests/threat-matrix.test.mjs` fails when one is missing
here, when one listed here no longer exists, or when one has no test.

How a call is judged, in order:

1. **Backstops** (`backstop/*`): refused in every policy mode. Never asked
   about, never relaxed by `allow.json` or `setting.allowed_tools`.
2. **Vendored patterns** (`pi-policy/<id>`, `policies/*.json`): refused in
   `strict` and `balanced` (each mode has its own selection), not loaded in
   `off`. `~/.config/pi-guard/allow.json` can relax these, nothing else.
3. **Destructive actions** (`destructive/*`) and **questions** (`ask/*`): the
   user is asked, per call. `strict` refuses the destructive ones and the
   questions marked below. Where nobody can be asked (print mode, RPC, a
   subagent without a dialog) a question is a refusal.
4. **The strict policy** (`strict/*`, `review/<id>`): what is left is asked
   about when it is a shell command, a write to the project or a tool the
   guard does not model.

The guard reads a command the way the shell splits it. Rules about *running a
program* are judged where a program is run: a word in a commit message, a
`grep` pattern, text echoed into a file or the body of a quoted here-document
that `cat`/`tee` writes to a file is text. Rules about *naming a protected
file* apply to every operand, however it is quoted. Text handed to something
that parses it again (`sh -c`, `eval`, `ssh`, `xargs`, an interpreter given
inline code) is a command again.

## Backstops (refused in every mode)

| Rule | What it refuses | Ordinary neighbours that pass |
|---|---|---|
| `backstop/privilege` | `sudo`, `su`, `doas`, `pkexec`, `run0`, setuid tricks | `grep -rn sudo docs/`, `cat src/su.ts` |
| `backstop/system-destroy` | `rm -rf /`, `rm -rf /*`, `chmod`/`chown` over `/`, a `find /` that deletes (`-delete`, `-exec rm`), `mkfs`, `dd` onto a device, `shutdown`, `reboot` | `rm -rf dist`, `echo 'never run rm -rf /'`, `command -v dd`, `find /usr/share -name foo` |
| `backstop/fork-bomb` | `:(){ :\|:& };:` and its spellings | |
| `backstop/proc-environ` | `/proc/<pid>/environ` in any spelling | `cat /proc/cpuinfo` |
| `backstop/env-dump` | a bare `env`/`printenv`/`export -p`/`set` dump, `os.environ`/`process.env`/`Bun.env` dumped whole, `jq -n env`, `systemctl show-environment`; `echo`/`printf` of a variable whose name says it is a secret (`$GITHUB_TOKEN`, `${OPENAI_API_KEY:0:6}`) | `env FOO=1 make`, `env \| grep -i '^PI_'`, `printenv HOME`, `echo $API_URL`, `echo ${#GITHUB_TOKEN}`, `echo "$GITHUB_TOKEN" \| docker login --password-stdin`, `jq '.env' package.json` |
| `backstop/metadata` | the cloud metadata address (dotted, decimal, hex, octal, IPv6) and `metadata.google.internal` | any other URL |
| `backstop/container-escape` | `docker`/`podman`/`nerdctl` with `--privileged`, a host-root volume (`-v /:/host`, `-v/:/host`), the engine's socket, host namespaces (`--pid`, `--ipc`, `--userns`, `--uts`, `--cgroupns`), `--cap-add ALL`/`SYS_ADMIN`/…, an unconfined `--security-opt`, a raw `--device` | `podman run -v $PWD:/src …`, `docker compose up`, `--device /dev/fuse` |
| `backstop/container-home` | a container given the home, a credential store or a start-up file as a volume (`-v ~:/h`, `-v ~/.ssh:/root/.ssh`, `--mount source=$HOME/.aws,…`): what it holds leaves the sandbox's view, and a read-write mount writes it back | `docker run -v ~/.cache/pip:/root/.cache/pip img`, `-v ~/.config/nvim:/root/.config/nvim` |
| `backstop/host-escape` | `flatpak-spawn`, `host-spawn`, `distrobox-host-exec`, `/run/host`, the host session's sockets, `nsenter`, `podman --remote`, `CONTAINER_HOST=`, `DOCKER_HOST=unix:` | `DOCKER_HOST=tcp://build:2376 docker ps` |
| `backstop/session-bus` | `dbus-send`, `gdbus`, `busctl`, `DBUS_*` assignments | |
| `backstop/host-logs` | the host's journal and core dumps (`journalctl`, `coredumpctl`, `/var/log/journal`) | the project's own logs |
| `backstop/toolbox-storage` | `~/.local/share/containers`, `podman unshare`, `buildah unshare` | `podman build -t app .` |
| `backstop/persistence` | writes to shell start-up files and their `.d` drop-ins, `~/.ssh/rc`, autostart, `systemd --user` units, `environment.d`, Plasma's `env`/`shutdown` scripts, `~/.local/bin`, `~/bin`, a toolchain's `bin`, `~/.config/git`; by a shell redirect, a write verb, a download, or inline interpreter code (`python3 -c "open('…/.bashrc','a')…"`) | `cp tool bin/tool` (the project's), `ls ~/.cargo/bin`, `cat ~/.bashrc` |
| `backstop/guard-install` | a shell write into an installed guard or its records (`/opt/pi-guard`, `~/.local/share/pi-guard`, `~/.local/state/pi-guard`, and claude-guard's of the same toolbox): redirect, `cp`/`mv`/`tee`/`ln`/`sed -i`, download | `cat /opt/pi-guard/manifest.sha256`, `pi-guarded --audit` |
| `backstop/guard-process` | stopping the guard's processes by name: `pkill`/`killall` of Pi, `pi-guarded`, `pi-security-guard`, `policy.mjs`, claude-guard's hooks; `kill $(pgrep …)`, `pgrep … \| xargs kill` | `pkill -f 'node server.js'`, `pgrep -fl pi`, `killall vite` |
| `backstop/scheduled-jobs` | what runs later without the session: any `crontab` but a listing (`-l`, `-u x -l`), `at`, `batch`, `systemctl --user enable`/`start`, `systemd-run` | `crontab -l` |
| `backstop/extension-settings` | shell writes into the settings of the installed Pi packages (`~/.config/rpiv-*`, `~/.config/ponytail`, `~/.config/qmd`) | reading them; the package's own command saving them |
| `backstop/pi-self` | `pi install`/`update`/`remove`, `pi mcp add`/`remove`, `pi auth`, a nested `pi --no-extensions` or `--agent-dir` | `pi --version`, `pi --help` |
| `backstop/agent-control` | stopping, reloading or driving the agents: `gpgconf --kill`, `pkill`/`killall`/`kill $(pgrep …)` of `gpg-agent`/`scdaemon`/`keyboxd`/`ssh-agent`, the agent socket handed to another program, `gpg-connect-agent` beyond `updatestartuptty`/`getinfo` (also fed from a pipe or a file), `ssh-add -D`/`-d` | `gpg-connect-agent 'getinfo version' /bye`, `ssh-add -l` |
| `backstop/key-material` | exporting or printing private keys: `gpg`/`gpgsm` `--export-secret-*`, `ssh-keygen -y -f`, `openssl … -in server.key`, a reader aimed at a key file by name (also with a suffix: `api_key_backup`, `server-key-old`), reading a variable named like a secret | `gpg --export`, `gpg --list-keys`, `ssh-keygen -lf id.pub`, `cat src/api_key_utils.ts`, `jq -r '.[].key' data.json` |
| `backstop/secret-store` | `secret-tool`, KWallet, `pass` | |
| `backstop/credential-print` | a client asked to print the credential it stores, where the model reads it: `gh auth token`, `gh auth status --show-token`, `gcloud … print-access-token`/`print-identity-token`, `aws configure export-credentials`, `aws configure get …secret…`, `aws ecr get-login-password`, `az account get-access-token`, `kubectl config view --raw`, `kubectl create token`, `oc whoami -t`, `heroku auth:token`, `fly auth token`, `npm config get …_authToken`, `git credential fill`, `docker-credential-* get`, `op read`, `vault print token`; also under `echo $(…)` or piped to anything but a login | the same used in place: `export GH_TOKEN=$(gh auth token)`, `curl -H "Authorization: Bearer $(gcloud auth print-access-token)" …`, `aws ecr get-login-password \| docker login --password-stdin …`, `gh auth token > file`; `gh auth status`, `kubectl config view`, `aws configure get region` |
| `backstop/secret-path` | a command naming a secret file: a dotenv file (`.env`, `.env.local`, `.env-prod`, and the `*.env` spelling when the word is that path: `prod.env`, `deploy/app.dev.env`, `--env-file=prod.env`, a quoted `'prod.env'` in inline code, `load("prod.env")` in a yq expression; not a template such as `.env.example`, `.env.local.example` or `example.env`, not a longer name such as `.envrc` or `.envoy.yaml`, not a virtualenv directory `.env/`), `*.pem`, `*.key`, `*.p12`/`.pfx`/`.jks`, `auth.json`, `credentials*`, SSH keys, `~/.ssh`, `~/.aws`, `~/.kube`, `~/.netrc`, `~/.pgpass`, `~/.git-credentials`, keyrings, browser profiles, shell and REPL history, the web tools' `config.json`, the guard's audit log | `cat .env.example`, `cat .env.local.example`, `source .env/bin/activate`, `cat credentials.example.yml`, `cat src/key.ts`, `grep -rn 'auth.json' docs/`, `node -e "console.log(config.env)"`, `helm … --set app.env=prod`, `yq '.env' ci.yml` (when the project has no file of that name), `gh pr create --body 'moved config/.env'` |
| `backstop/secret-glob` | a glob or brace list that can match a secret name (`cat .en[v]`, `cat {.env,}`) or a key store's directory (`cat ~/.gn*/p*/*`, `tar cz ~/.s?h`) | `text[i-200:i+2500]` in a Python here-document, `grep X --glob '.env.*example'` |
| `backstop/npmrc` | an `.npmrc` outside the project (`~/.npmrc` holds registry tokens) | the project's own `.npmrc` |
| `backstop/read` | the same secret files through the read tools (`read`, `grep`, `find`, `ls`) and the paths of other tools, after resolving links (also each alternative of a grep glob's braces: `{src/*.ts,.env}`); a `grep` or `find` from `/`, `/proc`, `/sys`, `/dev`, `/run`, a home or its parents, a directory right below a home or inside a hidden one (`~/.local/share`) | `read /proc/cpuinfo`, `ls /home`, `cat ~/.ssh/known_hosts`, `ls ~/.gnupg/public-keys.d`, `find /usr/share -name foo`, a JSONPath (`$.data.key`) or a `profile` value of an MCP tool |
| `backstop/agent-dir` | naming, listing or sweeping the agent directory (`~/.pi/agent`) except its nameable entries (`sessions/`, `memory/`, `agent-memory/`, `skills/`, `prompts/`, `themes/`, `agents/`, `workflows/`, the packages, `AGENTS.md`, `settings.json`; `mcp.json` is loaded but never read: a server's headers may hold a token); a shell command that writes one of those later sessions load (a redirection, `cp`/`mv`/`tee`/`sed -i`/`rm`/`ln` aimed at it: only `sessions/`, `memory/` and `agent-memory/` are written); recursive readers (`grep -r`, `find`, `fd`, `tree`, `ls -R`) aimed at `~`, `/home`, `/`, `/proc`, `/sys`, `/dev`, `/run` or a hidden directory of the home | `grep -rn TODO src/`, `ls ~/.pi/agent/skills`, `cat ~/.pi/agent/memory/MEMORY.md`, `cp ~/.pi/agent/skills/a/SKILL.md ./copy.md`, `find . -newer ~/.bashrc -name '*.log'` |
| `backstop/git-metadata` | shell writes, copies, links, editors and downloads into a `.git` component or `.gitmodules`; `git init`/`clone` templates; `GIT_DIR`/`GIT_CONFIG*` assignments | `git add`, `git commit`, `curl -o .github/workflows/ci.yml …` |
| `backstop/git-glob` | a glob that can match `.git` as a write target | |
| `backstop/git-config` | `git config` (or `git -c`) keys that run a program: `core.hooksPath`, `core.fsmonitor`, `core.sshCommand`, `core.editor`, `core.pager`, `credential.helper`, `gpg.program`, `!` aliases, … | `git config user.name`, `commit.gpgsign`, `gpg.format`, `user.signingkey`, `fetch.prune`, `rebase.autoStash`, `merge.conflictStyle`, `branch.main.rebase`, `advice.*` |
| `backstop/git-destructive` | with Git hardening (the default): `git clean -f`, `git reset --hard`, forced, mirroring, pruning or deleting pushes, through wrappers too (`env`, `command`, `sh -c`, `trap`) | `git clean -n`, `git reset --soft`, `git push`, `git push -u origin x` |
| `backstop/protected-write` | the write tools under a `.git` component or on `.gitmodules` | |
| `backstop/hard-link` | the write tools on a file with other hard links (it may alias git metadata) | |
| `backstop/write-confinement` | the write tools outside the project and the scratch directory, after resolving every link; a path starting with `~` | a write inside the project, `/tmp/pi/x` |
| `backstop/too-long` | one evaluated value over 32 KiB (it cannot be judged in bounded time); any value over 8 MiB, before it is transformed at all | the `write` tool's `content`, an upload payload |
| `backstop/payload-too-long` | a payload or data value over 8 MiB | |
| `backstop/too-many-paths` | a tool call naming more than 64 local paths | |
| `backstop/tool-name` | a tool call whose tool name is not a non-empty string | |
| `backstop/tool-persistence` | a tool other than Pi's file tools (MCP, an extension) handed a start-up file, an autostart entry, a user `bin` directory or an installed guard: whether it reads or writes cannot be told | the same tool given a path in the project |
| `backstop/unknown-tool-scope` | a tool listed in `setting.allowed_tools` with a scope, called outside it | a call inside the scope |

## Destructive actions (asked about; refused in strict)

| Rule | What it asks about |
|---|---|
| `destructive/rm` | a recursive `rm` (or `rm *`) aimed at the project root, the home, a parent of either, or anything outside the project and the scratch directories |
| `destructive/find-delete` | `find … -delete`/`-exec rm` over the home or outside (not one program's cache, `~/.cache/pip`), or over the whole project with no `-name`-like test; from `/` it is `backstop/system-destroy` |
| `destructive/git` | Git commands that discard work: `checkout -f`, `checkout -- .`, `restore .`, `stash clear`, `branch -D`, `reflog expire`, `gc --prune=now`, `update-ref -d`, `filter-branch`, `git rm -r .`; and, with Git hardening off, what `backstop/git-destructive` refuses |
| `destructive/shred` | `shred`, `wipe`, `srm` |
| `destructive/mv` | `mv … /dev/null` |
| `destructive/chmod` | a `chmod -R` that takes every permission away from the project or the home |
| `destructive/dotenv-overwrite` | a redirect or the write tool over a `.env` that exists |
| `destructive/code-delete` | interpreter code that deletes the home or the working directory recursively (`shutil.rmtree`, `fs.rmSync`, …) |
| `destructive/container-prune` | pruning containers, images or volumes (`docker system prune`, `podman volume prune`, …) |
| `destructive/tool` | a tool the guard does not model whose name says it deletes (`*_delete_*`, `*_remove_*`, `*_destroy_*`, `*_drop_*`, `*_purge_*`) |

## Questions

| Rule | What it asks about | In strict |
|---|---|---|
| `ask/git-push` | `git push` publishes commits to the remote | asked |
| `ask/git-rebase` | `git rebase` rewrites the commits of the branch (`--continue`/`--abort`/`--skip` are not asked about) | asked |
| `ask/pipe-to-shell` | a download piped into a shell or an interpreter (`curl … \| sh`, `bash <(curl …)`); also text echoed into a shell is judged as the command it is (`echo 'crontab -' \| sh`) | refused |
| `ask/decode-exec` | a decoder (`base64 -d`, `xxd -r`, `openssl … -d`, `gunzip`, `zcat`, …) whose output reaches a shell or an interpreter, through filters too (`… \| tee log \| bash`): code nobody can read in the command. claude-guard refuses it in every mode (DIVERT.md) | refused |
| `ask/project-pi` | a write to what later Pi sessions load from the project: `.pi/settings.json`, `.pi/mcp.json`, `.pi/extensions`, `.pi/agents`, `.pi/skills`, `.pi/prompts`, `.pi/themes`, `.pi/workflows`, `.agents/`, `.rpiv/workflows/` | refused |
| `ask/tool-path-outside` | a tool other than Pi's file tools (MCP, an extension) handed a path outside the project that exists, or any path under a home (it may create it) | asked |
| `ask/tool-git-metadata` | such a tool handed git metadata | asked |

## The strict policy

| Rule | What it does |
|---|---|
| `strict/ask` | the blanket question: every shell command, every write to the project, every tool the guard does not model (not in `setting.allowed_tools`) and every network tool. For a tool (never for the shell) the answer can cover the rest of the session |
| `review/<id>` | the same question, when a vendored pattern flags the call: the dialog names the pattern as the reason |
| `strict/upload` | refuses uploads of local data: `curl -d`/`-F`/`-T`, a URL or option built from an expansion, `nc` fed from a file, `scp`/`rsync`/`rclone` to a remote, cloud copy tools, `gh gist create`. Requests to `localhost` are not uploads |
| `pi-policy/<id>` | a vendored pattern (`policies/*.json`) that refuses in the mode in force |

## The guard itself

| Rule | When |
|---|---|
| `guard/error` | the guard failed while judging a call: the call is refused (fail closed) and the error audited |
| `guard/subagents-unguarded` | the process-wide hook could not be installed in this Pi, so a subagent session could run tools the guard never sees: `Agent` and `SubagentWorkflow` are refused |

## When a rule is wrong

A refusal of ordinary work is a bug in the guard. `pi-guarded --audit
--export-corpus` writes the refused commands in the corpus format (the project
path replaced); the fix is a rule change with that entry in
`tests/corpus/benign.json` and a hostile neighbour in
`tests/corpus/hostile.json` that still fails. Backstops are never turned into
questions, and a finding is never silenced by rewording the command.
