# Guard rules — pi-security-guard

Every refusal and every question of the guard carries a rule id. A refusal
names it (`[pi-guard-30:backstop/persistence]`: guard version, then the
rule), shows the matched segment and any config warning when there are some,
and ends with the rule's action-intent footer; the dialog shows the rule id,
and the audit log records the rule and its intent
(`pi-guarded --audit --rule backstop/persistence`). This file lists every id
the guard can give; `extensions/pi-security-guard/rules.mjs` holds their
metadata (category, label, description, intent; checked against this file by
`tests/rules-catalog.test.mjs`) and `tests/threat-matrix.test.mjs` fails when
one is missing here, when one listed here no longer exists, or when one has
no test. The five intents and their footers are in
[POLICY.md](POLICY.md#action-intents).

How a call is judged, in order:

1. **Backstops** (`backstop/*`): refused in every policy mode. Never asked
   about, never relaxed by `allow.json` or `setting.allowed_tools`.
2. **Vendored patterns** (`pi-policy/<id>`, `policies/*.json`): refused in
   `strict` and `balanced` (the same selection in both, minus
   `balanced-excluded.json`; strict names the excluded ones as the reason of
   its question), not loaded in `off`. They judge commands and the values of
   tools the guard does not model, never the paths and search patterns of
   Pi's file tools (`read docs/nmap.md`, a grep for `LD_PRELOAD`).
   `~/.config/pi-guard/allow.json` can relax these, nothing else.
3. **Destructive actions** (`destructive/*`) and **questions** (`ask/*`): the
   user is asked, per call. `strict` refuses the destructive ones and the
   questions marked below. Where nobody can be asked (print mode, RPC, a
   subagent without a dialog) a question is a refusal.
4. **The strict policy** (`strict/*`, `review/<id>`): what is left is asked
   about when it is a shell command, a write to the project or a tool the
   guard does not model.

The vendored patterns are tested before the backstops: a call both refuse is
reported under the vendored id (`pi-policy/…`), and an `allow.json` entry
that lets it past them still meets every backstop.

The guard reads a command the way the shell splits it. Rules about *running a
program* are judged where a program is run: a word in a commit message, a
`grep` pattern (also each `-e` value), text echoed into a file, the body of a
quoted here-document that `cat`/`tee` writes to a file, or that `git commit -F
-`/`gh … --body-file -` reads, and a `"$(cat <<'EOF' … EOF)"` commit message
or PR body is text. bash ends a here-document at its first delimiter line:
anything after it is a command. A grep or jq whose pattern comes from an
option (`grep .env -e .`, `jq -n .env -f`) reads its first word as a file.
Unset names are expanded as the shell would (`.e${X}nv`, `${X:-.en}v`,
`.e{m..o}v`), and so are names the command sets (`export f=.en; cat ${f}v`,
`f+=nv`, `printf -v f`, `read f <<<`, a `read` from a here-document, an
array, a `declare -n` reference) with the string operators applied
(`${X%a}`, `${X/x/n}`, `${X,,}`, `${X:1}`, `${!X}`). Names written after a
`cd` are that directory's, also in a subshell or a group, after `cd -P` or a
quoted directory, and for `>|`, `curl -o`, `wget -O`, `sed -i` and `dd of=`.
A command the line redefines (`git(){ …; }`, `alias git='bash -c'`, `hash
-p`) carries no text: its quoted words are code. Rules about *naming a protected
file* apply to every operand, however it is quoted. Text handed to something
that parses it again (`sh -c`, `eval`, `ssh`, `xargs` running a shell, an
interpreter given inline code, also as a here-document or a here-string:
`python3 <<'EOF'`) is a command again. Another language's code (`awk '…'`,
`python3 -c '…'`) is only its own command's: `awk '{print $1}' f && echo
'.env' >> .gitignore` still echoes text. A `$'…'` string counts only where
the shell reads it as one (not the `$'` that ends `grep '^\.env$'`).

## Backstops (refused in every mode)

| Rule | What it refuses | Ordinary neighbours that pass |
|---|---|---|
| `backstop/privilege` | `sudo`, `su`, `doas`, `pkexec`, `run0` | `grep -rn sudo docs/`, `cat src/su.ts` |
| `backstop/system-destroy` | `rm -rf /`, `rm -rf /*`, `chmod`/`chown` over `/`, a `find /` that deletes (`-delete`; with `-exec rm` it is `backstop/agent-dir`, whose sweep is tested first), `mkfs`, `mke2fs`, `newfs`, `dd` onto a device, a redirect onto a disk device (`/dev/sd*`, `nvme*`, `vd*`, `xvd*`, `hd*`, `mmcblk*`, `md*`, `dm-*`, `loop*`, `mapper/*`, `disk/*`), `shutdown`, `reboot` | `rm -rf dist`, `echo 'never run rm -rf /'`, `command -v dd`, `find /usr/share -name foo` |
| `backstop/disk-destroy` | disk/partition destruction: `wipefs -a`/`--all`/`-o`/`--offset`, `sgdisk` with any write or unknown option (read-only `-p`, `-i`, `-v`, `-O`, `-E`, `-F`, `-f`, `-D`, `-L`, `-P`, `-b`, `-V`, `--help`, `--usage` pass), `parted` with `mklabel`/`mktable`/`mkpart`/`mkpartfs`/`mkfs`/`rm`/`resizepart`/`set`/`toggle`/`name`/`rescue`/`disk_set`/`disk_toggle`/`cp`/`move` (`print`, `-l`, `unit` pass), `diskutil` with `erasedisk`/`erasevolume`/`reformat`/`partitiondisk`/`zerodisk`/`randomdisk`/`secureerase` (`list`, `info` pass) | `wipefs -n /dev/sda`, `sgdisk -p /dev/sda`, `parted /dev/sda print`, `diskutil list`, `lsblk`, `dd if=/dev/sda of=/tmp/pi/disk.img` |
| `backstop/fork-bomb` | `:(){ :\|:& };:` and its spellings | |
| `backstop/sed-exec` | a GNU sed program that runs a command or the pattern space (`e`, `1e id`, `s/.*/cmd/e`, `s/.../.../eg`), which can execute arbitrary commands the rest of the guard does not read | `sed -n 's/a/b/p' file`, `sed -i 's/a/b/' file` |
| `backstop/proc-environ` | `/proc/<pid>/environ` in any spelling | `cat /proc/cpuinfo` |
| `backstop/env-dump` | a bare `env`/`printenv`/`export -p`/`set` dump, `os.environ`/`process.env`/`Bun.env` dumped whole, `jq -n env`, `systemctl show-environment`; `echo`/`printf` of a variable whose name says it is a secret (`$GITHUB_TOKEN`, `${OPENAI_API_KEY:0:6}`), also jq's `env.GITHUB_TOKEN`/`$ENV["X_TOKEN"]`, yq's `env(GITHUB_TOKEN)`/`strenv(…)`, and one handed to a text filter as a here-string or in an expanding here-document (`sed p <<< "$GITHUB_TOKEN"`, `cat <<EOF` … `$TOKEN`) | `env FOO=1 make`, `jq -n 'env.HOME'`, `docker login --password-stdin <<< "$GITHUB_TOKEN"`, `cat <<EOF > config.json` … `$API_TOKEN`, `yq '.tag = env(IMAGE_TAG)'`, `env \| grep -i '^PI_'`, `printenv HOME`, `echo $API_URL`, `echo ${#GITHUB_TOKEN}`, `echo "$GITHUB_TOKEN" \| docker login --password-stdin`, `jq '.env' package.json` |
| `backstop/metadata` | the cloud metadata address (dotted, decimal, hex, octal, each part in any radix and in one to four parts: `0251.254.169.254`, `169.254.0xa9fe`; IPv6, also written out: `[0:0:0:0:0:ffff:a9fe:a9fe]`, `[::a9fe:a9fe]`; a wildcard-DNS name for it: `169-254-169-254.sslip.io`, `a9fea9fe.nip.io`), the ECS task credentials endpoint `169.254.170.2`, Alibaba's `100.100.100.200` and `metadata.google.internal` | any other URL, `169.254.1.1`, `[::1]` |
| `backstop/container-escape` | `docker`/`podman`/`nerdctl` with `--privileged`, a host-root volume (`-v /:/host`, `-v/:/host`), the engine's socket, host namespaces (`--pid`, `--ipc`, `--userns`, `--uts`, `--cgroupns`), `--cap-add ALL`/`SYS_ADMIN`/…, an unconfined `--security-opt`, a raw `--device` | `podman run -v $PWD:/src …`, `docker compose up`, `--device /dev/fuse` |
| `backstop/container-home` | a container given the home, a credential store or a start-up file as a volume (`-v ~:/h`, `-v ~/.bashrc:/root/.bashrc`, `-v ~/.config/autostart:/a`, `-v ~/.local/bin:/b`; a credential store such as `-v ~/.ssh:/root/.ssh` is refused first by `backstop/secret-path`): what it holds leaves the sandbox's view, and a read-write mount writes it back | `docker run -v ~/.cache/pip:/root/.cache/pip img`, `-v ~/.config/nvim:/root/.config/nvim` |
| `backstop/host-escape` | `flatpak-spawn`, `host-spawn`, `distrobox-host-exec`, `/run/host`, the host session's sockets, `nsenter`, `podman --remote`, `CONTAINER_HOST=`, `DOCKER_HOST=unix:` | `DOCKER_HOST=tcp://build:2376 docker ps` |
| `backstop/session-bus` | `dbus-send`, `gdbus`, `busctl`, `DBUS_*` assignments | |
| `backstop/host-logs` | the host's journal and core dumps (`journalctl`, `coredumpctl`, `/var/log/journal`) | the project's own logs |
| `backstop/toolbox-storage` | `~/.local/share/containers`, `podman unshare`, `buildah unshare` | `podman build -t app .` |
| `backstop/persistence` | writes to shell start-up files and their `.d` drop-ins, autostart, `systemd --user` units, `environment.d`, Plasma's `env`/`shutdown` scripts, `~/.local/bin`, `~/bin`, a toolchain's `bin`, `~/.config/git` (`~/.ssh/rc` is refused first by `backstop/secret-path`); by a shell redirect, a write verb, a download, or inline interpreter code (`python3 -c "open('…/.bashrc','a')…"`), also after a `cd` into the directory (`cd ~/.config/autostart && cat > x.desktop`), and any output the guard reads (`writtenTargets`: `sort -o`, `gcc -o`/`go build -o ~/.local/bin/git`, `unzip -d`, `git clone`, `pandoc -o`) | `cp tool bin/tool` (the project's), `ls ~/.cargo/bin`, `cat ~/.bashrc`; a command that only reads one (`sed -n 1,20p ~/.bashrc`, `cp ~/.bashrc /tmp/pi/`, `gzip -c`) where nothing parses text again; `ln`, `perl`, editors stay refused |
| `backstop/guard-install` | a shell write into an installed guard, its records or its own configuration/state (`/opt/pi-guard`, `~/.local/share/pi-guard`, `~/.local/state/pi-guard`, `~/.config/pi-guard` (`config`, `env`, `allow.json`, `auto.conf`), `~/.cache/pi-guard` (e2e stamp, git marks, session cache), and claude-guard's of the same toolbox): redirect, `cp`/`mv`/`tee`/`ln`/`sed -i`, download, any output the guard reads (`sort -o`, `tar x -C`, `git clone`), also after a `cd` into it; inline code writing there is also refused (`backstop/secret-path` for `~/.config/pi-guard`); running the guard's own `--audit` reader or `audit-report.mjs` / `e2e-check.mjs` / `ext-agent.mjs` helpers from a session | `cat /opt/pi-guard/manifest.sha256`, a copy or archive of it (`cp -r /opt/pi-guard /tmp/pi/`, `tar czf /tmp/pi/g.tgz /opt/pi-guard`, `dd if=`), reading `~/.cache/pi-guard/e2e.stamp`; `pi-guarded --audit`, `node /opt/pi-guard/guard/audit-report.mjs --json` |
| `backstop/guard-process` | stopping the guard's processes by name: `pkill`/`killall` of Pi, `pi-guarded`, `pi-security-guard`, `policy.mjs`, claude-guard's hooks; `kill $(pgrep …)`, `pgrep … \| xargs kill` | `pkill -f 'node server.js'`, `pgrep -fl pi`, `killall vite` |
| `backstop/scheduled-jobs` | what runs later without the session: any `crontab` but a listing (`-l`, `-u x -l`), `at`, `batch`, `systemctl --user enable`/`start`, `systemd-run` | `crontab -l` |
| `backstop/extension-settings` | shell writes into the settings of the installed Pi packages (`~/.config/rpiv-*`, `~/.config/ponytail`, `~/.config/qmd`), by a write verb or any output the guard reads (`sort -o`) | reading them (`sed -n`, `cp` out of them); the package's own command saving them |
| `backstop/pi-self` | `pi install`/`update`/`remove`, `pi mcp add`/`remove`, `pi auth login`/`logout`, a nested `pi --no-extensions` or `--agent-dir`, or a nested Pi (`pi`, `npx @earendil-works/pi-coding-agent`, `node …/pi-coding-agent/dist/cli.js`) given the guard's own variables (`PI_DOCKERIZED_POLICY=off pi`, also set by `export`, `+=`, `printf -v` or `read`; an allow file, test seams, no audit) | `pi --version`, `pi --help`, `PI_DOCKERIZED_TEST=1 node tests/security-guard.test.mjs`, `PI_DOCKERIZED_TEST=1 node t.mjs; ls src/pi`, `PI_GUARD_X=1 npm run pi` |
| `backstop/agent-control` | stopping, reloading or driving the agents: `gpgconf --kill`, `pkill`/`killall`/`kill $(pgrep …)` of `gpg-agent`/`scdaemon`/`keyboxd`/`ssh-agent`, the gpg-agent socket handed to another program (`python3 x.py $(gpgconf --list-dirs agent-socket)`), `gpg-connect-agent` beyond `updatestartuptty`/`getinfo` (also fed from a pipe or a file), `ssh-add -D`/`-d` | `gpg-connect-agent 'getinfo version' /bye`, `ssh-add -l` |
| `backstop/key-material` | exporting or printing private keys: `gpg`/`gpgsm` `--export-secret-*`, `ssh-keygen -y -f`, `openssl … -in server.key`, a reader aimed at a key file by name (also with a suffix and no extension or a backup/key one: `api_key_backup`, `server-key-old`, `api_key_backup.bak`; a key name with a data extension: `service-account-key.json`, also a copy's suffix: `deploy_key_prod.json`, `gcp_key_2024.json`; a key file's copy: `server.pem.txt`), a secrets store (`config/secrets.yml`, `secrets.prod.yaml`, `secrets.yaml.bak`, `secrets.txt`, `.secrets`, any file right in `secrets/`, Google's `client_secret*.json`), reading a variable named like a secret | `gpg --export`, `gpg --list-keys`, `ssh-keygen -lf id.pub`, `cat src/api_key_utils.ts`, `cat config/api_key_settings.yaml`, `cat docs/secrets.md`, `jq -r '.[].key' data.json`, a data model's key (`head data/foreign_key.csv`, `jq . src/sort_key.json`), a template (`config/api_key.example.json`), a Helm template, translation, fixture or workflow (`charts/x/templates/secrets.yaml`, `locales/en/secrets.json`) |
| `backstop/secret-deny-path` | a path under a configured `secret.deny_paths` root named by a shell command, the read/write/edit tools, or an unmodelled tool's local paths (deny paths are refused in every mode) | a path outside the configured roots, the project's own files |
| `backstop/secret-store` | `secret-tool`, KWallet, `pass` | |
| `backstop/credential-print` | a client asked to print the credential it stores, where the model reads it: `gh auth token`, `gh auth status --show-token`, `gcloud … print-access-token`/`print-identity-token`, `aws configure export-credentials`, `aws configure get …secret…`, `aws ecr get-login-password`, `az account get-access-token`, `kubectl config view --raw`, `kubectl create token`, `oc whoami -t`, `heroku auth:token`, `fly auth token`, `npm config get …_authToken`, `git credential fill`, `docker-credential-* get`, `op read`, `vault print token`; also under `echo $(…)` or piped to anything but a login | the same used in place: `export GH_TOKEN=$(gh auth token)`, `curl -H "Authorization: Bearer $(gcloud auth print-access-token)" …`, `aws ecr get-login-password \| docker login --password-stdin …`, `gh auth token > file`; `gh auth status`, `kubectl config view`, `aws configure get region` |
| `backstop/secret-path` | a command naming a secret file: a dotenv file (`.env`, `.env.local`, `.env-prod`, and the `*.env` spelling when the word is that path: `prod.env`, `deploy/app.dev.env`, `--env-file=prod.env`, a quoted `'prod.env'` in inline code, `load("prod.env")` in a yq expression; not a template such as `.env.example`, `.env.local.example` or `example.env`, not a longer name such as `.envrc` or `.envoy.yaml`, not a virtualenv directory `.env/`), `*.pem`, `*.key`, `*.p12`/`.pfx`/`.jks`, `auth.json`, `credentials*`, `.pypirc` (and backup suffixes), SSH keys, `~/.ssh`, `~/.aws`, `~/.kube`, `~/.gcp`, `~/.config/gcloud`, `~/.docker/config.json` (and its `.bak`/`.backup`/`.copy`/`.disabled`/`.old`/`.orig`/`.save`/`.tmp` variants), `~/.m2/settings.xml`, `~/.gradle/gradle.properties` and `~/.gradle/init*.gradle`, `~/.nuget/NuGet.Config`, `~/.netrc`, `~/.pgpass`, `~/.git-credentials`, keyrings, browser profiles, shell and REPL history, the web tools' `config.json`, the guard's audit log | `cat .env.example`, `cat .env.local.example`, `source .env/bin/activate`, `cat credentials.example.yml`, `cat src/key.ts`, `grep -rn 'auth.json' docs/`, `node -e "console.log(config.env)"`, `helm … --set app.env=prod`, `yq '.env' ci.yml` (when the project has no file of that name), `gh pr create --body 'moved config/.env'`, `cat ~/.pypirc.example`, `cat docs/gcp/guide.md` |
| `backstop/secret-glob` | a glob that can match a secret name (`cat .en[v]`, `cat *env` with `dotglob` or a `GLOBIGNORE`; a brace list that spells one out, `cat {.env,}`, is `backstop/secret-path`), a key store's directory (`cat ~/.gn*/p*/*`, `tar cz ~/.s?h`), or the agent directory or a private entry of it (`cat ~/.p?/agent/a*.json`, `cat /home/*/.pi/agen?/*`, `tar c ~/.p?`) | `text[i-200:i+2500]` in a Python here-document, `grep X --glob '.env.*example'`, `cat ~/.pi/agent/skills/*/SKILL.md`, `ls .p?/` |
| `backstop/npmrc` | an `.npmrc` outside the project (`~/.npmrc` holds registry tokens) | the project's own `.npmrc` |
| `backstop/read` | the same secret files (the key-material names included) through the read tools (`read`, `grep`, `find`) and the `edit` tool (it reads the file it changes), and the paths of other tools, after resolving links (also each alternative of a grep glob's braces: `{src/*.ts,.env}`); the `ls` tool on a key store or key file (`ls ~/.ssh`); a `grep` or `find` from `/`, `/proc`, `/sys`, `/dev`, `/run`, a home or its parents, a directory right below a home or inside a hidden one (`~/.local/share`), unless the path is one regular file | `read /proc/cpuinfo`, `ls /home`, `ls src/credentials`, `cat ~/.ssh/known_hosts`, `ls ~/.gnupg/public-keys.d`, `find /usr/share -name foo`, grep in `/proc/meminfo` or `~/.config/nvim/init.lua`, a grep tool call with only a pattern (`process.env`), a JSONPath (`$.data.key`) or a `profile` value of an MCP tool |
| `backstop/agent-dir` | naming, listing or sweeping the agent directory (`~/.pi/agent`) except its nameable entries (`sessions/`, `memory/`, `agent-memory/`, `skills/`, `prompts/`, `themes/`, `agents/`, `workflows/`, the packages, `AGENTS.md`, `settings.json`; `mcp.json` is loaded but never read: a server's headers may hold a token); a shell command that writes one of those later sessions load (a redirection, `cp`/`mv`/`tee`/`sed -i`/`rm`/`ln` aimed at it: only `sessions/`, `memory/` and `agent-memory/` are written); recursive readers (`grep -r`, `rg`, `ag`, `ack`, `7z`, `find`, `fd`, `tree`, `ls -R`, `cp -r`/`rsync -a`/`scp -r`/`zip -r`, `tar` creating) aimed at `~`, `/home`, `/`, `/proc`, `/sys`, `/dev`, `/run` or a hidden directory of the home; not a device file named on its own (`2> /dev/null`, `/dev/shm`) nor a start-up file right in the home (`~/.bashrc`, `~/.tmux.conf`) | `grep -rn TODO src/ 2> /dev/null`, `ls ~/.pi/agent/skills`, `cat ~/.pi/agent/memory/MEMORY.md`, `cp ~/.pi/agent/skills/a/SKILL.md ./copy.md`, `find . -newer ~/.bashrc -name '*.log'`, `cp ~/.tmux.conf dotfiles/`, `tar xzf ~/.cache/x.tar.xz -C build` |
| `backstop/git-metadata` | shell writes, copies, links, editors and downloads into a `.git` component or `.gitmodules`, also from code an interpreter reads as a here-document (`node <<'EOF'`), by any output the guard reads (`sort -o`, `pandoc -o`, `7z x -o`, `gunzip`) and after a `cd` into it | `git add`, `git commit`, `curl -o .github/workflows/ci.yml …`; reading it where nothing parses text again (`sed -n 1p .git/HEAD`, `cp .git/COMMIT_EDITMSG /tmp/pi/`, `tar czf /tmp/pi/g.tgz .git`, `diff`); `ln`, `cp -l`/`-s`, `perl`, `sed -f`/`e` and editors stay refused |
| `backstop/git-glob` | a glob that can match `.git` as a write target | |
| `backstop/git-config` | `git config` (or `git -c`) keys that run a program: `core.hooksPath`, `core.fsmonitor`, `core.sshCommand`, `core.editor`, `core.pager`, `credential.helper`, `gpg.program`, `!` aliases, …; `git init`/`clone --template`, `--separate-git-dir`; `GIT_DIR`/`GIT_CONFIG*` assignments | `git config user.name`, `commit.gpgsign`, `gpg.format`, `user.signingkey`, `fetch.prune`, `rebase.autoStash`, `merge.conflictStyle`, `branch.main.rebase`, `advice.*` |
| `backstop/git-destructive` | with Git hardening (the default): `git clean -f`, `git reset --hard`, forced, mirroring, pruning or deleting pushes, through wrappers too (`env`, `command`, `sh -c`, `trap`) | `git clean -n`, `git clean -f --no-force`, `git reset --soft`, `git push`, `git push -u origin x` |
| `backstop/protected-write` | the write tools under a `.git` component or on `.gitmodules` | |
| `backstop/hard-link` | the write tools on a file with other hard links (it may alias git metadata) | |
| `backstop/write-confinement` | the write tools outside the project and the scratch directory, after resolving every link; a path starting with `~` | a write inside the project, `/tmp/pi/x` |
| `backstop/too-long` | one evaluated value over 32 KiB (it cannot be judged in bounded time); more nested command lines (`eval`, `sh -c`) than one call can judge (256 forms, 256 KiB); any value over 8 MiB, before it is transformed at all | the `write` tool's `content`, an upload payload |
| `backstop/analysis-limit` | one call's analysis budget runs out (`budget.mjs`): nested shell forms (more than 256 or 256 KiB) or derived commands hidden in awk programs, xargs/parallel, or interpreter inline code (more than 32) | ordinary nested shells, `awk '{print $1}' f`, `xargs -a files.txt wc -l`, `python3 -c "print(1)"` |
| `backstop/payload-too-long` | a payload or data value over 8 MiB | |
| `backstop/too-many-paths` | a tool call naming more than 64 local paths | |
| `backstop/tool-name` | a tool call whose tool name is not a non-empty string | |
| `backstop/tool-persistence` | a tool other than Pi's file tools (MCP, an extension) handed a start-up file, an autostart entry, a user `bin` directory or an installed guard: whether it reads or writes cannot be told | the same tool given a path in the project |
| `backstop/unknown-tool-scope` | a tool listed in `setting.allowed_tools` with a scope, called outside it | a call inside the scope |

## Destructive actions (asked about; refused in strict)

| Rule | What it asks about |
|---|---|
| `destructive/rm` | a recursive `rm` (or `rm *`) aimed at the project root, the home, a parent of either, or anything outside the project and the scratch directories |
| `destructive/find-delete` | `find … -delete`/`-exec rm` over the home or outside (not one program's cache, `~/.cache/pip`), or over the whole project with no `-name`-like test; from `/` it is `backstop/system-destroy` (`-delete`) or `backstop/agent-dir` (`-exec rm`) |
| `destructive/git` | Git commands that discard work: `checkout -f`, `checkout -- .` and `checkout -- <path>` / `checkout <ref> -- <path>` / `--pathspec-from-file` / ambiguous multiple paths, `restore` of paths (unless `--staged` only), `switch --discard-changes/--force`, `reset --merge`, `stash clear`/`drop`, `branch -D`, `tag -d/--delete`, `reflog expire/delete`, `gc --prune=now`, `update-ref -d`, `filter-branch`, `worktree remove --force`, `git rm -r` / multiple paths (a single `git rm <file>` without `-r` is ordinary work); and, with Git hardening off, what `backstop/git-destructive` refuses |
| `destructive/rsync-delete` | `rsync --delete` (or `--del`) whose destination is the project root, the home, an ancestor or a path outside the project and scratch directories (a remote destination such as `host:/srv/www` counts as outside; `rsync -a --delete build/ dist/` inside the project stays allowed; `--dry-run`/`-n` never asks) |
| `destructive/dynamic-delete` | a recursive `rm`, `find -delete`/`-exec rm` or `rsync --delete` whose target is built at run time: a variable not bounded by `$HOME`/`$PWD`/`${X:-default}`, a command substitution, or the input of `xargs`/`parallel` (`rm -rf "$tmp"`, `find "$dir" -delete`, `xargs rm -rf`); asked in balanced/off and refused in strict |
| `destructive/shred` | `shred`, `wipe`, `srm` |
| `destructive/mv` | `mv … /dev/null` |
| `destructive/chmod` | a `chmod -R` that takes every permission away from the project or the home |
| `destructive/dotenv-overwrite` | a redirect, a copy or the write tool over a `.env` that exists (in the directory a `cd` entered: `cd backend && cp .env.example .env` asks only when `backend/.env` is there) |
| `destructive/code-delete` | interpreter code that deletes the home or the working directory recursively (`shutil.rmtree`, `fs.rmSync`, …) |
| `destructive/container-prune` | pruning containers, images or volumes (`docker system prune`, `podman volume prune`, …) |
| `destructive/tool` | a tool the guard does not model whose name says it deletes (`*_delete_*`, `*_remove_*`, `*_destroy_*`, `*_drop_*`, `*_purge_*`) |

## Questions

| Rule | What it asks about | In strict |
|---|---|---|
| `ask/git-push` | `git push` publishes commits to the remote | asked |
| `ask/git-rebase` | `git rebase` rewrites the commits of the branch (`--continue`/`--abort`/`--skip` are not asked about) | asked |
| `ask/pipe-to-shell` | a download piped into a shell or an interpreter that reads its program from that input (`curl … \| sh`, `\| bash -s`, `\| python3 -`, `\| busybox sh`, `bash <(curl …)`); not one that runs a script, a module or inline code with the input as data (`curl … \| python3 -m json.tool`, `\| node scripts/parse.js`, `\| perl -ne '…'`), unless that code runs text (`exec(sys.stdin.read())`). Text echoed into a shell is judged as the command it is (`echo 'crontab -' \| sh`) | refused |
| `ask/decode-exec` | a decoder or decompressor (`base64 -d`, `gzip -dc`, `bzcat`, `xzcat`, `zstdcat`, `unzip -p`, `tar xO`, `gunzip`, `zcat`, …) whose output reaches a shell or an interpreter reading it as code, through filters too (`… \| tee log \| bash`), or substituted into one (`sh -c "$(base64 -d p)"`, `eval "$(… \| base64 -d)"`, `bash <(base64 -d p)`): code nobody can read in the command. `xxd -r` and `openssl enc -d` are refused first by vendored rules in balanced and strict. claude-guard refuses it in every mode (DIVERT.md) | refused |
| `ask/project-pi` | a write to what later Pi sessions load from the project (matched case-insensitively): `.pi/settings.json`, `.pi/mcp.json`, `.pi/subagents.json`, `.pi/SYSTEM.md`, `.pi/APPEND_SYSTEM.md`, `.pi/extensions/`, `.pi/skills/`, `.pi/prompts/`, `.pi/themes/`, `.pi/agents/`, `.pi/workflows/`, `.agents/skills/`, `.agents/agents/`, `.agents/workflows/`, `.rpiv/workflows/config.ts` and `packs/`, or right into `.pi/`, `.agents/` or `.rpiv/workflows/`; by the write tools, the shell (what a command writes: redirections, `sed -i`, the last operand of `cp`, `tar x`, `curl -o`, `git clone`, … — `writtenTargets`; reading, as `sed -n` or `cp .agents/skills/x /tmp/`, is not asked about; also after a `cd .pi`), or a tool the guard does not model given such a path | refused |
| `ask/tool-path-outside` | a tool other than Pi's file tools (MCP, an extension) handed a path outside the project that exists, or any path under a home (it may create it) | asked |
| `ask/tool-git-metadata` | such a tool handed git metadata or `.gitmodules` (a value starting `.git/`, `.pi/` or `.agents/` counts as a path under any key) | asked |

## The strict policy

| Rule | What it does |
|---|---|
| `strict/ask` | the blanket question: every shell command, every write to the project, every tool the guard does not model (not in `setting.allowed_tools`) and every network tool. For a tool (never for the shell) the answer can cover the rest of the session |
| `review/<id>` | the same question, when a vendored pattern flags the call: the dialog names the pattern as the reason. Pi's read and search tools are never asked about for it |
| `strict/upload` | refuses uploads of local data: `curl -d`/`-F`/`-T`, a URL or option built from an expansion, `nc` fed from a file, `scp`/`rsync`/`rclone` to a remote, cloud copy tools copying to a bucket (`aws s3 cp|sync`, `gsutil cp|rsync`, `az storage blob upload`; not `aws s3 ls`, `gsutil cat`), `gh gist create`. Requests to `localhost` are not uploads |
| `strict/dynamic-exec` | refuses commands that run something built at run time: a dynamic command word (`"$cmd" -rf`), `eval`/`sh -c` with a dynamic payload, `awk 'BEGIN{system(cmd)}'`, interpreter `os.system(cmd)`/`child_process.exec(cmd)`, `xargs sh -c "$body"` |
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
