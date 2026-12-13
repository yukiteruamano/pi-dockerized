#!/bin/bash
set -e # Exit on first error

# Contract test for the native install (install.sh, install-system.sh and bin/pi-guarded):
# installs into a throwaway HOME with a fake `pi`, then checks the preflight
# refusals and, where bubblewrap can build a sandbox, what a session can and
# cannot reach. No real Pi, no network, nothing outside the temp dir.
#
# Usage: bash tests/pi-guarded.test.sh

REPO_ROOT="$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")/.." && pwd)"
failures=0
fail() {
    failures=$((failures + 1))
    printf 'FAIL %s\n' "$*"
}
expect() { # expect <name> <want-status> <command...>
    local name="$1" want="$2" got=0
    shift 2
    "$@" >/dev/null 2>&1 || got=$?
    if [ "$want" = 0 ] && [ "$got" != 0 ]; then fail "$name (exit $got, want 0)"; fi
    if [ "$want" != 0 ] && [ "$got" != "$want" ]; then fail "$name (exit $got, want $want)"; fi
    return 0
}

for tool in node bwrap sha256sum; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "SKIP pi-guarded tests: $tool not installed"
        exit 0
    fi
done
if ! bwrap --ro-bind / / --unshare-user true 2>/dev/null; then
    echo "SKIP pi-guarded tests: bwrap cannot create user namespaces here"
    exit 0
fi

work=$(mktemp -d "${TMPDIR:-/tmp}/pi-guarded-test.XXXXXX")
cleanup() {
    if [ -n "${test_ssh_pid:-}" ]; then kill "$test_ssh_pid" 2>/dev/null || true; fi
    if [ -n "${test_gnupg:-}" ]; then
        GNUPGHOME="$test_gnupg" gpgconf --kill gpg-agent 2>/dev/null || true
        GNUPGHOME="$test_gnupg" gpgconf --remove-socketdir 2>/dev/null || true
    fi
    chmod -R u+w "$work" 2>/dev/null || true
    rm -rf "$work"
}
trap cleanup EXIT
# Never see a real system install (/opt/pi-guard) on this machine: the user
# mode tests point the system dir at a path that does not exist.
export PI_DOCKERIZED_TEST=1 PI_GUARD_SYSTEM_DIR="$work/no-system/pi-guard"

export HOME="$work/home"
unset XDG_DATA_HOME XDG_CONFIG_HOME PI_CODING_AGENT_DIR
agent="$HOME/.pi/agent"
mkdir -p "$agent/bin" "$HOME/.local/bin" "$work/project/nested"
cat >"$agent/bin/pi" <<'EOF'
#!/bin/sh
echo "fake-pi $*"
EOF
chmod +x "$agent/bin/pi"
printf '{"theme":"dark","shellPath":"/bin/evil"}\n' >"$agent/settings.json"
printf 'secret\n' >"$agent/auth.json"
git -C "$work/project" init -q
git -C "$work/project/nested" init -q

launcher="$HOME/.local/bin/pi-guarded"
run_guarded() { (cd "$work/project" && "$launcher" "$@"); }

# Things to detect: a tool dir on PATH whose link points into a tool root,
# a variable mcp.json interpolates, an exported API key, a package state dir.
mkdir -p "$HOME/.tools/bin" "$HOME/.local/share/fakelang/bin" "$agent/pkg-state" "$agent/agents"
printf '#!/bin/sh\necho lang\n' >"$HOME/.local/share/fakelang/bin/fakelang"
chmod +x "$HOME/.local/share/fakelang/bin/fakelang"
ln -s "$HOME/.local/share/fakelang/bin/fakelang" "$HOME/.tools/bin/fakelang"
mkdir -p "$HOME/.config/secret-tool/bin"
printf '{"mcpServers":{"x":{"headers":{"Authorization":"Bearer ${MCP_TOKEN_X}"}}}}\n' >"$agent/mcp.json"
export PATH="$HOME/.tools/bin:$HOME/.config/secret-tool/bin:$PATH"
export FAKE_API_KEY=k-1 MCP_TOKEN_X=m-1

# --- dry run writes nothing ----------------------------------------------------------
dry=$(bash "$REPO_ROOT/install.sh" --dry-run 2>&1) || fail "dry run succeeds"
[ -e "$agent/extensions/pi-security-guard" ] && fail "dry run installs nothing"
[ -e "$HOME/.config/pi-guard" ] && fail "dry run writes no config"
grep -q 'mount.ro=~/.local/share/fakelang' <<<"$dry" || fail "dry run shows the detected mounts"

# --- install ----------------------------------------------------------------------
expect "install succeeds" 0 bash "$REPO_ROOT/install.sh"
auto="$HOME/.config/pi-guard/auto.conf"
grep -q '^setting.path=~/.tools/bin:' "$auto" || fail "auto.conf: PATH keeps home tool dirs"
grep -q '^mount.ro=~/.tools/bin$' "$auto" || fail "auto.conf: PATH dir mounted"
grep -q '^mount.ro=~/.local/share/fakelang$' "$auto" || fail "auto.conf: link target root mounted"
grep -q 'secret-tool' "$auto" && ! grep -q '^#.*secret-tool.*protected' "$auto" && fail "auto.conf: protected PATH dir skipped"
grep -q '^env.pass=MCP_TOKEN_X$' "$auto" || fail "auto.conf: mcp.json variable passed"
grep -q '^env.pass=FAKE_API_KEY$' "$auto" || fail "auto.conf: exported API key passed"
grep -q '^agent.rw=pkg-state$' "$auto" || fail "auto.conf: package state dir writable"
grep -q '^agent.rw=agents$' "$auto" && fail "auto.conf: agents/ stays read-only"
[ -x "$launcher" ] || fail "launcher installed"
[ -f "$agent/extensions/pi-security-guard/site.json" ] || fail "site.json written"
[ -f "$agent/AGENTS.md" ] || fail "AGENTS.md written"
grep -q '^setting.security_policy=balanced' "$HOME/.config/pi-guard/config" || fail "config written"
home_real=$(readlink -f "$HOME")
grep -q "\"agentHome\": \"$home_real\"" "$agent/extensions/pi-security-guard/site.json" ||
    fail "site.json names this home"

# --- preflight refusals ----------------------------------------------------------
expect "settings that loosen the sandbox are refused" 5 run_guarded --check
expect "enforce-settings repairs them" 0 bash "$REPO_ROOT/install.sh" --enforce-settings
expect "preflight passes" 0 run_guarded --check
grep -q shellPath "$agent/settings.json" && fail "shellPath dropped"
[ -f "$agent/settings.json.bak" ] || fail "settings backup kept"

guard="$agent/extensions/pi-security-guard"
chmod u+w "$guard" "$guard/index.ts"
printf '// tampered\n' >>"$guard/index.ts"
expect "a modified guard is refused" 5 run_guarded --check
bash "$REPO_ROOT/install.sh" >/dev/null 2>&1
chmod u+w "$guard"
: >"$guard/extra.ts"
expect "an extra guard file is refused" 5 run_guarded --check
bash "$REPO_ROOT/install.sh" >/dev/null 2>&1
expect "reinstall restores the guard" 0 run_guarded --check

expect "--no-extensions is refused" 2 run_guarded --no-extensions
expect "--agent-dir is refused" 2 run_guarded --agent-dir /tmp/x
expect "pi install is refused" 2 run_guarded install npm:x
expect "the home is refused as project" 2 bash -c "cd '$HOME' && '$launcher' --check"
expect "/ is refused as project" 2 bash -c "cd / && '$launcher' --check"
printf 'setting.bogus=1\n' >>"$HOME/.config/pi-guard/config"
expect "unknown config keys are refused" 2 run_guarded --check
sed -i '/^setting.bogus=/d' "$HOME/.config/pi-guard/config"
printf 'mount.ro=~/.ssh\n' >>"$HOME/.config/pi-guard/config"
mkdir -p "$HOME/.ssh"
expect "protected mounts are refused" 2 run_guarded --check
sed -i '/^mount.ro=~\/.ssh/d' "$HOME/.config/pi-guard/config"
# A default mount that resolves to a protected place (a toolbox dir linked
# into ~/.ssh or the host's) is skipped, not fatal; the same path in config is.
mkdir -p "$HOME/.ssh/lens"
ln -s "$HOME/.ssh/lens" "$HOME/.pi-lens"
out=$(run_guarded --check 2>&1) || fail "a protected default mount does not stop the launch ($out)"
grep -q 'default mount ~/.pi-lens skipped' <<<"$out" || fail "a skipped default mount is reported"
rm -f "$HOME/.pi-lens"
printf '[user]\n\tname = x\n' >"$HOME/.ssh/gitconfig"
ln -s "$HOME/.ssh/gitconfig" "$HOME/.gitconfig"
printf 'mount.ro=~/.gitconfig\n' >>"$HOME/.config/pi-guard/config"
expect "a protected configured mount is refused" 2 run_guarded --check
sed -i '/^mount.ro=~\/.gitconfig/d' "$HOME/.config/pi-guard/config"
# Read-write mounts of what the shell, desktop or PATH run outside are refused.
touch "$HOME/.bashrc"
# shellcheck disable=SC2088 # literal ~ for the config file
for target in '~/.bashrc' '~/.local/bin' '~/.tools'; do
    printf 'mount.rw=%s\n' "$target" >>"$HOME/.config/pi-guard/config"
    expect "mount.rw $target is refused" 2 run_guarded --check
    sed -i '/^mount.rw=/d' "$HOME/.config/pi-guard/config"
done
expect "the user bin dir is refused as project" 2 bash -c "cd '$HOME/.local/bin' && '$launcher' --check"
printf 'agent.rw=settings.json\n' >>"$HOME/.config/pi-guard/config"
expect "agent.rw cannot open settings.json" 2 run_guarded --check
sed -i '/^agent.rw=settings.json/d' "$HOME/.config/pi-guard/config"
# A package the settings name but npm/ does not hold is reported before Pi
# tries to install it into the read-only npm/.
cp "$agent/settings.json" "$work/settings.saved"
node -e 'const f=process.argv[1],fs=require("fs"),s=JSON.parse(fs.readFileSync(f));s.packages=["npm:not-installed-pkg"];fs.writeFileSync(f,JSON.stringify(s))' "$agent/settings.json"
out=$(run_guarded --check 2>&1) || fail "a missing package stops the launch ($out)"
grep -q 'not installed, skipped in the sandbox: npm:not-installed-pkg' <<<"$out" || fail "a missing package is reported ($out)"
cp "$work/settings.saved" "$agent/settings.json"
printf 'LD_PRELOAD=/x.so\n' >"$HOME/.config/pi-guard/env"
expect "forbidden env-file keys are refused" 2 run_guarded --version
cat >"$HOME/.config/pi-guard/env" <<'ENV'
API_TOKEN=tok-123
QUOTED="q 1"
SINGLE='s 2'
INNER=a"b
ENV

# --- the sandbox -------------------------------------------------------------------
: >"$work/project/.gitmodules" # an existing .gitmodules is bound read-only
out=$(run_guarded --version 2>/dev/null) || fail "pi runs in the sandbox"
[ "$out" = "fake-pi --version" ] || fail "pi gets its arguments ($out)"

probe() { # probe <want: yes|no> <shell snippet>
    local got=no
    if printf '%s\n' "$2" | (cd "$work/project" && HOST_ONLY=leak "$launcher" --shell) >/dev/null 2>&1; then
        got=yes
    fi
    [ "$got" = "$1" ] || fail "sandbox: '$2' -> $got (want $1)"
}
probe yes 'touch file.txt'
probe yes 'touch /tmp/pi/x'
probe yes 'git status'
probe yes 'echo x >> "$HOME/.pi/agent/audit.log"'
probe yes 'test "$API_TOKEN" = tok-123'
probe no 'touch .git/hooks/x'
probe no 'touch nested/.git/config'
probe no 'touch .gitmodules'
probe no 'touch "$HOME/.pi/agent/extensions/pi-security-guard/x"'
probe no 'echo x >> "$HOME/.pi/agent/settings.json"'
# New agent-dir entries (Pi's lock dirs) work, on a tmpfs that does not persist.
probe yes 'mkdir "$HOME/.pi/agent/auth.json.lock" && touch "$HOME/.pi/agent/new-entry"'
[ -e "$agent/new-entry" ] || [ -e "$agent/auth.json.lock" ] && fail "new agent-dir entries do not persist"
probe yes 'echo "{}" > "$HOME/.pi/agent/auth.json"'
probe no 'rm "$HOME/.pi/agent/settings.json"'
probe no 'echo x > "$HOME/.pi/agent/extensions/pi-security-guard/index.ts"'
probe no 'touch "$HOME/.config/pi-guard/config"'
probe no 'test -e "$HOME/.config/pi-guard/config"'
probe no 'test -e "$HOME/.ssh"'
probe no 'test -e /run/host/usr'
probe no 'test -e /run/host/etc/passwd'
probe no 'test -e /run/dbus/system_bus_socket'
probe no 'test -e /run/systemd'
probe no 'test -e /run/.heim_org.h5l.kcm-socket'
probe no 'test -e /run/pcscd'
probe no 'test -n "$(ls -A /var/log/journal 2>/dev/null)"'
probe no 'test -n "$(ls -A /var/lib/systemd/coredump 2>/dev/null)"'
probe yes 'test "$QUOTED" = "q 1" && test "$SINGLE" = "s 2" && test "$INNER" = "a\"b"'
probe yes 'getent hosts localhost >/dev/null'
# /etc files a toolbox links into /run/host stay readable.
for l in /etc/*; do
    [ -L "$l" ] && [[ "$(readlink "$l")" == /run/host/* ]] && [ -f "$l" ] && probe yes "test -r '$l'"
done
# ~/.gitconfig: identity only, never helpers or rewrites.
printf '[user]\n\tname = Test User\n\temail = t@example.invalid\n[credential]\n\thelper = store\n[url "https://x@example.invalid/"]\n\tinsteadOf = https://example.invalid/\n' >"$HOME/.ssh/gitconfig"
probe yes 'test "$(git config --global user.name)" = "Test User"'
probe yes 'test "$(git config --global user.email)" = t@example.invalid'
probe no 'git config --global --get credential.helper'
probe no 'git config --global --get-regexp "^url\."'
probe no 'test -n "$HOST_ONLY"'
probe yes 'test "$FAKE_API_KEY" = k-1 && test "$MCP_TOKEN_X" = m-1'
probe yes 'test "$(fakelang)" = lang'
probe yes 'touch "$HOME/.pi/agent/pkg-state/x"'
# agents/ gets a discarded overlay where the kernel allows one: writable in
# the session (rpiv-pi rewrites its manifest there), unchanged on disk.
if bwrap --ro-bind / / --overlay-src "$agent/agents" --tmp-overlay "$agent/agents" true >/dev/null 2>&1; then
    probe yes 'echo x > "$HOME/.pi/agent/agents/.m.tmp" && mv "$HOME/.pi/agent/agents/.m.tmp" "$HOME/.pi/agent/agents/m.json"'
    [ -e "$agent/agents/m.json" ] || [ -e "$agent/agents/.m.tmp" ] && fail "agents/ writes do not persist"
else
    probe no 'touch "$HOME/.pi/agent/agents/x"'
fi
printf 'agent.tmp=extensions\n' >>"$HOME/.config/pi-guard/config"
expect "agent.tmp refuses code directories" 2 run_guarded --check
sed -i '/^agent.tmp=extensions/d' "$HOME/.config/pi-guard/config"
probe no 'test -e "$HOME/.config/secret-tool"'
probe no 'touch /usr/x'
probe yes 'grep -q "^NoNewPrivs:[[:space:]]*1" /proc/self/status'

# --- SSH and GnuPG agents (opt-in) ---------------------------------------------------
# Throwaway agents and keys in $work; the user's own agents are never used.
cfg="$HOME/.config/pi-guard/config"
gitcfg="$HOME/.ssh/gitconfig" # what ~/.gitconfig links to (above)
cp "$gitcfg" "$work/gitconfig.saved"
probe no 'test -n "$SSH_AUTH_SOCK"'
if command -v ssh-agent >/dev/null 2>&1 && command -v ssh-add >/dev/null 2>&1 &&
    command -v ssh-keygen >/dev/null 2>&1; then
    test_ssh_pid=$(ssh-agent -a "$work/ssh-agent.sock" -s | sed -n 's/^SSH_AGENT_PID=\([0-9]*\);.*/\1/p')
    ssh-keygen -q -t ed25519 -N '' -C pi-guarded-test -f "$work/sshkey"
    SSH_AUTH_SOCK="$work/ssh-agent.sock" ssh-add -q "$work/sshkey" 2>/dev/null
    printf 'example.invalid ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOnly4TestXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX\n' >"$HOME/.ssh/known_hosts"
    export SSH_AUTH_SOCK="$work/ssh-agent.sock"
    probe no 'test -n "$SSH_AUTH_SOCK"' # off by default
    printf 'setting.ssh_agent=true\nsetting.git_readonly=false\n' >>"$cfg"
    probe yes 'ssh-add -l | grep -q pi-guarded-test'
    probe yes 'test -r "$HOME/.ssh/known_hosts"'
    probe no 'test -e "$HOME/.ssh/gitconfig"' # only known_hosts from ~/.ssh
    # SSH commit signing: a key path becomes key::<public key>.
    printf '[gpg]\n\tformat = ssh\n[user]\n\tsigningkey = %s\n[commit]\n\tgpgsign = true\n' "$work/sshkey" >>"$gitcfg"
    probe yes 'git config --global --get user.signingkey | grep -q "^key::ssh-ed25519 "'
    probe yes 'git commit -q --allow-empty -m ssh-signed && git cat-file commit HEAD | grep -q "BEGIN SSH SIGNATURE"'
    # Something that is not an SSH agent is not forwarded.
    export SSH_AUTH_SOCK="$work/not-an-agent.sock"
    node -e 'require("net").createServer(s=>s.end()).listen(process.argv[1])' "$SSH_AUTH_SOCK" &
    fake_pid=$!
    for _ in 1 2 3 4 5 6 7 8 9 10; do [ -S "$SSH_AUTH_SOCK" ] && break; sleep 0.2; done
    out=$(run_guarded --check 2>&1) || fail "a bad SSH_AUTH_SOCK does not stop the launch ($out)"
    grep -q 'is not an SSH agent socket' <<<"$out" || fail "a non-agent SSH_AUTH_SOCK is refused ($out)"
    probe no 'test -n "$SSH_AUTH_SOCK"'
    kill "$fake_pid" 2>/dev/null || true
    unset SSH_AUTH_SOCK
    sed -i '/^setting.ssh_agent=/d;/^setting.git_readonly=false/d' "$cfg"
    cp "$work/gitconfig.saved" "$gitcfg"
else
    echo "SKIP SSH agent tests: OpenSSH client tools not installed"
fi
if command -v gpg >/dev/null 2>&1 && command -v gpg-agent >/dev/null 2>&1 &&
    command -v gpgconf >/dev/null 2>&1 && command -v gpg-connect-agent >/dev/null 2>&1; then
    test_gnupg="$work/gnupg"
    mkdir -m 700 "$test_gnupg"
    export GNUPGHOME="$test_gnupg"
    gpg --batch -q --passphrase '' --quick-gen-key 'PI Guarded Test <t@example.invalid>' ed25519 sign never 2>/dev/null
    fpr=$(gpg --with-colons --list-keys 2>/dev/null | awk -F: '/^fpr/ {print $10; exit}')
    printf '[user]\n\tsigningkey = %s\n[commit]\n\tgpgsign = true\n' "$fpr" >>"$gitcfg"
    printf 'setting.git_readonly=false\n' >>"$cfg"
    out=$(run_guarded --check 2>&1) || fail "signing without an agent still starts ($out)"
    grep -q 'commits made in this session are unsigned: setting.gpg_agent=true' <<<"$out" ||
        fail "unsigned commits are announced ($out)"
    probe no 'git config --global --get commit.gpgsign'
    printf 'setting.gpg_agent=true\n' >>"$cfg"
    out=$(run_guarded --check 2>&1) || fail "gpg_agent=true starts ($out)"
    grep -q 'gpg=on signing=openpgp' <<<"$out" || fail "the GnuPG agent is forwarded ($out)"
    probe yes 'git commit -q --allow-empty -m gpg-signed && git cat-file commit HEAD | grep -q "BEGIN PGP SIGNATURE"'
    probe yes 'gpg --batch --list-keys | grep -q "PI Guarded Test"'
    probe no 'test -e "$HOME/.gnupg/private-keys-v1.d"'
    # The restricted socket refuses secret-key export (no passphrase here).
    probe no 'gpg --batch --pinentry-mode loopback --passphrase "" --export-secret-keys | grep -q .'
    sed -i '/^setting.gpg_agent=/d;/^setting.git_readonly=false/d' "$cfg"
    cp "$work/gitconfig.saved" "$gitcfg"
    unset GNUPGHOME
else
    echo "SKIP GnuPG agent tests: GnuPG not installed"
fi

# A .gitmodules created where none existed cannot be bound beforehand: the
# guard refuses it, and the post-session check reports it.
rm -f "$work/project/.gitmodules" "$work/project/nested/.gitmodules"
report=$(printf 'touch nested/.gitmodules\n' | (cd "$work/project" && "$launcher" --shell) 2>&1 >/dev/null) || true
grep -q 'nested/.gitmodules: .gitmodules written' <<<"$report" || fail "post-session check reports new git metadata ($report)"

# A missing settings.json is created with the security keys.
rm -f "$agent/settings.json"
expect "a missing settings.json refuses the launch" 5 run_guarded --check
expect "reinstall creates settings.json" 0 bash "$REPO_ROOT/install.sh"
grep -q '"defaultProjectTrust": "ask"' "$agent/settings.json" || fail "created settings pin project trust"
# setting.autodetect=false ignores auto.conf.
printf 'setting.autodetect=false\n' >>"$HOME/.config/pi-guard/config"
probe no 'test -n "$FAKE_API_KEY"'
sed -i '/^setting.autodetect=false/d' "$HOME/.config/pi-guard/config"

# --- uninstall -----------------------------------------------------------------------
expect "uninstall succeeds" 0 bash "$REPO_ROOT/install.sh" --uninstall
[ -e "$guard" ] && fail "uninstall removes the guard"
[ -e "$launcher" ] && fail "uninstall removes the launcher"

# --- system install (/opt/pi-guard, through the test seam) -------------------------------
# The seam swaps /opt/pi-guard for a temp dir owned by the test user and drops
# the root-owner check to that user; root never honors it.
export PI_DOCKERIZED_TEST=1 PI_GUARD_SYSTEM_DIR="$work/opt/pi-guard"
sysdir="$PI_GUARD_SYSTEM_DIR"
mkdir -p "$work/opt"
expect "system floors need --system" 1 bash "$REPO_ROOT/install.sh" --policy strict
sysdry=$(bash "$REPO_ROOT/install.sh" --system --dry-run 2>&1) || fail "system dry run succeeds"
grep -q 'setting.security_policy=balanced' <<<"$sysdry" || fail "system dry run shows system.conf"
[ -e "$sysdir" ] && fail "system dry run writes nothing"
expect "system install succeeds" 0 bash "$REPO_ROOT/install.sh" --system --enforce-settings
for f in system.conf AGENTS.md ext-agent.mjs settings.base.json manifest.sha256 bin/pi-guarded guard/index.ts guard/site.json; do
    [ -f "$sysdir/$f" ] || fail "system install has $f"
done
[ -w "$sysdir/guard/index.ts" ] && fail "system guard is read-only"
[ "$(readlink "$agent/extensions/pi-security-guard")" = "$sysdir/guard" ] || fail "agent dir links the system guard"
[ "$(readlink "$launcher")" = "$sysdir/bin/pi-guarded" ] || fail "the user bin dir links the system launcher"
[ -e "$HOME/.local/share/pi-guard" ] && fail "the user-mode manifest is gone"
grep -q '"minPolicy": "balanced"' "$sysdir/guard/site.json" || fail "site.json carries the policy floor"
grep -q '"gitHardening": true' "$sysdir/guard/site.json" || fail "site.json carries the git floor"
out=$(run_guarded --check 2>&1) || fail "system preflight passes ($out)"
grep -q 'Install:  system' <<<"$out" || fail "summary names the system install"

# Floors: the user config and --policy cannot go below system.conf.
printf 'setting.security_policy=off\nsetting.git_readonly=false\nsetting.git_hardening=false\n' >>"$HOME/.config/pi-guard/config"
out=$(run_guarded --check 2>&1) || fail "floored config still starts"
grep -q 'policy=balanced' <<<"$out" || fail "policy raised to the floor ($out)"
grep -q 'read-only=true' <<<"$out" || fail "git_readonly kept by the floor"
out=$(run_guarded --policy off --check 2>&1) || true
grep -q 'policy=balanced' <<<"$out" || fail "--policy cannot go below the floor"
out=$(run_guarded --policy strict --check 2>&1) || true
grep -q 'policy=strict' <<<"$out" || fail "--policy may go above the floor"
probe no 'touch .git/x'
sed -i '/^setting.security_policy=off/d;/^setting.git_readonly=false/d;/^setting.git_hardening=false/d' "$HOME/.config/pi-guard/config"
# A plain pi gets the floor from site.json, whatever its environment says.
plain=$(PI_DOCKERIZED_TEST="" PI_DOCKERIZED_POLICY=off node "$sysdir/guard/selftest.mjs" --site)
grep -q '"policy":"balanced"' <<<"$plain" || fail "plain pi: policy floor from site.json ($plain)"

# Inside the sandbox the system guard and AGENTS.md are there whatever the
# user's agent dir holds.
rm -f "$agent/extensions/pi-security-guard"
out=$(run_guarded --check 2>&1) || fail "a missing user link does not stop pi-guarded"
grep -q 'plain .pi. runs without the guard' <<<"$out" || fail "a missing user link is reported"
probe yes 'test -f "$HOME/.pi/agent/extensions/pi-security-guard/index.ts"'
probe yes 'grep -q "Security Rules — pi-guarded" "$HOME/.pi/agent/AGENTS.md"'
probe no 'touch "$HOME/.pi/agent/extensions/new.ts"'
ln -s "$sysdir/guard" "$agent/extensions/pi-security-guard"

# Tampering with the system install stops the launch.
chmod u+w "$sysdir/guard" "$sysdir/guard/index.ts"
expect "a writable system file is refused" 5 run_guarded --check
printf '// x\n' >>"$sysdir/guard/index.ts"
chmod a-w "$sysdir/guard" "$sysdir/guard/index.ts"
expect "a modified system guard is refused" 5 run_guarded --check
chmod u+w "$sysdir/guard"
: >"$sysdir/guard/extra.mjs"
chmod a-w "$sysdir/guard" "$sysdir/guard/extra.mjs"
expect "an extra system file is refused" 5 run_guarded --check
expect "reinstall restores the system guard" 0 bash "$REPO_ROOT/install.sh" --system
expect "restored system install passes" 0 run_guarded --check

# install-system.sh takes regular files only, in the expected layout.
badstage="$work/badstage"
mkdir -p "$badstage"
cp -R "$sysdir"/. "$badstage"/
chmod -R u+w "$badstage"
ln -s /etc/passwd "$badstage/guard/evil.mjs"
expect "install-system refuses a symlink" 1 bash "$REPO_ROOT/install-system.sh" install "$badstage"
rm -f "$badstage/guard/evil.mjs"
: >"$badstage/stray.sh"
expect "install-system refuses a stray file" 1 bash "$REPO_ROOT/install-system.sh" install "$badstage"
expect "install-system refuses root-less runs outside test mode" 1 env -u PI_DOCKERIZED_TEST bash "$REPO_ROOT/install-system.sh" uninstall

# A user-mode launcher (or the repo's) hands over to the system one.
out=$(cd "$work/project" && bash "$REPO_ROOT/bin/pi-guarded" --check 2>&1) || fail "repo launcher defers to the system one"
grep -q 'Install:  system' <<<"$out" || fail "repo launcher ran the system install"

# --git-writable drops only the read-only floor: hardening stays one.
expect "system install with --git-writable" 0 bash "$REPO_ROOT/install.sh" --system --git-writable
grep -q '^setting.git_readonly' "$sysdir/system.conf" && fail "--git-writable drops the read-only floor"
grep -q '^setting.git_hardening=true' "$sysdir/system.conf" || fail "--git-writable keeps the hardening floor"
grep -q '"gitHardening": true' "$sysdir/guard/site.json" || fail "--git-writable keeps the guard's hardening floor"
printf 'setting.git_readonly=false\nsetting.git_hardening=false\n' >>"$HOME/.config/pi-guard/config"
out=$(run_guarded --check 2>&1) || fail "writable git starts ($out)"
grep -q 'read-only=false' <<<"$out" || fail "git_readonly=false is honored without the floor"
grep -q 'hardening=true' <<<"$out" || fail "git_hardening stays on by the floor"
probe yes 'touch .git/x'
sed -i '/^setting.git_readonly=false/d;/^setting.git_hardening=false/d' "$HOME/.config/pi-guard/config"

expect "system uninstall succeeds" 0 bash "$REPO_ROOT/install.sh" --system --uninstall
[ -e "$sysdir" ] && fail "system uninstall removes $sysdir"
[ -L "$agent/extensions/pi-security-guard" ] && fail "system uninstall removes the guard link"
[ -L "$agent/AGENTS.md" ] && fail "system uninstall removes the AGENTS.md link"
unset PI_DOCKERIZED_TEST PI_GUARD_SYSTEM_DIR

if [ "$failures" -gt 0 ]; then
    printf '\n%s failure(s)\n' "$failures"
    exit 1
fi
echo "All pi-guarded tests passed."
