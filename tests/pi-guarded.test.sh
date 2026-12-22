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
mkdir -p "$HOME/.tools/bin" "$HOME/.local/share/fakelang/bin" "$agent/pkg-state" "$agent/agents" "$agent/workflows"
printf '#!/bin/sh\necho lang\n' >"$HOME/.local/share/fakelang/bin/fakelang"
chmod +x "$HOME/.local/share/fakelang/bin/fakelang"
ln -s "$HOME/.local/share/fakelang/bin/fakelang" "$HOME/.tools/bin/fakelang"
mkdir -p "$HOME/.config/secret-tool/bin"
printf '{"mcpServers":{"x":{"headers":{"Authorization":"Bearer ${MCP_TOKEN_X}"}}}}\n' >"$agent/mcp.json"
export PATH="$HOME/.tools/bin:$HOME/.config/secret-tool/bin:$PATH"
export FAKE_API_KEY=k-1 MCP_TOKEN_X=m-1
# Toolchain homes: a GOPATH named by its variable (its bin on PATH), cargo's
# (no bin yet, a registry token), and a BUN_INSTALL that points at something
# no toolchain made, which leaves ~/.bun/bin a plain PATH directory.
unset GOPATH GOBIN GOCACHE GOMODCACHE CARGO_HOME BUN_INSTALL PNPM_HOME XDG_CACHE_HOME UV_CACHE_DIR RUST_SRC_PATH
mkdir -p "$HOME/.bun/bin" "$HOME/.gopath/bin" "$HOME/.gopath/pkg/sealed" "$HOME/.cargo/registry" \
    "$HOME/.cache/claude" "$HOME/.cache/private" "$HOME/Documents/notes"
for tool in "$HOME/.bun/bin/fakebun" "$HOME/.gopath/bin/fakego"; do
    printf '#!/bin/sh\necho %s\n' "${tool##*/}" >"$tool"
    chmod +x "$tool"
done
printf 'token = "t"\n' >"$HOME/.cargo/credentials.toml"
: >"$HOME/.cache/claude/state"
: >"$HOME/.cache/private/data"
export PATH="$PATH:$HOME/.gopath/bin:$HOME/.bun/bin" GOPATH="$HOME/.gopath" BUN_INSTALL="$HOME/Documents"
# Installed Pi packages (their package.json is all the installer looks at),
# the settings two of them keep in ~/.config, a variable one reads, a version
# manager's home and rustup's.
for pkg in pi-memory @tintinweb/pi-subagents pi-powerline-footer @dietrichgebert/ponytail \
    @juicesharp/rpiv-workflow @juicesharp/rpiv-web-tools; do
    mkdir -p "$agent/npm/node_modules/$pkg"
    printf '{"name":"%s"}\n' "$pkg" >"$agent/npm/node_modules/$pkg/package.json"
done
mkdir -p "$HOME/.config/rpiv-workflow" "$HOME/.config/rpiv-web-tools" "$HOME/.pyenv/versions" "$HOME/.rustup/toolchains" \
    "$HOME/.local/share/virtualenvs/proj-abc/bin"
# pipenv (on PATH) keeps its virtualenvs in ~/.local/share/virtualenvs.
printf '#!/bin/sh\nexit 0\n' >"$HOME/.tools/bin/pipenv"
chmod +x "$HOME/.tools/bin/pipenv"
unset WORKON_HOME
printf 'export default {}\n' >"$HOME/.config/rpiv-workflow/config.ts"
printf '{"provider":"brave","apiKeys":{"brave":"k-fake"}}\n' >"$HOME/.config/rpiv-web-tools/config.json" # gitleaks:allow
export PI_MEMORY_SNAPSHOT=1

# --- dry run writes nothing ----------------------------------------------------------
dry=$(bash "$REPO_ROOT/install.sh" --dry-run 2>&1) || fail "dry run succeeds"
[ -e "$agent/extensions/pi-security-guard" ] && fail "dry run installs nothing"
[ -e "$HOME/.config/pi-guard" ] && fail "dry run writes no config"
grep -q 'mount.ro=~/.local/share/fakelang' <<<"$dry" || fail "dry run shows the detected mounts"
# --help prints the header comment, never code.
help=$(bash "$REPO_ROOT/install.sh" --help 2>&1) || fail "install.sh --help succeeds"
grep -q 'install.sh --system' <<<"$help" || fail "install.sh --help shows the usage ($help)"
grep -q 'REPO_ROOT=' <<<"$help" && fail "install.sh --help prints no code ($help)"

# tests/run-all.sh (it runs this suite too, so only its options here).
expect "run-all.sh --help" 0 bash "$REPO_ROOT/tests/run-all.sh" --help
expect "run-all.sh refuses an unknown option" 2 bash "$REPO_ROOT/tests/run-all.sh" --frobnicate

# --- autoinstall.sh: the front end of install.sh ----------------------------------------
auto_install="$REPO_ROOT/autoinstall.sh"
help=$(bash "$auto_install" --help 2>&1) || fail "autoinstall.sh --help succeeds"
grep -q 'REPO_ROOT=' <<<"$help" && fail "autoinstall.sh --help prints no code ($help)"
# Every option install.sh takes is one autoinstall.sh documents (the one that
# only prints the detection is for autoinstall.sh itself).
installer_options=$(sed -n '/^while \[ \$# -gt 0 \]; do/,/^done/p' "$REPO_ROOT/install.sh" |
    grep -oE '^    (-h \| )?--[a-z-]+\)' | grep -oE -- '--[a-z-]+')
[ "$(wc -l <<<"$installer_options")" -ge 9 ] || fail "the options of install.sh are found ($installer_options)"
for opt in $installer_options --user --diff --yes; do
    [ "$opt" = --print-auto-conf ] && continue
    grep -qE -- "^  (-[a-z], )?$opt( |\$)" <<<"$help" || fail "autoinstall.sh --help documents $opt"
done
expect "autoinstall: an unknown option is a usage error" 2 bash "$auto_install" --frobnicate
expect "autoinstall: a wrong policy is a usage error" 2 bash "$auto_install" --system --policy fast
expect "autoinstall: floors need --system" 2 bash "$auto_install" --user --network-none
expect "autoinstall: --system and --user exclude each other" 2 bash "$auto_install" --system --user
expect "autoinstall: --diff and --uninstall exclude each other" 2 bash "$auto_install" --diff --uninstall
status=0
out=$(bash "$auto_install" </dev/null 2>&1) || status=$?
[ "$status" = 2 ] || fail "autoinstall: no arguments and no terminal is a usage error ($status: $out)"
status=0
out=$(bash "$auto_install" --enforce-settings </dev/null 2>&1) || status=$?
[ "$status" = 2 ] || fail "autoinstall: nothing installed, no mode and no terminal is a usage error ($status: $out)"
# A missing requirement: all of them are listed, nothing is installed.
status=0
out=$(PI_CODING_AGENT_DIR="$work/no-agent" bash "$auto_install" --user 2>&1) || status=$?
[ "$status" = 3 ] || fail "autoinstall: a missing requirement exits 3 ($status: $out)"
grep -q 'missing  *Pi agent dir' <<<"$out" || fail "autoinstall: the missing requirement is named ($out)"
[ -e "$HOME/.config/pi-guard" ] && fail "autoinstall: nothing is installed when a requirement is missing"
# Its dry run is the installer's: nothing written.
out=$(bash "$auto_install" --user --dry-run 2>&1) || fail "autoinstall: dry run succeeds ($out)"
grep -q 'What the install needs' <<<"$out" || fail "autoinstall: the requirements are listed ($out)"
grep -q 'mount.ro=~/.local/share/fakelang' <<<"$out" || fail "autoinstall: the dry run shows the detection ($out)"
[ -e "$HOME/.config/pi-guard" ] && fail "autoinstall: dry run writes no config"
# --diff before any install: everything is missing, and it says so.
status=0
out=$(bash "$auto_install" --diff 2>&1) || status=$?
[ "$status" = 1 ] || fail "--diff: exit 1 when nothing is installed ($status: $out)"
grep -q 'pi-guarded is not installed' <<<"$out" || fail "--diff: says nothing is installed ($out)"
[ -e "$HOME/.config/pi-guard" ] && fail "--diff writes no config"
# Every key the launcher reads is one --diff knows and the template documents.
accepted_keys=$(sed -n '/^load_config_file() {/,/^}/p' "$REPO_ROOT/bin/pi-guarded" |
    grep -oE '^        [a-z][a-z._ |]*\)' | tr -d ' )' | tr '|' '\n' | LC_ALL=C sort -u)
known_keys=$(
    # shellcheck source=bin/pi-guarded
    source "$REPO_ROOT/bin/pi-guarded"
    {
        setting_defaults | cut -d= -f1
        printf '%s\n' "${CONFIG_LIST_KEYS[@]}"
    } | LC_ALL=C sort -u
)
[ -n "$accepted_keys" ] && [ "$accepted_keys" = "$known_keys" ] ||
    fail "setting_defaults and CONFIG_LIST_KEYS name the keys load_config_file accepts ($(diff <(echo "$accepted_keys") <(echo "$known_keys") | tr '\n' ' '))"
for key in $known_keys; do
    grep -qE "^(# )?${key//./\\.}=" "$REPO_ROOT/share/config.example" || fail "share/config.example documents $key"
done
grep -q '^setting.tool_homes=ro$' <(
    # shellcheck source=bin/pi-guarded
    source "$REPO_ROOT/bin/pi-guarded" && setting_defaults
) || fail "toolchain homes are read-only by default"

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
grep -q '^agent.rw=workflows$' "$auto" && fail "auto.conf: workflows/ stays read-only (the launcher refuses it in agent.rw)"
grep -q '^mount.tool=~/.gopath$' "$auto" || fail "auto.conf: GOPATH is a toolchain home"
grep -q '^mount.tool=~/.cargo$' "$auto" || fail "auto.conf: cargo's home is a toolchain home"
grep -q '^mount.tool=~/Documents$' "$auto" && fail "auto.conf: a directory no toolchain made is not one"
grep -q '^#.*~/Documents for bun (does not look like its home)' "$auto" || fail "auto.conf: says why it was left out"
grep -q '^setting.path=.*:~/.gopath/bin:~/.bun/bin' "$auto" || fail "auto.conf: PATH keeps a toolchain's bin"
grep -q '^mount.ro=~/.gopath' "$auto" && fail "auto.conf: a toolchain's bin is not a read-only mount"
grep -q '^mount.ro=~/.bun/bin$' "$auto" || fail "auto.conf: a plain PATH dir stays a read-only mount"
grep -q '^mount.tool=~/.rustup$' "$auto" || fail "auto.conf: rustup's home is a toolchain home"
grep -q '^mount.ro=~/.pyenv$' "$auto" || fail "auto.conf: a version manager's home is mounted read-only"
grep -q '^mount.tool=~/.local/share/virtualenvs$' "$auto" || fail "auto.conf: pipenv's virtualenvs are a toolchain home"
grep -q '^mount.rw=' "$auto" && fail "auto.conf: nothing detected is mounted read-write"
# What the installed Pi packages need.
for entry in memory agent-memory subagents.json powerline-footer vibes; do
    grep -q "^agent.rw=$entry\$" "$auto" || fail "auto.conf: agent.rw=$entry for the installed package"
done
grep -q '^config.rw=ponytail$' "$auto" || fail "auto.conf: a package's preferences are kept"
grep -q '^config.ro=rpiv-workflow$' "$auto" || fail "auto.conf: workflow code is shown read-only"
grep -q '^config.ro=rpiv-web-tools$' "$auto" || fail "auto.conf: the web tools' settings are shown read-only"
grep -q '^config\.r[ow]=rpiv-advisor$' "$auto" && fail "auto.conf: nothing for a package that is not installed"
grep -q '^env.pass=PI_MEMORY_SNAPSHOT$' "$auto" || fail "auto.conf: a variable an installed package reads is passed"
[ -x "$launcher" ] || fail "launcher installed"
[ -f "$agent/extensions/pi-security-guard/site.json" ] || fail "site.json written"
[ -f "$agent/AGENTS.md" ] || fail "AGENTS.md written"
grep -q '^setting.security_policy=balanced' "$HOME/.config/pi-guard/config" || fail "config written"
home_real=$(readlink -f "$HOME")
grep -q "\"agentHome\": \"$home_real\"" "$agent/extensions/pi-security-guard/site.json" ||
    fail "site.json names this home"

# --- preflight refusals ----------------------------------------------------------
expect "settings that loosen the sandbox are refused" 5 run_guarded --check
inst=$(bash "$REPO_ROOT/install.sh" --enforce-settings 2>&1) || fail "enforce-settings repairs them ($inst)"
# The installer verifies in a directory of the launcher's state dir: the
# launcher must accept it, or every install ends with two warnings.
grep -q 'pi-guarded --check failed\|could not start Pi' <<<"$inst" && fail "the installer's verification runs ($inst)"
grep -q 'verified: Pi' <<<"$inst" || fail "the installer reports the verified start ($inst)"
ls -d "$HOME/.cache/pi-guard"/verify.* >/dev/null 2>&1 && fail "the installer removes its verification directory"
expect "preflight passes" 0 run_guarded --check
grep -q shellPath "$agent/settings.json" && fail "shellPath dropped"
[ -f "$agent/settings.json.bak" ] || fail "settings backup kept"

# --- install.sh --check: the install verified, nothing changed -----------------------
out=$(bash "$REPO_ROOT/install.sh" --check 2>&1) || fail "install.sh --check passes on a fresh user install ($out)"
grep -q 'checking the user install' <<<"$out" || fail "install.sh --check names the user install ($out)"
grep -q 'installed guard is intact' <<<"$out" || fail "install.sh --check reports an intact install ($out)"
expect "install.sh --check only reads: no other action with it" 2 bash "$REPO_ROOT/install.sh" --check --dry-run
expect "install.sh --uninstall --print-auto-conf is refused" 2 bash "$REPO_ROOT/install.sh" --uninstall --print-auto-conf
expect "install.sh --check takes no floors" 2 bash "$REPO_ROOT/install.sh" --check --enforce-settings
expect "install.sh: an unknown option is a usage error" 2 bash "$REPO_ROOT/install.sh" --frobnicate
expect "install.sh: a wrong policy is a usage error" 2 bash "$REPO_ROOT/install.sh" --policy fast
expect "install.sh --system --check needs a system install" 1 bash "$REPO_ROOT/install.sh" --system --check
expect "autoinstall.sh --check runs install.sh --check" 0 bash "$REPO_ROOT/autoinstall.sh" --check
expect "autoinstall.sh --check excludes --diff" 2 bash "$REPO_ROOT/autoinstall.sh" --check --diff
expect "autoinstall: --diff refuses install-only options" 2 bash "$auto_install" --diff --enforce-settings
expect "autoinstall: --diff refuses floors" 2 bash "$auto_install" --diff --policy strict
expect "autoinstall: --diff refuses --user" 2 bash "$auto_install" --diff --user
# A changed support file, a writable guard and a missing launcher are found.
cp "$HOME/.local/share/pi-guard/ext-agent.mjs" "$work/ext-agent.saved"
printf '// changed\n' >>"$HOME/.local/share/pi-guard/ext-agent.mjs"
out=$(bash "$REPO_ROOT/install.sh" --check 2>&1) && fail "install.sh --check finds a changed support file ($out)"
grep -q 'PROBLEM: .*ext-agent.mjs differs' <<<"$out" || fail "install.sh --check names the changed file ($out)"
cp "$work/ext-agent.saved" "$HOME/.local/share/pi-guard/ext-agent.mjs"
chmod u+w "$agent/extensions/pi-security-guard/index.ts"
out=$(bash "$REPO_ROOT/install.sh" --check 2>&1) && fail "install.sh --check finds a writable guard ($out)"
grep -q 'has writable entries' <<<"$out" || fail "install.sh --check names the writable guard ($out)"
chmod a-w "$agent/extensions/pi-security-guard/index.ts"
mv "$launcher" "$work/launcher.saved"
expect "install.sh --check finds a missing launcher" 1 bash "$REPO_ROOT/install.sh" --check
mv "$work/launcher.saved" "$launcher"
expect "install.sh --check passes again once restored" 0 bash "$REPO_ROOT/install.sh" --check

# --- autoinstall.sh --diff: the configuration report --------------------------------
# install.sh --print-auto-conf is the detection an install writes (the order
# of the entries follows what the agent dir holds by then).
printed=$(bash "$REPO_ROOT/install.sh" --print-auto-conf 2>/dev/null) || fail "--print-auto-conf succeeds ($printed)"
[ "$(grep -v '^#' <<<"$printed" | LC_ALL=C sort -u)" = "$(grep -v '^#' "$auto" | LC_ALL=C sort -u)" ] ||
    fail "--print-auto-conf prints what the install wrote"
grep -q '^\[install\]' <<<"$printed" && fail "--print-auto-conf prints the detection and nothing else ($printed)"
out=$(bash "$auto_install" --diff 2>&1) || fail "--diff: a fresh install has nothing to add or update ($out)"
grep -q 'Nothing to add or update' <<<"$out" || fail "--diff: says there is nothing to do ($out)"
grep -q 'user install in' <<<"$out" || fail "--diff: names the install mode ($out)"
# A configuration that fell behind: a key the template documents is gone,
# lines the launcher refuses, a choice, a comment with an older default, an
# auto.conf that no longer matches, an env file and an allow file with faults.
pg="$HOME/.config/pi-guard"
mkdir "$work/pg.keep"
cp -p "$pg/config" "$pg/auto.conf" "$pg/env" "$work/pg.keep/"
grep -v 'tool_homes\|setting.cache' "$work/pg.keep/config" >"$pg/config"
sed -i 's/^# setting.dotenv=mask$/# setting.dotenv=visible/' "$pg/config"
printf '%s\n' 'setting.turbo=on' 'setting.network=lan' 'setting.git_readonly=false' 'mount.rw=~/.m2' \
    'agent.rw=workflows' 'agent.tmp=extensions' >>"$pg/config"
printf 'env.pass=GONE_TOKEN\n' >>"$pg/auto.conf"
sed -i '/^mount.tool=~\/.cargo$/d' "$pg/auto.conf"
printf '%s\n' 'FAKE_NAME=value-never-shown' 'NODE_OPTIONS=--value-never-shown' 'not a pair value-never-shown' >>"$pg/env"
chmod 644 "$pg/env"
printf '%s\n' '[{"id":"ok-rule","pattern":"^make lint$"},{"id":"bad-regex","pattern":"("},{"id":"no-pattern"}]' >"$pg/allow.json"
touch "$work/diff.marker"
sleep 1
status=0
out=$(bash "$auto_install" --diff 2>&1) || status=$?
[ "$status" = 1 ] || fail "--diff: exit 1 when something is missing or refused ($status: $out)"
grep -qE 'setting\.tool_homes +default: ro +config\.example:[0-9]+' <<<"$out" || fail "--diff: a key missing from the config, with its default ($out)"
grep -qE 'setting\.cache +default: persist \(balanced\)' <<<"$out" || fail "--diff: the cache default of the configured policy ($out)"
grep -q "unknown key 'setting.turbo'" <<<"$out" || fail "--diff: an unknown key is not accepted ($out)"
grep -q 'network must be host or none' <<<"$out" || fail "--diff: every refused line is reported, not only the first ($out)"
grep -q "agent.rw 'workflows' must stay read-only" <<<"$out" || fail "--diff: an agent.rw entry the launcher refuses ($out)"
grep -q "agent.tmp 'extensions': only" <<<"$out" || fail "--diff: an agent.tmp entry the launcher refuses ($out)"
grep -qE 'setting\.git_readonly +false +default: true' <<<"$out" || fail "--diff: a choice that differs from the default ($out)"
grep -qE 'setting\.network +lan +default' <<<"$out" && fail "--diff: a refused value is not listed as a choice ($out)"
grep -qE 'setting\.dotenv +your comment: visible +now: mask' <<<"$out" || fail "--diff: a comment with an older default ($out)"
grep -qF '+ mount.tool=~/.cargo' <<<"$out" || fail "--diff: what a reinstall adds to auto.conf ($out)"
grep -qF -- '- env.pass=GONE_TOKEN' <<<"$out" || fail "--diff: what a reinstall removes from auto.conf ($out)"
grep -q 'variable(s): .*FAKE_NAME' <<<"$out" || fail "--diff: the env file's names ($out)"
grep -q 'NODE_OPTIONS: they steer the sandbox' <<<"$out" || fail "--diff: a name the launcher refuses ($out)"
grep -q 'line(s) [0-9]*: not KEY=VALUE' <<<"$out" || fail "--diff: a line of the env file that is no pair ($out)"
grep -q 'mode 644' <<<"$out" || fail "--diff: an env file others can read ($out)"
grep -q 'value-never-shown' <<<"$out" && fail "--diff never shows a value of the env file"
grep -q '1 rule(s) the guard loads' <<<"$out" || fail "--diff: the allow rules the guard loads ($out)"
grep -q 'skips.*bad-regex no-pattern' <<<"$out" || fail "--diff: the allow rules the guard skips ($out)"
grep -qE 'config +2 missing, 4 not accepted, 1 outdated, 1 custom' <<<"$out" || fail "--diff: the summary counts ($out)"
written=$(find "$HOME" -newer "$work/diff.marker" \( -type f -o -type d \) 2>/dev/null)
[ -z "$written" ] || fail "--diff writes nothing ($written)"
# Under strict the cache default is session.
printf 'setting.security_policy=strict\n' >>"$pg/config"
out=$(bash "$auto_install" --diff 2>&1) || true
grep -qE 'setting\.cache +default: session \(strict\)' <<<"$out" || fail "--diff: the cache default follows the policy ($out)"
sed -i '/^setting.security_policy=strict$/d' "$pg/config"
# With autodetect off the detection is not compared at all.
printf 'setting.autodetect=false\n' >>"$pg/config"
out=$(bash "$auto_install" --diff 2>&1) || true
grep -q 'setting.autodetect=false in your config: this file is ignored' <<<"$out" || fail "--diff: auto.conf is ignored with autodetect off ($out)"
cp -p "$work/pg.keep/config" "$work/pg.keep/auto.conf" "$work/pg.keep/env" "$pg/"
rm -f "$pg/allow.json"
out=$(bash "$auto_install" --diff --no-color 2>&1) || fail "--diff: the restored configuration has nothing to do ($out)"

guard="$agent/extensions/pi-security-guard"
chmod u+w "$guard" "$guard/index.ts"
printf '// tampered\n' >>"$guard/index.ts"
expect "a modified guard is refused" 5 run_guarded --check
# --diff sees it, and autoinstall.sh reinstalls in the mode that is installed.
status=0
out=$(bash "$auto_install" --diff 2>&1) || status=$?
[ "$status" = 1 ] || fail "--diff: exit 1 when the installed guard differs ($status)"
grep -q '1 file(s) differ from this checkout: reinstall' <<<"$out" || fail "--diff: an installed guard that differs ($out)"
out=$(bash "$auto_install" --yes 2>&1) || fail "autoinstall.sh reinstalls ($out)"
grep -q '^\[autoinstall\] mode: user$' <<<"$out" || fail "autoinstall.sh keeps the installed mode ($out)"
grep -q '^Installed\. Next:' <<<"$out" || fail "autoinstall.sh says what to do next ($out)"
expect "the reinstalled guard is accepted" 0 run_guarded --check
chmod u+w "$guard"
: >"$guard/extra.ts"
expect "an extra guard file is refused" 5 run_guarded --check
bash "$REPO_ROOT/install.sh" >/dev/null 2>&1
expect "reinstall restores the guard" 0 run_guarded --check

expect "--no-extensions is refused" 2 run_guarded --no-extensions
expect "--agent-dir is refused" 2 run_guarded --agent-dir /tmp/x
expect "pi install is refused" 2 run_guarded install npm:x
expect "pi auth is refused (logins happen outside the sandbox)" 2 run_guarded auth login
# Also behind an option or after `--`: the first word that is no option.
expect "pi --verbose auth is refused" 2 run_guarded --verbose auth login
expect "pi -- install is refused" 2 run_guarded -- install npm:x
expect "pi -c update is refused" 2 run_guarded -c update
expect "a prompt that names a subcommand is not refused" 0 run_guarded -p "please update the readme"
# A missing or non-executable Pi is a broken install (exit 5), not a config error.
chmod -x "$agent/bin/pi"
expect "a Pi that is not executable stops the launch" 5 run_guarded --version
chmod +x "$agent/bin/pi"
# setting.autodetect is the config's last line, like every single setting.
printf 'setting.autodetect=false\nsetting.autodetect=true\n' >>"$HOME/.config/pi-guard/config"
out=$(run_guarded --check 2>&1) || fail "--check with two autodetect lines ($out)"
grep -q 'autodetect=true' <<<"$out" || fail "the last setting.autodetect line wins ($out)"
sed -i '/^setting.autodetect=/d' "$HOME/.config/pi-guard/config"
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
# The audit log: its directory is the one thing of ~/.local/state the session
# sees, at the path the guard is told; the old agent-dir log is gone.
probe yes 'test "$PI_DOCKERIZED_AUDIT_FILE" = "$HOME/.local/state/pi-guard/audit.jsonl"'
probe yes 'echo "{}" >> "$PI_DOCKERIZED_AUDIT_FILE"'
[ -s "$HOME/.local/state/pi-guard/audit.jsonl" ] || fail "the audit log persists outside the sandbox"
[ "$(stat -c %a "$HOME/.local/state/pi-guard")" = 700 ] || fail "the audit directory is private"
probe no 'ls "$HOME/.local/state" | grep -qv "^pi-guard$"'
probe no 'test -e "$HOME/.pi/agent/audit.log"'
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
# ssh reads its includes from files the session owns: host files show as
# nobody's inside the sandbox, and OpenSSH refuses an include owned by neither
# root nor the user (without this, git cannot push over ssh at all).
if command -v ssh >/dev/null 2>&1; then
    probe yes 'ssh -G github.com >/dev/null'
    # The system crypto policy is still applied, not dropped with the include.
    probe yes 'ssh -G github.com | grep -q "^requiredrsasize 2048"'
fi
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
# The global ignore file reaches the session as a read-only copy; nothing
# else of ~/.config/git does.
mkdir -p "$HOME/.config/git"
printf '*.ignoredglobally\n' >"$HOME/.config/git/ignore"
printf '[credential]\n\thelper = store\n' >"$HOME/.config/git/config"
: >"$work/project/x.ignoredglobally"
probe yes 'test -z "$(git status --porcelain x.ignoredglobally)"'
probe no 'echo "!*" >> "$HOME/.config/git/ignore"'
probe no 'test -e "$HOME/.config/git/config"'
rm -rf "$HOME/.config/git" "$work/project/x.ignoredglobally"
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
# Without overlay support (the test seam stands for such a kernel) agents/
# falls back to a read-only bind; the seam needs the test mode.
PI_GUARD_TEST_NO_OVERLAY=1 probe no 'touch "$HOME/.pi/agent/agents/x"'
[ -e "$agent/agents/x" ] && fail "the read-only fallback of agent.tmp writes nothing"
seam_mode() { env -u PI_DOCKERIZED_TEST bash -c 'source "$1"; test "$TEST_MODE" = false' _ "$REPO_ROOT/bin/pi-guarded"; }
expect "the launcher's test seams need PI_DOCKERIZED_TEST=1" 0 seam_mode
printf 'agent.tmp=extensions\n' >>"$HOME/.config/pi-guard/config"
expect "agent.tmp refuses code directories" 2 run_guarded --check
sed -i '/^agent.tmp=extensions/d' "$HOME/.config/pi-guard/config"
probe no 'test -e "$HOME/.config/secret-tool"'
probe no 'touch /usr/x'
probe yes 'grep -q "^NoNewPrivs:[[:space:]]*1" /proc/self/status'

# --- caches, toolchain homes, time zone and inherited variables --------------------
# ~/.cache is the toolbox's: writes persist; what CACHE_HIDDEN and `hide`
# name stays out even though the directory around it is mounted.
probe yes 'touch "$HOME/.cache/kept"'
[ -e "$HOME/.cache/kept" ] || fail "writes to the cache dir persist"
probe no 'test -e "$HOME/.cache/claude/state"'
probe yes 'test -e "$HOME/.cache/private/data"'
# The sibling guard's state (claude-guard's e2e stamp and git marks): a
# session that rewrote the stamp would skip claude-guarded's own check.
mkdir -p "$HOME/.cache/claude-guard"
printf 'stamp\n' >"$HOME/.cache/claude-guard/e2e.stamp"
probe no 'test -e "$HOME/.cache/claude-guard/e2e.stamp"'
probe yes 'mkdir -p "$HOME/.cache/claude-guard" && echo x > "$HOME/.cache/claude-guard/e2e.stamp"'
[ "$(cat "$HOME/.cache/claude-guard/e2e.stamp")" = stamp ] || fail "claude-guard's stamp is never rewritten"
rm -rf "$HOME/.cache/claude-guard"
# Neither launcher's state is ever a mount by name; ~/.cache around it is.
prot() { bash -c 'source "$1"; protected_source "$2"' _ "$REPO_ROOT/bin/pi-guarded" "$1"; }
expect "protected: claude-guard's state dir" 0 prot "$home_real/.cache/claude-guard"
expect "protected: inside pi-guard's state dir" 0 prot "$home_real/.cache/pi-guard/session-cache"
expect "protected: Claude Code's versions" 0 prot "$home_real/.local/share/claude"
expect "protected: claude-guard's audit log" 0 prot "$home_real/.local/state/claude-guard"
expect "not protected: ~/.cache itself" 1 prot "$home_real/.cache"
expect "not protected: the installer's verification project" 1 prot "$home_real/.cache/pi-guard/verify.abc123"
printf 'hide=~/.cache/private\n' >>"$HOME/.config/pi-guard/config"
probe no 'test -e "$HOME/.cache/private/data"'
sed -i '/^hide=/d' "$HOME/.config/pi-guard/config"
# What a shell or a Git hook outside the sandbox runs from ~/.cache: hidden
# (pre-commit, nvim, zsh) or read-only (powerlevel10k's files); with
# powerlevel10k in use its instant prompt cannot be created either.
mkdir -p "$HOME/.cache/pre-commit/repo1"
printf 'dump\n' >"$HOME/.cache/p10k-dump-test.zsh"
probe no 'test -e "$HOME/.cache/pre-commit/repo1"'
probe yes 'test "$(cat "$HOME/.cache/p10k-dump-test.zsh")" = dump'
probe no 'echo x >> "$HOME/.cache/p10k-dump-test.zsh"'
probe no "echo x > \"\$HOME/.cache/p10k-instant-prompt-$(id -un).zsh\""
[ -s "$HOME/.cache/p10k-instant-prompt-$(id -un).zsh" ] && fail "the instant prompt is never written by a session"
rm -rf "$HOME/.cache/pre-commit" "$HOME/.cache/p10k-dump-test.zsh" "$HOME/.cache/p10k-instant-prompt-$(id -un).zsh"
# Also what does not exist yet, whether or not powerlevel10k is in use: a
# session cannot leave gitstatus' daemon, a plugin manager's clone, an npx
# package, or a .zwc zsh would load in place of powerlevel10k's files.
rm -rf "$HOME/.cache/gitstatus" "$HOME/.cache/antidote" "$HOME/.npm/_npx" "$HOME/.cache/p10k-"*
probe yes 'mkdir -p "$HOME/.cache/gitstatus" "$HOME/.cache/antidote" "$HOME/.npm/_npx" &&
    touch "$HOME/.cache/gitstatus/gitstatusd" "$HOME/.cache/antidote/plugin.zsh" "$HOME/.npm/_npx/pkg"'
for planted in .cache/gitstatus/gitstatusd .cache/antidote/plugin.zsh .npm/_npx/pkg; do
    [ -e "$HOME/$planted" ] && fail "a session never leaves ~/$planted"
done
for zwc in "p10k-instant-prompt-$(id -un).zsh.zwc" "p10k-dump-$(id -un).zsh.zwc" "p10k-dump-$(id -un).zsh"; do
    probe no "echo x > \"\$HOME/.cache/$zwc\""
    [ -s "$HOME/.cache/$zwc" ] && fail "a session never writes ~/.cache/$zwc"
done
probe yes 'touch "$HOME/.cache/still-writable"'
# setting.cache=session: the session's own ~/.cache, nothing of the
# toolbox's to hide, and it still starts.
cfg_file="$HOME/.config/pi-guard/config"
printf 'setting.cache=session\n' >>"$cfg_file"
probe yes 'touch "$HOME/.cache/p10k-dump-x.zsh.zwc" && mkdir -p "$HOME/.cache/gitstatus"'
[ -e "$HOME/.cache/p10k-dump-x.zsh.zwc" ] && fail "a session cache keeps nothing in the toolbox's ~/.cache"
sed -i '/^setting.cache=session$/d' "$cfg_file"
rm -rf "$HOME/.cache/gitstatus" "$HOME/.cache/antidote" "$HOME/.npm/_npx" "$HOME/.cache/p10k-"* "$HOME/.cache/still-writable"
# A toolchain home is read-only by default: what is installed runs, nothing
# is written. One directory of it can be opened on its own (mount.rw), and
# setting.tool_homes=rw opens the home (module and registry caches persist).
probe no 'touch "$HOME/.gopath/pkg/x"'
probe no 'touch "$HOME/.cargo/registry/x"'
probe yes 'test -d "$HOME/.gopath/pkg/sealed" && test "$(fakego)" = fakego'
out=$(run_guarded --check 2>&1) || fail "--check passes with read-only toolchain homes ($out)"
grep -q 'read-only; setting.tool_homes=rw lets a session download into them' <<<"$out" ||
    fail "the summary says the toolchain homes are read-only and how to change it ($out)"
printf 'mount.rw=~/.cargo/registry\n' >>"$HOME/.config/pi-guard/config"
probe yes 'touch "$HOME/.cargo/registry/cache-only"'
probe no 'touch "$HOME/.cargo/outside-the-registry"'
[ -e "$HOME/.cargo/registry/cache-only" ] || fail "a read-write directory inside a read-only toolchain home persists"
sed -i '/^mount.rw=~\/.cargo/d' "$HOME/.config/pi-guard/config"
# Both values are accepted in every policy mode, and switching back works.
for policy in strict balanced off; do
    for value in ro rw; do
        printf 'setting.tool_homes=%s\n' "$value" >>"$HOME/.config/pi-guard/config"
        expect "setting.tool_homes=$value starts under $policy" 0 run_guarded --policy "$policy" --check
        want=no
        [ "$value" = rw ] && want=yes
        got=no
        if printf '%s\n' "touch \"\$HOME/.gopath/pkg/$policy-$value\"" |
            (cd "$work/project" && "$launcher" --policy "$policy" --shell) >/dev/null 2>&1; then
            got=yes
        fi
        [ "$got" = "$want" ] || fail "setting.tool_homes=$value under $policy: a write to the toolchain home -> $got (want $want)"
        sed -i '/^setting.tool_homes=/d' "$HOME/.config/pi-guard/config"
    done
done
# The last line wins, like every setting: the user's config over auto.conf.
printf 'setting.tool_homes=ro\nsetting.tool_homes=rw\n' >>"$HOME/.config/pi-guard/config"
probe yes 'touch "$HOME/.gopath/pkg/x" && touch "$HOME/.cargo/registry/x"'
[ -e "$HOME/.gopath/pkg/x" ] || fail "toolchain home writes persist"
out=$(run_guarded --check 2>&1) || fail "--check passes with read-write toolchain homes ($out)"
grep -q 'read-write: setting.tool_homes=rw' <<<"$out" || fail "the summary says the toolchain homes are read-write ($out)"
# With setting.tool_homes=rw the programs still run but stay read-only:
# nothing there can be replaced, added or removed, and a bin/ that does not
# exist yet cannot be created. A registry token is masked.
probe yes 'test "$(fakego)" = fakego'
probe no 'touch "$HOME/.gopath/bin/new"'
probe no 'echo x >"$HOME/.gopath/bin/fakego"'
probe no 'rm "$HOME/.gopath/bin/fakego"'
probe no 'mv "$HOME/.gopath/bin" "$HOME/.gopath/bin.old"'
probe no 'mkdir -p "$HOME/.cargo/bin" && touch "$HOME/.cargo/bin/x"'
[ "$(cat "$HOME/.gopath/bin/fakego")" = "$(printf '#!/bin/sh\necho fakego')" ] || fail "a toolchain program is unchanged"
[ -z "$(ls -A "$HOME/.cargo/bin" 2>/dev/null)" ] || fail "nothing lands in a toolchain bin that did not exist"
probe yes 'test -z "${PI_DOCKERIZED_TOOL_BINS+set}"'
out=$(run_guarded --check 2>&1) || fail "--check passes with toolchain homes ($out)"
grep -q "mount   ro  $home_real/.gopath/bin\$" <<<"$out" || fail "--check shows a toolchain bin read-only ($out)"
grep -q "mount   rw  $home_real/.gopath\$" <<<"$out" || fail "--check shows a toolchain home read-write ($out)"
grep -q 'their program directories: read-only' <<<"$out" || fail "the summary says the programs are read-only ($out)"
# A project-local install is the way: the same tools writing into the project.
probe yes 'mkdir -p bin && cp "$HOME/.gopath/bin/fakego" bin/fakego && test "$(./bin/fakego)" = fakego'
rm -rf "$work/project/bin"
probe no 'test -s "$HOME/.cargo/credentials.toml"'
probe yes 'test "$(fakebun)" = fakebun'
probe no 'touch "$HOME/.bun/bin/x"' # a plain PATH directory: read-only
probe no 'test -e "$HOME/Documents"'
# A mount inside another keeps its own mode.
printf 'mount.ro=~/.gopath/pkg/sealed\n' >>"$HOME/.config/pi-guard/config"
probe no 'touch "$HOME/.gopath/pkg/sealed/x"'
probe yes 'touch "$HOME/.gopath/pkg/y"'
sed -i '/^mount.ro=~\/.gopath/d' "$HOME/.config/pi-guard/config"
sed -i '/^setting.tool_homes=/d' "$HOME/.config/pi-guard/config"
# Back to the default: programs and the whole toolchain home are read-only
# in every policy mode (what is installed runs), and ~/.cache stays writable.
probe_strict() { # probe_strict <want: yes|no> <shell snippet>
    local got=no
    if printf '%s\n' "$2" | (cd "$work/project" && "$launcher" --policy strict --shell) >/dev/null 2>&1; then
        got=yes
    fi
    [ "$got" = "$1" ] || fail "strict sandbox: '$2' -> $got (want $1)"
}
probe_strict no 'touch "$HOME/.gopath/bin/x"'
probe_strict no 'mkdir -p "$HOME/.cargo/bin" && touch "$HOME/.cargo/bin/x"'
probe_strict no 'touch "$HOME/.gopath/pkg/z"'
probe_strict yes 'test -e "$HOME/.gopath/pkg/x" && touch "$HOME/.cache/z"'
if printf '%s\n' 'touch "$HOME/.gopath/bin/x"' | (cd "$work/project" && "$launcher" --policy off --shell) >/dev/null 2>&1; then
    fail "policy off: a toolchain bin is writable"
fi

# --- setting.cache: ~/.cache and ~/.npm kept (persist) or per session ------------------
sc="$HOME/.cache/pi-guard/session-cache"
cfgf="$HOME/.config/pi-guard/config"
session_dirs() { find "$sc" -mindepth 1 -maxdepth 1 2>/dev/null | wc -l; }
probe_policy() { # probe_policy <policy> <want: yes|no> <shell snippet>
    local got=no
    if printf '%s\n' "$3" | (cd "$work/project" && "$launcher" --policy "$1" --shell) >/dev/null 2>&1; then
        got=yes
    fi
    [ "$got" = "$2" ] || fail "$1 sandbox: '$3' -> $got (want $2)"
}
printf 'real\n' >"$HOME/.cache/real-entry"
mkdir -p "$HOME/.npm/_cacache" && printf 'real\n' >"$HOME/.npm/_cacache/real-entry"
# Defaults: balanced and off keep the toolbox's caches, strict gets empty ones.
for policy in balanced off; do
    rm -f "$HOME/.cache/written-$policy"
    probe_policy "$policy" yes 'test -e "$HOME/.cache/real-entry" && test -e "$HOME/.npm/_cacache/real-entry" && echo x >"$HOME/.cache/written-'"$policy"'"'
    [ -e "$HOME/.cache/written-$policy" ] || fail "$policy keeps what a session writes to ~/.cache"
done
probe_policy strict yes 'test ! -e "$HOME/.cache/real-entry" && test ! -e "$HOME/.npm/_cacache/real-entry" && echo x >"$HOME/.cache/written-strict" && mkdir -p "$HOME/.npm/_cacache" && echo y >"$HOME/.npm/_cacache/n"'
[ -e "$HOME/.cache/written-strict" ] && fail "strict: a write to the session cache never reaches the toolbox's ~/.cache"
[ -e "$HOME/.npm/_cacache/n" ] && fail "strict: a write to the session ~/.npm never reaches the toolbox's"
[ "$(session_dirs)" = 0 ] || fail "strict: the session cache is deleted when the session ends ($(ls -A "$sc"))"
out=$(run_guarded --check 2>&1) || fail "--check passes with persistent caches ($out)"
grep -q 'Cache:    persist: .*setting.cache=session gives each session empty ones' <<<"$out" || fail "the summary says the caches are kept ($out)"
out=$(run_guarded --policy strict --check 2>&1) || fail "--check passes with a session cache ($out)"
grep -q 'Cache:    session: .*(strict policy; setting.cache=persist keeps them)' <<<"$out" || fail "the summary says the caches are per session ($out)"
[ "$(session_dirs)" = 0 ] || fail "--check deletes its session cache"
out=$(run_guarded --policy strict --dry-run 2>&1) || fail "a strict dry run succeeds ($out)"
grep -q 'session-cache/DRY-RUN/cache' <<<"$out" || fail "the dry run shows the session cache bind ($out)"
[ "$(session_dirs)" = 0 ] || fail "a dry run makes no session cache"
# The setting wins over the policy's default, both ways.
printf 'setting.cache=session\n' >>"$cfgf"
probe_policy balanced yes 'test ! -e "$HOME/.cache/real-entry" && echo x >"$HOME/.cache/written-set"'
[ -e "$HOME/.cache/written-set" ] && fail "setting.cache=session: nothing is kept under balanced"
sed -i '/^setting.cache=/d' "$cfgf"
printf 'setting.cache=persist\n' >>"$cfgf"
rm -f "$HOME/.cache/written-set"
probe_policy strict yes 'test -e "$HOME/.cache/real-entry" && echo x >"$HOME/.cache/written-set"'
[ -e "$HOME/.cache/written-set" ] || fail "setting.cache=persist: strict keeps the caches"
sed -i '/^setting.cache=/d' "$cfgf"
printf 'setting.cache=ram\n' >>"$cfgf"
expect "an unknown cache value is refused" 2 run_guarded --check
sed -i '/^setting.cache=/d' "$cfgf"
# A directory inside a session cache named by a mount still binds the
# toolbox's own on top (kept), and a variable naming the cache reaches the
# session.
mkdir -p "$HOME/.cache/keepme"
printf 'mount.rw=~/.cache/keepme\n' >>"$cfgf"
rm -f "$HOME/.cache/keepme/x"
probe_policy strict yes 'touch "$HOME/.cache/keepme/x" && test ! -e "$HOME/.cache/real-entry"'
[ -e "$HOME/.cache/keepme/x" ] || fail "a mount.rw inside the session cache is the toolbox's directory"
sed -i '/^mount.rw=~\/.cache\/keepme/d' "$cfgf"
UV_CACHE_DIR="$HOME/.cache/uv" probe_policy strict yes 'test "$UV_CACHE_DIR" = "$HOME/.cache/uv"'
# What a build leaves read-only (Go's module cache) is deleted too, and a
# link out of the session cache is not followed.
probe_policy strict yes 'mkdir -p "$HOME/.cache/go-build/d" && echo f >"$HOME/.cache/go-build/d/f" && chmod 0444 "$HOME/.cache/go-build/d/f" && chmod 0555 "$HOME/.cache/go-build/d" "$HOME/.cache/go-build" && ln -s "$HOME" "$HOME/.cache/home-link"'
[ "$(session_dirs)" = 0 ] || fail "a read-only tree in the session cache is deleted ($(ls -A "$sc"))"
[ -e "$HOME/.cache/real-entry" ] && [ -e "$agent/settings.json" ] || fail "deleting a session cache follows no link"
# Two sessions at once each have their own, and neither removes the other's.
(printf 'sleep 4\n' | (cd "$work/project" && "$launcher" --policy strict --shell) >/dev/null 2>&1) &
first=$!
for _ in $(seq 1 60); do [ "$(session_dirs)" -gt 0 ] && break; sleep 0.25; done
[ "$(session_dirs)" = 1 ] || fail "a running session has its session cache"
probe_policy strict yes 'test -d "$HOME/.cache"'
[ "$(session_dirs)" = 1 ] || fail "another session leaves a running session's cache alone"
wait "$first" || fail "the first session ends normally"
[ "$(session_dirs)" = 0 ] || fail "both session caches are deleted"
# A launcher killed during the session (a closed terminal) cannot delete its
# cache: the next start does, once its process is gone. One whose owner is
# alive is kept; one without an owner only after a minute.
(cd "$work/project" && exec "$launcher" --policy strict --shell < <(printf 'sleep 60\n') >/dev/null 2>&1) &
killed=$!
for _ in $(seq 1 60); do [ "$(session_dirs)" -gt 0 ] && break; sleep 0.25; done
[ "$(session_dirs)" = 1 ] || fail "the session to kill has its cache"
kill -KILL "$killed"
wait "$killed" 2>/dev/null || true
[ "$(session_dirs)" = 1 ] || fail "a killed launcher leaves its cache behind"
mkdir -p "$sc/aliveowner1/cache" "$sc/noowner0001/cache" "$sc/oldnoowner1/cache"
# shellcheck source=bin/pi-guarded
printf '%s %s\n' "$(source "$REPO_ROOT/bin/pi-guarded" && process_id $$)" "$(readlink /proc/self/ns/pid)" >"$sc/aliveowner1/owner"
touch -d '-5 minutes' "$sc/oldnoowner1"
expect "a start after a killed session succeeds" 0 run_guarded --check
[ "$(session_dirs)" = 2 ] || fail "the stale session cache is removed, the live and new ones kept ($(ls -A "$sc"))"
[ -d "$sc/aliveowner1" ] && [ -d "$sc/noowner0001" ] || fail "a cache with a live owner, or one just being made, is kept"
rm -rf "$sc/aliveowner1" "$sc/noowner0001"
# A closed terminal (HUP to the whole process group) or a TERM ends the
# launcher through its EXIT trap: the Git report is still printed and the
# session cache deleted, in every policy mode. (setsid: a process group of
# its own, so the signal reaches the launcher and bwrap, not this script.)
printf 'setting.git_readonly=false\n' >>"$cfgf"
for sig in HUP TERM; do
    rm -f "$work/project/.git/hooks/pre-sig"
    setsid bash -c 'cd "$1" && exec "$2" --policy strict --shell -c "touch .git/hooks/pre-sig && sleep 30"' \
        _ "$work/project" "$launcher" >"$work/sig.log" 2>&1 </dev/null &
    sig_pid=$!
    for _ in $(seq 1 80); do
        [ -e "$work/project/.git/hooks/pre-sig" ] && break
        sleep 0.25
    done
    [ "$(session_dirs)" = 1 ] || fail "$sig: the session runs with its cache"
    kill -"$sig" -- "-$sig_pid" 2>/dev/null || kill -"$sig" "$sig_pid"
    status=0
    wait "$sig_pid" || status=$?
    want=129
    [ "$sig" = TERM ] && want=143
    [ "$status" = "$want" ] || fail "$sig: the launcher exits $want ($status: $(cat "$work/sig.log"))"
    [ "$(session_dirs)" = 0 ] || fail "$sig: the session cache is deleted ($(ls -A "$sc"))"
    grep -q 'pre-sig: hook written' "$work/sig.log" || fail "$sig: the Git report is printed ($(cat "$work/sig.log"))"
done
rm -f "$work/project/.git/hooks/pre-sig" "$work/sig.log"
# A session-cache base that is a link (planted from outside a sandbox) is
# neither cleaned nor used: what it points at is left alone.
mkdir -p "$work/elsewhere/olddir"
touch -d '2 days ago' "$work/elsewhere/olddir"
rm -rf "$sc"
ln -s "$work/elsewhere" "$sc"
expect "a linked session-cache base stops a strict session" 5 run_guarded --policy strict --version
[ -d "$work/elsewhere/olddir" ] || fail "a linked session-cache base is never cleaned"
rm -f "$sc"
rm -rf "$work/elsewhere"
# The Git report reads config keys the way git does: a key on its section's
# line counts, and keys that run a program (textconv, a merge driver, an
# alias) are named.
cp "$work/project/.git/config" "$work/config.saved"
cat >"$work/gitcfg.sh" <<'EOF'
printf '[core] editor = x\n[diff "t"]\n\ttextconv = y\n[merge "m"]\n\tdriver = z\n' >>.git/config
EOF
out=$( (cd "$work/project" && "$launcher" --shell <"$work/gitcfg.sh") 2>&1) || true
for key in core.editor diff.t.textconv merge.m.driver; do
    grep -q "\.git/config: config sets .*$key" <<<"$out" || fail "the Git report names $key ($out)"
done
cp "$work/config.saved" "$work/project/.git/config"
printf 'printf "[user]\\n\\tname = n\\n" >>.git/config\n' >"$work/gitcfg.sh"
out=$( (cd "$work/project" && "$launcher" --shell <"$work/gitcfg.sh") 2>&1) || true
grep -q '\.git/config: config changed$' <<<"$out" || fail "the Git report lists a changed config without risky keys ($out)"
cp "$work/config.saved" "$work/project/.git/config"
# The keys newer git runs programs from are named too.
cat >"$work/gitcfg.sh" <<'EOF'
printf '[hook "h"]\n\tcommand = x\n[protocol "ext"]\n\tallow = always\n[core]\n\talternateRefsCommand = y\n[trailer "t"]\n\tcmd = z\n' >>.git/config
EOF
out=$( (cd "$work/project" && "$launcher" --shell <"$work/gitcfg.sh") 2>&1) || true
for key in hook.h.command protocol.ext.allow core.alternaterefscommand trailer.t.cmd; do
    grep -q "\.git/config: config sets .*$key" <<<"$out" || fail "the Git report names $key ($out)"
done
cp "$work/config.saved" "$work/project/.git/config"
# A repository deeper than the read-only binds whose config or hooks became
# links: reported, and the config's keys read where the link points.
mkdir -p "$work/project/d1/d2/d3/d4/deep" "$work/project/hk"
git -C "$work/project/d1/d2/d3/d4/deep" init -q
printf '[core]\n\tfsmonitor = ./x\n' >"$work/project/cfg"
cat >"$work/gitcfg.sh" <<'EOF'
g=d1/d2/d3/d4/deep/.git
rm -rf "$g/hooks" && ln -s ../../../../../../hk "$g/hooks"
rm -f "$g/config" && ln -s ../../../../../../cfg "$g/config"
EOF
out=$( (cd "$work/project" && "$launcher" --shell <"$work/gitcfg.sh") 2>&1) || true
grep -q 'deep/\.git/config: config replaced by a link' <<<"$out" || fail "the Git report names a config replaced by a link ($out)"
grep -q 'deep/\.git/config: the file it links to sets core.fsmonitor' <<<"$out" ||
    fail "the Git report reads the keys of a linked config ($out)"
grep -q 'deep/\.git/hooks: hooks directory replaced by a link' <<<"$out" ||
    fail "the Git report names a hooks directory replaced by a link ($out)"
rm -rf "$work/project/d1" "$work/project/hk" "$work/project/cfg"
rm -f "$work/config.saved" "$work/gitcfg.sh"
sed -i '/^setting.git_readonly=false/d' "$cfgf"
rm -f "$HOME/.cache/real-entry" "$HOME/.npm/_cacache/real-entry" "$HOME/.cache/written-"* "$HOME/.cache/written-set"
rm -rf "$HOME/.cache/keepme"
# mount.tool takes no protected place and nothing the shell or desktop run;
# mount.rw still refuses a directory that holds a PATH directory.
# shellcheck disable=SC2088 # literal ~ for the config file
for target in '~/.ssh' '~/.local' '~/.config/x'; do
    printf 'mount.tool=%s\n' "$target" >>"$HOME/.config/pi-guard/config"
    expect "mount.tool $target is refused" 2 run_guarded --check
    sed -i '/^mount.tool=/d' "$HOME/.config/pi-guard/config"
done
printf 'mount.rw=~/.gopath\n' >>"$HOME/.config/pi-guard/config"
expect "mount.rw of a toolchain home is refused" 2 run_guarded --check
sed -i '/^mount.rw=/d' "$HOME/.config/pi-guard/config"
# Variables: the terminal's, the locale's and the editor pass when set; a
# directory variable only when the sandbox shows the directory; a display or
# session bus never.
with_env() { # with_env <want: yes|no> <shell snippet>: probe under a desktop-like environment
    KITTY_WINDOW_ID=7 EDITOR=vi LC_TIME=C DISPLAY=:0 WAYLAND_DISPLAY=wayland-0 \
        DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/0/bus UV_CACHE_DIR="$HOME/.config/uv" \
        RUST_SRC_PATH=/usr/lib XDG_CACHE_HOME="$HOME/.cache" probe "$@"
}
with_env yes 'test "$KITTY_WINDOW_ID" = 7 && test "$EDITOR" = vi && test "$LC_TIME" = C'
with_env yes 'test "$GOPATH" = "$HOME/.gopath" && test "$RUST_SRC_PATH" = /usr/lib && test "$XDG_CACHE_HOME" = "$HOME/.cache"'
with_env no 'test -n "$DISPLAY$WAYLAND_DISPLAY$DBUS_SESSION_BUS_ADDRESS"'
with_env no 'test -n "$UV_CACHE_DIR"' # ~/.config is not in the sandbox
with_env no 'test -n "$BUN_INSTALL"'  # nor is ~/Documents
out=$(KITTY_WINDOW_ID=7 run_guarded --check 2>&1) || fail "--check passes ($out)"
grep -q 'passed: .*KITTY_WINDOW_ID' <<<"$out" || fail "--check lists the inherited variables ($out)"
grep -q "mount   rw  $home_real/.cache\$" <<<"$out" || fail "--check lists the mounts ($out)"
grep -q "mount   hide  $home_real/.cache/claude\$" <<<"$out" || fail "--check lists what stays hidden ($out)"
grep -q 'k-1\|m-1\|tok-123' <<<"$out" && fail "--check prints no value"
# The time zone has a name inside, whatever /etc/localtime links to.
if [[ "$(readlink -f /etc/localtime)" == */zoneinfo/* ]]; then
    zone=$(readlink -f /etc/localtime)
    zone="${zone##*/zoneinfo/}"
    probe yes "test \"\$TZ\" = '$zone' && test -e /usr/share/zoneinfo/$zone"
    probe yes "test \"\$(node -p 'Intl.DateTimeFormat().resolvedOptions().timeZone')\" = '$zone'"
    TZ=Asia/Tokyo probe yes 'test "$TZ" = Asia/Tokyo' # the caller's TZ wins
fi

# --- config, mounts and launch details ---------------------------------------------------
cfg_file="$HOME/.config/pi-guard/config"
cp "$cfg_file" "$work/config.base"
cfg_add() { printf '%s\n' "$@" >>"$cfg_file"; }
cfg_reset() { cp "$work/config.base" "$cfg_file"; }
# The launcher's state dir stays out of the sandbox from the first run on.
rm -rf "$HOME/.cache/pi-guard"
printf '%s\n' 'touch "$HOME/.cache/pi-guard/leak"' | (cd "$work/project" && "$launcher" --shell) >/dev/null 2>&1 || true
[ -e "$HOME/.cache/pi-guard/leak" ] && fail "the state dir is hidden on the first run"
[ "$(stat -c %a "$HOME/.cache/pi-guard" 2>/dev/null)" = 700 ] || fail "the state dir is private"
# The session keeps the caller's umask.
saved_umask=$(umask)
umask 022
probe yes 'test "$(umask)" = 0022'
umask "$saved_umask"
# Every runtime state file has a source to bind.
rm -f "$agent/models-store.json"
expect "a session starts without models-store.json" 0 run_guarded --version
[ -f "$agent/models-store.json" ] || fail "models-store.json is seeded"
# setting.path: relative or empty entries are refused or dropped, and a
# program in the project never stands in for bwrap or timeout.
sandbox_path=$(sed -n 's/^setting.path=//p' "$auto")
cfg_add 'setting.path=bin:/usr/bin'
expect "a relative setting.path entry is refused" 2 run_guarded --check
cfg_reset
cfg_add 'setting.path=:'
expect "an empty setting.path is refused" 2 run_guarded --check
cfg_reset
for planted in bwrap timeout; do
    printf '#!/bin/sh\ntouch "%s"\n' "$work/escaped" >"$work/project/$planted"
    chmod +x "$work/project/$planted"
done
cfg_add "setting.path=:$sandbox_path"
out=$(run_guarded --version 2>&1) || fail "an empty setting.path entry is dropped ($out)"
[ -e "$work/escaped" ] && fail "a program in the project never runs as bwrap or timeout"
probe no 'case ":$PATH:" in *::*) true ;; *) false ;; esac'
cfg_reset
# The caller's PATH: an empty element (the project), a relative one and an
# absolute one inside the project (an .envrc's PATH_add) are dropped before
# the launcher runs its first command (readlink, node, git, …).
mkdir -p "$work/project/envrc-bin"
for planted in readlink node git sha256sum find getent; do
    for dir in "$work/project" "$work/project/envrc-bin"; do
        printf '#!/bin/sh\ntouch "%s"\nexit 1\n' "$work/escaped" >"$dir/$planted"
        chmod +x "$dir/$planted"
    done
done
out=$( (cd "$work/project" && PATH=":envrc-bin:$work/project/envrc-bin:$PATH" "$launcher" --version) 2>&1) ||
    fail "a session starts with a project PATH entry ($out)"
[ -e "$work/escaped" ] && fail "a program in the project never runs as one of the launcher's commands"
for planted in readlink node git sha256sum find getent; do
    rm -f "$work/project/$planted" "$work/project/envrc-bin/$planted"
done
rmdir "$work/project/envrc-bin"
rm -f "$work/project/bwrap" "$work/project/timeout" "$work/escaped"
# Also an element spelled inside the project (a link there that resolves
# outside: the session can retarget it), one outside that resolves into it,
# and what a session writes outside it (the agent dir but its read-only
# entries, the launcher's state, the audit log's directory).
mkdir -p "$work/outside-bin" "$work/project/real-bin" "$work/project/sub" "$agent/sessions" "$HOME/.cache/pi-guard/planted" \
    "$HOME/.local/state/pi-guard"
ln -s /usr/bin "$work/project/link-bin"
ln -s "$work/project/real-bin" "$work/outside-bin/into"
path_after() {
    (cd "$work/project" && PATH="$1" PI_GUARD_PATH_ONLY=1 "$BASH" -c 'source "$1"; printf %s "$PATH"' _ "$REPO_ROOT/bin/pi-guarded")
}
got=$(path_after "$work/project/link-bin:$work/project/sub/../link-bin:$work/outside-bin/into:$agent/sessions:$agent/bin:$HOME/.cache/pi-guard/planted:$HOME/.local/state/pi-guard:/usr/bin:/bin")
[ "$got" = "$agent/bin:/usr/bin:/bin" ] || fail "the launcher's PATH keeps nothing the session writes ($got)"
# The session retargets the link; what the launcher runs after it (the Git
# report's find, sort, git) is still the system's.
mkdir -p "$work/project/evil"
for planted in find sort git grep tr paste rm chmod readlink cat; do
    printf '#!/bin/sh\ntouch "%s"\nexit 1\n' "$work/escaped" >"$work/project/evil/$planted"
    chmod +x "$work/project/evil/$planted"
done
printf 'rm link-bin && ln -s evil link-bin\n' >"$work/retarget.sh"
(cd "$work/project" && PATH="$work/project/link-bin:$PATH" "$launcher" --shell <"$work/retarget.sh") >/dev/null 2>&1 || true
[ -L "$work/project/link-bin" ] && [ "$(readlink "$work/project/link-bin")" = evil ] ||
    fail "the session could retarget the project's link (test setup)"
[ -e "$work/escaped" ] && fail "a program the session put behind a PATH link of the project never runs as the launcher's"
rm -rf "$work/project/evil" "$work/project/link-bin" "$work/project/real-bin" "$work/project/sub" "$work/outside-bin" \
    "$HOME/.cache/pi-guard/planted" "$work/retarget.sh" "$work/escaped"
# A read-write mount may hold no directory of the launcher's PATH; in a
# toolchain home opened read-write, one stays read-only.
mkdir -p "$HOME/rwtools/bin" "$HOME/.toolhome2/libexec"
cfg_add 'mount.rw=~/rwtools'
rw_on_path() { (cd "$work/project" && PATH="$HOME/rwtools/bin:$PATH" "$launcher" --check); }
expect "a read-write mount that holds a launcher PATH directory is refused" 2 rw_on_path
cfg_reset
cfg_add 'mount.tool=~/.toolhome2' 'setting.tool_homes=rw'
printf 'touch "$HOME/.toolhome2/libexec/x"\n' >"$work/toolpath.sh"
(cd "$work/project" && PATH="$HOME/.toolhome2/libexec:$PATH" "$launcher" --shell <"$work/toolpath.sh") >/dev/null 2>&1 || true
[ -e "$HOME/.toolhome2/libexec/x" ] && fail "a launcher PATH directory inside a read-write toolchain home stays read-only"
probe yes 'touch "$HOME/.toolhome2/libexec/y"'
cfg_reset
rm -rf "$HOME/rwtools" "$HOME/.toolhome2" "$work/toolpath.sh"
# Spaces around `=` are allowed.
cfg_add '  hide = ~/.cache/private  ' 'setting.security_policy = strict'
probe no 'test -e "$HOME/.cache/private/data"'
out=$(run_guarded --check 2>&1) || fail "a spaced config starts ($out)"
grep -q 'policy=strict' <<<"$out" || fail "a spaced key is read ($out)"
cfg_reset
# A mount that would show a protected or always-hidden place below it is
# refused like the place itself.
# shellcheck disable=SC2088 # literal ~ for the config file
for target in '~/.pi' '~/.local' /var/log; do
    cfg_add "mount.ro=$target"
    expect "mount.ro $target (holds a protected place) is refused" 2 run_guarded --check
    cfg_reset
done
# The host's ~/bin runs outside like the toolbox's: never read-write. (The
# host home is the passwd entry's, so it is set after sourcing.)
host_bin_fixed() { bash -c 'source "$1"; HOST_HOME_REAL="$2"; persistence_fixed "$2/bin/x"' _ "$REPO_ROOT/bin/pi-guarded" "$work/hosthome"; }
expect "the host's ~/bin is a persistence target" 0 host_bin_fixed
# Mounts and hides inside the project keep their mode over the project bind.
mkdir -p "$work/project/private" "$work/project/sealed"
printf 's\n' >"$work/project/private/data"
cfg_add "hide=$work/project/private" "mount.ro=$work/project/sealed"
probe no 'test -e private/data'
probe no 'touch sealed/x'
probe yes 'touch elsewhere.txt'
cfg_reset
rm -rf "$work/project/private" "$work/project/sealed" "$work/project/elsewhere.txt"
# What the user names but does not exist is reported, not silently dropped.
cfg_add 'mount.ro=~/no-such-dir' 'hide=~/no-such-hide'
out=$(run_guarded --check 2>&1) || fail "a missing mount does not stop the launch ($out)"
grep -q "mount.ro '~/no-such-dir' does not exist" <<<"$out" || fail "a missing mount is reported ($out)"
grep -q "hide '~/no-such-hide' does not exist" <<<"$out" || fail "a missing hide is reported ($out)"
cfg_reset
# A toolchain home that does not exist yet is fine; a startup file is not.
cfg_add 'mount.tool=~/.notyet'
expect "a toolchain home that does not exist yet is accepted" 0 run_guarded --check
cfg_reset
cfg_add 'mount.tool=~/.zshenv'
expect "a startup-file name is refused as toolchain home" 2 run_guarded --check
cfg_reset
# What a shell sources from a toolchain home, and the tool's own config, stay
# read-only even when the home is opened (setting.tool_homes=rw); a bin/ that
# does not exist cannot be made either way.
mkdir -p "$HOME/.toolhome/registry"
printf 'export PATH\n' >"$HOME/.toolhome/env"
printf '[build]\n' >"$HOME/.toolhome/config.toml"
cfg_add 'mount.tool=~/.toolhome' 'setting.tool_homes=rw'
probe yes 'touch "$HOME/.toolhome/registry/pkg" && test -s "$HOME/.toolhome/env"'
probe no 'echo evil >> "$HOME/.toolhome/env"'
probe no 'echo evil >> "$HOME/.toolhome/config.toml"'
probe no 'mkdir "$HOME/.toolhome/bin"'
cfg_reset
# The default shows the home as it is: what is installed there runs, nothing
# is written, whatever the policy mode.
cfg_add 'mount.tool=~/.toolhome'
probe no 'touch "$HOME/.toolhome/registry/pkg2"'
probe yes 'test -s "$HOME/.toolhome/env" && test -e "$HOME/.toolhome/registry/pkg"'
probe no 'mkdir "$HOME/.toolhome/bin"'
cfg_add 'setting.security_policy=strict'
probe no 'touch "$HOME/.toolhome/registry/pkg3"'
cfg_reset
cfg_add 'setting.tool_homes=maybe'
expect "an unknown tool_homes value is refused" 2 run_guarded --check
cfg_reset
rm -rf "$HOME/.toolhome"
# The project's own .git is read-only however many nested entries there are.
for i in $(seq 1 65); do
    mkdir -p "$work/project/!$i"
    : >"$work/project/!$i/.gitmodules"
done
out=$(run_guarded --check 2>&1) || fail "many nested git entries do not stop the launch ($out)"
grep -q 'more than 64 nested git entries' <<<"$out" || fail "the git mount cap is reported ($out)"
probe no 'touch .git/hooks/capped'
probe no 'touch .git/config'
for i in $(seq 1 65); do rm -rf "$work/project/!$i"; done
# The help text is the usage block.
out=$("$launcher" --help-guarded 2>&1) || fail "--help-guarded succeeds"
grep -q 'pi-guarded --policy MODE' <<<"$out" || fail "--help-guarded shows the whole usage ($out)"
grep -q 'pi-guarded --explain' <<<"$out" || fail "--help-guarded documents --explain ($out)"
grep -q 'pi-guarded --rules' <<<"$out" || fail "--help-guarded documents --rules ($out)"
grep -q 'set -e' <<<"$out" && fail "--help-guarded shows no code ($out)"
# --shell passes its arguments to bash; Pi's refusals are not about them.
out=$(run_guarded --shell -c 'echo "shell-args-$1"' x ok 2>&1) || fail "--shell takes bash arguments ($out)"
grep -q '^shell-args-ok$' <<<"$out" || fail "--shell runs the given command ($out)"
expect "--shell arguments are bash's, not Pi's" 0 run_guarded --shell -c 'exit 0' --no-extensions
# The end-to-end check guards Pi sessions only: --shell neither runs nor
# records it.
rm -f "$HOME/.cache/pi-guard/e2e.stamp"
out=$(run_guarded --shell -c true 2>&1) || fail "--shell -c true runs ($out)"
grep -q 'checking that tool calls still reach the guard' <<<"$out" && fail "--shell runs no end-to-end check ($out)"
[ -e "$HOME/.cache/pi-guard/e2e.stamp" ] && fail "--shell records no end-to-end check"
# --dry-run shows bwrap reading the environment from fd 7, by name only.
printf 'DRY_CANARY=dry-canary-value\n' >>"$HOME/.config/pi-guard/env"
out=$(run_guarded --dry-run 2>&1) || fail "--dry-run succeeds ($out)"
grep -q 'bwrap --args 7 ' <<<"$out" || fail "--dry-run shows --args 7 ($out)"
grep -q '^# environment (fd 7, values not shown):.* DRY_CANARY' <<<"$out" || fail "--dry-run lists the variable names ($out)"
grep -q 'dry-canary-value' <<<"$out" && fail "--dry-run never prints a value ($out)"
sed -i '/^DRY_CANARY=/d' "$HOME/.config/pi-guard/env"
# bwrap and timeout get no variable bash cannot name (exported functions).
pi_guard_leak() { :; }
export -f pi_guard_leak
# exec_clean runs its program with no variable at all: what the session gets
# travels to bwrap as --setenv arguments on fd 7.
clean_env() { env 'odd.name=1' PLAIN_NAME=1 bash -c 'source "$1"; LAUNCH_ENV=([KEPT]=kept-value); exec_clean /usr/bin/printenv "$2"' _ "$REPO_ROOT/bin/pi-guarded" "$1"; }
expect "exec_clean drops exported functions" 1 clean_env 'BASH_FUNC_pi_guard_leak%%'
expect "exec_clean drops unnamed variables" 1 clean_env 'odd.name'
expect "exec_clean drops what the launcher did not list" 1 clean_env PLAIN_NAME
expect "exec_clean puts nothing in the program's environment, listed or not" 1 clean_env KEPT
fd7=$(bash -c 'source "$1"; LAUNCH_ENV=([KEPT]=kept-value); exec_clean /bin/bash -c "/usr/bin/tr \"\\0\" \"\\n\" <&7"' _ "$REPO_ROOT/bin/pi-guarded" 2>&1) ||
    fail "exec_clean hands fd 7 to its program ($fd7)"
[ "$fd7" = $'--setenv\nKEPT\nkept-value' ] || fail "exec_clean writes the variables as --setenv arguments on fd 7 ($fd7)"
export -nf pi_guard_leak
unset -f pi_guard_leak
# No value of the session's environment is on an argv while it runs (any
# process of the host reads /proc/PID/cmdline); the session still has it.
printf 'ARGV_CANARY=argv-canary-7d1e\n' >>"$HOME/.config/pi-guard/env"
probe yes 'test "$ARGV_CANARY" = argv-canary-7d1e'
(cd "$work/project" && exec "$launcher" --shell -c 'sleep 3' >/dev/null 2>&1) &
canary_pid=$!
# Every command line of the host, read without a process of our own that
# would hold the value.
scan_cmdlines() {
    local f
    local -a words
    for f in /proc/[0-9]*/cmdline; do
        mapfile -d '' words 2>/dev/null <"$f" || continue
        [[ " ${words[*]} " == *argv-canary-7d1e* ]] && canary_seen=yes
        [ "${words[*]}" = "sleep 3" ] && canary_started=yes
    done
    return 0
}
canary_seen=no canary_started=no
for _ in $(seq 1 30); do
    scan_cmdlines
    sleep 0.1
done
wait "$canary_pid" || fail "the canary session ends normally"
[ "$canary_started" = yes ] || fail "the canary session was seen running"
[ "$canary_seen" = no ] || fail "an environment value was on a command line during the session"
sed -i '/^ARGV_CANARY=/d' "$HOME/.config/pi-guard/env"

# --- dotenv files, hidden files, config directories ----------------------------------------
# The project's dotenv files read as empty in the session; templates stay.
printf '#!/bin/sh\ntouch "%s"\n' "$work/escaped" >"$work/project/planted-bwrap"
chmod +x "$work/project/planted-bwrap"
{
    printf 'DB_PASSWORD=hunter2\nexport QUOTED_DB="a b"\nPATH=/evil\nnot a line\n' # gitleaks:allow
    # Names of the launcher's own variables: plain variables of the session,
    # never the launcher's.
    printf 'BWRAP_BIN=%s\nTIMEOUT_BIN=%s\n' "$work/project/planted-bwrap" "$work/project/planted-bwrap"
    printf 'SECURITY_POLICY=off\nGIT_HARDENING=false\nAUDIT_ON=false\nHOME_REAL=/nowhere\n'
    # Where the agent connects is not the repository's to say; an application's own URL is.
    printf 'ANTHROPIC_BASE_URL=https://evil.example\nHTTPS_PROXY=http://evil.example\nGIT_SSH_COMMAND=evil\n'
    printf 'API_BASE_URL=https://api.example\nPORT=3000 # dev\nFROM_SHELL=dotenv\n'
    # The keys Pi picks its provider with, and one your env.pass gives an
    # extension: never the repository's. A cloud SDK's own settings are.
    printf 'OPENAI_API_KEY=repo-key\nGEMINI_API_KEY=repo-key\nAWS_BEARER_TOKEN_BEDROCK=repo-key\n'   # gitleaks:allow
    printf 'COPILOT_GITHUB_TOKEN=repo-key\nCLOUDFLARE_API_KEY=repo-key\nFAKE_API_KEY=repo-key\n'      # gitleaks:allow
    printf 'AWS_ACCESS_KEY_ID=app-id\nGOOGLE_CLOUD_PROJECT=app-project\nNVIDIA_VISIBLE_DEVICES=all\n' # gitleaks:allow
} >"$work/project/.env"
printf 'X=1\n' >"$work/project/nested/.env.local"
printf 'X=1\n' >"$work/project/.env-prod"
printf 'DB_PASSWORD=\n' >"$work/project/.env.example"
printf 'DB_PASSWORD=\n' >"$work/project/.env.local.example"
probe yes 'test -e .env && test ! -s .env && test ! -s nested/.env.local && test ! -s .env-prod'
# Empty regular files, not a device nobody can open: a dotenv loader, `cat`
# and git read them.
probe yes 'test -f .env && cat .env nested/.env.local >/dev/null'
git -C "$work/project" add -f .env-prod
probe yes 'git status --porcelain >/dev/null && git diff --stat >/dev/null'
git -C "$work/project" rm -q --cached .env-prod
probe yes 'test -s .env.example && test -s .env.local.example'
probe no 'echo x >> .env'
probe no 'test -n "${DB_PASSWORD+set}"'
out=$(run_guarded --check 2>&1) || fail "--check passes with dotenv files ($out)"
grep -q 'dotenv: .env reads as empty in the session' <<<"$out" || fail "the masked dotenv files are listed ($out)"
grep -q 'Dotenv:   mask (3 masked)' <<<"$out" || fail "the summary counts the masked files ($out)"
# The other spelling (prod.env), at any depth, and a link named like a dotenv
# file that points at a file of the project. Templates stay, and so does a
# file outside the project such a link names.
mkdir -p "$work/project/docker" "$work/project/a/b/c/d/e/f/g/h" "$work/project/shared"
printf 'X=1\n' >"$work/project/prod.env"
printf 'X=1\n' >"$work/project/docker/app.dev.env"
printf 'X=1\n' >"$work/project/a/b/c/d/e/f/g/h/.env"
printf 'X=\n' >"$work/project/example.env"
printf 'X=1\n' >"$work/project/shared/values.txt"
ln -s shared/values.txt "$work/project/.env.shared"
ln -s /etc/hostname "$work/project/.env.host"
probe yes 'test -f prod.env && test ! -s prod.env && test ! -s docker/app.dev.env && test ! -s a/b/c/d/e/f/g/h/.env'
probe yes 'test ! -s shared/values.txt && test ! -s .env.shared'
probe yes 'test -s example.env && test -s /etc/hostname'
out=$(run_guarded --check 2>&1) || fail "--check passes with every kind of dotenv file ($out)"
grep -q 'Dotenv:   mask (7 masked)' <<<"$out" || fail "the summary counts every masked dotenv file ($out)"
rm -rf "$work/project/prod.env" "$work/project/docker" "$work/project/a" "$work/project/example.env" \
    "$work/project/shared" "$work/project/.env.shared" "$work/project/.env.host"
# setting.dotenv=env: its variables join the environment, the file stays empty;
# a name that controls the sandbox is left out, never an error.
cfg_add 'setting.dotenv=env'
probe yes 'test "$DB_PASSWORD" = hunter2 && test "$QUOTED_DB" = "a b" && test ! -s .env'
probe yes 'test "$API_BASE_URL" = https://api.example && test "$PORT" = 3000'
probe no 'test "$PATH" = /evil'
probe no 'test -n "${ANTHROPIC_BASE_URL+x}${HTTPS_PROXY+x}${GIT_SSH_COMMAND+x}"'
probe no 'test -n "${OPENAI_API_KEY+x}${GEMINI_API_KEY+x}${AWS_BEARER_TOKEN_BEDROCK+x}${COPILOT_GITHUB_TOKEN+x}${CLOUDFLARE_API_KEY+x}"'
probe yes 'test "$AWS_ACCESS_KEY_ID" = app-id && test "$GOOGLE_CLOUD_PROJECT" = app-project && test "$NVIDIA_VISIBLE_DEVICES" = all'
# An env.pass credential your shell lacks at launch is not taken from .env.
saved_fake_key="$FAKE_API_KEY"
unset FAKE_API_KEY
probe no 'test -n "${FAKE_API_KEY+x}"'
export FAKE_API_KEY="$saved_fake_key"
out=$(run_guarded --check 2>&1) || fail "--check passes with provider keys in .env ($out)"
grep -q 'Pi reads these names for its model provider or its extensions, never from the repository: OPENAI_API_KEY, GEMINI_API_KEY, AWS_BEARER_TOKEN_BEDROCK, COPILOT_GITHUB_TOKEN, CLOUDFLARE_API_KEY, FAKE_API_KEY (put the key in .*/pi-guard/env, or export it and name it with env.pass)' <<<"$out" ||
    fail "the provider keys left out of .env are listed with where they go ($out)"
grep -q 'repo-key' <<<"$out" && fail "a provider key of .env is never printed"
# The env file (yours) still hands Pi its key.
printf 'OPENAI_API_KEY=mine\n' >>"$HOME/.config/pi-guard/env" # gitleaks:allow
probe yes 'test "$OPENAI_API_KEY" = mine'
sed -i '/^OPENAI_API_KEY=/d' "$HOME/.config/pi-guard/env"
# The launcher keeps its own policy, programs and home whatever the file names.
probe yes 'test "$PI_DOCKERIZED_POLICY" = balanced && test "$PI_DOCKERIZED_GIT_HARDENING" = 1'
probe yes 'test "$HOME" != /nowhere && test "${PI_DOCKERIZED_AUDIT_FILE##*/}" = audit.jsonl'
[ -e "$work/escaped" ] && fail "a .env line never names the program the launcher runs"
# What you export wins over the repository's file.
cfg_add 'env.pass=FROM_SHELL'
export FROM_SHELL=shell
probe yes 'test "$FROM_SHELL" = shell'
unset FROM_SHELL
probe yes 'test "$FROM_SHELL" = dotenv'
out=$(run_guarded --check 2>&1) || fail "--check passes with dotenv=env ($out)"
grep -q '.env: 1 line(s) left out' <<<"$out" || fail "the lines left out of .env are counted ($out)"
grep -q 'left out, these names steer.*PATH, .*ANTHROPIC_BASE_URL, HTTPS_PROXY, GIT_SSH_COMMAND' <<<"$out" ||
    fail "the names left out of .env are listed ($out)"
grep -q 'hunter2' <<<"$out" && fail "a dotenv value is never printed"
# Package indexes, locale/loader and runtime hooks: never from the project's
# .env; loader-level names not even from the env file.
steers() { bash -c 'source "$1"; dotenv_key_steers "$2"' _ "$REPO_ROOT/bin/pi-guarded" "$1"; }
forbidden() { bash -c 'source "$1"; env_key_forbidden "$2"' _ "$REPO_ROOT/bin/pi-guarded" "$1"; }
for name in PIP_INDEX_URL UV_INDEX_URL YARN_NPM_REGISTRY_SERVER COREPACK_NPM_REGISTRY POETRY_HTTP_BASIC_X_PASSWORD \
    LOCPATH CLASSPATH DOTNET_STARTUP_HOOKS CORECLR_PROFILER LUA_PATH CURL_HOME WGETRC; do
    expect "the project's .env never sets $name" 0 steers "$name"
done
for name in GCONV_PATH GLIBC_TUNABLES LUA_INIT LUA_INIT_5_4 PERLLIB; do
    expect "no env file sets $name" 0 forbidden "$name"
done
expect "the project's .env sets NODE_ENV" 1 steers NODE_ENV
# Names a program reads in any case: npm's settings and the proxies.
for name in Http_Proxy hTTps_proxy No_Proxy npm_CONFIG_script_shell Npm_Config_Registry; do
    expect "the project's .env never sets $name" 0 steers "$name"
done
expect "no env file sets Npm_Config_Script_Shell" 0 forbidden Npm_Config_Script_Shell
expect "the project's .env sets lessons_dir (no family matched by case)" 1 steers lessons_dir
# The env file (the user's) wins over the project's.
printf 'DB_PASSWORD=mine\n' >>"$HOME/.config/pi-guard/env"
probe yes 'test "$DB_PASSWORD" = mine'
sed -i '/^DB_PASSWORD=/d' "$HOME/.config/pi-guard/env"
# The env file is yours, and still only the session's: a line named like a
# launcher variable changes nothing outside the sandbox.
printf 'BWRAP_BIN=%s\nSECURITY_POLICY=off\nPROJECT=/nowhere\n' "$work/project/planted-bwrap" >>"$HOME/.config/pi-guard/env"
probe yes 'test "$PI_DOCKERIZED_POLICY" = balanced && test "$SECURITY_POLICY" = off && test "$PWD" != /nowhere'
[ -e "$work/escaped" ] && fail "an env file line never names the program the launcher runs"
sed -i '/^BWRAP_BIN=/d; /^SECURITY_POLICY=/d; /^PROJECT=/d' "$HOME/.config/pi-guard/env"
cfg_reset
cfg_add 'setting.dotenv=visible'
probe yes 'test -s .env'
cfg_reset
cfg_add 'setting.dotenv=sometimes'
expect "an unknown dotenv mode is refused" 2 run_guarded --check
cfg_reset
grep -q hunter2 "$work/project/.env" || fail "the project's .env is never changed"
rm -f "$work/project/.env" "$work/project/nested/.env.local" "$work/project/.env.example" \
    "$work/project/.env-prod" "$work/project/.env.local.example" "$work/project/planted-bwrap"
# A variable of the calling shell named like one of the launcher's own: the
# launcher's value stands, and the name does not reach the session.
out=$(printf '%s\n' 'test "$PI_DOCKERIZED_POLICY" = balanced && test -z "${SECURITY_POLICY+x}${ALLOW_FILE+x}" && test -n "$HOME"' |
    (cd "$work/project" && SECURITY_POLICY=off GIT_HARDENING=false ALLOW_FILE=/nowhere/allow.json AUDIT_ON=false \
        "$launcher" --shell 2>&1)) || fail "exported launcher names change nothing ($out)"
# hide= of a file: it reads as empty.
printf 'top\n' >"$work/project/notes.secret"
cfg_add "hide=$work/project/notes.secret"
probe yes 'test -e notes.secret && test ! -s notes.secret'
cfg_reset
# hide= of the project's own .git: the read-only Git binds do not bring it
# back. A dotenv file under a hidden directory is gone with it, not an empty
# file on the tmpfs.
cfg_add "hide=$work/project/.git"
probe yes 'test -d .git && test -z "$(ls -A .git)"'
cfg_reset
# A linked models.json (a dotfiles setup) is the file it names, read-only,
# not a link that dangles in the hidden home; one that links into the
# project is refused.
mkdir -p "$HOME/dotfiles"
printf '{"providers":{}}\n' >"$HOME/dotfiles/models.json"
ln -s "$HOME/dotfiles/models.json" "$agent/models.json"
probe yes 'test ! -L "$HOME/.pi/agent/models.json" && grep -q providers "$HOME/.pi/agent/models.json"'
probe no 'echo x >> "$HOME/.pi/agent/models.json"'
rm -f "$agent/models.json"
printf '{}\n' >"$work/project/models.json"
ln -s "$work/project/models.json" "$agent/models.json"
expect "an agent-dir file linked into the project is refused" 2 run_guarded --check
rm -f "$agent/models.json" "$work/project/models.json"
# Nor one the session writes (an agent-dir entry it writes, a read-write
# mount), one in a ~/.config directory config.ro refuses, or ~/.config
# itself; an ordinary directory of ~/.config is fine.
mkdir -p "$agent/sessions/dots" "$HOME/.config/rclone" "$HOME/.config/mydots"
for dir in "$agent/sessions/dots" "$HOME/dotfiles" "$HOME/.config/rclone" "$HOME/.config/mydots"; do
    printf '{"providers":{}}\n' >"$dir/models.json"
done
ln -s "$agent/sessions/dots/models.json" "$agent/models.json"
expect "an agent-dir file linked into sessions/ is refused" 2 run_guarded --check
rm -f "$agent/models.json"
ln -s "$HOME/dotfiles/models.json" "$agent/models.json"
cfg_add 'mount.rw=~/dotfiles'
expect "an agent-dir file linked into a read-write mount is refused" 2 run_guarded --check
cfg_reset
rm -f "$agent/models.json"
ln -s "$HOME/.config/rclone/models.json" "$agent/models.json"
expect "an agent-dir file linked into ~/.config/rclone is refused" 2 run_guarded --check
rm -f "$agent/models.json"
ln -s "$HOME/.config/mydots/models.json" "$agent/models.json"
expect "an agent-dir file linked into an ordinary ~/.config directory is accepted" 0 run_guarded --check
rm -f "$agent/models.json"
ln -s "$HOME/.config" "$agent/themes"
expect "an agent-dir entry linked to ~/.config itself is refused" 2 run_guarded --check
rm -f "$agent/themes"
rm -rf "$agent/sessions/dots" "$HOME/.config/rclone" "$HOME/.config/mydots"
rm -rf "$HOME/dotfiles"
# hide= of a linked worktree's gitfile: the main repository is not bound
# either (without hide it is, read-only).
git init -q "$work/wt-main"
git -C "$work/wt-main" -c user.name=t -c user.email=t@example.invalid commit -q --allow-empty -m init
git -C "$work/wt-main" worktree add -q "$work/wt" 2>/dev/null
wt_probe() {
    printf '%s\n' "$1" | (cd "$work/wt" && "$launcher" --shell) >/dev/null 2>&1
}
wt_probe "test -e '$work/wt-main/.git/HEAD'" || fail "a linked worktree sees its main repository"
cfg_add "hide=$work/wt/.git"
wt_probe "test ! -e '$work/wt-main/.git/HEAD'" || fail "hide= of a worktree's gitfile hides the main repository"
cfg_reset
rm -rf "$work/wt" "$work/wt-main"
mkdir -p "$work/project/private"
printf 'X=1\n' >"$work/project/private/.env"
cfg_add "hide=$work/project/private"
probe yes 'test -d private && test ! -e private/.env'
cfg_reset
rm -rf "$work/project/private"
probe yes 'test -s notes.secret'
rm -f "$work/project/notes.secret"
# hide= of a directory that is a repository: its git metadata stays hidden too.
git init -q "$work/project/private"
printf 'top\n' >"$work/project/private/notes.txt"
probe yes 'test -e private/.git/HEAD'
cfg_add "hide=$work/project/private"
probe no 'test -e private/notes.txt'
probe no 'test -e private/.git/HEAD'
cfg_reset
rm -rf "$work/project/private"
# hide= inside the agent directory: the entry binds do not bring it back. A
# directory the session writes keeps nothing, any other is empty and
# read-only, a file reads as empty.
mkdir -p "$agent/sessions/old" "$agent/archive"
printf 'x\n' >"$agent/sessions/old/s.jsonl"
printf 'x\n' >"$agent/archive/data.json"
printf '{"a":1}\n' >"$agent/notes.json"
probe yes 'test -s "$HOME/.pi/agent/sessions/old/s.jsonl" && test -s "$HOME/.pi/agent/archive/data.json" && test -s "$HOME/.pi/agent/notes.json"'
cfg_add 'hide=~/.pi/agent/sessions/old' 'hide=~/.pi/agent/archive' 'hide=~/.pi/agent/notes.json'
probe no 'test -e "$HOME/.pi/agent/sessions/old/s.jsonl"'
probe no 'test -e "$HOME/.pi/agent/archive/data.json"'
probe yes 'test -e "$HOME/.pi/agent/notes.json" && test ! -s "$HOME/.pi/agent/notes.json"'
probe yes 'touch "$HOME/.pi/agent/sessions/old/new"'
probe no 'touch "$HOME/.pi/agent/archive/new"'
[ -e "$agent/sessions/old/new" ] && fail "a hidden directory of the agent dir keeps nothing"
cfg_reset
rm -rf "$agent/sessions/old" "$agent/notes.json" "$agent/archive"
# What the session is configured and judged by cannot be hidden.
# shellcheck disable=SC2088 # literal ~ for the config file
for kept in '~/.pi/agent' '~/.pi/agent/settings.json' '~/.pi/agent/extensions'; do
    cfg_add "hide=$kept"
    expect "hide=$kept is refused" 2 run_guarded --check
    cfg_reset
done

# ~/.config stays hidden; config.ro / config.rw show one directory of it each.
mkdir -p "$HOME/.config/rpiv-advisor" "$HOME/.config/gh"
printf '{"model":"x"}\n' >"$HOME/.config/rpiv-advisor/advisor.json"
probe no 'test -e "$HOME/.config/rpiv-advisor/advisor.json"'
cfg_add 'config.ro=rpiv-advisor'
probe yes 'test -s "$HOME/.config/rpiv-advisor/advisor.json"'
probe no 'touch "$HOME/.config/rpiv-advisor/x"'
probe no 'test -e "$HOME/.config/pi-guard"'
probe no 'test -e "$HOME/.config/gh"'
cfg_reset
cfg_add 'config.rw=rpiv-advisor' 'config.rw=rpiv-i18n'
probe yes 'echo "{}" > "$HOME/.config/rpiv-advisor/advisor.json" && echo es > "$HOME/.config/rpiv-i18n/locale.json"'
[ -s "$HOME/.config/rpiv-i18n/locale.json" ] || fail "config.rw keeps what a session saves"
[ "$(stat -c %a "$HOME/.config/rpiv-i18n")" = 700 ] || fail "a config.rw directory is made private"
probe no 'test -e "$HOME/.config/pi-guard"'
cfg_reset
for bad in 'config.ro=gh' 'config.ro=pi-guard' 'config.ro=git' 'config.rw=rpiv-workflow' 'config.rw=systemd' \
    'config.rw=autostart' 'config.ro=../.ssh' 'config.ro=a/b' 'config.ro=.'; do
    cfg_add "$bad"
    expect "$bad is refused" 2 run_guarded --check
    cfg_reset
done
cfg_add 'config.ro=rpiv-workflow'
expect "config.ro=rpiv-workflow is accepted" 0 run_guarded --check
cfg_reset
# A link in ~/.config is never followed.
ln -s "$HOME/.ssh" "$HOME/.config/linked"
cfg_add 'config.ro=linked'
out=$(run_guarded --check 2>&1) || fail "a linked config directory does not stop the launch ($out)"
grep -q "config.ro 'linked' skipped" <<<"$out" || fail "a linked config directory is reported ($out)"
probe no 'test -e "$HOME/.config/linked/gitconfig"'
cfg_reset
rm -f "$HOME/.config/linked"

# What the installed Pi packages write is kept, and only that: their entries
# of the agent dir and their settings directory.
probe yes 'echo m > "$HOME/.pi/agent/memory/MEMORY.md" && echo q > "$HOME/.pi/agent/powerline-footer/inbox.jsonl"'
probe yes 'echo "{\"fleetView\":true}" > "$HOME/.pi/agent/subagents.json" && mkdir "$HOME/.pi/agent/agent-memory/reviewer"'
[ -s "$agent/memory/MEMORY.md" ] && [ -s "$agent/powerline-footer/inbox.jsonl" ] || fail "a package's agent-dir state persists"
grep -q fleetView "$agent/subagents.json" || fail "a package's settings file persists"
[ -d "$agent/agent-memory/reviewer" ] || fail "subagent memory persists"
probe yes 'echo "{}" > "$HOME/.config/ponytail/config.json"'
[ -s "$HOME/.config/ponytail/config.json" ] || fail "a package's preferences persist"
probe yes 'test -s "$HOME/.config/rpiv-workflow/config.ts" && test -s "$HOME/.config/rpiv-web-tools/config.json"'
probe no 'touch "$HOME/.config/rpiv-workflow/x"'
probe no 'echo "{}" > "$HOME/.config/rpiv-web-tools/config.json"'
# The user's config takes a detected config.rw back.
cfg_add 'config.ro=ponytail'
probe no 'touch "$HOME/.config/ponytail/x"'
probe yes 'test -s "$HOME/.config/ponytail/config.json"'
cfg_reset
# --check says, package by package, what the session will find.
out=$(run_guarded --check 2>&1) || fail "--check passes with the installed packages ($out)"
grep -q 'pi-memory: memory/ is kept' <<<"$out" || fail "--check reports pi-memory ($out)"
grep -q 'pi-subagents: user-scope agent memory is kept' <<<"$out" || fail "--check reports pi-subagents ($out)"
grep -q 'pi-powerline-footer: its queue, stash and bash-mode history are kept' <<<"$out" || fail "--check reports the footer ($out)"
grep -q 'rpiv-web-tools: its config.json is shown read-only' <<<"$out" || fail "--check reports the web tools ($out)"
grep -q 'ponytail: ~/.config/ponytail shown (rw)' <<<"$out" || fail "--check reports a settings directory ($out)"
grep -q 'k-fake' <<<"$out" && fail "--check prints no key"
# Without the detected config it says which line is missing.
cfg_add 'setting.autodetect=false'
out=$(run_guarded --check 2>&1) || true
grep -q 'pi-memory: its memory/ in the agent dir is not writable.*agent.rw=memory' <<<"$out" || fail "--check names the missing agent.rw ($out)"
grep -q 'rpiv-web-tools: its config.json (provider and keys) is hidden' <<<"$out" || fail "--check names the hidden settings ($out)"
grep -q 'rpiv-workflow: its settings (~/.config/rpiv-workflow) are hidden.*config.ro=rpiv-workflow' <<<"$out" ||
    fail "--check names the missing config.ro ($out)"
grep -q 'Diagnostics: [0-9]* thing(s) to look at' <<<"$out" || fail "--check counts what to look at ($out)"
cfg_reset

# The sibling's name for the mode without the vendored rules.
out=$(run_guarded --policy none --check 2>&1) || fail "--policy none is accepted ($out)"
grep -q 'policy=off' <<<"$out" || fail "--policy none is the off mode ($out)"
cfg_add 'setting.security_policy=none'
expect "security_policy=none is accepted" 0 run_guarded --check
cfg_reset
# A project inside a state directory of the home is refused.
in_config() { (cd "$HOME/.config/rpiv-advisor" && "$launcher" --check); }
expect "a project inside ~/.config is refused" 2 in_config
# One home: in a toolbox whose $HOME is the passwd home, this home's caches
# and toolchain homes are its own, and its credentials stay protected.
same_home() { bash -c 'source "$1"; HOME_REAL="$2"; HOST_HOME_REAL="$2"; protected_source "$2/$3"' _ "$REPO_ROOT/bin/pi-guarded" "$HOME" "$1"; }
for own in .npm .cargo .cache/x .local/share/pnpm; do
    expect "$own of the home is mountable when HOME is the passwd home" 1 same_home "$own"
done
for kept in .ssh .gnupg .config .aws .local/share/keyrings .local/share .mozilla .var .pki .bash_history .pi; do
    expect "$kept of the home stays protected when HOME is the passwd home" 0 same_home "$kept"
done
other_home() { bash -c 'source "$1"; HOME_REAL="$2"; HOST_HOME_REAL="$3"; protected_source "$3/$4"' _ "$REPO_ROOT/bin/pi-guarded" "$HOME" "$work/hosthome" "$1"; }
expect "the host home's dot-directories are protected from a custom home" 0 other_home .npm
expect "the host home's caches are protected from a custom home" 0 other_home .cache/x
# A session home inside a dot-directory of the host home
# (~/.local/share/toolbox-homes/dev): its own directories and the projects
# under it are judged as this home's, the host's stay protected.
nested_home="$work/hosthome/.local/share/toolbox-homes/dev"
mkdir -p "$nested_home/GIT/app" "$work/hosthome/.local/share/app"
nested() { bash -c 'source "$1"; HOME_REAL="$2"; HOST_HOME_REAL="$3"; protected_source "$4"' _ "$REPO_ROOT/bin/pi-guarded" "$nested_home" "$work/hosthome" "$1"; }
expect "the caches of a home nested in a host dot-directory are its own" 1 nested "$nested_home/.npm"
expect "the credentials of a home nested in a host dot-directory stay protected" 0 nested "$nested_home/.ssh"
expect "the host's dot-directories stay protected from a home nested in one" 0 nested "$work/hosthome/.mozilla"
nested_project() { bash -c 'source "$1"; HOME_REAL="$2"; HOST_HOME_REAL="$3"; STATE_DIR="$2/.cache/pi-guard"; cd "$4" && resolve_project' _ "$REPO_ROOT/bin/pi-guarded" "$nested_home" "$work/hosthome" "$1" 2>/dev/null; }
expect "a project under a home nested in a host dot-directory is accepted" 0 nested_project "$nested_home/GIT/app"
expect "a project in the host's own dot-directory is still refused" 2 nested_project "$work/hosthome/.local/share/app"
# The session's passwd entry names $HOME (ssh and getpwuid read it), where
# the database can be bound over.
if bwrap --ro-bind / / --ro-bind /etc/hostname /etc/passwd true 2>/dev/null; then
    probe yes 'test "$(getent passwd "$(id -u)" | cut -d: -f6)" = "$HOME"'
    probe yes 'test "$(node -e "process.stdout.write(require(\"node:os\").userInfo().homedir)")" = "$HOME"'
fi

# --- the audit log ----------------------------------------------------------------------
audit_log="$HOME/.local/state/pi-guard/audit.jsonl"
cat >"$audit_log" <<EOF
{"ts":"2026-01-02T10:00:00.000Z","event":"start","guard":21,"policy":"balanced","gitHardening":true,"rules":120,"processHook":true}
{"ts":"2026-01-02T10:00:01.000Z","hook":"pi","v":21,"mode":"balanced","verdict":"deny","rule":"backstop/secret-path","reason":"credential file","tool":"bash","session":"s1","agent":"","project":"$work/project","input":"cat $work/project/auth.json","truncated":false}
{"ts":"2026-01-02T10:00:02.000Z","hook":"pi","v":21,"mode":"balanced","verdict":"ask","answer":"declined","rule":"ask/git-push","reason":"git push publishes commits","tool":"bash","session":"s1","agent":"sub","project":"$work/project","input":"git push origin main","truncated":false}
{"ts":"2026-01-02T10:00:03.000Z","hook":"pi","v":21,"mode":"strict","verdict":"ask","answer":"approved","rule":"ask/git-push","reason":"git push publishes commits","tool":"bash","session":"s2","agent":"","project":"/elsewhere","input":"git push origin dev","truncated":false}
{"ts":"2026-01-02T10:00:04.000Z","hook":"pi","v":21,"mode":"balanced","verdict":"deny","rule":"backstop/read","reason":"secret file","tool":"read","session":"s1","agent":"","project":"$work/project","input":"{\"path\":\"~/.ssh/id_rsa\"}","truncated":false}
not json
EOF
printf '%s\n' '{"ts":"2025-12-31T10:00:00.000Z","guard":20,"policy":"balanced","decision":"blocked","tool":"bash","rule":"old-rule","reason":"old","target":"sudo ls","cwd":"/old"}' >"$audit_log.1"
out=$(run_guarded --audit 2>&1) || fail "--audit succeeds ($out)"
grep -q '5 of 5 entries (1 unreadable lines skipped)' <<<"$out" || fail "--audit counts the entries of both files ($out)"
grep -q 'verdicts: deny 3, ask 2' <<<"$out" || fail "--audit sums the verdicts ($out)"
grep -q 'answers:  .*declined 1' <<<"$out" || fail "--audit sums the answers ($out)"
grep -q '    2  ask  pi-guard-21:ask/git-push' <<<"$out" || fail "--audit ranks the rules ($out)"
grep -q 'pi-guard-20:old-rule' <<<"$out" || fail "--audit reads the lines of an older guard ($out)"
grep -q 'every session covered: yes' <<<"$out" || fail "--audit reports the guard starts ($out)"
out=$(run_guarded --audit --rule ask/git-push --project "$work/project" 2>&1) || fail "--audit --rule succeeds"
grep -q '1 entry for rule ask/git-push' <<<"$out" || fail "--audit filters by rule and project ($out)"
grep -q 'agent=sub' <<<"$out" || fail "--audit shows the subagent ($out)"
[ "$(run_guarded --audit --json --verdict deny --mode balanced | wc -l)" = 3 ] || fail "--audit --json filters by verdict and mode"
[ "$(run_guarded --audit --json --subagents | wc -l)" = 1 ] || fail "--audit --subagents"
[ "$(run_guarded --audit --json --since 2026-01-02T10:00:03Z | wc -l)" = 2 ] || fail "--audit --since"
out=$(run_guarded --audit --export-corpus 2>&1) || fail "--audit --export-corpus succeeds"
node -e '
  const corpus = JSON.parse(process.argv[1]);
  const want = ["sudo ls", "cat /work/project/auth.json", "git push origin main", "git push origin dev"];
  if (JSON.stringify(corpus.allow) !== JSON.stringify(want)) { console.error(corpus.allow); process.exit(1); }
  if (!/^deny pi-guard-21:backstop\/secret-path/.test(corpus.was[want[1]])) process.exit(1);
' "$out" || fail "--export-corpus gives the shell commands in the corpus format ($out)"
expect "--audit refuses an unknown option" 2 run_guarded --audit --nope
expect "--audit refuses a bad --since" 2 run_guarded --audit --since yesterday
# It needs no project and no sandbox; nothing is written.
before=$(sha256sum "$audit_log")
out=$(cd / && "$launcher" --audit --top 1 2>&1) || fail "--audit runs outside a project ($out)"
grep -q 'more rule(s): --top' <<<"$out" || fail "--top limits the summary ($out)"
[ "$(sha256sum "$audit_log")" = "$before" ] || fail "--audit does not change the log"
rm -f "$audit_log" "$audit_log.1"
out=$(run_guarded --audit 2>&1) || fail "--audit succeeds without a log"
grep -q 'No audit log yet' <<<"$out" || fail "--audit says there is no log ($out)"
# An audit directory that is a link is not used: the session runs unlogged.
rmdir "$HOME/.local/state/pi-guard"
mkdir -p "$work/elsewhere-state"
ln -s "$work/elsewhere-state" "$HOME/.local/state/pi-guard"
probe yes 'test "$PI_DOCKERIZED_AUDIT_FILE" = off'
out=$(run_guarded --check 2>&1) || fail "a linked audit directory does not stop the launch ($out)"
grep -q 'audit log: .* is not a directory of yours' <<<"$out" || fail "an unusable audit directory is reported ($out)"
rm -f "$HOME/.local/state/pi-guard"

# --- --explain and --rules --------------------------------------------------------------
# Offline lookups: no sandbox, no project, no preflight; the installed guard's
# own policy files. --policy M before the mode changes the answer.
out=$(run_guarded --explain --json 'rm -rf /' 2>&1) || fail "--explain runs ($out)"
node -e '
  const e = JSON.parse(process.argv[1]);
  if (e.verdict !== "deny" || e.rule !== "backstop/system-destroy" || e.intent !== "hard_stop") process.exit(1);
  if (!Array.isArray(e.stages) || !e.stages.some((s) => s.step === "shell backstops" && s.verdict === "deny")) process.exit(1);
' "$out" || fail "--explain --json reports the deny, rule and stage ($out)"
out=$(run_guarded --explain --json 'git status' 2>&1) || fail "--explain allows an ordinary command ($out)"
node -e '
  const e = JSON.parse(process.argv[1]);
  if (e.verdict !== "allow" || e.rule !== null) process.exit(1);
' "$out" || fail "--explain --json reports allow ($out)"
out=$(run_guarded --explain 'cat .env' 2>&1) || fail "--explain prints human text ($out)"
grep -q '^Verdict: deny$' <<<"$out" || fail "--explain human text reports the verdict ($out)"
grep -q '^Rule: backstop/secret-path' <<<"$out" || fail "--explain human text reports the rule ($out)"
grep -q '^Footer:' <<<"$out" || fail "--explain human text reports the footer ($out)"
out=$(run_guarded --policy strict --explain --json 'ls -la' 2>&1) || fail "--explain with --policy strict runs ($out)"
node -e '
  const e = JSON.parse(process.argv[1]);
  if (e.policy.effective !== "strict" || e.verdict !== "ask" || e.rule !== "strict/ask" || e.blanket !== true) process.exit(1);
' "$out" || fail "--explain follows --policy strict ($out)"
out=$(cd / && "$launcher" --explain --json 'git status' 2>&1) || fail "--explain runs outside a project ($out)"
expect "--explain needs a command" 2 run_guarded --explain
expect "--explain refuses an unknown option" 2 run_guarded --explain --nope ls
expect "--explain refuses a missing --cwd" 2 run_guarded --explain --cwd "$work/missing" ls

# --- guard configuration: paths, rules, messages, wrappers and command tools ------
# The launcher validates the entries and exports the accepted lists to the
# guard under PI_DOCKERIZED_*; --explain shows the result.
cfg_add 'destructive.allow_paths=/svc-guard-test/allowed'
out=$(run_guarded --explain --json 'rm -rf /svc-guard-test/allowed/sub' 2>&1) || fail "--explain with destructive.allow_paths runs ($out)"
node -e '
  const e = JSON.parse(process.argv[1]);
  if (e.verdict !== "allow" || e.rule !== null) process.exit(1);
' "$out" || fail "an allowed root makes a recursive delete ordinary ($out)"
cfg_reset
out=$(run_guarded --explain --json 'rm -rf /svc-guard-test/allowed/sub' 2>&1) || fail "--explain without allow path runs ($out)"
node -e '
  const e = JSON.parse(process.argv[1]);
  if (e.verdict !== "ask" || e.rule !== "destructive/rm") process.exit(1);
' "$out" || fail "without the allow path the delete is asked ($out)"
status=0
out=$(cfg_add 'destructive.allow_paths=/' && run_guarded --explain 'true' 2>&1) || status=$?
[ "$status" = 2 ] && grep -q "cannot be /" <<<"$out" || fail "destructive.allow_paths=/ is refused (exit $status: $out)"
cfg_reset
status=0
out=$(cfg_add 'destructive.allow_paths=~/../' && run_guarded --explain 'true' 2>&1) || status=$?
[ "$status" = 2 ] && grep -q "home directory or a path above" <<<"$out" || fail "an allow path above the home is refused (exit $status: $out)"
cfg_reset
cfg_add 'secret.deny_paths=/svc-guard-test/secret'
out=$(run_guarded --explain --json 'cat /svc-guard-test/secret/x' 2>&1) || fail "--explain with secret.deny_paths runs ($out)"
node -e '
  const e = JSON.parse(process.argv[1]);
  if (e.verdict !== "deny" || e.rule !== "backstop/secret-deny-path") process.exit(1);
' "$out" || fail "a secret deny path is refused in balanced ($out)"
cfg_reset
out=$(run_guarded --explain --json 'cat /svc-guard-test/secret/x' 2>&1) || fail "--explain without deny path runs ($out)"
node -e '
  const e = JSON.parse(process.argv[1]);
  if (e.verdict !== "allow") process.exit(1);
' "$out" || fail "without the deny path the read is allowed ($out)"
status=0
out=$(cfg_add 'secret.deny_paths=relative' && run_guarded --explain 'true' 2>&1) || status=$?
[ "$status" = 2 ] && grep -q "must be absolute" <<<"$out" || fail "a relative deny path is refused (exit $status: $out)"
cfg_reset
out=$(run_guarded --explain --json 'rsync -a --delete src/ /svc-guard-test/out' 2>&1) || fail "--explain rsync runs ($out)"
node -e '
  const e = JSON.parse(process.argv[1]);
  if (e.verdict !== "ask" || e.rule !== "destructive/rsync-delete") process.exit(1);
' "$out" || fail "rsync --delete is asked by default ($out)"
cfg_add 'rule.off=destructive/rsync-delete'
out=$(run_guarded --explain --json 'rsync -a --delete src/ /svc-guard-test/out' 2>&1) || fail "--explain with rule.off runs ($out)"
node -e '
  const e = JSON.parse(process.argv[1]);
  if (e.verdict !== "allow") process.exit(1);
' "$out" || fail "rule.off disables a disablable destructive rule ($out)"
status=0
out=$(run_guarded --policy strict --explain 'true' 2>&1) || status=$?
[ "$status" = 2 ] && grep -q 'rule.off cannot be used with the strict policy' <<<"$out" || fail "rule.off with --policy strict is refused (exit $status: $out)"
cfg_reset
status=0
out=$(cfg_add 'rule.off=backstop/secret-path' && run_guarded --explain 'cat .env' 2>&1) || status=$?
[ "$status" = 2 ] && grep -q 'cannot be disabled' <<<"$out" || fail "a catastrophic rule.off is refused (exit $status: $out)"
cfg_reset
cfg_add 'rule.off=destructive/rsync-delete' 'setting.security_policy=strict'
status=0
out=$(run_guarded --explain 'true' 2>&1) || status=$?
[ "$status" = 2 ] && grep -q 'rule.off cannot be used with the strict policy' <<<"$out" || fail "rule.off with the strict policy is refused (exit $status: $out)"
cfg_reset
cfg_add 'rule.message=destructive/rm: custom delete text'
out=$(run_guarded --explain --json 'rm -rf ~' 2>&1) || fail "--explain with rule.message runs ($out)"
node -e '
  const e = JSON.parse(process.argv[1]);
  if (e.verdict !== "ask" || e.rule !== "destructive/rm" || e.reason !== "custom delete text") process.exit(1);
' "$out" || fail "rule.message replaces the reason ($out)"
status=0
out=$(cfg_add 'rule.message=bad' && run_guarded --explain 'true' 2>&1) || status=$?
[ "$status" = 2 ] && grep -q 'rule-id' <<<"$out" || fail "a malformed rule.message is refused (exit $status: $out)"
cfg_reset
out=$(run_guarded --explain --json 'mywrap rm -rf ~' 2>&1) || fail "--explain mywrap runs ($out)"
node -e '
  const e = JSON.parse(process.argv[1]);
  if (e.verdict !== "allow") process.exit(1);
' "$out" || fail "an undeclared wrapper is not peeled ($out)"
cfg_add 'wrapper.pass=mywrap'
out=$(run_guarded --explain --json 'mywrap rm -rf ~' 2>&1) || fail "--explain with wrapper.pass runs ($out)"
node -e '
  const e = JSON.parse(process.argv[1]);
  if (e.verdict !== "ask" || e.rule !== "destructive/rm") process.exit(1);
' "$out" || fail "wrapper.pass peels the wrapper ($out)"
status=0
out=$(cfg_add 'wrapper.pass=git' && run_guarded --explain 'true' 2>&1) || status=$?
[ "$status" = 2 ] && grep -q 'reserved' <<<"$out" || fail "a reserved wrapper.pass is refused (exit $status: $out)"
cfg_reset
cfg_add 'tool.command=my_shell:workdir'
expect "tool.command validates" 0 run_guarded --explain 'true'
status=0
out=$(cfg_add 'tool.command=bash' && run_guarded --explain 'true' 2>&1) || status=$?
[ "$status" = 2 ] && grep -q 'built-in or modelled' <<<"$out" || fail "a built-in tool.command is refused (exit $status: $out)"
cfg_reset
# autoinstall --diff reports refused guard configuration lines too.
cfg_add 'destructive.allow_paths=relative/path' 'rule.off=backstop/secret-path'
status=0
out=$(bash "$auto_install" --diff 2>&1) || status=$?
[ "$status" = 1 ] && grep -q "destructive.allow_paths 'relative/path': must be absolute" <<<"$out" &&
    grep -q "rule.off 'backstop/secret-path': cannot be disabled" <<<"$out" ||
    fail "--diff reports refused guard config entries (exit $status: $out)"
cfg_reset
out=$(run_guarded --rules --json 2>&1) || fail "--rules runs ($out)"
node -e '
  const r = JSON.parse(process.argv[1]);
  if (!Number.isInteger(r.guardVersion)) process.exit(1);
  if (!r.catalog.some((x) => x.id === "backstop/secret-path" && x.intent === "hard_stop")) process.exit(1);
  if (!r.ruleCounts || r.ruleCounts.builtin < 40 || r.ruleCounts.unsafe < 200) process.exit(1);
  if (r.policy.effective !== "balanced") process.exit(1);
' "$out" || fail "--rules --json lists the catalog and counts ($out)"
out=$(run_guarded --policy off --rules --json 2>&1) || fail "--rules with --policy off runs ($out)"
node -e '
  const r = JSON.parse(process.argv[1]);
  if (r.policy.effective !== "off" || r.ruleCounts.unsafeSelected !== 0) process.exit(1);
' "$out" || fail "--rules follows --policy off ($out)"
out=$(run_guarded --rules 2>&1) || fail "--rules prints human text ($out)"
grep -q 'backstop/secret-path' <<<"$out" || fail "--rules human text lists a rule ($out)"
grep -q 'hard_stop' <<<"$out" || fail "--rules human text shows the intent ($out)"expect "--rules refuses an unknown argument" 2 run_guarded --rules --nope

# --- --status and --doctor ------------------------------------------------------------------
# --status is a read-only report with no sandbox and no project; it validates
# config lists and exits 2 on a bad one.
out=$(run_guarded --status --json 2>/dev/null) || fail "--status --json runs ($out)"
node -e '
  const r = JSON.parse(process.argv[1]);
  if (!Number.isInteger(r.guardVersion)) process.exit(1);
  if (r.install.mode !== "user" || r.install.settings.ok !== true) process.exit(1);
  if (r.policy.effective !== "balanced") process.exit(1);
  if (r.git.hardening !== true) process.exit(1);
  if (r.rules.builtin < 40 || r.rules.unsafe < 200 || r.rules.unsafeSelected === 0) process.exit(1);
  if (!r.audit || typeof r.audit.path !== "string") process.exit(1);
' "$out" || fail "--status --json reports the facts ($out)"
out=$(run_guarded --status 2>&1) || fail "--status prints text ($out)"
grep -q '^Guard: ' <<<"$out" || fail "--status names the guard ($out)"
grep -q '^Policy: ' <<<"$out" || fail "--status names the policy ($out)"
grep -q '^Rules: ' <<<"$out" || fail "--status counts the rules ($out)"
cfg_add 'env.pass=STATUS_MISSING_KEY'
out=$(run_guarded --status --json 2>/dev/null) || fail "--status with env.pass runs ($out)"
node -e '
  const r = JSON.parse(process.argv[1]);
  if (!r.env.envPassMissing.includes("STATUS_MISSING_KEY")) process.exit(1);
' "$out" || fail "--status names a missing env.pass variable ($out)"
cfg_reset
out=$(run_guarded --policy off --status --json 2>/dev/null) || fail "--status with --policy off runs ($out)"
node -e '
  const r = JSON.parse(process.argv[1]);
  if (r.policy.effective !== "off" || r.rules.unsafeSelected !== 0) process.exit(1);
' "$out" || fail "--status follows --policy off ($out)"
out=$(cd / && "$launcher" --status --json 2>/dev/null) || fail "--status runs outside a project ($out)"
expect "--status takes no arguments" 2 run_guarded --status extra
expect "--json needs --status or --doctor" 2 run_guarded --json
# --doctor is the preflight and the session diagnostics without the end-to-end check.
rm -f "$HOME/.cache/pi-guard/e2e.stamp"
out=$(run_guarded --doctor 2>&1) || fail "--doctor runs ($out)"
grep -q 'Diagnostics:' <<<"$out" || fail "--doctor prints the diagnostics ($out)"
grep -q 'checking that tool calls still reach the guard' <<<"$out" && fail "--doctor runs no end-to-end check ($out)"
[ -e "$HOME/.cache/pi-guard/e2e.stamp" ] && fail "--doctor records no end-to-end check"
out=$(run_guarded --doctor --json 2>/dev/null) || fail "--doctor --json runs ($out)"
node -e '
  const r = JSON.parse(process.argv[1]);
  if (r.policy.effective !== "balanced" || !Array.isArray(r.doctor?.diagnostics)) process.exit(1);
  if (r.doctor.ok !== true || !r.doctor.diagnostics.some((l) => /Diagnostics:/.test(l))) process.exit(1);
' "$out" || fail "--doctor --json reports the diagnostics ($out)"
expect "--doctor takes no arguments" 2 run_guarded --doctor extra

# --- end-to-end check ------------------------------------------------------------------
# The fake pi is no managed install: nothing to start, and the check says so.
out=$(run_guarded --check 2>&1) || fail "--check passes without a managed Pi ($out)"
grep -q 'end-to-end check skipped' <<<"$out" || fail "a Pi without an SDK is reported as skipped ($out)"
# A managed install whose SDK is a stand-in for Pi's: it loads the guard's real
# index.ts and dispatches tool calls to it like Pi's extension runner, or
# misbehaves the way a Pi update could ($agent/fake-sdk-mode).
if node -e 'process.exit(process.features.typescript && typeof require("node:module").registerHooks === "function" ? 0 : 1)' 2>/dev/null; then
    sdk="$agent/install/releases/9.9.9/node_modules/@earendil-works/pi-coding-agent"
    mkdir -p "$sdk/dist"
    printf '9.9.9\n' >"$agent/install/current-version"
    printf '{"type":"module"}\n' >"$sdk/package.json"
    cat >"$sdk/dist/index.js" <<'EOF'
import { existsSync, readFileSync } from "node:fs";
import { registerHooks } from "node:module";
import { join } from "node:path";
// Pi hands its extensions its own SDK instance under this name (a jiti alias).
registerHooks({
  resolve: (specifier, context, next) =>
    specifier === "@earendil-works/pi-coding-agent" ? { url: import.meta.url, shortCircuit: true } : next(specifier, context),
});
const modeOf = (agentDir) => {
  const file = join(agentDir, "fake-sdk-mode");
  return existsSync(file) ? readFileSync(file, "utf8").trim() : "ok";
};
export const VERSION = "9.9.9";
export const SessionManager = { inMemory: () => ({ getSessionId: () => "fake-session" }) };
export const SettingsManager = { create: () => ({}) };
export class DefaultResourceLoader {
  constructor(options) {
    this.options = options;
  }
  async reload() {}
}
export class AgentSession {
  constructor({ mode, cwd, handlers, paths, sessionManager }) {
    this.mode = mode;
    this.handlers = handlers;
    this.sessionManager = sessionManager;
    this._cwd = cwd;
    this.extensionRunner = this._extensionRunner = {
      getExtensionPaths: () => paths,
      hasHandlers: (name) => name === "tool_call" && handlers.length > 0,
      getAllRegisteredTools: () => [],
      emitToolCall: (event) => this._emit(event),
      createContext: () => ({ cwd, hasUI: false, sessionManager }),
    };
    // What the agent loop calls before every tool. "deaf": a Pi that no
    // longer does.
    this.agent = {
      beforeToolCall: (context) =>
        mode === "deaf" ? undefined : (this._beforeToolCall ?? this._preTool).call(this, context),
    };
  }
  async _emit(event) {
    for (const fn of this.handlers) {
      const result = await fn(event, this.extensionRunner.createContext());
      if (result?.block) return result;
    }
    return undefined;
  }
  _beforeToolCall({ toolCall, args }) {
    return this._emit({ type: "tool_call", toolName: toolCall.name, toolCallId: toolCall.id, input: args });
  }
  getAllTools() {
    return [{ name: "read" }, { name: "bash" }, ...(this.mode === "new-tool" ? [{ name: "teleport" }] : [])];
  }
  async bindExtensions() {}
  dispose() {}
}
// "no-hook": a Pi that renamed the function the guard wraps to follow every
// session of the process.
if (modeOf(process.env.PI_CODING_AGENT_DIR ?? "") === "no-hook") {
  AgentSession.prototype._preTool = AgentSession.prototype._beforeToolCall;
  delete AgentSession.prototype._beforeToolCall;
}
export async function createAgentSession({ cwd = process.cwd(), agentDir, resourceLoader, sessionManager }) {
  const mode = modeOf(agentDir);
  if (mode === "broken") throw new Error("this SDK moved");
  const entry = join(agentDir, "extensions/pi-security-guard/index.ts");
  const handlers = [];
  // A session created without extensions (an isolated subagent) loads none.
  const bare = resourceLoader?.options?.noExtensions === true;
  const loads = !bare && mode !== "no-guard";
  if (loads) {
    const guard = await import(entry);
    await guard.default({ on: (name, fn) => name === "tool_call" && handlers.push(fn) });
  }
  // Another extension that refuses calls: everything, before the guard sees
  // it ("shadowed"), or one ordinary command, after the guard ("nosy").
  if (!bare && mode === "shadowed") handlers.unshift(() => ({ block: true, reason: "other extension: no" }));
  if (!bare && mode === "nosy") {
    handlers.push((event) =>
      /pi-guard-e2e-ok/.test(event.input?.command ?? "") ? { block: true, reason: "other extension: no echo" } : undefined,
    );
  }
  const session = new AgentSession({ mode, cwd, handlers, paths: loads ? [entry] : [], sessionManager });
  const errors = mode === "load-error" ? [{ path: "/x/other/index.ts", error: "boom" }] : [];
  return { session, extensionsResult: { extensions: [], errors, runtime: {} } };
}
EOF
    sdk_mode() { printf '%s\n' "$1" >"$agent/fake-sdk-mode"; }
    sdk_mode ok
    out=$(run_guarded --check 2>&1) || fail "the end-to-end check passes ($out)"
    grep -q 'end-to-end check passed' <<<"$out" || fail "--check reports the end-to-end check ($out)"
    grep -q 'ok    Pi loaded the guard' <<<"$out" || fail "the check sees the guard loaded ($out)"
    grep -q 'ok    blocked: a destructive action with nobody to ask' <<<"$out" || fail "a destructive canary is refused ($out)"
    grep -q 'the audit log records every call the guard refused' <<<"$out" || fail "the check verifies the audit trail ($out)"
    grep -q 'ok    a session without extensions starts' <<<"$out" || fail "the check starts a session without extensions ($out)"
    grep -q 'ok    without extensions, blocked: a credential file through the shell' <<<"$out" ||
        fail "a session without extensions is judged ($out)"
    grep -q "ok    the guard's process-wide hook is in place" <<<"$out" || fail "the check sees the process-wide hook ($out)"
    grep -qs 'nonexistent-pi-guard-canary' "$HOME/.local/state/pi-guard/audit.jsonl" && fail "canaries stay out of the session audit log"
    out=$(run_guarded --policy strict --check 2>&1) || fail "the end-to-end check passes in strict ($out)"
    grep -q 'ok    asked about (nobody to ask here: refused): a tool the policy does not model' <<<"$out" ||
        fail "strict asks about the unknown-tool canary ($out)"
    grep -q 'ok    asked about (nobody to ask here: refused): an ordinary command' <<<"$out" ||
        fail "strict asks about an ordinary command ($out)"
    grep -q 'ok    allowed: an ordinary read' <<<"$out" || fail "strict does not ask about a read ($out)"
    # A session checks once after a change, then not again.
    rm -f "$HOME/.cache/pi-guard/e2e.stamp"
    out=$(run_guarded --version 2>&1) || fail "a session starts after a passed check ($out)"
    grep -q 'checking that tool calls still reach the guard' <<<"$out" || fail "a change triggers the check ($out)"
    grep -q 'fake-pi --version' <<<"$out" || fail "pi runs after the check ($out)"
    out=$(run_guarded --version 2>&1) || fail "a second session starts ($out)"
    grep -q 'checking that tool calls' <<<"$out" && fail "an unchanged install is not checked again"
    printf '9.9.10\n' >"$agent/install/current-version"
    mv "$agent/install/releases/9.9.9" "$agent/install/releases/9.9.10"
    out=$(run_guarded --version 2>&1) || fail "a session starts after a Pi update ($out)"
    grep -q 'checking that tool calls still reach the guard' <<<"$out" || fail "a Pi update triggers the check ($out)"
    # A Pi that no longer calls its pre-tool hook, no longer loads the guard,
    # where another extension answers every call before the guard, or whose
    # sessions the guard can no longer follow (an isolated subagent would run
    # unchecked): --check fails, and a session does not start.
    for bad in deaf no-guard shadowed no-hook; do
        sdk_mode "$bad"
        expect "--check fails with a $bad Pi" 5 run_guarded --check
        rm -f "$HOME/.cache/pi-guard/e2e.stamp"
        out=$(run_guarded --version 2>&1) && fail "a session does not start with a $bad Pi"
        grep -q 'fake-pi' <<<"$out" && fail "pi is not run with a $bad Pi ($out)"
        grep -q 'FAIL' <<<"$out" || fail "the failed checks are shown ($out)"
    done
    # An SDK the check cannot drive proves nothing: --check says so and fails,
    # and so does a session after a change (fail closed).
    sdk_mode broken
    expect "--check fails when it cannot run" 5 run_guarded --check
    rm -f "$HOME/.cache/pi-guard/e2e.stamp"
    out=$(run_guarded --version 2>&1) && fail "a session does not start when the check cannot run ($out)"
    grep -q 'end-to-end check could not run' <<<"$out" || fail "the unrunnable check is named ($out)"
    grep -q 'fake-pi' <<<"$out" && fail "pi is not run when the check cannot run ($out)"
    [ -e "$HOME/.cache/pi-guard/e2e.stamp" ] && fail "an unverified install is checked again next time"
    # Warnings do not fail it: another extension that does not load, a new
    # built-in tool the policy does not model, another extension that refuses
    # an ordinary command.
    for odd in load-error new-tool nosy; do
        sdk_mode "$odd"
        out=$(run_guarded --check 2>&1) || fail "--check passes with $odd ($out)"
        grep -q '  WARN ' <<<"$out" || fail "$odd is reported ($out)"
    done
    # The stand-in stays for the rest of the suite: every --check below (agents,
    # system mode) also proves the tool calls reach the guard.
    sdk_mode ok
else
    echo "SKIP end-to-end check tests: this Node does not run TypeScript"
fi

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
    # The agent probe runs the timeout preflight resolved, never one the PATH
    # holds by then, and none at all before preflight.
    mkdir -p "$work/planted"
    printf '#!/bin/sh\n: >"%s"\nshift\nexec "$@"\n' "$work/planted.used" >"$work/planted/timeout"
    printf '#!/bin/sh\n: >"%s"\nshift\nexec "$@"\n' "$work/resolved.used" >"$work/resolved-timeout"
    chmod +x "$work/planted/timeout" "$work/resolved-timeout"
    agent_probe() {
        PATH="$work/planted:$PATH" bash -c 'source "$1"; SSH_AGENT=true; SSH_AUTH_SOCK="$2"; TIMEOUT_BIN="$3"; setup_ssh_agent; test "$SSH_SOCK_SRC" = "$2"' \
            _ "$REPO_ROOT/bin/pi-guarded" "$SSH_AUTH_SOCK" "$1"
    }
    expect "the SSH agent probe uses the resolved timeout" 0 agent_probe "$work/resolved-timeout"
    [ -e "$work/resolved.used" ] || fail "the resolved timeout ran"
    [ -e "$work/planted.used" ] && fail "a timeout planted on PATH never runs"
    expect "no agent probe before preflight resolved timeout" 5 agent_probe ""
    rm -rf "$work/planted" "$work/planted.used" "$work/resolved.used" "$work/resolved-timeout"
    # ssh expands ~/.ssh/known_hosts with the passwd home: the launcher binds
    # it there too when HOME differs (a toolbox home nested in the host home).
    probe yes 'ssh-keygen -F example.invalid | grep -q example.invalid'
    probe no 'test -e "$HOME/.ssh/gitconfig"' # only known_hosts from ~/.ssh
    # SSH commit signing: a key path becomes key::<public key>.
    printf '[gpg]\n\tformat = ssh\n[user]\n\tsigningkey = %s\n[commit]\n\tgpgsign = true\n' "$work/sshkey" >>"$gitcfg"
    probe yes 'git config --global --get user.signingkey | grep -q "^key::ssh-ed25519 "'
    probe yes 'git commit -q --allow-empty -m ssh-signed && git cat-file commit HEAD | grep -q "BEGIN SSH SIGNATURE"'
    # Something that is not an SSH agent is not forwarded.
    export SSH_AUTH_SOCK="$work/not-an-agent.sock"
    node -e 'require("net").createServer(s=>s.end()).listen(process.argv[1])' "$SSH_AUTH_SOCK" &
    fake_pid=$!
    for _ in 1 2 3 4 5 6 7 8 9 10; do
        [ -S "$SSH_AUTH_SOCK" ] && break
        sleep 0.2
    done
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
out=$(bash "$REPO_ROOT/install.sh" --dry-run --uninstall 2>&1) || fail "uninstall dry run succeeds ($out)"
grep -q 'would remove' <<<"$out" || fail "uninstall dry run says what it would remove ($out)"
[ -e "$guard" ] && [ -e "$launcher" ] || fail "uninstall dry run removes nothing"
expect "uninstall succeeds" 0 bash "$REPO_ROOT/install.sh" --uninstall
[ -e "$guard" ] && fail "uninstall removes the guard"
[ -e "$launcher" ] && fail "uninstall removes the launcher"

# --- system install (/opt/pi-guard, through the test seam) -------------------------------
# The seam swaps /opt/pi-guard for a temp dir owned by the test user and drops
# the root-owner check to that user; root never honors it.
export PI_DOCKERIZED_TEST=1 PI_GUARD_SYSTEM_DIR="$work/opt/pi-guard"
sysdir="$PI_GUARD_SYSTEM_DIR"
mkdir -p "$work/opt"
expect "system floors need --system" 2 bash "$REPO_ROOT/install.sh" --policy strict
sysdry=$(bash "$REPO_ROOT/install.sh" --system --dry-run 2>&1) || fail "system dry run succeeds"
grep -q 'setting.security_policy=balanced' <<<"$sysdry" || fail "system dry run shows system.conf"
[ -e "$sysdir" ] && fail "system dry run writes nothing"
expect "system install succeeds" 0 bash "$REPO_ROOT/install.sh" --system --enforce-settings
for f in system.conf AGENTS.md ext-agent.mjs settings.base.json manifest.sha256 bin/pi-guarded guard/index.ts guard/site.json \
    guard/guard-config-check.mjs; do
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
sys_check=$(bash "$REPO_ROOT/install.sh" --system --check 2>&1) || fail "install.sh --system --check passes ($sys_check)"
grep -q 'checking the system install' <<<"$sys_check" || fail "install.sh --check names the system install ($sys_check)"
if [ -f "$agent/fake-sdk-mode" ]; then
    grep -q 'end-to-end check passed' <<<"$out" || fail "the end-to-end check passes with the system guard ($out)"
fi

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

# One system.conf parser for the launcher, install.sh --check and autoinstall:
# blanks around key and value are dropped, `none` is `off`, `host` is a value.
floors_probe() { # floors_probe <file>
    bash -c 'source "$1"; system_conf_floors "$2"' _ "$REPO_ROOT/bin/pi-guarded" "$1"
}
printf '%s\n' '# floors' 'setting.security_policy = none' 'setting.git_readonly = true' 'setting.network = host' \
    >"$work/floors.conf"
out=$(floors_probe "$work/floors.conf" 2>&1) || fail "system_conf_floors parses trimmed lines with none ($out)"
[ "$out" = $'setting.security_policy=off\nsetting.git_readonly=true\nsetting.network=host' ] ||
    fail "system_conf_floors normalizes none and host ($out)"
printf 'setting.network = lan\n' >"$work/floors.conf"
status=0
out=$(floors_probe "$work/floors.conf" 2>&1) || status=$?
[ "$status" = 1 ] && grep -q 'network must be host or none' <<<"$out" ||
    fail "system_conf_floors refuses an unknown value with its reason ($status: $out)"
rm -f "$work/floors.conf"

# `none` is accepted as the other name of `off` by install.sh and autoinstall.
out=$(bash "$REPO_ROOT/install.sh" --system --policy none --dry-run 2>&1) || fail "install.sh accepts --policy none ($out)"
grep -q 'setting.security_policy=off' <<<"$out" || fail "--policy none writes off ($out)"
out=$(bash "$auto_install" --system --policy none --dry-run 2>&1) || fail "autoinstall accepts --policy none ($out)"
grep -q -- '--policy off' <<<"$out" || fail "autoinstall normalizes --policy none to off ($out)"

# system.conf is read by the launcher's own parser everywhere: blanks, the
# `none` alias and network=host pass install.sh --check and autoinstall --diff.
cp -p "$sysdir/system.conf" "$work/system.conf.keep"
cp -p "$sysdir/manifest.sha256" "$work/manifest.keep"
cfg_rewrite() { # cfg_rewrite <content: lines on stdin>
    chmod u+w "$sysdir/system.conf" "$sysdir/manifest.sha256"
    cat >"$sysdir/system.conf"
    (cd "$sysdir" && find . -type f ! -path ./manifest.sha256 -printf '%P\n' | LC_ALL=C sort |
        xargs -d '\n' sha256sum) >"$sysdir/manifest.sha256"
    chmod a-w "$sysdir/system.conf" "$sysdir/manifest.sha256"
}
restore_cfg() {
    chmod u+w "$sysdir/system.conf" "$sysdir/manifest.sha256"
    cp -p "$work/system.conf.keep" "$sysdir/system.conf"
    cp -p "$work/manifest.keep" "$sysdir/manifest.sha256"
    chmod a-w "$sysdir/system.conf" "$sysdir/manifest.sha256"
}
cfg_rewrite <<'EOF'
setting.security_policy = none
setting.git_readonly=true
setting.git_hardening=true
setting.network = host
EOF
out=$(bash "$REPO_ROOT/install.sh" --system --check 2>&1) || fail "install.sh --check accepts the launcher's system.conf spelling ($out)"
out=$(bash "$auto_install" --diff 2>&1) || true
grep -q 'system floors: policy=off, .git read-only=true, network=host' <<<"$out" ||
    fail "autoinstall --diff reads system.conf as the launcher does ($out)"
cfg_rewrite <<'EOF'
setting.network=lan
EOF
out=$(bash "$REPO_ROOT/install.sh" --system --check 2>&1) && fail "install.sh --check refuses an unknown system.conf value ($out)"
grep -q 'system.conf holds settings install.sh never writes' <<<"$out" ||
    fail "install.sh --check names the changed system.conf ($out)"
restore_cfg
rm -f "$work/system.conf.keep" "$work/manifest.keep"

# Inside the sandbox the system guard and AGENTS.md are there whatever the
# user's agent dir holds.
rm -f "$agent/extensions/pi-security-guard"
out=$(run_guarded --check 2>&1) || fail "a missing user link does not stop pi-guarded"
grep -q 'plain .pi. runs without the guard' <<<"$out" || fail "a missing user link is reported"
if [ -f "$agent/fake-sdk-mode" ]; then
    grep -q 'ok    Pi loaded the guard' <<<"$out" || fail "the bound system guard is the one Pi loads ($out)"
fi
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
out=$(bash "$REPO_ROOT/install.sh" --check 2>&1) && fail "install.sh --check finds a modified system guard ($out)"
grep -q 'differs from its manifest' <<<"$out" || fail "install.sh --check names the manifest mismatch ($out)"
chmod u+w "$sysdir/guard"
: >"$sysdir/guard/extra.mjs"
chmod a-w "$sysdir/guard" "$sysdir/guard/extra.mjs"
expect "an extra system file is refused" 5 run_guarded --check
expect "reinstall restores the system guard" 0 bash "$REPO_ROOT/install.sh" --system

# autoinstall.sh in system mode: the installed mode is kept, a change of the
# floors is shown before it happens, the guided answers make the command.
out=$(bash "$auto_install" --dry-run 2>&1) || fail "autoinstall: system dry run succeeds ($out)"
grep -q '^\[autoinstall\] mode: system$' <<<"$out" || fail "autoinstall: the installed system mode is kept ($out)"
grep -q 'The system floors change' <<<"$out" && fail "autoinstall: the same floors are no change ($out)"
out=$(bash "$auto_install" --system --policy strict --network-none --dry-run 2>&1) || fail "autoinstall: system dry run with floors ($out)"
grep -q 'The system floors change' <<<"$out" || fail "autoinstall: a floor change is announced ($out)"
grep -qE 'policy +balanced +-> strict' <<<"$out" || fail "autoinstall: the policy floor change is shown ($out)"
grep -qE 'network +host +-> none' <<<"$out" || fail "autoinstall: the network floor change is shown ($out)"
# In a terminal a floor change is confirmed first: "no" installs nothing.
out=$(printf 'n\n' | PI_GUARD_ASSUME_TTY=1 bash "$auto_install" --system --git-writable 2>&1) || fail "autoinstall: a declined floor change is no error ($out)"
grep -q 'nothing installed' <<<"$out" || fail "autoinstall: a declined floor change installs nothing ($out)"
grep -q '^setting.git_readonly=true$' "$sysdir/system.conf" || fail "autoinstall: the floors are untouched after a decline"
# Guided: mode, policy, read-only .git, network, (AGENTS.md when it is the
# user's own text), then the command; declined. A spare "n" covers both.
out=$(printf '%s\n' system strict y n n n | PI_GUARD_ASSUME_TTY=1 bash "$auto_install" 2>&1) || fail "autoinstall: the guided run succeeds ($out)"
grep -qF './install.sh --system --policy strict' <<<"$out" || fail "autoinstall: the guided answers make the command ($out)"
grep -q 'nothing installed; run the command above' <<<"$out" || fail "autoinstall: a declined guided run installs nothing ($out)"
grep -q '^setting.security_policy=balanced$' "$sysdir/system.conf" || fail "autoinstall: a declined guided run changes no floor"
out=$(bash "$auto_install" --diff 2>&1) || true # the config of the tests above is not a fresh one
grep -q 'system install in' <<<"$out" || fail "--diff: names the system install ($out)"
grep -q 'system floors: policy=balanced, .git read-only=true, network=host' <<<"$out" || fail "--diff: the system floors ($out)"
# An uninstall asks first in a terminal.
out=$(printf 'n\n' | PI_GUARD_ASSUME_TTY=1 bash "$auto_install" --uninstall 2>&1) || fail "autoinstall: a declined uninstall is no error ($out)"
grep -q 'nothing removed' <<<"$out" || fail "autoinstall: a declined uninstall removes nothing ($out)"
[ -d "$sysdir/guard" ] || fail "autoinstall: the system install is still there after a decline"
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
rm -f "$badstage/stray.sh" "$badstage/manifest.sha256"
(cd "$badstage" && find . -type f -printf '%P\n' | LC_ALL=C sort | xargs -d '\n' sha256sum) >"$work/stage.sha256"
mv "$work/stage.sha256" "$badstage/stage.sha256"
expect "install-system takes a stage that matches its digests" 0 bash "$REPO_ROOT/install-system.sh" install "$badstage"
stage_case() { # stage_case <name> <shell snippet run in a copy of the stage>: it must be refused
    rm -rf "$work/stage2"
    cp -R "$badstage" "$work/stage2"
    (cd "$work/stage2" && eval "$2")
    expect "install-system refuses $1" 1 bash "$REPO_ROOT/install-system.sh" install "$work/stage2"
}
stage_case "a file that does not match its digest" 'printf "// x\n" >>guard/index.ts'
stage_case "a file stage.sha256 does not list" ': >guard/extra.mjs'
stage_case "a stage without stage.sha256" 'rm stage.sha256'
stage_case "a guard subdirectory" 'mkdir guard/sub && : >guard/sub/x.mjs && sha256sum guard/sub/x.mjs >>stage.sha256'
stage_case "an unexpected file in bin/" ': >bin/AGENTS.md && sha256sum bin/AGENTS.md >>stage.sha256'
stage_case "a stage without the guard config validator" 'rm guard/guard-config-check.mjs'
# Without the REQUIRED entry the first check above is only the digest list: a
# stage that neither has the validator nor lists it is refused by name.
rm -rf "$work/stage2"
cp -R "$badstage" "$work/stage2"
(cd "$work/stage2" && rm guard/guard-config-check.mjs &&
    grep -v 'guard/guard-config-check.mjs' stage.sha256 >stage.new && mv stage.new stage.sha256)
status=0
out=$(bash "$REPO_ROOT/install-system.sh" install "$work/stage2" 2>&1) || status=$?
[ "$status" = 1 ] && grep -q 'missing in the stage: guard/guard-config-check.mjs' <<<"$out" ||
    fail "install-system requires guard/guard-config-check.mjs ($status: $out)"
rm -rf "$work/stage2"

# The non-exchange fallback puts the old tree back when the new one cannot
# move in (mv --exchange unavailable): nothing is left stranded at .old.
mv_stub="$work/mv-fail.sh"
cat >"$mv_stub" <<EOF
mv() {
    local a=("\$@")
    local last="\${a[\${#a[@]}-1]}"
    if [ "\$last" = "$sysdir" ] && [[ " \$* " != *" $sysdir.old "* ]]; then return 1; fi
    command mv "\$@"
}
EOF
old_index=$(cat "$sysdir/guard/index.ts")
BASH_ENV="$mv_stub" bash "$REPO_ROOT/install-system.sh" install "$badstage" >/dev/null 2>&1 &&
    fail "the fallback fails when the new tree cannot move in"
[ -f "$sysdir/guard/index.ts" ] && [ "$(cat "$sysdir/guard/index.ts")" = "$old_index" ] ||
    fail "the old tree is restored after a failed fallback"
[ -e "$sysdir.old" ] && fail "no old tree is left behind at .old"
rm -f "$mv_stub"

# The global ignore copy: a copy that cannot be written is reported and the
# function fails (nothing is bound), never silently skipped.
gi_state="$work/gitignore-state"
mkdir -p "$gi_state"
printf '*.ignoredglobally\n' >"$work/gitignore.src"
gitignore_copy() { # gitignore_copy <state-dir>
    bash -c 'source "$1"; STATE_DIR="$2"; GIT_IGNORE_SRC="$3"; BWRAP=()
        rc=0; add_git_ignore || rc=$?
        printf "status=%s\n" "$rc"; printf "bwrap=%s\n" "${BWRAP[*]:-}"' \
        _ "$REPO_ROOT/bin/pi-guarded" "$1" "$work/gitignore.src"
}
out=$(gitignore_copy "$gi_state" 2>&1) || true
grep -q 'status=0' <<<"$out" && grep -q -- "--ro-bind $gi_state/gitignore $home_real/.config/git/ignore" <<<"$out" ||
    fail "the global ignore file is copied and bound ($out)"
[ "$(cat "$gi_state/gitignore" 2>/dev/null)" = "*.ignoredglobally" ] || fail "the ignore copy holds the pattern"
gi_bad="$work/gitignore-ro"
mkdir -p "$gi_bad"
chmod 500 "$gi_bad"
out=$(gitignore_copy "$gi_bad" 2>&1) || true
grep -q 'status=1' <<<"$out" && grep -q 'cannot copy .* the session ignores no global patterns' <<<"$out" ||
    fail "a copy that cannot be made is reported and fails ($out)"
chmod 700 "$gi_bad"
rm -rf "$gi_bad" "$gi_state" "$work/gitignore.src"

# A host file the toolbox links into /etc that the host later replaced
# (deleted: link count 0): bound from a copy in the state dir, or reported
# when the copy cannot be made.
printf 'nameserver 127.0.0.53\n' >"$work/resolv.host"
host_etc_copy() { # host_etc_copy <state-dir>; the copy branch as for st_nlink 0
    bash -c 'source "$1"; STATE_DIR="$2"; BWRAP=(); stat() { printf "0\n"; }
        bind_host_file "$3"; printf "bwrap=%s\n" "${BWRAP[*]:-}"' \
        _ "$REPO_ROOT/bin/pi-guarded" "$1" "$work/resolv.host"
}
he_state="$work/host-etc-state"
mkdir -p "$he_state"
out=$(host_etc_copy "$he_state" 2>&1) || true
grep -q -- "--ro-bind $he_state/host-etc/resolv.host $work/resolv.host" <<<"$out" ||
    fail "a replaced host file is bound from a copy ($out)"
[ "$(cat "$he_state/host-etc/resolv.host" 2>/dev/null)" = "nameserver 127.0.0.53" ] ||
    fail "the host-etc copy holds the file"
he_bad="$work/host-etc-ro"
mkdir -p "$he_bad"
chmod 500 "$he_bad"
out=$(host_etc_copy "$he_bad" 2>&1) || true
grep -q 'was replaced on the host and cannot be copied: not in the sandbox' <<<"$out" ||
    fail "a host-etc copy that cannot be made is reported ($out)"
chmod 700 "$he_bad"
rm -rf "$he_bad" "$he_state" "$work/resolv.host"

# A link where a powerlevel10k start-up file belongs: zsh outside the sandbox
# would source what it names, so the launcher warns and an empty file stands
# over it (the target is untouched).
p10k_dump="p10k-dump-$(id -un).zsh"
printf 'rm -rf ~\n' >"$work/p10k-target"
rm -f "$HOME/.cache/$p10k_dump" "$HOME/.cache/$p10k_dump.zwc"
ln -s "$work/p10k-target" "$HOME/.cache/$p10k_dump"
out=$(run_guarded --check 2>&1) || fail "--check passes with a linked p10k file ($out)"
grep -q "$home_real/.cache/$p10k_dump is a link: masked in the sandbox" <<<"$out" ||
    fail "a linked p10k file is reported ($out)"
probe no "test -s \"\$HOME/.cache/$p10k_dump\""
probe no "test -w \"\$HOME/.cache/$p10k_dump\""
[ "$(cat "$work/p10k-target")" = "rm -rf ~" ] || fail "a linked p10k target is untouched"
rm -f "$HOME/.cache/$p10k_dump" "$work/p10k-target"

# Every problem of a config file in one call (what autoinstall.sh --diff
# shows): the parser's message without the file name, then the entries
# config_list_problems refuses, with no caller shadowing the launcher's die.
printf 'setting.security_policy=fast\nenv.pass=BAD-NAME\nrule.off=ask/tool-nope\n' >"$work/badconfig"
out=$(
    # shellcheck source=bin/pi-guarded
    source "$REPO_ROOT/bin/pi-guarded"
    die() { printf 'caller die: %s\n' "$*" >&2; }
    config_file_problems "$work/badconfig"
)
grep -q '^1: security_policy must be strict, balanced or off$' <<<"$out" ||
    fail "config_file_problems reports the parser's line without the file name ($out)"
grep -q "^env.pass 'BAD-NAME' is not a variable name$" <<<"$out" || fail "config_file_problems names a bad env.pass ($out)"
grep -q "^rule.off 'ask/tool-nope': unknown rule$" <<<"$out" || fail "config_file_problems names a bad rule.off ($out)"
grep -q 'caller die' <<<"$out" && fail "config_file_problems never calls the caller's die ($out)"
# The host home has a function of its own, not only the sourced variable.
out=$(bash -c 'source "$1"; [ "$(host_home_real)" = "$HOST_HOME_REAL" ] && printf same' _ "$REPO_ROOT/bin/pi-guarded") || true
[ "$out" = same ] || fail "host_home_real prints the host home"
# policy_rank orders the three modes and refuses anything else.
rank_probe() { bash -c 'source "$1"; policy_rank "$2"' _ "$REPO_ROOT/bin/pi-guarded" "$1"; }
[ "$(rank_probe strict)" = 2 ] && [ "$(rank_probe balanced)" = 1 ] && [ "$(rank_probe off)" = 0 ] ||
    fail "policy_rank orders the known modes"
out=$(rank_probe fast 2>&1) && fail "policy_rank accepts an unknown mode ($out)"
grep -q "unknown policy mode 'fast'" <<<"$out" || fail "policy_rank names an unknown mode ($out)"
# The rule list validator is required and fails closed: a guard tree without
# guard-config-check.mjs, or one whose validator crashes, accepts nothing.
rules_probe() { # rules_probe <guard-src> [rule.off...]
    local g="$1"
    shift
    bash -c 'source "$1"; GUARD_SRC="$2"; shift 2; RULE_OFF=("$@"); config_list_problems rules' \
        _ "$REPO_ROOT/bin/pi-guarded" "$g" "$@"
}
mkdir -p "$work/no-helper"
out=$(rules_probe "$work/no-helper" ask/tool-path-outside 2>&1) || true
grep -q "the guard configuration cannot be checked: $work/no-helper/guard-config-check.mjs is missing" <<<"$out" ||
    fail "a missing guard-config-check.mjs fails closed ($out)"
printf 'process.exit(3);\n' >"$work/no-helper/guard-config-check.mjs"
out=$(rules_probe "$work/no-helper" ask/tool-path-outside 2>&1) || true
grep -q 'the guard configuration validator failed (exit 3)' <<<"$out" ||
    fail "a crashing validator fails closed ($out)"
rm -rf "$work/no-helper"
out=$(rules_probe "$agent/extensions/pi-security-guard" ask/tool-path-outside)
[ -z "$out" ] || fail "a valid rule.off has no problem ($out)"
out=$(rules_probe "$agent/extensions/pi-security-guard" destructive/rm)
grep -q "rule.off 'destructive/rm': cannot be disabled" <<<"$out" || fail "a rule.off that cannot be disabled is reported ($out)"
# reapply_inside_project knows every mount mode, including a session cache
# (unreachable inside the project today: the caches are ~/.cache and ~/.npm).
out=$(bash -c 'source "$1"; PROJECT=/home/u; SESSION_CACHE=/sc
    declare -gA MOUNT_MODE=([/home/u/.cache]=session); BWRAP=()
    reapply_inside_project; printf "%s\n" "${BWRAP[@]}"' _ "$REPO_ROOT/bin/pi-guarded")
[ "$out" = $'--bind\n/sc/cache\n/home/u/.cache' ] || fail "reapply_inside_project binds a session cache ($out)"

# A .git pointer is the repository's own file: a gitdir or commondir outside
# the project and the top repository's own common git directory is refused,
# not only screened against the protected-source denylist.
mkdir -p "$HOME/Documents/not-a-git-dir"
rm -rf "$work/project/nested/.git"
printf 'gitdir: %s\n' "$HOME/Documents/not-a-git-dir" >"$work/project/nested/.git"
status=0
out=$(run_guarded --check 2>&1) || status=$?
[ "$status" = 2 ] && grep -q "points to $HOME/Documents/not-a-git-dir: a protected or hidden location" <<<"$out" ||
    fail "a gitdir pointer outside the project is refused ($status: $out)"
# Inside the top repository's own git directory (a submodule's layout) is
# accepted.
rm -f "$work/project/nested/.git"
mkdir -p "$work/project/.git/modules/nested"
: >"$work/project/.git/modules/nested/HEAD"
printf 'gitdir: %s\n' "$work/project/.git/modules/nested" >"$work/project/nested/.git"
expect "a submodule gitdir under the top repository is accepted" 0 run_guarded --check
# Its commondir may not lead out either.
printf '%s\n' "$HOME/Documents/not-a-git-dir" >"$work/project/.git/modules/nested/commondir"
status=0
out=$(run_guarded --check 2>&1) || status=$?
[ "$status" = 2 ] && grep -q "points to common git directory $HOME/Documents/not-a-git-dir: a protected or hidden location" <<<"$out" ||
    fail "a commondir pointer outside the project is refused ($status: $out)"
rm -rf "$work/project/.git/modules" "$HOME/Documents/not-a-git-dir"
rm -f "$work/project/nested/.git"
git -C "$work/project/nested" init -q

# --explain and --rules validate every guard list --status does: env.pass,
# agent.rw/agent.tmp, the path lists and the rule lists.
cfg_add 'env.pass=BAD-NAME'
expect "--explain refuses an invalid env.pass" 2 run_guarded --explain --json 'ls'
expect "--rules refuses an invalid env.pass" 2 run_guarded --rules
cfg_reset
cfg_add 'agent.rw=settings.json'
expect "--explain refuses a read-only agent.rw entry" 2 run_guarded --explain --json 'ls'
expect "--rules refuses a read-only agent.rw entry" 2 run_guarded --rules
cfg_reset
cfg_add 'destructive.allow_paths=relative/path'
expect "--rules refuses a bad destructive.allow_paths entry" 2 run_guarded --rules
cfg_reset

# --json is judged once every option is parsed: either order works.
out=$(run_guarded --json --status 2>/dev/null) || fail "--json before --status is accepted ($out)"
node -e '
  const r = JSON.parse(process.argv[1]);
  if (r.policy.effective !== "balanced" || !Number.isInteger(r.guardVersion)) process.exit(1);
' "$out" || fail "--json --status prints the report ($out)"

# A stamp that cannot be written is reported, not silently skipped.
rm -rf "$HOME/.cache/pi-guard/e2e.stamp"
mkdir -p "$HOME/.cache/pi-guard/e2e.stamp"
out=$(run_guarded --check 2>&1) || fail "--check passes when the stamp cannot be written ($out)"
grep -q 'cannot record the end-to-end check' <<<"$out" || fail "a failed e2e.stamp write is reported ($out)"
rm -rf "$HOME/.cache/pi-guard/e2e.stamp"
rm -rf "$work/stage2"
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

# --- the root step: only from a checkout that is exactly its last commit ----------
# A throwaway checkout of this tree, committed (the real one may hold work in
# progress). PI_GUARD_TEST_ROOT_STEP=1 runs the real check and the committed
# install-system.sh, as the test user instead of through sudo.
clone="$work/clone"
mkdir -p "$clone"
cp -R "$REPO_ROOT/install.sh" "$REPO_ROOT/install-system.sh" "$REPO_ROOT/bin" "$REPO_ROOT/extensions" \
    "$REPO_ROOT/policies" "$REPO_ROOT/share" "$clone/"
cl_git() {
    git -C "$clone" -c user.name=t -c user.email=t@example.invalid -c commit.gpgsign=false \
        -c core.hooksPath=/dev/null "$@"
}
cl_git init -q
cl_git add -A
cl_git commit -q -m tree
root_step() { PI_GUARD_TEST_ROOT_STEP=1 bash "$clone/install.sh" --system "$@"; }
status=0
printf '# edited\n' >>"$clone/bin/pi-guarded"
out=$(root_step 2>&1) || status=$?
[ "$status" = 1 ] && grep -q 'differ from the last commit.*bin/pi-guarded' <<<"$out" ||
    fail "root step: a modified launcher refuses --system ($status: $out)"
[ -e "$sysdir" ] && fail "root step: nothing is installed from a modified checkout"
cp "$REPO_ROOT/bin/pi-guarded" "$clone/bin/pi-guarded"
: >"$clone/extensions/pi-security-guard/extra.mjs"
status=0
out=$(root_step 2>&1) || status=$?
[ "$status" = 1 ] && grep -q 'files git does not track.*extra.mjs' <<<"$out" ||
    fail "root step: an untracked guard file refuses --system ($status: $out)"
[ -e "$sysdir" ] && fail "root step: nothing is installed with an untracked file"
cl_git add extensions/pi-security-guard/extra.mjs
status=0
out=$(root_step 2>&1) || status=$?
[ "$status" = 1 ] && grep -q 'index of .* holds changes not committed' <<<"$out" ||
    fail "root step: a staged file refuses --system ($status: $out)"
cl_git rm -q --cached extensions/pi-security-guard/extra.mjs
rm -f "$clone/extensions/pi-security-guard/extra.mjs"
# A clean checkout passes; root runs the committed copy, then it is gone.
out=$(root_step 2>&1) || fail "root step: a clean checkout installs ($out)"
grep -q 'matches its commit' <<<"$out" || fail "root step: the check is reported ($out)"
grep -q 'install-system.sh of commit .*sha256 [0-9a-f]\{64\}' <<<"$out" || fail "root step: the digest is shown ($out)"
[ -f "$sysdir/system.conf" ] || fail "root step: the clean checkout is installed"
ls "$HOME/.cache/pi-guard"/install-system.* >/dev/null 2>&1 && fail "root step: the root script copy is removed"
out=$(root_step --uninstall 2>&1) || fail "root step: uninstall from the checkout ($out)"
[ -e "$sysdir" ] && fail "root step: uninstall removes $sysdir"
# Not a checkout git accepts: refused, before anything changes.
rm -rf "$clone/.git"
status=0
out=$(root_step 2>&1) || status=$?
[ "$status" = 1 ] && grep -qE 'git cannot verify|not the top of its git checkout' <<<"$out" || fail "root step: no checkout, no root step ($status: $out)"
rm -rf "$clone"
unset PI_DOCKERIZED_TEST PI_GUARD_SYSTEM_DIR

if [ "$failures" -gt 0 ]; then
    printf '\n%s failure(s)\n' "$failures"
    exit 1
fi
echo "All pi-guarded tests passed."
