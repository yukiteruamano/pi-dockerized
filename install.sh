#!/bin/bash
set -e # Exit on first error
set -o pipefail

# install.sh — install the pi-security-guard and the pi-guarded launcher
# for a native Pi (no Docker), e.g. inside a toolbox on Fedora Kinoite.
# Nothing is written to /usr (with --system: the toolbox's /opt). Run it from the
# shell you use Pi from: the PATH and the exported variables are detected.
#
#   install.sh --system [--policy MODE] [--git-writable] [--network-none]
#                     [--enforce-settings] [--force-agents]     (recommended)
#   install.sh [--enforce-settings] [--force-agents]     (no root)
#   install.sh [--system] --dry-run   detect and check, write nothing
#   install.sh --print-auto-conf      print the auto.conf an install would
#                                     write now, and nothing else
#   install.sh [--system] --check     verify the install, change nothing:
#                                     ownership and lock (system), manifest,
#                                     self-test, site.json, the links, the
#                                     settings, and every file against this
#                                     checkout; exit 1 on any problem
#
# autoinstall.sh is the guided front end: prerequisite checks, questions,
# and --diff to compare your ~/.config/pi-guard with the defaults.
#   install.sh [--system] --uninstall
#
# --system puts the guard, its manifest, the launcher, AGENTS.md and
# system.conf in the toolbox's /opt/pi-guard, root-owned: the only step that
# runs as root is install-system.sh (through sudo, which asks for the
# password), and it runs no code from the repo. system.conf holds floors the
# user config cannot lower: --policy MODE (default balanced), git hardening
# (always), git read-only (--git-writable leaves it to the user config:
# setting.git_readonly=false there makes .git writable), --network-none. The user side links ~/.pi/agent/extensions/pi-security-guard,
# ~/.local/bin/pi-guarded and (when absent) ~/.pi/agent/AGENTS.md to it.
#
# Without --system it installs (user-owned):
#   ~/.pi/agent/extensions/pi-security-guard/   the guard + policies + site.json
#                                              (auto-discovered by every pi,
#                                              subagents included)
#   ~/.pi/agent/AGENTS.md                       sandbox rules (only when absent,
#                                              or with --force-agents)
#   ~/.local/share/pi-guard/                    manifest, ext-agent.mjs,
#                                              settings.base.json
#   ~/.local/bin/pi-guarded                     the launcher
#   ~/.config/pi-guard/auto.conf                what was detected (rewritten
#                                              by every install)
#   ~/.config/pi-guard/config, env              yours (created once, kept)
#
# Detected: the home's symlinked spellings (/home -> /var/home), the PATH
# directories under the home and the tool roots their links point into, the
# variables mcp.json/models.json reference and the exported *_API_KEY and
# *_API_TOKEN ones (by name; values are read from your shell at each
# launch), and the state directories Pi Packages keep in the agent dir.
#
# --enforce-settings writes the security keys (defaultProjectTrust=ask,
# defaultTools, enableInstallTelemetry=false) into ~/.pi/agent/settings.json,
# after a backup, and drops keys that run commands or load code. A missing
# settings.json is always created with them.

# First thing, builtins only: the launcher's clean PATH (sanitize_path: no
# relative element, nothing of the current directory's project, nothing a
# session writes), so no command below is one a project put on PATH.
INSTALL_HERE="${BASH_SOURCE[0]%/*}"
[ "$INSTALL_HERE" != "${BASH_SOURCE[0]}" ] || INSTALL_HERE=.
if [ -f "$INSTALL_HERE/bin/pi-guarded" ]; then
    # Read-only commands (--check, --print-auto-conf) source the installed
    # launcher when there is one, not the checkout's copy a session may have
    # edited; first-time runs fall back to the checkout.
    LAUNCHER_SRC="$INSTALL_HERE/bin/pi-guarded"
    case " $* " in
    *" --check "* | *" --print-auto-conf "*)
        _sys=/opt/pi-guard
        if [ "${PI_DOCKERIZED_TEST:-}" = 1 ] && [ -n "${PI_GUARD_SYSTEM_DIR:-}" ] && [ "${EUID:-0}" != 0 ]; then
            _sys="$PI_GUARD_SYSTEM_DIR"
        fi
        if [ -f "$_sys/bin/pi-guarded" ]; then
            LAUNCHER_SRC="$_sys/bin/pi-guarded"
        elif [ -f "$HOME/.local/bin/pi-guarded" ]; then
            LAUNCHER_SRC="$HOME/.local/bin/pi-guarded"
        fi
        ;;
    esac
    # shellcheck source=bin/pi-guarded
    PI_GUARD_PATH_ONLY=1 source "$LAUNCHER_SRC"
else
    printf '[install] ERROR: run install.sh from its checkout (no bin/pi-guarded next to it)\n' >&2
    exit 1
fi

REPO_ROOT="$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")" && pwd)"
SHARE_DIR="$REPO_ROOT/share"
LAUNCHER="$REPO_ROOT/bin/pi-guarded"
# Support files used after an install (the installed root-owned/user-owned
# copies), and defaults for before the install (dry run, print-auto-conf).
SUPPORT_DIR=""
HELPER_LAUNCHER="$LAUNCHER"
AGENTS_MD_SRC="$SHARE_DIR/AGENTS.md"
CONFIG_TEMPLATE="$SHARE_DIR/config.example"

AGENT_DIR="${PI_CODING_AGENT_DIR:-$HOME/.pi/agent}"
GUARD_DIR="$AGENT_DIR/extensions/pi-security-guard"
DATA_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/pi-guard"
CONFIG_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/pi-guard"
BIN_DIR="$HOME/.local/bin"
SCRATCH_DIR=/tmp/pi
HOME_REAL=$(readlink -f "$HOME")
SYSTEM_DIR=/opt/pi-guard
# Test seam (tests/pi-guarded.test.sh), as in pi-guarded and
# install-system.sh: never honored for root.
SYSTEM_TEST=false
if [ "${PI_DOCKERIZED_TEST:-}" = 1 ] && [ -n "${PI_GUARD_SYSTEM_DIR:-}" ] && [ "$(id -u)" != 0 ]; then
    SYSTEM_DIR="$PI_GUARD_SYSTEM_DIR"
    SYSTEM_TEST=true
fi

# The installed launcher when there is one: read-only checks run and source
# that copy, not the checkout's, which a sandboxed session may have edited.
installed_launcher() {
    if [ -f "$SYSTEM_DIR/bin/pi-guarded" ]; then
        printf '%s' "$SYSTEM_DIR/bin/pi-guarded"
    elif [ -f "$BIN_DIR/pi-guarded" ]; then
        printf '%s' "$BIN_DIR/pi-guarded"
    else
        printf '%s' "$LAUNCHER"
    fi
}

info() { printf '[install] %s\n' "$*"; }
warn() { printf '[install] WARNING: %s\n' "$*" >&2; }
# Usage errors (a bad option, --check with other options) exit 2 as in
# autoinstall.sh; everything else that stops an install exits 1. `die` is
# also what the sourced launcher's config_error() calls.
die() {
    printf '[install] ERROR: %s\n' "$*" >&2
    exit 1
}
usage_error() {
    printf '[install] ERROR: %s\n' "$*" >&2
    exit 2
}

# Scratch paths (stages, snapshots, the committed root script) removed on
# every exit, an early failure included. A read-only stage is made writable
# first. Paths are appended as they are made; the trap is registered once.
CLEANUP_PATHS=()
remove_scratch() {
    [ -e "$1" ] || [ -L "$1" ] || return 0
    if [ -d "$1" ]; then chmod -R u+w -- "$1" 2>/dev/null || true; fi
    rm -rf -- "$1"
    return 0
}
cleanup_scratch() {
    local p
    for p in "${CLEANUP_PATHS[@]}"; do remove_scratch "$p"; done
    return 0
}
trap cleanup_scratch EXIT

ENFORCE_SETTINGS=false
FORCE_AGENTS=false
UNINSTALL=false
DRY_RUN=false
PRINT_AUTO_CONF=false
CHECK=false
SYSTEM=false
FLOOR_POLICY=balanced
GIT_FLOOR=true
NETWORK_NONE=false
while [ $# -gt 0 ]; do
    case "$1" in
    --enforce-settings) ENFORCE_SETTINGS=true ;;
    --force-agents) FORCE_AGENTS=true ;;
    --uninstall) UNINSTALL=true ;;
    --dry-run) DRY_RUN=true ;;
    --print-auto-conf) PRINT_AUTO_CONF=true ;;
    --check) CHECK=true ;;
    --system) SYSTEM=true ;;
    --policy)
        case "${2:-}" in
        strict | balanced | off) FLOOR_POLICY="$2" ;;
        none) FLOOR_POLICY=off ;; # the sibling's name for the same mode
        *) usage_error "--policy needs strict, balanced, off or none" ;;
        esac
        shift
        ;;
    --git-writable) GIT_FLOOR=false ;;
    --network-none) NETWORK_NONE=true ;;
    -h | --help)
        sed -n '4,/^$/{/^#/p}' "$0" | sed 's/^# \{0,1\}//'
        exit 0
        ;;
    *) usage_error "unknown option: $1" ;;
    esac
    shift
done
if [ "$UNINSTALL" = true ] && [ "$PRINT_AUTO_CONF" = true ]; then
    usage_error "--print-auto-conf prints the detection only: it cannot be combined with --uninstall"
fi
if [ "$SYSTEM" = false ] && { [ "$FLOOR_POLICY" != balanced ] || [ "$GIT_FLOOR" = false ] || [ "$NETWORK_NONE" = true ]; }; then
    usage_error "--policy, --git-writable and --network-none set system floors: use them with --system"
fi
if [ "$CHECK" = true ] && { [ "$UNINSTALL" = true ] || [ "$DRY_RUN" = true ] || [ "$PRINT_AUTO_CONF" = true ] ||
    [ "$ENFORCE_SETTINGS" = true ] || [ "$FORCE_AGENTS" = true ] || [ "$FLOOR_POLICY" != balanced ] ||
    [ "$GIT_FLOOR" = false ] || [ "$NETWORK_NONE" = true ]; }; then
    usage_error "--check only reads the install: use it alone (or with --system)"
fi

# The host home as the launcher finds it (passwd, the host's passwd, the
# user's directory under /home that holds this home), read through the
# launcher's own accessor host_home_real.
if [ "$CHECK" = true ] || [ "$PRINT_AUTO_CONF" = true ]; then
    # shellcheck source=bin/pi-guarded
    HOST_HOME_REAL=$(source "$(installed_launcher)" && host_home_real)
else
    # shellcheck source=bin/pi-guarded
    HOST_HOME_REAL=$(source "$LAUNCHER" && host_home_real)
fi
if [ "$PRINT_AUTO_CONF" = true ]; then
    HELPER_LAUNCHER=$(installed_launcher)
fi

# The lines of log $2 matching $1, indented, on stderr; its last five lines
# when none does, so a failure is never reported without its reason.
show_log_problems() {
    if grep -qE "$1" "$2"; then
        grep -E "$1" "$2" | sed 's/^/    /' >&2
    else
        tail -n 5 "$2" | sed 's/^/    /' >&2
    fi
}

# --- the root step: only what this checkout's last commit holds -------------------
# What --system installs root-owned (the launcher, the guard, its policies,
# AGENTS.md, the settings support) is built from this checkout, and
# install-system.sh runs as root: a session working on this repository may
# have edited any of them (its .git is read-only, so it cannot commit a
# change of its own). So the checkout must be exactly its last commit for
# the paths the install reads, and root runs a copy of install-system.sh
# taken from that commit, never the file in the checkout.
ROOT_STEP_PATHS=(install.sh install-system.sh bin extensions policies share)
# git with nothing that could run a program or point it elsewhere: no system
# or global configuration (their filters, fsmonitor, pager, safe.directory
# exceptions), no fsmonitor or hooks of the checkout's own config, no
# replace refs, no variable naming another repository. The commands below
# run no filter of the checkout's either (hash-object --no-filters).
safe_git() {
    env -u GIT_DIR -u GIT_WORK_TREE -u GIT_COMMON_DIR -u GIT_INDEX_FILE -u GIT_OBJECT_DIRECTORY \
        -u GIT_ALTERNATE_OBJECT_DIRECTORIES -u GIT_NAMESPACE -u GIT_CEILING_DIRECTORIES \
        -u GIT_DISCOVERY_ACROSS_FILESYSTEM -u GIT_CONFIG -u GIT_CONFIG_PARAMETERS -u GIT_CONFIG_COUNT \
        -u GIT_EXEC_PATH -u GIT_EXTERNAL_DIFF -u GIT_PAGER -u GIT_SSH -u GIT_SSH_COMMAND -u GIT_ASKPASS \
        -u GIT_REPLACE_REF_BASE -u GIT_TRACE -u GIT_TRACE2 -u GIT_TRACE2_EVENT -u GIT_TRACE2_PERF \
        GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_NO_REPLACE_OBJECTS=1 GIT_OPTIONAL_LOCKS=0 \
        GIT_TERMINAL_PROMPT=0 HOME=/nonexistent XDG_CONFIG_HOME=/nonexistent \
        git --no-pager -c core.fsmonitor= -c core.hooksPath=/dev/null -c core.untrackedCache=false \
        -C "$REPO_ROOT" "$@"
}
# Fails (die) unless REPO_ROOT is the top of a git checkout whose files under
# ROOT_STEP_PATHS are byte for byte its HEAD: nothing modified, deleted,
# staged and not committed, untracked or ignored there, no link.
# REPO_ROOT is the top of a git checkout git accepts, with a commit.
root_step_repo() {
    local top
    command -v git >/dev/null 2>&1 ||
        die "git is needed to verify this checkout before the root step: install git in the toolbox"
    top=$(safe_git rev-parse --show-toplevel 2>&1) ||
        die "git cannot verify $REPO_ROOT (${top##*$'\n'}): install.sh --system runs only from a git checkout of pi-guarded that is yours"
    [ "$(readlink -f "$top")" = "$(readlink -f "$REPO_ROOT")" ] ||
        die "$REPO_ROOT is not the top of its git checkout ($top): install.sh --system runs only from the checkout itself"
    safe_git rev-parse -q --verify 'HEAD^{commit}' >/dev/null ||
        die "the checkout in $REPO_ROOT has no commit to install from"
}
root_step_check() {
    local out entry meta mode type sha path n=0 i=0
    local -a paths=() shas=() got=() wanted=()
    root_step_repo
    # Untracked files, ignored ones included: the stage copies every guard
    # file it finds.
    out=$(safe_git ls-files -z --others -- "${ROOT_STEP_PATHS[@]}" | tr '\0' '\n') ||
        die "git cannot list the files of $REPO_ROOT"
    [ -z "$out" ] ||
        die "files git does not track in $REPO_ROOT: $(head -n 3 <<<"$out" | paste -s -d' ' -) (move them out, or commit them, then run again)"
    # The committed files, then the index: every entry (mode, blob, path),
    # not only its name, so a staged blob that differs from HEAD on the same
    # path is caught too.
    while IFS= read -r -d '' entry; do
        meta="${entry%%$'\t'*}"
        path="${entry#*$'\t'}"
        read -r mode type sha <<<"$meta"
        [ "$type" = blob ] && { [ "$mode" = 100644 ] || [ "$mode" = 100755 ]; } ||
            die "$path is committed as $type $mode (a link or a submodule): refusing the root step"
        [ -f "$REPO_ROOT/$path" ] && [ ! -L "$REPO_ROOT/$path" ] ||
            die "$path is missing or not a regular file in $REPO_ROOT: restore it (git -C $REPO_ROOT status)"
        paths+=("$path")
        shas+=("$sha")
        wanted+=("$mode $sha 0"$'\t'"$path")
    done < <(safe_git ls-tree -r -z HEAD -- "${ROOT_STEP_PATHS[@]}")
    [ "${#paths[@]}" -gt 0 ] || die "git lists no file of the install in $REPO_ROOT"
    out=$(safe_git ls-files -s -z -- "${ROOT_STEP_PATHS[@]}" |
        { while IFS= read -r -d '' entry; do printf '%s\n' "$entry"; done; } | LC_ALL=C sort) ||
        die "git cannot list the index of $REPO_ROOT"
    [ "$out" = "$(printf '%s\n' "${wanted[@]}" | LC_ALL=C sort)" ] ||
        die "the index of $REPO_ROOT holds changes not committed (git -C $REPO_ROOT status): commit or restore them, then run again"
    # The bytes in the checkout, hashed as git stores them, without filters.
    mapfile -t got < <(printf '%s\n' "${paths[@]}" | safe_git hash-object --no-filters --stdin-paths)
    [ "${#got[@]}" = "${#paths[@]}" ] || die "git cannot hash the files of $REPO_ROOT"
    out=""
    for ((i = 0; i < ${#paths[@]}; i++)); do
        if [ "${got[$i]}" != "${shas[$i]}" ]; then
            out+="${paths[$i]} "
            n=$((n + 1))
        fi
    done
    [ "$n" = 0 ] ||
        die "$n file(s) differ from the last commit in $REPO_ROOT: ${out% } (git -C $REPO_ROOT diff HEAD): the root step installs only committed files; review them, commit or restore them, then run again"
    info "root step: $REPO_ROOT matches its commit $(safe_git rev-parse --short HEAD) for ${ROOT_STEP_PATHS[*]}"
}

# Fails (die) unless staged file $1 has exactly the bytes of blob $2 in HEAD.
# (The stage was built from the mutable checkout: this closes the window in
# which a session could swap a checkout file after root_step_check, let it
# be copied into the stage, and restore the checkout before the next check.)
stage_matches_head() {
    local staged="$1" path="$2" root="$3" entry mode type sha got
    entry=$(safe_git ls-tree HEAD -- "$path" 2>/dev/null) || entry=""
    entry="${entry%%$'\t'*}"
    mode="" type="" sha=""
    read -r mode type sha <<<"$entry"
    [ "$type" = blob ] && { [ "$mode" = 100644 ] || [ "$mode" = 100755 ]; } && [ -n "$sha" ] ||
        die "root step: $path is not a committed regular file (staged ${staged#"$root"/})"
    got=$(safe_git hash-object --no-filters --stdin 2>/dev/null <"$staged") ||
        die "root step: cannot hash staged file ${staged#"$root"/}"
    [ "$got" = "$sha" ] ||
        die "root step: staged file ${staged#"$root"/} does not match its commit ($path): refusing the root step (git -C $REPO_ROOT diff HEAD)"
}

# After staging and before sudo: every file copied from the checkout and
# every generated file derived from it must equal what HEAD holds, closing
# the time-of-check/time-of-use window between root_step_check and the root
# step. system.conf and site.json carry no checkout bytes: they are compared
# with a fresh generation from this script's fixed text and parsed options.
verify_staged_root_step() {
    local stage="$1" template="$2" f name path
    [ "$SYSTEM" = true ] || return 0
    [ "$SYSTEM_TEST" = true ] && [ "${PI_GUARD_TEST_ROOT_STEP:-}" != 1 ] && return 0
    # Every file HEAD commits for the guard must be in the stage, unchanged.
    while IFS= read -r -d '' path; do
        stage_matches_head "$stage/guard/${path##*/}" "$path" "$stage"
    done < <(safe_git ls-tree -r -z --name-only HEAD -- extensions/pi-security-guard)
    for f in "$stage"/guard/*; do
        [ -f "$f" ] || continue
        name="${f##*/}"
        [ "$name" = site.json ] && continue
        stage_matches_head "$f" "extensions/pi-security-guard/$name" "$stage"
    done
    for name in unsafe-tool-patterns.json prompt-injection-patterns.json allow-patterns.json VERSION; do
        stage_matches_head "$stage/guard/policies/$name" "policies/$name" "$stage"
    done
    for f in "$stage"/guard/policies/*; do
        [ -f "$f" ] || continue
        stage_matches_head "$f" "policies/${f##*/}" "$stage"
    done
    stage_matches_head "$stage/bin/pi-guarded" "bin/pi-guarded" "$stage"
    for f in "$stage"/bin/*; do
        [ -f "$f" ] || continue
        name="${f##*/}"
        stage_matches_head "$f" "bin/$name" "$stage"
    done
    stage_matches_head "$stage/ext-agent.mjs" "share/ext-agent.mjs" "$stage"
    stage_matches_head "$stage/settings.base.json" "share/settings.base.json" "$stage"
    stage_matches_head "$stage/AGENTS.md" "share/AGENTS.md" "$stage"
    stage_matches_head "$template" "share/config.example" "$stage"
    system_conf | cmp -s - "$stage/system.conf" ||
        die "root step: staged system.conf differs from what this install generates; refusing the root step"
    site_json | cmp -s - "$stage/guard/site.json" ||
        die "root step: staged guard/site.json differs from what this install generates; refusing the root step"
}

# install-system.sh as the last commit holds it, written to a private file
# of the launcher's state dir (never the /tmp a toolbox shares with the host):
# what root runs. Prints its path.
ROOT_SCRIPT=""
root_step_script() {
    local dir="$HOME_REAL/.cache/pi-guard" sum
    mkdir -p "$dir"
    chmod 700 "$dir"
    ROOT_SCRIPT=$(mktemp "$dir/install-system.XXXXXX")
    CLEANUP_PATHS+=("$ROOT_SCRIPT")
    safe_git cat-file blob HEAD:install-system.sh >"$ROOT_SCRIPT" ||
        die "cannot read install-system.sh from the last commit"
    chmod 0500 "$ROOT_SCRIPT"
    sum=$(sha256sum <"$ROOT_SCRIPT" | cut -c1-64)
    info "root step: install-system.sh of commit $(safe_git rev-parse --short HEAD), sha256 $sum"
}

# Run the root half: sudo on the committed install-system.sh, or (test seam)
# the checkout's directly; PI_GUARD_TEST_ROOT_STEP=1 runs the real check and
# the committed copy, without sudo.
run_system() {
    local status=0
    if [ "$SYSTEM_TEST" = true ] && [ "${PI_GUARD_TEST_ROOT_STEP:-}" != 1 ]; then
        bash "$REPO_ROOT/install-system.sh" "$@"
        return 0
    fi
    # Removing reads nothing of the checkout but the committed script.
    if [ "$1" = uninstall ]; then root_step_repo; else root_step_check; fi
    root_step_script
    if [ "$SYSTEM_TEST" = true ]; then
        bash "$ROOT_SCRIPT" "$@" || status=$?
    else
        info "root step: sudo install-system.sh $1 (asks for your password)"
        sudo -- "$ROOT_SCRIPT" "$@" || status=$?
    fi
    rm -f "$ROOT_SCRIPT"
    [ "$status" = 0 ] || exit "$status"
}

# Remove one path: a link or a file directly, a directory after making it
# writable (the guard is installed read-only).
remove_path() {
    if [ -L "$1" ] || [ ! -d "$1" ]; then
        rm -f -- "$1"
    else
        chmod -R u+w -- "$1" 2>/dev/null || true
        rm -rf -- "$1"
    fi
    return 0
}

# Put a link to $2 at $1 without deleting what $1 was first: an existing $1
# is moved aside and put back if the link cannot be made, and removed only
# after the new link is in place.
replace_with_link() {
    local at="$1" target="$2" old="$1.old.$$"
    if [ -e "$at" ] || [ -L "$at" ]; then
        mv -- "$at" "$old" || return 1
    fi
    if ln -s -- "$target" "$at"; then
        remove_path "$old"
    else
        if [ -e "$old" ] || [ -L "$old" ]; then mv -- "$old" "$at" 2>/dev/null || true; fi
        return 1
    fi
    return 0
}

# Move the new directory $1 into place at $2 without deleting $2 first: what
# is at $2 is moved aside and restored if the move fails, and removed only
# after the new tree is in place.
swap_in_tree() {
    local new="$1" target="$2" old="$2.old.$$"
    if [ ! -e "$target" ] && [ ! -L "$target" ]; then
        mv -- "$new" "$target" || return 1
        return 0
    fi
    mv -- "$target" "$old" || return 1
    if mv -- "$new" "$target"; then
        remove_path "$old"
    else
        mv -- "$old" "$target" 2>/dev/null || true
        return 1
    fi
    return 0
}

remove_user_guard() {
    remove_path "$GUARD_DIR"
    rm -rf -- "$DATA_DIR"
}

if [ "$UNINSTALL" = true ] && [ "$DRY_RUN" = true ]; then
    # --dry-run writes nothing, uninstall included: say what would go.
    info "dry run: would remove $GUARD_DIR, $DATA_DIR, $BIN_DIR/pi-guarded and $CONFIG_DIR/auto.conf"
    [ "$(readlink "$AGENT_DIR/AGENTS.md" 2>/dev/null)" = "$SYSTEM_DIR/AGENTS.md" ] &&
        info "dry run: would remove the $AGENT_DIR/AGENTS.md link"
    [ "$SYSTEM" = true ] && info "dry run: would remove $SYSTEM_DIR (sudo install-system.sh uninstall)"
    info "dry run: nothing removed"
    exit 0
fi
# The root step's checks before anything changes (run_system repeats them).
root_step_early() {
    [ "$SYSTEM" = true ] || return 0
    [ "$SYSTEM_TEST" = true ] && [ "${PI_GUARD_TEST_ROOT_STEP:-}" != 1 ] && return 0
    if [ "$1" = uninstall ]; then root_step_repo; else root_step_check; fi
}
if [ "$UNINSTALL" = true ]; then
    root_step_early uninstall
    # The root tree goes first: a refused or failed sudo leaves the user side
    # as it was.
    if [ "$SYSTEM" = true ]; then run_system uninstall; fi
    remove_user_guard
    rm -f -- "$BIN_DIR/pi-guarded" "$CONFIG_DIR/auto.conf"
    [ "$(readlink "$AGENT_DIR/AGENTS.md" 2>/dev/null)" = "$SYSTEM_DIR/AGENTS.md" ] && rm -f -- "$AGENT_DIR/AGENTS.md"
    info "removed the guard, the launcher, auto.conf and $DATA_DIR"
    if [ "$SYSTEM" != true ] && [ -e "$SYSTEM_DIR" ]; then
        warn "$SYSTEM_DIR is still installed; remove it with: install.sh --system --uninstall"
    fi
    info "kept: $CONFIG_DIR/config, $CONFIG_DIR/env, your AGENTS.md and settings.json"
    exit 0
fi

# --- check: verify what is installed, change nothing ------------------------------
CHECK_PROBLEMS=0
problem() {
    printf '[install] PROBLEM: %s\n' "$*" >&2
    CHECK_PROBLEMS=$((CHECK_PROBLEMS + 1))
}
# $1 holds exactly what manifest $2 lists, unchanged, and no symlink.
check_manifest() {
    local root="$1" manifest="$2" expected actual
    [ -f "$manifest" ] || {
        problem "install manifest missing: $manifest"
        return 0
    }
    expected=$(cut -c67- "$manifest" | LC_ALL=C sort)
    actual=$(cd "$root" && find . -type f ! -path ./manifest.sha256 -printf '%P\n' | LC_ALL=C sort)
    [ "$expected" = "$actual" ] || problem "$root holds files its manifest does not list, or lacks some (pi-guarded refuses to start)"
    (cd "$root" && sha256sum --quiet --strict -c "$manifest" >/dev/null 2>&1) ||
        problem "a file in $root differs from its manifest (pi-guarded refuses to start)"
    if find "$root" -type l -print -quit | grep -q .; then
        problem "$root contains a symlink (pi-guarded refuses to start)"
    fi
}
# $1 holds exactly what support manifest $1/support.sha256 lists,
# unchanged, and no symlink (user mode).
check_support_manifest() {
    local root="$1" manifest="$1/support.sha256" expected actual
    [ -f "$manifest" ] || {
        problem "support manifest missing: $manifest"
        return 0
    }
    expected=$(cut -c67- "$manifest" | LC_ALL=C sort)
    actual=$(cd "$root" && find . -maxdepth 1 -type f ! -path ./manifest.sha256 ! -path ./support.sha256 -printf '%P\n' |
        LC_ALL=C sort)
    [ "$expected" = "$actual" ] || problem "$root holds files its support manifest does not list, or lacks some (pi-guarded refuses to start)"
    (cd "$root" && sha256sum --quiet --strict -c "$manifest" >/dev/null 2>&1) ||
        problem "a support file in $root differs from its manifest (pi-guarded refuses to start)"
    if find "$root" -maxdepth 1 -type l -print -quit | grep -q .; then
        problem "$root contains a symlink (pi-guarded refuses to start)"
    fi
}
# An installed copy against this checkout: an older or edited install.
check_same() {
    cmp -s "$1" "$2" || problem "$2 differs from this checkout's ${1#"$REPO_ROOT"/} (reinstall to update it)"
}
# The guard in $1: its self-test in every mode, its site.json names this home,
# and every file is the checkout's.
check_guard() {
    local dir="$1" mode f site_home
    for mode in strict balanced off; do
        PI_DOCKERIZED_POLICY="$mode" PI_DOCKERIZED_TEST="" node "$dir/selftest.mjs" >/dev/null 2>&1 ||
            problem "the guard in $dir fails its self-test in $mode mode"
    done
    site_home=$(PI_DOCKERIZED_TEST="" node "$dir/selftest.mjs" --site 2>/dev/null |
        node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>console.log(JSON.parse(s).agentHome))' 2>/dev/null) ||
        site_home=""
    [ "$(readlink -m "${site_home:-/nonexistent}")" = "$HOME_REAL" ] ||
        problem "$dir/site.json names ${site_home:-no home}, not $HOME_REAL (reinstall from this home)"
    for f in "$REPO_ROOT"/extensions/pi-security-guard/*.ts "$REPO_ROOT"/extensions/pi-security-guard/*.mjs \
        "$REPO_ROOT"/extensions/pi-security-guard/*.json; do
        check_same "$f" "$dir/${f##*/}"
    done
    for f in unsafe-tool-patterns.json prompt-injection-patterns.json allow-patterns.json VERSION; do
        check_same "$REPO_ROOT/policies/$f" "$dir/policies/$f"
    done
}
do_check() {
    local out support link floors
    command -v node >/dev/null 2>&1 || die "node is required"
    if [ -f "$SYSTEM_DIR/system.conf" ]; then
        info "checking the system install in $SYSTEM_DIR"
        # The launcher's own lock check: root-owned, writable by nobody else,
        # no writable directory above it.
        # shellcheck source=bin/pi-guarded
        out=$( (source "$(installed_launcher)" && lock_check) 2>&1) || problem "${out##*ERROR:[[:space:]]}"
        check_manifest "$SYSTEM_DIR" "$SYSTEM_DIR/manifest.sha256"
        check_guard "$SYSTEM_DIR/guard"
        check_same "$LAUNCHER" "$SYSTEM_DIR/bin/pi-guarded"
        check_same "$SHARE_DIR/AGENTS.md" "$SYSTEM_DIR/AGENTS.md"
        check_same "$SHARE_DIR/ext-agent.mjs" "$SYSTEM_DIR/ext-agent.mjs"
        check_same "$SHARE_DIR/settings.base.json" "$SYSTEM_DIR/settings.base.json"
        # The launcher's own parser: whatever it reads as a floor is accepted
        # here too (blanks, the `none` alias and `host` included); a line it
        # refuses, or a false git floor install.sh never writes, is a changed
        # system.conf.
        # shellcheck source=bin/pi-guarded
        if floors=$( (source "$(installed_launcher)" && system_conf_floors "$SYSTEM_DIR/system.conf") 2>/dev/null ); then
            if grep -Eq '^setting\.(git_readonly|git_hardening)=false$' <<<"$floors"; then
                problem "$SYSTEM_DIR/system.conf holds settings install.sh never writes (reinstall)"
            fi
        else
            problem "$SYSTEM_DIR/system.conf holds settings install.sh never writes (reinstall)"
        fi
        [ "$(readlink "$GUARD_DIR" 2>/dev/null)" = "$SYSTEM_DIR/guard" ] ||
            problem "$GUARD_DIR is not a link to $SYSTEM_DIR/guard: a plain pi runs without the guard (install.sh --system)"
        support="$SYSTEM_DIR"
        link="$SYSTEM_DIR/bin/pi-guarded"
    elif [ -e "$GUARD_DIR" ] || [ -L "$GUARD_DIR" ]; then
        [ "$SYSTEM" = true ] && die "no system install in $SYSTEM_DIR"
        info "checking the user install in $GUARD_DIR"
        if [ -L "$GUARD_DIR" ] || [ ! -d "$GUARD_DIR" ]; then
            problem "$GUARD_DIR is not a directory (a link to a removed system install?); reinstall"
        else
            check_manifest "$GUARD_DIR" "$DATA_DIR/manifest.sha256"
            if find "$GUARD_DIR" -writable -print -quit 2>/dev/null | grep -q .; then
                problem "$GUARD_DIR has writable entries (the installer leaves it read-only)"
            fi
            check_guard "$GUARD_DIR"
        fi
        check_same "$SHARE_DIR/ext-agent.mjs" "$DATA_DIR/ext-agent.mjs"
        check_same "$SHARE_DIR/settings.base.json" "$DATA_DIR/settings.base.json"
        check_support_manifest "$DATA_DIR"
        support="$DATA_DIR"
        link=""
    else
        die "pi-guarded is not installed (no $SYSTEM_DIR/system.conf, no $GUARD_DIR)"
    fi
    # The launcher on PATH: the system one through its link, or the user copy.
    if [ -n "$link" ]; then
        [ "$(readlink -f "$BIN_DIR/pi-guarded" 2>/dev/null)" = "$(readlink -f "$link")" ] ||
            problem "$BIN_DIR/pi-guarded is not a link to $link (install.sh --system)"
    elif [ -x "$BIN_DIR/pi-guarded" ] && [ ! -L "$BIN_DIR/pi-guarded" ]; then
        check_same "$LAUNCHER" "$BIN_DIR/pi-guarded"
    else
        problem "$BIN_DIR/pi-guarded is missing or not the installed launcher (install.sh)"
    fi
    # The settings the launcher requires.
    if [ ! -f "$AGENT_DIR/settings.json" ]; then
        problem "no $AGENT_DIR/settings.json: pi-guarded refuses to start (install.sh creates it)"
    elif ! node "$support/ext-agent.mjs" --base "$support/settings.base.json" \
        check "$AGENT_DIR/settings.json" >/dev/null 2>&1; then
        problem "$AGENT_DIR/settings.json loosens the sandbox: pi-guarded refuses to start (install.sh --enforce-settings)"
    fi
    for out in bwrap timeout sha256sum git; do
        command -v "$out" >/dev/null 2>&1 || problem "$out is not installed: pi-guarded cannot start"
    done
    if [ "$CHECK_PROBLEMS" -gt 0 ]; then
        printf '[install] ERROR: %s problem(s) in the installed guard\n' "$CHECK_PROBLEMS" >&2
        exit 1
    fi
    info "the installed guard is intact (guard $(PI_DOCKERIZED_TEST="" node "$GUARD_DIR/selftest.mjs" --version 2>/dev/null || echo '?'))"
    exit 0
}
if [ "$CHECK" = true ]; then
    do_check
fi

# --- prerequisites -------------------------------------------------------------
for tool in node bwrap sha256sum timeout find getent git; do
    command -v "$tool" >/dev/null 2>&1 || die "$tool is required"
done
[ -d "$AGENT_DIR" ] || die "no Pi agent dir at $AGENT_DIR (install and run Pi once first)"
[ -x "$AGENT_DIR/bin/pi" ] ||
    die "no managed Pi at $AGENT_DIR/bin/pi (pi-guarded runs that one; install Pi with its installer)"
bwrap --ro-bind / / --unshare-user true 2>/dev/null ||
    die "bwrap cannot create a sandbox here (user namespaces disabled?)"
AGENT_REAL=$(readlink -f "$AGENT_DIR")

# protected_source and env_key_forbidden come from the launcher itself, so the
# installer never proposes a mount or a variable the launcher would refuse.
is_protected() (
    # shellcheck source=bin/pi-guarded
    source "$HELPER_LAUNCHER"
    protected_source "$(canonical "$1")"
)
env_name_ok() (
    [[ "$1" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]] || exit 1
    # shellcheck source=bin/pi-guarded
    source "$HELPER_LAUNCHER"
    ! env_key_forbidden "$1"
)
# A directory the launcher accepts as mount.tool.
tool_home_ok() (
    # shellcheck source=bin/pi-guarded
    source "$HELPER_LAUNCHER"
    dir=$(canonical "$1")
    ! protected_source "$dir" && ! persistence_fixed "$dir" dir
)
under_home() { [[ "$1" == "$HOME_REAL/"* ]]; }
# shellcheck disable=SC2088 # a literal ~ for the config file
tilde() { if under_home "$1"; then printf '~/%s' "${1#"$HOME_REAL"/}"; else printf '%s' "$1"; fi; }
# True when $1 holds no control character (C0 or DEL): a value printed into
# auto.conf is one line, and a newline or CR would inject another setting.
value_ok() {
    local LC_ALL=C
    case "$1" in
    *[$'\001'-$'\037'$'\177']*) return 1 ;;
    esac
    return 0
}
# $1 with control characters replaced by '?', for comment lines of auto.conf.
display_value() { printf '%s' "$1" | LC_ALL=C tr '\000-\037\177' '?'; }

# --- detection -----------------------------------------------------------------
# site.json: this home and the spellings that reach it through a symlink
# (/home -> /var/home on Fedora Atomic), so the guard knows every name of its
# agent dir.
site_json() {
    local rest
    local -a aliases=()
    [ "$HOME" != "$HOME_REAL" ] && aliases+=("$HOME")
    case "$HOME_REAL" in
    /var/home/*)
        rest="${HOME_REAL#/var/home/}"
        [ "$(readlink -f /home 2>/dev/null)" = /var/home ] && aliases+=("/home/$rest")
        ;;
    /home/*)
        rest="${HOME_REAL#/home/}"
        [ "$(readlink -f /var/home 2>/dev/null)" = /home ] && aliases+=("/var/home/$rest")
        ;;
    esac
    # The floors reach a plain `pi` too: the guard reads them from here.
    local min_policy=off git_hardening=false
    if [ "$SYSTEM" = true ]; then
        min_policy="$FLOOR_POLICY"
        git_hardening=true
    fi
    node -e '
        const [home, scratch, minPolicy, gitHardening, ...aliases] = process.argv.slice(1);
        const uniq = [...new Set(aliases)].filter((a) => a !== home);
        const site = { agentHome: home, agentHomeAliases: uniq, scratchDir: scratch };
        if (minPolicy !== "off") site.minPolicy = minPolicy;
        if (gitHardening === "true") site.gitHardening = true;
        console.log(JSON.stringify(site, null, 2));
    ' "$HOME_REAL" "$SCRATCH_DIR" "$min_policy" "$git_hardening" ${aliases[@]+"${aliases[@]}"}
}

# The directory to mount for a file a PATH link points to: the tool's own
# root (~/.local/share/uv, ~/.bun/install), never the whole home.
install_root() {
    local rel="${1#"$HOME_REAL"/}"
    local -a parts
    IFS=/ read -r -a parts <<<"$rel"
    if [ "${parts[0]}" = .local ] && [ "${#parts[@]}" -ge 4 ]; then
        printf '%s/.local/%s/%s' "$HOME_REAL" "${parts[1]}" "${parts[2]}"
    elif [ "${#parts[@]}" -ge 3 ]; then
        printf '%s/%s/%s' "$HOME_REAL" "${parts[0]}" "${parts[1]}"
    else
        printf '%s/%s' "$HOME_REAL" "${parts[0]}"
    fi
}

# auto.conf on stdout: settings derived from this shell and this agent dir.
detect_auto_conf() {
    local d real link target root entry name joined
    local -a entries=() path_out=() ro=() rw_agent=() names=() skipped=() tools=()
    local -A seen_ro=() seen_path=() seen_name=()

    # Toolchain homes, as this shell names them: cargo's, go's and bun's (one
    # that exists, or whose tool is installed and will make it), and pnpm's
    # store. Read-only in the sandbox by default (setting.tool_homes=rw lets
    # downloads and build caches stay in the toolbox). A directory that looks
    # like nothing a toolchain made (a GOPATH pointed at ~/Documents) is left
    # out.
    local spec tool gopath="${GOPATH:-}"
    gopath="${gopath%%:*}"
    # rustup's toolchains (rust-analyzer and clippy are components there, and a
    # rust-toolchain.toml makes cargo download one) and uv's interpreters and
    # tools (`uv sync` fetches the Python a project pins; a project's .venv
    # links to it) are toolchain homes too.
    for spec in "cargo:${CARGO_HOME:-$HOME_REAL/.cargo}" "go:${gopath:-$HOME_REAL/go}" \
        "bun:${BUN_INSTALL:-$HOME_REAL/.bun}" "pnpm:${PNPM_HOME:-$HOME_REAL/.local/share/pnpm}/store" \
        "rustup:${RUSTUP_HOME:-$HOME_REAL/.rustup}" "uv:${XDG_DATA_HOME:-$HOME_REAL/.local/share}/uv"; do
        tool="${spec%%:*}"
        d="${spec#*:}"
        [[ "$d" == /* ]] || continue
        d=$(readlink -m "$d")
        if ! value_ok "$d"; then
            skipped+=("$(display_value "$(tilde "$d")") for $tool (control characters in name)")
            continue
        fi
        under_home "$d" || continue
        if [ -d "$d" ]; then
            [ -z "$(ls -A "$d")" ] || [ -d "$d/bin" ] || [ -d "$d/pkg" ] || [ -d "$d/registry" ] ||
                [ -d "$d/install" ] || [ -d "$d/toolchains" ] || [ -d "$d/python" ] || [ -d "$d/tools" ] ||
                [ "$tool" = pnpm ] || {
                skipped+=("$(tilde "$d") for $tool (does not look like its home)")
                continue
            }
        else
            [ "$tool" != pnpm ] && command -v "$tool" >/dev/null 2>&1 || continue
        fi
        if ! tool_home_ok "$d"; then
            skipped+=("$(tilde "$d") for $tool (protected location)")
            continue
        fi
        tools+=("$d")
    done
    in_tool_home() {
        local t
        for t in "${tools[@]}"; do
            [ "$1" = "$t" ] || [[ "$1" == "$t/"* ]] && return 0
        done
        return 1
    }

    # Version managers: their shims and the versions' own bin directories are
    # on PATH, but a shim is a script that looks into the manager's home and
    # a runtime needs its lib directory next to bin: the whole home is
    # mounted, read-only (a version is installed outside the session). Only a
    # directory the manager has really made (its marker directory exists).
    local marker
    for spec in "pyenv:${PYENV_ROOT:-$HOME_REAL/.pyenv}:versions" "nvm:${NVM_DIR:-$HOME_REAL/.nvm}:versions" \
        "volta:${VOLTA_HOME:-$HOME_REAL/.volta}:tools" \
        "mise:${MISE_DATA_DIR:-${XDG_DATA_HOME:-$HOME_REAL/.local/share}/mise}:installs" \
        "asdf:${ASDF_DATA_DIR:-$HOME_REAL/.asdf}:installs" "sdkman:${SDKMAN_DIR:-$HOME_REAL/.sdkman}:candidates"; do
        IFS=: read -r tool d marker <<<"$spec"
        [[ "$d" == /* ]] || continue
        d=$(readlink -m "$d")
        if ! value_ok "$d"; then
            skipped+=("$(display_value "$(tilde "$d")") for $tool (control characters in name)")
            continue
        fi
        under_home "$d" && [ -d "$d/$marker" ] || continue
        if is_protected "$d"; then
            skipped+=("$(tilde "$d") for $tool (protected location)")
            continue
        fi
        [ -z "${seen_ro[$d]:-}" ] && ro+=("$d") && seen_ro[$d]=1
    done
    # pipenv keeps every project's virtualenv in one directory of the home
    # (WORKON_HOME): a toolchain home like the others, read-only by default
    # (the project's virtualenv runs; `pipenv install` is done outside, or
    # with setting.tool_homes=rw), its virtualenvs' bin/ read-only either way
    # when they are on PATH.
    d=$(readlink -m "${WORKON_HOME:-${XDG_DATA_HOME:-$HOME_REAL/.local/share}/virtualenvs}")
    if ! value_ok "$d"; then
        skipped+=("$(display_value "$(tilde "$d")") for pipenv (control characters in name)")
    elif under_home "$d" && [ -d "$d" ] && command -v pipenv >/dev/null 2>&1; then
        if tool_home_ok "$d"; then
            in_tool_home "$d" || tools+=("$d")
        else
            skipped+=("$(tilde "$d") for pipenv (protected location)")
        fi
    fi

    # PATH: system directories stay (the root is there read-only), home
    # directories are mounted read-only, anything hidden in the sandbox is
    # dropped.
    IFS=: read -r -a entries <<<"$PATH"
    for d in "${entries[@]}"; do
        [ -n "$d" ] && [ -d "$d" ] || continue
        real=$(readlink -f "$d")
        if ! value_ok "$real"; then
            skipped+=("$(display_value "$real") (control characters in name)")
            continue
        fi
        [ -n "${seen_path[$real]:-}" ] && continue
        seen_path[$real]=1
        if [ "$real" = "$AGENT_REAL" ] || [[ "$real" == "$AGENT_REAL/"* ]]; then
            continue # the launcher adds the agent's bin itself
        elif under_home "$real"; then
            if is_protected "$real"; then
                skipped+=("$(tilde "$real") (protected location)")
                continue
            fi
            path_out+=("$(tilde "$real")")
            # A toolchain home brings its own bin/ (mount.tool below).
            in_tool_home "$real" && continue
            [ -z "${seen_ro[$real]:-}" ] && ro+=("$real") && seen_ro[$real]=1
            # Links out of the directory: mount the tool roots they need.
            for link in "$real"/*; do
                [ -L "$link" ] || continue
                target=$(readlink -f "$link") || continue
                if ! value_ok "$target"; then
                    skipped+=("$(display_value "$target") for $(display_value "${link##*/}") (control characters in name)")
                    continue
                fi
                [ -e "$target" ] && under_home "$target" || continue
                [[ "$target" == "$real"/* ]] && continue
                [[ "$target" == "$AGENT_REAL"/* ]] && continue
                in_tool_home "$target" && continue
                root=$(install_root "$target")
                if ! value_ok "$root"; then
                    skipped+=("$(display_value "$root") for $(display_value "${link##*/}") (control characters in name)")
                    continue
                fi
                [ -n "${seen_ro[$root]:-}" ] && continue
                seen_ro[$root]=1
                if is_protected "$root"; then
                    skipped+=("$(tilde "$root") for ${link##*/} (protected location)")
                    continue
                fi
                ro+=("$root")
            done
        elif [ -n "$HOST_HOME_REAL" ] && [[ "$real" == "$HOST_HOME_REAL/"* ]]; then
            skipped+=("$real (host home, hidden)")
        else
            case "$real" in
            /tmp | /tmp/* | /run | /run/* | /var/mnt/* | /var/log/journal/* | /var/lib/systemd/coredump/*)
                skipped+=("$real (hidden in the sandbox)")
                ;;
            *) path_out+=("$real") ;;
            esac
        fi
    done
    [[ " ${path_out[*]} " == *" /usr/bin "* ]] || path_out+=(/usr/bin)
    [[ " ${path_out[*]} " == *" /bin "* ]] || path_out+=(/bin)

    # Variables: what mcp.json/models.json interpolate, and exported API keys.
    for d in "$AGENT_DIR/mcp.json" "$AGENT_DIR/models.json"; do
        [ -f "$d" ] || continue
        while IFS= read -r name; do
            names+=("$name")
        done < <(grep -oE '\$\{[A-Za-z_][A-Za-z0-9_]*\}' "$d" | tr -d '${}' | LC_ALL=C sort -u)
    done
    while IFS= read -r name; do
        names+=("$name")
    done < <(compgen -e | grep -E '_API_(KEY|TOKEN)$' | LC_ALL=C sort)

    # Pi Packages' state directories in the agent dir. What the launcher keeps
    # read-only (AGENT_RO_FORCED) or already makes writable (AGENT_RW_DEFAULT)
    # comes from the launcher itself: an entry it refuses in agent.rw would
    # stop every launch.
    local -A agent_fixed=()
    while IFS= read -r entry; do
        [ -n "$entry" ] && agent_fixed[$entry]=1
    done < <(
        # shellcheck source=bin/pi-guarded
        source "$HELPER_LAUNCHER" && printf '%s\n' "${AGENT_RO_FORCED[@]}" "${AGENT_RW_DEFAULT[@]}"
    )
    [ "${#agent_fixed[@]}" -gt 0 ] || die "cannot read the agent-dir lists of $HELPER_LAUNCHER"
    for entry in "$AGENT_DIR"/*/; do
        [ -d "$entry" ] || continue
        entry="${entry%/}"
        entry="${entry##*/}"
        [ -n "${agent_fixed[$entry]:-}" ] && continue
        [ -L "$AGENT_DIR/$entry" ] && continue
        if value_ok "$entry"; then
            rw_agent+=("$entry")
        else
            skipped+=("$(display_value "$AGENT_DIR/$entry") (control characters in name)")
        fi
    done

    # What the installed Pi packages need in the sandbox (pi-guarded --check
    # explains each line): the agent-dir entries they write, their settings
    # directory in ~/.config and the variables they read.
    #   config.rw: plain preferences the package's own command saves (a model
    #     name, a locale, a mode).
    #   config.ro: settings it only reads, code (rpiv-workflow) or API keys
    #     (rpiv-web-tools; the guard refuses the model reading them).
    local pkgs="$AGENT_DIR/npm/node_modules" spec_pkg spec_name
    local -a cfg_rw=() cfg_ro=()
    has_pkg() { [ -f "$pkgs/$1/package.json" ]; }
    agent_rw_add() {
        [ -L "$AGENT_DIR/$1" ] && return 0
        [[ " ${rw_agent[*]} " == *" $1 "* ]] || rw_agent+=("$1")
    }
    env_if_set() {
        local n
        for n in "$@"; do [ -n "${!n+x}" ] && names+=("$n"); done
        return 0
    }
    if has_pkg pi-memory; then
        agent_rw_add memory
        env_if_set PI_MEMORY_EXIT_SUMMARY PI_MEMORY_EXIT_SUMMARY_MODEL PI_MEMORY_EXIT_SUMMARY_TIMEOUT_MS \
            PI_MEMORY_NO_SEARCH PI_MEMORY_QMD_UPDATE PI_MEMORY_SNAPSHOT PI_MEMORY_SUMMARIZE_TRANSITIONS
        command -v qmd >/dev/null 2>&1 && [ -d "$HOME_REAL/.config/qmd" ] && [ ! -L "$HOME_REAL/.config/qmd" ] &&
            cfg_rw+=(qmd)
    fi
    if has_pkg @tintinweb/pi-subagents; then
        agent_rw_add agent-memory
        agent_rw_add subagents.json
    fi
    if has_pkg pi-powerline-footer; then
        agent_rw_add powerline-footer
        agent_rw_add vibes
        env_if_set POWERLINE_NERD_FONTS
    fi
    for spec in "@juicesharp/rpiv-advisor:rpiv-advisor" "@juicesharp/rpiv-i18n:rpiv-i18n" \
        "@juicesharp/rpiv-pi:rpiv-pi" "@dietrichgebert/ponytail:ponytail"; do
        spec_pkg="${spec%%:*}"
        spec_name="${spec#*:}"
        has_pkg "$spec_pkg" && [ ! -L "$HOME_REAL/.config/$spec_name" ] && cfg_rw+=("$spec_name")
    done
    for spec in "@juicesharp/rpiv-workflow:rpiv-workflow" "@juicesharp/rpiv-todo:rpiv-todo" \
        "@juicesharp/rpiv-ask-user-question:rpiv-ask-user-question" "@juicesharp/rpiv-web-tools:rpiv-web-tools"; do
        spec_pkg="${spec%%:*}"
        spec_name="${spec#*:}"
        has_pkg "$spec_pkg" && [ -d "$HOME_REAL/.config/$spec_name" ] && [ ! -L "$HOME_REAL/.config/$spec_name" ] &&
            cfg_ro+=("$spec_name")
    done
    has_pkg @juicesharp/rpiv-pi && env_if_set RPIV_BASH_TIMEOUT_MS RPIV_LANES_HOTKEY
    has_pkg @juicesharp/rpiv-workflow && env_if_set RPIV_BASH_TIMEOUT_STRIKES
    has_pkg @juicesharp/rpiv-web-tools && env_if_set WEB_SEARCH_PROVIDER SEARXNG_URL OLLAMA_HOST \
        BRAVE_SEARCH_API_KEY BRAVE_API_KEY TAVILY_API_KEY EXA_API_KEY SERPER_API_KEY PERPLEXITY_API_KEY \
        FIRECRAWL_API_KEY JINA_API_KEY YDC_API_KEY YOUCOM_API_KEY SEARXNG_API_KEY OLLAMA_API_KEY
    has_pkg @dietrichgebert/ponytail && env_if_set PONYTAIL_DEFAULT_MODE PONYTAIL_HIDE_STATUS PONYTAIL_MAP \
        PONYTAIL_MAP_CHARS PONYTAIL_QUIET_STARTUP PONYTAIL_SUBAGENT_MATCHER

    printf '# Generated by install.sh on %s; rewritten by every install.\n' "$(date -u +%Y-%m-%dT%H:%MZ)"
    printf '# Do not edit: override or extend it in config (setting.autodetect=false\n'
    printf '# there ignores this file).\n\n'
    printf '# PATH inside the sandbox (from the installing shell).\n'
    joined=$(printf '%s:' "${path_out[@]}")
    printf 'setting.path=%s\n' "${joined%:}"
    printf '\n# Home directories on that PATH and the tool roots their links need.\n'
    # Sorted, a directory comes before what it contains: nested ones are
    # covered already.
    local kept=""
    while IFS= read -r -d '' d; do
        [ -n "$d" ] || continue
        [ -n "$kept" ] && [[ "$d" == "$kept/"* ]] && continue
        kept="$d"
        printf 'mount.ro=%s\n' "$(tilde "$d")"
    done < <(printf '%s\0' "${ro[@]}" | LC_ALL=C sort -z -u)
    printf '\n# Toolchain homes (cargo, go, bun, pnpm store, rustup, uv, pipenv\n'
    printf '# virtualenvs): read-only in the session (what is installed runs).\n'
    printf '# setting.tool_homes=rw in config lets a session download and build into\n'
    printf '# them; their program directories (bin) stay read-only in every mode:\n'
    printf '# install tools there yourself, outside the session.\n'
    for d in "${tools[@]}"; do printf 'mount.tool=%s\n' "$(tilde "$d")"; done
    printf '\n# Variables passed by name from the shell that starts pi-guarded\n'
    printf '# (mcp.json/models.json references and exported *_API_KEY/*_API_TOKEN).\n'
    for name in "${names[@]}"; do
        [ -n "${seen_name[$name]:-}" ] && continue
        seen_name[$name]=1
        value_ok "$name" || continue
        if ! env_name_ok "$name"; then
            printf '# %s refused: it controls the sandbox or the runtime\n' "$name"
        elif [ -n "${!name+x}" ]; then
            printf 'env.pass=%s\n' "$name"
        else
            printf '# %s is not exported in the installing shell (set it, or add it to env)\n' "$name"
            printf 'env.pass=%s\n' "$name"
        fi
    done
    printf '\n# State Pi Packages keep in the agent dir (writable): their directories,\n'
    printf '# and what the installed ones will write (memory, agent-memory, ...).\n'
    for entry in "${rw_agent[@]}"; do
        value_ok "$entry" && printf 'agent.rw=%s\n' "$entry"
    done
    if [ "$((${#cfg_rw[@]} + ${#cfg_ro[@]}))" -gt 0 ]; then
        printf '\n# Settings of the installed Pi packages: one directory of ~/.config each\n'
        printf '# (the rest of ~/.config stays hidden). config.ro=NAME in config makes\n'
        printf '# one read-only again.\n'
        for entry in "${cfg_rw[@]}"; do
            value_ok "$entry" && printf 'config.rw=%s\n' "$entry"
        done
        for entry in "${cfg_ro[@]}"; do
            value_ok "$entry" && printf 'config.ro=%s\n' "$entry"
        done
    fi
    if [ "${#skipped[@]}" -gt 0 ]; then
        printf '\n# Not mounted:\n'
        for d in "${skipped[@]}"; do printf '#   %s\n' "$(display_value "$d")"; done
    fi
    return 0
}

# What step 5 does to settings.json: ok | create | fix
settings_plan() {
    local settings="$AGENT_DIR/settings.json" support="${SUPPORT_DIR:-$SHARE_DIR}"
    if [ ! -f "$settings" ]; then
        echo create
    elif node "$support/ext-agent.mjs" --base "$support/settings.base.json" \
        check "$settings" >/dev/null 2>&1; then
        echo ok
    else
        echo fix
    fi
}

agents_md() {
    cat "$AGENTS_MD_SRC"
}

system_conf() {
    printf '# /opt/pi-guard/system.conf: floors for every pi-guarded session of this\n'
    printf '# toolbox. The user config and --policy may be stricter, never weaker.\n'
    printf '# Written by install.sh --system; root-owned.\n'
    printf 'setting.security_policy=%s\n' "$FLOOR_POLICY"
    # Hardening is always a floor; --git-writable drops only read-only .git.
    [ "$GIT_FLOOR" = true ] && printf 'setting.git_readonly=true\n'
    printf 'setting.git_hardening=true\n'
    [ "$NETWORK_NONE" = true ] && printf 'setting.network=none\n'
    return 0
}

# The guard tree (guard + policies + site.json) into $1, self-tested.
build_guard() {
    local dir="$1" mode
    mkdir -p "$dir/policies"
    cp "$REPO_ROOT"/extensions/pi-security-guard/*.ts "$REPO_ROOT"/extensions/pi-security-guard/*.mjs \
        "$REPO_ROOT"/extensions/pi-security-guard/*.json "$dir/"
    cp "$REPO_ROOT"/policies/{unsafe-tool-patterns,prompt-injection-patterns,allow-patterns}.json \
        "$REPO_ROOT/policies/VERSION" "$dir/policies/"
    site_json >"$dir/site.json"
    for mode in strict balanced off; do
        PI_DOCKERIZED_POLICY="$mode" PI_DOCKERIZED_TEST="" node "$dir/selftest.mjs" ||
            die "the guard self-test failed in $mode mode; nothing installed"
    done
}

site_summary() {
    node "$1/selftest.mjs" --site | node -e '
        let s = "";
        process.stdin.on("data", (d) => (s += d)).on("end", () => {
            const j = JSON.parse(s);
            console.log(`home ${[j.agentHome, ...j.agentHomeAliases].join(", ")}; policy floor ${j.minPolicy}; git hardening floor ${j.gitHardening}`);
        });'
}

# A link at $1 to $2, replacing a link or (with $3=force) a file there.
link_to() {
    local at="$1" target="$2"
    if [ -L "$at" ] || [ ! -e "$at" ] || [ "${3:-}" = force ]; then
        rm -f "$at"
        ln -s "$target" "$at"
        return 0
    fi
    return 1
}

# --- print the detection (autoinstall.sh --diff) ---------------------------------------
if [ "$PRINT_AUTO_CONF" = true ]; then
    detect_auto_conf
    exit 0
fi

# --- dry run -------------------------------------------------------------------------
if [ "$DRY_RUN" = true ]; then
    info "agent dir:  $AGENT_DIR"
    if [ "$SYSTEM" = true ]; then
        info "install:    system, $SYSTEM_DIR (root-owned; sudo asks for the password)"
        info "system.conf:"
        system_conf | sed 's/^/    /'
    else
        info "install:    user, $GUARD_DIR"
        [ -e "$SYSTEM_DIR/system.conf" ] && warn "$SYSTEM_DIR exists and takes precedence over a user install"
    fi
    info "site.json:"
    site_json | sed 's/^/    /'
    info "auto.conf:"
    detect_auto_conf | sed 's/^/    /'
    case "$(settings_plan)" in
    ok) info "settings.json: holds the security keys" ;;
    create) info "settings.json: missing; would be created with the security keys" ;;
    fix)
        if [ "$ENFORCE_SETTINGS" = true ]; then
            info "settings.json: would be fixed (backup in settings.json.bak):"
        else
            info "settings.json: needs --enforce-settings:"
        fi
        node "$SHARE_DIR/ext-agent.mjs" --base "$SHARE_DIR/settings.base.json" \
            check "$AGENT_DIR/settings.json" 2>&1 | sed 's/^/    /' || true
        ;;
    esac
    if [ -e "$AGENT_DIR/AGENTS.md" ] && [ "$FORCE_AGENTS" = false ]; then
        info "AGENTS.md: exists, kept for a plain pi (--force-agents replaces it)"
    fi
    info "dry run: nothing written"
    exit 0
fi

umask 022
mkdir -p "$AGENT_DIR/extensions" "$BIN_DIR"
# Scratch space in the toolbox home, never the /tmp a toolbox shares with the
# host.
CACHE_DIR="$HOME_REAL/.cache/pi-guard"
mkdir -p "$CACHE_DIR"
chmod 700 "$CACHE_DIR"

if [ "$SYSTEM" = true ]; then
    # --- 1s. stage everything as the user, self-test it, hand it to root ------
    # Only from a checkout that is exactly its last commit (root_step_check).
    root_step_early install
    # Snapshot the config template before sudo: after the root step no user
    # side file is read from the checkout again.
    config_template=$(mktemp "$CACHE_DIR/config.XXXXXX")
    install -m 0600 "$SHARE_DIR/config.example" "$config_template"
    CLEANUP_PATHS+=("$config_template")
    stage=$(mktemp -d "$CACHE_DIR/stage.XXXXXX")
    CLEANUP_PATHS+=("$stage" "$stage.sha256")
    build_guard "$stage/guard"
    mkdir "$stage/bin"
    install -m 0755 "$LAUNCHER" "$stage/bin/pi-guarded"
    install -m 0644 "$SHARE_DIR/ext-agent.mjs" "$stage/ext-agent.mjs"
    install -m 0644 "$SHARE_DIR/settings.base.json" "$stage/settings.base.json"
    agents_md >"$stage/AGENTS.md"
    system_conf >"$stage/system.conf"
    # What root must find in its copy (install-system.sh check_digests).
    # Written next to the stage first, so the list does not name itself.
    (cd "$stage" && find . -type f -printf '%P\n' | LC_ALL=C sort | xargs -d '\n' sha256sum) >"$stage.sha256"
    mv "$stage.sha256" "$stage/stage.sha256"
    chmod -R a+rX "$stage"
    verify_staged_root_step "$stage" "$config_template"
    run_system install "$stage"
    if [ "$SYSTEM_TEST" != true ] || [ "${PI_GUARD_TEST_ROOT_STEP:-}" = 1 ]; then
        # Re-check the checkout after the sudo step: post-root work reads only
        # root-owned installed copies, never mutable checkout files.
        root_step_check
    fi
    rm -rf "$stage"
    # The root-owned copy must pass its self-test as this user, too.
    PI_DOCKERIZED_TEST="" node "$SYSTEM_DIR/guard/selftest.mjs" ||
        die "the guard in $SYSTEM_DIR failed its self-test"
    info "guard $(node "$SYSTEM_DIR/guard/selftest.mjs" --version) installed in $SYSTEM_DIR"
    info "  $(site_summary "$SYSTEM_DIR/guard")"
    SUPPORT_DIR="$SYSTEM_DIR"
    HELPER_LAUNCHER="$SYSTEM_DIR/bin/pi-guarded"
    AGENTS_MD_SRC="$SYSTEM_DIR/AGENTS.md"
    CONFIG_TEMPLATE="$config_template"

    # --- 2s. the user side: links only (a user-mode install is replaced) ------
    # The old user side is moved aside and put back if a link cannot be made:
    # it is removed only after the system links are in place.
    replace_with_link "$GUARD_DIR" "$SYSTEM_DIR/guard" ||
        die "cannot link $GUARD_DIR to $SYSTEM_DIR/guard"
    replace_with_link "$BIN_DIR/pi-guarded" "$SYSTEM_DIR/bin/pi-guarded" ||
        die "cannot link $BIN_DIR/pi-guarded to $SYSTEM_DIR/bin/pi-guarded"
    rm -rf -- "$DATA_DIR"
    info "linked: $GUARD_DIR and $BIN_DIR/pi-guarded -> $SYSTEM_DIR"
else
    # --- 1. the guard (staged, checked, then swapped in) ---------------------------
    [ -e "$SYSTEM_DIR/system.conf" ] &&
        warn "$SYSTEM_DIR exists: pi-guarded keeps using it; this user install only serves a plain pi"
    stage=$(mktemp -d "$AGENT_DIR/extensions/.pi-security-guard.XXXXXX")
    CLEANUP_PATHS+=("$stage")
    build_guard "$stage"
    chmod -R a-w "$stage"
    swap_in_tree "$stage" "$GUARD_DIR" || die "cannot install the guard in $GUARD_DIR"
    rm -rf -- "$DATA_DIR"
    mkdir -p "$DATA_DIR"
    (cd "$GUARD_DIR" && find . -type f -printf '%P\n' | LC_ALL=C sort | xargs -d '\n' sha256sum) \
        >"$DATA_DIR/manifest.sha256"
    info "guard $(node "$GUARD_DIR/selftest.mjs" --version) installed in $GUARD_DIR"
    info "  $(site_summary "$GUARD_DIR")"

    # --- 2. support files and the launcher -----------------------------------------
    install -m 0644 "$SHARE_DIR/ext-agent.mjs" "$DATA_DIR/ext-agent.mjs"
    install -m 0644 "$SHARE_DIR/settings.base.json" "$DATA_DIR/settings.base.json"
    (cd "$DATA_DIR" && sha256sum ext-agent.mjs settings.base.json) >"$DATA_DIR/support.sha256"
    chmod 0644 "$DATA_DIR/support.sha256"
    rm -f "$BIN_DIR/pi-guarded"
    install -m 0755 "$LAUNCHER" "$BIN_DIR/pi-guarded"
    info "launcher installed: $BIN_DIR/pi-guarded"
    SUPPORT_DIR="$DATA_DIR"
fi
case ":$PATH:" in
*":$BIN_DIR:"* | *":$HOME_REAL/.local/bin:"*) ;;
*) warn "$BIN_DIR is not on PATH" ;;
esac

# --- 3. config: auto.conf (rewritten), config and env (created once) ------------
mkdir -p "$CONFIG_DIR"
chmod 700 "$CONFIG_DIR"
auto_tmp=$(mktemp "$CONFIG_DIR/.auto.conf.XXXXXX")
detect_auto_conf >"$auto_tmp"
chmod 600 "$auto_tmp"
mv "$auto_tmp" "$CONFIG_DIR/auto.conf"
info "detected: $(grep -c '^mount.ro=' "$CONFIG_DIR/auto.conf") read-only mounts, $(grep -c '^env.pass=' "$CONFIG_DIR/auto.conf") variables, $(grep -c '^agent.rw=' "$CONFIG_DIR/auto.conf") package state dirs ($CONFIG_DIR/auto.conf)"
if [ ! -f "$CONFIG_DIR/config" ]; then
    install -m 0600 "$CONFIG_TEMPLATE" "$CONFIG_DIR/config"
    info "config written: $CONFIG_DIR/config"
fi
if [ "$SYSTEM" = true ]; then
    rm -f -- "$config_template"
fi
if [ ! -f "$CONFIG_DIR/env" ]; then
    (
        umask 077
        printf '# KEY=VALUE secrets for pi-guarded sessions (one per line; quotes optional, nothing expanded).\n' >"$CONFIG_DIR/env"
    )
fi

# A first backup of $1 kept as $1.bak: an existing backup (an older version)
# is never overwritten, so the original text stays recoverable.
backup_file() {
    if [ -e "$1" ] && [ ! -e "$1.bak" ] && [ ! -L "$1.bak" ]; then
        cp -p -- "$1" "$1.bak"
    fi
    return 0
}

# --- 4. AGENTS.md (a plain pi reads this one; pi-guarded binds its own) --------
if [ "$SYSTEM" = true ]; then
    if [ "$(readlink "$AGENT_DIR/AGENTS.md" 2>/dev/null)" = "$SYSTEM_DIR/AGENTS.md" ]; then
        :
    elif [ ! -e "$AGENT_DIR/AGENTS.md" ] || [ "$FORCE_AGENTS" = true ] ||
        agents_md | cmp -s - "$AGENT_DIR/AGENTS.md"; then
        [ -f "$AGENT_DIR/AGENTS.md" ] && [ ! -L "$AGENT_DIR/AGENTS.md" ] &&
            backup_file "$AGENT_DIR/AGENTS.md"
        link_to "$AGENT_DIR/AGENTS.md" "$SYSTEM_DIR/AGENTS.md" force
        info "linked: $AGENT_DIR/AGENTS.md -> $SYSTEM_DIR/AGENTS.md"
    else
        warn "$AGENT_DIR/AGENTS.md is yours and was kept for a plain pi (pi-guarded uses $SYSTEM_DIR/AGENTS.md); --force-agents links it"
    fi
elif [ ! -e "$AGENT_DIR/AGENTS.md" ] || [ "$FORCE_AGENTS" = true ]; then
    backup_file "$AGENT_DIR/AGENTS.md"
    rm -f "$AGENT_DIR/AGENTS.md"
    agents_md >"$AGENT_DIR/AGENTS.md"
    info "sandbox rules written: $AGENT_DIR/AGENTS.md"
elif ! agents_md | cmp -s - "$AGENT_DIR/AGENTS.md"; then
    warn "$AGENT_DIR/AGENTS.md exists and was kept; --force-agents replaces it (with a backup)"
fi

# --- 5. settings -----------------------------------------------------------------------
settings="$AGENT_DIR/settings.json"
ext_agent=(node "$SUPPORT_DIR/ext-agent.mjs" --base "$SUPPORT_DIR/settings.base.json")
case "$(settings_plan)" in
create)
    "${ext_agent[@]}" seed "$AGENT_DIR" >/dev/null
    info "settings.json created with the security keys"
    ;;
fix)
    if [ "$ENFORCE_SETTINGS" = true ]; then
        backup_file "$settings"
        "${ext_agent[@]}" enforce "$AGENT_DIR" >/dev/null
        info "settings.json now holds the security keys (first backup kept: $settings.bak)"
    else
        "${ext_agent[@]}" check "$settings" || true
        warn "pi-guarded refuses to start with these settings; rerun with --enforce-settings"
    fi
    ;;
esac

# --- 6. verify: the launcher's preflight and Pi itself, in an empty project ------
if [ "$(settings_plan)" = ok ]; then
    verify_dir=$(mktemp -d "$CACHE_DIR/verify.XXXXXX")
    verify_log="$CACHE_DIR/verify.log"
    # The preflight plus the end-to-end check: the installed Pi loads this
    # guard and sends its tool calls through it.
    if (cd "$verify_dir" && "$BIN_DIR/pi-guarded" --check >"$verify_log" 2>&1 </dev/null); then
        if grep -q 'end-to-end check passed' "$verify_log"; then
            info "verified: the installed Pi sends its tool calls through the guard"
        fi
    else
        warn "pi-guarded --check failed:"
        show_log_problems 'ERROR|WARNING|FAIL|STOP' "$verify_log"
    fi
    if version=$(cd "$verify_dir" && "$BIN_DIR/pi-guarded" --version 2>"$verify_log" </dev/null); then
        info "verified: Pi ${version##* } starts in the sandbox with the guard"
    else
        warn "pi-guarded could not start Pi:"
        show_log_problems 'ERROR|WARNING' "$verify_log"
    fi
    rm -f "$verify_log"
    rmdir "$verify_dir" 2>/dev/null || true
fi
info "done. In a project: 'pi-guarded --check', then 'pi-guarded'."
