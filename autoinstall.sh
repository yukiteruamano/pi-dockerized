#!/bin/bash
set -e # Exit on first error

# autoinstall.sh — the guided front end of install.sh. It checks what an
# install needs, asks what it does not know, shows the install.sh command and
# runs it; --diff compares your configuration with the defaults. It installs
# nothing itself: install.sh does, and install-system.sh stays the only root
# step. `autoinstall.sh --help` lists every option.

# First thing, builtins only: the launcher's clean PATH (as install.sh).
AUTO_HERE="${BASH_SOURCE[0]%/*}"
[ "$AUTO_HERE" != "${BASH_SOURCE[0]}" ] || AUTO_HERE=.
if [ -f "$AUTO_HERE/bin/pi-guarded" ]; then
    # Read-only commands (--diff, --check) source the installed launcher when
    # there is one, not the checkout's copy a session may have edited.
    AUTO_LAUNCHER="$AUTO_HERE/bin/pi-guarded"
    case " $* " in
    *" --diff "* | *" --check "*)
        AUTO_SYS=/opt/pi-guard
        if [ "${PI_DOCKERIZED_TEST:-}" = 1 ] && [ -n "${PI_GUARD_SYSTEM_DIR:-}" ] && [ "${EUID:-0}" != 0 ]; then
            AUTO_SYS="$PI_GUARD_SYSTEM_DIR"
        fi
        if [ -f "$AUTO_SYS/bin/pi-guarded" ]; then
            AUTO_LAUNCHER="$AUTO_SYS/bin/pi-guarded"
        elif [ -f "$HOME/.local/bin/pi-guarded" ]; then
            AUTO_LAUNCHER="$HOME/.local/bin/pi-guarded"
        fi
        ;;
    esac
    # shellcheck source=bin/pi-guarded
    PI_GUARD_PATH_ONLY=1 source "$AUTO_LAUNCHER"
else
    printf '[autoinstall] ERROR: run autoinstall.sh from its checkout (no bin/pi-guarded next to it)\n' >&2
    exit 3
fi

REPO_ROOT="$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")" && pwd)"
INSTALLER="$REPO_ROOT/install.sh"
LAUNCHER="$REPO_ROOT/bin/pi-guarded"
SHARE_DIR="$REPO_ROOT/share"
TEMPLATE="$SHARE_DIR/config.example"
REPO_GUARD="$REPO_ROOT/extensions/pi-security-guard"

AGENT_DIR="${PI_CODING_AGENT_DIR:-$HOME/.pi/agent}"
GUARD_DIR="$AGENT_DIR/extensions/pi-security-guard"
DATA_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/pi-guard"
CONFIG_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/pi-guard"
BIN_DIR="$HOME/.local/bin"
HOME_REAL=$(readlink -f "$HOME")
SYSTEM_DIR=/opt/pi-guard
# Test seam, as in install.sh and the launcher: never honored for root.
SYSTEM_TEST=false
if [ "${PI_DOCKERIZED_TEST:-}" = 1 ] && [ -n "${PI_GUARD_SYSTEM_DIR:-}" ] && [ "$(id -u)" != 0 ]; then
    SYSTEM_DIR="$PI_GUARD_SYSTEM_DIR"
    SYSTEM_TEST=true
fi

E_DIFF=1
E_USAGE=2
E_PREREQ=3
NODE_MIN=22

BOLD="" DIM="" RED="" GREEN="" YELLOW="" CYAN="" RESET=""
info() { printf '[autoinstall] %s\n' "$*"; }
warn() { printf '[autoinstall] WARNING: %s\n' "$*" >&2; }
die() {
    printf '[autoinstall] ERROR: %s\n' "$*" >&2
    exit 1
}
usage_error() {
    printf '[autoinstall] ERROR: %s\n' "$*" >&2
    printf 'Try: autoinstall.sh --help\n' >&2
    exit "$E_USAGE"
}

usage() {
    cat <<'EOF'
Usage: autoinstall.sh [--system | --user] [OPTIONS]
       autoinstall.sh --diff
       autoinstall.sh [--system] --check
       autoinstall.sh --help

Installs pi-guarded (the pi-security-guard extension and the sandbox
launcher) for the Pi of this toolbox, through install.sh. Run it as your
user, from the shell you start Pi from: the PATH and the exported variables
are detected there. Without arguments, in a terminal, it asks what it needs
and shows the command before running it.

Where to install
  --system            Into /opt/pi-guard, root-owned (recommended): a session
                      cannot change the guard. The one root step runs
                      through sudo, which asks for your password.
  --user              User-owned under your home, no root.
  (neither)           The mode that is installed; asks when there is none.

What to do
  (default)           Install, or update an install: the guard, the launcher
                      and auto.conf (detected again). Your config and env
                      file are created once and then kept.
  --dry-run           Detect and check, show what would be written. Writes
                      nothing.
  --uninstall         Remove the guard, the launcher and auto.conf (with
                      --system also /opt/pi-guard). Keeps your config, env
                      file, AGENTS.md and settings.json.
  --diff              Compare ~/.config/pi-guard (config, auto.conf, env,
                      allow.json) and the installed guard with the defaults
                      of this checkout: what is missing, what the launcher
                      refuses, what a reinstall would change. A report only:
                      nothing is written and no value of the env file is
                      ever shown. Changes are yours to make by hand.
  --check             Verify the installed guard (install.sh --check):
                      ownership and lock, manifest, self-test, links,
                      settings, and every file against this checkout.
                      Changes nothing; exit 1 on any problem.

System floors (with --system; the user config cannot lower them)
  --policy MODE       strict | balanced | off (default: balanced)
  --git-writable      Do not force a read-only .git: the user config decides
                      (setting.git_readonly=false).
  --network-none      No network in any session.

Pi settings and rules
  --enforce-settings  Write the security keys into ~/.pi/agent/settings.json
                      (a backup is kept) and drop the keys that run commands
                      or load code.
  --force-agents      Replace ~/.pi/agent/AGENTS.md with the sandbox rules.

Other
  -y, --yes           Do not ask for confirmation.
  --no-color          Plain output (also when NO_COLOR is set).
  -h, --help          This help.

Examples
  ./autoinstall.sh                       guided install
  ./autoinstall.sh --system              install or update, system mode
  ./autoinstall.sh --system --policy strict --network-none
  ./autoinstall.sh --user --dry-run      what a user install would do
  ./autoinstall.sh --diff                what my config lacks or must update
  ./autoinstall.sh --system --uninstall

Exit status
  0   done; --diff: nothing to add or update
  1   --diff: something is missing, refused or outdated
  2   wrong usage
  3   a prerequisite is missing
  Any other status is install.sh's own.

Files (see docs/INSTALL.md)
  ~/.config/pi-guard/config      yours: settings, mounts, variables by name
  ~/.config/pi-guard/auto.conf   detected, rewritten by every install
  ~/.config/pi-guard/env         yours: KEY=VALUE secrets for the session
  ~/.config/pi-guard/allow.json  yours, optional: extra allow rules
  share/config.example           the template and the default of every key
EOF
}

# --- options -------------------------------------------------------------------
MODE=""
ACTION=install
DRY_RUN=false
ASSUME_YES=false
COLOR=true
FLOOR_POLICY=""
GIT_WRITABLE=false
NETWORK_NONE=false
ENFORCE_SETTINGS=false
FORCE_AGENTS=false
GUIDED=false
[ $# -eq 0 ] && GUIDED=true
while [ $# -gt 0 ]; do
    case "$1" in
    --system)
        [ "$MODE" = user ] && usage_error "--system and --user exclude each other"
        MODE=system
        ;;
    --user)
        [ "$MODE" = system ] && usage_error "--system and --user exclude each other"
        MODE=user
        ;;
    --policy | --policy=*)
        if [ "$1" = --policy ]; then
            [ $# -ge 2 ] || usage_error "--policy needs strict, balanced or off"
            shift
            FLOOR_POLICY="$1"
        else
            FLOOR_POLICY="${1#--policy=}"
        fi
        case "$FLOOR_POLICY" in
        strict | balanced | off) ;;
        none) FLOOR_POLICY=off ;; # the sibling's name for the same mode
        *) usage_error "--policy needs strict, balanced, off or none" ;;
        esac
        ;;
    --git-writable) GIT_WRITABLE=true ;;
    --network-none) NETWORK_NONE=true ;;
    --enforce-settings) ENFORCE_SETTINGS=true ;;
    --force-agents) FORCE_AGENTS=true ;;
    --dry-run) DRY_RUN=true ;;
    --uninstall)
        [ "$ACTION" = diff ] && usage_error "--diff and --uninstall exclude each other"
        [ "$ACTION" = check ] && usage_error "--check and --uninstall exclude each other"
        ACTION=uninstall
        ;;
    --diff)
        [ "$ACTION" = uninstall ] && usage_error "--diff and --uninstall exclude each other"
        [ "$ACTION" = check ] && usage_error "--diff and --check exclude each other"
        ACTION="diff"
        ;;
    --check)
        [ "$ACTION" = install ] || usage_error "--check excludes --diff and --uninstall"
        ACTION=check
        ;;
    -y | --yes) ASSUME_YES=true ;;
    --no-color) COLOR=false ;;
    -h | --help)
        usage
        exit 0
        ;;
    *) usage_error "unknown option: $1" ;;
    esac
    shift
done

if [ "$COLOR" = true ] && [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then
    BOLD=$'\e[1m' DIM=$'\e[2m' RED=$'\e[31m' GREEN=$'\e[32m' YELLOW=$'\e[33m' CYAN=$'\e[36m' RESET=$'\e[0m'
fi

# --- helpers -------------------------------------------------------------------
# $1 with the home written as ~, for display. The launcher and the installer
# print canonical paths (HOME_REAL) while this script's own paths start at
# $HOME: both spellings abbreviate to ~.
tilde() {
    case "$1" in
    "$HOME_REAL") printf '%s' '~' ;;
    "$HOME_REAL"/*) printf '%s/%s' '~' "${1#"$HOME_REAL"/}" ;;
    "$HOME") printf '%s' '~' ;;
    "$HOME"/*) printf '%s/%s' '~' "${1#"$HOME"/}" ;;
    *) printf '%s' "$1" ;;
    esac
}
# shellcheck disable=SC2088 # a literal ~ of a config value, expanded here
expand_home() {
    case "$1" in
    "~") printf '%s' "$HOME" ;;
    "~/"*) printf '%s/%s' "$HOME" "${1#\~/}" ;;
    *) printf '%s' "$1" ;;
    esac
}
trim() {
    local s="$1"
    s="${s#"${s%%[![:space:]]*}"}"
    printf '%s' "${s%"${s##*[![:space:]]}"}"
}
# Installed copies for read-only reports (--diff): run or source these, not
# checkout files a sandboxed session may have edited. Falls back to the
# checkout only when nothing is installed (a first --diff).
installed_launcher() {
    if [ -f "$SYSTEM_DIR/bin/pi-guarded" ]; then
        printf '%s' "$SYSTEM_DIR/bin/pi-guarded"
    elif [ -f "$BIN_DIR/pi-guarded" ]; then
        printf '%s' "$BIN_DIR/pi-guarded"
    else
        printf '%s' "$LAUNCHER"
    fi
}
installed_guard() {
    if [ -f "$SYSTEM_DIR/guard/policy.mjs" ]; then
        printf '%s' "$SYSTEM_DIR/guard"
    elif [ -f "$GUARD_DIR/policy.mjs" ] && [ ! -L "$GUARD_DIR" ]; then
        printf '%s' "$GUARD_DIR"
    else
        printf '%s' "$REPO_GUARD"
    fi
}
installed_support() {
    if [ -f "$SYSTEM_DIR/ext-agent.mjs" ] && [ -f "$SYSTEM_DIR/settings.base.json" ]; then
        printf '%s' "$SYSTEM_DIR"
    elif [ -f "$DATA_DIR/ext-agent.mjs" ] && [ -f "$DATA_DIR/settings.base.json" ]; then
        printf '%s' "$DATA_DIR"
    else
        printf '%s' "$SHARE_DIR"
    fi
}
# The guard version the checkout declares, read from policy.mjs (never run).
checkout_guard_version() {
    local v=""
    if [ -f "$REPO_GUARD/policy.mjs" ]; then
        v=$(grep -m1 -oE 'export[[:space:]]+const[[:space:]]+GUARD_VERSION[[:space:]]*=[[:space:]]*[0-9]+' \
            "$REPO_GUARD/policy.mjs" 2>/dev/null || true)
        v="${v##*=}"
        v="${v//[[:space:]]/}"
    fi
    printf '%s' "$v"
}
# Questions need someone to answer them. Test seam (tests/pi-guarded.test.sh
# feeds the answers on stdin): only with PI_DOCKERIZED_TEST=1.
on_terminal() {
    if [ "${PI_DOCKERIZED_TEST:-}" = 1 ] && [ "${PI_GUARD_ASSUME_TTY:-}" = 1 ]; then return 0; fi
    [ -t 0 ] && [ -t 1 ]
}

# The mode an earlier install left: system | user | none.
installed_mode() {
    if [ -e "$SYSTEM_DIR/system.conf" ]; then
        echo system
    elif [ -e "$GUARD_DIR/selftest.mjs" ] && [ ! -L "$GUARD_DIR" ]; then
        echo user
    else
        echo none
    fi
}

# Usage: ask_yes_no <question> <default: y|n>
ask_yes_no() {
    local answer hint="[y/N]"
    [ "$2" = y ] && hint="[Y/n]"
    while true; do
        printf '%s %s ' "$1" "$hint" >&2
        # No input left (a closed or exhausted stdin) is no consent: no.
        IFS= read -r answer || {
            printf '\n' >&2
            return 1
        }
        case "${answer,,}" in
        "") [ "$2" = y ] && return 0 || return 1 ;;
        y | yes) return 0 ;;
        n | no) return 1 ;;
        *) printf '  answer y or n\n' >&2 ;;
        esac
    done
}

# Usage: ask_choice <question> <default> <choice>...   (prints the choice)
ask_choice() {
    local question="$1" default="$2" answer choice
    shift 2
    while true; do
        printf '%s (%s) [%s] ' "$question" "$(
            IFS=/
            printf '%s' "$*"
        )" "$default" >&2
        IFS= read -r answer || answer=""
        answer=$(trim "${answer,,}")
        [ -n "$answer" ] || answer="$default"
        for choice in "$@"; do
            if [ "$answer" = "$choice" ]; then
                printf '%s' "$choice"
                return 0
            fi
        done
        printf '  answer one of: %s\n' "$*" >&2
    done
}

# What ext-agent.mjs says of settings.json: ok | create | fix | unknown.
settings_state() {
    local settings="$AGENT_DIR/settings.json" support
    if ! command -v node >/dev/null 2>&1; then
        echo unknown
    elif [ ! -f "$settings" ]; then
        echo create
    else
        support=$(installed_support)
        if node "$support/ext-agent.mjs" --base "$support/settings.base.json" check "$settings" >/dev/null 2>&1; then
            echo ok
        else
            echo fix
        fi
    fi
}

# The floors of the installed system.conf, as "policy git_readonly network":
# read with the launcher's own parser, so blanks, `none` and `host` mean the
# same here as in the launcher and in install.sh --check.
installed_floors() {
    local file="$SYSTEM_DIR/system.conf" launcher lines line key value
    local policy=balanced git=false network=host
    [ -f "$file" ] || return 1
    launcher=$(installed_launcher)
    lines=$(bash -c 'source "$1" && system_conf_floors "$2"' _ "$launcher" "$file") || return 1
    while IFS= read -r line; do
        key="${line%%=*}"
        value="${line#*=}"
        case "$key" in
        setting.security_policy) policy="$value" ;;
        setting.git_readonly) if [ "$value" = true ]; then git=true; fi ;;
        setting.network) network="$value" ;;
        esac
    done <<<"$lines"
    printf '%s %s %s' "$policy" "$git" "$network"
}

# --- prerequisites -------------------------------------------------------------
# One line per requirement; all of them are checked before giving up, so one
# run says everything that is missing.
PREREQ_MISSING=0
check_line() { # check_line <ok|warn|missing> <what> [<how to fix>]
    case "$1" in
    ok) printf '  %sok%s       %s\n' "$GREEN" "$RESET" "$2" ;;
    warn) printf '  %swarning%s  %s\n             %s\n' "$YELLOW" "$RESET" "$2" "$3" ;;
    missing)
        PREREQ_MISSING=$((PREREQ_MISSING + 1))
        printf '  %smissing%s  %s\n             %s\n' "$RED" "$RESET" "$2" "$3"
        ;;
    esac
}
preflight() {
    local tool major version
    printf '%sWhat the install needs%s\n' "$BOLD" "$RESET"
    if [ "$(id -u)" = 0 ]; then
        check_line warn "running as root" "run it as the user who starts Pi: the install goes into that user's home"
    fi
    if command -v node >/dev/null 2>&1; then
        version=$(node --version 2>/dev/null || true)
        major="${version#v}"
        major="${major%%.*}"
        if [[ "$major" =~ ^[0-9]+$ ]] && [ "$major" -lt "$NODE_MIN" ]; then
            check_line warn "node $version" "the guard is tested with Node $NODE_MIN and later"
        else
            check_line ok "node $version"
        fi
    else
        check_line missing "node" "Pi needs it too: install Node.js $NODE_MIN or later in the toolbox"
    fi
    if ! command -v bwrap >/dev/null 2>&1; then
        check_line missing "bwrap" "install bubblewrap in the toolbox (Fedora: sudo dnf install bubblewrap)"
    elif bwrap --ro-bind / / --unshare-user true 2>/dev/null; then
        check_line ok "bwrap can create a sandbox"
    else
        check_line missing "bwrap cannot create a sandbox here" "user namespaces are disabled: enable them for this toolbox"
    fi
    for tool in sha256sum timeout find getent; do
        command -v "$tool" >/dev/null 2>&1 ||
            check_line missing "$tool" "install coreutils, findutils and glibc-common in the toolbox"
    done
    command -v git >/dev/null 2>&1 ||
        check_line missing "git" "the launcher and the session need it: install git in the toolbox"
    if [ ! -d "$AGENT_DIR" ]; then
        check_line missing "Pi agent dir $(tilde "$AGENT_DIR")" "install Pi and run it once first"
    elif [ ! -x "$AGENT_DIR/bin/pi" ]; then
        check_line missing "managed Pi $(tilde "$AGENT_DIR/bin/pi")" "pi-guarded runs that one: install Pi with its own installer"
    else
        check_line ok "Pi in $(tilde "$AGENT_DIR")"
    fi
    if [ "$MODE" = system ] && [ "$SYSTEM_TEST" = false ]; then
        if command -v sudo >/dev/null 2>&1; then
            check_line ok "sudo (asks for your password at the root step)"
        else
            check_line missing "sudo" "needed for --system; use --user for an install without root"
        fi
    fi
    case ":$PATH:" in
    *":$BIN_DIR:"*) check_line ok "$(tilde "$BIN_DIR") is on PATH" ;;
    *) check_line warn "$(tilde "$BIN_DIR") is not on PATH" "add it to your PATH to start pi-guarded by name" ;;
    esac
    if [ "$PREREQ_MISSING" -gt 0 ]; then
        printf '\n' >&2
        printf '[autoinstall] ERROR: %s requirement(s) missing: nothing was installed\n' "$PREREQ_MISSING" >&2
        exit "$E_PREREQ"
    fi
    printf '\n'
}

# --- --diff: the report --------------------------------------------------------
declare -A DEFAULTS=() KNOWN=() IS_LIST=()
# What a config file holds, filled by scan_config: U_* the user's, T_* the
# template's.
# shellcheck disable=SC2034 # filled and read through scan_config's namerefs
declare -A U_ACTIVE=() U_COMMENT=() U_LINE=() U_COUNT=() U_SET_AT=()
# shellcheck disable=SC2034
declare -A T_ACTIVE=() T_COMMENT=() T_LINE=() T_COUNT=() T_SET_AT=()
SETTING_KEYS=()
LIST_KEYS=()
SUMMARY=()
TODO=0 # what is missing, refused or outdated: the report's exit status

# The launcher is the source of the defaults and of the accepted keys.
load_defaults() {
    local line key launcher
    launcher=$(installed_launcher)
    while IFS= read -r line; do
        case "$line" in
        list:*)
            key="${line#list:}"
            LIST_KEYS+=("$key")
            IS_LIST[$key]=1
            ;;
        *=*)
            key="${line%%=*}"
            SETTING_KEYS+=("$key")
            DEFAULTS[$key]="${line#*=}"
            ;;
        *) continue ;;
        esac
        KNOWN[$key]=1
    done < <(
        # shellcheck source=bin/pi-guarded
        source "$launcher" && setting_defaults && printf 'list:%s\n' "${CONFIG_LIST_KEYS[@]}"
    )
    [ "${#SETTING_KEYS[@]}" -gt 0 ] || die "cannot read the defaults of $launcher"
}

# The keys a config file sets (last value and its line, number of lines) and
# the ones it only shows in a comment (`# key=value`), with the line of the
# first mention.
# Usage: scan_config <file> <U|T>
scan_config() {
    local file="$1" line key lineno=0
    # shellcheck disable=SC2034 # the arrays above
    local -n active_ref="$2_ACTIVE" comment_ref="$2_COMMENT" line_ref="$2_LINE" count_ref="$2_COUNT" set_ref="$2_SET_AT"
    while IFS= read -r line || [ -n "$line" ]; do
        lineno=$((lineno + 1))
        line="${line%$'\r'}"
        if [[ "$line" =~ ^[[:space:]]*#[[:space:]]*([a-z]+(\.[a-z_]+)?)=(.*)$ ]]; then
            key="${BASH_REMATCH[1]}"
            [ -n "${KNOWN[$key]:-}" ] || continue
            [ -n "${comment_ref[$key]+x}" ] || comment_ref[$key]=$(trim "${BASH_REMATCH[3]}")
        elif [[ "$line" =~ ^[[:space:]]*([a-z]+(\.[a-z_]+)?)[[:space:]]*=(.*)$ ]]; then
            key="${BASH_REMATCH[1]}"
            [ -n "${KNOWN[$key]:-}" ] || continue
            # shellcheck disable=SC2034
            active_ref[$key]=$(trim "${BASH_REMATCH[3]}")
            count_ref[$key]=$((${count_ref[$key]:-0} + 1))
            # shellcheck disable=SC2034
            set_ref[$key]=$lineno
        else
            continue
        fi
        [ -n "${line_ref[$key]:-}" ] || line_ref[$key]=$lineno
    done <"$file"
}

# The policy the user's configuration runs with: its own setting, raised to
# the installed system floor (off < balanced < strict).
configured_policy() {
    local policy="${U_ACTIVE[setting.security_policy]:-balanced}" floor="" floors
    [ "$policy" = none ] && policy=off
    if floors=$(installed_floors); then floor="${floors%% *}"; fi
    case "$floor:$policy" in
    strict:*) policy=strict ;;
    balanced:off) policy=balanced ;;
    esac
    printf '%s' "$policy"
}

# True when two values of setting $1 mean the same.
same_value() {
    local a="$2" b="$3"
    case "$1" in
    setting.env_file)
        a=$(expand_home "$a")
        b=$(expand_home "$b")
        ;;
    setting.security_policy)
        [ "$a" = none ] && a=off
        [ "$b" = none ] && b=off
        ;;
    esac
    [ "$a" = "$b" ]
}

# What the launcher refuses in a config file (its own config_file_problems:
# the parser's "LINE: message" lines without the file name, then the env.pass,
# agent.rw and agent.tmp entries refused after parsing): every line in one
# call, not only the first. The launcher's report-and-read-on reader is used
# as is, never a copy shadowing its die().
config_problems() {
    local file="$1" launcher
    launcher=$(installed_launcher)
    [ -f "$file" ] || return 0
    bash -c 'source "$1" && config_file_problems "$2"' _ "$launcher" "$file"
}

section() { # section <title> <note>
    local rule="────────────────────────────────────────────────────────────────"
    printf '\n%s── %s %s%s\n' "$BOLD" "$1" "${rule:0:$((60 - ${#1}))}" "$RESET"
    [ -z "${2:-}" ] || printf '   %s%s%s\n' "$DIM" "$2" "$RESET"
}
group() { # group <color> <label> <count> <what it means>
    printf '\n   %s%-13s%s %s  %s%s%s\n' "$1" "$2" "$RESET" "$3" "$DIM" "$4" "$RESET"
}
row() { printf '     %-28s %-22s %s\n' "$1" "$2" "${3:-}"; }
# A line the launcher refuses ("LINE: reason" of config_problems), with its text.
refused_row() {
    local lineno="${2%%:*}"
    if ! [[ "$lineno" =~ ^[0-9]+$ ]]; then
        printf '     %s\n' "$2"
        return 0
    fi
    printf '     %-10s %s\n     %-10s %s%s%s\n' "line $lineno" "$(trim "$(sed -n "${lineno}p" "$1")")" \
        "" "$DIM" "$(trim "${2#*:}")" "$RESET"
}
good() { printf '   %sok%s            %s\n' "$GREEN" "$RESET" "$1"; }
note() { printf '   %snote%s          %s\n' "$CYAN" "$RESET" "$1"; }

report_config() {
    local file="$CONFIG_DIR/config" key value line
    local -a missing=() custom=() outdated=() problems=() parts=()
    local -A refused_at=()
    local at_default=0 implicit=0 entries=0 drift=0 policy
    section "config" "$(tilde "$file") — yours; the installer never rewrites it"
    if [ ! -f "$file" ]; then
        printf '\n   %sMISSING%s       the file does not exist: an install creates it from the template\n' "$RED" "$RESET"
        TODO=$((TODO + 1))
        SUMMARY+=("config|not created yet")
        return 0
    fi
    scan_config "$file" U
    # setting.cache defaults by policy: the one this configuration runs with.
    policy=$(configured_policy)
    DEFAULTS[setting.cache]=$(
        launcher=$(installed_launcher)
        # shellcheck source=bin/pi-guarded
        source "$launcher" && cache_default "$policy"
    )
    mapfile -t problems < <(config_problems "$file")
    for line in "${problems[@]}"; do refused_at[${line%%:*}]=1; done
    for key in "${SETTING_KEYS[@]}" "${LIST_KEYS[@]}"; do
        if [ -n "${U_ACTIVE[$key]+x}" ]; then
            if [ -n "${IS_LIST[$key]:-}" ]; then
                entries=$((entries + ${U_COUNT[$key]}))
            elif [ -n "${refused_at[${U_SET_AT[$key]}]:-}" ]; then
                : # a value the launcher refuses: listed there, not as a choice
            elif same_value "$key" "${U_ACTIVE[$key]}" "${DEFAULTS[$key]}"; then
                at_default=$((at_default + 1))
            else
                custom+=("$key")
            fi
            continue
        fi
        if [ -n "${U_COMMENT[$key]+x}" ]; then
            implicit=$((implicit + 1))
            # A sample line that still shows the default of an older version.
            if [ -z "${IS_LIST[$key]:-}" ] && [ -n "${T_COMMENT[$key]+x}" ] &&
                [ "${U_COMMENT[$key]}" != "${T_COMMENT[$key]}" ]; then
                outdated+=("$key")
            fi
        elif [ -n "${T_LINE[$key]:-}" ]; then
            missing+=("$key")
        fi
    done
    drift=$(grep -c -v -x -F -f "$file" "$TEMPLATE" || true)

    if [ "${#missing[@]}" -gt 0 ]; then
        group "$YELLOW" "MISSING" "${#missing[@]}" "in the template, not in your file (the default applies)"
        for key in "${missing[@]}"; do
            if [ -n "${IS_LIST[$key]:-}" ]; then
                value="optional list"
            else
                value="default: ${DEFAULTS[$key]:-(empty)}"
                [ "$key" = setting.env_file ] && value="default: $(tilde "${DEFAULTS[$key]}")"
                [ "$key" = setting.cache ] && value+=" ($policy)"
            fi
            row "$key" "$value" "config.example:${T_LINE[$key]}"
        done
    fi
    if [ "${#problems[@]}" -gt 0 ]; then
        group "$RED" "NOT ACCEPTED" "${#problems[@]}" "pi-guarded stops at these lines"
        for line in "${problems[@]}"; do refused_row "$file" "$line"; done
    fi
    if [ "${#outdated[@]}" -gt 0 ]; then
        group "$YELLOW" "OUTDATED" "${#outdated[@]}" "a comment in your file shows an older default"
        for key in "${outdated[@]}"; do
            row "$key" "your comment: ${U_COMMENT[$key]}" "now: ${T_COMMENT[$key]}  (config.example:${T_LINE[$key]})"
        done
    fi
    if [ "${#custom[@]}" -gt 0 ]; then
        group "$CYAN" "CUSTOM" "${#custom[@]}" "your choices, differing from the default (nothing to do)"
        for key in "${custom[@]}"; do
            value="${DEFAULTS[$key]:-(empty)}"
            [ "$key" = setting.env_file ] && value=$(tilde "$value")
            row "$key" "${U_ACTIVE[$key]:-(empty)}" "default: $value"
        done
    fi
    printf '\n'
    good "$at_default setting(s) at their default, $implicit key(s) only as a comment, $entries list entr$([ "$entries" = 1 ] && echo y || echo ies)"
    if [ "$drift" -gt 0 ]; then
        note "$drift line(s) of the template are not in your file (its text changed):"
        printf '                 diff -u %s %s\n' "$(tilde "$file")" "$(tilde "$TEMPLATE")"
    fi

    TODO=$((TODO + ${#missing[@]} + ${#problems[@]} + ${#outdated[@]}))
    [ "${#missing[@]}" -eq 0 ] || parts+=("${#missing[@]} missing")
    [ "${#problems[@]}" -eq 0 ] || parts+=("${#problems[@]} not accepted")
    [ "${#outdated[@]}" -eq 0 ] || parts+=("${#outdated[@]} outdated")
    [ "${#custom[@]}" -eq 0 ] || parts+=("${#custom[@]} custom")
    [ "${#parts[@]}" -gt 0 ] || parts=("matches the template's keys")
    SUMMARY+=("config|$(
        IFS=,
        printf '%s' "${parts[*]}" | sed 's/,/, /g'
    )")
    return 0
}

report_auto_conf() {
    local file="$CONFIG_DIR/auto.conf" detected status=0 line
    local -a add=() drop=() problems=()
    section "auto.conf" "$(tilde "$file") — detected; every install rewrites it"
    if [ "${U_ACTIVE[setting.autodetect]:-}" = false ]; then
        printf '\n'
        note "setting.autodetect=false in your config: this file is ignored"
        SUMMARY+=("auto.conf|ignored (setting.autodetect=false)")
        return 0
    fi
    if [ ! -f "$file" ]; then
        printf '\n   %sMISSING%s       not written yet: an install detects and writes it\n' "$RED" "$RESET"
        TODO=$((TODO + 1))
        SUMMARY+=("auto.conf|not written yet")
        return 0
    fi
    mapfile -t problems < <(config_problems "$file")
    if [ "${#problems[@]}" -gt 0 ]; then
        group "$RED" "NOT ACCEPTED" "${#problems[@]}" "pi-guarded stops at these lines: reinstall"
        for line in "${problems[@]}"; do refused_row "$file" "$line"; done
        TODO=$((TODO + ${#problems[@]}))
    fi
    # Its warnings are not lines of the file: stdout only.
    detected=$(bash "$INSTALLER" --print-auto-conf 2>/dev/null) || status=$?
    if [ "$status" -ne 0 ]; then
        printf '\n'
        note "cannot detect here, so not compared: $(bash "$INSTALLER" --print-auto-conf 2>&1 >/dev/null | tail -n 1)"
        SUMMARY+=("auto.conf|not compared (detection failed)")
        return 0
    fi
    mapfile -t add < <(comm -13 <(grep -v -E '^[[:space:]]*(#|$)' "$file" | LC_ALL=C sort -u) \
        <(grep -v -E '^[[:space:]]*(#|$)' <<<"$detected" | LC_ALL=C sort -u))
    mapfile -t drop < <(comm -23 <(grep -v -E '^[[:space:]]*(#|$)' "$file" | LC_ALL=C sort -u) \
        <(grep -v -E '^[[:space:]]*(#|$)' <<<"$detected" | LC_ALL=C sort -u))
    if [ "${#add[@]}" -gt 0 ]; then
        group "$YELLOW" "TO ADD" "${#add[@]}" "detected now, not in the file: a reinstall adds them"
        for line in "${add[@]}"; do printf '     %s+%s %s\n' "$GREEN" "$RESET" "$line"; done
    fi
    if [ "${#drop[@]}" -gt 0 ]; then
        group "$YELLOW" "TO REMOVE" "${#drop[@]}" "in the file, not detected now: a reinstall drops them"
        for line in "${drop[@]}"; do printf '     %s-%s %s\n' "$RED" "$RESET" "$line"; done
    fi
    printf '\n'
    if [ "$((${#add[@]} + ${#drop[@]} + ${#problems[@]}))" -eq 0 ]; then
        good "matches what this shell detects ($(grep -c -v -E '^[[:space:]]*(#|$)' "$file" || true) lines)"
        SUMMARY+=("auto.conf|up to date")
    else
        note "detection follows this shell: its PATH and its exported variables"
        SUMMARY+=("auto.conf|${#add[@]} to add, ${#drop[@]} to remove$([ "${#problems[@]}" -eq 0 ] || echo ", ${#problems[@]} not accepted")")
    fi
    TODO=$((TODO + ${#add[@]} + ${#drop[@]}))
    return 0
}

# The env file holds secrets: its names are listed, its values never leave
# the loop that reads them.
report_env() {
    local file="${U_ACTIVE[setting.env_file]:-${DEFAULTS[setting.env_file]}}" v name mode lineno=0
    local -a names=() refused=() malformed=()
    file=$(expand_home "$file")
    section "env" "$(tilde "$file") — yours; names only, values are never shown"
    printf '\n'
    if [ ! -f "$file" ]; then
        note "no env file: secrets reach a session only through env.pass names"
        SUMMARY+=("env|none")
        return 0
    fi
    if [ ! -r "$file" ]; then
        printf '   %sUNREADABLE%s    pi-guarded cannot read it either\n' "$RED" "$RESET"
        TODO=$((TODO + 1))
        SUMMARY+=("env|unreadable")
        return 0
    fi
    while IFS= read -r v || [ -n "$v" ]; do
        lineno=$((lineno + 1))
        v="${v%$'\r'}"
        [[ -z "${v//[[:space:]]/}" || "$v" =~ ^[[:space:]]*# ]] && continue
        v="${v#export }"
        name="${v%%=*}"
        if [[ "$v" != *=* || ! "$name" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]]; then
            malformed+=("$lineno")
            continue
        fi
        names+=("$name")
    done <"$file"
    v=""
    if [ "${#names[@]}" -gt 0 ]; then
        mapfile -t refused < <(
            launcher=$(installed_launcher)
            # shellcheck source=bin/pi-guarded
            source "$launcher"
            for name in "${names[@]}"; do
                if env_key_forbidden "$name"; then printf '%s\n' "$name"; fi
            done
        )
    fi
    mode=$(stat -c %a -- "$file")
    if [ "$mode" = 600 ] || [ "$mode" = 400 ]; then
        good "mode $mode"
    else
        printf '   %sFIX%s           mode %s: readable by others (chmod 600 %s)\n' "$YELLOW" "$RESET" "$mode" "$(tilde "$file")"
        TODO=$((TODO + 1))
    fi
    good "${#names[@]} variable(s)$([ "${#names[@]}" -eq 0 ] || printf ': %s' "${names[*]}")"
    if [ "${#refused[@]}" -gt 0 ]; then
        printf '   %sNOT ACCEPTED%s  %s: they steer the sandbox or the runtime; pi-guarded stops\n' "$RED" "$RESET" "${refused[*]}"
    fi
    if [ "${#malformed[@]}" -gt 0 ]; then
        printf '   %sNOT ACCEPTED%s  line(s) %s: not KEY=VALUE; pi-guarded stops\n' "$RED" "$RESET" "${malformed[*]}"
    fi
    TODO=$((TODO + ${#refused[@]} + ${#malformed[@]}))
    v="${#names[@]} variable(s)"
    [ "$((${#refused[@]} + ${#malformed[@]}))" -eq 0 ] || v+=", $((${#refused[@]} + ${#malformed[@]})) line(s) not accepted"
    if [ "$mode" != 600 ] && [ "$mode" != 400 ]; then v+=", mode $mode to fix"; fi
    SUMMARY+=("env|$v")
    return 0
}

report_allow() {
    local file="$CONFIG_DIR/allow.json" out kind text rules=0 guard
    local -a skipped=()
    guard=$(installed_guard)
    section "allow.json" "$(tilde "$file") — yours, optional: extra allow rules"
    printf '\n'
    if [ ! -f "$file" ]; then
        note "none (the template is share/allow.json.example)"
        SUMMARY+=("allow.json|none")
        return 0
    fi
    if ! command -v node >/dev/null 2>&1; then
        note "node not found: not checked"
        SUMMARY+=("allow.json|not checked")
        return 0
    fi
    # The guard's own loader, so the verdict is the session's.
    out=$(node --input-type=module -e '
        import { readFileSync } from "node:fs";
        import { pathToFileURL } from "node:url";
        const [policy, file] = process.argv.slice(1);
        const { compile } = await import(pathToFileURL(policy).href);
        let rules;
        try {
          rules = JSON.parse(readFileSync(file, "utf8"));
        } catch (error) {
          console.log(`invalid\tnot valid JSON (${error.message})`);
          process.exit(0);
        }
        if (!Array.isArray(rules)) {
          console.log("invalid\tnot a JSON array");
          process.exit(0);
        }
        const skipped = [];
        const kept = compile(rules, (rule) => skipped.push(String(rule?.id ?? "(no id)")));
        console.log(`rules\t${kept.length}`);
        for (const id of skipped) console.log(`skipped\t${id}`);
    ' "$guard/policy.mjs" "$file" 2>&1) || out="invalid"$'\t'"cannot be checked ($(tail -n 1 <<<"$out"))"
    while IFS=$'\t' read -r kind text; do
        case "$kind" in
        rules) rules="$text" ;;
        skipped) skipped+=("$text") ;;
        invalid)
            printf '   %sNOT ACCEPTED%s  %s: the guard ignores the whole file\n' "$RED" "$RESET" "$text"
            TODO=$((TODO + 1))
            SUMMARY+=("allow.json|not accepted")
            return 0
            ;;
        esac
    done <<<"$out"
    good "$rules rule(s) the guard loads"
    if [ "${#skipped[@]}" -gt 0 ]; then
        printf '   %sNOT ACCEPTED%s  rule(s) the guard skips (no pattern, or not a regular expression): %s\n' \
            "$RED" "$RESET" "${skipped[*]}"
        TODO=$((TODO + ${#skipped[@]}))
        SUMMARY+=("allow.json|$rules rule(s), ${#skipped[@]} skipped")
    else
        SUMMARY+=("allow.json|$rules rule(s)")
    fi
    return 0
}

# True when root $1 holds exactly what manifest $2 lists, with those bytes,
# and no symlink: what the launcher's preflight checks. $3=top limits the
# file and link check to the files right below $root (user support files).
manifest_matches() {
    local root="$1" manifest="$2" top="${3:-}" expected actual
    [ -f "$manifest" ] && [ -r "$manifest" ] || return 1
    expected=$(cut -c67- "$manifest" | LC_ALL=C sort)
    if [ "$top" = top ]; then
        actual=$(cd "$root" && find . -maxdepth 1 -type f ! -path ./manifest.sha256 ! -path ./support.sha256 -printf '%P\n' | LC_ALL=C sort)
    else
        actual=$(cd "$root" && find . -type f ! -path ./manifest.sha256 -printf '%P\n' | LC_ALL=C sort)
    fi
    [ "$expected" = "$actual" ] || return 1
    if [ "$top" = top ]; then
        if find "$root" -maxdepth 1 -type l -print -quit 2>/dev/null | grep -q .; then return 1; fi
    else
        if find "$root" -type l -print -quit 2>/dev/null | grep -q .; then return 1; fi
    fi
    (cd "$root" && sha256sum --quiet --strict -c "$manifest" >/dev/null 2>&1)
}

report_install() {
    local mode guard="" support="" installed="" repo="" f name differ=0 state floors agents_expected agents_target
    local -a parts=()
    mode=$(installed_mode)
    section "installation" "what is installed, against this checkout ($(tilde "$REPO_ROOT"))"
    printf '\n'
    case "$mode" in
    system)
        guard="$SYSTEM_DIR/guard"
        support="$SYSTEM_DIR"
        good "system install in $SYSTEM_DIR (root-owned)"
        ;;
    user)
        guard="$GUARD_DIR"
        support="$DATA_DIR"
        good "user install in $(tilde "$GUARD_DIR")"
        ;;
    none)
        printf '   %sMISSING%s       pi-guarded is not installed: ./autoinstall.sh\n' "$RED" "$RESET"
        TODO=$((TODO + 1))
        SUMMARY+=("installation|not installed")
        return 0
        ;;
    esac
    if command -v node >/dev/null 2>&1; then
        installed=$(node "$guard/selftest.mjs" --version 2>/dev/null || true)
        repo=$(checkout_guard_version)
    fi
    for f in "$REPO_GUARD"/*.ts "$REPO_GUARD"/*.mjs "$REPO_GUARD"/*.json; do
        cmp -s "$f" "$guard/${f##*/}" || differ=$((differ + 1))
    done
    for name in unsafe-tool-patterns.json prompt-injection-patterns.json allow-patterns.json VERSION; do
        cmp -s "$REPO_ROOT/policies/$name" "$guard/policies/$name" || differ=$((differ + 1))
    done
    for name in ext-agent.mjs settings.base.json; do
        cmp -s "$SHARE_DIR/$name" "$support/$name" || differ=$((differ + 1))
    done
    if [ -n "$installed" ] && [ -n "$repo" ] && [ "$installed" != "$repo" ]; then
        printf '   %sOUTDATED%s      guard %s installed, this checkout has %s: reinstall\n' "$YELLOW" "$RESET" "$installed" "$repo"
        TODO=$((TODO + 1))
        parts+=("guard $installed -> $repo")
    elif [ "$differ" -gt 0 ]; then
        printf '   %sOUTDATED%s      guard %s: %s file(s) differ from this checkout: reinstall\n' "$YELLOW" "$RESET" "${installed:-?}" "$differ"
        TODO=$((TODO + 1))
        parts+=("$differ guard file(s) differ")
    else
        good "guard ${installed:-(version unknown: node not found)}, the same files as this checkout"
        parts+=("guard ${installed:-?}")
    fi
    # The manifests the launcher's preflight checks: a missing or differing
    # manifest stops pi-guarded, so --diff reports it as much as the files.
    if [ "$mode" = system ]; then
        if [ ! -f "$SYSTEM_DIR/manifest.sha256" ]; then
            printf '   %sMISSING%s       manifest.sha256 is missing: reinstall (pi-guarded refuses to start)\n' "$RED" "$RESET"
            TODO=$((TODO + 1))
            parts+=("manifest missing")
        elif manifest_matches "$SYSTEM_DIR" "$SYSTEM_DIR/manifest.sha256"; then
            good "manifest.sha256 matches the installed files"
        else
            printf '   %sFIX%s           the installed files differ from their manifest.sha256: reinstall\n' "$YELLOW" "$RESET"
            TODO=$((TODO + 1))
            parts+=("manifest differs")
        fi
    else
        if [ ! -f "$DATA_DIR/manifest.sha256" ]; then
            printf '   %sMISSING%s       guard manifest.sha256 is missing: reinstall (pi-guarded refuses to start)\n' "$RED" "$RESET"
            TODO=$((TODO + 1))
            parts+=("manifest missing")
        elif manifest_matches "$GUARD_DIR" "$DATA_DIR/manifest.sha256"; then
            good "guard manifest.sha256 matches the installed guard"
        else
            printf '   %sFIX%s           the guard differs from its manifest.sha256: reinstall\n' "$YELLOW" "$RESET"
            TODO=$((TODO + 1))
            parts+=("manifest differs")
        fi
        if [ ! -f "$DATA_DIR/support.sha256" ]; then
            printf '   %sMISSING%s       support manifest support.sha256 is missing: reinstall (pi-guarded refuses to start)\n' "$RED" "$RESET"
            TODO=$((TODO + 1))
            parts+=("support manifest missing")
        elif manifest_matches "$DATA_DIR" "$DATA_DIR/support.sha256" top; then
            good "support.sha256 matches the support files"
        else
            printf '   %sFIX%s           the support files differ from support.sha256: reinstall\n' "$YELLOW" "$RESET"
            TODO=$((TODO + 1))
            parts+=("support manifest differs")
        fi
    fi
    if [ ! -e "$BIN_DIR/pi-guarded" ]; then
        printf '   %sMISSING%s       no launcher at %s: reinstall\n' "$RED" "$RESET" "$(tilde "$BIN_DIR/pi-guarded")"
        TODO=$((TODO + 1))
        parts+=("launcher missing")
    elif cmp -s "$LAUNCHER" "$BIN_DIR/pi-guarded"; then
        good "launcher $(tilde "$BIN_DIR/pi-guarded"), the same as this checkout"
    else
        printf '   %sOUTDATED%s      the launcher differs from this checkout: reinstall\n' "$YELLOW" "$RESET"
        TODO=$((TODO + 1))
        parts+=("launcher differs")
    fi
    state=$(settings_state)
    case "$state" in
    ok) good "settings.json holds the security keys" ;;
    create)
        printf '   %sMISSING%s       no settings.json: an install creates it with the security keys\n' "$RED" "$RESET"
        TODO=$((TODO + 1))
        parts+=("settings.json missing")
        ;;
    fix)
        printf '   %sFIX%s           settings.json loosens the sandbox; pi-guarded stops: --enforce-settings\n' "$YELLOW" "$RESET"
        TODO=$((TODO + 1))
        parts+=("settings.json to fix")
        ;;
    *) note "settings.json not checked (node not found)" ;;
    esac
    if [ "$mode" = system ]; then
        if [ ! -f "$SYSTEM_DIR/AGENTS.md" ]; then
            printf '   %sMISSING%s       %s is missing: reinstall\n' "$RED" "$RESET" "$(tilde "$SYSTEM_DIR/AGENTS.md")"
            TODO=$((TODO + 1))
            parts+=("system AGENTS.md missing")
        elif ! cmp -s "$SHARE_DIR/AGENTS.md" "$SYSTEM_DIR/AGENTS.md"; then
            printf '   %sOUTDATED%s      %s differs from this checkout: reinstall\n' "$YELLOW" "$RESET" "$(tilde "$SYSTEM_DIR/AGENTS.md")"
            TODO=$((TODO + 1))
            parts+=("system AGENTS.md differs")
        fi
    fi
    agents_expected="$SHARE_DIR/AGENTS.md"
    if [ "$mode" = system ] && [ -f "$SYSTEM_DIR/AGENTS.md" ]; then
        agents_expected="$SYSTEM_DIR/AGENTS.md"
    fi
    if [ -L "$AGENT_DIR/AGENTS.md" ]; then
        agents_target=$(readlink -m -- "$AGENT_DIR/AGENTS.md")
        if [ ! -f "$AGENT_DIR/AGENTS.md" ]; then
            printf '   %sMISSING%s       AGENTS.md links to %s, which does not exist or is not a file: reinstall\n' \
                "$RED" "$RESET" "$(tilde "$agents_target")"
            TODO=$((TODO + 1))
            parts+=("AGENTS.md link broken")
        elif cmp -s "$agents_expected" "$AGENT_DIR/AGENTS.md" &&
            { [ "$mode" != system ] || cmp -s "$SHARE_DIR/AGENTS.md" "$SYSTEM_DIR/AGENTS.md"; }; then
            good "AGENTS.md holds the sandbox rules"
        else
            printf '   %sOUTDATED%s      AGENTS.md links to %s and does not hold the sandbox rules: reinstall\n' \
                "$YELLOW" "$RESET" "$(tilde "$agents_target")"
            TODO=$((TODO + 1))
            parts+=("AGENTS.md differs")
        fi
    elif cmp -s "$agents_expected" "$AGENT_DIR/AGENTS.md"; then
        good "AGENTS.md holds the sandbox rules"
    elif [ -e "$AGENT_DIR/AGENTS.md" ]; then
        note "AGENTS.md is your own text (kept; --force-agents replaces it with the sandbox rules)"
    else
        note "no AGENTS.md in the agent dir: an install writes the sandbox rules"
    fi
    if [ "$mode" = system ] && floors=$(installed_floors); then
        read -r name f state <<<"$floors"
        good "system floors: policy=$name, .git read-only=$f, network=$state"
    fi
    SUMMARY+=("installation|$(
        IFS=,
        printf '%s' "${parts[*]}" | sed 's/,/, /g'
    )")
    return 0
}

report() {
    local entry repo_guard="?" install_cmd="./autoinstall.sh"
    load_defaults
    scan_config "$TEMPLATE" T
    command -v node >/dev/null 2>&1 && repo_guard=$(checkout_guard_version) && [ -n "$repo_guard" ] || repo_guard="?"
    printf '%spi-guard configuration report%s   %s(nothing is written)%s\n' "$BOLD" "$RESET" "$DIM" "$RESET"
    printf '   your files   %s\n' "$(tilde "$CONFIG_DIR")"
    printf '   defaults     %s, guard %s\n' "$(tilde "$TEMPLATE")" "$repo_guard"
    report_config
    report_auto_conf
    report_env
    report_allow
    report_install
    section "summary"
    printf '\n'
    for entry in "${SUMMARY[@]}"; do
        printf '   %-14s %s\n' "${entry%%|*}" "${entry#*|}"
    done
    printf '\n'
    [ "$(installed_mode)" = system ] && install_cmd="./autoinstall.sh --system"
    if [ "$TODO" -eq 0 ]; then
        printf '   %sNothing to add or update.%s\n' "$GREEN" "$RESET"
        return 0
    fi
    printf '   %s%s point(s) to look at.%s What to do:\n' "$YELLOW" "$TODO" "$RESET"
    printf '     - config, env, allow.json: edit them by hand (they are yours); the\n'
    printf '       template with every key and its default is %s\n' "$(tilde "$TEMPLATE")"
    printf '     - auto.conf, the guard, the launcher: %s\n' "$install_cmd"
    printf '     - then check a project: pi-guarded --check\n'
    return "$E_DIFF"
}

# --- the guided questions --------------------------------------------------------
guided() {
    local current floors="" policy=balanced git=true network=host default_mode=system
    current=$(installed_mode)
    printf '%spi-guarded guided install%s\n' "$BOLD" "$RESET"
    printf 'Nothing is written until you confirm the command at the end.\n\n'
    case "$current" in
    system) printf 'Installed now: system mode, %s\n\n' "$SYSTEM_DIR" ;;
    user)
        printf 'Installed now: user mode, %s\n\n' "$(tilde "$GUARD_DIR")"
        default_mode=user
        ;;
    esac
    printf 'system  the guard lives in /opt/pi-guard, root-owned: no session can change\n'
    printf '        it. The one root step runs through sudo and asks for your password.\n'
    printf 'user    everything under your home, no root.\n'
    MODE=$(ask_choice "Install mode" "$default_mode" system user)
    if [ "$MODE" = system ]; then
        if floors=$(installed_floors); then read -r policy git network <<<"$floors"; fi
        printf '\nFloors hold for every session; your config can be stricter, never weaker.\n'
        printf 'balanced  refuses what destroys, leaks or escapes; asks before destructive actions\n'
        printf 'strict    for repositories you do not trust: asks about every command and write\n'
        printf 'off       balanced without the vendored pattern sets\n'
        FLOOR_POLICY=$(ask_choice "Policy floor" "$policy" balanced strict off)
        if ! ask_yes_no "Force a read-only .git in every session?" "$([ "$git" = true ] && echo y || echo n)"; then
            GIT_WRITABLE=true
        fi
        if ask_yes_no "Cut the network in every session (Pi cannot reach a remote model then)?" \
            "$([ "$network" = none ] && echo y || echo n)"; then
            NETWORK_NONE=true
        fi
    fi
    if [ "$(settings_state)" = fix ]; then
        printf '\n%s loosens the sandbox; pi-guarded will not start with it.\n' "$(tilde "$AGENT_DIR/settings.json")"
        if ask_yes_no "Write the security keys into it (a backup is kept)?" y; then ENFORCE_SETTINGS=true; fi
    fi
    if [ -f "$AGENT_DIR/AGENTS.md" ] && [ ! -L "$AGENT_DIR/AGENTS.md" ] &&
        ! cmp -s "$SHARE_DIR/AGENTS.md" "$AGENT_DIR/AGENTS.md"; then
        printf '\n%s is your own text; the sandbox rules for the model are not in it.\n' "$(tilde "$AGENT_DIR/AGENTS.md")"
        if ask_yes_no "Replace it with the sandbox rules?" n; then FORCE_AGENTS=true; fi
    fi
    printf '\n'
}

# --- main ----------------------------------------------------------------------
[ -x "$INSTALLER" ] || [ -f "$INSTALLER" ] || die "install.sh not found next to autoinstall.sh ($INSTALLER)"

if [ "$ACTION" = diff ]; then
    if [ "$DRY_RUN" = true ] || [ "$ENFORCE_SETTINGS" = true ] || [ "$FORCE_AGENTS" = true ] ||
        [ -n "$FLOOR_POLICY" ] || [ "$GIT_WRITABLE" = true ] || [ "$NETWORK_NONE" = true ]; then
        usage_error "--diff takes only --system"
    fi
    [ "$MODE" = user ] && usage_error "--diff finds the installed mode itself; drop --user"
    report
    exit $?
fi
if [ "$ACTION" = check ]; then
    if [ "$DRY_RUN" = true ] || [ "$ENFORCE_SETTINGS" = true ] || [ "$FORCE_AGENTS" = true ] ||
        [ -n "$FLOOR_POLICY" ] || [ "$GIT_WRITABLE" = true ] || [ "$NETWORK_NONE" = true ]; then
        usage_error "--check takes only --system"
    fi
    [ "$MODE" = user ] && usage_error "--check finds the installed mode itself; drop --user"
    ARGS=(--check)
    [ "$MODE" = system ] && ARGS=(--system --check)
    exec bash "$INSTALLER" "${ARGS[@]}"
fi

if [ "$GUIDED" = true ]; then
    on_terminal || usage_error "no terminal to ask in: pass --system or --user"
    guided
elif [ -z "$MODE" ]; then
    # Only options: keep the mode that is installed.
    case "$(installed_mode)" in
    system) MODE=system ;;
    user) MODE=user ;;
    *)
        [ "$ACTION" = uninstall ] && die "nothing is installed"
        on_terminal || usage_error "nothing is installed yet: pass --system or --user"
        MODE=$(ask_choice "Nothing is installed yet. Install mode" system system user)
        ;;
    esac
    info "mode: $MODE"
fi
if [ "$MODE" != system ] && { [ -n "$FLOOR_POLICY" ] || [ "$GIT_WRITABLE" = true ] || [ "$NETWORK_NONE" = true ]; }; then
    usage_error "--policy, --git-writable and --network-none set system floors: use them with --system"
fi

ARGS=()
[ "$MODE" = system ] && ARGS+=(--system)
if [ "$ACTION" = uninstall ]; then
    if [ "$ENFORCE_SETTINGS" = true ] || [ "$FORCE_AGENTS" = true ] || [ -n "$FLOOR_POLICY" ] ||
        [ "$GIT_WRITABLE" = true ] || [ "$NETWORK_NONE" = true ]; then
        usage_error "--uninstall takes only --system or --user, --dry-run and --yes"
    fi
    ARGS+=(--uninstall)
    if [ "$DRY_RUN" = true ]; then
        ARGS+=(--dry-run)
    elif [ "$ASSUME_YES" = false ] && on_terminal; then
        bash "$INSTALLER" "${ARGS[@]}" --dry-run
        ask_yes_no "Remove it?" n || {
            info "nothing removed"
            exit 0
        }
    fi
    info "running: ./install.sh ${ARGS[*]}"
    exec bash "$INSTALLER" "${ARGS[@]}"
fi

[ -n "$FLOOR_POLICY" ] && ARGS+=(--policy "$FLOOR_POLICY")
[ "$GIT_WRITABLE" = true ] && ARGS+=(--git-writable)
[ "$NETWORK_NONE" = true ] && ARGS+=(--network-none)
[ "$ENFORCE_SETTINGS" = true ] && ARGS+=(--enforce-settings)
[ "$FORCE_AGENTS" = true ] && ARGS+=(--force-agents)
[ "$DRY_RUN" = true ] && ARGS+=(--dry-run)

preflight

# An install rewrites system.conf from its options: say so when that changes
# a floor someone chose, before it happens.
if [ "$MODE" = system ] && floors_now=$(installed_floors); then
    floors_new="${FLOOR_POLICY:-balanced} $([ "$GIT_WRITABLE" = true ] && echo false || echo true) $([ "$NETWORK_NONE" = true ] && echo none || echo host)"
    if [ "$floors_now" != "$floors_new" ]; then
        read -r now_policy now_git now_network <<<"$floors_now"
        read -r new_policy new_git new_network <<<"$floors_new"
        printf '%sThe system floors change with this install%s\n' "$BOLD" "$RESET"
        printf '  %-18s %-10s -> %s\n' "policy" "$now_policy" "$new_policy" ".git read-only" "$now_git" "$new_git" \
            "network" "$now_network" "$new_network"
        printf '  (to keep them, pass the options that set them: see --help)\n\n'
        if [ "$DRY_RUN" = false ] && [ "$ASSUME_YES" = false ] && [ "$GUIDED" = false ] && on_terminal; then
            ask_yes_no "Install with the new floors?" n || {
                info "nothing installed"
                exit 0
            }
        fi
    fi
fi

printf '%sCommand%s\n  ./install.sh%s\n\n' "$BOLD" "$RESET" "${ARGS[*]:+ ${ARGS[*]}}"
if [ "$GUIDED" = true ] && [ "$ASSUME_YES" = false ]; then
    ask_yes_no "Run it now?" y || {
        info "nothing installed; run the command above when you are ready"
        exit 0
    }
fi

status=0
bash "$INSTALLER" "${ARGS[@]}" || status=$?
if [ "$status" -ne 0 ]; then
    printf '\n[autoinstall] ERROR: install.sh stopped with status %s (its reason is above); nothing else was done\n' "$status" >&2
    exit "$status"
fi
[ "$DRY_RUN" = true ] && exit 0
printf '\n%sInstalled.%s Next:\n' "$BOLD" "$RESET"
printf '  pi-guarded --check        in a project: what the session gets and what it will not find\n'
printf '  ./autoinstall.sh --diff   your %s against the defaults\n' "$(tilde "$CONFIG_DIR")"
printf '  pi-guarded                start Pi in the sandbox\n'
