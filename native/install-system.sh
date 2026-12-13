#!/bin/bash
set -e # Exit on first error

# native/install-system.sh — the root half of `native/install.sh --system`.
# Copies a stage directory prepared (and self-tested) by the user into
# /etc/pi-guard, root-owned and read-only for everyone else, and writes the
# manifest the launcher checks. It runs no code from the stage: no node, no
# self-test, nothing but file checks, cp, chown, chmod and sha256sum.
#
#   sudo native/install-system.sh install <stage-dir>
#   sudo native/install-system.sh uninstall
#
# Inside a toolbox, /etc belongs to the toolbox container (writable with its
# sudo), never to the immutable host.

SYSTEM_DIR=/etc/pi-guard
# Every file a stage may (and must) hold, relative to it. guard/ is checked
# separately: its files are the guard's.
REQUIRED=(system.conf AGENTS.md ext-agent.mjs settings.base.json bin/pi-guarded guard/index.ts guard/site.json guard/selftest.mjs)

die() {
    printf '[install-system] ERROR: %s\n' "$*" >&2
    exit 1
}
info() { printf '[install-system] %s\n' "$*"; }

# Test seam (tests/native-guarded.test.sh): another target and no chown, only
# for a non-root caller with PI_DOCKERIZED_TEST=1. Root never honors it.
TEST_MODE=false
if [ "$(id -u)" != 0 ]; then
    [ "${PI_DOCKERIZED_TEST:-}" = 1 ] && [ -n "${PI_GUARD_SYSTEM_DIR:-}" ] ||
        die "run it as root (sudo)"
    TEST_MODE=true
    SYSTEM_DIR="$PI_GUARD_SYSTEM_DIR"
fi
export PATH=/usr/sbin:/usr/bin:/sbin:/bin

# Nothing but regular files and directories, and only the expected layout.
check_tree() {
    local root="$1" odd rel
    odd=$(find "$root" -mindepth 1 \( ! -type f ! -type d \) -print -quit)
    [ -z "$odd" ] || die "not a regular file or directory: ${odd#"$root"/}"
    for rel in "${REQUIRED[@]}"; do
        [ -f "$root/$rel" ] || die "missing in the stage: $rel"
    done
    odd=$(cd "$root" && find . -mindepth 1 -type f ! -path './guard/*' ! -path './bin/pi-guarded' \
        ! -name system.conf ! -name AGENTS.md ! -name ext-agent.mjs ! -name settings.base.json \
        ! -name manifest.sha256 -printf '%P\n' | head -1)
    [ -z "$odd" ] || die "unexpected file in the stage: $odd"
    return 0
}

remove_tree() {
    [ -e "$1" ] || return 0
    [ "$TEST_MODE" = true ] && chmod -R u+w "$1"
    rm -rf "$1"
}

install_tree() {
    local stage="$1" new
    [ -d "$stage" ] || die "no stage directory: $stage"
    stage=$(readlink -f "$stage")
    check_tree "$stage"

    new=$(mktemp -d "$(dirname "$SYSTEM_DIR")/.pi-guard.XXXXXX")
    trap 'remove_tree "$new"' EXIT
    # -R copies symlinks as symlinks (never their targets); the copy is
    # checked again, so a stage changed after the first check gains nothing.
    cp -R --no-preserve=all "$stage"/. "$new"/
    rm -f "$new/manifest.sha256"
    check_tree "$new"
    [ "$TEST_MODE" = true ] || chown -R root:root "$new"
    find "$new" -type d -exec chmod 0755 {} +
    find "$new" -type f -exec chmod 0644 {} +
    chmod 0755 "$new/bin/pi-guarded"
    (cd "$new" && find . -type f ! -path ./manifest.sha256 -printf '%P\n' | LC_ALL=C sort | xargs -d '\n' sha256sum) >"$new/manifest.sha256"
    chmod 0444 "$new/manifest.sha256"
    # Test seam: owned by the test user, so read-only for it too (root needs
    # no such thing: the files are root's and 0644/0755).
    [ "$TEST_MODE" = true ] && chmod -R a-w "$new"

    if [ -e "$SYSTEM_DIR" ]; then
        remove_tree "$SYSTEM_DIR.old"
        mv "$SYSTEM_DIR" "$SYSTEM_DIR.old"
    fi
    mv "$new" "$SYSTEM_DIR"
    trap - EXIT
    remove_tree "$SYSTEM_DIR.old"
    info "installed $SYSTEM_DIR ($(wc -l <"$SYSTEM_DIR/manifest.sha256") files, root-owned)"
}

case "${1:-}" in
install) install_tree "${2:-}" ;;
uninstall)
    remove_tree "$SYSTEM_DIR"
    remove_tree "$SYSTEM_DIR.old"
    info "removed $SYSTEM_DIR"
    ;;
*) die "usage: install-system.sh install <stage-dir> | uninstall" ;;
esac
