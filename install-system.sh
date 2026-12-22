#!/bin/bash
set -e # Exit on first error

# install-system.sh — the root half of `install.sh --system`.
# Copies a stage directory prepared (and self-tested) by the user into
# /opt/pi-guard, root-owned and read-only for everyone else, and writes the
# manifest the launcher checks. It runs no code from the stage: no node, no
# self-test, nothing but file checks, cp, chown, chmod and sha256sum.
#
#   sudo install-system.sh install <stage-dir>
#   sudo install-system.sh uninstall
#
# Inside a toolbox, /opt belongs to the toolbox container (writable with its
# sudo), never to the immutable host.

SYSTEM_DIR=/opt/pi-guard
# Every file a stage may (and must) hold, relative to it. guard/ is checked
# separately: its files are the guard's.
REQUIRED=(system.conf AGENTS.md ext-agent.mjs settings.base.json bin/pi-guarded guard/index.ts guard/site.json
    guard/selftest.mjs guard/e2e-check.mjs guard/guard-config-check.mjs)

die() {
    printf '[install-system] ERROR: %s\n' "$*" >&2
    exit 1
}
info() { printf '[install-system] %s\n' "$*"; }

# Test seam (tests/pi-guarded.test.sh): another target and no chown, only
# for a non-root caller with PI_DOCKERIZED_TEST=1. Root never honors it.
TEST_MODE=false
if [ "$(id -u)" != 0 ]; then
    [ "${PI_DOCKERIZED_TEST:-}" = 1 ] && [ -n "${PI_GUARD_SYSTEM_DIR:-}" ] ||
        die "run it as root (sudo)"
    TEST_MODE=true
    SYSTEM_DIR="$PI_GUARD_SYSTEM_DIR"
fi
export PATH=/usr/sbin:/usr/bin:/sbin:/bin

# Nothing but regular files and directories, and only the expected layout:
# the files above at their place, the guard's own *.ts/*.mjs/*.json at the
# top of guard/, its vendored policies in guard/policies/, and stage.sha256
# (written by install.sh) or manifest.sha256. Every other file or directory,
# at any depth, is refused.
check_tree() {
    local root="$1" odd rel
    odd=$(find "$root" -mindepth 1 \( ! -type f ! -type d \) -print -quit)
    [ -z "$odd" ] || die "not a regular file or directory: ${odd#"$root"/}"
    for rel in "${REQUIRED[@]}"; do
        [ -f "$root/$rel" ] || die "missing in the stage: $rel"
    done
    odd=$(cd "$root" && find . -mindepth 1 -type d ! -path ./bin ! -path ./guard ! -path ./guard/policies \
        -printf '%P\n' | head -1)
    [ -z "$odd" ] || die "unexpected directory in the stage: $odd"
    odd=$(cd "$root" && find . -mindepth 1 -type f \
        ! -path ./system.conf ! -path ./AGENTS.md ! -path ./ext-agent.mjs ! -path ./settings.base.json \
        ! -path ./manifest.sha256 ! -path ./stage.sha256 ! -path ./bin/pi-guarded \
        ! -regex '\./guard/[A-Za-z0-9_-]+\.\(ts\|mjs\|json\)' \
        ! -path ./guard/policies/unsafe-tool-patterns.json \
        ! -path ./guard/policies/prompt-injection-patterns.json \
        ! -path ./guard/policies/allow-patterns.json ! -path ./guard/policies/VERSION \
        -printf '%P\n' | head -1)
    [ -z "$odd" ] || die "unexpected file in the stage: $odd"
    return 0
}

# The copy holds exactly the files stage.sha256 lists, with those contents.
# A stage directory swapped for a link while cp runs makes cp copy files the
# user cannot read; their contents are unknown to whoever wrote the list, so
# they fail here instead of being installed world-readable.
check_digests() {
    local root="$1" listed present
    [ -f "$root/stage.sha256" ] || die "missing in the stage: stage.sha256"
    listed=$(cut -c67- "$root/stage.sha256" | LC_ALL=C sort)
    present=$(cd "$root" && find . -type f ! -path ./stage.sha256 ! -path ./manifest.sha256 -printf '%P\n' |
        LC_ALL=C sort)
    [ -n "$listed" ] && [ "$listed" = "$present" ] || die "the stage does not hold the files stage.sha256 lists"
    (cd "$root" && sha256sum --strict --quiet -c stage.sha256 >/dev/null 2>&1) ||
        die "a stage file does not match stage.sha256"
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
    check_digests "$new"
    rm -f "$new/stage.sha256"
    [ "$TEST_MODE" = true ] || chown -R root:root "$new"
    find "$new" -type d -exec chmod 0755 {} +
    find "$new" -type f -exec chmod 0644 {} +
    chmod 0755 "$new/bin/pi-guarded"
    (cd "$new" && find . -type f ! -path ./manifest.sha256 -printf '%P\n' | LC_ALL=C sort | xargs -d '\n' sha256sum) >"$new/manifest.sha256"
    chmod 0444 "$new/manifest.sha256"
    # Test seam: owned by the test user, so read-only for it too (root needs
    # no such thing: the files are root's and 0644/0755).
    [ "$TEST_MODE" = true ] && chmod -R a-w "$new"

    # One atomic exchange when mv has it (coreutils 9.5+): there is never a
    # moment without /opt/pi-guard. $new then holds the old tree, which the
    # EXIT trap removes. Older coreutils: two renames, as before.
    if [ -d "$SYSTEM_DIR" ] && [ ! -L "$SYSTEM_DIR" ] && mv --exchange -T "$new" "$SYSTEM_DIR" 2>/dev/null; then
        remove_tree "$new"
        trap - EXIT
    else
        if [ -e "$SYSTEM_DIR" ] || [ -L "$SYSTEM_DIR" ]; then
            remove_tree "$SYSTEM_DIR.old"
            mv -T "$SYSTEM_DIR" "$SYSTEM_DIR.old"
            if ! mv -T "$new" "$SYSTEM_DIR"; then
                # The new tree cannot move in: put the old one back, never
                # leave $SYSTEM_DIR absent with it stranded at .old.
                mv -T "$SYSTEM_DIR.old" "$SYSTEM_DIR" 2>/dev/null || true
                die "cannot move the new tree into $SYSTEM_DIR"
            fi
        else
            mv -T "$new" "$SYSTEM_DIR"
        fi
        trap - EXIT
        remove_tree "$SYSTEM_DIR.old"
    fi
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
