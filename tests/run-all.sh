#!/bin/bash
set -e # Exit on first error

# Run every test suite: Node (tests/*.test.mjs) and Bash (tests/*.test.sh).
# Exits non-zero when any suite fails.
#
# A suite that skips itself (pi-guarded.test.sh without a usable bwrap) prints
# a line starting with "SKIP " and exits 0. It is counted and listed, so a
# green run never hides coverage that did not execute.
#
# Usage: bash tests/run-all.sh [--verbose] [--no-skip]
#   --verbose  show the whole output of every suite (default: the output of
#              a failed suite, and the last line of the others)
#   --no-skip  fail when any suite skipped itself

TESTS_DIR="$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")" && pwd)"

verbose=false
no_skip=false
for arg in "$@"; do
    case "$arg" in
    --verbose) verbose=true ;;
    --no-skip) no_skip=true ;;
    -h | --help)
        sed -n '4,14p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
        exit 0
        ;;
    *)
        printf 'unknown option: %s (see --help)\n' "$arg" >&2
        exit 2
        ;;
    esac
done

suites=()
for f in "$TESTS_DIR"/*.test.mjs "$TESTS_DIR"/*.test.sh; do
    [ -f "$f" ] && suites+=("$f")
done
[ "${#suites[@]}" -gt 0 ] || {
    printf 'no test suites in %s\n' "$TESTS_DIR" >&2
    exit 1
}

# Scratch output in the caller's TMPDIR (the suites make their own there).
out=$(mktemp "${TMPDIR:-/tmp}/pi-guard-run-all.XXXXXX")
trap 'rm -f "$out"' EXIT
failed=()
skipped=()
for suite in "${suites[@]}"; do
    name="${suite#"$TESTS_DIR"/}"
    printf '==> %s\n' "$name"
    case "$suite" in
    *.mjs) runner=(node "$suite") ;;
    *) runner=(bash "$suite") ;;
    esac
    rc=0
    if [ "$verbose" = true ]; then
        "${runner[@]}" 2>&1 | tee "$out" || true
        rc=${PIPESTATUS[0]}
    else
        "${runner[@]}" >"$out" 2>&1 || rc=$?
    fi
    if [ "$rc" -ne 0 ]; then
        failed+=("$name")
        [ "$verbose" = true ] || cat "$out"
        printf '    FAILED (exit %s)\n' "$rc"
        continue
    fi
    if grep -q '^SKIP ' "$out"; then
        skipped+=("$name")
        grep '^SKIP ' "$out" | sed 's/^/    /'
    elif [ "$verbose" = false ]; then
        tail -n 1 "$out" | sed 's/^/    /'
    fi
done

echo
if [ "${#failed[@]}" -gt 0 ]; then
    printf 'FAILED suites (%d/%d):\n' "${#failed[@]}" "${#suites[@]}"
    printf '  %s\n' "${failed[@]}"
    exit 1
fi
if [ "${#skipped[@]}" -gt 0 ]; then
    printf 'SKIPPED suites (%d/%d), their checks did not run:\n' "${#skipped[@]}" "${#suites[@]}"
    printf '  %s\n' "${skipped[@]}"
    if [ "$no_skip" = true ]; then
        printf '%s\n' '--no-skip: a skipped suite counts as a failure'
        exit 1
    fi
fi
printf 'All %d suites passed (%d skipped).\n' "${#suites[@]}" "${#skipped[@]}"
