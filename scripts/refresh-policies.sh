#!/bin/bash
set -e

# Refresh the vendored policy pattern sets (policies/*.json) from the
# upstream opencode-policy npm package: fetch a release, show exactly what
# changed, and only with --apply copy the files, bump policies/VERSION and run
# the guard tests.
#
# Usage: scripts/refresh-policies.sh [--version X] [--from PATH] [--apply]
#                                    [--no-verify]
#   --version X   upstream release to fetch (default: latest)
#   --from PATH   use an unpacked directory or .tgz instead of fetching
#   --apply       write the changes (default: report only)
#   --verify      check the registry integrity of the fetched tarball (default)
#   --no-verify   skip that check (not recommended: nothing is recorded for
#                 the release)
#   -h, --help    print this help
#
# The integrity of every applied release is recorded in policies/.upstream-integrity;
# fetching that same version again must give the same bytes, whatever the
# registry says now.
#
# After --apply, bump GUARD_VERSION in extensions/pi-security-guard/policy.mjs
# (behavior changed) and update policies/README.md if the upstream version moved.

REPO_ROOT="$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")/.." && pwd)"
POLICIES_DIR="$REPO_ROOT/policies"
# allow-patterns.json is this project's own allowlist, not part of the upstream package.
FILES=(unsafe-tool-patterns.json prompt-injection-patterns.json)

version="latest"
source_path=""
apply=false
verify=true

usage() {
    # The header comment block (from line 3 to the first non-comment line).
    awk 'NR < 3 { next } /^#/ { sub(/^# ?/, ""); print; next } NR > 3 { exit }' "${BASH_SOURCE[0]}"
}

while [ $# -gt 0 ]; do
    case "$1" in
    --version)
        version="${2:?--version needs a value}"
        shift
        ;;
    --from)
        source_path="${2:?--from needs a path}"
        shift
        ;;
    --apply) apply=true ;;
    --verify) verify=true ;;
    --no-verify) verify=false ;;
    -h | --help)
        usage
        exit 0
        ;;
    *)
        echo "error: unknown option: $1" >&2
        usage >&2
        exit 1
        ;;
    esac
    shift
done

if ! [[ "$version" =~ ^(latest|[0-9]+\.[0-9]+\.[0-9]+([-.][0-9A-Za-z.]+)?)$ ]]; then
    echo "error: invalid --version '$version' (use latest or x.y.z)" >&2
    exit 1
fi

if [ "$verify" != true ]; then
    echo "warning: --no-verify: the release integrity is not checked or recorded" >&2
fi

work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT

# Unpack the upstream release (or take the directory given) into $work/src.
mkdir -p "$work/src"
if [ -z "$source_path" ]; then
    command -v npm >/dev/null 2>&1 || {
        echo "error: npm is required to fetch the package (or pass --from)" >&2
        exit 1
    }
    # Resolve `latest` (or the version given) once, then fetch and check exactly
    # that release: separate lookups could each see a different `latest`.
    resolved=$(npm view "opencode-policy@$version" version 2>/dev/null) || resolved=""
    if ! [[ "$resolved" =~ ^[0-9]+\.[0-9]+\.[0-9]+([-.][0-9A-Za-z.]+)?$ ]]; then
        echo "error: cannot resolve opencode-policy@$version to one release (got '$resolved')" >&2
        exit 1
    fi
    pinned="$(cat "$POLICIES_DIR/.upstream-version" 2>/dev/null || true)"
    if [ -n "$pinned" ] && [ "$pinned" != "$resolved" ]; then
        echo "Upstream moved since the last refresh: $pinned -> $resolved"
    elif [ -z "$pinned" ]; then
        echo "Upstream version: $resolved"
    fi
    (cd "$work" && npm pack "opencode-policy@$resolved" --silent >/dev/null)
    tgz="$work/opencode-policy-$resolved.tgz"
    [ -f "$tgz" ] || {
        echo "error: npm pack did not produce $tgz" >&2
        exit 1
    }
    if [ "$verify" = true ]; then
        want=$(npm view "opencode-policy@$resolved" dist.integrity 2>/dev/null) || want=""
        if [ -z "$want" ]; then
            echo "error: cannot read dist.integrity for opencode-policy@$version; refusing unverified fetch (use --no-verify to override)" >&2
            exit 1
        fi
        got=$(node --input-type=module -e '
            import { createHash } from "node:crypto";
            import { readFileSync } from "node:fs";
            const b64 = createHash("sha512").update(readFileSync(process.argv[1])).digest("base64");
            process.stdout.write("sha512-" + b64);
        ' "$tgz") || {
            echo "error: cannot hash the fetched tarball" >&2
            exit 1
        }
        if [ "$got" != "$want" ]; then
            echo "error: integrity mismatch for $tgz (registry says $want)" >&2
            exit 1
        fi
        echo "Verified $tgz against the registry."
        # The registry vouching for its own tarball only catches corruption;
        # the integrity recorded when this release was last applied catches a
        # release whose bytes changed since.
        recorded="$(awk -v v="$resolved" '$1 == v { print $2 }' "$POLICIES_DIR/.upstream-integrity" 2>/dev/null || true)"
        if [ -n "$recorded" ] && [ "$recorded" != "$got" ]; then
            echo "error: opencode-policy@$resolved no longer matches the integrity recorded in policies/.upstream-integrity" >&2
            exit 1
        fi
        integrity="$got"
    fi
    # The long `--file=` form keeps a tarball name starting with `-` an
    # operand, never an option.
    tar --extract --gzip --file="$tgz" --directory="$work/src"
elif [ -d "$source_path" ]; then
    cp -R "$source_path"/. "$work/src/"
elif [ -f "$source_path" ]; then
    tar --extract --gzip --file="$source_path" --directory="$work/src"
else
    echo "error: --from path not found: $source_path" >&2
    exit 1
fi

# The release a --from tree names: its package.json (an npm tarball unpacks to
# package/), so the pins move under --from exactly as they do with a fetch.
source_version() {
    local manifest
    manifest="$(find "$work/src" -maxdepth 3 -name package.json -type f 2>/dev/null | head -n 1 || true)"
    [ -n "$manifest" ] || return 0
    node --input-type=module -e '
        import { readFileSync } from "node:fs";
        const pkg = JSON.parse(readFileSync(process.argv[1], "utf8"));
        if (pkg.name !== "opencode-policy") process.exit(0);
        const version = String(pkg.version ?? "");
        if (!/^[0-9]+\.[0-9]+\.[0-9]+([-.][0-9A-Za-z.]+)?$/.test(version)) process.exit(0);
        process.stdout.write(version);
    ' "$manifest"
}

if [ -n "$source_path" ]; then
    if ! from_version="$(source_version)"; then
        from_version=""
    fi
    if [ -n "$from_version" ]; then
        resolved="$from_version"
    else
        echo "warning: --from tree names no opencode-policy version; the upstream pins stay as they are" >&2
    fi
fi

# Locate each file wherever the package keeps it, and validate its shape. Every
# file is checked before any is written, so a bad file never leaves the
# vendored set half updated.
changed=0
to_copy=()
for name in "${FILES[@]}"; do
    found="$(find "$work/src" -name "$name" -type f | head -n 1)"
    if [ -z "$found" ]; then
        echo "error: $name not found in the upstream package" >&2
        exit 1
    fi
    node --input-type=module -e '
        import { readFileSync } from "node:fs";
        const rules = JSON.parse(readFileSync(process.argv[1], "utf8"));
        if (!Array.isArray(rules)) throw new Error("not a JSON array");
        for (const r of rules) {
            if (typeof r.id !== "string" || typeof r.pattern !== "string") throw new Error("rule without id/pattern");
            new RegExp(r.pattern, r.flags ?? "i");
        }
    ' "$found" || {
        echo "error: $name is not a valid rule set" >&2
        exit 1
    }

    if cmp -s "$found" "$POLICIES_DIR/$name"; then
        echo "= $name: unchanged"
        continue
    fi
    changed=$((changed + 1))
    echo "~ $name: CHANGED"
    node --input-type=module -e '
        import { readFileSync } from "node:fs";
        const ids = (f) => new Map(JSON.parse(readFileSync(f, "utf8")).map((r) => [r.id, r.pattern]));
        const [oldRules, newRules] = [ids(process.argv[1]), ids(process.argv[2])];
        const added = [...newRules.keys()].filter((i) => !oldRules.has(i));
        const removed = [...oldRules.keys()].filter((i) => !newRules.has(i));
        const edited = [...newRules.keys()].filter((i) => oldRules.has(i) && oldRules.get(i) !== newRules.get(i));
        console.log(`    rules: ${oldRules.size} -> ${newRules.size}`);
        if (added.length) console.log("    added:   " + added.join(", "));
        if (removed.length) console.log("    removed: " + removed.join(", "));
        if (edited.length) console.log("    edited:  " + edited.join(", "));
    ' "$POLICIES_DIR/$name" "$found"
    to_copy+=("$found:$name")
done

# Record which upstream release the vendored files come from, and its
# integrity, so a later fetch of the same release can be checked against it.
record_upstream_pins() {
    [ -n "${resolved:-}" ] || return 0
    echo "$resolved" >"$POLICIES_DIR/.upstream-version"
    [ -n "${integrity:-}" ] || return 0
    {
        awk -v v="$resolved" '$1 != v' "$POLICIES_DIR/.upstream-integrity" 2>/dev/null || true
        printf '%s %s\n' "$resolved" "$integrity"
    } >"$work/integrity"
    cp "$work/integrity" "$POLICIES_DIR/.upstream-integrity"
}

if [ "$changed" -eq 0 ]; then
    echo "Policies are up to date."
    if [ "$apply" = true ]; then
        record_upstream_pins
    fi
    exit 0
fi

if [ "$apply" != true ]; then
    echo
    echo "Review the changes above, then re-run with --apply."
    exit 0
fi

# policies/VERSION is read from the checkout: validate it before it reaches
# bash arithmetic, where a value such as a[$(cmd)] runs the subscript as a
# command.
current="$(cat "$POLICIES_DIR/VERSION")"
case "$current" in
'' | *[!0-9]*)
    echo "error: policies/VERSION is not a number: '$current'" >&2
    exit 1
    ;;
esac
next=$((current + 1))

# Snapshot what --apply writes, so a failing guard suite restores the vendored
# set exactly as it was (the upstream pins included).
backup="$work/backup"
mkdir -p "$backup"
for name in "${FILES[@]}" VERSION .upstream-version .upstream-integrity; do
    if [ -f "$POLICIES_DIR/$name" ]; then
        cp "$POLICIES_DIR/$name" "$backup/$name"
    fi
done
restore_policies() {
    local name
    for name in "${FILES[@]}" VERSION .upstream-version .upstream-integrity; do
        if [ -f "$backup/$name" ]; then
            cp "$backup/$name" "$POLICIES_DIR/$name"
        else
            rm -f -- "$POLICIES_DIR/$name"
        fi
    done
}

for entry in "${to_copy[@]}"; do
    cp "${entry%:*}" "$POLICIES_DIR/${entry##*:}"
done
echo "$next" >"$POLICIES_DIR/VERSION"
record_upstream_pins
echo
echo "Applied. policies/VERSION: $current -> $next"

# The guard suite runs after the write so it judges the new set: when it fails
# the vendored files go back to what they were.
if node "$REPO_ROOT/tests/security-guard.test.mjs"; then
    echo "Next: bump GUARD_VERSION in extensions/pi-security-guard/policy.mjs and update policies/README.md."
else
    status=$?
    restore_policies
    echo "error: tests/security-guard.test.mjs failed; policies/ restored (VERSION $current)" >&2
    exit "$status"
fi
