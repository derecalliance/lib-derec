#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 DeRec Alliance. All rights reserved.
#
# Asserts every publishable artifact reports the version `get-version.sh`
# resolves from library/Cargo.toml.
#
# Every package takes its version from one place, but by different routes:
# six crates read it directly, nodejs and web have it
# merged into a generated manifest, .NET receives it as a `dotnet pack`
# argument, react-native has it written into a staged manifest, and Go carries
# it only as a git tag. A bump that misses one of those is invisible until
# something is published at the wrong version — which is not recoverable on
# crates.io, and awkward everywhere else.
#
# Two things beyond the artifacts themselves:
#
#   * The version pins the crates use to depend on *each other*. These live
#     in library/Cargo.toml, types/Cargo.toml, primitives/Cargo.toml,
#     interop/Cargo.toml and plugins/postgres-sqlx/Cargo.toml and are easy
#     to bump the packages without.
#   * The Go module tag. Go has no manifest, so the tag is the version — and
#     it is pushed after publishing, so during `make all` it is normally
#     absent. That one is a warning, never a failure.

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
EXPECTED="$("$ROOT_DIR/scripts/get-version.sh")"

failures=0
warnings=0

check() {
  local name="$1" actual="$2"
  if [[ "$actual" == "$EXPECTED" ]]; then
    printf '  %-26s %s\n' "$name" "$actual"
  else
    printf '  %-26s %s   EXPECTED %s\n' "$name" "${actual:-<missing>}" "$EXPECTED" >&2
    failures=$((failures + 1))
  fi
}

crate_version() {
  awk -F'"' '$1 ~ /^version = / { print $2; exit }' "$ROOT_DIR/$1/Cargo.toml"
}

json_version() {
  [[ -f "$1" ]] || return 0
  node -e 'process.stdout.write(require(process.argv[1]).version || "")' "$1"
}

echo "expected version: $EXPECTED"

check "crate: derec-proto"        "$(crate_version protobufs)"
check "crate: derec-cryptography" "$(crate_version cryptography)"
check "crate: derec-types"        "$(crate_version types)"
check "crate: derec-primitives"   "$(crate_version primitives)"
check "crate: derec-library"      "$(crate_version library)"
check "crate: derec-interop"      "$(crate_version interop)"
check "crate: derec-postgres-sqlx" "$(crate_version plugins/postgres-sqlx)"

# The crates are also pinned to each other by version inside
# library/Cargo.toml. Bumping the package versions and forgetting these
# publishes a derec-library that depends on the *previous* derec-proto — which
# resolves, builds, and is wrong, with no way to correct it after the fact
# because crates.io versions are immutable.
while read -r line dep actual; do
  check "  dep pin: $dep:$line" "$actual"
done < <(
  awk -F'"' '/^derec-(proto|cryptography|types|primitives) = \{ version = "/ {
    split($0, name, " ");
    print NR, name[1], $2
  }' "$ROOT_DIR/library/Cargo.toml"
)

# derec-types depends on derec-proto too, so its pin goes stale the same way.
while read -r line dep actual; do
  check "  types pin: $dep:$line" "$actual"
done < <(
  awk -F'"' '/^derec-proto = \{ version = "/ {
    split($0, name, " ");
    print NR, name[1], $2
  }' "$ROOT_DIR/types/Cargo.toml"
)

# derec-primitives depends on derec-proto, derec-cryptography and derec-types,
# so its pins go stale the same way.
while read -r line dep actual; do
  check "  primitives pin: $dep:$line" "$actual"
done < <(
  awk -F'"' '/^derec-(proto|cryptography|types) = \{ version = "/ {
    split($0, name, " ");
    print NR, name[1], $2
  }' "$ROOT_DIR/primitives/Cargo.toml"
)

# derec-interop is never published, but it builds every SDK artifact from the
# in-tree crates, so a stale pin there fails to resolve the same way.
while read -r line dep actual; do
  check "  interop pin: $dep:$line" "$actual"
done < <(
  awk -F'"' '/^derec-(proto|cryptography|types|library) = \{ version = "/ {
    split($0, name, " ");
    print NR, name[1], $2
  }' "$ROOT_DIR/interop/Cargo.toml"
)

# derec-postgres-sqlx is published against derec-types and derec-proto, so
# its pins go stale the same way.
while read -r line dep actual; do
  check "  postgres-sqlx pin: $dep:$line" "$actual"
done < <(
  awk -F'"' '/^derec-(proto|types) = \{ version = "/ {
    split($0, name, " ");
    print NR, name[1], $2
  }' "$ROOT_DIR/plugins/postgres-sqlx/Cargo.toml"
)

check "npm: nodejs"       "$(json_version "$ROOT_DIR/library/target/pkg-nodejs/package.json")"
check "npm: web"          "$(json_version "$ROOT_DIR/library/target/pkg-web/package.json")"
check "npm: react-native" "$(json_version "$ROOT_DIR/library/target/pkg-react-native/package.json")"

# The tracked development manifest is the only one carrying a literal version
# in git, so it is the only one that can silently fall behind a bump.
check "npm: react-native (src)" \
  "$(json_version "$ROOT_DIR/packages/react-native/package.json")"

nupkg="$(ls "$ROOT_DIR/packages/dotnet/DeRec.Library/bin/Release/DeRec.Library.$EXPECTED.nupkg" 2>/dev/null || true)"
check "nuget: DeRec.Library" \
  "$([[ -n "$nupkg" ]] && basename "$nupkg" | sed 's/^DeRec\.Library\.//;s/\.nupkg$//' || true)"

# The staged react-native manifest must be the publish one. Shipping the
# development manifest puts `devDependencies` and `scripts` into the registry
# metadata, which is what happened to 0.0.1.
staged="$ROOT_DIR/library/target/pkg-react-native/package.json"
if [[ -f "$staged" ]] && node -e '
    const m = require(process.argv[1]);
    process.exit("devDependencies" in m || "scripts" in m ? 1 : 0);
  ' "$staged"; then
  printf '  %-26s %s\n' "npm: react-native manifest" "publish (no devDependencies)"
else
  printf '  %-26s %s\n' "npm: react-native manifest" "DEVELOPMENT MANIFEST STAGED" >&2
  failures=$((failures + 1))
fi

# Go is the one package with no manifest to read: a module's version *is* its
# git tag. That makes it the only artifact whose version cannot be confirmed
# from a built file, and the tag is pushed *after* publishing rather than
# before — so during `make all` its absence is the normal case and must not
# fail the build. It is reported instead, because it is also the one release
# step nothing else in this script can verify for you.
go_tag="packages/go/v$EXPECTED"
if git -C "$ROOT_DIR" rev-parse -q --verify "refs/tags/$go_tag" >/dev/null 2>&1; then
  printf '  %-26s %s\n' "go: module tag" "$go_tag"
else
  printf '  %-26s %s\n' "go: module tag" "$go_tag not created yet (warning)"
  warnings=$((warnings + 1))
fi

if (( failures > 0 )); then
  echo "" >&2
  echo "$failures artifact(s) disagree with library/Cargo.toml." >&2
  exit 1
fi

echo "all artifacts agree at $EXPECTED"
if (( warnings > 0 )); then
  echo "$warnings warning(s): see above. Not a build failure."
fi
