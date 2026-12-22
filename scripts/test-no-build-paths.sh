#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 DeRec Alliance. All rights reserved.
#
# Fails when a staged package carries a path of the machine that built it.
#
# Such a path names the account that built the release and the layout of its
# home directory, and it keeps two machines from building identical files.
# `scripts/lib/build-env.sh` rewrites the paths the compiler writes; the
# install name of a macOS shared library comes from the linker, and is set by
# `interop/build.rs`. This check covers both, and any later source, by looking
# at the bytes that are actually published.
#
# Two checks:
#   1. No staged file contains `$HOME` or the repository root.
#   2. Every staged macOS shared library has the install name
#      `@rpath/libderec_library.dylib`.

set -euo pipefail

ROOT="$(git -C "$(dirname "$0")" rev-parse --show-toplevel)"
EXPECTED_INSTALL_NAME="@rpath/libderec_library.dylib"

# What `make all` stages for publication.
STAGED=(
  "$ROOT/library/target/pkg-nodejs"
  "$ROOT/library/target/pkg-web"
  "$ROOT/library/target/pkg-react-native"
  "$ROOT/packages/dotnet/DeRec.Library/runtimes"
  "$ROOT/packages/go/internal/native/lib"
)

failures=0
fail() {
  echo "  FAIL: $*" >&2
  failures=$((failures + 1))
}

scanned=0
for dir in "${STAGED[@]}"; do
  if [[ ! -d "$dir" ]]; then
    fail "staged directory missing: ${dir#"$ROOT"/}"
    continue
  fi
  while IFS= read -r -d '' file; do
    scanned=$((scanned + 1))
    for prefix in "$HOME" "$ROOT"; do
      if LC_ALL=C grep -a -q -F -- "$prefix" "$file"; then
        fail "${file#"$ROOT"/} contains the build path $prefix"
      fi
    done
    if [[ "$file" == *.dylib ]]; then
      install_name="$(otool -D "$file" | sed -n 2p)"
      if [[ "$install_name" != "$EXPECTED_INSTALL_NAME" ]]; then
        fail "${file#"$ROOT"/} has install name '$install_name', expected '$EXPECTED_INSTALL_NAME'"
      fi
    fi
  done < <(find "$dir" -type f -print0)
done

if ((failures > 0)); then
  echo "$failures build-path finding(s) in the staged packages" >&2
  exit 1
fi
echo "no build-machine path in $scanned staged files"
