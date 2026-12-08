#!/usr/bin/env bash
set -euo pipefail

# Path remapping for every shipped binary; see the file for why.
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib/build-env.sh"

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
INTEROP_DIR="$ROOT_DIR/interop"
WORKSPACE_TARGET_DIR="$ROOT_DIR/target"
VERSION="$("$ROOT_DIR/scripts/get-version.sh")"

DOTNET_PKG_DIR="$ROOT_DIR/packages/dotnet/DeRec.Library"
RUNTIMES_DIR="$DOTNET_PKG_DIR/runtimes"
SCHEMA_DIR="$DOTNET_PKG_DIR/schema"

# Rust target -> NuGet RID -> expected library filename
#
# Windows (x86_64-pc-windows-msvc -> win-x64 -> derec_library.dll) is not built
# here yet: the release pipeline produces no Windows artifact. The .csproj already
# has a guarded win-x64 pack slot, so a future Windows CI target only needs to
# cross-build the DLL and stage it at runtimes/win-x64/native/ — adding an entry
# below is what would build it here, but is not required for the csproj to pack it.
TARGETS=(
  "aarch64-apple-darwin|osx-arm64|libderec_library.dylib"
  "x86_64-apple-darwin|osx-x64|libderec_library.dylib"
  "x86_64-unknown-linux-gnu|linux-x64|libderec_library.so"
  "aarch64-unknown-linux-gnu|linux-arm64|libderec_library.so"
)

require_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "Missing required command: $1" >&2
    exit 1
  fi
}

log() {
  echo "[prepare-dotnet-package] $*"
}

build_target() {
  local rust_target="$1"

  case "$rust_target" in
    aarch64-apple-darwin)
      log "Building $rust_target with cargo build"
      cargo build --release --features ffi --target "$rust_target"
      ;;
    x86_64-apple-darwin|x86_64-unknown-linux-gnu|aarch64-unknown-linux-gnu)
      log "Building $rust_target with cargo zigbuild"
      cargo zigbuild --release --features ffi --target "$rust_target"
      ;;
    *)
      echo "Unsupported build target in script: $rust_target" >&2
      exit 1
      ;;
  esac
}

stage_target() {
  local rust_target="$1"
  local rid="$2"
  local libname="$3"

  # Every target is built with `--target`, so its artifact always lands in the
  # target-triple subdirectory (never the host default `target/release`).
  # The crate builds as `derec_interop`; the SDK loads it as `derec_library`.
  local source_lib="$WORKSPACE_TARGET_DIR/$rust_target/release/${libname/derec_library/derec_interop}"

  local runtime_dir="$RUNTIMES_DIR/$rid/native"

  if [[ ! -f "$source_lib" ]]; then
    echo "Expected native library not found: $source_lib" >&2
    exit 1
  fi

  mkdir -p "$runtime_dir"
  cp "$source_lib" "$runtime_dir/$libname"

  echo "Staged $libname -> runtimes/$rid/native/"
}

main() {
  require_cmd cargo
  require_cmd rustup
  require_cmd dotnet
  require_cmd cargo-zigbuild

  log "Cleaning previous staged native artifacts"
  rm -rf "$RUNTIMES_DIR/osx-arm64" \
         "$RUNTIMES_DIR/osx-x64" \
         "$RUNTIMES_DIR/linux-x64" \
         "$RUNTIMES_DIR/linux-arm64"

  # The schema ships inside the package so consumers can generate their own
  # code from it without a lib-derec checkout.
  "$ROOT_DIR/scripts/sync-schema.sh" "$SCHEMA_DIR"

  log "Cleaning previous nuget packages"
  rm -f "$DOTNET_PKG_DIR"/bin/Release/*.nupkg
  rm -f "$DOTNET_PKG_DIR"/bin/Release/*.snupkg

  cd "$INTEROP_DIR"

  for entry in "${TARGETS[@]}"; do
    IFS="|" read -r rust_target rid libname <<< "$entry"
    build_target "$rust_target"
    stage_target "$rust_target" "$rid" "$libname"
  done

  cd "$DOTNET_PKG_DIR"
  log "Packing NuGet package"
  dotnet pack -c Release -p:Version="$VERSION"

  log "Package ready:"
  find "$DOTNET_PKG_DIR/bin/Release" -name '*.nupkg' -print
}

main "$@"
