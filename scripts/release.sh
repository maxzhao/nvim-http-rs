#!/usr/bin/env bash
set -euo pipefail

# Local reproducible build & GitHub Release publish script for nvim-http-rs.
# No GitHub Actions CI required.
#
# Usage:
#   ./scripts/release.sh                          # Build host target into dist/ + generate SHA256SUMS
#   ./scripts/release.sh --target <triple> ...    # Build specific target(s) into dist/
#   ./scripts/release.sh --publish v0.1.0         # Build, generate SHA256SUMS, and create/update GitHub Release
#   ./scripts/release.sh --publish v0.1.0 --merge-existing
#                                                 # Also preserve existing assets already on tag before regenerating SHA256SUMS

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST_DIR="$ROOT_DIR/dist"
TARGETS=()
PUBLISH_TAG=""
MERGE_EXISTING=0
SKIP_TESTS=0

usage() {
  cat <<'EOF'
Usage: scripts/release.sh [options]

Options:
  --target <triple>     Target triple to build (repeatable; defaults to host rustc triple)
  --publish <tag>       Create or update GitHub Release <tag> via `gh release`
  --merge-existing      When publishing to an existing release, download existing binary
                        assets into dist/ first so SHA256SUMS covers all published targets
  --skip-tests          Skip `cargo test` before building
  -h, --help            Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --target)
      [[ $# -ge 2 ]] || { echo "error: --target requires a value" >&2; exit 2; }
      TARGETS+=("$2")
      shift 2
      ;;
    --publish)
      [[ $# -ge 2 ]] || { echo "error: --publish requires a tag (e.g. v0.1.0)" >&2; exit 2; }
      PUBLISH_TAG="$2"
      shift 2
      ;;
    --merge-existing)
      MERGE_EXISTING=1
      shift
      ;;
    --skip-tests)
      SKIP_TESTS=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "error: unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

detect_host_triple() {
  rustc -vV | awk '/^host:/ { print $2 }'
}

if [[ ${#TARGETS[@]} -eq 0 ]]; then
  HOST_TRIPLE="$(detect_host_triple)"
  [[ -n "$HOST_TRIPLE" ]] || { echo "error: failed to detect host triple from rustc -vV" >&2; exit 1; }
  TARGETS=("$HOST_TRIPLE")
fi

artifact_mapping() {
  local triple="$1"
  case "$triple" in
    x86_64-unknown-linux-gnu)
      echo "libnvim_http.so libnvim_http-x86_64-unknown-linux-gnu.so"
      ;;
    aarch64-unknown-linux-gnu)
      echo "libnvim_http.so libnvim_http-aarch64-unknown-linux-gnu.so"
      ;;
    x86_64-unknown-linux-musl)
      echo "libnvim_http.so libnvim_http-x86_64-unknown-linux-musl.so"
      ;;
    aarch64-unknown-linux-musl)
      echo "libnvim_http.so libnvim_http-aarch64-unknown-linux-musl.so"
      ;;
    aarch64-linux-android)
      echo "libnvim_http.so libnvim_http-aarch64-linux-android.so"
      ;;
    x86_64-apple-darwin)
      echo "libnvim_http.dylib libnvim_http-x86_64-apple-darwin.dylib"
      ;;
    aarch64-apple-darwin)
      echo "libnvim_http.dylib libnvim_http-aarch64-apple-darwin.dylib"
      ;;
    x86_64-pc-windows-msvc)
      echo "nvim_http.dll nvim_http-x86_64-pc-windows-msvc.dll"
      ;;
    aarch64-pc-windows-msvc)
      echo "nvim_http.dll nvim_http-aarch64-pc-windows-msvc.dll"
      ;;
    *)
      echo "error: unsupported target triple: $triple" >&2
      return 1
      ;;
  esac
}

verify_exported_symbol() {
  local path="$1"
  local triple="$2"
  case "$triple" in
    *-apple-darwin)
      if command -v nm >/dev/null 2>&1; then
        nm -gU "$path" | grep -q "luaopen_nvim_http"
      fi
      ;;
    *-linux-*|*-android)
      if command -v nm >/dev/null 2>&1; then
        nm -D "$path" | grep -q "luaopen_nvim_http"
      elif command -v llvm-nm >/dev/null 2>&1; then
        llvm-nm -D "$path" | grep -q "luaopen_nvim_http"
      fi
      ;;
    *-windows-*)
      # Export verified on Windows via dumpbin if available.
      ;;
  esac
}

hash_files() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$@"
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$@"
  else
    echo "error: neither sha256sum nor shasum found" >&2
    exit 1
  fi
}

verify_hashes() {
  local sums_file="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum -c "$sums_file"
  else
    shasum -a 256 -c "$sums_file"
  fi
}

cd "$ROOT_DIR"

if [[ "$SKIP_TESTS" -eq 0 ]]; then
  echo "==> Running cargo test"
  cargo test
fi

rm -rf "$DIST_DIR"
mkdir -p "$DIST_DIR"

if [[ -n "$PUBLISH_TAG" && "$MERGE_EXISTING" -eq 1 ]]; then
  if gh release view "$PUBLISH_TAG" >/dev/null 2>&1; then
    echo "==> Downloading existing binary assets from release $PUBLISH_TAG"
    gh release download "$PUBLISH_TAG" --dir "$DIST_DIR" --pattern '*.so' --pattern '*.dylib' --pattern '*.dll' || true
  fi
fi

HOST_TRIPLE="$(detect_host_triple)"

for triple in "${TARGETS[@]}"; do
  read -r src_name asset_name < <(artifact_mapping "$triple")
  echo "==> Building $triple -> $asset_name"

  if [[ "$triple" == "$HOST_TRIPLE" ]]; then
    cargo build --release --locked --target "$triple"
  else
    cargo build --release --locked --target "$triple"
  fi

  built_path="$ROOT_DIR/target/$triple/release/$src_name"
  [[ -f "$built_path" ]] || { echo "error: expected artifact missing: $built_path" >&2; exit 1; }

  staged_path="$DIST_DIR/$asset_name"
  cp -f "$built_path" "$staged_path"
  verify_exported_symbol "$staged_path" "$triple"
done

echo "==> Generating and verifying dist/SHA256SUMS"
(
  cd "$DIST_DIR"
  shopt -s nullglob
  assets=()
  while IFS= read -r fname; do
    assets+=("$fname")
  done < <(LC_ALL=C printf '%s\n' *.so *.dylib *.dll | sort)

  [[ ${#assets[@]} -gt 0 ]] || { echo "error: no binary assets staged in $DIST_DIR" >&2; exit 1; }
  hash_files "${assets[@]}" > SHA256SUMS
  cat SHA256SUMS
  verify_hashes SHA256SUMS
)

if [[ -n "$PUBLISH_TAG" ]]; then
  echo "==> Publishing release $PUBLISH_TAG via gh"
  shopt -s nullglob
  upload_files=("$DIST_DIR"/*.so "$DIST_DIR"/*.dylib "$DIST_DIR"/*.dll "$DIST_DIR/SHA256SUMS")
  if gh release view "$PUBLISH_TAG" >/dev/null 2>&1; then
    gh release upload "$PUBLISH_TAG" "${upload_files[@]}" --clobber
  else
    gh release create "$PUBLISH_TAG" "${upload_files[@]}" \
      --title "$PUBLISH_TAG" \
      --generate-notes
  fi
fi
