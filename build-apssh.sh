#!/usr/bin/env bash
# Jednotny build wrapper pro aplikaci apssh (macOS / Linux).
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=tools/build/common.sh
source "$SCRIPT_DIR/tools/build/common.sh"

SRC_DIR="$REPO_ROOT/apssh"
BUILD_DIR="$REPO_ROOT/build-apssh"
LAYERS_JSON="$SRC_DIR/docs/layers.json"

usage() {
    cat <<'EOF'
Pouziti: ./build-apssh.sh <target>

Targety:
  check            Overi prostredi (prekladac, CMake, Ninja, Python 3, deps/ithaca-lib)
  clean            Smaze build-apssh/
  build-all        Vyvojovy build (RelWithDebInfo, testy ON, APSSH_ENABLE_TEST_HOOKS=ON) + testy + lint
  build-all prod   Produkcni build (Release, APSSH_ENABLE_TEST_HOOKS=OFF, hardening) + testy + export do dist/apssh/
  build-all-prod   Alias pro `build-all prod`
EOF
}

stage_apssh_prod() {
    local files=(
        "$BUILD_DIR/apssh"
        "$BUILD_DIR/LICENSE-libssh.txt"
    )
    if [[ -f "$BUILD_DIR/lib/libapssh.dylib" ]]; then
        files+=("$BUILD_DIR/lib/libapssh.dylib")
    elif [[ -f "$BUILD_DIR/lib/libapssh.so" ]]; then
        files+=("$BUILD_DIR/lib/libapssh.so")
    fi
    if [[ -f "$BUILD_DIR/lib/libssh.dylib" ]]; then
        files+=("$BUILD_DIR/lib/libssh.dylib")
    elif [[ -f "$BUILD_DIR/lib/libssh.so" ]]; then
        files+=("$BUILD_DIR/lib/libssh.so")
    fi
    stage_dist_files "apssh" "${files[@]}"
}

cmd="${1:-help}"
sub="${2:-}"
if [[ "$cmd" == "build-all" && "$sub" == "prod" ]]; then
    cmd="build-all-prod"
fi

case "$cmd" in
    check)
        check_cmake_env
        ;;
    clean)
        clean_dir "$BUILD_DIR"
        ;;
    build-all)
        ensure_submodules
        check_cmake_env
        run_cmake_build "apssh" "$SRC_DIR" "$BUILD_DIR" "dev" \
            -DAPSSH_BUILD_TESTS=ON \
            -DAPSSH_ENABLE_TEST_HOOKS=ON
        run_codemap_lint "$SRC_DIR" "$LAYERS_JSON"
        ;;
    build-all-prod)
        ensure_submodules
        check_cmake_env
        run_cmake_build "apssh" "$SRC_DIR" "$BUILD_DIR" "prod" \
            -DAPSSH_BUILD_TESTS=ON \
            -DAPSSH_ENABLE_TEST_HOOKS=OFF
        run_codemap_lint "$SRC_DIR" "$LAYERS_JSON"
        stage_apssh_prod
        ;;
    help|-h|--help)
        usage
        ;;
    *)
        usage >&2
        die "Neznamy target: $cmd"
        ;;
esac
