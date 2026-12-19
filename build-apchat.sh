#!/usr/bin/env bash
# Jednotny build wrapper pro aplikaci apchat (macOS / Linux).
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=tools/build/common.sh
source "$SCRIPT_DIR/tools/build/common.sh"

SRC_DIR="$REPO_ROOT/apchat"
BUILD_DIR="$REPO_ROOT/build-apchat"
LAYERS_JSON="$SRC_DIR/docs/layers.json"

usage() {
    cat <<'EOF'
Pouziti: ./build-apchat.sh <target>

Targety:
  check            Overi prostredi (prekladac, CMake, Ninja, Python 3, deps/ithaca-lib)
  clean            Smaze build-apchat/
  build-all        Vyvojovy build (RelWithDebInfo, testy ON) + testy + lint
  build-all prod   Produkcni build (Release, hardening) + testy + export do dist/apchat/
  build-all-prod   Alias pro `build-all prod`
EOF
}

stage_apchat_prod() {
    local files=(
        "$BUILD_DIR/apchat"
    )
    if [[ -f "$BUILD_DIR/lib/libapchat.dylib" ]]; then
        files+=("$BUILD_DIR/lib/libapchat.dylib")
    elif [[ -f "$BUILD_DIR/lib/libapchat.so" ]]; then
        files+=("$BUILD_DIR/lib/libapchat.so")
    fi
    stage_dist_files "apchat" "${files[@]}"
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
        run_cmake_build "apchat" "$SRC_DIR" "$BUILD_DIR" "dev" \
            -DAPCHAT_BUILD_TESTS=ON
        run_codemap_lint "$SRC_DIR" "$LAYERS_JSON"
        ;;
    build-all-prod)
        ensure_submodules
        check_cmake_env
        run_cmake_build "apchat" "$SRC_DIR" "$BUILD_DIR" "prod" \
            -DAPCHAT_BUILD_TESTS=ON
        run_codemap_lint "$SRC_DIR" "$LAYERS_JSON"
        stage_apchat_prod
        ;;
    help|-h|--help)
        usage
        ;;
    *)
        usage >&2
        die "Neznamy target: $cmd"
        ;;
esac
