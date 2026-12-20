#!/usr/bin/env bash
# Jednotny build wrapper pro aplikaci apchat (macOS / Linux).
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=tools/build/common.sh
source "$SCRIPT_DIR/tools/build/common.sh"

SRC_DIR="$REPO_ROOT/apchat"
BUILD_DIR="$REPO_ROOT/build-apchat"
LAYERS_JSON="$SRC_DIR/docs/layers.json"
CODEMAP_EXCLUDE="3rd-party,vendor,2refactor,.git,.venv,logs,orchestrator_data,node_modules,__pycache__,docs,proposal-eye,proposal-asset-models,.claude,CAPChatTotp,CAPChatV2"

run_apchat_codemap_lint() {
    local codemap="$REPO_ROOT/deps/ithaca-lib/tools/codemap.py"
    info "Spoustim codemap.py --lint (apchat)..."
    python3 "$codemap" --root "$SRC_DIR" --lint --layers "$LAYERS_JSON" --exclude "$CODEMAP_EXCLUDE"
}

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
    if [[ -f "$BUILD_DIR/apchat-totp-helper" ]]; then
        files+=("$BUILD_DIR/apchat-totp-helper")
    fi
    for lib_stem in libapchat_v2 libapchat_totp libapchat; do
        if [[ -f "$BUILD_DIR/lib/${lib_stem}.dylib" ]]; then
            files+=("$BUILD_DIR/lib/${lib_stem}.dylib")
        elif [[ -f "$BUILD_DIR/lib/${lib_stem}.so" ]]; then
            files+=("$BUILD_DIR/lib/${lib_stem}.so")
        fi
    done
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
        run_apchat_codemap_lint
        ;;
    build-all-prod)
        ensure_submodules
        check_cmake_env
        run_cmake_build "apchat" "$SRC_DIR" "$BUILD_DIR" "prod" \
            -DAPCHAT_BUILD_TESTS=ON
        run_apchat_codemap_lint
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
