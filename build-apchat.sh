#!/usr/bin/env bash
# Jednotny build wrapper pro aplikaci apchat (macOS / Linux).
# Vychozi rezim je PLNE VERBOSE: vypisuje stav prostredi a gitu, CMake konfiguraci, preklad,
# kompletni vystup CTest (-V), architektonicky lint, binarni izolaci TOTP enklavy i SHA-256 artefaktu.
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=tools/build/common.sh
source "$SCRIPT_DIR/tools/build/common.sh"

SRC_DIR="$REPO_ROOT/apchat"
BUILD_DIR="$REPO_ROOT/build-apchat"
LAYERS_JSON="$SRC_DIR/docs/layers.json"
CODEMAP_EXCLUDE="3rd-party,vendor,2refactor,.git,.venv,logs,orchestrator_data,node_modules,__pycache__,docs,proposal-eye,proposal-asset-models,.claude,CAPChatTotp,CAPChatV2"

usage() {
    cat <<'EOF'
Pouziti: ./build-apchat.sh <target>

Targety:
  check            Overi prostredi (prekladac, CMake, Ninja, Python 3, deps/ithaca-lib)
  clean            Smaze build-apchat/
  build-all        Vyvojovy build (RelWithDebInfo, testy ON, ctest -V) + lint + vypis artefaktu
  build-all prod   Produkcni build (Release, hardening, ctest -V) + lint + export do dist/apchat/
  build-all-prod   Alias pro `build-all prod`

Promenne prostredi:
  AP_BUILD_VERBOSE=1            Plny verbose vypis testu a zavislosti (vychozi: 1; nastav 0 pro zkraceny)
  AP_CMAKE_VERBOSE_COMMANDS=1   Vypis kazdeho kompilacniho prikazu Ninja (vychozi: 0)
EOF
}

collect_apchat_artifacts() {
    APCHAT_ARTIFACTS=()
    [[ -f "$BUILD_DIR/apchat" ]] && APCHAT_ARTIFACTS+=("$BUILD_DIR/apchat")
    [[ -f "$BUILD_DIR/apchat-totp-helper" ]] && APCHAT_ARTIFACTS+=("$BUILD_DIR/apchat-totp-helper")
    for lib_stem in libapchat_v2 libapchat_totp libapchat; do
        if [[ -f "$BUILD_DIR/lib/${lib_stem}.dylib" ]]; then
            APCHAT_ARTIFACTS+=("$BUILD_DIR/lib/${lib_stem}.dylib")
        elif [[ -f "$BUILD_DIR/lib/${lib_stem}.so" ]]; then
            APCHAT_ARTIFACTS+=("$BUILD_DIR/lib/${lib_stem}.so")
        fi
    done
}

print_apchat_summary() {
    local out_base="$1"
    section "SOUHRN IZOLACE TOTP ENKLAVY & POUZITI (apchat)"
    printf '  Artefakty:           %s\n' "$out_base"
    printf '  Desktop GUI + CLI:   %s/apchat [--profile <dir>] [window|status|register|...]\n' "$out_base"
    printf '  Izolovana enklava:   %s/apchat-totp-helper (0 SQLite, 0 apchat_v2, 0 sitovych symbolu)\n' "$out_base"
    printf '  Python SDK (v2+TOTP): PYTHONPATH="%s/apchat/python:%s/deps/ithaca-lib/python"\n' "$REPO_ROOT" "$REPO_ROOT"
    printf '  Dokumentace Pythonu: %s/apchat/docs/python.md\n' "$REPO_ROOT"
}

cmd="${1:-help}"
sub="${2:-}"
if [[ "$cmd" == "build-all" && "$sub" == "prod" ]]; then
    cmd="build-all-prod"
fi

case "$cmd" in
    check)
        print_build_banner "apchat" "check"
        check_cmake_env
        ;;
    clean)
        clean_dir "$BUILD_DIR"
        ;;
    build-all)
        ensure_submodules
        print_build_banner "apchat" "build-all (dev / RelWithDebInfo)"
        check_cmake_env
        run_cmake_build "apchat" "$SRC_DIR" "$BUILD_DIR" "dev" \
            -DAPCHAT_BUILD_TESTS=ON
        run_codemap_lint "$SRC_DIR" "$LAYERS_JSON" "$CODEMAP_EXCLUDE"
        collect_apchat_artifacts
        print_artifact_report "VYVOJOVE ARTEFAKTY ($BUILD_DIR)" "${APCHAT_ARTIFACTS[@]}"
        print_apchat_summary "$BUILD_DIR"
        ;;
    build-all-prod)
        ensure_submodules
        print_build_banner "apchat" "build-all prod (Release + hardening)"
        check_cmake_env
        run_cmake_build "apchat" "$SRC_DIR" "$BUILD_DIR" "prod" \
            -DAPCHAT_BUILD_TESTS=ON
        run_codemap_lint "$SRC_DIR" "$LAYERS_JSON" "$CODEMAP_EXCLUDE"
        collect_apchat_artifacts
        stage_dist_files "apchat" "${APCHAT_ARTIFACTS[@]}"
        print_apchat_summary "$REPO_ROOT/dist/apchat"
        ;;
    help|-h|--help)
        usage
        ;;
    *)
        usage >&2
        die "Neznamy target: $cmd"
        ;;
esac
