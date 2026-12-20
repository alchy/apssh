#!/usr/bin/env bash
# Jednotny build wrapper pro aplikaci apssh (macOS / Linux).
# Vychozi rezim je PLNE VERBOSE: vypisuje stav prostredi a gitu, CMake konfiguraci, preklad,
# kompletni vystup CTest (-V), architektonicky lint, kontrolu sdilene libssh (LGPL-2.1) i SHA-256 artefaktu.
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
  build-all        Vyvojovy build (RelWithDebInfo, testy ON, APSSH_ENABLE_TEST_HOOKS=ON, ctest -V) + lint
  build-all prod   Produkcni build (Release, APSSH_ENABLE_TEST_HOOKS=OFF, hardening, ctest -V) + export do dist/apssh/
  build-all-prod   Alias pro `build-all prod`

Promenne prostredi:
  AP_BUILD_VERBOSE=1            Plny verbose vypis testu a zavislosti (vychozi: 1; nastav 0 pro zkraceny)
  AP_CMAKE_VERBOSE_COMMANDS=1   Vypis kazdeho kompilacniho prikazu Ninja (vychozi: 0)
EOF
}

collect_apssh_artifacts() {
    APSSH_ARTIFACTS=()
    [[ -f "$BUILD_DIR/apssh" ]] && APSSH_ARTIFACTS+=("$BUILD_DIR/apssh")
    if [[ -f "$BUILD_DIR/lib/libapssh.dylib" ]]; then
        APSSH_ARTIFACTS+=("$BUILD_DIR/lib/libapssh.dylib")
    elif [[ -f "$BUILD_DIR/lib/libapssh.so" ]]; then
        APSSH_ARTIFACTS+=("$BUILD_DIR/lib/libapssh.so")
    fi
    if [[ -f "$BUILD_DIR/lib/libssh.dylib" ]]; then
        APSSH_ARTIFACTS+=("$BUILD_DIR/lib/libssh.dylib")
    elif [[ -f "$BUILD_DIR/lib/libssh.so" ]]; then
        APSSH_ARTIFACTS+=("$BUILD_DIR/lib/libssh.so")
    fi
    [[ -f "$BUILD_DIR/LICENSE-libssh.txt" ]] && APSSH_ARTIFACTS+=("$BUILD_DIR/LICENSE-libssh.txt")
}

print_apssh_summary() {
    local out_base="$1"
    section "SOUHRN LGPL-2.1 LIBSSH & POUZITI (apssh)"
    printf '  Artefakty:           %s\n' "$out_base"
    printf '  CLI + Nativni GUI:   %s/apssh [--profile <dir>] [gui|status|register|exec|listen|...]\n' "$out_base"
    printf '  Dynamicka libssh:    pribalena jako vymenitelna sdilena knihovna + LICENSE-libssh.txt (LGPL-2.1 §6b)\n'
    printf '  Python SDK:          PYTHONPATH="%s/apssh/python:%s/deps/ithaca-lib/python"\n' "$REPO_ROOT" "$REPO_ROOT"
    printf '  Dokumentace Pythonu: %s/apssh/docs/python.md\n' "$REPO_ROOT"
}

cmd="${1:-help}"
sub="${2:-}"
if [[ "$cmd" == "build-all" && "$sub" == "prod" ]]; then
    cmd="build-all-prod"
fi

case "$cmd" in
    check)
        print_build_banner "apssh" "check"
        check_cmake_env
        ;;
    clean)
        clean_dir "$BUILD_DIR"
        ;;
    build-all)
        ensure_submodules
        print_build_banner "apssh" "build-all (dev / RelWithDebInfo, TEST_HOOKS=ON)"
        check_cmake_env
        run_cmake_build "apssh" "$SRC_DIR" "$BUILD_DIR" "dev" \
            -DAPSSH_BUILD_TESTS=ON \
            -DAPSSH_ENABLE_TEST_HOOKS=ON
        run_codemap_lint "$SRC_DIR" "$LAYERS_JSON"
        collect_apssh_artifacts
        print_artifact_report "VYVOJOVE ARTEFAKTY ($BUILD_DIR)" "${APSSH_ARTIFACTS[@]}"
        print_apssh_summary "$BUILD_DIR"
        ;;
    build-all-prod)
        ensure_submodules
        print_build_banner "apssh" "build-all prod (Release + hardening, TEST_HOOKS=OFF)"
        check_cmake_env
        run_cmake_build "apssh" "$SRC_DIR" "$BUILD_DIR" "prod" \
            -DAPSSH_BUILD_TESTS=ON \
            -DAPSSH_ENABLE_TEST_HOOKS=OFF
        run_codemap_lint "$SRC_DIR" "$LAYERS_JSON"
        collect_apssh_artifacts
        stage_dist_files "apssh" "${APSSH_ARTIFACTS[@]}"
        print_apssh_summary "$REPO_ROOT/dist/apssh"
        ;;
    help|-h|--help)
        usage
        ;;
    *)
        usage >&2
        die "Neznamy target: $cmd"
        ;;
esac
