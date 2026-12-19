#!/usr/bin/env bash
# Sdilena logika pro build wrappery (build-apssh.sh, build-apchat.sh, build-relay.sh).
# Spousti se pres `source tools/build/common.sh`.

set -euo pipefail

REPO_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"

info() { printf '[build] %s\n' "$*"; }
warn() { printf '[build] WARNING: %s\n' "$*" >&2; }
die()  { printf '[build] ERROR: %s\n' "$*" >&2; exit 1; }

detect_os() {
    case "$(uname -s)" in
        Darwin) echo "macos" ;;
        Linux)  echo "linux" ;;
        *)      echo "other" ;;
    esac
}

install_hint() {
    local tool="$1"
    local os
    os="$(detect_os)"
    case "$tool:$os" in
        cxx:macos)      echo "xcode-select --install" ;;
        cxx:linux)      echo "sudo apt-get install -y build-essential   # nebo: sudo dnf groupinstall 'Development Tools'" ;;
        cmake:macos)    echo "brew install cmake" ;;
        cmake:linux)    echo "sudo apt-get install -y cmake   # nebo: sudo dnf install -y cmake" ;;
        ninja:macos)    echo "brew install ninja" ;;
        ninja:linux)    echo "sudo apt-get install -y ninja-build   # nebo: sudo dnf install -y ninja-build" ;;
        python3:macos)  echo "brew install python" ;;
        python3:linux)  echo "sudo apt-get install -y python3 python3-venv   # nebo: sudo dnf install -y python3" ;;
        git:macos)      echo "xcode-select --install   # nebo: brew install git" ;;
        git:linux)      echo "sudo apt-get install -y git   # nebo: sudo dnf install -y git" ;;
        podman:macos)   echo "brew install podman   # nebo pouzij: --remote <user@host>" ;;
        podman:linux)   echo "sudo apt-get install -y podman   # nebo: sudo dnf install -y podman" ;;
        ssh:macos)      echo "xcode-select --install" ;;
        ssh:linux)      echo "sudo apt-get install -y openssh-client   # nebo: sudo dnf install -y openssh-clients" ;;
        tar:*)          echo "Nainstaluj tar ze spravce balicku systemu." ;;
        *)              echo "Nainstaluj '$tool' ze spravce balicku systemu." ;;
    esac
}

require_tool() {
    local tool="$1"
    local hint_key="${2:-$1}"
    if ! command -v "$tool" >/dev/null 2>&1; then
        printf '[build] CHYBI nastroj: %s\n' "$tool" >&2
        printf '[build] Instalace:     %s\n' "$(install_hint "$hint_key")" >&2
        return 1
    fi
}

check_cxx_compiler() {
    if command -v clang++ >/dev/null 2>&1 || command -v g++ >/dev/null 2>&1 || command -v c++ >/dev/null 2>&1; then
        return 0
    fi
    printf '[build] CHYBI C++ prekladac (clang++ / g++ / c++)\n' >&2
    printf '[build] Instalace:     %s\n' "$(install_hint cxx)" >&2
    return 1
}

check_submodule() {
    if [[ ! -f "$REPO_ROOT/deps/ithaca-lib/CMakeLists.txt" ]]; then
        printf '[build] CHYBI git submodul deps/ithaca-lib\n' >&2
        printf '[build] Obnoveni:      git -C "%s" submodule update --init --recursive\n' "$REPO_ROOT" >&2
        return 1
    fi
}

check_cmake_env() {
    local ok=0
    require_tool git git || ok=1
    check_cxx_compiler || ok=1
    require_tool cmake cmake || ok=1
    require_tool ninja ninja || ok=1
    require_tool python3 python3 || ok=1
    check_submodule || ok=1
    if [[ "$ok" -ne 0 ]]; then
        die "Kontrola prostredi selhala (dopln chybejici nastroje vyse)."
    fi
    info "Prostredi OK (cmake $(cmake --version | head -n1 | awk '{print $3}'), ninja $(ninja --version), $(python3 --version))."
}

ensure_submodules() {
    if [[ ! -f "$REPO_ROOT/deps/ithaca-lib/CMakeLists.txt" ]]; then
        info "Inicializuji git submoduly (deps/ithaca-lib)..."
        git -C "$REPO_ROOT" submodule update --init --recursive
    fi
}

run_codemap_lint() {
    local target_dir="$1"
    local layers_json="${2:-}"
    local codemap="$REPO_ROOT/deps/ithaca-lib/tools/codemap.py"
    if [[ ! -f "$codemap" ]]; then
        warn "codemap.py nenalezen v $codemap, preskakuji lint."
        return 0
    fi
    if [[ -n "$layers_json" && -f "$layers_json" ]]; then
        info "Spoustim codemap.py --lint (${target_dir#$REPO_ROOT/})..."
        python3 "$codemap" --root "$target_dir" --lint --layers "$layers_json"
    else
        info "Spoustim codemap.py --lint (${target_dir#$REPO_ROOT/})..."
        python3 "$codemap" --root "$target_dir" --lint
    fi
}

clean_dir() {
    local dir="$1"
    if [[ -d "$dir" ]]; then
        info "Mazu $dir..."
        rm -rf "$dir"
    else
        info "Adresar $dir neexistuje (jiz cisto)."
    fi
}

run_cmake_build() {
    local name="$1"
    local src_dir="$2"
    local build_dir="$3"
    local mode="$4"
    shift 4

    local build_type="RelWithDebInfo"
    if [[ "$mode" == "prod" ]]; then
        build_type="Release"
    fi

    info "Konfiguruji $name ($mode, $build_type) -> $build_dir"
    cmake -S "$src_dir" -B "$build_dir" -G Ninja "-DCMAKE_BUILD_TYPE=$build_type" "$@"

    info "Prekladam $name..."
    cmake --build "$build_dir"

    info "Spoustim testy $name..."
    ctest --test-dir "$build_dir" --output-on-failure
}

stage_dist_files() {
    local component="$1"
    shift
    local out_dir="$REPO_ROOT/dist/$component"
    rm -rf "$out_dir"
    mkdir -p "$out_dir"
    local copied=0
    for file in "$@"; do
        if [[ -e "$file" ]]; then
            cp -p "$file" "$out_dir/"
            copied=$((copied + 1))
        fi
    done
    if [[ "$copied" -eq 0 ]]; then
        die "Do $out_dir nebyly zkopirovany zadne vystupni soubory."
    fi
    info "Produkce ulozena do $out_dir ($copied souboru)."
}
