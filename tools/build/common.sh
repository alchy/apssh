#!/usr/bin/env bash
# Sdilena logika pro build wrappery (build-apssh.sh, build-apchat.sh, build-relay.sh).
# Vychozi rezim je PLNE VERBOSE (kompletni vypis prostredi, git stavu, konfigurace, prekladu,
# testu ctest -V / pytest -v, SHA-256 kontrolnich souctu a dynamickych zavislosti binarek).
# Spousti se pres `source tools/build/common.sh`.

set -euo pipefail

REPO_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
BUILD_VERBOSE="${AP_BUILD_VERBOSE:-1}"

info()    { printf '[build] %s\n' "$*"; }
section() {
    printf '\n==============================================================================\n'
    printf '[build] %s\n' "$*"
    printf '==============================================================================\n'
}
warn()    { printf '[build] WARNING: %s\n' "$*" >&2; }
die()     { printf '[build] ERROR: %s\n' "$*" >&2; exit 1; }

detect_os() {
    case "$(uname -s)" in
        Darwin) echo "macos" ;;
        Linux)  echo "linux" ;;
        *)      echo "other" ;;
    esac
}

sha256_file() {
    local file="$1"
    if command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$file" | awk '{print $1}'
    elif command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$file" | awk '{print $1}'
    else
        python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$file"
    fi
}

human_size() {
    python3 -c '
import os, sys
n = os.path.getsize(sys.argv[1])
if n >= 1024 * 1024:
    print(f"{n:,} B ({n / (1024*1024):.2f} MiB)")
elif n >= 1024:
    print(f"{n:,} B ({n / 1024:.1f} KiB)")
else:
    print(f"{n} B")
' "$1"
}

print_git_summary() {
    local label="$1"
    local dir="$2"
    if [[ ! -d "$dir/.git" && ! -f "$dir/.git" ]]; then
        printf '  %-18s (neni git repozitar: %s)\n' "$label:" "$dir"
        return 0
    fi
    local sha subject dirty_count state
    sha="$(git -C "$dir" rev-parse HEAD 2>/dev/null || echo 'neznamy')"
    subject="$(git -C "$dir" log -1 --format='%cs %s' 2>/dev/null || echo '')"
    dirty_count="$(git -C "$dir" status --porcelain 2>/dev/null | wc -l | tr -d ' ')"
    if [[ "$dirty_count" == "0" ]]; then
        state="clean"
    else
        state="dirty ($dirty_count zmenenych/novych souboru)"
    fi
    printf '  %-18s %s [%s]\n' "$label:" "$sha" "$state"
    if [[ -n "$subject" ]]; then
        printf '  %-18s %s\n' "" "$subject"
    fi
}

print_build_banner() {
    local component="$1"
    local target_desc="$2"
    section "START SESTAVENI: $component ($target_desc)"
    printf '  Cas startu:        %s\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
    printf '  Operacni system:   %s (%s / %s)\n' "$(detect_os)" "$(uname -s -r)" "$(uname -m)"
    printf '  Koren repozitare:  %s\n' "$REPO_ROOT"
    print_git_summary "Aplikacni repo" "$REPO_ROOT"
    print_git_summary "ithaca-lib" "$REPO_ROOT/deps/ithaca-lib"
    if command -v c++ >/dev/null 2>&1; then
        printf '  C++ prekladac:     %s (%s)\n' "$(command -v c++)" "$(c++ --version | head -n1)"
    elif command -v clang++ >/dev/null 2>&1; then
        printf '  C++ prekladac:     %s (%s)\n' "$(command -v clang++)" "$(clang++ --version | head -n1)"
    elif command -v g++ >/dev/null 2>&1; then
        printf '  C++ prekladac:     %s (%s)\n' "$(command -v g++)" "$(g++ --version | head -n1)"
    fi
    if command -v cmake >/dev/null 2>&1; then
        printf '  CMake:             %s (%s)\n' "$(command -v cmake)" "$(cmake --version | head -n1)"
    fi
    if command -v ninja >/dev/null 2>&1; then
        printf '  Ninja:             %s (verze %s)\n' "$(command -v ninja)" "$(ninja --version)"
    fi
    if command -v python3 >/dev/null 2>&1; then
        printf '  Python 3:          %s (%s)\n' "$(command -v python3)" "$(python3 --version)"
    fi
    if command -v podman >/dev/null 2>&1; then
        printf '  Podman:            %s (%s)\n' "$(command -v podman)" "$(podman --version)"
    fi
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
    local exclude_list="${3:-}"
    local codemap="$REPO_ROOT/deps/ithaca-lib/tools/codemap.py"
    if [[ ! -f "$codemap" ]]; then
        warn "codemap.py nenalezen v $codemap, preskakuji lint."
        return 0
    fi
    section "ARCHITEKTONICKY LINT VRSTEV (${target_dir#$REPO_ROOT/})"
    local args=(--root "$target_dir" --lint)
    if [[ -n "$layers_json" && -f "$layers_json" ]]; then
        args+=(--layers "$layers_json")
    fi
    if [[ -n "$exclude_list" ]]; then
        args+=(--exclude "$exclude_list")
    fi
    info "Prikaz: python3 ${codemap#$REPO_ROOT/} ${args[*]}"
    python3 "$codemap" "${args[@]}"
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

print_binary_dependencies() {
    local file="$1"
    case "$file" in
        *.txt|*.md|*.json) return 0 ;;
    esac
    if [[ "$(detect_os)" == "macos" ]] && command -v otool >/dev/null 2>&1; then
        if file "$file" 2>/dev/null | grep -q "Mach-O"; then
            printf '      Dynamicke knihovny (otool -L):\n'
            otool -L "$file" | tail -n +2 | sed 's/^[[:space:]]*/        - /'
        fi
    elif [[ "$(detect_os)" == "linux" ]] && command -v readelf >/dev/null 2>&1; then
        if file "$file" 2>/dev/null | grep -q "ELF"; then
            printf '      Dynamicke knihovny (readelf -d NEEDED):\n'
            readelf -d "$file" | grep NEEDED | sed 's/^[[:space:]]*/        - /' || true
        fi
    fi
}

print_artifact_report() {
    local title="$1"
    shift
    section "$title"
    local count=0
    for f in "$@"; do
        if [[ -f "$f" ]]; then
            count=$((count + 1))
            printf '  [%d] %s\n' "$count" "$f"
            printf '      Velikost: %s\n' "$(human_size "$f")"
            printf '      SHA-256:  %s\n' "$(sha256_file "$f")"
            if [[ "$BUILD_VERBOSE" == "1" ]]; then
                print_binary_dependencies "$f"
            fi
        fi
    done
    if [[ "$count" -eq 0 ]]; then
        warn "Zadne vystupni soubory k zobrazeni."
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

    section "CMAKE KONFIGURACE: $name (rezim=$mode, CMAKE_BUILD_TYPE=$build_type)"
    info "Zdrojovy adresar: $src_dir"
    info "Build adresar:    $build_dir"
    info "Volby CMake:      -G Ninja -DCMAKE_BUILD_TYPE=$build_type $*"
    cmake -S "$src_dir" -B "$build_dir" -G Ninja "-DCMAKE_BUILD_TYPE=$build_type" "$@"

    section "KOMPILACE A LINKOVANI: $name"
    local build_args=(--build "$build_dir")
    if [[ "${AP_CMAKE_VERBOSE_COMMANDS:-0}" == "1" ]]; then
        build_args+=(--verbose)
    fi
    cmake "${build_args[@]}"

    section "TESTOVACI SADA (CTest): $name"
    local ctest_args=(--test-dir "$build_dir" --output-on-failure)
    if [[ "$BUILD_VERBOSE" == "1" ]]; then
        ctest_args+=(-V)
    fi
    ctest "${ctest_args[@]}"
}

stage_dist_files() {
    local component="$1"
    shift
    local out_dir="$REPO_ROOT/dist/$component"
    rm -rf "$out_dir"
    mkdir -p "$out_dir"
    local staged_files=()
    for file in "$@"; do
        if [[ -e "$file" ]]; then
            cp -p "$file" "$out_dir/"
            staged_files+=("$out_dir/$(basename "$file")")
        fi
    done
    if [[ "${#staged_files[@]}" -eq 0 ]]; then
        die "Do $out_dir nebyly zkopirovany zadne vystupni soubory."
    fi
    print_artifact_report "PRODUKCNI ARTEFAKTY ($out_dir — ${#staged_files[@]} souboru)" "${staged_files[@]}"
}
