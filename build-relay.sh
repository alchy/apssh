#!/usr/bin/env bash
# Jednotny build wrapper pro ap-relay (macOS / Linux) s podporou vzdaleneho Linux buildu (--remote / --key).
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=tools/build/common.sh
source "$SCRIPT_DIR/tools/build/common.sh"

SRC_DIR="$REPO_ROOT/relay"
BUILD_DIR="$REPO_ROOT/build-relay"
VENV_DIR="$BUILD_DIR/.venv"
LAYERS_JSON="$SRC_DIR/layers.json"

REMOTE_HOST="${AP_RELAY_BUILD_HOST:-}"
SSH_KEY="${AP_RELAY_BUILD_KEY:-}"
IMAGE_TAG="localhost/ap-relay:latest"

usage() {
    cat <<'EOF'
Pouziti: ./build-relay.sh [volby] <target>

Targety:
  check            Overi prostredi (Python 3, git, deps/ithaca-lib, podman nebo ssh pro --remote)
  clean            Smaze build-relay/
  build-all        Submoduly + .venv v build-relay/.venv + pytest + codemap.py --lint
  build-all prod   Testy + lint + stavba kontejneru (lokalne podman nebo vzdalene pres --remote) + export do dist/relay/
  build-all-prod   Alias pro `build-all prod`

Volby:
  --remote <user@host>   Vzdaleny Linux host pro stavbu kontejneru (nebo env AP_RELAY_BUILD_HOST)
  --key <cesta-k-klici>  SSH klic pro pripojeni k --remote (nebo env AP_RELAY_BUILD_KEY)
  --tag <tag>            Tag vysledneho kontejneru (vychozi: localhost/ap-relay:latest)
EOF
}

POSITIONAL=()
while [[ $# -gt 0 ]]; do
    case "$1" in
        --remote)
            [[ $# -ge 2 ]] || die "--remote vyzaduje hodnotu <user@host>"
            REMOTE_HOST="$2"
            shift 2
            ;;
        --key)
            [[ $# -ge 2 ]] || die "--key vyzaduje cestu k SSH klici"
            SSH_KEY="$2"
            shift 2
            ;;
        --tag)
            [[ $# -ge 2 ]] || die "--tag vyzaduje nazev tagu"
            IMAGE_TAG="$2"
            shift 2
            ;;
        -h|--help|help)
            usage
            exit 0
            ;;
        *)
            POSITIONAL+=("$1")
            shift
            ;;
    esac
done

cmd="${POSITIONAL[0]:-help}"
sub="${POSITIONAL[1]:-}"
if [[ "$cmd" == "build-all" && "$sub" == "prod" ]]; then
    cmd="build-all-prod"
fi

check_relay_env() {
    local ok=0
    require_tool git git || ok=1
    require_tool python3 python3 || ok=1
    check_submodule || ok=1
    if [[ -n "$REMOTE_HOST" ]]; then
        require_tool ssh ssh || ok=1
        require_tool tar tar || ok=1
        if [[ -n "$SSH_KEY" && ! -f "$SSH_KEY" ]]; then
            printf '[build] CHYBI SSH klic: %s\n' "$SSH_KEY" >&2
            ok=1
        fi
    else
        require_tool podman podman || ok=1
    fi
    if [[ "$ok" -ne 0 ]]; then
        die "Kontrola prostredi pro relay selhala (dopln chybejici nastroje vyse)."
    fi
    if [[ -n "$REMOTE_HOST" ]]; then
        info "Prostredi relay OK (remote build: $REMOTE_HOST, $(python3 --version))."
    else
        info "Prostredi relay OK (lokalni podman, $(python3 --version))."
    fi
}

setup_venv_and_test() {
    mkdir -p "$BUILD_DIR"
    if [[ ! -x "$VENV_DIR/bin/python" ]]; then
        info "Vytvarim Python .venv v $VENV_DIR..."
        python3 -m venv "$VENV_DIR"
    fi
    info "Instaluji zavislosti relay[test] do $VENV_DIR..."
    "$VENV_DIR/bin/pip" install --quiet --upgrade pip
    "$VENV_DIR/bin/pip" install --quiet -e "$SRC_DIR[test]"
    info "Spoustim pytest v relay/..."
    (cd "$SRC_DIR" && "$VENV_DIR/bin/pytest")
    run_codemap_lint "$SRC_DIR" "$LAYERS_JSON"
}

build_container_local() {
    info "Stavim kontejner ap-relay lokalne (tag: $IMAGE_TAG)..."
    "$SRC_DIR/deploy/container-build-ap-relay.sh" "$IMAGE_TAG"
    local out_dir="$REPO_ROOT/dist/relay"
    mkdir -p "$out_dir"
    printf 'image=%s\nmode=local\n' "$IMAGE_TAG" > "$out_dir/build-info.txt"
    info "Kontejner $IMAGE_TAG sestaven lokalne (info v $out_dir/build-info.txt)."
}

build_container_remote() {
    # Overeni tvaru tagu a hostu proti injection v shellu a podstrceni voleb (zadny uvodni '-').
    if [[ ! "$IMAGE_TAG" =~ ^[a-zA-Z0-9][a-zA-Z0-9._/:@-]*$ ]]; then
        die "Neplatny tvar tagu kontejneru: $IMAGE_TAG"
    fi
    if [[ ! "$REMOTE_HOST" =~ ^[a-zA-Z0-9][a-zA-Z0-9._@:-]*$ ]]; then
        die "Neplatny tvar vzdaleneho hostu: $REMOTE_HOST"
    fi

    local ssh_opts=(-o BatchMode=yes -o StrictHostKeyChecking=accept-new)
    if [[ -n "$SSH_KEY" ]]; then
        ssh_opts+=(-i "$SSH_KEY")
    fi

    local quoted_tag
    quoted_tag="$(printf '%q' "$IMAGE_TAG")"

    info "Prenasim cisty kontext relay/ (bez tajemstvi) na $REMOTE_HOST a stavim kontejner $IMAGE_TAG..."
    # Vytvor cisty archiv bez tajemstvi (.env, *secret*, *.key, *.pem, .venv, __pycache__, tests)
    # a posli ho pres rouru primo do ssh, kde se rozbali do docasne slozky a po stavbe smaze.
    tar -C "$SRC_DIR" -czf - \
        --exclude='.venv' \
        --exclude='__pycache__' \
        --exclude='*.pyc' \
        --exclude='.env*' \
        --exclude='*.env' \
        --exclude='secrets' \
        --exclude='*secret*.conf' \
        --exclude='*.key' \
        --exclude='*.pem' \
        --exclude='.git' \
        --exclude='tests' \
        . \
    | ssh "${ssh_opts[@]}" -- "$REMOTE_HOST" \
        "set -euo pipefail; \
         WORK=\$(mktemp -d /tmp/ap-relay-build.XXXXXX); \
         trap 'rm -rf \"\$WORK\"' EXIT; \
         tar -xzf - -C \"\$WORK\"; \
         mkdir -p \"\$WORK/dist\"; \
         podman build --format docker -t $quoted_tag -f \"\$WORK/deploy/Containerfile.ap-relay\" \"\$WORK\""

    local out_dir="$REPO_ROOT/dist/relay"
    mkdir -p "$out_dir"
    printf 'image=%s\nmode=remote\nhost=%s\n' "$IMAGE_TAG" "$REMOTE_HOST" > "$out_dir/build-info.txt"
    info "Kontejner $IMAGE_TAG sestaven na $REMOTE_HOST (info v $out_dir/build-info.txt)."
}

case "$cmd" in
    check)
        check_relay_env
        ;;
    clean)
        clean_dir "$BUILD_DIR"
        ;;
    build-all)
        ensure_submodules
        check_relay_env
        setup_venv_and_test
        ;;
    build-all-prod)
        ensure_submodules
        check_relay_env
        setup_venv_and_test
        if [[ -n "$REMOTE_HOST" ]]; then
            build_container_remote
        else
            build_container_local
        fi
        ;;
    help)
        usage
        ;;
    *)
        usage >&2
        die "Neznamy target: $cmd"
        ;;
esac
