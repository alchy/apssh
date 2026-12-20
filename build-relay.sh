#!/usr/bin/env bash
# Jednotny build wrapper pro ap-relay (macOS / Linux) s podporou vzdaleneho Linux buildu (--remote / --key).
# Vychozi rezim je PLNE VERBOSE: vypisuje stav prostredi a gitu, instalaci zavislosti, kompletni
# vystup pytest (-v), architektonicky lint, podrobnosti sestaveneho kontejneru vcetne SHA-256 manifestu
# klientskych baliku ke stazeni a kontrolu / vypis Zero-TOFU X25519 klice relaye v DNS TXT.
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=tools/build/common.sh
source "$SCRIPT_DIR/tools/build/common.sh"

SRC_DIR="$REPO_ROOT/relay"
BUILD_DIR="$REPO_ROOT/build-relay"
VENV_DIR="$BUILD_DIR/.venv"
LAYERS_JSON="$SRC_DIR/layers.json"
DNS_HELPER="$REPO_ROOT/tools/build/check_relay_dns.py"

REMOTE_HOST="${AP_RELAY_BUILD_HOST:-}"
SSH_KEY="${AP_RELAY_BUILD_KEY:-}"
RELAY_PUBLIC_HOST="${AP_RELAY_PUBLIC_HOST:-}"
IMAGE_TAG="localhost/ap-relay:latest"

usage() {
    cat <<'EOF'
Pouziti: ./build-relay.sh [volby] <target>

Targety:
  check                  Overi prostredi (Python 3, git, deps/ithaca-lib, podman nebo ssh pro --remote)
  clean                  Smaze build-relay/
  build-all              Submoduly + .venv v build-relay/.venv + pytest -v + codemap.py --lint
  build-all prod         Testy + lint + stavba kontejneru + vypis SHA-256 manifestu + kontrola DNS TXT klice
  build-all-prod         Alias pro `build-all prod`
  check-dns <domena>     Nacte zivy /ap/v1/compat z <domena>, zkontroluje TXT _ap.<domena> a vypise DNS zaznam

Volby:
  --remote <user@host>   Vzdaleny Linux host pro stavbu kontejneru (nebo env AP_RELAY_BUILD_HOST)
  --key <cesta-k-klici>  SSH klic pro pripojeni k --remote (nebo env AP_RELAY_BUILD_KEY)
  --relay-host <domena>  Verejne jmeno nasazeneho relaye pro kontrolu Zero-TOFU DNS TXT klice (env AP_RELAY_PUBLIC_HOST)
  --tag <tag>            Tag vysledneho kontejneru (vychozi: localhost/ap-relay:latest)

Promenne prostredi:
  AP_BUILD_VERBOSE=1            Plny verbose vypis pytest -v a inspekce obrazu (vychozi: 1; nastav 0 pro zkraceny)
  AP_LIBRARY=<cesta>            Volitelna cesta ke zkompilovane libap (.dylib/.so) pro zive C++ E2E testy
  AP_ALLOW_DIRTY_PROD_BUILD=1   Povolit `build-all prod` i s necommitnutymi zmenami v pracovnim strome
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
        --relay-host)
            [[ $# -ge 2 ]] || die "--relay-host vyzaduje verejnou domenu relaye"
            RELAY_PUBLIC_HOST="$2"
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
        if [[ -n "$SSH_KEY" && ! ! -f "$SSH_KEY" ]]; then
            :
        elif [[ -n "$SSH_KEY" && ! -f "$SSH_KEY" ]]; then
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
        info "Prostredi relay OK (remote build host: $REMOTE_HOST, tag: $IMAGE_TAG, $(python3 --version))."
    else
        info "Prostredi relay OK (lokalni podman, tag: $IMAGE_TAG, $(python3 --version))."
    fi
    if [[ -z "${AP_LIBRARY:-}" ]]; then
        for candidate in \
            "$REPO_ROOT/deps/ithaca-lib/build/ap/libap.dylib" \
            "$REPO_ROOT/deps/ithaca-lib/build/ap/libap.so"; do
            if [[ -f "$candidate" ]]; then
                export AP_LIBRARY="$candidate"
                break
            fi
        done
    fi
    if [[ -n "${AP_LIBRARY:-}" ]]; then
        info "Zive C++ jadro pro E2E testy (AP_LIBRARY): $AP_LIBRARY"
    else
        info "AP_LIBRARY neni nastavena (testy bez zkompilovane libap preskoci zive C++ E2E a pobězi nad protokolem)."
    fi
}

setup_venv_and_test() {
    section "PYTHON PROSTREDI & ZAVISLOSTI (relay)"
    mkdir -p "$BUILD_DIR"
    if [[ ! -x "$VENV_DIR/bin/python" ]]; then
        info "Vytvarim Python .venv v $VENV_DIR..."
        python3 -m venv "$VENV_DIR"
    fi
    info "Instaluji / aktualizuji zavislosti relay[test] v $VENV_DIR..."
    if [[ "$BUILD_VERBOSE" == "1" ]]; then
        "$VENV_DIR/bin/pip" install --upgrade pip
        "$VENV_DIR/bin/pip" install -e "$SRC_DIR[test]"
    else
        "$VENV_DIR/bin/pip" install --quiet --upgrade pip
        "$VENV_DIR/bin/pip" install --quiet -e "$SRC_DIR[test]"
    fi

    section "TESTOVACI SADA (pytest): relay"
    local pytest_args=()
    if [[ "$BUILD_VERBOSE" == "1" ]]; then
        pytest_args+=(-v)
    fi
    (cd "$SRC_DIR" && "$VENV_DIR/bin/pytest" "${pytest_args[@]}")
    run_codemap_lint "$SRC_DIR" "$LAYERS_JSON"
    if [[ -d "$SRC_DIR/docs/code-map" ]]; then
        python3 "$REPO_ROOT/deps/ithaca-lib/tools/codemap.py" --root "$SRC_DIR" --out "$SRC_DIR/docs/code-map" --check
    fi
}

check_clean_prod_tree() {
    local dirty_apps dirty_lib
    dirty_apps="$(git -C "$REPO_ROOT" status --porcelain -- relay apssh apchat)"
    dirty_lib="$(git -C "$REPO_ROOT/deps/ithaca-lib" status --porcelain)"
    if [[ -n "$dirty_apps" || -n "$dirty_lib" ]]; then
        if [[ "${AP_ALLOW_DIRTY_PROD_BUILD:-0}" == "1" ]]; then
            info "VAROVANI: Pracovni strom obsahuje necommitnute zmeny, ale AP_ALLOW_DIRTY_PROD_BUILD=1 je nastaveno - pokracuji."
            return 0
        fi
        {
            printf '[build] CHYBA: Produkcni sestaveni (build-all prod) vyzaduje cisty git pracovni strom!\n'
            if [[ -n "$dirty_apps" ]]; then
                printf '[build] Necommitnute zmeny v relay / apssh / apchat:\n%s\n' "$dirty_apps"
            fi
            if [[ -n "$dirty_lib" ]]; then
                printf '[build] Necommitnute zmeny v deps/ithaca-lib:\n%s\n' "$dirty_lib"
            fi
            printf '[build] Commitnete nebo odlozte zmeny (git status), pripadne pro testovaci sestaveni nastavte AP_ALLOW_DIRTY_PROD_BUILD=1.\n'
        } >&2
        exit 1
    fi
}

archive_git_tree_or_worktree() {
    local repo_dir="$1"
    local commit="$2"
    local out_tar="$3"
    local epoch="$4"
    shift 4
    if [[ -z "$(git -C "$repo_dir" status --porcelain -- "$@")" ]]; then
        info "  deterministicky git archiv ($commit, mtime=$epoch) z $repo_dir -> $out_tar"
    else
        info "  pracovni strom obsahuje necommitnute zmeny -> deterministicky archiv (mtime=$epoch) z $repo_dir -> $out_tar"
    fi
    LC_ALL=C python3 - "$repo_dir" "$commit" "$out_tar" "$epoch" "$@" <<'PY'
import gzip, io, os, subprocess, sys, tarfile

repo, commit, out_tar, epoch_str, paths = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5:]
epoch = int(epoch_str)
dirty_cmd = ["git", "-C", repo, "status", "--porcelain"]
if paths:
    dirty_cmd += ["--"] + paths
is_clean = not subprocess.check_output(dirty_cmd).strip()

with open(out_tar, "wb") as raw_fh:
    with gzip.GzipFile(filename="", mode="wb", fileobj=raw_fh, mtime=0) as gz_fh:
        with tarfile.open(mode="w", fileobj=gz_fh, format=tarfile.PAX_FORMAT) as tf:
            if is_clean:
                arch_cmd = ["git", "-C", repo, "archive", "--format=tar", commit]
                if paths:
                    arch_cmd += ["--"] + paths
                raw_tar = subprocess.check_output(arch_cmd)
                with tarfile.open(mode="r:", fileobj=io.BytesIO(raw_tar)) as src_tf:
                    members = sorted(src_tf.getmembers(), key=lambda m: m.name.encode("utf-8"))
                    for member in members:
                        if member.isdir() or member.name == "pax_global_header":
                            continue
                        ti = tarfile.TarInfo(member.name)
                        ti.mtime = epoch
                        ti.uid = ti.gid = 0
                        ti.uname = ti.gname = "root"
                        if member.issym():
                            ti.type = tarfile.SYMTYPE
                            ti.linkname = member.linkname
                            ti.mode = 0o777
                            tf.addfile(ti)
                        elif member.isfile():
                            extracted = src_tf.extractfile(member)
                            data = extracted.read() if extracted is not None else b""
                            ti.size = len(data)
                            ti.mode = 0o755 if (member.mode & 0o111) else 0o644
                            tf.addfile(ti, io.BytesIO(data))
            else:
                ls_cmd = ["git", "-C", repo, "ls-files", "-z", "--cached", "--others", "--exclude-standard"]
                if paths:
                    ls_cmd += ["--"] + paths
                raw = subprocess.check_output(ls_cmd)
                files = sorted({p.decode("utf-8") for p in raw.split(b"\0") if p}, key=lambda s: s.encode("utf-8"))
                for rel in files:
                    full = os.path.join(repo, rel)
                    if not os.path.lexists(full) or os.path.isdir(full):
                        continue
                    st = os.lstat(full)
                    ti = tarfile.TarInfo(rel)
                    ti.mtime = epoch
                    ti.uid = ti.gid = 0
                    ti.uname = ti.gname = "root"
                    if os.path.islink(full):
                        ti.type = tarfile.SYMTYPE
                        ti.linkname = os.readlink(full)
                        ti.mode = 0o777
                        tf.addfile(ti)
                    elif os.path.isfile(full):
                        ti.size = st.st_size
                        ti.mode = 0o755 if (st.st_mode & 0o111) else 0o644
                        with open(full, "rb") as fh:
                            tf.addfile(ti, fh)
PY
    info "  Hotovo: $(basename "$out_tar") ($(human_size "$out_tar"), SHA-256 $(sha256_file "$out_tar"))"
}

prepare_build_sources() {
    section "PRIPRAVA ZDROJOVYCH ARCHIVU PRO KONTEJNER"
    local build_src="$SRC_DIR/.build-src"
    rm -rf "$build_src"
    mkdir -p "$build_src"
    APPS_COMMIT="$(git -C "$REPO_ROOT" rev-parse HEAD)"
    ITHACA_LIB_COMMIT="$(git -C "$REPO_ROOT/deps/ithaca-lib" rev-parse HEAD)"
    SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git -C "$REPO_ROOT" log -1 --format=%ct 2>/dev/null || echo 1735689600)}"
    if [[ ! "$SOURCE_DATE_EPOCH" =~ ^[0-9]+$ ]]; then
        SOURCE_DATE_EPOCH=1735689600
    fi
    local lib_epoch
    lib_epoch="$(git -C "$REPO_ROOT/deps/ithaca-lib" log -1 --format=%ct "$ITHACA_LIB_COMMIT" 2>/dev/null || echo "$SOURCE_DATE_EPOCH")"
    if [[ ! "$lib_epoch" =~ ^[0-9]+$ ]]; then
        lib_epoch="$SOURCE_DATE_EPOCH"
    fi
    if [[ ! "$APPS_COMMIT" =~ ^[0-9a-f]{40}$ ]]; then
        die "Neplatny APPS_COMMIT: $APPS_COMMIT"
    fi
    if [[ ! "$ITHACA_LIB_COMMIT" =~ ^[0-9a-f]{40}$ ]]; then
        die "Neplatny ITHACA_LIB_COMMIT: $ITHACA_LIB_COMMIT"
    fi
    info "APPS_COMMIT:       $APPS_COMMIT"
    info "ITHACA_LIB_COMMIT: $ITHACA_LIB_COMMIT"
    info "SOURCE_DATE_EPOCH: $SOURCE_DATE_EPOCH"
    archive_git_tree_or_worktree "$REPO_ROOT" "$APPS_COMMIT" "$build_src/apps-src.tar.gz" "$SOURCE_DATE_EPOCH" apssh apchat
    archive_git_tree_or_worktree "$REPO_ROOT/deps/ithaca-lib" "$ITHACA_LIB_COMMIT" "$build_src/ithaca-lib-src.tar.gz" "$lib_epoch"
}

cleanup_build_sources() {
    rm -rf "$SRC_DIR/.build-src"
}

print_manifest_and_dns_summary() {
    local manifest_json="$1"
    local image_id="$2"
    local mode_label="$3"
    local out_dir="$REPO_ROOT/dist/relay"
    mkdir -p "$out_dir"

    printf 'image=%s\nimage_id=%s\nmode=%s\nhost=%s\napps_commit=%s\nithaca_lib_commit=%s\n' \
        "$IMAGE_TAG" "$image_id" "$mode_label" "${REMOTE_HOST:-localhost}" "$APPS_COMMIT" "$ITHACA_LIB_COMMIT" \
        > "$out_dir/build-info.txt"

    section "SOUHRN OBRAZU KONTEJNERU & MANIFESTU STAZENI"
    printf '  Tag obrazu:        %s\n' "$IMAGE_TAG"
    printf '  ID obrazu:         %s\n' "$image_id"
    printf '  Misto sestaveni:   %s\n' "${REMOTE_HOST:-localhost (lokalni podman)}"
    printf '  APPS_COMMIT:       %s\n' "$APPS_COMMIT"
    printf '  ITHACA_LIB_COMMIT: %s\n' "$ITHACA_LIB_COMMIT"
    printf '  Metadata ulozena:  %s/build-info.txt\n' "$out_dir"

    if [[ -n "$manifest_json" ]]; then
        printf '%s\n' "$manifest_json" > "$out_dir/manifest.json"
        printf '  Manifest ulozen:   %s/manifest.json\n\n' "$out_dir"
        python3 - "$out_dir/manifest.json" <<'PY'
import json, sys
m = json.load(open(sys.argv[1], encoding="utf-8"))
print(f"  Vestaveny /opt/ap/download/manifest.json (built_at={m.get('built_at')}, version={m.get('version')}):")
if m.get("ed25519_pubkey"):
    print(f"  Ed25519 pubkey:    {m['ed25519_pubkey']}")
for idx, f in enumerate(m.get("files", []), 1):
    print(f"    [{idx}] {f['file']} ({f['system']}, glibc>={f.get('glibc') or '-'})")
    print(f"        Velikost: {f['size']:,} B ({f['size'] / (1024*1024):.2f} MiB)")
    print(f"        SHA-256:  {f['sha256']}")
    if f.get("ed25519_sig"):
        print(f"        Ed25519:  {f['ed25519_sig'][:32]}...")
    print(f"        Programy: {', '.join(f.get('programs', []))}")
PY
    fi

    if [[ -n "$RELAY_PUBLIC_HOST" ]]; then
        python3 "$DNS_HELPER" --host "$RELAY_PUBLIC_HOST" || true
    else
        section "KONTROLA ZERO-TOFU KLICE SLUZBY & DNS TXT ZAZNAMU"
        cat <<EOF
  Obraz kontejneru neobsahuje soukromy klic AP_RELAY_SERVICE_KEY (ten lezi az na cilovem serveru
  v secrets/ap-relay.env). Pro zobrazeni / kontrolu verejneho X25519 klice a DNS TXT zaznamu:

  1) Proti zivemu nasazenemu relayi:
       ./build-relay.sh check-dns <verejna-domena-relaye>
     (nebo pridejte pri stavbe volbu: --relay-host <verejna-domena-relaye>)

  2) Primo na cilovem serveru z konfigurace kontejneru (i pred spustenim HTTPS):
       podman run --rm --userns keep-id:uid=1000,gid=1000 --env-file \$HOME/secrets/ap-relay.env \\
           -v \$HOME/conf.d:/etc/ap-relay/conf.d:ro,Z $IMAGE_TAG dns-record
EOF
    fi
}

build_container_local() {
    prepare_build_sources
    trap cleanup_build_sources EXIT
    section "LOKALNI STAVBA KONTEJNERU ($IMAGE_TAG)"
    APPS_COMMIT="$APPS_COMMIT" ITHACA_LIB_COMMIT="$ITHACA_LIB_COMMIT" SOURCE_DATE_EPOCH="$SOURCE_DATE_EPOCH" \
        "$SRC_DIR/deploy/container-build-ap-relay.sh" "$IMAGE_TAG"
    cleanup_build_sources
    trap - EXIT

    local image_id manifest_json
    image_id="$(podman image inspect "$IMAGE_TAG" --format '{{.Id}}' 2>/dev/null || echo 'neznamy')"
    manifest_json="$(podman run --rm --entrypoint python "$IMAGE_TAG" -c "import pathlib; print(pathlib.Path('/opt/ap/download/manifest.json').read_text())" 2>/dev/null || true)"
    print_manifest_and_dns_summary "$manifest_json" "$image_id" "local"
}

build_container_remote() {
    if [[ ! "$IMAGE_TAG" =~ ^[a-zA-Z0-9][a-zA-Z0-9._/:@-]*$ ]]; then
        die "Neplatny tvar tagu kontejneru: $IMAGE_TAG"
    fi
    if [[ ! "$REMOTE_HOST" =~ ^[a-zA-Z0-9][a-zA-Z0-9._@:-]*$ ]]; then
        die "Neplatny tvar vzdaleneho hostu: $REMOTE_HOST"
    fi

    prepare_build_sources
    trap cleanup_build_sources EXIT

    local ssh_opts=(-o BatchMode=yes -o StrictHostKeyChecking=accept-new)
    if [[ -n "$SSH_KEY" ]]; then
        ssh_opts+=(-i "$SSH_KEY")
    fi

    local quoted_tag
    quoted_tag="$(printf '%q' "$IMAGE_TAG")"

    section "VZDALENA STAVBA KONTEJNERU ($IMAGE_TAG na $REMOTE_HOST)"
    info "Prenasim cisty kontext relay/ + zdrojove archivy (bez tajemstvi) pres SSH na $REMOTE_HOST..."
    LC_ALL=C python3 - "$SRC_DIR" "$SOURCE_DATE_EPOCH" <<'PY' \
    | ssh "${ssh_opts[@]}" -- "$REMOTE_HOST" \
        "set -euo pipefail; \
         WORK=\$(mktemp -d /tmp/ap-relay-build.XXXXXX); \
         trap 'rm -rf \"\$WORK\"' EXIT; \
         tar -xzf - -C \"\$WORK\"; \
         mkdir -p \"\$WORK/dist\" \"\$WORK/.build-src\"; \
         podman build --format docker \
             --build-arg SOURCE_DATE_EPOCH=$SOURCE_DATE_EPOCH \
             --build-arg ITHACA_LIB_COMMIT=$ITHACA_LIB_COMMIT \
             --build-arg APPS_COMMIT=$APPS_COMMIT \
             -t $quoted_tag -f \"\$WORK/deploy/Containerfile.ap-relay\" \"\$WORK\""
import fnmatch, gzip, os, sys, tarfile

src_dir, epoch = sys.argv[1], int(sys.argv[2])
EXCLUDES = (".venv", "__pycache__", "*.pyc", ".env*", "*.env", "secrets", "*secret*.conf", "*.key", "*.pem", ".git", "tests")

def excluded(rel_path: str) -> bool:
    for part in rel_path.split("/"):
        if any(fnmatch.fnmatch(part, pat) for pat in EXCLUDES):
            return True
    return False

entries: list[str] = []
for root, dirs, files in os.walk(src_dir):
    rel_root = os.path.relpath(root, src_dir).replace(os.sep, "/")
    if rel_root != "." and excluded(rel_root):
        dirs[:] = []
        continue
    dirs[:] = sorted(d for d in dirs if not excluded(d if rel_root == "." else f"{rel_root}/{d}"))
    for name in files:
        rel = name if rel_root == "." else f"{rel_root}/{name}"
        if not excluded(rel):
            entries.append(rel)
entries.sort(key=lambda s: s.encode("utf-8"))

with gzip.GzipFile(filename="", mode="wb", fileobj=sys.stdout.buffer, mtime=0) as gz_fh:
    with tarfile.open(mode="w", fileobj=gz_fh, format=tarfile.PAX_FORMAT) as tf:
        for rel in entries:
            full = os.path.join(src_dir, rel)
            if not os.path.lexists(full) or os.path.isdir(full):
                continue
            st = os.lstat(full)
            ti = tarfile.TarInfo(rel)
            ti.mtime = epoch
            ti.uid = ti.gid = 0
            ti.uname = ti.gname = "root"
            if os.path.islink(full):
                ti.type = tarfile.SYMTYPE
                ti.linkname = os.readlink(full)
                ti.mode = 0o777
                tf.addfile(ti)
            elif os.path.isfile(full):
                ti.size = st.st_size
                ti.mode = 0o755 if (st.st_mode & 0o111) else 0o644
                with open(full, "rb") as fh:
                    tf.addfile(ti, fh)
PY

    cleanup_build_sources
    trap - EXIT

    local image_id manifest_json
    image_id="$(ssh "${ssh_opts[@]}" -- "$REMOTE_HOST" "podman image inspect $quoted_tag --format '{{.Id}}'" 2>/dev/null || echo 'neznamy')"
    manifest_json="$(ssh "${ssh_opts[@]}" -- "$REMOTE_HOST" "podman run --rm --entrypoint python $quoted_tag -c \"import pathlib; print(pathlib.Path('/opt/ap/download/manifest.json').read_text())\"" 2>/dev/null || true)"
    print_manifest_and_dns_summary "$manifest_json" "$image_id" "remote"
}

case "$cmd" in
    check)
        print_build_banner "ap-relay" "check"
        check_relay_env
        ;;
    clean)
        clean_dir "$BUILD_DIR"
        ;;
    check-dns)
        target_host="${sub:-$RELAY_PUBLIC_HOST}"
        [[ -n "$target_host" ]] || die "Pouziti: ./build-relay.sh check-dns <verejna-domena-relaye>"
        python3 "$DNS_HELPER" --host "$target_host"
        ;;
    build-all)
        ensure_submodules
        print_build_banner "ap-relay" "build-all (pytest -v + codemap --lint)"
        check_relay_env
        setup_venv_and_test
        if [[ -n "$RELAY_PUBLIC_HOST" ]]; then
            python3 "$DNS_HELPER" --host "$RELAY_PUBLIC_HOST" || true
        fi
        ;;
    build-all-prod)
        ensure_submodules
        print_build_banner "ap-relay" "build-all prod (testy + lint + kontejner $IMAGE_TAG)"
        check_clean_prod_tree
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
