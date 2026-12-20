#!/bin/sh
# @component relay_deploy
# @purpose Postavi obraz relay z adresare relay/ (zabali cisty `git archive HEAD` zdroju apssh/ + apchat/ a ithaca-lib do `.build-src/`).
# @depends -
#
#     deploy/container-build-ap-relay.sh [tag]
#
# Programy apssh a apchat ke stazeni (jeden balik na system): Linux prelozi obraz sam z cisteho
# `git archive HEAD` v `.build-src/apps-src.tar.gz` (zadny neautentizovany git fetch z verejneho internetu),
# sestaveni pro Windows vezme z relay/dist/ (musi byt ze stejnych commitu).
set -eu

TAG="${1:-localhost/ap-relay:latest}"
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
REPO_ROOT=$(CDPATH= cd -- "$ROOT/.." && pwd)
BUILD_SRC="$ROOT/.build-src"

cleanup() {
    if [ "${OWN_BUILD_SRC:-0}" = "1" ]; then
        rm -rf "$BUILD_SRC"
    fi
}
trap cleanup EXIT

archive_tree() {
    repo_dir="$1"
    commit="$2"
    out_tar="$3"
    shift 3
    if [ -z "$(git -C "$repo_dir" status --porcelain -- "$@")" ]; then
        git -C "$repo_dir" archive --format=tar.gz "$commit" "$@" > "$out_tar"
    else
        python3 - "$repo_dir" "$out_tar" "$@" <<'PY'
import os, subprocess, sys, tarfile
repo, out_tar, paths = sys.argv[1], sys.argv[2], sys.argv[3:]
cmd = ["git", "-C", repo, "ls-files", "-z", "--cached", "--others", "--exclude-standard"]
if paths:
    cmd += ["--"] + paths
raw = subprocess.check_output(cmd)
files = sorted({p.decode("utf-8") for p in raw.split(b"\0") if p})
with tarfile.open(out_tar, "w:gz", format=tarfile.PAX_FORMAT) as tf:
    for rel in files:
        full = os.path.join(repo, rel)
        if not os.path.lexists(full) or os.path.isdir(full):
            continue
        st = os.lstat(full)
        ti = tarfile.TarInfo(rel)
        ti.mtime = int(st.st_mtime)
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
    fi
}

if [ ! -s "$BUILD_SRC/apps-src.tar.gz" ]; then
    OWN_BUILD_SRC=1
    rm -rf "$BUILD_SRC"
    mkdir -p "$BUILD_SRC"
    APPS_COMMIT="${APPS_COMMIT:-$(git -C "$REPO_ROOT" rev-parse HEAD)}"
    ITHACA_LIB_COMMIT="${ITHACA_LIB_COMMIT:-$(git -C "$REPO_ROOT/deps/ithaca-lib" rev-parse HEAD)}"
    archive_tree "$REPO_ROOT" "$APPS_COMMIT" "$BUILD_SRC/apps-src.tar.gz" apssh apchat
    if git -C "$REPO_ROOT/deps/ithaca-lib" rev-parse --verify "${ITHACA_LIB_COMMIT}^{commit}" >/dev/null 2>&1; then
        archive_tree "$REPO_ROOT/deps/ithaca-lib" "$ITHACA_LIB_COMMIT" "$BUILD_SRC/ithaca-lib-src.tar.gz"
    fi
else
    APPS_COMMIT="${APPS_COMMIT:-$(git -C "$REPO_ROOT" rev-parse HEAD)}"
    ITHACA_LIB_COMMIT="${ITHACA_LIB_COMMIT:-$(git -C "$REPO_ROOT/deps/ithaca-lib" rev-parse HEAD)}"
fi

# COPY dist/ v Containerfile potrebuje slozku i bez sestaveni pro Windows.
mkdir -p "$ROOT/dist"
if [ ! -f "$ROOT/dist/apssh-windows-x86_64.json" ]; then
    echo "pozn.: relay/dist/ nema sestaveni pro Windows - obraz nabidne ke stazeni jen Linux" >&2
fi

# --format docker: v OCI formatu podman HEALTHCHECK zahodi.
podman build --format docker \
    --build-arg "ITHACA_LIB_COMMIT=$ITHACA_LIB_COMMIT" \
    --build-arg "APPS_COMMIT=$APPS_COMMIT" \
    -t "$TAG" \
    -f "$ROOT/deploy/Containerfile.ap-relay" \
    "$ROOT"
