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
    epoch="$4"
    shift 4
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
}

SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git -C "$REPO_ROOT" log -1 --format=%ct 2>/dev/null || echo 1735689600)}"
case "$SOURCE_DATE_EPOCH" in
    ''|*[!0-9]*) SOURCE_DATE_EPOCH=1735689600 ;;
esac

if [ ! -s "$BUILD_SRC/apps-src.tar.gz" ]; then
    OWN_BUILD_SRC=1
    rm -rf "$BUILD_SRC"
    mkdir -p "$BUILD_SRC"
    APPS_COMMIT="${APPS_COMMIT:-$(git -C "$REPO_ROOT" rev-parse HEAD)}"
    ITHACA_LIB_COMMIT="${ITHACA_LIB_COMMIT:-$(git -C "$REPO_ROOT/deps/ithaca-lib" rev-parse HEAD)}"
    archive_tree "$REPO_ROOT" "$APPS_COMMIT" "$BUILD_SRC/apps-src.tar.gz" "$SOURCE_DATE_EPOCH" apssh apchat
    if git -C "$REPO_ROOT/deps/ithaca-lib" rev-parse --verify "${ITHACA_LIB_COMMIT}^{commit}" >/dev/null 2>&1; then
        LIB_EPOCH="$(git -C "$REPO_ROOT/deps/ithaca-lib" log -1 --format=%ct "$ITHACA_LIB_COMMIT" 2>/dev/null || echo "$SOURCE_DATE_EPOCH")"
        archive_tree "$REPO_ROOT/deps/ithaca-lib" "$ITHACA_LIB_COMMIT" "$BUILD_SRC/ithaca-lib-src.tar.gz" "$LIB_EPOCH"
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

set --
if [ -n "${AP_CONTAINER_PLATFORM:-}" ]; then
    set -- "$@" --platform "$AP_CONTAINER_PLATFORM"
fi
if [ -n "${AP_RELAY_DOWNLOAD_SIGNING_KEY_FILE:-}" ] && [ -f "$AP_RELAY_DOWNLOAD_SIGNING_KEY_FILE" ]; then
    set -- "$@" --secret "id=ap_download_signing_key,src=$AP_RELAY_DOWNLOAD_SIGNING_KEY_FILE"
fi
if [ -n "${AP_RELAY_DOWNLOAD_PUBKEY:-}" ]; then
    set -- "$@" --build-arg "AP_DOWNLOAD_PUBKEY=$AP_RELAY_DOWNLOAD_PUBKEY"
fi

# --format docker: v OCI formatu podman HEALTHCHECK zahodi.
podman build --format docker "$@" \
    --build-arg "SOURCE_DATE_EPOCH=$SOURCE_DATE_EPOCH" \
    --build-arg "ITHACA_LIB_COMMIT=$ITHACA_LIB_COMMIT" \
    --build-arg "APPS_COMMIT=$APPS_COMMIT" \
    -t "$TAG" \
    -f "$ROOT/deploy/Containerfile.ap-relay" \
    "$ROOT"
