#!/bin/sh
# @component relay_deploy
# @purpose Postavi obraz relay z adresare relay/ (spousti ucet sluzby, rootless podman).
# @depends -
#
#     deploy/container-build-apssh-relay.sh [tag]
#
# Programy apssh a apchat ke stazeni (jeden balik na system): Linux prelozi obraz sam (zdroje apchat
# stahne z APCHAT_COMMIT, ne z pracovni kopie), sestaveni pro Windows vezme z relay/dist/
# (deploy/build-windows-client.ps1, musi byt ze stejnych commitu - jinak stavba skonci).
set -eu

TAG="${1:-localhost/apssh-relay:latest}"
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)

# COPY dist/ v Containerfile potrebuje slozku i bez sestaveni pro Windows.
mkdir -p "$ROOT/dist"
if [ ! -f "$ROOT/dist/apssh-windows-x86_64.json" ]; then
    echo "pozn.: relay/dist/ nema sestaveni pro Windows - obraz nabidne ke stazeni jen Linux" >&2
fi

# --format docker: v OCI formatu podman HEALTHCHECK zahodi.
exec podman build --format docker -t "$TAG" -f "$ROOT/deploy/Containerfile.apssh-relay" "$ROOT"
