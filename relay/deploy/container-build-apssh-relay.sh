#!/bin/sh
# @component relay_deploy
# @purpose Postavi obraz relay z adresare relay/ (spousti ucet sluzby, rootless podman).
# @depends -
#
#     deploy/container-build-apssh-relay.sh [tag]
set -eu

TAG="${1:-localhost/apssh-relay:latest}"
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)

# --format docker: v OCI formatu podman HEALTHCHECK zahodi.
exec podman build --format docker -t "$TAG" -f "$ROOT/deploy/Containerfile.apssh-relay" "$ROOT"
