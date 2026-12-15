#!/bin/sh
# @component relay_deploy
# @purpose Postavi obraz Redisu relay z adresare relay/ (spousti ucet sluzby, rootless podman).
# @depends -
#
#     deploy/container-build-ap-redis.sh [tag]
set -eu

TAG="${1:-localhost/ap-redis:latest}"
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)

exec podman build --format docker -t "$TAG" -f "$ROOT/deploy/Containerfile.ap-redis" "$ROOT"
