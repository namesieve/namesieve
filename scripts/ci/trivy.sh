#!/bin/sh
# Known CVEs in the lock files, leaked secrets and misconfigurations. Any severity fails.
# The cache is in the workspace, because the container has little local storage.
set -eu
CACHE="${WORKSPACE:-$PWD}/.cache/trivy"
export TRIVY_CACHE_DIR="$CACHE" TMPDIR="$CACHE/tmp"
mkdir -p "$TMPDIR"
trivy fs --quiet --exit-code 1 --scanners vuln,secret,misconfig \
    --skip-dirs target --skip-dirs .cargo-home --skip-dirs .cache .
