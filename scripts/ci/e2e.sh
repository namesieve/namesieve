#!/bin/sh
# Lint and run the end-to-end tests. Runs in the uv container, locally (make e2e).
# Usage: e2e.sh [docs|node]
#   docs   Format the tests and write test_scenarios.md.
#   node   Test the program of a release that the node built. CI puts uv in PATH.
set -eu
export UV_CACHE_DIR="${UV_CACHE_DIR:-$PWD/.cache/uv}"
export UV_PROJECT_ENVIRONMENT="${UV_PROJECT_ENVIRONMENT:-$PWD/.cache/e2e-venv}"
export PYTHONDONTWRITEBYTECODE=1
export NAMESIEVE_BIN="${NAMESIEVE_BIN:-$PWD/target/debug/namesieve}"
case "${1:-}" in
node)
    NAMESIEVE_BIN=$(ls "$PWD"/node-outputs/namesieve-*-"$(uname -m)"-linux-gnu)
    # The version of the uv image.
    export UV_PYTHON=3.14
    chmod +x "$NAMESIEVE_BIN"
    # release.sh checks the version. Only other builds end with -dev.
    set -- --deselect cli/test_check.py::TestCheck::test_version
    ;;
esac
cd e2e
if [ "${1:-}" = docs ]; then
    uv run --locked ruff check --no-cache --fix .
    uv run --locked ruff format --no-cache .
    uv run --locked python build_docs.py
    exit
fi
uv run --locked ruff check --no-cache .
uv run --locked ruff format --no-cache --check .
uv run --locked python build_docs.py --check
uv run --locked pytest -q -rs -p no:cacheprovider "$@"
