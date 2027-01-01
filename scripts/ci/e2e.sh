#!/bin/sh
# Lint and run the end-to-end tests. Runs in the uv container, locally (make e2e).
# Usage: e2e.sh [docs|network|release]
#   docs     Format the tests and write test_scenarios.md.
#   network  Run the tests that change the network of the container. It writes no files in the worktree.
#   release  Test the program in dist/ (make release).
set -eu
export UV_CACHE_DIR="${UV_CACHE_DIR:-$PWD/.cache/uv}"
export UV_PROJECT_ENVIRONMENT="${UV_PROJECT_ENVIRONMENT:-$PWD/.cache/e2e-venv}"
export PYTHONDONTWRITEBYTECODE=1
export NAMESIEVE_BIN="${NAMESIEVE_BIN:-$PWD/target/debug/namesieve}"
case "${1:-}" in
network)
    # Not with uv, because root must not own the files of its cache.
    cd e2e
    exec "$UV_PROJECT_ENVIRONMENT/bin/python" -m pytest -q -p no:cacheprovider clients/test_neighbors.py
    ;;
release)
    NAMESIEVE_BIN=$(ls "$PWD"/dist/namesieve-*-"$(uname -m)"-linux-gnu)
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
