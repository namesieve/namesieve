#!/bin/sh
# Print the release version of the commit: <major>.<minor> of Cargo.toml, then the number of merges on main.
# The number goes up with each merge, so the versions sort. It needs the full history.
set -eu
g() { git -c safe.directory="$PWD" "$@"; }
[ "$(g rev-parse --is-shallow-repository)" = false ] || { echo "version: the clone has no full history" >&2; exit 1; }
base=$(sed -n '/^\[workspace\.package\]/,/^\[/s/^version = "\([0-9]*\.[0-9]*\)\.[0-9]*"$/\1/p' Cargo.toml)
[ -n "$base" ] || { echo "version: no version in Cargo.toml" >&2; exit 1; }
echo "$base.$(g rev-list --count --first-parent HEAD)"
