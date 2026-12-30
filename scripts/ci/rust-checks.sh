#!/bin/sh
# Format, lint and test. Runs in the Rust container, locally (make ci).
# Usage: rust-checks.sh [fmt|lint|test|build|bin]...   Default: fmt lint test.
set -eu
export CARGO_HOME="${CARGO_HOME_DIR:-$PWD/.cargo-home}"
export CARGO_TERM_COLOR=never
[ $# -gt 0 ] || set -- fmt lint test

# The binary reports these with --build-info.
BUILD_COMMIT="${BUILD_COMMIT:-$(git -c safe.directory="$PWD" describe --always --dirty --abbrev=40 --match=-none 2>/dev/null || echo unknown)}"
BUILD_DATE="${BUILD_DATE:-$(date -u +%Y-%m-%dT%H:%M:%SZ)}"
export BUILD_COMMIT BUILD_DATE

# The image has no clippy or rustfmt. Install them from archives that are pinned by hash.
# Change rust-tools.sha256 together with the Rust image.
install_tool() {
    name="$1-$(rustc -V | cut -d' ' -f2)-$(rustc -vV | sed -n 's/^host: //p')"
    hashes="$PWD/scripts/ci/rust-tools.sha256"
    cache="$PWD/.cache/rust-tools"
    mkdir -p "$cache"
    [ -f "$cache/$name.tar.gz" ] ||
        curl -sSf --max-time 300 -o "$cache/$name.tar.gz" "https://static.rust-lang.org/dist/$name.tar.gz"
    (cd "$cache" && grep "  $name.tar.gz\$" "$hashes" | sha256sum --check --quiet --strict -)
    unpacked=$(mktemp -d)
    tar -xzf "$cache/$name.tar.gz" -C "$unpacked"
    "$unpacked/$name/install.sh" --prefix="$(rustc --print sysroot)" --disable-ldconfig >/dev/null
    rm -rf "$unpacked"
}

for step in "$@"; do
    case "$step" in
    fmt | fix)
        cargo fmt --version >/dev/null 2>&1 || install_tool rustfmt
        if [ "$step" = fix ]; then cargo fmt --all; else cargo fmt --all --check; fi
        ;;
    lint)
        cargo clippy --version >/dev/null 2>&1 || install_tool clippy
        cargo clippy --workspace --all-targets --locked -- -D warnings
        ;;
    test) cargo test --workspace --locked ;;
    bench) cargo test --workspace --locked --release -- --ignored --nocapture ;;
    build) cargo build --workspace --locked --release ;;
    bin) cargo build --workspace --locked ;;
    # Change only what a dependency change needs. `cargo update -p` upgrades one crate.
    lock) cargo update --workspace ;;
    *)
        echo "unknown step: $step" >&2
        exit 2
        ;;
    esac
done
