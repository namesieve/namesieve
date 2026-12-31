#!/bin/sh
# Format, lint and test. Runs in the Rust container, locally (make ci).
# Usage: rust-checks.sh [fmt|lint|test|build|bin|audit]...   Default: fmt lint test.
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

# Fail on a vulnerable, unsound or yanked crate. An unmaintained crate gives only a warning.
audit() {
    name="cargo-audit-$(rustc -vV | sed -n 's/^host: //p')-v0.23.0"
    cache="$PWD/.cache/rust-tools"
    mkdir -p "$cache"
    [ -f "$cache/$name.tgz" ] ||
        curl -sSfL --max-time 300 -o "$cache/$name.tgz" \
            "https://github.com/rustsec/rustsec/releases/download/cargo-audit/v0.23.0/$name.tgz"
    (cd "$cache" && grep "  $name.tgz\$" "$PWD/../../scripts/ci/rust-tools.sha256" | sha256sum --check --quiet --strict -)
    unpacked=$(mktemp -d)
    tar -xzf "$cache/$name.tgz" -C "$unpacked"
    # cargo-audit skips crates from git. Audit our fork of hickory as the crates.io release with the same version.
    sed 's|^source = "git+https://github.com/namesieve/hickory-dns?.*"$|source = "registry+https://github.com/rust-lang/crates.io-index"|' \
        Cargo.lock >"$unpacked/Cargo.lock"
    if grep -q '^source = "git+' "$unpacked/Cargo.lock"; then
        echo "audit: Cargo.lock has a git source that the audit does not cover" >&2
        return 1
    fi
    "$unpacked/$name/cargo-audit" audit --deny unsound --deny yanked --file "$unpacked/Cargo.lock"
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
    audit) audit ;;
    # Change only what a dependency change needs. `cargo update -p` upgrades one crate.
    lock) cargo update --workspace ;;
    *)
        echo "unknown step: $step" >&2
        exit 2
        ;;
    esac
done
