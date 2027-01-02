#!/bin/sh
# Build, sign and check a release. The workflow .github/workflows/release.yml runs this in the Rust container.
# Usage: release.sh build|sign|verify [dir]
#   build    Write the program for this computer, the systemd unit and the licenses to dist/.
#   sign     Take the files of each computer from builds/dist-<arch>/. Write them to signed/, with SHA256SUMS
#            and its signature. RELEASE_SIGNING_KEY is an ML-DSA-87 key (base64 of DER).
#   verify   Check the signature and the checksums in a directory (default signed/).
set -eu
set +x
umask 022
PUBLIC_KEY=$PWD/deploy/release.pub.pem
fail() {
    echo "release: $*" >&2
    exit 1
}

# Copy the license and notice files of the crates and of the Rust library. The list also has the crates that
# only the build or the tests use.
licenses() {
    name=namesieve-$BUILD_VERSION-licenses
    work=$(mktemp -d)
    mkdir "$work/$name"
    cp LICENSE NOTICE "$work/$name/"
    mkdir "$work/$name/rust-library"
    cp -r "$(rustc --print sysroot)/share/doc/rust/COPYRIGHT-library.html" "$(rustc --print sysroot)/share/doc/rust/licenses" \
        "$work/$name/rust-library/"
    cargo metadata --locked --format-version 1 --filter-platform x86_64-unknown-linux-gnu \
        --filter-platform aarch64-unknown-linux-gnu >"$work/metadata"
    perl -MJSON::PP -0777 -ne 'for (@{decode_json($_)->{packages}}) { print "$_->{name}-$_->{version} $_->{manifest_path}\n" if $_->{source} }' \
        "$work/metadata" >"$work/crates"
    [ -s "$work/crates" ] || fail "no crates"
    while read -r crate manifest; do
        source=$(dirname "$manifest")
        (cd "$source" && find . -type f \( -iname 'licen[sc]e*' -o -iname 'copying*' -o -iname 'copyright*' \
            -o -iname 'notice*' -o -iname 'unlicense*' \) ! -name '*.rs') >"$work/files"
        [ -s "$work/files" ] || fail "$crate has no license file"
        while read -r file; do
            install -D -m 644 "$source/$file" "$work/$name/$crate/$file"
        done <"$work/files"
    done <"$work/crates"
    tar -C "$work" --sort=name --owner=0 --group=0 --numeric-owner --mtime="$BUILD_DATE" -czf "dist/$name.tar.gz" "$name"
    rm -rf "$work"
}

build() {
    BUILD_VERSION=${BUILD_VERSION:-$(sh scripts/ci/version.sh)}
    BUILD_COMMIT=${BUILD_COMMIT:-$(git -c safe.directory="$PWD" rev-parse HEAD)}
    BUILD_DATE=${BUILD_DATE:-$(date -u +%Y-%m-%dT%H:%M:%SZ)}
    CARGO_HOME=${CARGO_HOME_DIR:-$PWD/.cargo-home}
    export BUILD_VERSION BUILD_COMMIT BUILD_DATE CARGO_HOME
    rm -rf dist
    mkdir dist
    sh scripts/ci/rust-checks.sh build
    # The version is in each name, so the signature of an old release cannot pass as a new one.
    file=dist/namesieve-$BUILD_VERSION-$(uname -m)-linux-gnu
    install -m 755 target/release/namesieve "$file"
    [ "$("$file" --version)" = "namesieve $BUILD_VERSION" ] || fail "a wrong version: $file"
    install -m 644 deploy/systemd/namesieve.service "dist/namesieve-$BUILD_VERSION.service"
    licenses
    (cd dist && sha256sum -- *)
}

# verify <directory>
verify() (
    cd "$1"
    openssl pkeyutl -verify -rawin -pubin -inkey "$PUBLIC_KEY" -in SHA256SUMS -sigfile SHA256SUMS.sig || fail "bad signature"
    sha256sum --check --strict SHA256SUMS || fail "bad checksum"
)

sign() {
    [ -n "${RELEASE_SIGNING_KEY:-}" ] || fail "RELEASE_SIGNING_KEY is not set"
    [ -n "${BUILD_VERSION:-}" ] || fail "BUILD_VERSION is not set"
    rm -rf signed
    mkdir signed
    # Take only these files, by their exact names. A symbolic link could point to a file with a secret.
    for file in "dist-x86_64/namesieve-$BUILD_VERSION-x86_64-linux-gnu" "dist-aarch64/namesieve-$BUILD_VERSION-aarch64-linux-gnu" \
        "dist-x86_64/namesieve-$BUILD_VERSION.service" "dist-x86_64/namesieve-$BUILD_VERSION-licenses.tar.gz"; do
        [ -f "builds/$file" ] && [ ! -L "builds/$file" ] || fail "$file is not a regular file"
        cp -P "builds/$file" signed/
    done
    cd signed
    sha256sum -- * >../SHA256SUMS.new
    mv ../SHA256SUMS.new SHA256SUMS
    # The key goes through a pipe only. It is never a file or an argument.
    printf %s "$RELEASE_SIGNING_KEY" | openssl base64 -d -A |
        openssl pkeyutl -sign -rawin -keyform DER -inkey /dev/stdin -in SHA256SUMS -out SHA256SUMS.sig
    cd ..
    verify signed
}

case "${1:-}" in
build | sign) "$1" ;;
verify) verify "${2:-signed}" ;;
*) fail "usage: release.sh build|sign|verify [dir]" ;;
esac
