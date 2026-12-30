#!/bin/sh
# Build, sign and publish a release. Runs in CI. Each program is built on a computer of its own type.
# Usage: release.sh prepare|build|build-node|verify|publish|deliver [dir]
#   prepare  Copy this script and its data to a directory that only the publish container has. CI does
#            this first, because the code of a dependency can later change the shared workspace.
#   build    Write the program for this computer, the systemd unit and build-info to dist/.
#   build-node  Write only the program for this computer to dist/. A node has no git data, so it uses
#            dist/build-info of `build`.
#   verify   Check the signature and the checksums in a directory (default dist/).
#   publish  Run this from the copy. Sign dist/ with RELEASE_SIGNING_KEY (base64 of an ML-DSA-87 key in DER),
#            verify it, then make the GitHub release with GH_TOKEN. DRY_RUN=1 calls no API.
#            Then copy the signed files to signed/ for `deliver`.
#   deliver  Put the files of signed/ in DELIVERY_DIR of this computer. Its updater installs them.
set -eu
set +x
umask 022
REPO=namesieve/namesieve
API=https://api.github.com/repos/$REPO
ARCHS="x86_64 aarch64"
# Keep the newest releases, and each one of the last week: the second instance waits for one day or more and
# then needs the version of the first one.
KEEP=10
KEEP_SINCE=$(date -u -d '7 days ago' +%Y-%m-%dT%H:%M:%SZ)
PRIVATE=${RELEASE_DIR:-/var/tmp/namesieve-release}
fail() {
    echo "release: $*" >&2
    exit 1
}

prepare() {
    rm -rf "$PRIVATE"
    mkdir -m 700 "$PRIVATE"
    cp scripts/ci/release.sh deploy/release.pub.pem "$PRIVATE"
    sh scripts/ci/version.sh >"$PRIVATE/version"
    git -c safe.directory="$PWD" rev-parse HEAD >"$PRIVATE/commit"
    echo "release $(cat "$PRIVATE/version") of $(cat "$PRIVATE/commit")"
}

# Build the program from BUILD_VERSION, BUILD_COMMIT and BUILD_DATE.
program() {
    export BUILD_VERSION BUILD_COMMIT BUILD_DATE
    sh scripts/ci/rust-checks.sh build
    # The version is in each name, so the signature of an old release cannot pass as a new one.
    file=dist/namesieve-$BUILD_VERSION-$(uname -m)-linux-gnu
    install -m 755 target/release/namesieve "$file"
    [ "$("$file" --version)" = "namesieve $BUILD_VERSION" ] || fail "a wrong version: $file"
    sha256sum "$file"
}

build() {
    BUILD_VERSION=${BUILD_VERSION:-$(sh scripts/ci/version.sh)}
    BUILD_COMMIT=${BUILD_COMMIT:-$(git -c safe.directory="$PWD" rev-parse HEAD)}
    BUILD_DATE=${BUILD_DATE:-$(date -u +%Y-%m-%dT%H:%M:%SZ)}
    rm -rf dist
    mkdir dist
    printf '%s\n' "BUILD_VERSION=$BUILD_VERSION" "BUILD_COMMIT=$BUILD_COMMIT" "BUILD_DATE=$BUILD_DATE" >dist/build-info
    install -m 644 deploy/systemd/namesieve.service "dist/namesieve-$BUILD_VERSION.service"
    program
}

build_node() {
    # shellcheck source=/dev/null
    . ./dist/build-info
    program
}

sign() {
    [ -n "${RELEASE_SIGNING_KEY:-}" ] || fail "RELEASE_SIGNING_KEY is not set"
    # The key goes through a pipe only. It is never a file or an argument.
    printf %s "$RELEASE_SIGNING_KEY" | openssl base64 -d -A |
        openssl pkeyutl -sign -rawin -keyform DER -inkey /dev/stdin -in SHA256SUMS -out SHA256SUMS.sig
}

# verify <directory> <public key>
verify() (
    cd "$1"
    openssl pkeyutl -verify -rawin -pubin -inkey "$2" -in SHA256SUMS -sigfile SHA256SUMS.sig || fail "bad signature"
    sha256sum --check --strict SHA256SUMS || fail "bad checksum"
)

# api <method> <url> [<curl option>...]: print the body. An HTTP error stops the script.
api() {
    method=$1 url=$2
    shift 2
    # curl reads the token from standard input, so that it is not in the process list.
    body=$(printf 'header = "Authorization: Bearer %s"\n' "$GH_TOKEN" |
        curl -sS --fail-with-body --max-time 300 -K - -X "$method" -H 'Accept: application/vnd.github+json' \
            -H 'X-GitHub-Api-Version: 2022-11-28' "$@" "$url") ||
        fail "$method $url: $body"
    printf '%s\n' "$body"
}

# json <perl expression>: read JSON to $d and print the result of the expression.
json() { perl -MJSON::PP -0777 -ne '$d = decode_json($_); print map { "$_\n" } ('"$1"')'; }

# Get the files of a release that exists: fetch <version> <the releases as JSON>. A second build has different bytes.
fetch() {
    rm -rf "$PRIVATE/fetched"
    mkdir "$PRIVATE/fetched"
    cd "$PRIVATE/fetched"
    printf %s "$2" | json "map { \"\$_->{id} \$_->{name}\" } map { @{\$_->{assets}} } grep { \$_->{tag_name} eq 'v$1' && !\$_->{draft} } @\$d" >../assets
    for file in $files SHA256SUMS SHA256SUMS.sig; do
        id=$(awk -v name="$file" '$2 == name { print $1 }' ../assets)
        [ -n "$id" ] || fail "the release v$1 has no $file"
        # curl does not send the token to the host of the redirect.
        printf 'header = "Authorization: Bearer %s"\n' "$GH_TOKEN" |
            curl -sSfL --max-time 300 -K - -H 'Accept: application/octet-stream' -o "$file" "$API/releases/assets/$id" ||
            fail "cannot get $file"
    done
    verify . "$PRIVATE/release.pub.pem"
}

# Put the signed files where a node can get them. They have no secret.
hand_over() {
    rm -rf "$WORKSPACE_DIR/signed"
    mkdir "$WORKSPACE_DIR/signed"
    # shellcheck disable=SC2086 # The names have no spaces.
    cp -- $files SHA256SUMS SHA256SUMS.sig "$WORKSPACE_DIR/signed"
}

# newer_release <directory> <program>: print the name of the signed program there, if its version is newer.
newer_release() (
    key=$PWD/deploy/release.pub.pem
    cd "$1"
    openssl pkeyutl -verify -rawin -pubin -inkey "$key" -in SHA256SUMS -sigfile SHA256SUMS.sig >/dev/null 2>&1 || return 0
    line=$(grep -- "-$(uname -m)-linux-gnu\$" SHA256SUMS) || return 0
    printf '%s\n' "$line" | sha256sum --check --status 2>/dev/null || return 0
    there=${line##* }
    [ "$there" != "$2" ] || return 0
    [ "$(printf '%s\n' "$there" "$2" | sort -V | tail -n 1)" != "$there" ] || echo "$there"
)

deliver() {
    if [ ! -d signed ]; then
        echo "no new release"
        return
    fi
    target=${DELIVERY_DIR:-/var/lib/namesieve-release}
    [ -d "$target" ] || fail "$target does not exist"
    name=$(cd signed && echo namesieve-*-"$(uname -m)"-linux-gnu)
    # An older build can end last. Only a signed release that is complete counts: other code on this computer
    # can also write here.
    there=$(newer_release "$target" "$name")
    if [ -n "$there" ]; then
        echo "a newer release is there: $there"
        return
    fi
    # The updater starts when the signature changes, so this is the last file.
    for file in "$name" SHA256SUMS SHA256SUMS.sig; do
        cp "signed/$file" "$target/.new"
        mv -fT "$target/.new" "$target/$file"
    done
    find "$target" -mindepth 1 -maxdepth 1 -type f ! -name "$name" ! -name 'SHA256SUMS*' -delete
    ls -l "$target"
}

publish() {
    WORKSPACE_DIR=$PWD
    [ "$(dirname "$0")" = "$PRIVATE" ] || fail "run the copy that \`prepare\` made in $PRIVATE"
    version=$(cat "$PRIVATE/version")
    commit=$(cat "$PRIVATE/commit")
    tag=v$version
    # Take only these files, and no symbolic link: it could point to the environment, which has the key.
    # Nothing can change the copies after the check.
    files=namesieve-$version.service
    for arch in $ARCHS; do
        files="$files namesieve-$version-$arch-linux-gnu"
    done
    rm -rf "$PRIVATE/dist"
    mkdir "$PRIVATE/dist"
    for file in $files; do
        case "$file" in
        # The library puts the files of the node there. Take no other file from it.
        *-aarch64-linux-gnu) from=node-outputs ;;
        *) from=dist ;;
        esac
        cp -P "$from/$file" "$PRIVATE/dist/$file"
        [ -f "$PRIVATE/dist/$file" ] && [ ! -L "$PRIVATE/dist/$file" ] || fail "$file is not a regular file"
    done
    cd "$PRIVATE/dist"
    # shellcheck disable=SC2086 # The names have no spaces.
    sha256sum -- $files >SHA256SUMS
    sign
    verify . "$PRIVATE/release.pub.pem"
    if [ -n "${DRY_RUN:-}" ]; then
        hand_over
        echo "dry run: $tag at $commit"
        ls -l
        return
    fi
    [ -n "${GH_TOKEN:-}" ] || fail "GH_TOKEN is not set"

    releases=$(api GET "$API/releases?per_page=100")
    state=$(printf %s "$releases" | json "map { \$_->{draft} ? 'draft ' . \$_->{id} : 'published' } grep { \$_->{tag_name} eq '$tag' } @\$d")
    case "$state" in
    *published*)
        # A build that runs again after a failed delivery.
        echo "$tag exists, use its files"
        fetch "$version" "$releases"
        hand_over
        return
        ;;
    esac
    # Drafts of a build that stopped.
    printf '%s\n' "$state" | while read -r _ id; do
        [ -z "$id" ] || api DELETE "$API/releases/$id"
    done

    # The release is a draft until it has all files, so an instance never sees half a release.
    release=$(api POST "$API/releases" -d "{\"tag_name\":\"$tag\",\"target_commitish\":\"$commit\",\"name\":\"$tag\",\"draft\":true,\"generate_release_notes\":true}")
    id=$(printf %s "$release" | json '$d->{id}')
    [ -n "$id" ] || fail "GitHub gave no release id"
    for file in $files SHA256SUMS SHA256SUMS.sig; do
        echo "upload $file"
        api POST "https://uploads.github.com/repos/$REPO/releases/$id/assets?name=$file" \
            -H 'Content-Type: application/octet-stream' --data-binary "@$file" >/dev/null
    done
    # `legacy`: GitHub selects the latest release by its version and date, also when an older build ends last.
    release=$(api PATCH "$API/releases/$id" -d '{"draft":false,"make_latest":"legacy"}')
    printf %s "$release" | json '"published " . $d->{html_url}'
    hand_over

    # Keep the newest releases for the way back. The last number goes up with each merge, also after a new minor version.
    releases=$(api GET "$API/releases?per_page=100")
    printf %s "$releases" |
        json "map { \"\$_->{id} \$_->{tag_name}\" } grep { defined && (\$_->{published_at} // '') lt '$KEEP_SINCE' } (sort { (split /\\./, \$b->{tag_name})[2] <=> (split /\\./, \$a->{tag_name})[2] } grep { \$_->{tag_name} =~ /^v[0-9]+\\.[0-9]+\\.[0-9]+\$/ } @\$d)[$KEEP .. 99]" |
        while read -r old_id old_tag; do
            # The tag goes first. The release stays in the list, also as a draft, so the next build finds it.
            if ! result=$(api DELETE "$API/git/refs/tags/$old_tag" 2>&1); then
                case "$result" in
                *'Reference does not exist'*) ;;
                *)
                    echo "warning: $old_tag stays: $result"
                    continue
                    ;;
                esac
            fi
            echo "delete the old release $old_tag"
            api DELETE "$API/releases/$old_id"
        done
}

case "${1:-}" in
prepare | build | publish | deliver) "$1" ;;
build-node) build_node ;;
verify) verify "${2:-dist}" "$PWD/deploy/release.pub.pem" ;;
*) fail "usage: release.sh prepare|build|build-node|verify|publish|deliver [dir]" ;;
esac
