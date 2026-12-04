#!/usr/bin/env bash
# Build the deployable um-config-txn artifacts.
#
# The installer is NOT allowed to build this binary: a production host has no Go
# toolchain and must never compile the code that moves its configuration. It is also not
# allowed to download it from anywhere unverified. So the binary is built HERE, once, for
# a named set of targets, and shipped with:
#
#   um-config-txn-<version>-<goos>-<goarch>   the artifact
#   SHA256SUMS                                one digest per artifact, sha256sum format
#   artifact.json                             what was built, from which commit, with
#                                             which toolchain, and what the artifacts
#                                             hash to
#
# The installer verifies a digest from SHA256SUMS before it installs anything, and it
# refuses a binary whose `version` does not name the release it was told to install. Both
# checks exist because either one alone is defeatable: a correct digest proves the bytes
# are the ones we published, and a correct version proves the bytes are the release we
# intended.
#
# Reproducibility: -trimpath removes the build directory from the binary, and the version
# is stamped from the argument rather than from the clock, so two builds of the same
# commit with the same toolchain differ only in Go's own build id.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"   # .../um
OUT="${OUT:-$ROOT/dist}"
VERSION="${VERSION:-}"
COMMIT="${COMMIT:-}"

usage(){
    printf 'usage: VERSION=<x.y.z> [COMMIT=<sha>] [TARGETS="linux/amd64 linux/arm64"] %s\n' \
        "$(basename "$0")" >&2
    exit 2
}

[ -n "$VERSION" ] || usage
# "dev" is what a plain `go build` reports. Shipping it would make every artifact
# indistinguishable from every other one, which is exactly what a version pin is for.
[ "$VERSION" != "dev" ] || { printf '[release] VERSION must not be "dev"\n' >&2; exit 2; }

if [ -z "$COMMIT" ]; then
    COMMIT="$(git -C "$ROOT" rev-parse HEAD 2>/dev/null || true)"
fi
[ -n "$COMMIT" ] || { printf '[release] cannot determine the commit\n' >&2; exit 1; }

# Supported targets. Linux only: the product runs on Linux, and DurableDirectorySync is
# false on Windows, so a Windows artifact would ship a weaker durability contract under
# the same name. Windows/amd64 is built for development, and the installer refuses it.
TARGETS="${TARGETS:-linux/amd64 linux/arm64}"

mkdir -p "$OUT"
SUM_FILE="$OUT/SHA256SUMS"
: > "$SUM_FILE"

printf '[release] version=%s commit=%s targets=%s\n' "$VERSION" "$COMMIT" "$TARGETS"

for target in $TARGETS; do
    goos="${target%%/*}"
    goarch="${target##*/}"
    name="um-config-txn-$VERSION-$goos-$goarch"
    printf '[release] building %s\n' "$name"
    ( cd "$ROOT" && CGO_ENABLED=0 GOOS="$goos" GOARCH="$goarch" \
        go build -trimpath \
            -ldflags "-s -w -X main.version=$VERSION" \
            -o "$OUT/$name" ./cmd/um-config-txn )
    # A build that reports a different version than the one stamped into it would make
    # the installer's version check meaningless, so it is verified here, not assumed.
    # A cross-compiled artifact cannot be executed on the build host, so the check falls
    # back to proving the stamp is IN the bytes -- which still catches the real failure
    # (ldflags not applied at all), just less precisely.
    if [ "$goos" = "$(go env GOOS)" ] && [ "$goarch" = "$(go env GOARCH)" ]; then
        got="$("$OUT/$name" version 2>/dev/null | awk '{print $1}')"
        [ "$got" = "$VERSION" ] || {
            printf '[release] %s reports version %s, expected %s\n' "$name" "$got" "$VERSION" >&2
            exit 1
        }
    else
        grep -aqF -- "$VERSION" "$OUT/$name" || {
            printf '[release] %s does not embed version %s\n' "$name" "$VERSION" >&2
            exit 1
        }
    fi
    # Two spaces, not the "*" binary marker sha256sum emits on some platforms: the file
    # is consumed by `sha256sum -c` AND parsed by the installer, and one of those two
    # readers is not allowed to guess.
    sum="$(sha256sum -- "$OUT/$name" | awk '{print $1}')"
    [ -n "$sum" ] || { printf '[release] could not hash %s\n' "$name" >&2; exit 1; }
    printf '%s  %s\n' "$sum" "$name" >> "$SUM_FILE"
done

govers="$(go version | awk '{print $3}')"
jq -n --arg version "$VERSION" --arg commit "$COMMIT" --arg go "$govers" \
      --arg targets "$TARGETS" --arg built_at "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
      --arg sums "$(cat "$SUM_FILE")" '
    {
      schema: "um-config-txn-artifact/1",
      version: $version,
      commit: $commit,
      go: $go,
      targets: ($targets | split(" ")),
      built_at: $built_at,
      # The digests are repeated here so the manifest is self-contained: an operator
      # reading artifact.json never has to trust that SHA256SUMS belongs to it.
      # `map(select(length>0))` because the separator is TWO spaces; splitting on one
      # leaves an empty field and would put "" where the artifact name belongs.
      artifacts: [
        $sums | split("\n")[] | select(length > 0) |
        (split(" ") | map(select(length > 0)) | {name: .[1], sha256: .[0]})
      ]
    }' > "$OUT/artifact.json"

printf '[release] wrote %s, %s, artifact.json\n' "$OUT" "$SUM_FILE"
