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
#
# SOURCE BINDING. The manifest is a claim: "these bytes were built from commit C, tree T,
# with toolchain G". A claim that was never checked is worse than no claim, because the
# installer and the trust anchor both lean on it. So before a single byte is compiled this
# script proves, or refuses:
#
#   * the commit it will stamp is the commit the checkout is actually at -- otherwise a
#     build of B could ship under a manifest that says A, and nobody downstream could tell;
#   * that commit exists, and its tree object is the one recorded in the manifest;
#   * the worktree is clean for the subtree being compiled -- a dirty build would produce
#     bytes that match no commit at all, and no reviewer could reproduce them;
#   * if a release tag was requested, the tag names THIS commit -- the tag is what a human
#     downloads by, so a tag pointing elsewhere would make the download a different release
#     than the one the manifest describes;
#   * the requested targets are ones we are authorised to ship.
#
# The refusals are deliberate and not overridable by an environment variable: there is no
# "trust me" switch, because the switch would be the hole.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"   # .../um
GITROOT="$(git -C "$ROOT" rev-parse --show-toplevel 2>/dev/null || true)"
OUT="${OUT:-$ROOT/dist}"
VERSION="${VERSION:-}"
COMMIT="${COMMIT:-}"
TAG="${TAG:-}"
# Which COMPONENT this run builds. The two are not interchangeable and the difference is
# not cosmetic:
#
#   um-config-txn    the privileged config engine. Its identity is one `version` word, and
#                    its release tag namespace is um-config-txn-v*.
#   um-monitor-service
#                    the Monitor service. Its `--version` reports a full build identity
#                    (component, version, source commit, source tree, os/arch, Go
#                    toolchain, build class) because the installer and the trust anchor
#                    both lean on the source binding, and its tag namespace is
#                    um-monitor-service-v*.
#
# The component selects the package to compile, the artifact name prefix, the accepted tag
# namespace and the identity stamping. Everything else -- source binding, clean worktree,
# target whitelist, digest verification, manifest self-consistency -- is shared, because
# those are the checks that make the manifest mean anything and none of them is
# component-specific.
COMPONENT="${COMPONENT:-um-config-txn}"
# Which kind of artifact this run is allowed to produce. The default is a RELEASE, because
# the dangerous mistake is a dev build that looks like one: a Windows binary built for a
# quick check would, under a release name, carry a weaker durability contract (see the
# target note below) and an unauthorised architecture, and every reader would believe it
# shipped. A dev build says so in its manifest instead, and the publish workflow refuses
# anything that is not class `release`. Nothing else is relaxed in dev: the commit binding,
# the tree, the worktree and the tag checks all still apply, so a dev artifact is still
# reproducible.
ARTIFACT_CLASS="${ARTIFACT_CLASS:-release}"

usage(){
    printf 'usage: VERSION=<x.y.z[-pre]> [COMPONENT=um-config-txn|um-monitor-service] [COMMIT=<sha>] [TAG=<component-tag>] [TARGETS="linux/amd64 linux/arm64"] %s\n' \
        "$(basename "$0")" >&2
    exit 2
}

die(){ printf '[release] %s\n' "$*" >&2; exit 1; }

# The component whitelist. An unknown component must be a refusal rather than a build that
# produces an artifact named after something we do not publish.
case "$COMPONENT" in
    um-config-txn|um-monitor-service) ;;
    *) die "COMPONENT=$COMPONENT is not an authorised component" ;;
esac
# The Go package each component compiles. Checked for existence below, so a typo in this
# table fails as "no such package" rather than as an empty artifact.
case "$COMPONENT" in
    um-config-txn)     PKG="./cmd/um-config-txn" ;;
    um-monitor-service) PKG="./cmd/um-monitor-service" ;;
esac
# The tag namespace is per component. A um-monitor-service artifact published under a
# um-config-txn tag would put two different components behind one immutable version, and
# the pin file could not tell them apart.
case "$COMPONENT" in
    um-config-txn)     TAG_PREFIX="um-config-txn-v" ;;
    um-monitor-service) TAG_PREFIX="um-monitor-service-v" ;;
esac

[ -n "$VERSION" ] || usage
# "dev" is what a plain `go build` reports. Shipping it would make every artifact
# indistinguishable from every other one, which is exactly what a version pin is for.
[ "$VERSION" != "dev" ] || { printf '[release] VERSION must not be "dev"\n' >&2; exit 2; }
# A version that is not a version cannot be pinned, compared, or ordered against the next
# candidate. `1.0.0-rc.1` is a version; `1.0.0 rc1` is a string that will one day sort wrong.
case "$VERSION" in
    [0-9]*.[0-9]*.[0-9]*) ;;
    *) die "VERSION=$VERSION is not a version (expected x.y.z or x.y.z-pre)" ;;
esac
printf '%s' "$VERSION" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z][0-9A-Za-z.-]*)?$' \
    || die "VERSION=$VERSION is not a version (expected x.y.z or x.y.z-pre)"

[ -n "$GITROOT" ] || die "not a git checkout; the manifest cannot name a source commit"

# 1. The commit. If the caller passed one, it must be the commit we are standing on. This
#    is the check that makes "built A, claims B" impossible rather than merely unlikely.
HEAD_COMMIT="$(git -C "$GITROOT" rev-parse HEAD 2>/dev/null || true)"
[ -n "$HEAD_COMMIT" ] || die "cannot resolve HEAD"
if [ -n "$COMMIT" ]; then
    [ "$COMMIT" = "$HEAD_COMMIT" ] || die "COMMIT=$COMMIT but the checkout is at $HEAD_COMMIT"
else
    COMMIT="$HEAD_COMMIT"
fi
git -C "$GITROOT" cat-file -e "$COMMIT^{commit}" 2>/dev/null || die "commit $COMMIT does not exist"
COMMIT_TREE="$(git -C "$GITROOT" rev-parse "$COMMIT^{tree}" 2>/dev/null || true)"
[ -n "$COMMIT_TREE" ] || die "cannot resolve the tree of $COMMIT"

# 2. The tag. Requested, it must name this commit. Not requested, the manifest records no
#    tag -- and the publish workflow always requests one, so a published release never has
#    an anonymous manifest.
#
#    Order matters for diagnosis, not for safety: the tag and the target list are claims
#    about the REQUEST, so they are refused before the worktree is even looked at. A
#    mistyped target should report a mistyped target, not "dirty worktree".
if [ -n "$TAG" ]; then
    case "$TAG" in
        "$TAG_PREFIX"*) ;;
        *) die "tag $TAG is not a $COMPONENT component tag (expected ${TAG_PREFIX}...)" ;;
    esac
    case "$TAG" in
        *"$VERSION"*) ;;
        *) die "tag $TAG does not carry VERSION=$VERSION" ;;
    esac
    # `--verify` so an absent tag is a FAILURE rather than rev-parse echoing the ref back
    # as if it were an object name. Without it, "tag does not exist" would be reported as
    # "tag points at refs/tags/...^{commit}", which sends the reader hunting the wrong thing.
    tag_commit="$(git -C "$GITROOT" rev-parse --verify --quiet "refs/tags/$TAG^{commit}" || true)"
    [ -n "$tag_commit" ] || die "tag $TAG does not exist"
    [ "$tag_commit" = "$COMMIT" ] || die "tag $TAG points at $tag_commit, not at $COMMIT"
fi

# 3. The targets. Linux only: the product runs on Linux, and DurableDirectorySync is false
#    on Windows, so a Windows artifact would ship a weaker durability contract under the
#    same name. Windows/amd64 is built for development, and the installer refuses it.
#
#    This is a whitelist, not a default: a target we did not authorise would be a binary we
#    cannot run an acceptance test on, published under a name that implies we did. A dev
#    build is the one exception, and it is an exception in NAME, not in permission: the
#    manifest records class=dev so nothing downstream can mistake it for a release.
case "$ARTIFACT_CLASS" in
    release|dev) ;;
    *) die "ARTIFACT_CLASS=$ARTIFACT_CLASS is not release or dev" ;;
esac
TARGETS="${TARGETS:-linux/amd64 linux/arm64}"
[ -n "$TARGETS" ] || die "TARGETS is empty"
for target in $TARGETS; do
    case "$target" in
        linux/amd64|linux/arm64) ;;
        *)
            if [ "$ARTIFACT_CLASS" = "release" ]; then
                die "target $target is not authorised for a release (only linux/amd64 and linux/arm64)"
            fi
            printf '[release] dev artifact for unauthorised target %s (never publishable)\n' \
                "$target" >&2
            ;;
    esac
done

# 4. The worktree. Only the subtree that gets compiled is checked: an untracked scratch file
#    at the repository root cannot change these bytes, and pretending otherwise would train
#    people to pass a bypass flag. Anything under um/ can.
#
#    Dirt here means the artifact would match no commit. We refuse instead of building,
#    because a digest for unreproducible bytes is a digest with no meaning.
UM_REL="$(git -C "$ROOT" rev-parse --show-prefix 2>/dev/null)" || UM_REL=""
um_pathspec="${UM_REL:-}."
dirty="$(git -C "$GITROOT" status --porcelain -- "$um_pathspec" 2>/dev/null || true)"
[ -z "$dirty" ] || {
    printf '[release] refusing to build from a dirty worktree:\n%s\n' "$dirty" >&2
    printf '[release] the artifact would match no commit; commit or stash first\n' >&2
    exit 1
}

printf '[release] source-bound: commit=%s tree=%s tag=%s worktree=clean\n' \
    "$COMMIT" "$COMMIT_TREE" "${TAG:-none}"

mkdir -p "$OUT"
SUM_FILE="$OUT/SHA256SUMS"
: > "$SUM_FILE"

printf '[release] version=%s commit=%s targets=%s\n' "$VERSION" "$COMMIT" "$TARGETS"

# Which targets get a REAL runtime check, as opposed to a string search in the bytes. The
# distinction is recorded in artifact.json rather than left implicit: a grep proves the
# stamp is embedded, it does not prove the binary starts. Saying "runtime verified" for a
# target we only grepped would be the kind of claim that survives review and fails in
# production. A cross target is runtime-checked only when qemu-user for it is present.
SMOKE_RUNTIME=""     # targets whose `version` actually executed
SMOKE_STATIC=""      # targets verified by embedding only

# Run an artifact's version query on this host, natively or under qemu. Empty output means
# there was no way to execute it here, which is a distinct outcome from "it ran and said
# the wrong thing": the first is a weaker claim we must RECORD, the second is a refusal.
run_version_query(){
    # <artifact-path> <goos> <goarch> -> prints the raw version output, or nothing
    #
    # The query differs per component: um-config-txn has a `version` SUBCOMMAND (its
    # format is the G1 contract and is unchanged), um-monitor-service has a `--version`
    # FLAG answering one line of JSON. Calling `--version` on the engine exited 2 with
    # empty stdout, so native engine targets silently fell into the embedding-only
    # branch -- recording a runtime verification that never happened. Found by the
    # B3-H review; the component now selects its own query.
    local art="$1" tgoos="$2" tgoarch="$3" query=""
    case "$COMPONENT" in
        um-config-txn)      query="version" ;;
        um-monitor-service) query="--version" ;;
        *) die "COMPONENT=$COMPONENT has no version query" ;;
    esac
    if [ "$tgoos" = "$(go env GOOS)" ] && [ "$tgoarch" = "$(go env GOARCH)" ]; then
        "$art" "$query" 2>/dev/null || true
    elif command -v "qemu-$tgoarch-static" >/dev/null 2>&1; then
        "qemu-$tgoarch-static" "$art" "$query" 2>/dev/null || true
    elif command -v "qemu-$tgoarch" >/dev/null 2>&1; then
        "qemu-$tgoarch" "$art" "$query" 2>/dev/null || true
    fi
}

# um-config-txn answers `version` as "<version> <goos>/<goarch>" on one line and the
# installer compares the FIRST FIELD. That contract is unchanged; it is the G1 engine's
# and re-deriving it here would silently break every pinned installer.
verify_config_txn_version(){
    # <raw-output> <target>
    local raw="$1" target="$2" got=""
    got="$(printf '%s' "$raw" | head -n1 | awk '{print $1}')"
    [ "$got" = "$VERSION" ] || die "artifact reports version '$got', expected $VERSION"
    printf '[release] %s version verified by executing it\n' "$target" >&2
}

# um-monitor-service answers `--version` with one line of JSON carrying the FULL build
# identity. Every field is checked, not just the version, because the manifest is a claim
# about which commit and tree produced these bytes and a binary that reports the right
# version from the wrong source is still the wrong artifact.
#
# This is also what stops `--monitor-version` from being mistaken for build identity: the
# JSON field checked here is the stamped `version`, and a flag the operator can set can
# never reach it.
verify_monitor_service_version(){
    # <raw-output> <target> <goos> <goarch>
    local raw="$1" target="$2" tgoos="$3" tgoarch="$4"
    [ -n "$raw" ] || die "$target produced no --version output"
    printf '%s' "$raw" | jq -e . >/dev/null 2>&1 \
        || die "$target --version is not JSON: $raw"
    local field got
    for field in component version source_commit source_tree goos architecture build_class; do
        got="$(printf '%s' "$raw" | jq -r --arg f "$field" '.[$f] // ""')"
        case "$field" in
            component)
                [ "$got" = "um-monitor-service" ] \
                    || die "$target reports component '$got', expected um-monitor-service" ;;
            version)
                [ "$got" = "$VERSION" ] \
                    || die "$target reports version '$got', expected $VERSION" ;;
            source_commit)
                [ "$got" = "$COMMIT" ] \
                    || die "$target reports source_commit '$got', expected $COMMIT" ;;
            source_tree)
                [ "$got" = "$COMMIT_TREE" ] \
                    || die "$target reports source_tree '$got', expected $COMMIT_TREE" ;;
            goos)
                [ "$got" = "$tgoos" ] || die "$target reports goos '$got', expected $tgoos" ;;
            architecture)
                [ "$got" = "$tgoarch" ] \
                    || die "$target reports architecture '$got', expected $tgoarch" ;;
            build_class)
                [ "$got" = "$ARTIFACT_CLASS" ] \
                    || die "$target reports build_class '$got', expected $ARTIFACT_CLASS" ;;
        esac
    done
    printf '[release] %s build identity verified by executing it\n' "$target" >&2
}

smoke_one(){
    # <artifact-path> <goos> <goarch> -> appends to SMOKE_RUNTIME or SMOKE_STATIC, or dies
    local art="$1" tgoos="$2" tgoarch="$3" target="$2/$3" raw=""
    raw="$(run_version_query "$art" "$tgoos" "$tgoarch")"
    if [ -z "$raw" ]; then
        # No way to execute it here. Embedding is the best available evidence, and the
        # manifest says so rather than implying a run that did not happen.
        grep -aqF -- "$VERSION" "$art" || die "$(basename "$art") does not embed version $VERSION"
        SMOKE_STATIC="$SMOKE_STATIC $target"
        printf '[release] %s version verified by embedding (no runtime for %s on this host)\n' \
            "$target" "$target" >&2
        return 0
    fi
    case "$COMPONENT" in
        um-config-txn)      verify_config_txn_version "$raw" "$target" ;;
        um-monitor-service) verify_monitor_service_version "$raw" "$target" "$tgoos" "$tgoarch" ;;
    esac
    SMOKE_RUNTIME="$SMOKE_RUNTIME $target"
}

# The link-time stamps. um-config-txn takes one `main.version`; um-monitor-service takes
# the full identity, and the source commit/tree are the same values this script already
# PROVED above -- so the binary cannot report a source it was not built from.
case "$COMPONENT" in
    um-config-txn)
        LDFLAGS="-s -w -X main.version=$VERSION" ;;
    um-monitor-service)
        LDFLAGS="-s -w -X main.buildVersion=$VERSION -X main.buildCommit=$COMMIT -X main.buildTree=$COMMIT_TREE -X main.buildClass=$ARTIFACT_CLASS" ;;
esac

[ -d "$ROOT/${PKG#./}" ] || die "package $PKG does not exist under $ROOT"

for target in $TARGETS; do
    goos="${target%%/*}"
    goarch="${target##*/}"
    name="$COMPONENT-$VERSION-$goos-$goarch"
    printf '[release] building %s from %s\n' "$name" "$PKG"
    ( cd "$ROOT" && CGO_ENABLED=0 GOOS="$goos" GOARCH="$goarch" \
        go build -trimpath \
            -ldflags "$LDFLAGS" \
            -o "$OUT/$name" "$PKG" )
    # A build that reports a different version than the one stamped into it would make
    # the installer's version check meaningless, so it is verified here, not assumed.
    # Whether that verification was a real execution or a string search is RECORDED, not
    # glossed: see smoke_one above.
    smoke_one "$OUT/$name" "$goos" "$goarch"
    # Two spaces, not the "*" binary marker sha256sum emits on some platforms: the file
    # is consumed by `sha256sum -c` AND parsed by the installer, and one of those two
    # readers is not allowed to guess.
    sum="$(sha256sum -- "$OUT/$name" | awk '{print $1}')"
    [ -n "$sum" ] || { printf '[release] could not hash %s\n' "$name" >&2; exit 1; }
    printf '%s  %s\n' "$sum" "$name" >> "$SUM_FILE"
done

govers="$(go version | awk '{print $3}')"
# The manifest schema names the component, because a consumer that only read `version` and
# `artifacts` could not tell a um-config-txn artifact from a um-monitor-service one, and
# both are published under the same repository by the same shape of pipeline. The schema id
# stays per-component so an old parser cannot silently accept a manifest it does not
# understand.
case "$COMPONENT" in
    um-config-txn)      MANIFEST_SCHEMA="um-config-txn-artifact/1" ;;
    um-monitor-service) MANIFEST_SCHEMA="um-monitor-service-artifact/1" ;;
esac
jq -n --arg version "$VERSION" --arg commit "$COMMIT" --arg go "$govers" \
      --arg targets "$TARGETS" --arg built_at "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
      --arg sums "$(cat "$SUM_FILE")" --arg tree "$COMMIT_TREE" --arg tag "$TAG" \
      --arg runtime "$SMOKE_RUNTIME" --arg static "$SMOKE_STATIC" \
      --arg class "$ARTIFACT_CLASS" --arg component "$COMPONENT" \
      --arg schema "$MANIFEST_SCHEMA" '
    def words($s): ($s | split(" ") | map(select(length > 0)));
    {
      schema: $schema,
      component: $component,
      # class=release is the only class a publish workflow may accept. A dev artifact is
      # real bytes and a real digest, but it was built for a check, possibly for a target
      # we do not ship, so it must never be installable by default.
      class: $class,
      version: $version,
      # Source binding, all of it PROVEN by this script before compiling (see the header).
      # The installer and the trust anchor both lean on commit/tree, so they are recorded
      # as facts, not as the same environment variables the build happened to see.
      commit: $commit,
      commit_tree: $tree,
      tag: (if $tag == "" then null else $tag end),
      go: $go,
      targets: words($targets),
      built_at: $built_at,
      # `runtime` means the artifact was EXECUTED and reported this version. `embedding`
      # means the version string was found in the bytes and nothing more; that is a
      # weaker claim and the manifest says so instead of letting a reader assume a run.
      verification: {
        version_executed: words($runtime),
        version_embedded_only: words($static)
      },
      # The digests are repeated here so the manifest is self-contained: an operator
      # reading artifact.json never has to trust that SHA256SUMS belongs to it.
      # `map(select(length>0))` because the separator is TWO spaces; splitting on one
      # leaves an empty field and would put "" where the artifact name belongs.
      artifacts: [
        $sums | split("\n")[] | select(length > 0) |
        (split(" ") | map(select(length > 0)) | {name: .[1], sha256: .[0]})
      ]
    }' > "$OUT/artifact.json"

# The manifest must describe artifacts that exist and hash to what it says. Checked here
# because a manifest written from variables can drift from the directory in one edit, and
# the installer would be the first thing to discover it -- on a production host.
manifest_count="$(jq -r '.artifacts | length' "$OUT/artifact.json")"
[ "$manifest_count" -gt 0 ] || die "artifact.json lists no artifacts"
i=0
while [ "$i" -lt "$manifest_count" ]; do
    mname="$(jq -r --argjson i "$i" '.artifacts[$i].name' "$OUT/artifact.json")"
    msum="$(jq -r --argjson i "$i" '.artifacts[$i].sha256' "$OUT/artifact.json")"
    [ -f "$OUT/$mname" ] || die "artifact.json names $mname, which does not exist"
    asum="$(sha256sum -- "$OUT/$mname" | awk '{print $1}')"
    [ "$asum" = "$msum" ] || die "artifact.json says $mname is $msum, the file is $asum"
    i=$((i + 1))
done

printf '[release] wrote %s, %s, artifact.json (%s artifacts, source-bound to %s)\n' \
    "$OUT" "$SUM_FILE" "$manifest_count" "$COMMIT"
