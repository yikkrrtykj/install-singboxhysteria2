#!/usr/bin/env bash
# Generate the release notes for a um-config-txn COMPONENT pre-release.
#
# The notes are generated from artifact.json rather than hand-written, because every fact
# they state (commit, tree, toolchain, digests, which targets were actually executed) is a
# fact the build proved. A hand-written note is a second source of truth that can drift,
# and the one that drifts is the one a reader believes.
#
#   usage: release-notes.sh <artifact.json> [previous-tag]
#
# Two things these notes must NOT do:
#
#   * imply this is a release of the PRODUCT. It is one component, published as a
#     pre-release, and the product remains on its hold. A reader who mistakes this for a
#     product release would redeploy a server on the strength of a component candidate.
#   * claim a runtime verification for a target that was only grepped. artifact.json
#     records which is which, so the notes print that record instead of assuming.
set -euo pipefail

MANIFEST="${1:-}"
PREV="${2:-}"
[ -n "$MANIFEST" ] || { printf 'usage: %s <artifact.json> [previous-tag]\n' "$(basename "$0")" >&2; exit 2; }
[ -f "$MANIFEST" ] || { printf '[notes] %s does not exist\n' "$MANIFEST" >&2; exit 1; }

version="$(jq -r '.version' "$MANIFEST")"
commit="$(jq -r '.commit' "$MANIFEST")"
tree="$(jq -r '.commit_tree // ""' "$MANIFEST")"
tag="$(jq -r '.tag // ""' "$MANIFEST")"
gover="$(jq -r '.go' "$MANIFEST")"
built="$(jq -r '.built_at' "$MANIFEST")"
schema="$(jq -r '.schema' "$MANIFEST")"
# Which component the manifest describes. Read from the manifest rather than assumed, so the
# notes cannot claim a component the artifact is not: a note that named the wrong binary
# would send an operator to install one component while believing they pinned the other.
#
# A manifest from before this field existed (um-config-txn-artifact/1) has no `component`,
# and `jq -r` would print the literal "null" for it. That manifest can only be the config
# engine -- it is the only component that ever shipped under that schema -- so it is mapped
# explicitly rather than being treated as an error.
component="$(jq -r '.component // "um-config-txn"' "$MANIFEST")"
case "$component" in
    um-config-txn)
        ROLE="the Go engine behind the server-config transaction and the read paths in
\\\`lib/client-management.sh\\\`" ;;
    um-monitor-service)
        ROLE="the Go Monitor service that replaces \\\`monitor-v2/webapp.py serve\\\` as the
process the deployment starts" ;;
    *)
        printf '[notes] manifest names unknown component %s\n' "$component" >&2; exit 1 ;;
esac

# `jq -r` prints the literal string "null" for an absent field, which is not the same as an
# absent version. Both are refusals here: notes about no version are notes about nothing.
if [ "$version" = "null" ] || [ -z "$version" ]; then
    printf '[notes] manifest has no version\n' >&2; exit 1
fi
if [ "$commit" = "null" ] || [ -z "$commit" ]; then
    printf '[notes] manifest has no commit\n' >&2; exit 1
fi

cat <<EOF
# ${component} ${version}

**This is a COMPONENT pre-release, not a product release.** It ships one binary —
\\\`${component}\\\`, ${ROLE}. It is published as a GitHub **pre-release** and is
deliberately **not** the repository's \\\`Latest\\\` release, because the product itself is
still on production hold and nothing here authorises a deployment.

EOF

if [ -n "$tag" ] && [ "$tag" != "null" ]; then
    printf "Component tag: \`%s\`\n\n" "$tag"
fi

cat <<EOF
## Provenance

Every value below was proven by \`um/scripts/build-release.sh\` **before** compiling, and is
repeated in \`artifact.json\` so the manifest is self-contained:

| field | value |
| --- | --- |
| version | \`${version}\` |
| source commit | \`${commit}\` |
| source tree | \`${tree:-（not recorded）}\` |
| Go toolchain | \`${gover}\` |
| built at (UTC) | \`${built}\` |
| manifest schema | \`${schema}\` |

The build refuses to run when the checkout is not at the commit it will stamp, when the
worktree under \`um/\` is dirty, when a requested tag names a different commit, or when a
target outside \`linux/amd64\` and \`linux/arm64\` is requested. There is no environment
variable that turns those refusals off.

## Artifacts

EOF

# One row per artifact, with the digest. Printed in manifest order so the reader sees the
# same order as SHA256SUMS.
count="$(jq -r '.artifacts | length' "$MANIFEST")"
i=0
while [ "$i" -lt "$count" ]; do
    name="$(jq -r --argjson i "$i" '.artifacts[$i].name' "$MANIFEST")"
    sha="$(jq -r --argjson i "$i" '.artifacts[$i].sha256' "$MANIFEST")"
    printf -- "- \`%s\`\n  \`sha256:%s\`\n" "$name" "$sha"
    i=$((i + 1))
done
printf '\n'

cat <<'EOF'
Also attached: `SHA256SUMS` (one digest per artifact, `sha256sum` format with a two-space
separator) and `artifact.json` (the manifest above).

## What was verified, and how

EOF

runtime="$(jq -r '(.verification.version_executed // []) | join(", ")' "$MANIFEST")"
embedded="$(jq -r '(.verification.version_embedded_only // []) | join(", ")' "$MANIFEST")"

if [ -n "$runtime" ]; then
    printf -- "- **executed**: \`%s\` — the artifact was actually run and reported this version.\n" "$runtime"
else
    printf -- '- **executed**: none on the build host.\n'
fi
if [ -n "$embedded" ]; then
    printf -- "- **embedding only**: \`%s\` — the version string is present in the bytes and\n  nothing more was proven there. This is a weaker check than execution and is recorded\n  as such rather than described as a runtime test.\n" "$embedded"
fi

cat <<'EOF'

An artifact is also rejected by the installer when its digest does not match the pinned
value, when its reported version is not the version being installed, or when its
architecture is not the host's. The installer executes nothing before the digest has been
verified against a trusted pin — a binary that fails its digest is never run, not even to
ask it what version it is.

## Installing this candidate

The installer does **not** trust `SHA256SUMS` merely because it arrived next to the binary:
a digest downloaded from the same place as the artifact proves only that the two agree with
each other. The expected digest must come from the reviewed source (the pinned trust anchor)
and the download is only accepted when it matches. Until that pin is updated for this
version, this candidate is for verification work on a disposable host, not for a default
deployment.

EOF

if [ -n "$PREV" ]; then
    cat <<EOF
## Changes since \`${PREV}\`

\`\`\`
EOF
    git log --oneline --no-decorate "${PREV}..${commit}" 2>/dev/null || printf '%s\n' '(commit range unavailable in this checkout)'
    cat <<'EOF'
```
EOF
fi