#!/usr/bin/env bash
# UM-G1 §5/§6: the release pipeline's own guarantees.
#
# A published artifact is only worth its digest if the manifest next to it is TRUE, so this
# suite attacks the manifest's claims rather than the binary's behaviour:
#
#   * a build of one commit may not claim another commit;
#   * a dirty worktree may not produce a digest that looks reproducible;
#   * a tag that points elsewhere may not label the artifact;
#   * an unauthorised architecture may not be published;
#   * a dev build may not pass the check the publish workflow applies;
#   * a manifest that disagrees with its own bytes may not be published;
#   * the release notes may not upgrade "found in the bytes" to "was run".
#
# Each test drives the real scripts. Where a test asserts that something was REFUSED, it
# also checks what the refusal left behind, because "exited 1" and "exited 1 without
# writing a manifest" are different promises and only the second one is safe.
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TMP="$(mktemp -d)"
cleanup(){ rm -rf "$TMP" 2>/dev/null || true; }
trap cleanup EXIT

PASS=0; FAIL=0; SKIP=0
pass(){ PASS=$((PASS+1)); printf '  PASS %s\n' "$*"; }
fail(){ FAIL=$((FAIL+1)); printf '  FAIL %s\n' "$*"; }
skip(){ SKIP=$((SKIP+1)); printf '  SKIP %s\n' "$*"; }
ok(){ if [ "$1" -eq 0 ]; then pass "$2"; else fail "$2"; fi; }
not_ok(){ if [ "$1" -ne 0 ]; then pass "$2"; else fail "$2"; fi; }

printf '===== UM-G1 RELEASE BINDING =====\n'

command -v go >/dev/null 2>&1 || { skip 'no Go toolchain'; printf 'RELEASE_BINDING=SKIP\n'; exit 0; }
command -v jq >/dev/null 2>&1 || { skip 'no jq'; printf 'RELEASE_BINDING=SKIP\n'; exit 0; }

# The scripts bind to a git checkout, so the fixture is a throwaway clone: a test that ran
# against the developer's own tree could pass for the wrong reason, and one that ran against
# the repository itself could be confused by unrelated commits.
#
# The clone is then SEEDED FROM THE WORKING TREE, not from the last commit. Cloning alone
# tests whatever was committed, so an uncommitted edit to the script under test would be
# invisible -- the suite would report a green on code nobody was running. The seed is a
# commit so the fixture starts clean (which the build requires), and it is deliberately
# local and unnamed: it is not a claim about the repository, only the state being graded.
if ! git -C "$ROOT" rev-parse --git-dir >/dev/null 2>&1; then
    skip 'not a git checkout; the source binding cannot be exercised'
    printf 'RELEASE_BINDING=SKIP\n'; exit 0
fi
CLONE="$TMP/clone"
git clone -q --no-hardlinks --shared "$ROOT" "$CLONE" 2>/dev/null \
    || { skip 'could not clone for the fixture'; printf 'RELEASE_BINDING=SKIP\n'; exit 0; }
git -C "$CLONE" config user.name yikkrrtykj
git -C "$CLONE" config user.email 152189277+yikkrrtykj@users.noreply.github.com
# Copy the working-tree versions of the scripts, so what is graded is what is on disk.
for f in um/scripts/build-release.sh um/scripts/release-notes.sh; do
    [ -f "$ROOT/$f" ] || continue
    mkdir -p "$CLONE/$(dirname "$f")"
    cp -p "$ROOT/$f" "$CLONE/$f"
done
git -C "$CLONE" add -A
# Not `|| true`: if the seed commit fails (an unset identity, a hook), the fixture would stay
# dirty and every build below would be refused for a reason unrelated to the test -- and the
# refusals would then be graded as passes. Failing here is the honest outcome.
git -C "$CLONE" -c core.hooksPath=/dev/null commit -q --allow-empty \
    -m "fixture: the working tree under test" >/dev/null 2>&1 \
    || { printf '  FAIL the fixture could not be seeded from the working tree\n'
         printf 'RELEASE_BINDING=FAIL\n'; exit 1; }
CBUILD="$CLONE/um/scripts/build-release.sh"
CNOTES="$CLONE/um/scripts/release-notes.sh"
BASE_COMMIT="$(git -C "$CLONE" rev-parse HEAD)"
HOST_TARGET="$(go env GOOS)/$(go env GOARCH)"

run_build(){ # <out-dir> [extra env as VAR=VAL ...] -> rc, stderr in $TMP/err
    local out="$1"; shift
    ( cd "$CLONE" && env "$@" VERSION="${V:-9.9.9}" OUT="$out" \
        bash "$CBUILD" ) >"$TMP/out" 2>"$TMP/err"
}

# ------------------------------------------------------- the honest build first --
# Everything below asserts a REFUSAL, so the accepting path is established first;
# otherwise a script that refused everything would pass the whole suite.
if run_build "$TMP/rel-ok" ARTIFACT_CLASS=dev TARGETS="$HOST_TARGET"; then
    pass 'a clean checkout at HEAD builds'
else
    fail "a clean checkout at HEAD was refused: $(head -2 "$TMP/err" | tr '\n' ' ')"
fi
if [ -f "$TMP/rel-ok/artifact.json" ] &&
   [ "$(jq -r '.commit' "$TMP/rel-ok/artifact.json")" = "$BASE_COMMIT" ]; then
    pass 'the manifest names the commit the checkout is at'
else
    fail 'the manifest does not name the checked-out commit'
fi
if [ "$(jq -r '.commit_tree' "$TMP/rel-ok/artifact.json")" = "$(git -C "$CLONE" rev-parse "$BASE_COMMIT^{tree}")" ]; then
    pass 'the manifest names the tree of that commit'
else
    fail 'the manifest tree is not the commit tree'
fi

# The native engine target must be EXECUTED and recorded as executed. Regression: the
# component-generic run_version_query called `--version`, which um-config-txn does not
# have (it answers the `version` subcommand), so the native engine target silently fell
# into version_embedded_only and the notes said "executed: none".
native_executed="$(jq -r '(.verification.version_executed // []) | index("'"$HOST_TARGET"'") != null' "$TMP/rel-ok/artifact.json" 2>/dev/null)"
if [ "$native_executed" = "true" ]; then
    pass "the native um-config-txn target ($HOST_TARGET) is recorded as version_executed"
else
    fail "the native um-config-txn target ($HOST_TARGET) was not recorded as executed (version_executed=$(jq -c '.verification.version_executed' "$TMP/rel-ok/artifact.json"))"
fi

# ------------------------------------------------ one commit may not claim another --
BOGUS=1111111111111111111111111111111111111111
if run_build "$TMP/rel-mismatch" ARTIFACT_CLASS=dev TARGETS="$HOST_TARGET" COMMIT="$BOGUS"; then
    fail 'a build accepted a COMMIT that is not the checkout'
else
    pass 'a build refuses a COMMIT that is not the checkout'
fi
if grep -q "$BOGUS" "$TMP/err" && grep -q "$BASE_COMMIT" "$TMP/err"; then
    # The message must name BOTH commits: "wrong commit" without saying which one leaves
    # the reader unable to tell a typo from a stale checkout.
    pass 'the refusal names both the claimed and the actual commit'
else
    fail "the refusal does not name both commits: $(cat "$TMP/err")"
fi
if [ -e "$TMP/rel-mismatch/artifact.json" ]; then
    fail 'a refused build still wrote a manifest'
else
    pass 'a refused build writes no manifest'
fi

# ------------------------------------------------------- a dirty tree may not ship --
printf '\n// scratch\n' >> "$CLONE/um/internal/configengine/list.go"
if run_build "$TMP/rel-dirty" ARTIFACT_CLASS=dev TARGETS="$HOST_TARGET"; then
    fail 'a build accepted a dirty worktree'
else
    pass 'a build refuses a dirty worktree'
fi
if grep -q 'configengine/list.go' "$TMP/err"; then
    # Naming the dirty file is what makes the refusal actionable; "dirty worktree" alone
    # sends the reader to `git status` to find what the script already knew.
    pass 'the refusal names the dirty file'
else
    fail "the refusal does not name the dirty file: $(cat "$TMP/err")"
fi
git -C "$CLONE" checkout -q -- um/internal/configengine/list.go
if run_build "$TMP/rel-clean-again" ARTIFACT_CLASS=dev TARGETS="$HOST_TARGET"; then
    pass 'restoring the file makes the same checkout buildable again'
else
    fail 'restoring the file did not restore buildability'
fi

# --------------------------------------------- outside um/ is not part of the bytes --
printf 'scratch\n' > "$CLONE/NOTES-scratch.txt"
if run_build "$TMP/rel-outside" ARTIFACT_CLASS=dev TARGETS="$HOST_TARGET"; then
    pass 'an untracked file outside um/ does not block a build'
else
    fail 'an untracked file outside um/ blocked a build'
fi
rm -f "$CLONE/NOTES-scratch.txt"

# ------------------------------------------------- a tag must point at this commit --
git -C "$CLONE" tag um-config-txn-v9.9.8
if run_build "$TMP/rel-badtag" ARTIFACT_CLASS=dev TARGETS="$HOST_TARGET" TAG=um-config-txn-v9.9.8; then
    fail 'a tag that does not carry VERSION was accepted'
else
    pass 'a tag that does not carry VERSION is refused'
fi
if run_build "$TMP/rel-missingtag" ARTIFACT_CLASS=dev TARGETS="$HOST_TARGET" TAG=um-config-txn-v9.9.9; then
    fail 'a non-existent tag was accepted'
else
    pass 'a non-existent tag is refused'
fi
if grep -q 'does not exist' "$TMP/err"; then
    pass 'a missing tag is reported as missing, not as pointing somewhere'
else
    fail "a missing tag was reported as: $(cat "$TMP/err")"
fi
# A tag on ANOTHER commit, which is the case that actually matters: the tag exists, it
# looks right, and it names a commit that is not this one.
git -C "$CLONE" tag -a um-config-txn-v9.9.9 -m 'wrong commit' "$BASE_COMMIT"
git -C "$CLONE" commit -q --allow-empty -m 'advance past the tag'
if run_build "$TMP/rel-staletag" ARTIFACT_CLASS=dev TARGETS="$HOST_TARGET" TAG=um-config-txn-v9.9.9; then
    fail 'a tag pointing at an older commit was accepted'
else
    pass 'a tag pointing at an older commit is refused'
fi
if grep -q 'points at' "$TMP/err"; then
    pass 'the refusal says the tag points elsewhere'
else
    fail "the refusal does not say where the tag points: $(cat "$TMP/err")"
fi
git -C "$CLONE" reset -q --hard "$BASE_COMMIT"

# The tag that IS correct must be accepted, and must appear in the manifest: a manifest
# without the tag cannot be tied back to the download a human used.
git -C "$CLONE" tag -f um-config-txn-v9.9.9 >/dev/null 2>&1
if run_build "$TMP/rel-goodtag" ARTIFACT_CLASS=dev TARGETS="$HOST_TARGET" TAG=um-config-txn-v9.9.9; then
    pass 'a tag naming this commit and this version is accepted'
else
    fail "a correct tag was refused: $(cat "$TMP/err")"
fi
if [ "$(jq -r '.tag' "$TMP/rel-goodtag/artifact.json" 2>/dev/null)" = 'um-config-txn-v9.9.9' ]; then
    pass 'the manifest records the tag that was requested'
else
    fail 'the manifest does not record the tag'
fi
# A tag outside the component namespace is a product tag in the wrong place, and must not
# be attachable to a component artifact.
if run_build "$TMP/rel-producttag" ARTIFACT_CLASS=dev TARGETS="$HOST_TARGET" TAG=v9.9.9; then
    fail 'a non-component tag was accepted'
else
    pass 'a non-component tag is refused'
fi
git -C "$CLONE" tag -d um-config-txn-v9.9.9 >/dev/null 2>&1

# ------------------------------------------------------------- what may be published --
if run_build "$TMP/rel-win" TARGETS=windows/amd64; then
    fail 'a release build produced an unauthorised target'
else
    pass 'a release build refuses an unauthorised target'
fi
if grep -q 'not authorised' "$TMP/err"; then
    pass 'the refusal says the target is not authorised'
else
    fail "the refusal does not say why: $(cat "$TMP/err")"
fi
if run_build "$TMP/rel-win-dev" ARTIFACT_CLASS=dev TARGETS=windows/amd64; then
    if [ "$(jq -r '.class' "$TMP/rel-win-dev/artifact.json" 2>/dev/null)" = 'dev' ]; then
        pass 'a dev build of the same target records class=dev'
    else
        fail 'a dev build did not record its class'
    fi
else
    skip 'no Windows toolchain to build the dev fixture'
fi
if run_build "$TMP/rel-nonsense" TARGETS="linux/riscv64"; then
    fail 'an unlisted linux architecture was accepted'
else
    pass 'an unlisted linux architecture is refused'
fi
if run_build "$TMP/rel-badclass" ARTIFACT_CLASS=staging TARGETS="$HOST_TARGET"; then
    fail 'an unknown artifact class was accepted'
else
    pass 'an unknown artifact class is refused'
fi

# ------------------------------------------------------------------ version shape --
for bad in 9 dev 9.9 v9.9.9 9.9.9.9 '9.9.9 ' ; do
    if ( cd "$CLONE" && VERSION="$bad" ARTIFACT_CLASS=dev TARGETS="$HOST_TARGET" \
            OUT="$TMP/rel-badver" bash "$CBUILD" ) >/dev/null 2>&1; then
        fail "VERSION='$bad' was accepted"
    else
        pass "VERSION='$bad' is refused"
    fi
done

# --------------------------------------------- the manifest must match its own bytes --
# The publish path re-verifies the manifest against the files. Proving it CAN fail is the
# only way to know the check is not decorative: a manifest check that always passes leaves
# a tampered artifact publishable.
rm -rf "$TMP/rel-tamper"
if run_build "$TMP/rel-tamper" ARTIFACT_CLASS=dev TARGETS="$HOST_TARGET"; then
    art="$(jq -r '.artifacts[0].name' "$TMP/rel-tamper/artifact.json")"
    printf 'x' >> "$TMP/rel-tamper/$art"
    if ( cd "$TMP/rel-tamper" && sha256sum -c SHA256SUMS ) >/dev/null 2>&1; then
        fail 'a tampered artifact still verified against SHA256SUMS'
    else
        pass 'a tampered artifact fails SHA256SUMS'
    fi
    if [ "$(sha256sum "$TMP/rel-tamper/$art" | awk '{print $1}')" = \
         "$(jq -r '.artifacts[0].sha256' "$TMP/rel-tamper/artifact.json")" ]; then
        fail 'the manifest digest follows a tampered artifact'
    else
        pass 'the manifest digest does not follow a tampered artifact'
    fi
fi

# ---------------------------------------------------------- notes must not overclaim --
if bash "$CNOTES" "$TMP/rel-ok/artifact.json" > "$TMP/notes.md" 2>"$TMP/err"; then
    pass 'the notes are generated from the manifest'
else
    fail "the notes could not be generated: $(cat "$TMP/err")"
fi
if grep -q 'COMPONENT pre-release, not a product release' "$TMP/notes.md"; then
    pass 'the notes say this is a component pre-release'
else
    fail 'the notes do not say this is a component pre-release'
fi

# Over-escaped backticks used to render as literal \`...\` in the notes, breaking every
# Markdown code span. The rendered file must not contain a backslash before a backtick.
if grep -Fq '\`' "$TMP/notes.md"; then
    fail 'the rendered notes contain literal backslash-backtick escapes'
else
    pass 'the rendered notes contain no over-escaped backticks'
fi
if grep -Fq '`um-config-txn`' "$TMP/notes.md"; then
    pass 'the rendered notes carry a proper code span around the component name'
else
    fail 'the rendered notes do not carry a proper code span around the component name'
fi
if grep -q 'not\*\* the repository' "$TMP/notes.md"; then
    pass 'the notes say this is not the repository Latest release'
else
    fail 'the notes do not disclaim Latest'
fi
if grep -q "$BASE_COMMIT" "$TMP/notes.md"; then
    pass 'the notes name the source commit'
else
    fail 'the notes do not name the source commit'
fi
# The claim that matters: a target that was only grepped must be reported as such. On a
# host that can execute its own target the fixture lands in version_executed, and the notes
# must then say "executed" -- so the assertion is derived from the manifest, not guessed.
executed="$(jq -r '(.verification.version_executed // []) | length' "$TMP/rel-ok/artifact.json")"
embedded="$(jq -r '(.verification.version_embedded_only // []) | length' "$TMP/rel-ok/artifact.json")"
if [ "$executed" -gt 0 ]; then
    if grep -q 'executed' "$TMP/notes.md"; then
        pass 'the notes report the executed target'
    else
        fail 'the manifest says a target was executed, the notes do not'
    fi
else
    if grep -q 'executed\*\*: none' "$TMP/notes.md"; then
        pass 'the notes say no target was executed when none was'
    else
        fail 'the notes claim an execution the manifest does not record'
    fi
fi
if [ "$embedded" -gt 0 ]; then
    if grep -q 'embedding only' "$TMP/notes.md"; then
        pass 'the notes separate embedding-only targets from executed ones'
    else
        fail 'the notes hide which targets were only grepped'
    fi
fi
if grep -q 'sha256:' "$TMP/notes.md"; then
    pass 'the notes carry the artifact digests'
else
    fail 'the notes carry no digests'
fi

# A manifest without a version must not produce notes at all: notes that describe nothing
# would be published as the release description.
printf '{"schema":"um-config-txn-artifact/1"}' > "$TMP/empty.json"
if bash "$CNOTES" "$TMP/empty.json" >/dev/null 2>&1; then
    fail 'notes were generated from a manifest with no version'
else
    pass 'notes are refused for a manifest with no version'
fi

printf 'PASS=%s FAIL=%s SKIP=%s\n' "$PASS" "$FAIL" "$SKIP"
if [ "$FAIL" -gt 0 ]; then
    printf 'RELEASE_BINDING=FAIL\n'
    exit 1
fi
printf 'RELEASE_BINDING=PASS\n'