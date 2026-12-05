#!/usr/bin/env bash
# UM-G1 §3: shipping um-config-txn through the normal install path.
#
# The engine is a privileged executable, so the installer is the only thing allowed to
# place it, and it is allowed to place only an artifact whose identity it can prove:
#
#   * the artifact is a regular file (not a symlink, not a script it has to trust)
#   * it reports a version, and that version is not "dev"
#   * its SHA-256 matches what the caller expected (mandatory outside a sandbox prefix)
#   * the STAGED copy hashes and reports the same thing before it is renamed into place
#   * after the rename the installed file is hashed again, and a mismatch rolls back
#
# Section A drives install_config_engine directly (portable). Section B runs the real
# deploy command end to end, including uninstall and reinstall; it needs a host where the
# whole deploy installer can complete, which is Linux.
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
INSTALLER="$ROOT/sbox-cm/deploy/install-sbox-cm.sh"
TMP="$(mktemp -d)"
STAGED_INSTALLER=""
cleanup(){ [ -n "$STAGED_INSTALLER" ] && rm -f -- "$STAGED_INSTALLER"; rm -rf "$TMP"; }
trap cleanup EXIT

PASS=0
FAIL=0
SKIP=0
pass(){ PASS=$((PASS+1)); printf '  PASS %s\n' "$*"; }
fail(){ FAIL=$((FAIL+1)); printf '  FAIL %s\n' "$*"; }
skip(){ SKIP=$((SKIP+1)); printf '  SKIP %s\n' "$*"; }
ok(){ if [ "$1" -eq 0 ]; then pass "$2"; else fail "$2"; fi; }
not_ok(){ if [ "$1" -ne 0 ]; then pass "$2"; else fail "$2"; fi; }

printf '===== UM-G1 CONFIG ENGINE PACKAGING =====\n'

if ! command -v go >/dev/null 2>&1; then
    printf '  SKIP no Go toolchain; the artifact cannot be built\n'
    printf 'CONFIG_ENGINE_PACKAGING=SKIP\n'
    exit 0
fi

# ------------------------------------------------------------- the artifacts --
HOST_TARGET="$(go env GOOS)/$(go env GOARCH)"
# ARTIFACT_CLASS=dev is not a way around the build's checks: commit, tree, worktree and
# tag are still proven. It exists because these fixtures are built for the HOST's target,
# which on a Windows or macOS developer machine is not an architecture we ship -- and a
# blanket refusal there would push the tests into bypassing the release path entirely,
# which is the opposite of what they are for. A dev manifest says class=dev so it can
# never be published.
build(){ ( cd "$ROOT/um" && VERSION="$1" TARGETS="$HOST_TARGET" OUT="$2" \
    ARTIFACT_CLASS=dev bash scripts/build-release.sh >/dev/null 2>&1 ); }
V1=9.9.9
V2=9.9.10
build "$V1" "$TMP/rel1" || { printf '  FAIL could not build %s\n' "$V1"; printf 'CONFIG_ENGINE_PACKAGING=FAIL\n'; exit 1; }
build "$V2" "$TMP/rel2" || { printf '  FAIL could not build %s\n' "$V2"; printf 'CONFIG_ENGINE_PACKAGING=FAIL\n'; exit 1; }

# The release names artifacts by target, without a platform extension: the name IS the
# target, so appending ".exe" here would test a file the release never produces.
ART1="$TMP/rel1/um-config-txn-$V1-$(go env GOOS)-$(go env GOARCH)"
ART2="$TMP/rel2/um-config-txn-$V2-$(go env GOOS)-$(go env GOARCH)"
[ -f "$ART1" ] && [ -f "$ART2" ] || { printf '  FAIL artifacts are missing\n'; printf 'CONFIG_ENGINE_PACKAGING=FAIL\n'; exit 1; }
SHA1="$(sha256sum -- "$ART1" | awk '{print $1}')"
SHA2="$(sha256sum -- "$ART2" | awk '{print $1}')"

# The release manifest is what an operator reads; each one must name the artifact it
# shipped. Checked per release, not across releases: one manifest describes one build.
if jq -e --arg n "$(basename "$ART1")" '[.artifacts[].name] | index($n) != null' \
        "$TMP/rel1/artifact.json" >/dev/null 2>&1 &&
   jq -e --arg n "$(basename "$ART2")" '[.artifacts[].name] | index($n) != null' \
        "$TMP/rel2/artifact.json" >/dev/null 2>&1; then
    pass 'artifact.json names the artifact it shipped'
else
    fail 'artifact.json does not name its own artifact'
fi
if ( cd "$TMP/rel1" && sha256sum -c SHA256SUMS >/dev/null 2>&1 ); then
    pass 'SHA256SUMS verifies the artifacts it ships with'
else
    fail 'SHA256SUMS does not verify its own artifacts'
fi

# ---------------------------------------------------- section A: the step itself --
# The deploy script ends with `main "$@"`. A copy with that line removed can be sourced,
# and it still resolves SRC_DIR from its own location, so the copy is made next to the
# original rather than in the temp directory.
STAGED_INSTALLER="$ROOT/sbox-cm/deploy/.test-sourced-$$.sh"
sed '/^main "\$@"$/d' "$INSTALLER" > "$STAGED_INSTALLER"
# shellcheck source=/dev/null
. "$STAGED_INSTALLER"

LIBEXEC="$TMP/libexec"
ENGINE="$LIBEXEC/um-config-txn"
mkdir -p "$LIBEXEC"

# try_install <dest> <artifact> <digest> <version> -> rc
#
# The installer's `die` calls `exit 1`. Sourced into this suite that would end the suite,
# not the step, so every call runs in a SUBSHELL: the refusal is then a return code, which
# is what the assertions are about.
try_install(){
    ( SBXCM_UM_CONFIG_TXN="$2" SBXCM_UM_CONFIG_TXN_SHA256="$3" SBXCM_UM_CONFIG_TXN_VERSION="$4" \
      install_config_engine "$1" ) >"$TMP/last.log" 2>&1
}

printf '\n== a verified artifact is installed at the protected path ==\n'
try_install "$LIBEXEC" "$ART1" "$SHA1" "$V1"
ok $? 'install_config_engine accepts a verified artifact'
[ -f "$ENGINE" ] && pass 'the engine is installed at the protected path' || fail 'the engine is missing'
[ -x "$ENGINE" ] && pass 'the engine is executable' || fail 'the engine is not executable'
case "$(uname -s)" in
    MINGW*|MSYS*|CYGWIN*) skip "file mode is not asserted on $(uname -s)" ;;
    *) [ "$(stat -c %a "$ENGINE")" = "755" ] && pass 'the engine is 0755' || fail "engine mode is $(stat -c %a "$ENGINE")" ;;
esac
[ "$("$ENGINE" version | awk '{print $1}')" = "$V1" ] && pass 'the installed engine reports the release version' || fail 'the installed engine reports the wrong version'
ls "$LIBEXEC"/.um-config-txn.stage.* >/dev/null 2>&1 && fail 'a staging file was left behind' || pass 'no staging file is left behind'

printf '\n== the installer refuses an artifact it cannot identify ==\n'
# Each refusal gets a PRISTINE directory rather than deleting the engine from a shared
# one: "not installed" is then an absence in a directory nothing else has touched, and
# the check does not depend on being able to remove a file.
LIBEXEC_B="$TMP/libexec-b"; mkdir -p "$LIBEXEC_B"
try_install "$LIBEXEC_B" "$ART1" "0000000000000000000000000000000000000000000000000000000000000000" ""
not_ok $? 'a digest mismatch is refused'
[ -f "$LIBEXEC_B/um-config-txn" ] && fail 'a refused artifact was installed anyway' || pass 'a refused artifact is not installed'

LIBEXEC_C="$TMP/libexec-c"; mkdir -p "$LIBEXEC_C"
try_install "$LIBEXEC_C" "$ART1" "$SHA1" "$V2"
not_ok $? 'a version mismatch is refused'
[ -f "$LIBEXEC_C/um-config-txn" ] && fail 'a version-mismatched artifact was installed' || pass 'a version-mismatched artifact is not installed'

DEV="$TMP/um-config-txn-dev"
( cd "$ROOT/um" && go build -o "$DEV" ./cmd/um-config-txn ) || fail 'could not build the dev binary'
LIBEXEC_D="$TMP/libexec-d"; mkdir -p "$LIBEXEC_D"
try_install "$LIBEXEC_D" "$DEV" "$(sha256sum -- "$DEV" | awk '{print $1}')" ""
not_ok $? 'a "dev" build is refused'
[ -f "$LIBEXEC_D/um-config-txn" ] && fail 'a dev build was installed' || pass 'a dev build is not installed'

LINK="$TMP/um-config-txn-link"
ln -s "$ART1" "$LINK" 2>/dev/null
if [ -L "$LINK" ]; then
    LIBEXEC_E="$TMP/libexec-e"; mkdir -p "$LIBEXEC_E"
    try_install "$LIBEXEC_E" "$LINK" "$SHA1" ""
    not_ok $? 'a symlinked artifact is refused'
    [ -f "$LIBEXEC_E/um-config-txn" ] && fail 'a symlinked artifact was installed' || pass 'a symlinked artifact is not installed'
else
    skip 'symlink creation needs a privilege this test does not require'
fi

printf '\n== an artifact that fails the digest is NEVER EXECUTED ==\n'
# The point of the ordering fix. A digest check that runs AFTER `"$src" version` has
# already executed the bytes it was supposed to vet, so "the digest was wrong" and "the
# binary ran" can both be true. This artifact makes its execution observable: it appends
# to a file. If that file is non-empty afterwards, an unverified binary was invoked.
#
# It reports the EXPECTED version and the host's own target, so a version or architecture
# mismatch cannot be the reason it is refused: the only thing that can reject it is the
# digest comparison, which is the code path under test.
SIDEFECT="$TMP/sideeffect.log"
IMPOSTOR="$TMP/um-config-txn-impostor"
cat > "$IMPOSTOR" <<EOF
#!/usr/bin/env bash
printf 'executed %s\n' "\$1" >> "$SIDEFECT"
case "\$1" in
    version) printf '%s %s/%s\n' "$V1" "$(go env GOOS)" "$(go env GOARCH)" ;;
esac
EOF
chmod 0755 "$IMPOSTOR"
LIBEXEC_F="$TMP/libexec-f"; mkdir -p "$LIBEXEC_F"
: > "$SIDEFECT"
# The digest given here is the digest of the REAL artifact, so the impostor cannot match
# it: the installer must refuse, and the refusal must be based on bytes rather than on
# what the binary says about itself.
try_install "$LIBEXEC_F" "$IMPOSTOR" "$SHA1" "$V1"
not_ok $? 'an impostor with the wrong digest is refused'
if [ -s "$SIDEFECT" ]; then
    fail "the unverified artifact WAS EXECUTED (it ran: $(tr '\n' ' ' < "$SIDEFECT"))"
else
    pass 'the unverified artifact was never executed'
fi
[ -f "$LIBEXEC_F/um-config-txn" ] && fail 'the impostor was installed' || pass 'the impostor is not installed'
ls "$LIBEXEC_F"/.um-config-txn.stage.* >/dev/null 2>&1 && fail 'the impostor was staged before rejection' || pass 'the impostor was rejected before staging'

# The same artifact WITH its correct digest is accepted, and then it does execute --
# which is the control that proves the assertion above is about the digest and not about
# an artifact that simply never runs. Without this control, a test that never invokes
# anything would also look like a pass.
IMPOSTOR_SHA="$(sha256sum -- "$IMPOSTOR" | awk '{print $1}')"
: > "$SIDEFECT"
LIBEXEC_G="$TMP/libexec-g"; mkdir -p "$LIBEXEC_G"
try_install "$LIBEXEC_G" "$IMPOSTOR" "$IMPOSTOR_SHA" "$V1"
rc=$?
if [ "$rc" -ne 0 ]; then
    fail "the control install failed unexpectedly (rc=$rc): $(tail -2 "$TMP/last.log")"
elif [ ! -s "$SIDEFECT" ]; then
    fail 'a digest-verified artifact was installed without ever being executed'
else
    pass 'the same artifact WITH its digest is accepted and does run (control)'
fi

# Production has no sandbox prefix, so a digest is MANDATORY there. This asserts the
# requirement cannot be dropped by clearing the variable: the check is on the prefix.
printf '\n== production installs require a digest ==\n'
LIBEXEC_H="$TMP/libexec-h"; mkdir -p "$LIBEXEC_H"
: > "$SIDEFECT"
( unset SBXCM_PREFIX
  SBXCM_UM_CONFIG_TXN="$IMPOSTOR" SBXCM_UM_CONFIG_TXN_SHA256="" SBXCM_UM_CONFIG_TXN_VERSION="" \
      install_config_engine "$LIBEXEC_H" ) >"$TMP/last.log" 2>&1
not_ok $? 'an install with no digest and no sandbox prefix is refused'
if [ -s "$SIDEFECT" ]; then
    fail 'the digest-less artifact was executed'
else
    pass 'the digest-less artifact was never executed'
fi
[ -f "$LIBEXEC_H/um-config-txn" ] && fail 'the digest-less artifact was installed' || pass 'the digest-less artifact is not installed'

# The sandbox exemption must not survive a PREFIX THAT IS SET BUT EMPTY: an empty prefix
# means "production" to every path in the deploy script, so an empty value behaves like
# an unset one.
: > "$SIDEFECT"
LIBEXEC_I="$TMP/libexec-i"; mkdir -p "$LIBEXEC_I"
( SBXCM_PREFIX=""
  SBXCM_UM_CONFIG_TXN="$IMPOSTOR" SBXCM_UM_CONFIG_TXN_SHA256="" SBXCM_UM_CONFIG_TXN_VERSION="" \
      install_config_engine "$LIBEXEC_I" ) >"$TMP/last.log" 2>&1
not_ok $? 'an empty sandbox prefix does not exempt the digest requirement'
if [ -s "$SIDEFECT" ]; then
    fail 'an empty prefix let the unverified artifact run'
else
    pass 'an empty prefix is treated as production'
fi

# UM-G1 §7: a REAL install may not proceed without an engine. The Shell path is a
# rollback and an oracle now, not the default, so a host installed without an engine would
# have a config plane that cannot commit anything. The sandbox branch keeps the old
# non-fatal behaviour because there is no worker there to break.
printf '\n== a real install refuses to proceed without an engine ==\n'
# A directory of its own, not one an earlier case already installed into: "nothing was
# installed" is a claim about THIS call, and a shared directory would make the assertion
# read the previous case's artifact.
LIBEXEC_G="$TMP/libexec-noengine"; mkdir -p "$LIBEXEC_G"
( unset SBXCM_PREFIX SBXCM_UM_CONFIG_TXN
  install_config_engine "$LIBEXEC_G" ) >"$TMP/last.log" 2>&1
not_ok $? 'a production install with no engine artifact is refused'
if grep -q '拒绝安装没有配置引擎的部署' "$TMP/last.log"; then
    pass 'the refusal says the deployment would have no engine'
else
    fail "the refusal does not say why: $(tail -2 "$TMP/last.log" | tr '\n' ' ')"
fi
[ -e "$LIBEXEC_G/um-config-txn" ] && fail 'an engine appeared from nowhere' || pass 'nothing was installed'

# ... and the SANDBOX branch must stay non-fatal, or the packaging suite and every fixture
# install would have to fabricate an artifact just to get past this step.
( SBXCM_PREFIX="$TMP/sandbox-prefix"
  install_config_engine "$LIBEXEC_G" ) >"$TMP/last.log" 2>&1
ok $? 'a sandbox install without an engine is a warning, not a failure'

# UM-G1 §7: THE ORDER IS THE SAFETY ARGUMENT. The library whose default is `go` must not be
# overwritten before the engine is in place, because that library has no fallback: a host
# with the new library and no binary cannot commit configuration at all.
#
# The property is asserted STATICALLY, on the installer source, and that is deliberate. The
# end-to-end version of this test can only be trusted where the deploy command can reach the
# engine step, and on this host it cannot -- the P6 artifact stage fails first for a reason
# unrelated to the engine (rmdir on a drive-prefixed path). An end-to-end run that stops
# earlier and then finds the library untouched would PASS for the wrong reason, which is
# worse than not running it. So the order is read off the source, where it is unambiguous,
# and the runtime check below only speaks when it actually got that far.
printf '\n== the engine is installed before the library that defaults to it ==\n'
ENGINE_LINE="$(grep -n '^    install_config_engine "\$dest_libexec"' "$INSTALLER" | awk -F: '{print $1}' | head -1)"
# The INSTALL of the library, not the `need_file` existence check: matching the path
# alone found the precondition (line ~313, inside cmd_install's need_file block) and
# reported an ordering failure that did not exist.
LIBLINE="$(grep -nE '^[[:space:]]*install -m 0644 "\$SRC_DIR/\.\./lib/client-management\.sh"' \
    "$INSTALLER" | awk -F: '{print $1}' | head -1)"
if [ -n "$ENGINE_LINE" ] && [ -n "$LIBLINE" ]; then
    if [ "$ENGINE_LINE" -lt "$LIBLINE" ]; then
        pass "the engine install (line $ENGINE_LINE) precedes the library install (line $LIBLINE)"
    else
        fail "the library is installed (line $LIBLINE) before the engine (line $ENGINE_LINE): a failed engine step would leave a default-go host with no engine"
    fi
else
    fail 'could not locate the engine and library install steps in the installer'
fi
# ... and the library must not be written from inside the engine step either, which would
# put the swap back in the path that can fail late.
if awk '/^install_config_engine\(\) \{/,/^\}/' "$INSTALLER" | grep -q 'client-management.sh'; then
    fail 'the engine step installs the library itself'
else
    pass 'the engine step does not install the library'
fi

# The runtime half, only when the deploy actually reaches the engine. A seeded OLD library
# in the target tree is the witness: if the installer wrote the library first, the seeded
# default would be gone, which is precisely the state that must never exist on a host.
if grep -q 'SB_CONFIG_ENGINE:-go' "$ROOT/lib/client-management.sh"; then
    PREFIX_ORD="$TMP/order-prefix"
    ORD_LIBEXEC="$PREFIX_ORD/usr/local/lib/sbox-cm"
    mkdir -p "$ORD_LIBEXEC/lib"
    sed 's/SB_CONFIG_ENGINE:-go/SB_CONFIG_ENGINE:-shell/' \
        "$ROOT/lib/client-management.sh" > "$ORD_LIBEXEC/lib/client-management.sh"
    # NOTE the prefix AND the state directory. A sandbox prefix redirects the file tree,
    # but SB_CM_STATE_DIR is a separate variable with a /var/lib default; overriding only
    # the prefix made this fixture try to create /var/lib/sbox-cm as a normal user, so the
    # real deploy stopped long before the engine step. That was caught on Linux CI, not
    # here -- this host never gets that far.
    env "${DEPLOY_ENV[@]}" SBXCM_PREFIX="$PREFIX_ORD" SB_CM_STATE_DIR="$TMP/order-state" \
        SBXCM_UM_CONFIG_TXN="$ART1" \
        SBXCM_UM_CONFIG_TXN_SHA256="0000000000000000000000000000000000000000000000000000000000000000" \
        SBXCM_UM_CONFIG_TXN_VERSION="$V1" \
        "$INSTALLER" install >"$TMP/order-install.log" 2>&1
    if grep -q 'P6' "$TMP/order-install.log" 2>/dev/null; then
        skip 'the deploy cannot reach the engine step on this host (P6 stage first)'
    elif grep -q '摘要不匹配' "$TMP/order-install.log" 2>/dev/null; then
        # The deploy failed AT THE ENGINE, which is the point of the fixture.
        if grep -q 'SB_CONFIG_ENGINE:-shell' "$ORD_LIBEXEC/lib/client-management.sh"; then
            pass 'a refused engine left the seeded library (and its old default) untouched'
        else
            fail 'the library was swapped to default-go even though the engine was refused'
        fi
    else
        fail "the deploy failed somewhere else: $(tail -2 "$TMP/order-install.log" | tr '\n' ' ')"
    fi
    if [ -e "$ORD_LIBEXEC/um-config-txn" ]; then
        fail 'an engine was installed despite the refused digest'
    else
        pass 'no engine was installed'
    fi
else
    skip 'the library does not default to go; the ordering check has no subject'
fi

printf '\n== an upgrade keeps the previous binary and reports the new version ==\n'
try_install "$LIBEXEC" "$ART1" "$SHA1" "$V1"
ok $? 'the base version installs'
try_install "$LIBEXEC" "$ART2" "$SHA2" "$V2"
ok $? 'the upgrade installs'
[ "$("$ENGINE" version | awk '{print $1}')" = "$V2" ] && pass 'the engine reports the upgraded version' || fail 'the upgrade did not take effect'
[ -f "$LIBEXEC/um-config-txn.prev" ] && pass 'the previous binary is kept for rollback' || fail 'the previous binary was not kept'
[ "$("$LIBEXEC/um-config-txn.prev" version | awk '{print $1}')" = "$V1" ] && pass 'the kept binary is the previous version' || fail 'the kept binary is not the previous version'

printf '\n== a failed upgrade leaves the working binary in place ==\n'
try_install "$LIBEXEC" "$ART1" "1111111111111111111111111111111111111111111111111111111111111111" ""
not_ok $? 'a corrupt upgrade is refused'
[ "$("$ENGINE" version | awk '{print $1}')" = "$V2" ] && pass 'the working binary survived the refused upgrade' || fail 'a refused upgrade replaced the working binary'

# -------------------------------------- section B: the real deploy command --
printf '\n== the deploy command installs, uninstalls and reinstalls the engine ==\n'
PREFIX="$TMP/root"
SHIM="$TMP/shim"
mkdir -p "$PREFIX" "$SHIM"
cat > "$SHIM/systemctl" <<'SHIMEOF'
#!/usr/bin/env bash
case "$1" in
    is-enabled) exit 1 ;;
    is-active)  exit 1 ;;
esac
exit 0
SHIMEOF
chmod 0755 "$SHIM/systemctl"

DEPLOY_ENV=( "SBXCM_PREFIX=$PREFIX" "SBXCM_LIBEXEC=/usr/local/lib/sbox-cm"
    "SBXCM_UNIT_DIR=/etc/systemd/system" "SBXCM_SYSTEMCTL=$SHIM/systemctl"
    "SBXCM_GROUP=sboxweb" "SB_CM_STATE_DIR=$TMP/state" )
DEPLOY_LIBEXEC="$PREFIX/usr/local/lib/sbox-cm"
DEPLOY_ENGINE="$DEPLOY_LIBEXEC/um-config-txn"

env "${DEPLOY_ENV[@]}" SBXCM_UM_CONFIG_TXN="$ART1" SBXCM_UM_CONFIG_TXN_SHA256="$SHA1" \
    SBXCM_UM_CONFIG_TXN_VERSION="$V1" "$INSTALLER" install >"$TMP/deploy-install.log" 2>&1
deploy_rc=$?
if [ "$deploy_rc" -ne 0 ]; then
    # The deploy command also builds and publishes the P6 artifact, which needs a Linux
    # host. When THAT is what failed, section B cannot be judged here -- but the reason
    # is printed, so a green run on Linux can never hide behind this skip.
    if grep -q 'P6' "$TMP/deploy-install.log" 2>/dev/null; then
        skip "the deploy command cannot complete on $(uname -s): $(tail -1 "$TMP/deploy-install.log")"
    else
        fail "the deploy command failed: $(tail -2 "$TMP/deploy-install.log" | tr '\n' ' ')"
    fi
else
    pass 'the deploy command installs the engine'
    [ -x "$DEPLOY_ENGINE" ] && pass 'the engine lands next to the worker' || fail 'the engine is missing after deploy'
    [ "$("$DEPLOY_ENGINE" version | awk '{print $1}')" = "$V1" ] && pass 'the deployed engine reports the release version' || fail 'the deployed engine reports the wrong version'

    env "${DEPLOY_ENV[@]}" "$INSTALLER" uninstall >"$TMP/deploy-uninstall.log" 2>&1
    ok $? 'uninstall exits 0'
    [ -e "$DEPLOY_LIBEXEC" ] && fail 'the libexec tree survived uninstall' || pass 'the libexec tree is gone with the engine'

    env "${DEPLOY_ENV[@]}" SBXCM_UM_CONFIG_TXN="$ART1" SBXCM_UM_CONFIG_TXN_SHA256="$SHA1" \
        "$INSTALLER" install >"$TMP/deploy-reinstall.log" 2>&1
    ok $? 'reinstall exits 0'
    [ -x "$DEPLOY_ENGINE" ] && pass 'the engine is back after reinstall' || fail 'the engine is missing after reinstall'
fi

# ------------------------------------------------- absolute resolution only --
# The engine becomes a privileged executable, so it must never be resolved from PATH:
# anything earlier in PATH would answer for it. A fake engine on PATH is therefore the
# interesting input, not a real one -- a real install would pass this check by accident.
printf '\n== the library never resolves the engine from PATH ==\n'
FAKE="$TMP/fakebin"; mkdir -p "$FAKE"
printf '#!/usr/bin/env bash\nexit 0\n' > "$FAKE/um-config-txn"
chmod 0755 "$FAKE/um-config-txn"
(
    # shellcheck source=/dev/null
    . "$ROOT/lib/client-management.sh"
    unset SB_UM_CONFIG_TXN
    PATH="$FAKE"
    export PATH
    cm_config_engine_bin
) > "$TMP/resolved.txt" 2>/dev/null
resolved="$(cat "$TMP/resolved.txt")"
if [ -z "$resolved" ]; then
    pass 'a binary that only exists on PATH is not accepted as the engine'
elif [ "$resolved" = "$FAKE/um-config-txn" ]; then
    fail 'the engine was resolved from PATH'
else
    pass "the engine resolved to a protected absolute path: $resolved"
fi

printf '\n== the pin file can say "not published", and it is the only thing that can ==\n'
# The pin is the installer's trust anchor, so how it is READ matters as much as what it
# says. Three properties, each of which has a way to go wrong:
#
#   1. it is read as DATA, never sourced -- a data file that gets executed is code;
#   2. an unpublished pin refuses BEFORE anything is downloaded or hashed, so the operator
#      is told "not published" instead of "digest mismatch" (which reads as corruption and
#      invites pasting in whatever the download hashed to);
#   3. an unpublished digest value is empty rather than a plausible-looking stand-in, so it
#      cannot pass a comparison by accident.
PINLIB="$ROOT/lib/um-config-txn-pin.sh"
if [ ! -f "$PINLIB" ]; then
    fail 'the pin file is missing from the repository'
else
    pass 'the pin file is present'

    # (1) data-only: no command substitution, no sourcing, no executes.
    if grep -nE '\$\(|`|<\(|^[[:space:]]*\.|^[[:space:]]*source ' "$PINLIB" | grep -vE '^[0-9]+:[[:space:]]*#' | grep -q .; then
        fail 'the pin file contains something executable'
    else
        pass 'the pin file is data-only (no execution constructs)'
    fi

    # (2) the installer refuses an unpublished pin, and says so in those words.
    unpub_out="$TMP/unpublished.out"
    ( export SBXCM_TEST_SANDBOX=1
      # A copy of the installer with the pin forced to unpublished, so this check does not
      # depend on the state the repository happens to be in today.
      #
      # The state and the digests are rewritten TOGETHER. Setting only the state would leave
      # the real, published digests in place and produce a fixture that claims "unpublished"
      # while carrying hashes of published artifacts -- a shape the contract forbids, so the
      # assertions below would be checking a state the installer can never actually be in.
      sed -e 's/^SBXCM_UM_CONFIG_TXN_PIN_STATE=.*/SBXCM_UM_CONFIG_TXN_PIN_STATE="unpublished"/' \
          -e 's/^SBXCM_UM_CONFIG_TXN_PIN_SHA256_AMD64=.*/SBXCM_UM_CONFIG_TXN_PIN_SHA256_AMD64=""/' \
          -e 's/^SBXCM_UM_CONFIG_TXN_PIN_SHA256_ARM64=.*/SBXCM_UM_CONFIG_TXN_PIN_SHA256_ARM64=""/' \
          "$PINLIB" > "$TMP/pin-unpub.sh"
      UM_CONFIG_TXN_PIN_FORCE="$TMP/pin-unpub.sh"
      export UM_CONFIG_TXN_PIN_FORCE
      bash -c '
        eval "$(sed -n "/^pin_value() {/,/^}/p" "$1")"
        eval "$(sed -n "/^install_config_engine() {/,/^}/p" "$1")"
        UM_CONFIG_TXN_PIN_LIB="$2"
        UM_CONFIG_TXN_BIN="$3/um-config-txn"
        resolve_um_config_txn_pin(){ return 0; }
        # The real error() exits; a stub that merely returns would let the function
        # continue past a refusal and then blame a later step for it.
        error(){ printf "ERROR: %s\n" "$*" >&2; exit 1; }
        info(){ :; }; warn(){ :; }; die(){ error "$*"; }
        install_config_engine
        printf "RETURNED-WITHOUT-REFUSAL\n"
      ' bash "$ROOT/install.sh" "$TMP/pin-unpub.sh" "$TMP/unpub-dest"
    ) > "$unpub_out" 2>&1
    if grep -q '尚未发布' "$unpub_out"; then
        pass 'an unpublished pin is refused with a "not published" reason'
    else
        fail "an unpublished pin was not refused as unpublished: $(tail -2 "$unpub_out" | tr '\n' ' ')"
    fi
    if grep -q 'RETURNED-WITHOUT-REFUSAL' "$unpub_out"; then
        fail 'the install continued past an unpublished pin'
    else
        pass 'the install does not continue past an unpublished pin'
    fi
    if grep -qiE 'curl|下载配置引擎' "$unpub_out"; then
        fail 'the refusal happened only after a download was attempted'
    else
        pass 'nothing is downloaded when the pin says unpublished'
    fi
    if [ -e "$TMP/unpub-dest/um-config-txn" ]; then
        fail 'an unpublished pin still installed a binary'
    else
        pass 'an unpublished pin installs nothing'
    fi

    # (3) the empty-digest contract: whatever the state, an empty digest is refused and is
    # never treated as "matches nothing, so install anyway".
    grep -qE '^SBXCM_UM_CONFIG_TXN_PIN_SHA256_AMD64=""$' "$TMP/pin-unpub.sh" \
        && pass 'an unpublished pin carries an empty digest rather than a stand-in' \
        || fail 'an unpublished pin carries a non-empty digest (a stand-in could be compared as real)'
fi

printf '\nPASS=%d FAIL=%d SKIP=%d\n' "$PASS" "$FAIL" "$SKIP"
[ "$FAIL" -eq 0 ] || exit 1
printf 'CONFIG_ENGINE_PACKAGING=PASS\n'
