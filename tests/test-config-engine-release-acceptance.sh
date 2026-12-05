#!/usr/bin/env bash
# UM-G1 §8 -- acceptance against the PUBLISHED candidate artifact.
#
# WHAT MAKES THIS DIFFERENT FROM THE PACKAGING SUITE. tests/test-config-engine-packaging.sh
# proves the install TRANSACTION on artifacts built locally from this tree. That is the right
# fixture for the transaction (it needs a mismatched version, a dev build and an impostor, none
# of which a real release would ever ship), but it is not an acceptance test of a release: a
# local build of the current tree is exactly what a release must not be verified with.
#
# This suite installs the artifact that is actually published, downloaded from the pinned
# location over the real network, and refuses to run at all if the network is unavailable --
# a SKIP here would report a green lane for a release nobody fetched.
#
# THE TRUST MODEL UNDER TEST. The expected digest comes from lib/um-config-txn-pin.sh, which
# is reviewed source. It does NOT come from the download's own SHA256SUMS: a checksum file
# fetched alongside the bytes proves only that the two agree, which is a property an attacker
# who controls the download also has. That distinction is the reason this suite reads the pin
# and never fetches SHA256SUMS.
#
# Linux only. The installer refuses to install a config engine anywhere else (it ships Linux
# artifacts and nothing else), so running this on another OS would test a refusal, not an
# install.
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PINLIB="$ROOT/lib/um-config-txn-pin.sh"
INSTALL="$ROOT/install.sh"

PASS=0; FAIL=0; SKIP=0
pass(){ PASS=$((PASS+1)); printf '  PASS %s\n' "$*"; }
fail(){ FAIL=$((FAIL+1)); printf '  FAIL %s\n' "$*"; }
skip(){ SKIP=$((SKIP+1)); printf '  SKIP %s\n' "$*"; }
assert_eq(){ [ "$1" = "$2" ] && pass "$3" || fail "$3 (want=[$1] got=[$2])"; }
assert_ne(){ [ "$1" != "$2" ] && pass "$3" || fail "$3 (both=[$1])"; }

printf '===== UM-G1 CONFIG ENGINE RELEASE ACCEPTANCE =====\n'

if [ "$(uname -s)" != "Linux" ]; then
    skip 'non-Linux: the installer ships Linux artifacts only'
    printf '\nPASS=%d FAIL=%d SKIP=%d\nCONFIG_ENGINE_RELEASE_ACCEPTANCE=SKIP\n' "$PASS" "$FAIL" "$SKIP"
    exit 0
fi

for f in "$PINLIB" "$INSTALL"; do
    [ -f "$f" ] || { fail "missing $f"; printf '\nCONFIG_ENGINE_RELEASE_ACCEPTANCE=FAIL\n'; exit 1; }
done

# ---------------------------------------------------------------- the pin --
# read_pin <VAR> -- the same extraction the installer performs (data-only, no sourcing).
read_pin() {
    sed -n "s/^$1=\"\\(.*\\)\"\$/\\1/p" "$PINLIB" 2>/dev/null | head -1
}

STATE="$(read_pin SBXCM_UM_CONFIG_TXN_PIN_STATE)"
VERSION="$(read_pin SBXCM_UM_CONFIG_TXN_PIN_VERSION)"
BASE="$(read_pin SBXCM_UM_CONFIG_TXN_PIN_BASE_URL)"

printf '\n== the pin describes a published candidate ==\n'
assert_eq 'published' "$STATE" 'the pin says the candidate is published'
[ -n "$VERSION" ] && pass "the pin names a version ($VERSION)" || fail 'the pin names no version'
[ -n "$BASE" ] && pass 'the pin names a download location' || fail 'the pin names no download location'

case "$(uname -m)" in
    x86_64|amd64) HOST_MACHINE=amd64 ;;
    aarch64|arm64) HOST_MACHINE=arm64 ;;
    *) fail "no published artifact for $(uname -m)"; printf '\nCONFIG_ENGINE_RELEASE_ACCEPTANCE=FAIL\n'; exit 1 ;;
esac
case "$HOST_MACHINE" in
    amd64) WANT_SHA="$(read_pin SBXCM_UM_CONFIG_TXN_PIN_SHA256_AMD64)" ;;
    arm64) WANT_SHA="$(read_pin SBXCM_UM_CONFIG_TXN_PIN_SHA256_ARM64)" ;;
esac

printf '\n== the pinned digest is a real digest, not a stand-in ==\n'
case "$WANT_SHA" in
    *[!0-9a-f]*|'') fail "the pinned $HOST_MACHINE digest is not SHA-256 hex ('$WANT_SHA')" ;;
    *) [ "${#WANT_SHA}" -eq 64 ] && pass "the pinned $HOST_MACHINE digest is 64 hex characters" \
           || fail "the pinned digest is ${#WANT_SHA} characters, not 64" ;;
esac
assert_ne '' "$(read_pin SBXCM_UM_CONFIG_TXN_PIN_SHA256_ARM64)" 'the other architecture is pinned too'

# ------------------------------------------------------- the real download --
# Downloaded INDEPENDENTLY of the installer, so the installer's own machinery is not the
# only thing that has seen these bytes.
WORK="$(mktemp -d)"
trap 'rm -rf -- "$WORK"' EXIT
NAME="um-config-txn-${VERSION}-linux-${HOST_MACHINE}"
URL="${BASE%/}/${NAME}"
ART="$WORK/$NAME"

printf '\n== the artifact is actually downloadable ==\n'
if command -v curl >/dev/null 2>&1; then
    if curl -4 -fL --connect-timeout 20 --max-time 300 -o "$ART" "$URL" 2>"$WORK/curl.err"; then
        pass "downloaded $NAME from the pinned location"
    else
        # Not a SKIP: a release whose artifact cannot be fetched is not acceptable, and a
        # green lane here would claim an acceptance that never happened.
        fail "could not download $NAME from $URL"
        sed 's/^/    /' "$WORK/curl.err" 2>/dev/null | head -n3
    fi
else
    fail 'curl is unavailable; the pinned artifact cannot be fetched'
fi

if [ -s "$ART" ]; then
    GOT_SHA="$(sha256sum -- "$ART" | awk '{print $1}')"
    printf '\n== the downloaded bytes are the pinned bytes ==\n'
    assert_eq "$WANT_SHA" "$GOT_SHA" 'the download matches the reviewed pin (not the download SHA256SUMS)'

    printf '\n== the artifact reports the release it was pinned as ==\n'
    # The bytes are now known-good, so executing them is authorised -- this is the same
    # order the installer uses: hash, compare, and only THEN run.
    #
    # The download arrives without the executable bit (curl -o creates a plain file), so it
    # is staged at 0755 first, exactly as install_config_engine stages it. Executing the raw
    # download would fail for a reason that has nothing to do with the artifact.
    if [ "$GOT_SHA" = "$WANT_SHA" ]; then
        STAGED="$WORK/staged/$NAME"
        mkdir -p "$WORK/staged"
        if install -m 0755 -- "$ART" "$STAGED" 2>/dev/null; then
            assert_eq "$VERSION" "$("$STAGED" version 2>/dev/null | awk '{print $1}')" \
                'the published binary reports the pinned version'
            assert_eq "linux/${HOST_MACHINE}" "$("$STAGED" version 2>/dev/null | awk '{print $2}')" \
                'the published binary reports the host target'
        else
            fail 'could not stage the downloaded artifact for execution'
        fi
    else
        skip 'not executed: the download did not match the pin'
    fi
fi

# ------------------------------------------- the installer path, for real --
# The installer is driven through its own install_config_engine, with its own pin, into a
# destination the test chooses by setting UM_CONFIG_TXN_BIN -- the same top-level variable
# install.sh declares, not a test-only hook. Nothing about the digest check is bypassed by
# that: the destination moves, the verification does not.
printf '\n== the installer accepts the published artifact through its own machinery ==\n'
DEST="$WORK/prefix"
mkdir -p "$DEST"
DRIVER="$WORK/drive.sh"
# The installer is a script with a CLI, so the engine step is reached through the same
# functions the real install uses rather than a copy of the logic.
cat > "$DRIVER" <<'DRIVER_EOF'
#!/usr/bin/env bash
set -uo pipefail
INSTALL="$1"; PINLIB="$2"; DEST="$3"
# resolve_um_config_txn_pin locates the pin via ${BASH_SOURCE[0]}, which inside this driver
# is the DRIVER's own path, not install.sh's. The installer documents an injection point for
# exactly this case (SB_UM_CONFIG_TXN_PIN_LIB), so it is used rather than faked by copying
# functions into a directory where the lookup happens to succeed.
export SB_UM_CONFIG_TXN_PIN_LIB="$PINLIB"
# UM_CONFIG_TXN_PIN_LIB is declared at install.sh's top level, outside the function bodies
# this driver extracts. Under `set -u` an assignment inside resolve reads it before it can be
# set, so it is initialised here exactly as install.sh initialises it.
UM_CONFIG_TXN_PIN_LIB=""
# Extract the constant and the functions the step needs, then call it exactly once.
eval "$(sed -n '/^UM_CONFIG_TXN_BIN=/p' "$INSTALL")"
eval "$(sed -n '/^pin_value() {/,/^}/p' "$INSTALL")"
eval "$(sed -n '/^resolve_um_config_txn_pin() {/,/^}/p' "$INSTALL")"
eval "$(sed -n '/^install_config_engine() {/,/^}/p' "$INSTALL")"
UM_CONFIG_TXN_BIN="$DEST/lib/sbox-cm/um-config-txn"
info(){ :; }
error(){ printf 'ERROR: %s\n' "$*" >&2; exit 1; }
warning(){ printf 'WARN: %s\n' "$*" >&2; }
install_config_engine
DRIVER_EOF

# install_config_engine stages the download in /root/.um-config-txn.XXXXXX, because it is a
# root installer and a staging directory the caller cannot predict is what keeps a
# half-written privileged binary away from a path somebody else can substitute. That is not
# a testability accident to be papered over with an override -- an override would be a new
# way to choose where a root binary is staged, which is the very property the choice
# protects -- so the step runs the way it runs in production: as root.
#
# `sudo -n` never prompts, so an unavailable or password-requiring sudo is a FAILURE here
# rather than a hang or a skip. A lane that reports green for a step it never ran is the
# exact failure mode this suite exists to prevent.
INSTALL_RC=1
INSTALL_HINT=""
if [ "$(id -u)" -eq 0 ]; then
    bash "$DRIVER" "$INSTALL" "$PINLIB" "$DEST" >"$WORK/install.out" 2>&1
    INSTALL_RC=$?
elif sudo -n true >/dev/null 2>&1; then
    # The redirect is deliberately NOT run by sudo: the log belongs to the runner that has
    # to read it back, and only the installer step needs root. shellcheck reads that as a
    # mistake (SC2024), which is the right default for the opposite reason.
    # shellcheck disable=SC2024
    sudo -n bash "$DRIVER" "$INSTALL" "$PINLIB" "$DEST" >"$WORK/install.out" 2>&1
    INSTALL_RC=$?
else
    INSTALL_HINT=' (not root, and sudo is unavailable or needs a password)'
    printf '  (install_config_engine stages under /root, and this runner is neither root nor\n' >&2
    printf '   has passwordless sudo -- the install step cannot be exercised here)\n' >&2
fi

if [ "$INSTALL_RC" -eq 0 ]; then
    pass 'install_config_engine completed against the published candidate'
else
    fail "install_config_engine did not complete against the published candidate${INSTALL_HINT}"
    sed 's/^/    /' "$WORK/install.out" 2>/dev/null | tail -n5
fi

INSTALLED="$DEST/lib/sbox-cm/um-config-txn"
if [ -f "$INSTALLED" ]; then
    printf '\n== what landed is the pinned artifact ==\n'
    assert_eq "$WANT_SHA" "$(sha256sum -- "$INSTALLED" | awk '{print $1}')" \
        'the installed binary is the pinned artifact'
    [ -x "$INSTALLED" ] && pass 'the installed binary is executable' || fail 'the installed binary is not executable'
    assert_eq "$VERSION" "$("$INSTALLED" version 2>/dev/null | awk '{print $1}')" \
        'the installed binary reports the release version'
else
    fail "nothing was installed at $INSTALLED"
fi

printf '\nPASS=%d FAIL=%d SKIP=%d\n' "$PASS" "$FAIL" "$SKIP"
if [ "$FAIL" -eq 0 ] && [ "$SKIP" -eq 0 ]; then
    printf 'CONFIG_ENGINE_RELEASE_ACCEPTANCE=PASS\n'
    exit 0
fi
printf 'CONFIG_ENGINE_RELEASE_ACCEPTANCE=FAIL\n'
exit 1