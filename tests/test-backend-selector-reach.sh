#!/usr/bin/env bash
# UM-G1 §7: which entry point can actually CHOOSE a backend.
#
# The default is now `go`, and the legacy Shell path is described as the explicit,
# controlled rollback. That description is only true for the entry points where the
# selector can be set, and this suite measures which those are instead of assuming:
#
#   * the root CLI (install.sh / the shared library in a root shell) reads
#     SB_CONFIG_ENGINE, so it can be run on either backend -- that is where a rollback or
#     a compatibility comparison happens;
#   * the production WORKER refuses ANY `SB*` environment injection, fail-closed, so
#     SB_CONFIG_ENGINE cannot reach it at all. The worker therefore always runs the
#     default. That is not a bug to route around: the worker builds its own SB_* paths
#     from constants precisely so a caller cannot redirect the privileged process, and
#     exempting one SB_ name from that rule would open the door it was written to close.
#
# The consequence has to be written down somewhere executable, because it is easy to
# promise "set SB_CONFIG_ENGINE=shell to roll back" in a way that is untrue on the worker:
# a rollback of the worker's backend is a FILE-level action (install the previous library
# or the previous engine), not an environment action.
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORKER="$ROOT/sbox-cm/sbox-cm-ops"
LIB="$ROOT/lib/client-management.sh"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP" 2>/dev/null || true' EXIT

PASS=0; FAIL=0; SKIP=0
pass(){ PASS=$((PASS+1)); printf '  PASS %s\n' "$*"; }
fail(){ FAIL=$((FAIL+1)); printf '  FAIL %s\n' "$*"; }
skip(){ SKIP=$((SKIP+1)); printf '  SKIP %s\n' "$*"; }

printf '===== UM-G1 BACKEND SELECTOR REACH =====\n'

# ------------------------------------------------------------------ the CLI path --
# The library is sourced by the root CLI in the same process, so the selector works there.
mode_of(){
    ( . "$LIB" >/dev/null 2>&1 || exit 1
      # `info`/`warning` are provided by the CLI; the library only calls them on failure.
      info(){ :; }; warning(){ :; }; hint(){ :; }; error(){ :; }
      cm_config_engine_mode )
}
if [ "$(mode_of)" = "go" ]; then
    pass 'the CLI path defaults to the go backend'
else
    fail "the CLI path default is $(mode_of), expected go"
fi
if ( export SB_CONFIG_ENGINE=shell; mode_of ) 2>/dev/null | grep -qx shell; then
    pass 'the CLI path can be put on the shell backend explicitly'
else
    fail 'the CLI path cannot select the shell backend'
fi
if ( export SB_CONFIG_ENGINE=go; mode_of ) 2>/dev/null | grep -qx go; then
    pass 'the CLI path can be put on the go backend explicitly'
else
    fail 'the CLI path cannot select the go backend'
fi
if ( export SB_CONFIG_ENGINE=bogus; mode_of ) 2>/dev/null | grep -qx invalid; then
    pass 'an unrecognised selector is reported as invalid, never as a backend'
else
    fail 'an unrecognised selector was not reported as invalid'
fi

# --------------------------------------------------------------- the worker path --
# The worker needs its own lib tree to be startable at all; the tree is a copy so that
# nothing the fixture does can reach the repository.
mkdir -p "$TMP/w/lib"
cp -- "$WORKER" "$TMP/w/sbox-cm-ops"
cp -- "$LIB" "$TMP/w/lib/client-management.sh"
cp -- "$ROOT/lib/sbox-cm-state.sh" "$TMP/w/lib/sbox-cm-state.sh" 2>/dev/null || true
chmod 0755 "$TMP/w/sbox-cm-ops"

worker_call(){ # <extra env assignment...> -> stdout+stderr on one line
    printf '{"op":"client.list","args":{}}\n' | env "$@" bash "$TMP/w/sbox-cm-ops" 2>&1
}

# A production worker with NO SB_* variable set must get past the injection guard. It may
# still fail later (no /root/sbox in a test sandbox), and that is fine: the assertion is
# about the GUARD, not about the transaction.
clean="$(worker_call 2>&1)"
case "$clean" in
    *环境注入*) fail 'a worker with no SB_* variables was rejected for injection' ;;
    *) pass 'a worker with no SB_* variables passes the injection guard' ;;
esac

# This is the measurement the documentation depends on. Both values must be refused,
# because the guard is on the PREFIX, not on a list of known-bad names.
for try in shell go bogus; do
    out="$(worker_call SB_CONFIG_ENGINE="$try")"
    if printf '%s' "$out" | grep -q '环境注入'; then
        pass "the production worker refuses SB_CONFIG_ENGINE=$try"
    else
        fail "the production worker ACCEPTED SB_CONFIG_ENGINE=$try -- the guard is on the SB_ prefix and must not except any name"
    fi
    if printf '%s' "$out" | grep -q '"code":"E_INTERNAL"'; then
        pass "SB_CONFIG_ENGINE=$try is refused as a structured error, not a crash"
    else
        fail "SB_CONFIG_ENGINE=$try did not produce a structured refusal"
    fi
done

# And the refusal must come BEFORE any transaction work: a worker that rejected the
# environment after entering the transaction would have run steps under a redirected
# environment, which is the whole thing the guard exists to prevent.
out="$(worker_call SB_CONFIG_ENGINE=shell)"
if printf '%s' "$out" | grep -q '"entered":false'; then
    pass 'the refusal happens before the transaction is entered'
else
    fail 'the worker entered the transaction before refusing the environment'
fi
if printf '%s' "$out" | grep -q '"changed":false'; then
    pass 'the refusal claims no change to the live config'
else
    fail 'the refusal does not state that nothing changed'
fi

# The sandbox flag is what tests use, and it must still work -- otherwise every RPC suite
# would be unrunnable. It is asserted so that hardening the guard cannot silently break
# the harnesses that legitimately need an injected environment.
sb="$(worker_call SBOX_CM_TEST_SANDBOX=1 SB_CONFIG_ENGINE=shell)"
if printf '%s' "$sb" | grep -q '环境注入'; then
    fail 'the sandbox flag no longer lifts the injection guard'
else
    pass 'the sandbox flag lifts the injection guard (test harnesses still run)'
fi

# ------------------------------------------------------------- the documented claim --
# If the library's own comment still promised an env-based worker rollback, the comment
# would be the thing an operator reads before trying it. It says the opposite now.
# The library comment is where an operator looking for the rollback switch will read
# first, so the asymmetry is asserted there rather than left to this suite.
if grep -q 'The production worker refuses an' "$LIB" &&
   grep -q 'Rolling the WORKER' "$LIB"; then
    pass 'the library records that the worker cannot be switched by environment'
else
    fail 'the library does not state that the worker cannot be switched by environment'
fi
# ... and it must name the test that measures it, so the claim is checkable.
if grep -q 'test-backend-selector-reach.sh' "$LIB"; then
    pass 'the library names the suite that measures the asymmetry'
else
    fail 'the library does not point at the suite that measures it'
fi

printf '\nPASS=%d FAIL=%d SKIP=%d\n' "$PASS" "$FAIL" "$SKIP"
if [ "$FAIL" -gt 0 ]; then
    printf 'BACKEND_SELECTOR_REACH=FAIL\n'
    exit 1
fi
printf 'BACKEND_SELECTOR_REACH=PASS\n'