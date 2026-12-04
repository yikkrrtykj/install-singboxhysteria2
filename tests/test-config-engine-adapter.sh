#!/usr/bin/env bash
# UM-G1-B Stage 5: the controlled backend cutover.
#
# One entry point, one lock, one transaction, one journal. This suite runs the SAME
# `commit_server_config` twice -- once on the legacy Shell backend, once on the Go
# backend -- and compares everything an operator can observe:
#
#     return code / live bytes / backup bytes and mode / journal phase sequence /
#     structured transaction result
#
# If those differ, it is not a cutover, it is a second implementation.
#
# The Go backend is reached through a LOGGING SHIM, so the comparison cannot pass by
# accident: the shim records every step the engine was asked to perform, and the test
# asserts the expected steps were actually invoked. Without that, a selector bug that
# silently kept using the Shell path would produce perfect parity.
#
# Nothing here touches /root/sbox: every path is inside a mktemp sandbox.
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LIB="$ROOT/lib/client-management.sh"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

PASS=0
FAIL=0
pass(){ PASS=$((PASS+1)); printf '  PASS %s\n' "$*"; }
fail(){ FAIL=$((FAIL+1)); printf '  FAIL %s\n' "$*"; }
assert_eq(){ if [ "$1" = "$2" ]; then pass "$3"; else fail "$3 (want=$1 got=$2)"; fi; }
assert_ne(){ if [ "$1" != "$2" ]; then pass "$3"; else fail "$3 (both=$1)"; fi; }

printf '===== UM-G1-B CONFIG ENGINE ADAPTER =====\n'

# ------------------------------------------------------------------ the engine --
# The built engine and the shim MUST live at different paths: a shim written over the
# binary it wraps execs itself forever.
SUFFIX=""
case "$(uname -s)" in MINGW*|MSYS*|CYGWIN*) SUFFIX=".exe" ;; esac
mkdir -p "$TMP/engine" "$TMP/shim"

ENGINE="${SB_UM_CONFIG_TXN:-}"
if [ -z "$ENGINE" ]; then
    if ! command -v go >/dev/null 2>&1; then
        printf '  SKIP no Go toolchain and SB_UM_CONFIG_TXN is unset\n'
        printf 'CONFIG_ENGINE_ADAPTER=SKIP\n'
        exit 0
    fi
    ENGINE="$TMP/engine/um-config-txn$SUFFIX"
    if ! ( cd "$ROOT/um" && go build -o "$ENGINE" ./cmd/um-config-txn ); then
        printf '  FAIL could not build um-config-txn\n'
        printf 'CONFIG_ENGINE_ADAPTER=FAIL\n'
        exit 1
    fi
fi
[ -x "$ENGINE" ] || { printf '  FAIL engine %s is not executable\n' "$ENGINE"; exit 1; }

# The shim records the subcommand of every invocation, then execs the real engine.
SHIM="$TMP/shim/um-config-txn$SUFFIX"
CALLS="$TMP/engine-calls.txt"
cat > "$SHIM" <<SHIM_EOF
#!/usr/bin/env bash
printf '%s\n' "\${1:-}" >> "$CALLS"
exec "$ENGINE" "\$@"
SHIM_EOF
chmod 0755 "$SHIM"

# ----------------------------------------------------------------- the sandbox --
SANDBOX="$TMP/sandbox"
mkdir -p "$SANDBOX"
export SB_SERVER_CONFIG="$SANDBOX/sbconfig_server.json"
export SB_LOCK_FILE="$SANDBOX/config.lock"
export SB_SING_BOX_BIN="$TMP/mock-sing-box"
export SB_LOCK_TIMEOUT=10
export SB_UM_CONFIG_TXN="$SHIM"

install -m 0755 "$ROOT/tests/lib/mock-sing-box" "$SB_SING_BOX_BIN"

info(){ :; }
warning(){ printf '[warn] %s\n' "$*" >&2; }

SYSTEMCTL_MODE=stopped
RELOAD_COUNT=0
systemctl(){
    case "${1:-}" in
        is-active) [ "$SYSTEMCTL_MODE" = stopped ] && return 3; return 0 ;;
        reload)
            RELOAD_COUNT=$((RELOAD_COUNT + 1))
            case "$SYSTEMCTL_MODE" in
                fail-once) [ "$RELOAD_COUNT" -eq 1 ] && return 1 ;;
                fail-all) return 1 ;;
            esac
            return 0 ;;
    esac
    return 0
}
pgrep(){ [ "$SYSTEMCTL_MODE" != stopped ]; }
sleep(){ :; }

# shellcheck source=/dev/null
. "$LIB"

JOURNAL="$TMP/journal.txt"
CM_TX_JOURNAL_HOOK=record_phase
record_phase(){ printf '%s\n' "$1" >> "$JOURNAL"; }

# A genuinely consistent live config: the Shell backend audits it with jq and the Go
# backend with its own engine, so a fixture either of them would refuse would compare
# two refusals instead of two commits.
LIVE_CONFIG='{
  "inbounds": [
    {"type": "vless", "tag": "vless-in", "users": [
      {"name": "legacy", "uuid": "11111111-1111-1111-1111-111111111111", "flow": "xtls-rprx-vision"}
    ]},
    {"type": "hysteria2", "tag": "hy2-in", "users": [
      {"name": "legacy", "password": "oldpass"}
    ]}
  ]
}'

CANDIDATE_CONFIG='{
  "inbounds": [
    {"type": "vless", "tag": "vless-in", "users": [
      {"name": "legacy", "uuid": "11111111-1111-1111-1111-111111111111", "flow": "xtls-rprx-vision"},
      {"name": "alice", "uuid": "22222222-2222-2222-2222-222222222222", "flow": "xtls-rprx-vision"}
    ]},
    {"type": "hysteria2", "tag": "hy2-in", "users": [
      {"name": "legacy", "password": "oldpass"},
      {"name": "alice", "password": "newpass"}
    ]}
  ]
}'

# sha256sum prefixes a line with a backslash when the FILE NAME needs escaping, which
# every Windows path does. Stripping it keeps a file digest comparable with the digest of
# the same bytes piped through stdin.
sha_of(){ sha256sum -- "$1" 2>/dev/null | awk '{print $1}' | sed 's/^\\//'; }

# run_scenario <backend> <systemctl-mode> <candidate-body>
# Runs one commit and prints a canonical, path-independent record of what happened.
run_scenario(){
    local backend="$1" mode="$2" body="$3"
    : > "$JOURNAL"
    : > "$CALLS"
    printf '%s\n' "$LIVE_CONFIG" > "$SB_SERVER_CONFIG"
    SYSTEMCTL_MODE="$mode"
    RELOAD_COUNT=0

    local cand; cand="$(new_candidate_path)" || return 1
    printf '%s\n' "$body" > "$cand"

    SB_CONFIG_ENGINE="$backend" commit_server_config "$cand" 'parity' >/dev/null 2>&1
    local rc=$?

    local backup_present=no backup_mode=none
    if [ -n "${CM_TX_BACKUP_PATH:-}" ] && [ -f "$CM_TX_BACKUP_PATH" ]; then
        backup_present=yes
        backup_mode="$(stat -c %a "$CM_TX_BACKUP_PATH" 2>/dev/null || echo unknown)"
    fi

    local candidate_gone=yes
    [ -f "$cand" ] && candidate_gone=no

    # The backup path is random, so the RECORD names only whether it existed and what
    # it held; comparing the path itself would compare mktemp output.
    local backup_sha=none
    if [ "$backup_present" = yes ]; then backup_sha="$(sha_of "$CM_TX_BACKUP_PATH")"; fi

    printf 'rc=%s\n' "$rc"
    printf 'live_sha=%s\n' "$(sha_of "$SB_SERVER_CONFIG")"
    printf 'backup_present=%s\n' "$backup_present"
    printf 'backup_mode=%s\n' "$backup_mode"
    printf 'backup_sha=%s\n' "$backup_sha"
    printf 'candidate_removed=%s\n' "$candidate_gone"
    printf 'journal=%s\n' "$(paste -sd, "$JOURNAL" 2>/dev/null)"
    printf 'phase=%s\n' "${CM_TX_PHASE:-}"
    printf 'changed=%s\n' "${CM_TX_CHANGED:-}"
    printf 'reload=%s\n' "${CM_TX_RELOAD_PERFORMED:-}"
    printf 'rollback_attempted=%s\n' "${CM_TX_ROLLBACK_ATTEMPTED:-}"
    printf 'rollback_ok=%s\n' "${CM_TX_ROLLBACK_OK:-}"
    printf 'health=%s\n' "${CM_TX_HEALTH_VERIFIED:-}"
}

# engine_calls_contains <name>
engine_calls_contains(){ grep -qxF "$1" "$CALLS" 2>/dev/null; }

EXPECTED_LIVE_SHA="$(printf '%s\n' "$CANDIDATE_CONFIG" | sha256sum | awk '{print $1}')"
ORIGINAL_LIVE_SHA="$(printf '%s\n' "$LIVE_CONFIG" | sha256sum | awk '{print $1}')"

# --------------------------------------------------- scenario 1: service stopped --
printf '\n== service stopped: the two backends must agree ==\n'
SHELL_REC="$(run_scenario shell stopped "$CANDIDATE_CONFIG")"
GO_REC="$(run_scenario go stopped "$CANDIDATE_CONFIG")"
assert_eq "$SHELL_REC" "$GO_REC" 'the observable transaction record is identical on both backends'
# Parity alone could be two identical failures, so pin the expected outcome too.
printf '%s\n' "$GO_REC" | grep -qx 'rc=0' && pass 'the Go backend committed successfully' || fail 'the Go backend did not commit'
assert_eq "$EXPECTED_LIVE_SHA" "$(printf '%s\n' "$GO_REC" | sed -n 's/^live_sha=//p')" 'the live file is the candidate bytes'
printf '%s\n' "$GO_REC" | grep -qx 'journal=check,backup,replace' && pass 'the journal sequence is unchanged' || fail "journal sequence changed: $(printf '%s\n' "$GO_REC" | sed -n 's/^journal=//p')"
# File modes are only meaningful on the platform that has them; the two backends are
# still compared against EACH OTHER through the record above.
case "$(uname -s)" in
    MINGW*|MSYS*|CYGWIN*) printf '  SKIP backup mode is not asserted on %s\n' "$(uname -s)" ;;
    *) printf '%s\n' "$GO_REC" | grep -qx 'backup_mode=600' && pass 'the backup is 0600' || fail 'the backup mode is not 0600' ;;
esac

printf '\n== the Go backend really was the one that ran ==\n'
run_scenario go stopped "$CANDIDATE_CONFIG" >/dev/null
for step in audit backup replace; do
    engine_calls_contains "$step" && pass "the engine was asked to $step" || fail "the engine was never asked to $step"
done
engine_calls_contains restore && fail 'the engine restored during a successful commit' || pass 'no restore during a successful commit'

# --------------------------------------------------- scenario 2: service running --
printf '\n== service running: reload and health are still the Shell'"'"'s ==\n'
SHELL_REC="$(run_scenario shell ok "$CANDIDATE_CONFIG")"
GO_REC="$(run_scenario go ok "$CANDIDATE_CONFIG")"
assert_eq "$SHELL_REC" "$GO_REC" 'the record is identical with a running service'
printf '%s\n' "$GO_REC" | grep -qx 'journal=check,backup,replace,reload,health' && pass 'reload and health phases are unchanged' || fail "phase sequence changed: $(printf '%s\n' "$GO_REC" | sed -n 's/^journal=//p')"
printf '%s\n' "$GO_REC" | grep -qx 'health=true' && pass 'the health check is recorded as verified' || fail 'the health check result changed'

# --------------------------------------------------------- scenario 3: rollback --
printf '\n== reload failure: the rollback path must agree ==\n'
SHELL_REC="$(run_scenario shell fail-once "$CANDIDATE_CONFIG")"
GO_REC="$(run_scenario go fail-once "$CANDIDATE_CONFIG")"
assert_eq "$SHELL_REC" "$GO_REC" 'the rollback record is identical on both backends'
printf '%s\n' "$GO_REC" | grep -qx 'rc=1' && pass 'a failed reload still returns rc=1' || fail 'the rollback did not return rc=1'
assert_eq "$ORIGINAL_LIVE_SHA" "$(printf '%s\n' "$GO_REC" | sed -n 's/^live_sha=//p')" 'the live config was restored byte-for-byte'
run_scenario go fail-once "$CANDIDATE_CONFIG" >/dev/null
engine_calls_contains restore && pass 'the Go engine performed the restore' || fail 'the Go engine was never asked to restore'

# ------------------------------------------------ scenario 4: refused candidate --
printf '\n== a refused candidate is refused by both, and nothing moves ==\n'
BAD_CANDIDATE='{
  "inbounds": [
    {"type": "vless", "tag": "vless-in", "users": [
      {"name": "legacy", "uuid": "11111111-1111-1111-1111-111111111111", "flow": "xtls-rprx-vision"}
    ]},
    {"type": "hysteria2", "tag": "hy2-in", "users": []}
  ]
}'
SHELL_REC="$(run_scenario shell stopped "$BAD_CANDIDATE")"
GO_REC="$(run_scenario go stopped "$BAD_CANDIDATE")"
assert_eq "$SHELL_REC" "$GO_REC" 'both backends refuse the same candidate with the same record'
printf '%s\n' "$GO_REC" | grep -qx 'rc=1' && pass 'the Go backend refused' || fail 'the Go backend did not refuse'
assert_eq "$ORIGINAL_LIVE_SHA" "$(printf '%s\n' "$GO_REC" | sed -n 's/^live_sha=//p')" 'a refusal leaves the live config untouched'
# The Shell backend never reaches the journal for a candidate it refuses; the Go
# backend must behave the same way, because the refusal happens before 'check'.
printf '%s\n' "$GO_REC" | grep -qx 'journal=' && pass 'a refusal writes no journal phase' || fail 'a refusal wrote a journal phase'
# On Windows the harness' own rm guard refuses a path with a drive prefix, so a
# candidate the code DID ask to remove is still on disk. That is the environment, not
# the engine: the two backends are still compared against each other above.
case "$(uname -s)" in
    MINGW*|MSYS*|CYGWIN*) printf '  SKIP candidate removal is not asserted on %s\n' "$(uname -s)" ;;
    *) printf '%s\n' "$GO_REC" | grep -qx 'candidate_removed=yes' && pass 'a refused candidate is removed' || fail 'a refused candidate was left behind' ;;
esac

# ------------------------------------- scenario 5: the candidate changed after audit --
# The window this closes is the one between "the document was validated" and "the
# document was committed". The checker below accepts the candidate and THEN rewrites its
# credential, keeping the document structurally consistent so the audit still passes:
# only the identity of the validated bytes can notice. The Shell backend cannot detect
# this at all -- `mv` has no notion of identity -- which is one of the reasons the Go
# engine is the one being made the default.
printf '\n== a candidate that changes after validation is refused ==\n'
TAMPER_BIN="$TMP/tamper-sing-box"
cat > "$TAMPER_BIN" <<'TAMPER_EOF'
#!/usr/bin/env bash
if [ "${1:-}" = check ]; then
    cand=""
    while [ $# -gt 0 ]; do
        case "$1" in -c) cand="${2:-}"; shift 2 ;; *) shift ;; esac
    done
    if [ -n "$cand" ] && [ -f "$cand" ]; then
        t="$cand.tamper"
        sed 's/newpass/tampered/' "$cand" > "$t" 2>/dev/null && mv -f "$t" "$cand"
    fi
fi
exit 0
TAMPER_EOF
chmod 0755 "$TAMPER_BIN"

REAL_SING_BOX="$SB_SING_BOX_BIN"
SB_SING_BOX_BIN="$TAMPER_BIN"
GO_REC="$(run_scenario go stopped "$CANDIDATE_CONFIG")"
SB_SING_BOX_BIN="$REAL_SING_BOX"

printf '%s\n' "$GO_REC" | grep -qx 'rc=1' && pass 'the Go backend refused the changed candidate' || fail 'the Go backend committed a candidate it had not validated'
assert_eq "$ORIGINAL_LIVE_SHA" "$(printf '%s\n' "$GO_REC" | sed -n 's/^live_sha=//p')" 'the live config was not touched'
printf '%s\n' "$GO_REC" | grep -qx 'changed=false' && pass 'the transaction never claimed the config changed' || fail 'the transaction claimed a change it did not make'
# $CALLS still holds the TAMPERED run's calls, so this proves the refusal happened in
# the replace step rather than earlier, where a different guarantee would be under test.
engine_calls_contains replace && pass 'the refusal came from the replace step, not from the audit' || fail 'the engine never reached the replace step'
engine_calls_contains restore && fail 'the engine restored a config that never moved' || pass 'no restore was needed'

printf '\n== the credential exists only in the files meant to carry it ==\n'
# config (it is the committed credential) and nowhere else in the sandbox -- not in the
# journal, not in the lock file, not in any scratch file the engine left behind.
run_scenario go stopped "$CANDIDATE_CONFIG" >/dev/null
leaks=""
while IFS= read -r f; do
    case "$f" in
        "$SB_SERVER_CONFIG") continue ;;                # the committed config
        "$SB_SERVER_CONFIG".bak.*) continue ;;          # the pre-commit backup
    esac
    if grep -q 'newpass' "$f" 2>/dev/null; then
        leaks="$leaks $f"
    fi
done < <(find "$SANDBOX" -type f 2>/dev/null)
if [ -z "$leaks" ]; then
    pass 'no credential material outside the config and its backup'
else
    fail "credential material found in:$leaks"
fi
grep -q 'newpass' "$JOURNAL" 2>/dev/null && fail 'the journal contains a credential' || pass 'the journal contains no credential'

printf '\nPASS=%d FAIL=%d\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ] || exit 1
printf 'CONFIG_ENGINE_ADAPTER=PASS\n'
