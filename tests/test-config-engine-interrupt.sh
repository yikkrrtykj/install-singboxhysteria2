#!/usr/bin/env bash
# UM-G1 §5-C: an engine that DIES inside the replace step.
#
# tests/e3/test-m1-crash.sh already kill -9s the ORCHESTRATOR at every journal phase
# boundary. This suite covers the other process: the engine step itself being killed,
# which the orchestrator cannot observe except as a non-zero exit code.
#
# The distinction that matters:
#
#   exit 1 from the replace step  ->  "the file did not move"  (a claim)
#   the engine being SIGKILLed    ->  "nobody knows"           (not a claim)
#
# A rename that already happened and a rename that never started look IDENTICAL from
# the exit code, because a dead process reports nothing. Treating both as "nothing
# moved" would tell the operator the config was unchanged while the live path already
# held the new one, so the outcome is decided from the bytes instead:
#
#   live == candidate digest -> it moved      -> unverified replace -> roll back
#   live == backup digest    -> it did not    -> ordinary failure
#   neither                  -> unknown       -> manual intervention, never "unchanged"
#
# Each scenario below asserts the return code, the structured transaction result, the
# journal sequence, whether a reload was attempted, and what the live file holds.
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LIB="$ROOT/lib/client-management.sh"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

PASS=0
FAIL=0
pass(){ PASS=$((PASS+1)); printf '  PASS %s\n' "$*"; }
fail(){ FAIL=$((FAIL+1)); printf '  FAIL %s\n' "$*"; }
assert_eq(){ if [ "$1" = "$2" ]; then pass "$3"; else fail "$3 (want=[$1] got=[$2])"; fi; }

printf '===== UM-G1 CONFIG ENGINE INTERRUPTION =====\n'

# ------------------------------------------------------------------ the engine --
SUFFIX=""
case "$(uname -s)" in MINGW*|MSYS*|CYGWIN*) SUFFIX=".exe" ;; esac
mkdir -p "$TMP/engine"

ENGINE="${SB_UM_CONFIG_TXN:-}"
if [ -z "$ENGINE" ]; then
    if ! command -v go >/dev/null 2>&1; then
        printf '  SKIP no Go toolchain and SB_UM_CONFIG_TXN is unset\n'
        printf 'CONFIG_ENGINE_INTERRUPT=SKIP\n'
        exit 0
    fi
    ENGINE="$TMP/engine/um-config-txn$SUFFIX"
    if ! ( cd "$ROOT/um" && go build -o "$ENGINE" ./cmd/um-config-txn ); then
        printf '  FAIL could not build um-config-txn\n'
        printf 'CONFIG_ENGINE_INTERRUPT=FAIL\n'
        exit 1
    fi
fi
[ -x "$ENGINE" ] || { printf '  FAIL engine %s is not executable\n' "$ENGINE"; exit 1; }

# make_shim <mode> -> prints the path of a wrapper that dies inside a step.
#
#   kill-before              replace: die before the rename
#   kill-after-rename        replace: rename, then die before reporting
#   kill-after-rename-stuck  replace: rename then die; restore: die as well
#   foreign-live             replace: put bytes nobody produced at the live path, die
make_shim(){
    local mode="$1" dir="$TMP/shim-$1" s
    mkdir -p "$dir"
    s="$dir/um-config-txn$SUFFIX"
    cat > "$s" <<SHIM_EOF
#!/usr/bin/env bash
sub="\${1:-}"
case "\$sub" in
    replace) ;;
    restore)
        case "$mode" in
            kill-after-rename-stuck) kill -9 \$\$ ;;
        esac
        exec "$ENGINE" "\$@"
        ;;
    *) exec "$ENGINE" "\$@" ;;
esac
shift
cand=""; live=""
while [ \$# -gt 0 ]; do
    case "\$1" in
        --expect-sha256) shift 2 ;;
        *) if [ -z "\$cand" ]; then cand="\$1"; elif [ -z "\$live" ]; then live="\$1"; fi; shift ;;
    esac
done
case "$mode" in
    kill-before) kill -9 \$\$ ;;
    kill-after-rename|kill-after-rename-stuck)
        mv -f "\$cand" "\$live" 2>/dev/null
        kill -9 \$\$ ;;
    foreign-live)
        printf '{"inbounds":[]}' > "\$live" 2>/dev/null
        kill -9 \$\$ ;;
esac
kill -9 \$\$
SHIM_EOF
    chmod 0755 "$s"
    printf '%s' "$s"
}

# ----------------------------------------------------------------- the sandbox --
SANDBOX="$TMP/sandbox"
mkdir -p "$SANDBOX"
export SB_SERVER_CONFIG="$SANDBOX/sbconfig_server.json"
export SB_LOCK_FILE="$SANDBOX/config.lock"
export SB_SING_BOX_BIN="$TMP/mock-sing-box"
export SB_LOCK_TIMEOUT=10
export SB_CONFIG_ENGINE=go

install -m 0755 "$ROOT/tests/lib/mock-sing-box" "$SB_SING_BOX_BIN"

info(){ :; }
warning(){ printf '[warn] %s\n' "$*" >&2; }

SYSTEMCTL_MODE=stopped
RELOAD_COUNT=0
systemctl(){
    case "${1:-}" in
        is-active) [ "$SYSTEMCTL_MODE" = stopped ] && return 3; return 0 ;;
        reload) RELOAD_COUNT=$((RELOAD_COUNT + 1)); return 0 ;;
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

sha_of(){ sha256sum -- "$1" 2>/dev/null | awk '{print $1}' | sed 's/^\\//'; }

ORIGINAL_SHA="$(printf '%s\n' "$LIVE_CONFIG" | sha256sum | awk '{print $1}')"
CANDIDATE_SHA="$(printf '%s\n' "$CANDIDATE_CONFIG" | sha256sum | awk '{print $1}')"

# run_interrupt <shim-mode> <systemctl-mode>
# Runs one commit under a shim that dies inside the step and prints a canonical record.
run_interrupt(){
    local mode="$1" sysmode="$2"
    : > "$JOURNAL"
    printf '%s\n' "$LIVE_CONFIG" > "$SB_SERVER_CONFIG"
    SYSTEMCTL_MODE="$sysmode"
    RELOAD_COUNT=0
    SB_UM_CONFIG_TXN="$(make_shim "$mode")"

    local cand; cand="$(new_candidate_path)" || return 1
    printf '%s\n' "$CANDIDATE_CONFIG" > "$cand"

    commit_server_config "$cand" 'interrupt' >/dev/null 2>&1
    local rc=$?

    local live_sha; live_sha="$(sha_of "$SB_SERVER_CONFIG")"
    local live_state=other
    [ "$live_sha" = "$ORIGINAL_SHA" ] && live_state=original
    [ "$live_sha" = "$CANDIDATE_SHA" ] && live_state=candidate

    printf 'rc=%s\n' "$rc"
    printf 'live=%s\n' "$live_state"
    printf 'journal=%s\n' "$(paste -sd, "$JOURNAL" 2>/dev/null)"
    printf 'phase=%s\n' "${CM_TX_PHASE:-}"
    printf 'changed=%s\n' "${CM_TX_CHANGED:-}"
    printf 'reload=%s\n' "${CM_TX_RELOAD_PERFORMED:-}"
    printf 'reloads_called=%s\n' "$RELOAD_COUNT"
    printf 'rollback_attempted=%s\n' "${CM_TX_ROLLBACK_ATTEMPTED:-}"
    printf 'rollback_ok=%s\n' "${CM_TX_ROLLBACK_OK:-}"
    printf 'backup_present=%s\n' "$([ -n "${CM_TX_BACKUP_PATH:-}" ] && [ -f "${CM_TX_BACKUP_PATH}" ] && echo yes || echo no)"
}

field(){ printf '%s\n' "$1" | sed -n "s/^$2=//p"; }

# --------------------------------------------- A: died before the rename --
printf '\n== the engine dies before the rename: nothing moved ==\n'
REC="$(run_interrupt kill-before stopped)"
assert_eq 1 "$(field "$REC" rc)" 'the commit failed'
assert_eq original "$(field "$REC" live)" 'the live config is still the previous one'
assert_eq false "$(field "$REC" changed)" 'the transaction does not claim a change'
assert_eq replace "$(field "$REC" phase)" 'the failure is attributed to the replace step'
assert_eq 'check,backup,replace' "$(field "$REC" journal)" 'the durable boundary is unchanged'
assert_eq 0 "$(field "$REC" reloads_called)" 'no reload was attempted'

# ------------------------------- B: died after the rename, before reporting --
printf '\n== the engine dies after the rename: the bytes decide the outcome ==\n'
REC="$(run_interrupt kill-after-rename ok)"
assert_eq 1 "$(field "$REC" rc)" 'the commit failed'
assert_eq original "$(field "$REC" live)" 'the unverified config was rolled back'
assert_eq rollback "$(field "$REC" phase)" 'the outcome is an unverified replace, not a plain failure'
assert_eq true "$(field "$REC" rollback_attempted)" 'a rollback was attempted'
assert_eq true "$(field "$REC" rollback_ok)" 'the rollback succeeded'
assert_eq false "$(field "$REC" changed)" 'the transaction ends with the previous config in place'
assert_eq 0 "$(field "$REC" reloads_called)" 'the unverified config was never reloaded'
assert_eq false "$(field "$REC" reload)" 'reload_performed stays false'
assert_eq 'check,backup,replace,rollback' "$(field "$REC" journal)" 'the journal records the rollback'

# --------------------------- C: died after the rename and could not restore --
printf '\n== the rename happened and the restore died too: manual intervention ==\n'
REC="$(run_interrupt kill-after-rename-stuck ok)"
assert_eq 1 "$(field "$REC" rc)" 'the commit failed'
assert_eq candidate "$(field "$REC" live)" 'the unverified config is still live (nothing was invented)'
assert_eq rollback_manual "$(field "$REC" phase)" 'the phase says a human is needed'
assert_eq true "$(field "$REC" changed)" 'the transaction reports that the live file changed'
assert_eq false "$(field "$REC" rollback_ok)" 'the rollback is not reported as successful'
assert_eq 0 "$(field "$REC" reloads_called)" 'the unverified config was never reloaded'

# ---------------------------------- D: the live path holds foreign bytes --
printf '\n== the live path holds bytes this transaction never produced ==\n'
REC="$(run_interrupt foreign-live ok)"
assert_eq 1 "$(field "$REC" rc)" 'the commit failed'
assert_eq other "$(field "$REC" live)" 'the live file is neither the old nor the new config'
assert_eq rollback_manual "$(field "$REC" phase)" 'an undecidable outcome is manual intervention'
assert_eq true "$(field "$REC" changed)" 'the transaction does not claim the config is unchanged'
assert_eq 0 "$(field "$REC" reloads_called)" 'an undecidable config was never reloaded'

# ----------------------------------------------- E: the lock is not leaked --
printf '\n== a failed transaction leaves the lock and the paths usable ==\n'
if ! command -v flock >/dev/null 2>&1; then
    printf '  SKIP flock(1) is unavailable on %s; the serialization proof needs it\n' "$(uname -s)"
else
    SB_UM_CONFIG_TXN="$ENGINE"
    printf '%s\n' "$LIVE_CONFIG" > "$SB_SERVER_CONFIG"
    SYSTEMCTL_MODE=stopped
    RELOAD_COUNT=0
    : > "$JOURNAL"
    cand="$(new_candidate_path)"
    printf '%s\n' "$CANDIDATE_CONFIG" > "$cand"
    if with_client_lock commit_server_config "$cand" 'after-interrupt' >/dev/null 2>&1; then
        pass 'a normal commit succeeds after the interrupted ones'
    else
        fail 'a normal commit could not run after the interrupted ones'
    fi
    assert_eq "$CANDIDATE_SHA" "$(sha_of "$SB_SERVER_CONFIG")" 'the recovered commit committed the candidate'
    assert_eq 'check,backup,replace' "$(paste -sd, "$JOURNAL")" 'the journal is clean again'
fi

printf '\nPASS=%d FAIL=%d\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ] || exit 1
printf 'CONFIG_ENGINE_INTERRUPT=PASS\n'
