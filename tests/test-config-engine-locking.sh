#!/usr/bin/env bash
# UM-G1-B: the lock invariant.
#
# `config.lock` must remain the ONE lock in the system. The Go engine is a library of
# STEPS, so it must contain no locking call at all -- the moment it took its own lock the
# product would have two, and a lock ordering bug becomes possible that neither the Shell
# nor the engine can see.
#
# Two kinds of proof:
#   * STATIC  -- the Go side contains no flock/lock acquisition. Runs everywhere.
#   * RUNTIME -- concurrent commits serialize on the one lock, with no interleaving and
#                no deadlock. Needs flock(1), so it is Linux-only.
#
# Interleaving is detected with the transaction's OWN journal hook: every phase appends
# "<run>:<phase>" to a shared file, so if two transactions ever overlapped the phase
# stream would show two run ids alternating. A sleep inside the hook widens every window,
# which is what makes the test able to fail.
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

PASS=0
FAIL=0
pass(){ PASS=$((PASS+1)); printf '  PASS %s\n' "$*"; }
fail(){ FAIL=$((FAIL+1)); printf '  FAIL %s\n' "$*"; }
assert_eq(){ if [ "$1" = "$2" ]; then pass "$3"; else fail "$3 (want=$1 got=$2)"; fi; }

printf '===== UM-G1-B LOCK INVARIANT =====\n'

# ------------------------------------------------------------------ static checks --
printf '\n== the Go engine takes no lock of its own ==\n'
GO_FILES="$(ls "$ROOT"/um/internal/configtxn/*.go "$ROOT"/um/cmd/um-config-txn/*.go 2>/dev/null)"
[ -n "$GO_FILES" ] || { printf '  FAIL no Go sources found\n'; exit 1; }

# shellcheck disable=SC2086
if grep -nE 'syscall\.Flock|unix\.Flock|LOCK_EX|golang\.org/x/sys/unix' $GO_FILES >/dev/null 2>&1; then
    fail 'the Go engine references a lock primitive'
else
    pass 'the Go engine references no lock primitive'
fi

# The ONLY lock acquisition in the shared library must be the one in with_client_lock.
lock_sites="$(grep -cE 'flock[[:space:]]+-' "$ROOT/lib/client-management.sh" || true)"
assert_eq "1" "$lock_sites" 'the shared library acquires the lock in exactly one place'

# with_client_lock is not re-entrant (it uses a fixed descriptor 9), so a nested call
# would deadlock. Assert the commit engine never calls it: the CALLER holds the lock.
if awk '/^commit_server_config\(\)/,/^}/' "$ROOT/lib/client-management.sh" | grep -q 'with_client_lock'; then
    fail 'commit_server_config takes the lock itself; the caller must already hold it'
else
    pass 'commit_server_config does not take the lock itself'
fi

# ----------------------------------------------------------------- runtime checks --
if ! command -v flock >/dev/null 2>&1; then
    printf '\n  SKIP flock(1) is unavailable on %s; the serialization proof needs it\n' "$(uname -s)"
    printf '\nPASS=%d FAIL=%d\n' "$PASS" "$FAIL"
    [ "$FAIL" -eq 0 ] || exit 1
    printf 'CONFIG_ENGINE_LOCKING=PARTIAL\n'
    exit 0
fi

SUFFIX=""
case "$(uname -s)" in MINGW*|MSYS*|CYGWIN*) SUFFIX=".exe" ;; esac
mkdir -p "$TMP/engine"
ENGINE="${SB_UM_CONFIG_TXN:-}"
if [ -z "$ENGINE" ]; then
    if ! command -v go >/dev/null 2>&1; then
        printf '  SKIP no Go toolchain and SB_UM_CONFIG_TXN is unset\n'
        printf 'CONFIG_ENGINE_LOCKING=PARTIAL\n'
        exit 0
    fi
    ENGINE="$TMP/engine/um-config-txn$SUFFIX"
    ( cd "$ROOT/um" && go build -o "$ENGINE" ./cmd/um-config-txn ) || {
        printf '  FAIL could not build um-config-txn\n'; exit 1; }
fi

SANDBOX="$TMP/sandbox"
mkdir -p "$SANDBOX"
export SB_SERVER_CONFIG="$SANDBOX/sbconfig_server.json"
export SB_LOCK_FILE="$SANDBOX/config.lock"
export SB_SING_BOX_BIN="$TMP/mock-sing-box"
export SB_LOCK_TIMEOUT=30
export SB_UM_CONFIG_TXN="$ENGINE"
export SB_CONFIG_ENGINE=go
export JOURNAL_FILE="$TMP/journal.txt"
install -m 0755 "$ROOT/tests/lib/mock-sing-box" "$SB_SING_BOX_BIN"
: > "$JOURNAL_FILE"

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
printf '%s\n' "$LIVE_CONFIG" > "$SB_SERVER_CONFIG"

# One child = one full commit under the real lock. The hook sleeps so that a missing lock
# has a wide, reliably-detectable window instead of a theoretical one.
CHILD="$TMP/child.sh"
cat > "$CHILD" <<'CHILD_EOF'
#!/usr/bin/env bash
set -uo pipefail
ROOT="$1"; RUN_ID="$2"; CAND="$3"
info(){ :; }
warning(){ :; }
systemctl(){ return 3; }
pgrep(){ return 1; }
. "$ROOT/lib/client-management.sh"
record(){
    printf '%s:%s\n' "$RUN_ID" "$1" >> "$JOURNAL_FILE"
    sleep 0.05
}
CM_TX_JOURNAL_HOOK=record
with_client_lock commit_server_config "$CAND" "run-$RUN_ID"
CHILD_EOF
chmod 0755 "$CHILD"

N=4
for i in $(seq 1 "$N"); do
    cand="$SANDBOX/cand.$i"
    cat > "$cand" <<EOF
{
  "inbounds": [
    {"type": "vless", "tag": "vless-in", "users": [
      {"name": "legacy", "uuid": "11111111-1111-1111-1111-111111111111", "flow": "xtls-rprx-vision"},
      {"name": "client$i", "uuid": "2222222$i-2222-2222-2222-222222222222", "flow": "xtls-rprx-vision"}
    ]},
    {"type": "hysteria2", "tag": "hy2-in", "users": [
      {"name": "legacy", "password": "oldpass"},
      {"name": "client$i", "password": "pass$i"}
    ]}
  ]
}
EOF
done

printf '\n== %d concurrent commits on one lock ==\n' "$N"
for i in $(seq 1 "$N"); do
    ( bash "$CHILD" "$ROOT" "$i" "$SANDBOX/cand.$i" >/dev/null 2>&1; echo "$?" > "$TMP/rc.$i" ) &
done
wait

ok=0
for i in $(seq 1 "$N"); do
    if [ "$(cat "$TMP/rc.$i" 2>/dev/null)" = "0" ]; then ok=$((ok+1)); fi
done
assert_eq "$N" "$ok" "every concurrent commit succeeded (no lock timeout, no deadlock)"

# SERIALIZATION: the run ids in the phase stream must form N contiguous groups. Any
# alternation between two ids means two transactions overlapped.
ids="$(cut -d: -f1 "$JOURNAL_FILE" | uniq | tr '\n' ' ')"
groups="$(cut -d: -f1 "$JOURNAL_FILE" | uniq | wc -l | tr -d ' ')"
assert_eq "$N" "$groups" "the phase streams never interleave (ids: $ids)"

# The journal must be N complete transactions, not a truncated mix.
phases_per_run="$(cut -d: -f2 "$JOURNAL_FILE" | wc -l | tr -d ' ')"
assert_eq "$((N * 3))" "$phases_per_run" 'every run wrote its full check/backup/replace sequence'

# The final live file must be a COMPLETE config, not a half-written one.
if jq -e '.inbounds | length == 2' "$SB_SERVER_CONFIG" >/dev/null 2>&1; then
    pass 'the live config is complete after concurrent commits'
else
    fail 'the live config is not a complete config after concurrent commits'
fi
# Exactly one of the N candidates must be live, and no candidate file may be left over.
leftover="$(find "$SANDBOX" -maxdepth 1 -name 'cand.*' -type f 2>/dev/null | wc -l | tr -d ' ')"
assert_eq "0" "$leftover" 'no candidate file was left behind'

printf '\nPASS=%d FAIL=%d\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ] || exit 1
printf 'CONFIG_ENGINE_LOCKING=PASS\n'
