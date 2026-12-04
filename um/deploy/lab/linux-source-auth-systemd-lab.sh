#!/usr/bin/env bash
# Isolated Linux multi-user source-authorization & systemd coexistence lab for
# UM-LT rev-7 §4.1 / UM-LT-SOURCE-AUDIT-v1 (L1 + L4 closure).
#
# MUST run as root on an isolated Linux CI runner with systemd. Never run on a
# production VPS. It creates REAL distinct non-root OS users (`sboxweb` monitor,
# `umagent` agent), a REAL dedicated `sboxmon-export` group containing ONLY
# `umagent`, the real `/run/singbox-monitor-export` (2750) + `traffic.json`
# (0640), the real monitor-v2 export writer (publishing as `sboxweb`), and the
# real `um-agent` binary.
#
# It proves, with real OS users/permissions:
#   A. positive authorized non-root read via `um-agent diagnose-export` -> ok;
#   B. the full fail-closed L1 negative matrix (missing/root/negative/overflow/
#      malformed auth, wrong owner/group/mode, group-write, foreign ACL, extra
#      group member, symlink dir/file, non-blocking FIFO, oversized) with closed
#      diagnosis codes;
#   C. real EACCES boundaries: umagent cannot write/delete the export, create in
#      the export dir, or read the monitor service.api secret / monitor state;
#   D. the operator audit script positive and negative cases;
#   E. a REAL end-to-end non-root path: monitor (sboxweb) publishes -> real
#      `um-agent run --once` as umagent -> real `um-center` SQLite shows fresh/ok;
#   F. REAL isolated systemd coexistence: hardened monitor exporter unit
#      (sboxweb) + the REAL `um-agent.service` unit (sandbox
#      ProtectSystem=strict, NoNewPrivileges, CapabilityBoundingSet=,
#      NoExecPaths drop-in) reading the export as umagent.
set -euo pipefail

[ "$(id -u)" -eq 0 ] || { echo "must run as root in the isolated Linux CI lab" >&2; exit 2; }
[ -d /run/systemd/system ] || { echo "systemd is required for the coexistence proof" >&2; exit 2; }

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd -- "$SCRIPT_DIR/../../.." && pwd)"
WORKDIR="${1:-$(mktemp -d /tmp/um-lt-auth-lab.XXXXXX)}"
CENTER_BIN="${CENTER_BIN:-$WORKDIR/bin/um-center}"
AGENT_BIN="${AGENT_BIN:-$WORKDIR/bin/um-agent}"
AUDIT_SCRIPT="$ROOT/um/deploy/linux/audit-monitor-export.sh"
AGENT_BIN_INSTALLED="/usr/local/libexec/um-agent"

MONITOR_USER="sboxweb"
AGENT_USER="umagent"
EXPORT_GROUP="sboxmon-export"
EXPORT_DIR="/run/singbox-monitor-export"
EXPORT_FILE="$EXPORT_DIR/traffic.json"
MONITOR_RUNTIME_DIR="/opt/um-lt-lab/monitor-v2"
MONITOR_LOOP="$MONITOR_RUNTIME_DIR/monitor-export-loop.py"
MONITOR_META_DIR="/var/lib/singbox-monitor"
MONITOR_SECRET_DIR="/etc/singbox-monitor"
MONITOR_SECRET_FILE="$MONITOR_SECRET_DIR/service-api.secret"
AGENT_STATE_DIR="/var/lib/um-agent"
AGENT_ETC_DIR="/etc/um-agent"
AGENT_ENV_FILE="$AGENT_ETC_DIR/agent.env"
INGEST_PORT="${UM_LT_LAB_INGEST_PORT:-19481}"
ADMIN_PORT="${UM_LT_LAB_ADMIN_PORT:-19482}"
EVENT_ID="aaaaaaaa-1111-4111-8111-111111111111"

PASS=0
FAIL=0
CENTER_PID=""
CREATED_MONITOR_USER=0
CREATED_AGENT_USER=0
CREATED_GROUP=0
INSTALLED_UNITS=()

pass() { PASS=$((PASS + 1)); printf '[source-auth-lab] PASS (%d): %s\n' "$PASS" "$*"; }
fail() { FAIL=$((FAIL + 1)); printf '[source-auth-lab] FAIL: %s\n' "$*" >&2; exit 1; }
section() { printf '\n[source-auth-lab] == %s ==\n' "$*"; }

cleanup() {
  set +e
  for unit in "${INSTALLED_UNITS[@]:-}"; do
    [ -n "$unit" ] || continue
    systemctl stop "$unit" 2>/dev/null
    rm -f "/etc/systemd/system/$unit"
  done
  rm -rf /etc/systemd/system/um-agent.service.d
  systemctl daemon-reload 2>/dev/null
  if [ -n "$CENTER_PID" ]; then
    kill "$CENTER_PID" 2>/dev/null
    wait "$CENTER_PID" 2>/dev/null
  fi
  rm -rf "$EXPORT_DIR" "$AGENT_STATE_DIR" "$AGENT_ETC_DIR" "$MONITOR_SECRET_DIR" \
         "$MONITOR_META_DIR" /opt/um-lt-lab "$WORKDIR"
  rm -f "$AGENT_BIN_INSTALLED"
  if [ "$CREATED_AGENT_USER" -eq 1 ]; then userdel "$AGENT_USER" 2>/dev/null; fi
  if [ "$CREATED_MONITOR_USER" -eq 1 ]; then userdel "$MONITOR_USER" 2>/dev/null; fi
  if [ "$CREATED_GROUP" -eq 1 ]; then groupdel "$EXPORT_GROUP" 2>/dev/null; fi
}
trap cleanup EXIT

section "principals, groups and runtime files"
mkdir -p "$WORKDIR/bin" "$WORKDIR/logs"
install -d -m 0700 "$WORKDIR/center"
chmod 0755 "$WORKDIR"
if [ ! -x "$CENTER_BIN" ] || [ ! -x "$AGENT_BIN" ]; then
  ( cd "$ROOT/um" && go build -trimpath -o "$CENTER_BIN" ./cmd/um-center && \
    go build -trimpath -o "$AGENT_BIN" ./cmd/um-agent )
fi
install -d -m 0755 /usr/local/libexec
install -m 0755 -o root -g root "$AGENT_BIN" "$AGENT_BIN_INSTALLED"

if ! id "$MONITOR_USER" >/dev/null 2>&1; then
  useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin --user-group "$MONITOR_USER"
  CREATED_MONITOR_USER=1
fi
if ! id "$AGENT_USER" >/dev/null 2>&1; then
  useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin --user-group "$AGENT_USER"
  CREATED_AGENT_USER=1
fi
if ! getent group "$EXPORT_GROUP" >/dev/null 2>&1; then
  groupadd --system "$EXPORT_GROUP"
  CREATED_GROUP=1
fi
gpasswd -M "$AGENT_USER" "$EXPORT_GROUP" >/dev/null

MONITOR_UID="$(id -u "$MONITOR_USER")"
AGENT_UID="$(id -u "$AGENT_USER")"
EXPORT_GID="$(getent group "$EXPORT_GROUP" | awk -F: '{print $3}')"
[ "$MONITOR_UID" -gt 0 ] || fail "monitor user must be non-root"
[ "$AGENT_UID" -gt 0 ] || fail "agent user must be non-root"
[ "$MONITOR_UID" -ne "$AGENT_UID" ] || fail "monitor and agent users must be distinct"
pass "real non-root principals: $MONITOR_USER($MONITOR_UID) $AGENT_USER($AGENT_UID) $EXPORT_GROUP($EXPORT_GID)"

# Real monitor-v2 export package readable by the monitor service user.
install -d -m 0755 /opt/um-lt-lab
install -d -m 0755 "$MONITOR_RUNTIME_DIR"
cp -a "$ROOT/monitor-v2/export" "$MONITOR_RUNTIME_DIR/export"
find /opt/um-lt-lab -type d -exec chmod 0755 {} +
find /opt/um-lt-lab -type f -exec chmod 0644 {} +

cat > "$MONITOR_LOOP" <<'PY'
"""Lab-only looping monitor-v2 export publisher (runs as the monitor user)."""
import signal
import sys
import time

from export.contract import InboundSpec
from export.writer import TrafficExportWriter

_stop = False


def _handle(_sig, _frame):
    global _stop
    _stop = True


signal.signal(signal.SIGTERM, _handle)
signal.signal(signal.SIGINT, _handle)

path, epoch = sys.argv[1], sys.argv[2]
writer = TrafficExportWriter(
    path,
    [InboundSpec("vless-in", "reality"), InboundSpec("hy2-in", "hysteria2")],
    source_epoch=epoch,
).prepare()
sequence = 0
while not _stop:
    sequence += 1
    now = int(time.time())
    writer.publish({
        "observed_at": now,
        "monitor_stale": False,
        "monitor_last_success_at": now,
        "active_connections": 2,
        "rate_window_seconds": 5.0,
        "inbounds": [
            {"inbound_tag": "vless-in", "kind": "reality",
             "observed_uplink_bytes": 50000 + sequence * 100,
             "observed_downlink_bytes": 100000 + sequence * 200,
             "uplink_observed_rate_bps": 2500.0,
             "downlink_observed_rate_bps": 5000.0,
             "active_connections": 1, "observed_at": now,
             "quality": "lower_bound"},
            {"inbound_tag": "hy2-in", "kind": "hysteria2",
             "observed_uplink_bytes": 60000 + sequence * 100,
             "observed_downlink_bytes": 120000 + sequence * 200,
             "uplink_observed_rate_bps": 3000.0,
             "downlink_observed_rate_bps": 6000.0,
             "active_connections": 1, "observed_at": now,
             "quality": "lower_bound"},
        ],
    }, now=now)
    time.sleep(0.5)
PY
chmod 0755 "$MONITOR_LOOP"

rm -rf "$EXPORT_DIR"
install -d -m 2750 -o "$MONITOR_USER" -g "$EXPORT_GROUP" "$EXPORT_DIR"
install -d -m 0750 -o root -g "$MONITOR_USER" "$MONITOR_SECRET_DIR"
printf 'synthetic-service-api-secret-never-readable-by-umagent\n' > "$MONITOR_SECRET_FILE"
chown root:"$MONITOR_USER" "$MONITOR_SECRET_FILE"; chmod 0640 "$MONITOR_SECRET_FILE"
install -d -m 0700 -o "$MONITOR_USER" -g "$MONITOR_USER" "$MONITOR_META_DIR"
printf '{"synthetic":true}\n' > "$MONITOR_META_DIR/snapshot.json"
chown "$MONITOR_USER":"$MONITOR_USER" "$MONITOR_META_DIR/snapshot.json"
chmod 0600 "$MONITOR_META_DIR/snapshot.json"
install -d -m 0700 -o "$AGENT_USER" -g "$AGENT_USER" "$AGENT_STATE_DIR"
install -d -m 0700 -o root -g root "$AGENT_ETC_DIR"
pass "export dir 2750 $MONITOR_USER:$EXPORT_GROUP; monitor secret root:$MONITOR_USER 0640; monitor state 0700 $MONITOR_USER"

EXP_EPOCH="11111111111111111111111111111111"

publish_export() {
  # publish_export <sequence> <uplink> <downlink> <source_epoch>
  runuser -u "$MONITOR_USER" -- env PYTHONPATH="$MONITOR_RUNTIME_DIR" \
    /usr/bin/python3 - "$EXPORT_FILE" "$1" "$2" "$3" "$4" <<'PY'
import sys
import time

from export.contract import InboundSpec
from export.writer import TrafficExportWriter

path, sequence, uplink, downlink, epoch = sys.argv[1:6]
writer = TrafficExportWriter(
    path,
    [InboundSpec("vless-in", "reality"), InboundSpec("hy2-in", "hysteria2")],
    source_epoch=epoch,
)
writer._sequence = int(sequence)
writer.prepared = True
now = int(time.time())
writer.publish({
    "observed_at": now,
    "monitor_stale": False,
    "monitor_last_success_at": now,
    "active_connections": 2,
    "rate_window_seconds": 5.0,
    "inbounds": [
        {"inbound_tag": "vless-in", "kind": "reality",
         "observed_uplink_bytes": int(uplink), "observed_downlink_bytes": int(downlink),
         "uplink_observed_rate_bps": 1024.5, "downlink_observed_rate_bps": 2048.5,
         "active_connections": 1, "observed_at": now, "quality": "lower_bound"},
        {"inbound_tag": "hy2-in", "kind": "hysteria2",
         "observed_uplink_bytes": int(uplink) + 100, "observed_downlink_bytes": int(downlink) + 200,
         "uplink_observed_rate_bps": 512.0, "downlink_observed_rate_bps": 4096.0,
         "active_connections": 1, "observed_at": now, "quality": "lower_bound"},
    ],
}, now=now)
PY
}

diagnose_code() {
  # Uses EXP_* env (path/owner/group/mode) and returns only the closed code.
  local out
  out="$(runuser -u "$AGENT_USER" -- env \
      UM_AGENT_MONITOR_EXPORT_FILE="$EXP_PATH" \
      UM_AGENT_MONITOR_EXPORT_OWNER_UID="$EXP_OWNER" \
      UM_AGENT_MONITOR_EXPORT_GROUP_GID="$EXP_GROUP_GID" \
      UM_AGENT_MONITOR_EXPORT_MODE="$EXP_MODE" \
      "$AGENT_BIN_INSTALLED" diagnose-export 2>/dev/null || true)"
  printf '%s' "$out" | /usr/bin/python3 -c '
import json
import sys
try:
    doc = json.load(sys.stdin)
except Exception:
    print("invalid_output")
else:
    print(doc.get("code", "missing_code"))
'
}

chmod_assert() {
  # chmod_assert <path> <mode> <expected-stat-%a> -- verify the change took effect
  chmod "$2" "$1"
  local actual
  actual="$(stat -c '%a' "$1")"
  [ "$actual" = "$3" ] || fail "chmod $2 on $1 produced mode $actual (expected $3)"
}

probe_alt_dir() {
  # probe_alt_dir <dir-mode> <label> -- prove a wrong directory mode is rejected.
  # A dedicated directory is created with install(1) so the setgid outcome is
  # explicit rather than relying on chmod semantics for a directory the caller
  # does not own.
  local dir_mode="$1" label="$2"
  local alt="/run/um-lt-lab-alt-export"
  rm -rf "$alt"
  install -d -m "$dir_mode" -o "$MONITOR_USER" -g "$EXPORT_GROUP" "$alt"
  install -m 0640 -o "$MONITOR_USER" -g "$EXPORT_GROUP" "$EXPORT_FILE" "$alt/traffic.json"
  set_expected "$alt/traffic.json"
  expect_code dir_invalid "$label"
  set_expected
  rm -rf "$alt"
}

set_expected() {
  # Use `-` (not `:-`) so an explicitly empty path can be expressed for the
  # "export disabled" case; missing arguments still fall back to the defaults.
  EXP_PATH="${1-$EXPORT_FILE}"
  EXP_OWNER="${2-$MONITOR_UID}"
  EXP_GROUP_GID="${3-$EXPORT_GID}"
  EXP_MODE="${4-0640}"
}

expect_code() {
  # expect_code <expected> <label>
  local expected="$1" label="$2" code
  code="$(diagnose_code)"
  if [ "$code" = "$expected" ]; then
    pass "$label -> $code"
  else
    printf '[source-auth-lab]   diagnosis output for %s: %s\n' "$label" "$(diagnose_code)" >&2
    fail "$label -> got $code, want $expected"
  fi
}

section "A. positive authorized non-root read as $AGENT_USER"
publish_export 1 10000 20000 "$EXP_EPOCH"
set_expected
[ -f "$EXPORT_FILE" ] || fail "monitor user did not publish $EXPORT_FILE"
expect_code ok "authorized sboxweb export read by umagent"

section "B. fail-closed L1 negative matrix (as real non-root $AGENT_USER)"
set_expected "" ; expect_code disabled "no export file configured"
set_expected "relative/traffic.json"; expect_code path_invalid "relative path"
set_expected "$EXPORT_FILE" 0 "$EXPORT_GID" 0640; expect_code auth_config_invalid "owner unset (no no-check bypass)"
set_expected "$EXPORT_FILE" "$MONITOR_UID" 0 0640; expect_code auth_config_invalid "group unset (no no-check bypass)"
set_expected "$EXPORT_FILE" "$MONITOR_UID" "$EXPORT_GID" ""; expect_code auth_config_invalid "mode unset (no no-check bypass)"
set_expected "$EXPORT_FILE" -1 "$EXPORT_GID" 0640; expect_code auth_config_invalid "negative owner"
set_expected "$EXPORT_FILE" "$MONITOR_UID" -1 0640; expect_code auth_config_invalid "negative group"
set_expected "$EXPORT_FILE" "999999999999" "$EXPORT_GID" 0640; expect_code auth_config_invalid "overflow owner"
set_expected "$EXPORT_FILE" "$MONITOR_UID" "$EXPORT_GID" 0660; expect_code auth_config_invalid "group-write mode 0660"
set_expected "$EXPORT_FILE" "$MONITOR_UID" "$EXPORT_GID" 0644; expect_code auth_config_invalid "world-read mode 0644"

set_expected "$EXPORT_FILE" "$((MONITOR_UID + 1))" "$EXPORT_GID" 0640
expect_code dir_invalid "wrong owner uid"
set_expected "$EXPORT_FILE" "$MONITOR_UID" "$((EXPORT_GID + 1))" 0640
expect_code dir_invalid "wrong group gid"

publish_export 2 11000 22000 "$EXP_EPOCH"
chmod_assert "$EXPORT_FILE" 0660 660; set_expected; expect_code not_regular "file group-write 0660"
chmod_assert "$EXPORT_FILE" 0644 644; expect_code not_regular "file world-read 0644"
chmod_assert "$EXPORT_FILE" 0640 640

chmod_assert "$EXPORT_DIR" 2770 2770; expect_code dir_invalid "directory group-write 2770"
probe_alt_dir 0750 "directory missing setgid 0750"
chmod_assert "$EXPORT_DIR" 2755 2755; expect_code dir_invalid "directory world-readable 2755"
chmod_assert "$EXPORT_DIR" 2750 2750

setfacl -m u:nobody:r-- "$EXPORT_FILE"
expect_code acl_present "foreign POSIX ACL on file"
setfacl -b "$EXPORT_FILE"; chmod_assert "$EXPORT_FILE" 0640 640

usermod -aG "$EXPORT_GROUP" nobody
expect_code group_invalid "extra unauthorized export-group member"
gpasswd -M "$AGENT_USER" "$EXPORT_GROUP" >/dev/null

preserved="$WORKDIR/preserved-export.json"
mv "$EXPORT_FILE" "$preserved"
ln -s "$preserved" "$EXPORT_FILE"
set_expected; expect_code open_rejected "symlink final export file"
rm -f "$EXPORT_FILE"; mv "$preserved" "$EXPORT_FILE"; chmod_assert "$EXPORT_FILE" 0640 640

export_epoch_symlink="$WORKDIR/export-symlink"
ln -sfn "$EXPORT_DIR" "$export_epoch_symlink"
set_expected "$export_epoch_symlink/traffic.json"; expect_code open_rejected "symlink export directory"
rm -f "$export_epoch_symlink"

rm -f "$EXPORT_FILE"
mkfifo -m 0640 "$EXPORT_FILE"
chown "$MONITOR_USER":"$EXPORT_GROUP" "$EXPORT_FILE"
set_expected
start_ts="$(date +%s)"
expect_code not_regular "FIFO rejected (did not block)"
elapsed="$(( $(date +%s) - start_ts ))"
[ "$elapsed" -le 5 ] || fail "FIFO diagnosis blocked for ${elapsed}s"
rm -f "$EXPORT_FILE"

/usr/bin/python3 -c 'open("/run/singbox-monitor-export/traffic.json","wb").write(b" " * 70000 + b"{}\n")'
chown "$MONITOR_USER":"$EXPORT_GROUP" "$EXPORT_FILE"; chmod 0640 "$EXPORT_FILE"
set_expected; expect_code too_large "oversized file > 64 KiB"
rm -f "$EXPORT_FILE"

publish_export 3 12000 24000 "$EXP_EPOCH"

section "C. real OS access boundaries (as $AGENT_USER)"
runuser -u "$AGENT_USER" -- test -r "$EXPORT_FILE" || fail "umagent cannot read $EXPORT_FILE"
if runuser -u "$AGENT_USER" -- sh -c "printf forged >> '$EXPORT_FILE'" 2>/dev/null; then
  fail "umagent was able to write the export file"
fi
if runuser -u "$AGENT_USER" -- rm -f "$EXPORT_FILE" 2>/dev/null; then
  fail "umagent was able to delete the export file"
fi
if runuser -u "$AGENT_USER" -- touch "$EXPORT_DIR/forged.tmp" 2>/dev/null; then
  fail "umagent was able to create a file in the export directory"
fi
if runuser -u "$AGENT_USER" -- cat "$MONITOR_SECRET_FILE" >/dev/null 2>&1; then
  fail "umagent was able to read the monitor service.api secret"
fi
if runuser -u "$AGENT_USER" -- ls "$MONITOR_META_DIR" >/dev/null 2>&1; then
  fail "umagent was able to list the monitor state directory"
fi
publish_export 4 13000 26000 "$EXP_EPOCH"
pass "real EACCES: read-only export, no write/delete/create, no monitor secret/state access"

section "D. operator audit script"
cat > "$AGENT_ENV_FILE" <<EOF
UM_AGENT_STATE_DIR=$AGENT_STATE_DIR
UM_AGENT_NODE_CLASS=linux_vps
UM_AGENT_CENTER_URL=http://127.0.0.1:$INGEST_PORT
UM_AGENT_MONITOR_EXPORT_FILE=$EXPORT_FILE
UM_AGENT_MONITOR_EXPORT_OWNER_UID=$MONITOR_UID
UM_AGENT_MONITOR_EXPORT_GROUP_GID=$EXPORT_GID
UM_AGENT_MONITOR_EXPORT_MODE=0640
EOF
chmod 0640 "$AGENT_ENV_FILE"
bash "$AUDIT_SCRIPT" --export-dir "$EXPORT_DIR" --export-file "$EXPORT_FILE" \
  --monitor-user "$MONITOR_USER" --agent-user "$AGENT_USER" --export-group "$EXPORT_GROUP" \
  --agent-env "$AGENT_ENV_FILE" --monitor-secret "$MONITOR_SECRET_FILE" \
  --monitor-state-dir "$MONITOR_META_DIR" --require-file >/dev/null
pass "audit-monitor-export.sh PASSED on the compliant multi-user boundary"

chmod 0660 "$EXPORT_FILE"
if bash "$AUDIT_SCRIPT" --export-dir "$EXPORT_DIR" --export-file "$EXPORT_FILE" \
     --monitor-user "$MONITOR_USER" --agent-user "$AGENT_USER" --export-group "$EXPORT_GROUP" \
     --require-file >/dev/null 2>&1; then
  fail "audit script missed a 0660 export file"
fi
chmod 0640 "$EXPORT_FILE"
pass "audit-monitor-export.sh correctly REJECTED a group-writable export file"

section "E. real end-to-end non-root path: monitor -> agent -> center SQLite"
CENTER_DB="$WORKDIR/center/center.db"
ADMIN_AUTH="$WORKDIR/center/admin-auth.json"
ADMIN_TOKEN_FILE="$WORKDIR/center/admin.token"
ADMIN_TOKEN="um-lt-lab-admin-token-0123456789abcdef0123456789"
printf '%s' "$ADMIN_TOKEN" > "$ADMIN_TOKEN_FILE"
chmod 0600 "$ADMIN_TOKEN_FILE"
/usr/bin/python3 - "$ADMIN_AUTH" "$ADMIN_TOKEN" <<'PY'
import hashlib
import json
import sys

path, token = sys.argv[1], sys.argv[2]
doc = {
    "principals": [{"id": "um-lt-lab-platform-admin", "role": "platform_admin", "event_ids": []}],
    "tokens": [{"sha256": hashlib.sha256(token.encode("utf-8")).hexdigest(),
                "principal_id": "um-lt-lab-platform-admin"}],
}
with open(path, "w", encoding="utf-8") as handle:
    json.dump(doc, handle)
PY
chmod 0600 "$ADMIN_AUTH"

# The production Center refuses a non-postgres DSN. This lab deliberately
# exercises the legacy SQLite compatibility runtime, so it opts in for its
# own child process only; nothing else in CI is affected.
export UM_CENTER_ALLOW_SQLITE_RUNTIME=1
# UM-E: the Center refuses to serve when disk pressure cannot be measured, so the
# lab declares the volume it protects. The database, the ledger and the work area
# all live under $WORKDIR, and the probe de-duplicates by volume.
export UM_CENTER_DISK_PATHS="$WORKDIR"
# UM-E: the independent security ledger is mandatory and lives outside the
# database, so the lab gets its own file next to the lab database.
LEDGER="$WORKDIR/center/security-ledger.jsonl"
"$CENTER_BIN" -ingest "127.0.0.1:$INGEST_PORT" -admin "127.0.0.1:$ADMIN_PORT" \
  -db "$CENTER_DB" -ledger "$LEDGER" -contracts "$ROOT/docs/um/contracts/v1" \
  -admin-auth-file "$ADMIN_AUTH" \
  -monitor-export-source-audit "UM-LT-SOURCE-AUDIT-v1" \
  >"$WORKDIR/logs/center.log" 2>&1 &
CENTER_PID="$!"
admin() { "$CENTER_BIN" admin --url "http://127.0.0.1:$ADMIN_PORT" --token-file "$ADMIN_TOKEN_FILE" --json "$@"; }
ready=0
for _ in $(seq 1 80); do
  if admin health >/dev/null 2>&1; then ready=1; break; fi
  sleep 0.25
done
[ "$ready" -eq 1 ] || { sed 's/^/[center] /' "$WORKDIR/logs/center.log" >&2; fail "um-center did not start"; }

admin event create --name "UM-LT auth lab" --event-id "$EVENT_ID" >/dev/null
TOKEN_JSON="$(admin token create "$EVENT_ID" --class linux_vps --ttl-seconds 600)"
ENROLL_TOKEN="$(printf '%s' "$TOKEN_JSON" | /usr/bin/python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')"
TOKEN_FILE="$WORKDIR/bootstrap.token"
printf '%s' "$ENROLL_TOKEN" > "$TOKEN_FILE"; chmod 0600 "$TOKEN_FILE"

runuser -u "$AGENT_USER" -- "$AGENT_BIN_INSTALLED" enroll \
  --state-dir "$AGENT_STATE_DIR" --center "http://127.0.0.1:$INGEST_PORT" \
  --node-class linux_vps --token-stdin < "$TOKEN_FILE" >/dev/null
rm -f "$TOKEN_FILE"
NODE_JSON="$(admin node list "$EVENT_ID" --class linux_vps)"
NODE_ID="$(printf '%s' "$NODE_JSON" | /usr/bin/python3 -c 'import json,sys; print(json.load(sys.stdin)["nodes"][0]["node_id"])')"
admin config update "$EVENT_ID" "$NODE_ID" --cadence 30 \
  --sources '{"system":true,"services":true,"singbox_api":false,"mihomo_api":false,"terminal":false,"events":true,"monitor_export":true}' \
  --tags '[{"inbound_tag":"vless-in","kind":"reality"},{"inbound_tag":"hy2-in","kind":"hysteria2"}]' >/dev/null
pass "real um-center up; real umagent enrolled and configured (node $NODE_ID)"

agent_run_once() {
  runuser -u "$AGENT_USER" -- env \
    UM_AGENT_MONITOR_EXPORT_FILE="$EXPORT_FILE" \
    UM_AGENT_MONITOR_EXPORT_OWNER_UID="$MONITOR_UID" \
    UM_AGENT_MONITOR_EXPORT_GROUP_GID="$EXPORT_GID" \
    UM_AGENT_MONITOR_EXPORT_MODE="0640" \
    "$AGENT_BIN_INSTALLED" run --once \
      --state-dir "$AGENT_STATE_DIR" --center "http://127.0.0.1:$INGEST_PORT" \
      --node-class linux_vps >/dev/null
}
# First run gets the frozen six-key config (agent version unknown to the center)
# and emits a rev-5 body; the second run receives monitor_export=true (CFG-REV7).
agent_run_once || fail "first umagent run --once (rev-5 bootstrap) failed"
export_epoch_live="$(/usr/bin/python3 -c '
import json, sys
doc = json.load(open("/run/singbox-monitor-export/traffic.json", encoding="utf-8"))
print(doc["source_epoch"])
')"
publish_export 5 14000 28000 "$export_epoch_live"
agent_run_once || fail "second umagent run --once (rev-7 observation) failed"

ingested=0
for _ in $(seq 1 60); do
  row="$(/usr/bin/python3 - "$CENTER_DB" "$NODE_ID" <<'PY'
import sqlite3
import sys

con = sqlite3.connect(sys.argv[1])
row = con.execute("""
    SELECT availability, freshness, source_epoch
    FROM traffic_observation_reports r
    WHERE r.node_id = ? AND r.availability = 'ok' AND r.freshness = 'fresh'
    ORDER BY r.report_row_id DESC LIMIT 1
""", (sys.argv[2],)).fetchone()
if row:
    inbounds = con.execute("""
        SELECT COUNT(*) FROM traffic_observations o
        JOIN traffic_observation_reports r ON r.report_row_id = o.report_row_id
        WHERE r.node_id = ?
    """, (sys.argv[2],)).fetchone()[0]
    print("%s|%s|%s|%d" % (row[0], row[1], row[2], inbounds))
else:
    print("none")
PY
)"
  if [ "${row%%|*}" = "ok" ]; then ingested=1; break; fi
  sleep 0.3
done
[ "$ingested" -eq 1 ] || fail "center did not ingest a fresh/ok rev-7 observation from the non-root agent"
pass "REAL non-root end-to-end: sboxweb export -> umagent -> um-center SQLite fresh/ok ($row)"

section "F. isolated systemd monitor + agent coexistence"
for unit in um-lt-monitor-export-lab.service um-agent.service; do
  INSTALLED_UNITS+=("$unit")
done

EPOCH_SYSTEMD="22222222222222222222222222222222"
cat > /etc/systemd/system/um-lt-monitor-export-lab.service <<EOF
[Unit]
Description=UM-LT isolated monitor export writer lab (mirrors singbox-monitor.service hardening)
After=network-online.target

[Service]
Type=simple
User=$MONITOR_USER
Group=$MONITOR_USER
Environment=PYTHONPATH=$MONITOR_RUNTIME_DIR
ExecStart=/usr/bin/python3 $MONITOR_LOOP $EXPORT_FILE $EPOCH_SYSTEMD
UMask=0077
NoNewPrivileges=true
PrivateTmp=true
PrivateDevices=true
ProtectSystem=strict
ReadWritePaths=$MONITOR_META_DIR
ReadWritePaths=-$EXPORT_DIR
ProtectHome=yes
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectKernelLogs=true
ProtectControlGroups=true
RestrictSUIDSGID=true
RestrictRealtime=true
LockPersonality=true
SystemCallArchitectures=native
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
CapabilityBoundingSet=
AmbientCapabilities=
EOF

install -m 0644 -o root -g root "$ROOT/um/deploy/linux/um-agent.service" /etc/systemd/system/um-agent.service
install -d -m 0755 /etc/systemd/system/um-agent.service.d
install -m 0644 -o root -g root "$ROOT/um/deploy/linux/um-agent-noexec.conf" \
  /etc/systemd/system/um-agent.service.d/10-noexec.conf
cat > /etc/systemd/system/um-agent.service.d/zz-lab-diagnose.conf <<'EOF'
# Lab-only override: run the real hardened um-agent.service unit's sandbox with
# the closed-code export diagnosis as the one-shot command. Everything else
# (User=umagent, ProtectSystem=strict, NoExecPaths=, CapabilityBoundingSet=, ...)
# stays exactly as shipped.
[Service]
ExecStart=
ExecStart=/usr/local/libexec/um-agent diagnose-export
EOF
chmod 0644 /etc/systemd/system/um-agent.service.d/zz-lab-diagnose.conf
install -d -m 0755 /usr/local/share/doc/um-agent
install -m 0644 "$ROOT/um/docs/um-b3-runbook.md" /usr/local/share/doc/um-agent/um-b3-runbook.md

systemctl daemon-reload
systemd-analyze verify /etc/systemd/system/um-lt-monitor-export-lab.service
systemd-analyze verify /etc/systemd/system/um-agent.service
pass "systemd-analyze verify passed for the hardened monitor and real um-agent units"

systemctl start um-lt-monitor-export-lab.service
published=0
for _ in $(seq 1 80); do
  if [ -f "$EXPORT_FILE" ] && grep -q "$EPOCH_SYSTEMD" "$EXPORT_FILE" 2>/dev/null; then published=1; break; fi
  sleep 0.25
done
[ "$published" -eq 1 ] || { journalctl -u um-lt-monitor-export-lab.service --no-pager -n 40 >&2; fail "systemd monitor unit did not publish the export"; }
systemctl is-active --quiet um-lt-monitor-export-lab.service || fail "systemd monitor unit is not active"
pass "systemd monitor exporter unit (sboxweb, ProtectSystem=strict) publishes $EXPORT_FILE"

systemctl start um-agent.service || { journalctl -u um-agent.service --no-pager -n 40 >&2; fail "real um-agent.service unit failed under its sandbox"; }
diagnosed=0
for _ in $(seq 1 40); do
  if journalctl -u um-agent.service --no-pager -n 200 2>/dev/null | grep -q '"code": "ok"'; then diagnosed=1; break; fi
  sleep 0.25
done
[ "$diagnosed" -eq 1 ] || { journalctl -u um-agent.service --no-pager -n 60 >&2; fail "real um-agent.service sandbox did not diagnose the export as ok"; }
hardening="$(systemctl show um-agent.service -p User -p ProtectSystem -p NoNewPrivileges -p PrivateTmp -p CapabilityBoundingSet -p ReadWritePaths -p NoExecPaths --no-pager)"
for expected in "User=$AGENT_USER" "ProtectSystem=strict" "NoNewPrivileges=yes" "PrivateTmp=yes" "CapabilityBoundingSet="; do
  printf '%s\n' "$hardening" | grep -q "^$expected" || fail "real agent unit lost hardening property: $expected"
done
printf '%s\n' "$hardening" | grep -q "NoExecPaths=.*/usr/bin" || fail "real agent unit NoExecPaths drop-in not active"
pass "REAL systemd coexistence: hardened um-agent.service (umagent, sandboxed) read the sboxweb export -> ok"

printf '\n[source-auth-lab] SUMMARY: PASS=%d FAIL=%d\n' "$PASS" "$FAIL"
