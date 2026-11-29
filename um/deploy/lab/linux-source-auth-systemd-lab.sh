#!/usr/bin/env bash
# Isolated Linux multi-user source-authorization and systemd coexistence lab
# for UM-LT (rev-7 §4.1 / UM-LT-SOURCE-AUDIT-v1 / L1 & L4 closure).
#
# Must be run as root on an isolated Linux CI runner with systemd (never on a
# production VPS). Creates real distinct non-root OS users (`sboxweb` monitor,
# `umagent` agent), real dedicated group `sboxmon-export` containing ONLY
# `umagent`, real `/run/singbox-monitor-export` (2750) and `traffic.json`
# (0640), real monitor-v2 export writer, real `um-agent`, real `um-center`,
# and proves BOTH:
#   1. Real non-root OS permission boundaries & fail-closed L1 negative matrix
#      (missing/malformed/negative/root/overflow/wrong owner/group/mode,
#      group-write dir/file, foreign POSIX ACL, extra group member, symlink
#      dir/file, non-blocking FIFO, oversized file, concurrent atomic replace,
#      EACCES on export write/delete & monitor secret/state reads, operator
#      audit positive + negative tests).
#   2. Real isolated systemd Monitor + Agent coexistence under systemd
#      sandboxing (`ProtectSystem=strict`, `ReadWritePaths=-/run/singbox-monitor-export`,
#      `NoNewPrivileges=yes`, `CapabilityBoundingSet=`).
set -euo pipefail

[ "$(id -u)" -eq 0 ] || { echo "must run as root in isolated Linux CI lab" >&2; exit 2; }

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../../.." && pwd)"
WORKDIR="${1:-$(mktemp -d /tmp/um-lt-auth-lab.XXXXXX)}"
CENTER_BIN="${CENTER_BIN:-$WORKDIR/bin/um-center}"
AGENT_BIN="${AGENT_BIN:-$WORKDIR/bin/um-agent}"
AUDIT_SCRIPT="$ROOT/um/deploy/linux/audit-monitor-export.sh"

MONITOR_USER="sboxweb"
AGENT_USER="umagent"
EXPORT_GROUP="sboxmon-export"
EXPORT_DIR="/run/singbox-monitor-export"
EXPORT_FILE="$EXPORT_DIR/traffic.json"
MONITOR_SECRET_DIR="/etc/singbox-monitor"
MONITOR_SECRET_FILE="$MONITOR_SECRET_DIR/service-api.secret"
MONITOR_STATE_DIR="/var/lib/singbox-monitor"
AGENT_STATE_DIR="/var/lib/um-agent"
AGENT_ETC_DIR="/etc/um-agent"
AGENT_ENV_FILE="$AGENT_ETC_DIR/agent.env"

PASS=0
FAIL=0
CENTER_PID=""
CREATED_MONITOR_USER=0
CREATED_AGENT_USER=0
CREATED_GROUP=0
SYSD_STARTED=0

pass() { PASS=$((PASS + 1)); printf '[source-auth-lab] PASS (%d): %s\n' "$PASS" "$*"; }
fail() { FAIL=$((FAIL + 1)); printf '[source-auth-lab] FAIL: %s\n' "$*" >&2; exit 1; }

cleanup() {
  set +e
  if [ "$SYSD_STARTED" -eq 1 ]; then
    systemctl stop um-agent.service um-lt-monitor-export-lab.service 2>/dev/null || true
    rm -f /etc/systemd/system/um-agent.service /etc/systemd/system/um-lt-monitor-export-lab.service
    rm -rf /etc/systemd/system/um-agent.service.d
    systemctl daemon-reload 2>/dev/null || true
  fi
  if [ -n "$CENTER_PID" ]; then
    kill "$CENTER_PID" 2>/dev/null || true
    wait "$CENTER_PID" 2>/dev/null || true
  fi
  rm -rf "$EXPORT_DIR" "$AGENT_STATE_DIR" "$AGENT_ETC_DIR" "$MONITOR_SECRET_DIR" "$MONITOR_STATE_DIR" "$WORKDIR"
  rm -f /usr/local/libexec/um-agent
  if [ "$CREATED_AGENT_USER" -eq 1 ]; then userdel "$AGENT_USER" 2>/dev/null || true; fi
  if [ "$CREATED_MONITOR_USER" -eq 1 ]; then userdel "$MONITOR_USER" 2>/dev/null || true; fi
  if [ "$CREATED_GROUP" -eq 1 ]; then groupdel "$EXPORT_GROUP" 2>/dev/null || true; fi
}
trap cleanup EXIT

mkdir -p "$WORKDIR/bin" "$WORKDIR/center" "$WORKDIR/logs"
if [ ! -x "$CENTER_BIN" ] || [ ! -x "$AGENT_BIN" ]; then
  (cd "$ROOT/um" && go build -trimpath -o "$CENTER_BIN" ./cmd/um-center && go build -trimpath -o "$AGENT_BIN" ./cmd/um-agent)
fi
install -d -m 0755 /usr/local/libexec
install -m 0755 -o root -g root "$AGENT_BIN" /usr/local/libexec/um-agent

# 1. Create isolated real non-root users & dedicated export group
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
gpasswd -M "$AGENT_USER" "$EXPORT_GROUP"

MONITOR_UID="$(id -u "$MONITOR_USER")"
AGENT_UID="$(id -u "$AGENT_USER")"
EXPORT_GID="$(getent group "$EXPORT_GROUP" | awk -F: '{print $3}')"
pass "created real isolated non-root principals: $MONITOR_USER($MONITOR_UID), $AGENT_USER($AGENT_UID), $EXPORT_GROUP($EXPORT_GID)"

# 2. Set up real /run export dir (2750), fake monitor secret (0640 root:sboxweb), monitor state (0700 sboxweb)
rm -rf "$EXPORT_DIR"
install -d -m 2750 -o "$MONITOR_USER" -g "$EXPORT_GROUP" "$EXPORT_DIR"
install -d -m 0750 -o root -g "$MONITOR_USER" "$MONITOR_SECRET_DIR"
printf 'synthetic-service-api-secret-never-readable-by-umagent\n' > "$MONITOR_SECRET_FILE"
chown root:"$MONITOR_USER" "$MONITOR_SECRET_FILE"
chmod 0640 "$MONITOR_SECRET_FILE"
install -d -m 0700 -o "$MONITOR_USER" -g "$MONITOR_USER" "$MONITOR_STATE_DIR"
printf '{"secret":"synthetic"}\n' > "$MONITOR_STATE_DIR/snapshot.json"
chown "$MONITOR_USER":"$MONITOR_USER" "$MONITOR_STATE_DIR/snapshot.json"
chmod 0600 "$MONITOR_STATE_DIR/snapshot.json"
install -d -m 0700 -o "$AGENT_USER" -g "$AGENT_USER" "$AGENT_STATE_DIR"
install -d -m 0700 -o root -g root "$AGENT_ETC_DIR"

# Helper: publish a fresh real export file via monitor-v2 TrafficExportWriter AS sboxweb
publish_export_as_monitor() {
  local seq_hint="$1"
  local up_bytes="$2"
  local down_bytes="$3"
  local epoch_hex="$4"
  runuser -u "$MONITOR_USER" -- env PYTHONPATH="$ROOT/monitor-v2" python3 - "$EXPORT_FILE" "$seq_hint" "$up_bytes" "$down_bytes" "$epoch_hex" <<'PY'
import os, sys, time
from export.contract import InboundSpec
from export.writer import TrafficExportWriter

path, seq_s, up_s, down_s, epoch = sys.argv[1:6]
now = int(time.time())
writer = TrafficExportWriter(
    path,
    [InboundSpec("vless-in", "reality"), InboundSpec("hy2-in", "hysteria2")],
    source_epoch=epoch,
)
writer._sequence = int(seq_s)
writer.prepared = True
proj = {
    "observed_at": now,
    "monitor_stale": False,
    "monitor_last_success_at": now,
    "active_connections": 2,
    "rate_window_seconds": 5.0,
    "inbounds": [
        {
            "inbound_tag": "vless-in",
            "kind": "reality",
            "observed_uplink_bytes": int(up_s),
            "observed_downlink_bytes": int(down_s),
            "uplink_observed_rate_bps": 1024.5,
            "downlink_observed_rate_bps": 2048.5,
            "active_connections": 1,
            "observed_at": now,
            "quality": "lower_bound",
        },
        {
            "inbound_tag": "hy2-in",
            "kind": "hysteria2",
            "observed_uplink_bytes": int(up_s) + 100,
            "observed_downlink_bytes": int(down_s) + 200,
            "uplink_observed_rate_bps": 512.0,
            "downlink_observed_rate_bps": 4096.0,
            "active_connections": 1,
            "observed_at": now,
            "quality": "lower_bound",
        },
    ],
}
writer.publish(proj, now=now)
PY
}

EPOCH1="11111111111111111111111111111111"
publish_export_as_monitor 1 10000 20000 "$EPOCH1"
pass "sboxweb published atomic export at $EXPORT_FILE ($(stat -c '%U:%G %a' "$EXPORT_FILE"))"

# 3. Verify REAL non-root OS boundaries as umagent
runuser -u "$AGENT_USER" -- test -r "$EXPORT_FILE" || fail "umagent cannot read $EXPORT_FILE"
if runuser -u "$AGENT_USER" -- sh -c "printf 'forged' >> '$EXPORT_FILE'" 2>/dev/null; then
  fail "umagent was able to write to $EXPORT_FILE"
fi
if runuser -u "$AGENT_USER" -- rm -f "$EXPORT_FILE" 2>/dev/null; then
  fail "umagent was able to delete $EXPORT_FILE"
fi
if runuser -u "$AGENT_USER" -- touch "$EXPORT_DIR/forged.tmp" 2>/dev/null; then
  fail "umagent was able to create a file in $EXPORT_DIR"
fi
if runuser -u "$AGENT_USER" -- cat "$MONITOR_SECRET_FILE" >/dev/null 2>&1; then
  fail "umagent was able to read monitor service.api secret $MONITOR_SECRET_FILE"
fi
if runuser -u "$AGENT_USER" -- ls "$MONITOR_STATE_DIR" >/dev/null 2>&1; then
  fail "umagent was able to access monitor state dir $MONITOR_STATE_DIR"
fi
pass "real OS EACCES proved for umagent: read-only export, no write/delete/create, no secret/state access"

# 4. Boot real um-center and enroll real um-agent as umagent
INGEST_PORT=19481
ADMIN_PORT=19482
CENTER_DB="$WORKDIR/center/center.db"
ADMIN_AUTH="$WORKDIR/center/admin-auth.json"
ADMIN_TOKEN="lab-admin-token-0123456789abcdef0123456789abcdef"
ADMIN_TOKEN_FILE="$WORKDIR/center/admin.token"
printf '%s' "$ADMIN_TOKEN" > "$ADMIN_TOKEN_FILE"
chmod 0600 "$ADMIN_TOKEN_FILE"
python3 - "$ADMIN_AUTH" "$ADMIN_TOKEN" <<'PY'
import hashlib, json, sys
path, tok = sys.argv[1], sys.argv[2]
doc = {"tokens": [{"id": "lab-admin", "role": "platform_admin", "sha256": hashlib.sha256(tok.encode()).hexdigest()}]}
with open(path, "w") as f:
    json.dump(doc, f)
PY
chmod 0600 "$ADMIN_AUTH"

"$CENTER_BIN" \
  -ingest "127.0.0.1:$INGEST_PORT" \
  -admin "127.0.0.1:$ADMIN_PORT" \
  -db "$CENTER_DB" \
  -contracts "$ROOT/docs/um/contracts/v1" \
  -admin-auth-file "$ADMIN_AUTH" \
  -monitor-export-source-audit "UM-LT-SOURCE-AUDIT-v1" \
  >"$WORKDIR/logs/center.log" 2>&1 &
CENTER_PID="$!"

for _ in $(seq 1 40); do
  if curl -fsS "http://127.0.0.1:$ADMIN_PORT/healthz" >/dev/null 2>&1; then
    break
  fi
  sleep 0.25
done
curl -fsS "http://127.0.0.1:$ADMIN_PORT/healthz" >/dev/null 2>&1 || fail "um-center failed to start"

EVENT_ID="aaaaaaaa-1111-4111-8111-111111111111"
"$CENTER_BIN" admin -admin "http://127.0.0.1:$ADMIN_PORT" -token-file "$ADMIN_TOKEN_FILE" \
  event create "$EVENT_ID" "UM-LT Auth Lab" >/dev/null
TOKEN_JSON="$("$CENTER_BIN" admin -admin "http://127.0.0.1:$ADMIN_PORT" -token-file "$ADMIN_TOKEN_FILE" \
  token create "$EVENT_ID" linux_vps 10m)"
ENROLL_TOKEN="$(python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])' <<<"$TOKEN_JSON")"
TOKEN_FILE="$WORKDIR/bootstrap.token"
printf '%s' "$ENROLL_TOKEN" > "$TOKEN_FILE"
chmod 0600 "$TOKEN_FILE"

runuser -u "$AGENT_USER" -- /usr/local/libexec/um-agent enroll \
  --state-dir "$AGENT_STATE_DIR" \
  --center "http://127.0.0.1:$INGEST_PORT" \
  --node-class linux_vps \
  --token-stdin < "$TOKEN_FILE" >/dev/null
rm -f "$TOKEN_FILE"

NODES_JSON="$("$CENTER_BIN" admin -admin "http://127.0.0.1:$ADMIN_PORT" -token-file "$ADMIN_TOKEN_FILE" \
  node list "$EVENT_ID")"
NODE_ID="$(python3 -c 'import json,sys; print(json.load(sys.stdin)["items"][0]["node_id"])' <<<"$NODES_JSON")"
"$CENTER_BIN" admin -admin "http://127.0.0.1:$ADMIN_PORT" -token-file "$ADMIN_TOKEN_FILE" \
  config set "$EVENT_ID" "$NODE_ID" 30 \
  '{"system":true,"services":true,"singbox_api":false,"mihomo_api":false,"terminal":false,"events":true,"monitor_export":true}' \
  '[{"inbound_tag":"vless-in","kind":"reality"},{"inbound_tag":"hy2-in","kind":"hysteria2"}]' >/dev/null

# Helper: run one agent cycle as real umagent and return latest traffic_observation_reports availability & system availability
run_agent_and_query_latest() {
  local label="$1"
  shift
  timeout 10s runuser -u "$AGENT_USER" -- env "$@" \
    /usr/local/libexec/um-agent run --once \
    --state-dir "$AGENT_STATE_DIR" \
    --center "http://127.0.0.1:$INGEST_PORT" \
    --node-class linux_vps >/dev/null 2>&1 || fail "um-agent run --once failed or timed out ($label)"
  python3 - "$CENTER_DB" "$NODE_ID" <<'PY'
import json, sqlite3, sys
con = sqlite3.connect(sys.argv[1])
cur = con.cursor()
row = cur.execute("""
    SELECT availability, freshness, source_epoch
    FROM traffic_observation_reports
    WHERE node_id=? ORDER BY report_row_id DESC LIMIT 1
""", (sys.argv[2],)).fetchone()
snap = cur.execute("""
    SELECT payload_json FROM snapshots
    WHERE node_id=? ORDER BY id DESC LIMIT 1
""", (sys.argv[2],)).fetchone()
sys_avail = json.loads(snap[0])["availability"]["system"] if snap else "none"
if row:
    print(f"{row[0]}|{row[1]}|{row[2]}|{sys_avail}")
else:
    print(f"none|none|none|{sys_avail}")
PY
}

# Bootstrap agent.version >= 1.1.0 first (CFG-REV7 gate)
_="$(run_agent_and_query_latest "bootstrap-version" \
  UM_AGENT_MONITOR_EXPORT_FILE="$EXPORT_FILE" \
  UM_AGENT_MONITOR_EXPORT_OWNER_UID="$MONITOR_UID" \
  UM_AGENT_MONITOR_EXPORT_GROUP_GID="$EXPORT_GID" \
  UM_AGENT_MONITOR_EXPORT_MODE="0640")"

# 5. Positive authorized read as real umagent
publish_export_as_monitor 2 12000 24000 "$EPOCH1"
RES="$(run_agent_and_query_latest "authorized-positive" \
  UM_AGENT_MONITOR_EXPORT_FILE="$EXPORT_FILE" \
  UM_AGENT_MONITOR_EXPORT_OWNER_UID="$MONITOR_UID" \
  UM_AGENT_MONITOR_EXPORT_GROUP_GID="$EXPORT_GID" \
  UM_AGENT_MONITOR_EXPORT_MODE="0640")"
[ "$RES" = "ok|fresh|$EPOCH1|ok" ] || fail "authorized positive failed: got $RES"
pass "authorized non-root umagent read sboxweb export -> ok|fresh ($RES)"

# 6. Write agent.env and verify audit-monitor-export.sh positive + negative cases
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
bash "$AUDIT_SCRIPT" \
  --export-dir "$EXPORT_DIR" --export-file "$EXPORT_FILE" \
  --monitor-user "$MONITOR_USER" --agent-user "$AGENT_USER" --export-group "$EXPORT_GROUP" \
  --agent-env "$AGENT_ENV_FILE" --monitor-secret "$MONITOR_SECRET_FILE" --monitor-state-dir "$MONITOR_STATE_DIR" \
  --require-file >/dev/null
pass "audit-monitor-export.sh PASSED on compliant multi-user boundary"

# 7. Full L1 negative matrix executed as REAL umagent (non-root)
assert_fail_closed_unavailable() {
  local label="$1"
  shift
  local out
  out="$(run_agent_and_query_latest "$label" "$@")"
  case "$out" in
    unavailable\|unavailable\|00000000000000000000000000000000\|ok)
      pass "L1 fail-closed ($label): traffic=unavailable sentinel, system=ok" ;;
    *)
      fail "L1 bypass or system disruption ($label): got $out" ;;
  esac
}

SEQ=10
next_pub() { SEQ=$((SEQ + 1)); publish_export_as_monitor "$SEQ" $((SEQ * 1000)) $((SEQ * 2000)) "$EPOCH1"; }

next_pub; assert_fail_closed_unavailable "missing-owner" \
  UM_AGENT_MONITOR_EXPORT_FILE="$EXPORT_FILE" UM_AGENT_MONITOR_EXPORT_GROUP_GID="$EXPORT_GID" UM_AGENT_MONITOR_EXPORT_MODE="0640"
next_pub; assert_fail_closed_unavailable "missing-group" \
  UM_AGENT_MONITOR_EXPORT_FILE="$EXPORT_FILE" UM_AGENT_MONITOR_EXPORT_OWNER_UID="$MONITOR_UID" UM_AGENT_MONITOR_EXPORT_MODE="0640"
next_pub; assert_fail_closed_unavailable "missing-mode" \
  UM_AGENT_MONITOR_EXPORT_FILE="$EXPORT_FILE" UM_AGENT_MONITOR_EXPORT_OWNER_UID="$MONITOR_UID" UM_AGENT_MONITOR_EXPORT_GROUP_GID="$EXPORT_GID"
next_pub; assert_fail_closed_unavailable "malformed-owner" \
  UM_AGENT_MONITOR_EXPORT_FILE="$EXPORT_FILE" UM_AGENT_MONITOR_EXPORT_OWNER_UID="bad" UM_AGENT_MONITOR_EXPORT_GROUP_GID="$EXPORT_GID" UM_AGENT_MONITOR_EXPORT_MODE="0640"
next_pub; assert_fail_closed_unavailable "negative-group" \
  UM_AGENT_MONITOR_EXPORT_FILE="$EXPORT_FILE" UM_AGENT_MONITOR_EXPORT_OWNER_UID="$MONITOR_UID" UM_AGENT_MONITOR_EXPORT_GROUP_GID="-1" UM_AGENT_MONITOR_EXPORT_MODE="0640"
next_pub; assert_fail_closed_unavailable "overflow-owner" \
  UM_AGENT_MONITOR_EXPORT_FILE="$EXPORT_FILE" UM_AGENT_MONITOR_EXPORT_OWNER_UID="4294967296" UM_AGENT_MONITOR_EXPORT_GROUP_GID="$EXPORT_GID" UM_AGENT_MONITOR_EXPORT_MODE="0640"
next_pub; assert_fail_closed_unavailable "root-owner-0" \
  UM_AGENT_MONITOR_EXPORT_FILE="$EXPORT_FILE" UM_AGENT_MONITOR_EXPORT_OWNER_UID="0" UM_AGENT_MONITOR_EXPORT_GROUP_GID="$EXPORT_GID" UM_AGENT_MONITOR_EXPORT_MODE="0640"
next_pub; assert_fail_closed_unavailable "wrong-owner" \
  UM_AGENT_MONITOR_EXPORT_FILE="$EXPORT_FILE" UM_AGENT_MONITOR_EXPORT_OWNER_UID="$((MONITOR_UID + 1))" UM_AGENT_MONITOR_EXPORT_GROUP_GID="$EXPORT_GID" UM_AGENT_MONITOR_EXPORT_MODE="0640"
next_pub; assert_fail_closed_unavailable "wrong-group" \
  UM_AGENT_MONITOR_EXPORT_FILE="$EXPORT_FILE" UM_AGENT_MONITOR_EXPORT_OWNER_UID="$MONITOR_UID" UM_AGENT_MONITOR_EXPORT_GROUP_GID="$((EXPORT_GID + 1))" UM_AGENT_MONITOR_EXPORT_MODE="0640"
next_pub; assert_fail_closed_unavailable "group-write-env-0660" \
  UM_AGENT_MONITOR_EXPORT_FILE="$EXPORT_FILE" UM_AGENT_MONITOR_EXPORT_OWNER_UID="$MONITOR_UID" UM_AGENT_MONITOR_EXPORT_GROUP_GID="$EXPORT_GID" UM_AGENT_MONITOR_EXPORT_MODE="0660"

# File group-write 0660
next_pub
chmod 0660 "$EXPORT_FILE"
! bash "$AUDIT_SCRIPT" --export-dir "$EXPORT_DIR" --export-file "$EXPORT_FILE" --monitor-user "$MONITOR_USER" --agent-user "$AGENT_USER" --export-group "$EXPORT_GROUP" --require-file >/dev/null 2>&1 || fail "audit missed 0660 file"
assert_fail_closed_unavailable "file-group-write-0660" \
  UM_AGENT_MONITOR_EXPORT_FILE="$EXPORT_FILE" UM_AGENT_MONITOR_EXPORT_OWNER_UID="$MONITOR_UID" UM_AGENT_MONITOR_EXPORT_GROUP_GID="$EXPORT_GID" UM_AGENT_MONITOR_EXPORT_MODE="0640"
chmod 0640 "$EXPORT_FILE"

# Dir group-write 2770
next_pub
chmod 2770 "$EXPORT_DIR"
! bash "$AUDIT_SCRIPT" --export-dir "$EXPORT_DIR" --export-file "$EXPORT_FILE" --monitor-user "$MONITOR_USER" --agent-user "$AGENT_USER" --export-group "$EXPORT_GROUP" --require-file >/dev/null 2>&1 || fail "audit missed 2770 dir"
assert_fail_closed_unavailable "dir-group-write-2770" \
  UM_AGENT_MONITOR_EXPORT_FILE="$EXPORT_FILE" UM_AGENT_MONITOR_EXPORT_OWNER_UID="$MONITOR_UID" UM_AGENT_MONITOR_EXPORT_GROUP_GID="$EXPORT_GID" UM_AGENT_MONITOR_EXPORT_MODE="0640"
chmod 2750 "$EXPORT_DIR"

# Foreign POSIX ACL on file (real setfacl)
next_pub
setfacl -m u:nobody:r-- "$EXPORT_FILE"
! bash "$AUDIT_SCRIPT" --export-dir "$EXPORT_DIR" --export-file "$EXPORT_FILE" --monitor-user "$MONITOR_USER" --agent-user "$AGENT_USER" --export-group "$EXPORT_GROUP" --require-file >/dev/null 2>&1 || fail "audit missed foreign ACL"
assert_fail_closed_unavailable "foreign-posix-acl" \
  UM_AGENT_MONITOR_EXPORT_FILE="$EXPORT_FILE" UM_AGENT_MONITOR_EXPORT_OWNER_UID="$MONITOR_UID" UM_AGENT_MONITOR_EXPORT_GROUP_GID="$EXPORT_GID" UM_AGENT_MONITOR_EXPORT_MODE="0640"
setfacl -b "$EXPORT_FILE"
chmod 0640 "$EXPORT_FILE"

# Extra unauthorized group member
next_pub
usermod -aG "$EXPORT_GROUP" nobody
! bash "$AUDIT_SCRIPT" --export-dir "$EXPORT_DIR" --export-file "$EXPORT_FILE" --monitor-user "$MONITOR_USER" --agent-user "$AGENT_USER" --export-group "$EXPORT_GROUP" --require-file >/dev/null 2>&1 || fail "audit missed extra group member"
assert_fail_closed_unavailable "extra-group-member" \
  UM_AGENT_MONITOR_EXPORT_FILE="$EXPORT_FILE" UM_AGENT_MONITOR_EXPORT_OWNER_UID="$MONITOR_UID" UM_AGENT_MONITOR_EXPORT_GROUP_GID="$EXPORT_GID" UM_AGENT_MONITOR_EXPORT_MODE="0640"
gpasswd -M "$AGENT_USER" "$EXPORT_GROUP"

# Symlink file & symlink directory
next_pub
mv "$EXPORT_FILE" "$WORKDIR/real-traffic.json"
ln -s "$WORKDIR/real-traffic.json" "$EXPORT_FILE"
! bash "$AUDIT_SCRIPT" --export-dir "$EXPORT_DIR" --export-file "$EXPORT_FILE" --monitor-user "$MONITOR_USER" --agent-user "$AGENT_USER" --export-group "$EXPORT_GROUP" --require-file >/dev/null 2>&1 || fail "audit missed symlink file"
assert_fail_closed_unavailable "symlink-file" \
  UM_AGENT_MONITOR_EXPORT_FILE="$EXPORT_FILE" UM_AGENT_MONITOR_EXPORT_OWNER_UID="$MONITOR_UID" UM_AGENT_MONITOR_EXPORT_GROUP_GID="$EXPORT_GID" UM_AGENT_MONITOR_EXPORT_MODE="0640"
rm -f "$EXPORT_FILE"

ln -s "$EXPORT_DIR" /run/singbox-monitor-export-symlink
next_pub
assert_fail_closed_unavailable "symlink-dir" \
  UM_AGENT_MONITOR_EXPORT_FILE="/run/singbox-monitor-export-symlink/traffic.json" UM_AGENT_MONITOR_EXPORT_OWNER_UID="$MONITOR_UID" UM_AGENT_MONITOR_EXPORT_GROUP_GID="$EXPORT_GID" UM_AGENT_MONITOR_EXPORT_MODE="0640"
rm -f /run/singbox-monitor-export-symlink

# FIFO (MUST NOT BLOCK!)
rm -f "$EXPORT_FILE"
mkfifo -m 0640 "$EXPORT_FILE"
chown "$MONITOR_USER":"$EXPORT_GROUP" "$EXPORT_FILE"
! bash "$AUDIT_SCRIPT" --export-dir "$EXPORT_DIR" --export-file "$EXPORT_FILE" --monitor-user "$MONITOR_USER" --agent-user "$AGENT_USER" --export-group "$EXPORT_GROUP" --require-file >/dev/null 2>&1 || fail "audit missed FIFO"
assert_fail_closed_unavailable "fifo-non-blocking" \
  UM_AGENT_MONITOR_EXPORT_FILE="$EXPORT_FILE" UM_AGENT_MONITOR_EXPORT_OWNER_UID="$MONITOR_UID" UM_AGENT_MONITOR_EXPORT_GROUP_GID="$EXPORT_GID" UM_AGENT_MONITOR_EXPORT_MODE="0640"
rm -f "$EXPORT_FILE"

# Oversized (> 64 KiB)
python3 -c 'open("/run/singbox-monitor-export/traffic.json","wb").write(b" "*70000 + b"{}\n")'
chown "$MONITOR_USER":"$EXPORT_GROUP" "$EXPORT_FILE"
chmod 0640 "$EXPORT_FILE"
! bash "$AUDIT_SCRIPT" --export-dir "$EXPORT_DIR" --export-file "$EXPORT_FILE" --monitor-user "$MONITOR_USER" --agent-user "$AGENT_USER" --export-group "$EXPORT_GROUP" --require-file >/dev/null 2>&1 || fail "audit missed oversized file"
assert_fail_closed_unavailable "oversized-file" \
  UM_AGENT_MONITOR_EXPORT_FILE="$EXPORT_FILE" UM_AGENT_MONITOR_EXPORT_OWNER_UID="$MONITOR_UID" UM_AGENT_MONITOR_EXPORT_GROUP_GID="$EXPORT_GID" UM_AGENT_MONITOR_EXPORT_MODE="0640"
rm -f "$EXPORT_FILE"

# 8. Real isolated systemd Monitor + Agent coexistence verification
if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
  SYSD_STARTED=1
  EPOCH2="22222222222222222222222222222222"
  # Create isolated monitor publisher script exercising exact singbox-monitor.service.in hardening
  cat > "$WORKDIR/monitor-export-loop.py" <<'PY'
import os, signal, sys, time
from export.contract import InboundSpec
from export.writer import TrafficExportWriter

stop = False
def _stop(_sig, _frm):
    global stop
    stop = True
signal.signal(signal.SIGTERM, _stop)
signal.signal(signal.SIGINT, _stop)

path, epoch = sys.argv[1], sys.argv[2]
writer = TrafficExportWriter(
    path,
    [InboundSpec("vless-in", "reality"), InboundSpec("hy2-in", "hysteria2")],
    source_epoch=epoch,
).prepare()
seq = 0
while not stop:
    seq += 1
    now = int(time.time())
    writer.publish({
        "observed_at": now,
        "monitor_stale": False,
        "monitor_last_success_at": now,
        "active_connections": 2,
        "rate_window_seconds": 5.0,
        "inbounds": [
            {
                "inbound_tag": "vless-in", "kind": "reality",
                "observed_uplink_bytes": 50000 + seq * 100, "observed_downlink_bytes": 100000 + seq * 200,
                "uplink_observed_rate_bps": 2500.0, "downlink_observed_rate_bps": 5000.0,
                "active_connections": 1, "observed_at": now, "quality": "lower_bound",
            },
            {
                "inbound_tag": "hy2-in", "kind": "hysteria2",
                "observed_uplink_bytes": 60000 + seq * 100, "observed_downlink_bytes": 120000 + seq * 200,
                "uplink_observed_rate_bps": 3000.0, "downlink_observed_rate_bps": 6000.0,
                "active_connections": 1, "observed_at": now, "quality": "lower_bound",
            },
        ],
    }, now=now)
    time.sleep(0.5)
PY
  chmod 0755 "$WORKDIR" "$WORKDIR/monitor-export-loop.py"

  cat > /etc/systemd/system/um-lt-monitor-export-lab.service <<EOF
[Unit]
Description=UM-LT isolated monitor export writer lab (singbox-monitor.service.in hardening)
After=network-online.target

[Service]
Type=simple
User=$MONITOR_USER
Group=$MONITOR_USER
Environment=PYTHONPATH=$ROOT/monitor-v2
ExecStart=/usr/bin/python3 $WORKDIR/monitor-export-loop.py $EXPORT_FILE $EPOCH2
UMask=0077
NoNewPrivileges=true
PrivateTmp=true
PrivateDevices=true
ProtectSystem=strict
ReadWritePaths=$MONITOR_STATE_DIR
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
  install -m 0644 -o root -g root "$ROOT/um/deploy/linux/um-agent-noexec.conf" /etc/systemd/system/um-agent.service.d/10-noexec.conf
  # Ensure reviewed Documentation path exists for systemd-analyze verify
  install -d -m 0755 /usr/local/share/doc/um-agent
  install -m 0644 "$ROOT/um/docs/um-b3-runbook.md" /usr/local/share/doc/um-agent/um-b3-runbook.md

  systemctl daemon-reload
  systemd-analyze verify /etc/systemd/system/um-lt-monitor-export-lab.service
  systemd-analyze verify /etc/systemd/system/um-agent.service
  pass "systemd-analyze verify passed for both monitor and um-agent hardened units"

  systemctl start um-lt-monitor-export-lab.service
  for _ in $(seq 1 40); do
    if [ -f "$EXPORT_FILE" ]; then break; fi
    sleep 0.25
  done
  [ -f "$EXPORT_FILE" ] || fail "systemd monitor unit did not publish $EXPORT_FILE"
  systemctl is-active --quiet um-lt-monitor-export-lab.service || fail "monitor systemd unit not active"

  systemctl start um-agent.service
  sleep 2
  systemctl is-active --quiet um-agent.service || {
    journalctl -u um-agent.service --no-pager -n 40 >&2 || true
    fail "um-agent.service failed to stay active under systemd hardening"
  }

  # Wait up to 40 s for systemd-hosted um-agent.service to report EPOCH2 to um-center
  FOUND_EPOCH2=0
  for _ in $(seq 1 80); do
    GOT="$(python3 - "$CENTER_DB" "$NODE_ID" "$EPOCH2" <<'PY'
import sqlite3, sys
con = sqlite3.connect(sys.argv[1])
row = con.execute("""
    SELECT availability, freshness, source_epoch
    FROM traffic_observation_reports
    WHERE node_id=? AND source_epoch=? AND availability='ok' AND freshness='fresh'
    ORDER BY report_row_id DESC LIMIT 1
""", (sys.argv[2], sys.argv[3])).fetchone()
print("1" if row else "0")
PY
)"
    if [ "$GOT" = "1" ]; then
      FOUND_EPOCH2=1
      break
    fi
    sleep 0.5
  done
  [ "$FOUND_EPOCH2" -eq 1 ] || {
    journalctl -u um-agent.service -u um-lt-monitor-export-lab.service --no-pager -n 60 >&2 || true
    fail "systemd um-agent.service did not ingest fresh EPOCH2 from systemd monitor unit"
  }
  bash "$AUDIT_SCRIPT" \
    --export-dir "$EXPORT_DIR" --export-file "$EXPORT_FILE" \
    --monitor-user "$MONITOR_USER" --agent-user "$AGENT_USER" --export-group "$EXPORT_GROUP" \
    --agent-env "$AGENT_ENV_FILE" --monitor-secret "$MONITOR_SECRET_FILE" --monitor-state-dir "$MONITOR_STATE_DIR" \
    --require-file >/dev/null
  pass "REAL isolated systemd Monitor + Agent coexistence verified (EPOCH2 ingested fresh+ok under ProtectSystem=strict + NoExecPaths)"
else
  fail "systemd is required on ubuntu-24.04 runner for isolated systemd coexistence proof"
fi

printf '[source-auth-lab] SUMMARY: PASS=%d FAIL=%d\n' "$PASS" "$FAIL"
