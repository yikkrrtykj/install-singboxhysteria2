#!/usr/bin/env bash
# UM-G2-B B3: REAL systemd lab for the Go Monitor service unit.
#
# Runs only on a disposable ubuntu-24.04 CI runner (root via sudo). It installs the
# unit and launcher at their canonical paths, creates the non-login `sboxweb` service
# user, writes auth.json/access.json with the REAL Python oracle classes, starts
# `singbox-monitor.service` through systemd, and drives the loopback HTTP surface.
#
# What this proves (all on the real unit, not a replica):
#   * systemd-analyze verify accepts the unit;
#   * the unit starts as User=sboxweb (never root); the real MainPID is the Go service;
#   * a DARK start works with no service.api secret and no probe target: session 200,
#     login with the oracle credential, authenticated snapshot document (not pyval),
#     timeline history enabled, SSE retry+snapshot frame, DARK ingest 404, P6 closed
#     E_P6_* refusal, static shell bytes identical to the release tree;
#   * the history database is the Python-compatible
#     <data-dir>/diagnostics/history.sqlite3 (integrity ok, schema 5, no second DB);
#   * the data root is owner-only 0700 sboxweb;
#   * systemctl stop exits 0 (ExecMainStatus=0), leaves no process, and a restart
#     comes back cleanly.
#   * explicit opt-in switch rehearsal on the SAME installed unit (lab only; no real host
#     is switched): placing the root-owned 0640 root:sboxweb
#     /etc/singbox-monitor/service-api.secret makes the launcher pass --secret-file by
#     file path only (the token value is never in argv or the process environment,
#     BOX_API_SECRET stays absent); the unit stays healthy/stale while no service.api is
#     reachable; removing the file drops --secret-file again. Placing the reviewed target
#     document {"v":1,"source":"production"} at
#     /etc/singbox-monitor/probe-targets.json arms the production probe scheduler
#     (enabled=true, target_source=production, >=1 completed cycle accepted by the history
#     store, runtime_failures=0, cycles_rejected=0), persists across a restart, and
#     removing the file returns it to DARK (target_file_absent, 0 cycles). This does NOT
#     exercise sing-box/sbox-cm/P6 authority/traffic export/journal, and is NOT the
#     owner-approved default switch.
#
# Env: MONITOR_LAB_WORK (scratch), MONITOR_LAB_ARTIFACTS (uploaded evidence).
set -euo pipefail

ROOT="${MONITOR_LAB_WORK:-${RUNNER_TEMP:-/tmp}/um-monitor-systemd-lab}"
ARTIFACTS="${MONITOR_LAB_ARTIFACTS:-${RUNNER_TEMP:-/tmp}/um-monitor-systemd-artifacts}"
REPO="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../../.." && pwd)"

DATA_DIR="/var/lib/singbox-monitor"
CONF_DIR="/etc/singbox-monitor"
STATIC_DIR="/usr/local/share/singbox-monitor/static"
BIN_DEST="/usr/local/libexec/um-monitor-service"
RUN_DEST="/usr/local/libexec/um-monitor-service-run"
UNIT_DEST="/etc/systemd/system/singbox-monitor.service"
UNIT_NAME="singbox-monitor.service"
PORT=9191
PASSWORD="g2b-b3-systemd-lab-2026"
EXPECTED_VERSION="$(cat "$REPO/monitor-v2/VERSION" 2>/dev/null || echo 0.10.0)"

PASS=0
FAIL=0
CHECK_RC=0
CREATED_USER=0
CREATED_GROUP=0

pass() { PASS=$((PASS + 1)); printf '  PASS %s\n' "$*"; }
fail() { FAIL=$((FAIL + 1)); printf '  FAIL %s\n' "$*"; }

report() {
    local rc=$?
    set +e
    cleanup
    # The runner's upload-artifact step runs as the unprivileged runner user, while this
    # lab runs under sudo and copies the sboxweb-owned 0600 history database. Make the
    # evidence tree world-readable (it contains no secrets) so the upload does not fail
    # on the copied DB file. Observed in run 51268365412: the lab passed and the zip
    # failed EACCES on db/history.sqlite3.
    chmod -R a+rX "$ARTIFACTS" 2>/dev/null || true
    mkdir -p "$ARTIFACTS" 2>/dev/null || true
    python3 - "$ARTIFACTS/monitor-systemd-report.json" "$PASS" "$FAIL" "$rc" <<'PY' || true
import json, sys, time
path, passed, failed, rc = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4])
with open(path, "w", encoding="utf-8") as handle:
    json.dump({"lane": "linux-monitor-systemd-lab", "generated_at": int(time.time()),
               "passed": passed, "failed": failed, "exit_code": rc,
               "verdict": "PASS" if failed == 0 and rc == 0 else "FAIL"}, handle, indent=2)
PY
    echo "monitor-systemd lab: PASS=$PASS FAIL=$FAIL exit=$rc" >&2
    [ "$FAIL" -eq 0 ] && [ "$rc" -eq 0 ] && exit 0
    exit 1
}

cleanup() {
    set +e
    systemctl disable --now "$UNIT_NAME" >/dev/null 2>&1
    rm -f -- "$UNIT_DEST"
    systemctl daemon-reload >/dev/null 2>&1
    rm -f -- "$BIN_DEST" "$RUN_DEST"
    rm -rf -- /usr/local/share/singbox-monitor
    rm -rf -- "$CONF_DIR" "$DATA_DIR"
    if [ "$CREATED_USER" = 1 ]; then userdel sboxweb >/dev/null 2>&1; fi
    if [ "$CREATED_GROUP" = 1 ]; then groupdel sboxweb >/dev/null 2>&1; fi
}
trap 'report' EXIT

die() { echo "LAB ABORT: $*" >&2; FAIL=$((FAIL + 1)); exit 2; }

mkdir -p "$ROOT" "$ARTIFACTS"

# ---------------------------------------------------------------- build -------
echo "== build um-monitor-service from the checkout =="
( cd "$REPO/um" && go build -trimpath -o "$ROOT/um-monitor-service" ./cmd/um-monitor-service ) \
    || die "go build failed"
"$ROOT/um-monitor-service" --version > "$ARTIFACTS/binary-version.json" 2>"$ARTIFACTS/binary-version.err" \
    || die "built binary --version failed"
python3 - "$ARTIFACTS/binary-version.json" <<'PY' || die "built binary --version is not the dev identity"
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
assert d.get("component") == "um-monitor-service", d
assert d.get("build_class") == "dev", d
assert d.get("goos") == "linux" and d.get("architecture") == "amd64", d
PY

# ---------------------------------------------------------------- install -----
echo "== install canonical paths =="
if ! getent group sboxweb >/dev/null; then
    groupadd --system sboxweb || die "groupadd sboxweb failed"
    CREATED_GROUP=1
fi
if ! id -u sboxweb >/dev/null 2>&1; then
    useradd --system --gid sboxweb --home-dir /nonexistent --shell /usr/sbin/nologin sboxweb \
        || die "useradd sboxweb failed"
    CREATED_USER=1
fi

install -d -m 0755 /usr/local/libexec
install -m 0755 "$ROOT/um-monitor-service" "$BIN_DEST" || die "install binary failed"
install -m 0755 "$REPO/um/deploy/linux/um-monitor-service-run" "$RUN_DEST" \
    || die "install launcher failed"
install -d -m 0755 /usr/local/share/singbox-monitor
install -d -m 0755 "$STATIC_DIR"
for name in index.html app.js style.css favicon.svg; do
    install -m 0644 "$REPO/monitor-v2/web/static/$name" "$STATIC_DIR/$name" \
        || die "install static $name failed"
done
install -d -m 0755 "$CONF_DIR"
install -m 0644 "$REPO/um/deploy/linux/singbox-monitor.service" "$UNIT_DEST" \
    || die "install unit failed"

# The data root is created owner-only here (the unit also declares StateDirectory= and
# the Go runtime narrows it at Start). Credentials come from the REAL Python oracle.
install -d -m 0700 -o sboxweb -g sboxweb "$DATA_DIR" || die "data dir failed"
python3 - "$REPO" "$DATA_DIR" "$PASSWORD" <<'PY' || die "python oracle credential write failed"
import os, sys
repo, data_dir, password = sys.argv[1:4]
sys.path.insert(0, os.path.join(repo, "monitor-v2"))
from web.auth import AuthStore
from web.access import AccessPolicy
store = AuthStore(data_dir)
store.set_password(password)
policy = AccessPolicy(data_dir)
policy.add("127.0.0.1")
PY
chown sboxweb:sboxweb "$DATA_DIR/auth.json" "$DATA_DIR/access.json" \
    || die "chown credentials failed"
chmod 0600 "$DATA_DIR/auth.json" "$DATA_DIR/access.json" \
    || die "chmod credentials failed"

# ---------------------------------------------------------------- verify ------
echo "== systemd-analyze verify =="
if systemd-analyze verify "$UNIT_DEST" > "$ARTIFACTS/systemd-analyze-verify.txt" 2>&1; then
    pass "systemd-analyze verify accepts the monitor unit"
else
    fail "systemd-analyze verify rejected the unit: $(tail -5 "$ARTIFACTS/systemd-analyze-verify.txt")"
fi

# ---------------------------------------------------------------- start -------
echo "== start through systemd =="
systemctl daemon-reload || die "daemon-reload failed"
systemctl enable "$UNIT_NAME" >/dev/null 2>&1 || fail "systemctl enable failed"
systemctl start "$UNIT_NAME" || fail "systemctl start failed"

active=0
for _ in $(seq 1 60); do
    if systemctl is-active --quiet "$UNIT_NAME"; then active=1; break; fi
    sleep 0.5
done
if [ "$active" = 1 ]; then pass "unit is active"; else fail "unit did not become active"; fi

sleep 1
MAIN_PID="$(systemctl show -p MainPID --value "$UNIT_NAME" 2>/dev/null || echo 0)"
UNIT_USER="$(systemctl show -p User --value "$UNIT_NAME" 2>/dev/null || true)"
UNIT_GROUP="$(systemctl show -p Group --value "$UNIT_NAME" 2>/dev/null || true)"
SB_UID="$(id -u sboxweb)"
SB_GID="$(id -g sboxweb)"
[ "$UNIT_USER" = "sboxweb" ] && pass "unit User=sboxweb" || fail "unit User=$UNIT_USER"
[ "$UNIT_GROUP" = "sboxweb" ] && pass "unit Group=sboxweb" || fail "unit Group=$UNIT_GROUP"
if [ "$MAIN_PID" -gt 1 ] 2>/dev/null; then
    PROC_UID="$(awk '/^Uid:/{print $2}' "/proc/$MAIN_PID/status" 2>/dev/null || echo x)"
    PROC_NAME="$(tr '\0' ' ' < "/proc/$MAIN_PID/cmdline" 2>/dev/null | cut -c1-160 || true)"
    if [ "$PROC_UID" = "$SB_UID" ]; then
        pass "real MainPID $MAIN_PID runs as sboxweb uid $SB_UID ($PROC_NAME)"
    else
        fail "MainPID uid is $PROC_UID, want sboxweb $SB_UID ($PROC_NAME)"
    fi
    echo "$MAIN_PID" > "$ARTIFACTS/mainpid.txt"
    tr '\0' ' ' < "/proc/$MAIN_PID/cmdline" > "$ARTIFACTS/mainpid-cmdline.txt" 2>/dev/null || true
else
    fail "unit has no MainPID"
fi

# ---------------------------------------------------------------- HTTP checks -
echo "== HTTP and on-disk checks =="
MONITOR_LAB_CHECK_RC=0
if python3 "$REPO/um/deploy/lab/monitor_systemd_checks.py" \
        --data-dir "$DATA_DIR" --static-dir "$STATIC_DIR" \
        --password "$PASSWORD" --port "$PORT" \
        --expected-version "$EXPECTED_VERSION" --artifacts "$ARTIFACTS"; then
    pass "python HTTP/disk check suite exited 0"
else
    fail "python HTTP/disk check suite reported failures"
    MONITOR_LAB_CHECK_RC=1
fi

# ---------------------------------------------------------------- evidence ----
{
    echo "### systemctl show $UNIT_NAME"
    systemctl show "$UNIT_NAME" -p Id -p LoadState -p ActiveState -p SubState \
        -p User -p Group -p MainPID -p ExecMainPID -p ExecMainStatus \
        -p StateDirectory -p StateDirectoryMode -p TimeoutStopUSec -p Restart 2>&1 || true
    echo
    echo "### systemctl status"
    systemctl status "$UNIT_NAME" --no-pager -l 2>&1 || true
    echo
    echo "### installed files"
    stat -c '%a %U:%G %n' "$BIN_DEST" "$RUN_DEST" "$UNIT_DEST" "$STATIC_DIR" \
        "$STATIC_DIR/index.html" "$STATIC_DIR/app.js" "$STATIC_DIR/style.css" \
        "$STATIC_DIR/favicon.svg" "$DATA_DIR" "$DATA_DIR/auth.json" \
        "$DATA_DIR/access.json" 2>&1 || true
    echo
    echo "### sha256 of installed bytes"
    sha256sum "$BIN_DEST" "$RUN_DEST" "$UNIT_DEST" "$STATIC_DIR"/* 2>&1 || true
} > "$ARTIFACTS/installed-state.txt" 2>&1
journalctl -u "$UNIT_NAME" --no-pager -o short-precise > "$ARTIFACTS/journal.txt" 2>&1 || true

# ---------------------------------------------------------------- stop 1 ------
echo "== stop through systemd (must exit 0) =="
systemctl stop "$UNIT_NAME" || fail "systemctl stop failed"
STOP1_STATUS="$(systemctl show -p ExecMainStatus --value "$UNIT_NAME" 2>/dev/null || echo x)"
[ "$STOP1_STATUS" = "0" ] && pass "first stop: ExecMainStatus=0" \
    || fail "first stop: ExecMainStatus=$STOP1_STATUS"
if systemctl is-active --quiet "$UNIT_NAME"; then fail "unit still active after stop"; else pass "unit inactive after stop"; fi
sleep 1
if pgrep -f '^/usr/local/libexec/um-monitor-service( |$)' >/dev/null 2>&1; then
    fail "a um-monitor-service process survived systemctl stop"
else
    pass "no um-monitor-service process survived stop"
fi

# copy the real DB for evidence, then verify it with Python after stop
mkdir -p "$ARTIFACTS/db"
cp -- "$DATA_DIR/diagnostics/history.sqlite3" "$ARTIFACTS/db/history.sqlite3" 2>/dev/null \
    && pass "history database copied for evidence at rest" \
    || fail "could not copy history database after stop"
python3 - "$ARTIFACTS/db/history.sqlite3" "$ARTIFACTS/db-verify.txt" <<'PY' || fail "post-stop DB verification failed"
import sqlite3, sys
db, out = sys.argv[1], sys.argv[2]
con = sqlite3.connect("file:%s?mode=ro" % db, uri=True)
ic = con.execute("PRAGMA integrity_check").fetchone()[0]
ver = con.execute("SELECT value FROM meta WHERE key='schema_version'").fetchone()
samples = con.execute("SELECT COUNT(*) FROM timeline_samples").fetchone()[0]
con.close()
open(out, "w").write("integrity=%s schema=%s timeline_samples=%s\n" % (ic, ver, samples))
assert ic == "ok" and str(ver[0]) == "5", (ic, ver)
PY

# ---------------------------------------------------------------- restart -----
echo "== restart through systemd =="
systemctl start "$UNIT_NAME" || fail "second systemctl start failed"
active=0
for _ in $(seq 1 60); do
    if systemctl is-active --quiet "$UNIT_NAME"; then active=1; break; fi
    sleep 0.5
done
[ "$active" = 1 ] && pass "unit active again after restart" || fail "unit did not become active after restart"
python3 - "$PORT" <<'PY' || fail "session endpoint not healthy after restart"
import http.client, json, sys, time
port = int(sys.argv[1])
deadline = time.time() + 60
last = None
while time.time() < deadline:
    try:
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        c.request("GET", "/api/v1/session")
        r = c.getresponse(); raw = r.read(); c.close()
        last = (r.status, raw[:120])
        if r.status == 200:
            d = json.loads(raw)
            assert d.get("authenticated") is False and d.get("monitor_running") is True, d
            print("restart session ok", raw[:160])
            raise SystemExit(0)
    except OSError as exc:
        last = str(exc)
    time.sleep(0.5)
print("restart session never became ready:", last)
raise SystemExit(1)
PY
systemctl stop "$UNIT_NAME" || fail "second systemctl stop failed"
STOP2_STATUS="$(systemctl show -p ExecMainStatus --value "$UNIT_NAME" 2>/dev/null || echo x)"
[ "$STOP2_STATUS" = "0" ] && pass "second stop: ExecMainStatus=0" \
    || fail "second stop: ExecMainStatus=$STOP2_STATUS"
journalctl -u "$UNIT_NAME" --no-pager -o short-precise > "$ARTIFACTS/journal.txt" 2>&1 || true

# ---------------------------------------------------------------- opt-in switch rehearsal
echo "== explicit opt-in switch rehearsal (disposable lab only; no real host is switched) =="
# The DARK baseline was asserted above (no secret, probes target_file_absent, 0 cycles).
# This phase places the two reviewed opt-in files at the packaged paths one at a time,
# restarts the installed unit and proves the documented switch mechanics; then removes
# them again. It does NOT touch sing-box, sbox-cm, P6 authority, traffic export or the
# journal plane, and it does not claim a real-host default switch.
SW_SECRET_FILE="$CONF_DIR/service-api.secret"
SW_PROBE_FILE="$CONF_DIR/probe-targets.json"
SW_LAB_TOKEN="switch-lab-token-6f1d0c9a-not-a-real-service-api-secret"
SW_CHECK="$REPO/um/deploy/lab/monitor_switch_checks.py"

sw_wait_session() { # <timeout-seconds>
    local deadline=$(( $(date +%s) + ${1:-45} )) body
    while [ "$(date +%s)" -lt "$deadline" ]; do
        if systemctl is-active --quiet "$UNIT_NAME"; then
            body="$(curl -fsS --max-time 3 "http://127.0.0.1:$PORT/api/v1/session" 2>/dev/null || true)"
            if printf '%s' "$body" | jq -e '.monitor_running == true and .authenticated == false' >/dev/null 2>&1; then
                return 0
            fi
        fi
        sleep 0.5
    done
    return 1
}
sw_restart() {
    systemctl reset-failed "$UNIT_NAME" >/dev/null 2>&1 || true
    systemctl restart "$UNIT_NAME" >/dev/null 2>&1 || return 1
    sw_wait_session 45
}
sw_cmdline() { tr '\0' ' ' < "/proc/$(systemctl show -p MainPID --value "$UNIT_NAME" 2>/dev/null)/cmdline" 2>/dev/null || true; }
sw_environ() { tr '\0' '\n' < "/proc/$(systemctl show -p MainPID --value "$UNIT_NAME" 2>/dev/null)/environ" 2>/dev/null || true; }

# ---- S1. collector secret opt-in -----------------------------------------
echo "== S1. collector secret opt-in (file-based; token never in env or argv) =="
printf '%s\n' "$SW_LAB_TOKEN" > "$SW_SECRET_FILE"
chown root:sboxweb "$SW_SECRET_FILE"; chmod 0640 "$SW_SECRET_FILE"
[ "$(stat -c '%a %U:%G' "$SW_SECRET_FILE")" = "640 root:sboxweb" ] \
    && pass "switch S1: opt-in secret installed root:sboxweb 0640" \
    || fail "switch S1: secret mode/owner is $(stat -c '%a %U:%G' "$SW_SECRET_FILE")"
if sw_restart; then pass "switch S1: unit restarts healthy with the opt-in secret present"; else fail "switch S1: unit did not come back healthy with the secret"; fi
SW_CMD="$(sw_cmdline)"; SW_ENV="$(sw_environ)"
printf '%s\n' "$SW_CMD" > "$ARTIFACTS/switch-secret-cmdline.txt"
case "$SW_CMD" in
    *"--secret-file $SW_SECRET_FILE"*) pass "switch S1: MainPID argv carries --secret-file <packaged path> (file-based opt-in)";;
    *) fail "switch S1: MainPID argv lacks --secret-file: $SW_CMD";;
esac
case "$SW_CMD" in
    *"$SW_LAB_TOKEN"*) fail "switch S1: the secret VALUE appears in argv";;
    *) pass "switch S1: the secret value is not in argv (only the file path is)";;
esac
if printf '%s\n' "$SW_ENV" | grep -Fq -- "$SW_LAB_TOKEN"; then
    fail "switch S1: the secret VALUE appears in the process environment"
else
    pass "switch S1: the secret value is not in the process environment"
fi
if printf '%s\n' "$SW_ENV" | grep -q '^BOX_API_SECRET='; then
    fail "switch S1: BOX_API_SECRET is present in the process environment"
else
    pass "switch S1: BOX_API_SECRET is absent from the process environment"
fi
SW_SNAP=""
for _ in $(seq 1 40); do
    SW_SNAP="$(python3 "$SW_CHECK" snapshot --port "$PORT" --password "$PASSWORD" 2>/dev/null || true)"
    if printf '%s' "$SW_SNAP" | jq -e '.status == 200 and (.web_status == "HEALTHY" or .web_status == "STALE")' >/dev/null 2>&1; then
        break
    fi
    sleep 0.5
done
printf '%s\n' "$SW_SNAP" > "$ARTIFACTS/switch-secret-snapshot.json"
printf '%s' "$SW_SNAP" | jq -e '.status == 200 and (.web_status == "HEALTHY" or .web_status == "STALE")' >/dev/null 2>&1 \
    && pass "switch S1: snapshot is still 200 with closed-healthy web_status vocabulary while the opt-in collector has no reachable service.api" \
    || fail "switch S1: snapshot state was: $(printf '%s' "$SW_SNAP" | cut -c1-300)"
[ "$(systemctl is-active "$UNIT_NAME" 2>&1 || true)" = "active" ] \
    && pass "switch S1: unit stays active with the token configured but no service.api reachable (this snapshot is the broker initial state, NOT a connection proof)" \
    || fail "switch S1: unit is not active after collector opted in without service.api"

rm -f -- "$SW_SECRET_FILE"
if sw_restart; then pass "switch S1: unit restarts healthy after removing the secret file"; else fail "switch S1: unit did not come back healthy after removing the secret"; fi
SW_CMD2="$(sw_cmdline)"
printf '%s\n' "$SW_CMD2" > "$ARTIFACTS/switch-secret-cmdline-after-removal.txt"
case "$SW_CMD2" in
    *"--secret-file"*) fail "switch S1: argv still carries --secret-file after the secret file was removed";;
    *) pass "switch S1: with the secret file removed the launcher no longer passes --secret-file (DARK again)";;
esac

# ---- S2. probe-plane opt-in ----------------------------------------------
echo "== S2. probe-plane opt-in by the reviewed target document =="
printf '%s\n' '{"v":1,"source":"production"}' > "$SW_PROBE_FILE"
chown root:sboxweb "$SW_PROBE_FILE"; chmod 0640 "$SW_PROBE_FILE"
[ "$(stat -c '%a %U:%G' "$SW_PROBE_FILE")" = "640 root:sboxweb" ] \
    && pass "switch S2: target document installed root:sboxweb 0640" \
    || fail "switch S2: target document mode/owner is $(stat -c '%a %U:%G' "$SW_PROBE_FILE")"
if sw_restart; then pass "switch S2: unit restarts healthy with the probe target document present"; else fail "switch S2: unit did not come back healthy with the target document"; fi

SW_ARMED=0
SW_ARMED_JSON=""
for _ in $(seq 1 75); do
    SW_OUT="$(python3 "$SW_CHECK" timeline-probes --port "$PORT" --password "$PASSWORD" 2>/dev/null || true)"
    if printf '%s' "$SW_OUT" | jq -e '.probes.enabled == true and .probes.running == true and .probes.target_source == "production" and .probes.startup_error == "" and .probes.cadence_seconds == 60 and ((.probes.cycles_completed // 0) | tonumber) >= 1' >/dev/null 2>&1; then
        SW_ARMED=1; SW_ARMED_JSON="$SW_OUT"; break
    fi
    sleep 1
done
printf '%s\n' "$SW_ARMED_JSON" > "$ARTIFACTS/switch-probes-armed.json"
if [ "$SW_ARMED" = 1 ]; then
    pass "switch S2: probe plane armed by the target file -- enabled=true, running=true, target_source=production, startup_error empty, cadence 60s, >=1 completed cycle stored"
    printf '%s' "$SW_ARMED_JSON" | jq -e '.probes.runtime_failures == 0' >/dev/null 2>&1 \
        && pass "switch S2: probe scheduler reports runtime_failures=0" \
        || fail "switch S2: probe scheduler runtime_failures != 0: $(printf '%s' "$SW_ARMED_JSON" | cut -c1-300)"
    printf '%s' "$SW_ARMED_JSON" | jq -e '.probes.cycles_rejected == 0' >/dev/null 2>&1 \
        && pass "switch S2: every completed probe cycle was accepted by the history store (cycles_rejected=0)" \
        || fail "switch S2: probe cycles_rejected != 0: $(printf '%s' "$SW_ARMED_JSON" | cut -c1-300)"
else
    fail "switch S2: probe plane never armed/cycled within 75s: $(printf '%s' "${SW_OUT:-}" | cut -c1-400)"
fi

if sw_restart; then pass "switch S2: unit restarts healthy with the probe target file still present"; else fail "switch S2: unit did not come back healthy on restart with the target document"; fi
SW_PERSIST=0
SW_PERSIST_JSON=""
for _ in $(seq 1 75); do
    SW_OUT="$(python3 "$SW_CHECK" timeline-probes --port "$PORT" --password "$PASSWORD" 2>/dev/null || true)"
    if printf '%s' "$SW_OUT" | jq -e '.probes.enabled == true and .probes.running == true and .probes.startup_error == "" and ((.probes.cycles_completed // 0) | tonumber) >= 1' >/dev/null 2>&1; then
        SW_PERSIST=1; SW_PERSIST_JSON="$SW_OUT"; break
    fi
    sleep 1
done
printf '%s\n' "$SW_PERSIST_JSON" > "$ARTIFACTS/switch-probes-armed-after-restart.json"
[ "$SW_PERSIST" = 1 ] && pass "switch S2: probe opt-in persists across a restart (re-armed: enabled=true, running=true, startup_error empty, >=1 cycle again)" \
    || fail "switch S2: probes were not re-armed after restart: $(printf '%s' "${SW_OUT:-}" | cut -c1-300)"

rm -f -- "$SW_PROBE_FILE"
if sw_restart; then pass "switch S2: unit restarts healthy after removing the target document"; else fail "switch S2: unit did not come back healthy after removing the target document"; fi
SW_DARK="$(python3 "$SW_CHECK" timeline-probes --port "$PORT" --password "$PASSWORD" 2>/dev/null || true)"
printf '%s\n' "$SW_DARK" > "$ARTIFACTS/switch-probes-dark-after-removal.json"
printf '%s' "$SW_DARK" | jq -e '.probes.enabled == false and .probes.startup_error == "target_file_absent" and ((.probes.cycles_completed // 0) | tonumber) == 0' >/dev/null 2>&1 \
    && pass "switch S2: removing the target document returns the probe plane to DARK (enabled=false, target_file_absent, 0 cycles)" \
    || fail "switch S2: probe state after removal: $(printf '%s' "$SW_DARK" | cut -c1-300)"

# ---- switch rehearsal ends: stop and confirm exit 0 / no leftover --------
echo "== switch rehearsal end: stop through systemd =="
systemctl stop "$UNIT_NAME" || fail "switch-rehearsal final systemctl stop failed"
SW_STOP_STATUS="$(systemctl show -p ExecMainStatus --value "$UNIT_NAME" 2>/dev/null || echo x)"
[ "$SW_STOP_STATUS" = "0" ] && pass "switch rehearsal final stop: ExecMainStatus=0" \
    || fail "switch rehearsal final stop: ExecMainStatus=$SW_STOP_STATUS"
sleep 1
if pgrep -f '^/usr/local/libexec/um-monitor-service( |$)' >/dev/null 2>&1; then
    fail "a um-monitor-service process survived the switch-rehearsal final stop"
else
    pass "no um-monitor-service process survived the switch-rehearsal final stop"
fi

journalctl -u "$UNIT_NAME" --no-pager -o short-precise > "$ARTIFACTS/switch-journal.txt" 2>&1 || true

echo
echo "== result: PASS=$PASS FAIL=$FAIL =="
if [ "$FAIL" -ne 0 ] || [ "$MONITOR_LAB_CHECK_RC" -ne 0 ]; then
    exit 1
fi
exit 0