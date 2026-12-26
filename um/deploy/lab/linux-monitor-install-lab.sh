#!/usr/bin/env bash
# UM-G2-B B3: REAL install / cutover / upgrade / rollback drill for `um-monitor-service`.
#
# Runs only on a disposable ubuntu-24.04 CI runner (root via sudo). It builds four
# RELEASE-CLASS component artifacts (0.10.0-rc.1, rc.2, rc.3 and final 0.10.0) from the
# checkout, writes test pin files with the real digests + source commit/tree, and drives
# the real `install-monitor-service.sh` against the real systemd unit and a real
# Python-oracle credential store.
#
# What this proves:
#   * refusals before any mutation: non-root; unpublished pin; digest mismatch (bytes
#     NOT executed); dev-class manifest; tampered static shell; upgrade when absent;
#     unmanaged existing unit without the explicit flag; --cutover-from-python with no
#     unit to adopt;
#   * Python -> Go cutover of the REAL monitor-v2 Python runtime, active as an unmanaged
#     systemd unit: it serves the same 9191 API and writes
#     <data-dir>/diagnostics/history.sqlite3 (schema 5). The plain install is refused
#     while that unit stays untouched; --cutover-from-python stops it, saves its unit,
#     proves the new MainPID is the installed Go binary, and the Go service adopts the
#     SAME Python-written history file (same inode, schema 5, integrity ok, samples not
#     lost, credentials byte-identical). rollback to Python refuses with the manual
#     restore hint; uninstall keeps the data root;
#   * install rc.1: verified release binary + launcher + static + unit at canonical
#     paths; identity is the pinned release (version, commit, tree); unit runs as
#     sboxweb; full DARK HTTP/disk suite; history at <data-dir>/diagnostics;
#   * upgrade rc.1 -> rc.2: new binary identity, previous recorded, data root, auth.json
#     and the history file untouched (same inode/schema); launcher/static/unit replaced
#     by the new release's copies (rc.1's installed copies carried markers);
#   * failed upgrade at the FILE-INSTALL phase (launcher source missing): saved
#     binary/launcher/static/unit restored, rc.2 active, state stays rc.2/previous rc.1;
#   * failed upgrade at the START phase (launcher installed but exits non-zero): after
#     the unit fails to start/become healthy as the Go binary, the staged rc.2 files
#     (including the launcher) are restored and rc.2 comes back healthy;
#   * manual rollback rc.2 -> rc.1 restores the MARKED rc.1 binary/launcher/static/unit
#     from the previous slot (not the identical-looking current tree), data untouched;
#   * SemVer precedence: rc.1 -> final 0.10.0 is accepted; final 0.10.0 -> rc.2 is
#     refused as older; rollback final -> rc.1 works;
#   * uninstall keeps data; uninstall --purge-state removes it.
#
# Env: MONITOR_INSTALL_WORK (scratch), MONITOR_INSTALL_ARTIFACTS (uploaded evidence).
set -euo pipefail

ROOT="${MONITOR_INSTALL_WORK:-${RUNNER_TEMP:-/tmp}/um-monitor-install-lab}"
ARTIFACTS="${MONITOR_INSTALL_ARTIFACTS:-${RUNNER_TEMP:-/tmp}/um-monitor-install-artifacts}"
REPO="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../../.." && pwd)"
INSTALLER="$REPO/um/deploy/linux/install-monitor-service.sh"
LAUNCHER="$REPO/um/deploy/linux/um-monitor-service-run"
UNIT_SRC="$REPO/um/deploy/linux/singbox-monitor.service"
STATIC_SRC="$REPO/monitor-v2/web/static"
STATIC_MANIFEST="$REPO/lib/um-monitor-service-static.sha256"
DATA_DIR="/var/lib/singbox-monitor"
CONF_DIR="/etc/singbox-monitor"
STATIC_PARENT="/usr/local/share/singbox-monitor"
BIN_DEST="/usr/local/libexec/um-monitor-service"
RUN_DEST="/usr/local/libexec/um-monitor-service-run"
UNIT_DEST="/etc/systemd/system/singbox-monitor.service"
BIN_BACKUP="$BIN_DEST.prev"
RUN_BACKUP="$RUN_DEST.prev"
UNIT_BACKUP="/etc/systemd/system/singbox-monitor.service.prev"
STATE_DIR="/var/lib/um-monitor-service-install"
STATE_FILE="$STATE_DIR/state.json"
CUTOVER_UNIT_BACKUP="$STATE_DIR/python-unit.backup"
UNIT_NAME="singbox-monitor.service"
PORT=9191
PASSWORD="g2b-b3-install-lab-2026"
EXPECTED_VERSION="$(cat "$REPO/monitor-v2/VERSION" 2>/dev/null || echo 0.10.0)"

V1="0.10.0-rc.1"
V2="0.10.0-rc.2"
V3="0.10.0-rc.3"
VF="0.10.0"

PASS=0
FAIL=0
CREATED_USER=0
CREATED_GROUP=0
LAUNCHER_MOVED=0
BROKEN_LAUNCHER=0
LAUNCHER_ORIG="$ROOT/launcher.orig"
PY_RUNTIME="/tmp/um-monitor-py-runtime"

pass() { PASS=$((PASS + 1)); printf '  PASS %s\n' "$*"; }
fail() { FAIL=$((FAIL + 1)); printf '  FAIL %s\n' "$*"; }

report() {
    local rc=$?
    set +e
    cleanup
    chmod -R a+rX "$ARTIFACTS" 2>/dev/null || true
    mkdir -p "$ARTIFACTS" 2>/dev/null || true
    python3 - "$ARTIFACTS/monitor-install-report.json" "$PASS" "$FAIL" "$rc" <<'PY' || true
import json, sys, time
path, passed, failed, rc = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4])
with open(path, "w", encoding="utf-8") as handle:
    json.dump({"lane": "linux-monitor-install-lab", "generated_at": int(time.time()),
               "passed": passed, "failed": failed, "exit_code": rc,
               "verdict": "PASS" if failed == 0 and rc == 0 else "FAIL"}, handle, indent=2)
PY
    echo "monitor-install lab: PASS=$PASS FAIL=$FAIL exit=$rc" >&2
    [ "$FAIL" -eq 0 ] && [ "$rc" -eq 0 ] && exit 0
    exit 1
}

cleanup() {
    set +e
    if [ "$LAUNCHER_MOVED" = 1 ] && [ -f "$LAUNCHER.moved-aside" ]; then
        mv -f -- "$LAUNCHER.moved-aside" "$LAUNCHER"
        LAUNCHER_MOVED=0
    fi
    if [ "$BROKEN_LAUNCHER" = 1 ] && [ -f "$LAUNCHER_ORIG" ]; then
        cp -p -- "$LAUNCHER_ORIG" "$LAUNCHER"
        BROKEN_LAUNCHER=0
    fi
    systemctl disable --now "$UNIT_NAME" >/dev/null 2>&1
    rm -rf -- "$PY_RUNTIME"
    rm -f -- "$UNIT_DEST" "$UNIT_BACKUP" "$BIN_DEST" "$BIN_BACKUP" "$RUN_DEST" "$RUN_BACKUP"
    rm -rf -- "$STATIC_PARENT" "$STATE_DIR" "$DATA_DIR" "$CONF_DIR"
    if [ "$CREATED_USER" = 1 ]; then userdel sboxweb >/dev/null 2>&1; fi
    if [ "$CREATED_GROUP" = 1 ]; then groupdel sboxweb >/dev/null 2>&1; fi
}
trap 'report' EXIT

die() { echo "LAB ABORT: $*" >&2; FAIL=$((FAIL + 1)); exit 2; }

# Run a command that MUST fail; capture its output. Returns 0 when it failed as expected.
expect_refusal() { # <name> <expected-substring> <cmd...>
    local name="$1"; shift
    local want="$1"; shift
    local out="$ARTIFACTS/refusal-$name.txt" rc=0
    "$@" > "$out" 2>&1 || rc=$?
    if [ "$rc" -eq 0 ]; then
        fail "$name: command unexpectedly succeeded (exit 0): $*"
        return 1
    fi
    if grep -q -- "$want" "$out"; then
        pass "$name refused with '$want' (exit $rc)"
        return 0
    fi
    fail "$name: exit $rc but output does not contain '$want': $(tail -3 "$out" | tr '\n' ' ')"
    return 1
}

# Run a command that MUST succeed.
expect_ok() { # <name> <cmd...>
    local name="$1"; shift
    local out="$ARTIFACTS/ok-$name.txt" rc=0
    "$@" > "$out" 2>&1 || rc=$?
    if [ "$rc" -eq 0 ]; then
        pass "$name (exit 0)"
        return 0
    fi
    fail "$name failed (exit $rc): $(tail -8 "$out" | tr '\n' ' ' | cut -c1-1200)"
    return 1
}

state_json() { cat "$STATE_FILE" 2>/dev/null || echo '{}'; }
state_val() { jq -r ".$1 // empty" "$STATE_FILE" 2>/dev/null || true; }
binary_version() { "$BIN_DEST" --version 2>/dev/null || true; }
session_ok() {
    local body
    body="$(curl -fsS --max-time 4 "http://127.0.0.1:$PORT/api/v1/session" 2>/dev/null || true)"
    printf '%s' "$body" | jq -e '.monitor_running == true and .authenticated == false and .history_enabled == true' >/dev/null 2>&1
}
manifest_sha() { awk -v n="$1" '$2==n {print $1}' "$STATIC_MANIFEST"; }
mainpid_exe() { readlink -f "/proc/$(systemctl show -p MainPID --value "$UNIT_NAME")/exe" 2>/dev/null || true; }
run_http_suite() { # <subdir>
    mkdir -p "$ARTIFACTS/$1"
    python3 "$REPO/um/deploy/lab/monitor_systemd_checks.py" \
        --data-dir "$DATA_DIR" --static-dir "$STATIC_PARENT/static" \
        --password "$PASSWORD" --port "$PORT" --expected-version "$EXPECTED_VERSION" \
        --artifacts "$ARTIFACTS/$1"
}

mkdir -p "$ROOT" "$ARTIFACTS"

echo "== build release-class component artifacts from the checkout =="
build_one() { # <outname> <version> <class>
    local out="$ROOT/$1" v="$2" cls="$3"
    if ! ( cd "$REPO/um" && COMPONENT=um-monitor-service VERSION="$v" \
            TARGETS="linux/amd64" ARTIFACT_CLASS="$cls" OUT="$out" \
            bash scripts/build-release.sh ) > "$ARTIFACTS/build-$1.log" 2>&1; then
        die "build of $v/$cls failed: $(tail -12 "$ARTIFACTS/build-$1.log" | tr '\n' ' ')"
    fi
    pass "built $cls artifact $v ($(stat -c %s "$out/um-monitor-service-$v-linux-amd64") bytes)"
}
build_one rel1 "$V1" release
build_one rel2 "$V2" release
build_one rel3 "$V3" release
build_one relf "$VF" release
build_one reldev "$V1" dev

# ------------------------------------------------------------ test pins -----
# A test pin is the reviewed-file shape the installer reads; the digests, commit and tree
# are the real values of the artifacts just built from the checkout.
HEAD_COMMIT="$(git -C "$REPO" rev-parse HEAD)"
HEAD_TREE="$(git -C "$REPO" rev-parse 'HEAD^{tree}')"
write_pin() { # <file> <state> <version> <sha> [commit] [tree]
    cat > "$1" <<EOF
SBXCM_UM_MONITOR_SERVICE_PIN_STATE="$2"
SBXCM_UM_MONITOR_SERVICE_PIN_VERSION="$3"
SBXCM_UM_MONITOR_SERVICE_PIN_COMMIT="${5:-}"
SBXCM_UM_MONITOR_SERVICE_PIN_TREE="${6:-}"
SBXCM_UM_MONITOR_SERVICE_PIN_BASE_URL="https://invalid.example/unused-because-release-dir-is-given"
SBXCM_UM_MONITOR_SERVICE_PIN_SHA256_AMD64="$4"
SBXCM_UM_MONITOR_SERVICE_PIN_SHA256_ARM64=""
EOF
    chmod 0644 "$1"
}
sha_of() { sha256sum "$1" | awk '{print $1}'; }
sha1="$(sha_of "$ROOT/rel1/um-monitor-service-$V1-linux-amd64")"
sha2="$(sha_of "$ROOT/rel2/um-monitor-service-$V2-linux-amd64")"
sha3="$(sha_of "$ROOT/rel3/um-monitor-service-$V3-linux-amd64")"
shaf="$(sha_of "$ROOT/relf/um-monitor-service-$VF-linux-amd64")"
shadev="$(sha_of "$ROOT/reldev/um-monitor-service-$V1-linux-amd64")"
PIN1="$ROOT/pin-rc1.sh"; PIN2="$ROOT/pin-rc2.sh"; PIN3="$ROOT/pin-rc3.sh"
PINF="$ROOT/pin-final.sh"; PINDEV="$ROOT/pin-dev.sh"; PINUNPUB="$ROOT/pin-unpublished.sh"
PINBAD="$ROOT/pin-bad.sh"
write_pin "$PIN1" published "$V1" "$sha1" "$HEAD_COMMIT" "$HEAD_TREE"
write_pin "$PIN2" published "$V2" "$sha2" "$HEAD_COMMIT" "$HEAD_TREE"
write_pin "$PIN3" published "$V3" "$sha3" "$HEAD_COMMIT" "$HEAD_TREE"
write_pin "$PINF" published "$VF" "$shaf" "$HEAD_COMMIT" "$HEAD_TREE"
write_pin "$PINDEV" published "$V1" "$shadev" "$HEAD_COMMIT" "$HEAD_TREE"
write_pin "$PINUNPUB" unpublished "" ""
write_pin "$PINBAD" published "$V1" "$(printf '0%.0s' $(seq 1 64))" "$HEAD_COMMIT" "$HEAD_TREE"
chmod 0644 "$PIN1" "$PIN2" "$PIN3" "$PINF" "$PINDEV" "$PINUNPUB" "$PINBAD"
chmod 0755 "$ROOT" "$ROOT/rel1" "$ROOT/rel2" "$ROOT/rel3" "$ROOT/relf" "$ROOT/reldev"

# A tampered static source: everything valid except app.js has extra bytes.
cp -a "$STATIC_SRC" "$ROOT/static-tampered"
printf '\n/* tampered */\n' >> "$ROOT/static-tampered/app.js"
chmod -R a+rX "$ROOT/static-tampered"

# ------------------------------------------------------------ preconditions --
echo "== accounts, oracle credentials, service user =="
if ! getent group sboxweb >/dev/null; then
    groupadd --system sboxweb || die "groupadd failed"
    CREATED_GROUP=1
fi
if ! id -u sboxweb >/dev/null 2>&1; then
    useradd --system --gid sboxweb --home-dir /nonexistent --shell /usr/sbin/nologin sboxweb \
        || die "useradd failed"
    CREATED_USER=1
fi
# A real existing deployment's data root: owner-only, credentials from the Python oracle.
install -d -m 0700 -o sboxweb -g sboxweb "$DATA_DIR"
python3 - "$REPO" "$DATA_DIR" "$PASSWORD" <<'PY' || die "python oracle credential write failed"
import os, sys
repo, data_dir, password = sys.argv[1:4]
sys.path.insert(0, os.path.join(repo, "monitor-v2"))
from web.auth import AuthStore
from web.access import AccessPolicy
AuthStore(data_dir).set_password(password)
AccessPolicy(data_dir).add("127.0.0.1")
PY
chown sboxweb:sboxweb "$DATA_DIR/auth.json" "$DATA_DIR/access.json"
chmod 0600 "$DATA_DIR/auth.json" "$DATA_DIR/access.json"
AUTH_SHA_BEFORE="$(sha_of "$DATA_DIR/auth.json")"
ACCESS_SHA_BEFORE="$(sha_of "$DATA_DIR/access.json")"

# ------------------------------------------------------------ pre-install refusals
echo "== refusals before any mutation =="
NR_DIR="$(mktemp -d /tmp/um-monitor-nonroot.XXXXXX)"
cp -- "$INSTALLER" "$NR_DIR/installer.sh"; chmod 0755 "$NR_DIR" "$NR_DIR/installer.sh"
runuser -u sboxweb -- env PATH="$PATH" bash "$NR_DIR/installer.sh" install \
    --release-dir "$ROOT/rel1" --pin-file "$PIN1" --static-source "$STATIC_SRC" \
    > "$ARTIFACTS/refusal-nonroot.txt" 2>&1 && rc=0 || rc=$?
rm -rf -- "$NR_DIR"
if [ "$rc" -ne 0 ] && grep -q "must run as root" "$ARTIFACTS/refusal-nonroot.txt"; then
    pass "non-root install refused with 'must run as root' (exit $rc)"
else
    fail "non-root install: exit $rc, output $(tail -2 "$ARTIFACTS/refusal-nonroot.txt" | tr '\n' ' ')"
fi
[ ! -e "$BIN_DEST" ] && [ ! -e "$STATE_FILE" ] && pass "non-root attempt installed nothing" \
    || fail "non-root attempt left files behind"

expect_refusal "unpublished-pin" "not published" \
    bash "$INSTALLER" install --release-dir "$ROOT/rel1" --pin-file "$PINUNPUB" \
    --static-source "$STATIC_SRC"
[ ! -e "$BIN_DEST" ] && [ ! -e "$STATE_FILE" ] && [ ! -e "$UNIT_DEST" ] \
    && pass "unpublished pin installed nothing" || fail "unpublished pin left files behind"

expect_refusal "bad-digest" "bytes NOT executed" \
    bash "$INSTALLER" install --release-dir "$ROOT/rel1" --pin-file "$PINBAD" \
    --static-source "$STATIC_SRC"
[ ! -e "$BIN_DEST" ] && [ ! -e "$STATE_FILE" ] \
    && pass "digest mismatch installed nothing and executed nothing" \
    || fail "digest mismatch left files behind"

expect_refusal "dev-class-manifest" "class is not release" \
    bash "$INSTALLER" install --release-dir "$ROOT/reldev" --pin-file "$PINDEV" \
    --static-source "$STATIC_SRC"
[ ! -e "$BIN_DEST" ] && [ ! -e "$STATE_FILE" ] \
    && pass "dev-class manifest installed nothing" || fail "dev-class manifest left files behind"

expect_refusal "tampered-static" "does not match the reviewed manifest" \
    bash "$INSTALLER" install --release-dir "$ROOT/rel1" --pin-file "$PIN1" \
    --static-source "$ROOT/static-tampered"
[ ! -e "$BIN_DEST" ] && [ ! -e "$STATE_FILE" ] \
    && pass "tampered static shell installed nothing" || fail "tampered static left files behind"

expect_refusal "upgrade-not-installed" "not installed" \
    bash "$INSTALLER" upgrade --release-dir "$ROOT/rel2" --pin-file "$PIN2" \
    --static-source "$STATIC_SRC"

expect_refusal "cutover-without-unit" "no existing" \
    bash "$INSTALLER" install --cutover-from-python --release-dir "$ROOT/rel1" \
    --pin-file "$PIN1" --static-source "$STATIC_SRC"
[ ! -e "$BIN_DEST" ] && [ ! -e "$STATE_FILE" ] \
    && pass "cutover flag with no existing unit installed nothing" \
    || fail "cutover flag with no existing unit left files behind"

# ------------------------------------------------------------ Python cutover --
echo "== explicit Python -> Go cutover (REAL monitor-v2 runtime, active unmanaged unit) =="
# Publish a world-readable copy of the REAL monitor-v2 Python runtime (the checkout lives
# under /home/runner, which sboxweb cannot traverse). This is the product's existing Python
# monitor, not a stand-in: it serves the same 9191 API, writes
# <data-dir>/diagnostics/history.sqlite3 (schema 5, mode 0700/0600) and answers
# /api/v1/session exactly like an old deployment. The implicit refusal must leave it
# untouched; --cutover-from-python must stop it, save its unit, prove the new MainPID is
# the Go binary, and keep serving the SAME history database that Python wrote.
# /tmp, not $ROOT: the unit runs as sboxweb, which cannot traverse /home/runner.
rm -rf -- "$PY_RUNTIME"
mkdir -p "$PY_RUNTIME"
chmod 0755 "$PY_RUNTIME"
cp -a "$REPO/monitor-v2" "$PY_RUNTIME/monitor-v2"
chmod -R a+rX "$PY_RUNTIME"
PY_WEBAPP="$PY_RUNTIME/monitor-v2/webapp.py"
[ -f "$PY_WEBAPP" ] || die "monitor-v2 webapp.py missing in the runtime copy"
PY_SECRET="$PY_RUNTIME/py-service-api.secret"
printf 'systemd-cutover-lab-secret\n' > "$PY_SECRET"
chmod 0644 "$PY_SECRET"
cat > "$UNIT_DEST" <<EOF
[Unit]
Description=monitor-v2 Python monitor (pre-cutover existing unit, lab)
[Service]
Type=simple
User=sboxweb
Group=sboxweb
Environment=SINGBOX_MONITOR_DATA_DIR=$DATA_DIR
Environment=PYTHONDONTWRITEBYTECODE=1
ExecStart=/usr/bin/python3 $PY_WEBAPP serve --listen 127.0.0.1 --port $PORT --url http://127.0.0.1:9091 --secret-file $PY_SECRET --data-dir $DATA_DIR --poll 1.0 --interval 2.0 --closed-ttl 600
Restart=no
[Install]
WantedBy=multi-user.target
EOF
chmod 0644 "$UNIT_DEST"
systemctl daemon-reload
systemctl start "$UNIT_NAME" || die "could not start the real monitor-v2 Python unit"
PY_OK=0
for _ in $(seq 1 120); do
    if curl -fsS --max-time 2 "http://127.0.0.1:$PORT/api/v1/session" 2>/dev/null \
            | jq -e '.monitor_running == true and .authenticated == false' >/dev/null 2>&1; then
        PY_OK=1; break
    fi
    sleep 0.5
done
[ "$PY_OK" = 1 ] && pass "REAL monitor-v2 Python unit is active and answers /api/v1/session" \
    || die "real monitor-v2 unit never answered /api/v1/session: $(journalctl -u "$UNIT_NAME" -n 25 --no-pager 2>/dev/null | tail -5 | tr '\n' ' ')"
PY_PID="$(systemctl show -p MainPID --value "$UNIT_NAME")"
PY_EXE="$(readlink -f "/proc/$PY_PID/exe" 2>/dev/null || true)"
[ "$PY_EXE" != "$BIN_DEST" ] && pass "the pre-existing unit runs the Python interpreter ($PY_EXE), not the Go binary" \
    || fail "pre-existing unit executable unexpectedly equals BIN_DEST"
PY_DB="$DATA_DIR/diagnostics/history.sqlite3"
PY_DB_OK=0
for _ in $(seq 1 120); do
    if [ -f "$PY_DB" ] && python3 - "$PY_DB" <<'PY'
import sqlite3, sys
con = sqlite3.connect("file:%s?mode=ro" % sys.argv[1], uri=True)
try:
    n = con.execute("SELECT COUNT(*) FROM timeline_samples").fetchone()[0]
finally:
    con.close()
raise SystemExit(0 if n >= 1 else 1)
PY
    then PY_DB_OK=1; break; fi
    sleep 0.5
done
[ "$PY_DB_OK" = 1 ] && pass "REAL Python monitor wrote <data-dir>/diagnostics/history.sqlite3 with timeline samples" \
    || die "Python monitor did not write the shared history database"
PY_INODE="$(stat -c '%i' "$PY_DB")"
PY_STATE="$(python3 - "$PY_DB" <<'PY'
import sqlite3, sys
con = sqlite3.connect("file:%s?mode=ro" % sys.argv[1], uri=True)
schema = str(con.execute("SELECT value FROM meta WHERE key='schema_version'").fetchone()[0])
samples = con.execute("SELECT COUNT(*) FROM timeline_samples").fetchone()[0]
con.close()
print("%s %d" % (schema, samples))
PY
)"
PY_SCHEMA="${PY_STATE%% *}"; PY_SAMPLES="${PY_STATE##* }"
[ "$PY_SCHEMA" = "5" ] && pass "Python monitor history is schema 5 ($PY_SAMPLES timeline samples) -- the shared current version" \
    || fail "Python history schema is '${PY_SCHEMA}', expected 5"
PY_AUTH_SHA="$(sha_of "$DATA_DIR/auth.json")"
PY_ACCESS_SHA="$(sha_of "$DATA_DIR/access.json")"

expect_refusal "unmanaged-unit" "unmanaged" \
    bash "$INSTALLER" install --release-dir "$ROOT/rel1" --pin-file "$PIN1" \
    --static-source "$STATIC_SRC"
[ "$(systemctl is-active "$UNIT_NAME" 2>&1 || true)" = "active" ] \
    && [ "$(systemctl show -p MainPID --value "$UNIT_NAME")" = "$PY_PID" ] \
    && pass "implicit install refusal left the existing Python unit and its process untouched" \
    || fail "implicit install refusal changed the existing Python unit/process"
[ ! -e "$BIN_DEST" ] && [ ! -e "$STATE_FILE" ] && pass "implicit refusal installed nothing" \
    || fail "implicit refusal left files behind"

expect_ok "cutover-install" bash "$INSTALLER" install --cutover-from-python \
    --release-dir "$ROOT/rel1" --pin-file "$PIN1" --static-source "$STATIC_SRC" \
    || die "explicit cutover install failed"
[ "$(state_val installed.version)" = "$V1" ] && [ "$(state_val cutover_from)" = "python" ] \
    && pass "state records installed $V1 with cutover_from=python" \
    || fail "state after cutover: installed=$(state_val installed.version) cutover_from=$(state_val cutover_from)"
[ -f "$CUTOVER_UNIT_BACKUP" ] && grep -q "monitor-v2 Python monitor" "$CUTOVER_UNIT_BACKUP" \
    && pass "the old Python unit was saved at $CUTOVER_UNIT_BACKUP" \
    || fail "the old Python unit was not saved"
CUTOVER_EXE="$(mainpid_exe)"
[ "$CUTOVER_EXE" = "$BIN_DEST" ] \
    && pass "cutover MainPID executable is the installed Go binary ($CUTOVER_EXE)" \
    || fail "cutover MainPID executable is '$CUTOVER_EXE', not $BIN_DEST"
if pgrep -f "um-monitor-py-runtime/monitor-v2/webapp.py serve" >/dev/null 2>&1; then
    fail "the pre-existing Python monitor is still running after cutover"
else
    pass "the pre-existing Python monitor is gone after cutover"
fi
[ "$(stat -c '%i' "$PY_DB")" = "$PY_INODE" ] \
    && pass "cutover kept the SAME history database file (inode $PY_INODE) written by Python" \
    || fail "history database inode changed across cutover"
CUTOVER_STATE="$(python3 - "$PY_DB" <<'PY'
import sqlite3, sys
con = sqlite3.connect("file:%s?mode=ro" % sys.argv[1], uri=True)
schema = str(con.execute("SELECT value FROM meta WHERE key='schema_version'").fetchone()[0])
samples = con.execute("SELECT COUNT(*) FROM timeline_samples").fetchone()[0]
ic = con.execute("PRAGMA integrity_check").fetchone()[0]
con.close()
print("%s %d %s" % (schema, samples, ic))
PY
)"
CUTOVER_SCHEMA="${CUTOVER_STATE%% *}"; REST="${CUTOVER_STATE#* }"; CUTOVER_SAMPLES="${REST%% *}"; CUTOVER_IC="${REST##* }"
[ "$CUTOVER_SCHEMA" = "5" ] && [ "$CUTOVER_IC" = "ok" ] \
    && pass "Go adopted Python's history: schema 5, integrity ok after cutover" \
    || fail "history after cutover: schema=$CUTOVER_SCHEMA integrity=$CUTOVER_IC"
[ "$CUTOVER_SAMPLES" -ge "$PY_SAMPLES" ] \
    && pass "Go kept Python's timeline samples ($PY_SAMPLES) and grew to $CUTOVER_SAMPLES" \
    || fail "timeline samples dropped from $PY_SAMPLES to $CUTOVER_SAMPLES across cutover"
[ "$(sha_of "$DATA_DIR/auth.json")" = "$PY_AUTH_SHA" ] && [ "$(sha_of "$DATA_DIR/access.json")" = "$PY_ACCESS_SHA" ] \
    && pass "cutover left the Python-written auth.json/access.json byte-identical" \
    || fail "credentials changed across cutover"
sleep 1
session_ok && pass "session endpoint healthy on the Go service after cutover" \
    || fail "session unhealthy after cutover"
if run_http_suite "http-cutover"; then
    pass "full DARK HTTP/disk suite (41 checks) passed on the Go service after cutover"
else
    fail "HTTP/disk suite failed after cutover"
fi

expect_refusal "rollback-after-python-cutover" "manual restore" \
    bash "$INSTALLER" rollback
[ "$(binary_version | jq -r '.version // ""')" = "$V1" ] \
    && pass "cutover binary still $V1 after the refused Python rollback" \
    || fail "binary changed after refused Python rollback"
expect_ok "uninstall-after-cutover" bash "$INSTALLER" uninstall
[ ! -e "$UNIT_DEST" ] && [ ! -e "$BIN_DEST" ] && [ ! -e "$STATE_FILE" ] \
    && pass "cutover install uninstalled cleanly (unit/binary/state removed)" \
    || fail "cutover uninstall left unit/binary/state behind"
[ -f "$DATA_DIR/auth.json" ] && [ -f "$DATA_DIR/diagnostics/history.sqlite3" ] \
    && pass "cutover uninstall kept the data root and its shared history" \
    || fail "cutover uninstall removed data"

# ------------------------------------------------------------ install rc.1 ---
echo "== install $V1 =="
expect_ok "install-rc1" bash "$INSTALLER" install --release-dir "$ROOT/rel1" \
    --pin-file "$PIN1" --static-source "$STATIC_SRC" || die "install rc.1 failed"

[ "$(state_val installed.version)" = "$V1" ] && pass "state records installed $V1" \
    || fail "state installed.version = $(state_val installed.version)"
[ "$(state_val installed.sha256)" = "$sha1" ] && pass "state digest equals the built artifact digest" \
    || fail "state digest $(state_val installed.sha256) != $sha1"
[ -z "$(state_val cutover_from)" ] && pass "fresh install records no cutover_from" \
    || fail "fresh install unexpectedly recorded cutover_from=$(state_val cutover_from)"
cur_identity="$(binary_version)"
[ "$(printf '%s' "$cur_identity" | jq -r '.version // ""')" = "$V1" ] \
    && pass "installed binary --version reports $V1" \
    || fail "installed binary version: $cur_identity"
[ "$(printf '%s' "$cur_identity" | jq -r '.build_class // ""')" = "release" ] \
    && pass "installed binary is build_class=release" || fail "build_class: $cur_identity"
[ "$(printf '%s' "$cur_identity" | jq -r '.source_commit // ""')" = "$HEAD_COMMIT" ] \
    && pass "binary source_commit equals the checkout HEAD ($HEAD_COMMIT)" \
    || fail "source_commit mismatch: $cur_identity"
[ "$(printf '%s' "$cur_identity" | jq -r '.source_tree // ""')" = "$HEAD_TREE" ] \
    && pass "binary source_tree equals HEAD tree ($HEAD_TREE)" \
    || fail "source_tree mismatch"
[ "$(sha_of "$BIN_DEST")" = "$sha1" ] \
    && pass "installed binary digest equals the pinned digest" || fail "installed digest mismatch"
printf '%s\n' "$cur_identity" > "$ARTIFACTS/binary-identity-rc1.json"

[ -x "$RUN_DEST" ] && [ -f "$UNIT_DEST" ] && pass "launcher and unit installed at canonical paths" \
    || fail "launcher/unit missing"
for name in index.html app.js style.css favicon.svg; do
    got="$(sha_of "$STATIC_PARENT/static/$name")"
    want="$(manifest_sha "$name")"
    if [ "$got" = "$want" ]; then pass "installed static/$name matches the reviewed manifest"; else fail "static/$name mismatch"; fi
done
[ "$(systemctl show -p User --value "$UNIT_NAME")" = "sboxweb" ] \
    && pass "unit runs with User=sboxweb" || fail "unit User=$(systemctl show -p User --value "$UNIT_NAME")"
MPID="$(systemctl show -p MainPID --value "$UNIT_NAME")"
[ -n "$MPID" ] && [ "$MPID" -gt 1 ] && [ "$(awk '/^Uid:/{print $2}' "/proc/$MPID/status")" = "$(id -u sboxweb)" ] \
    && pass "MainPID $MPID runs as sboxweb" || fail "MainPID $MPID is not sboxweb"
[ "$(mainpid_exe)" = "$BIN_DEST" ] \
    && pass "MainPID executable is the installed Go binary" || fail "MainPID exe = $(mainpid_exe)"
sleep 1
session_ok && pass "session endpoint healthy after install" || fail "session unhealthy after install"

if run_http_suite "http-install"; then
    pass "full DARK HTTP/disk suite (41 checks: session/login/snapshot/SSE/timeline/all 8 P6 routes/probes token/static/DB) passed on the installed release"
else
    fail "DARK HTTP/disk suite reported failures on the installed release"
fi
DB_PATH="$DATA_DIR/diagnostics/history.sqlite3"
[ -f "$DB_PATH" ] && pass "history database at <data-dir>/diagnostics/history.sqlite3" \
    || fail "history database missing at $DB_PATH"
DB_INODE_BEFORE="$(stat -c '%i' "$DB_PATH" 2>/dev/null || echo none)"
python3 - "$DB_PATH" <<'PY' && pass "history database integrity ok, schema 5" || fail "history database check failed"
import sqlite3, sys
con = sqlite3.connect("file:%s?mode=ro" % sys.argv[1], uri=True)
assert con.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
assert str(con.execute("SELECT value FROM meta WHERE key='schema_version'").fetchone()[0]) == "5"
con.close()
PY
[ "$(sha_of "$DATA_DIR/auth.json")" = "$AUTH_SHA_BEFORE" ] \
    && pass "installer did not rewrite auth.json" || fail "auth.json changed during install"
[ "$(sha_of "$DATA_DIR/access.json")" = "$ACCESS_SHA_BEFORE" ] \
    && pass "installer did not rewrite access.json" || fail "access.json changed during install"
expect_ok "status-after-install" bash "$INSTALLER" status
grep -q "\"version\": \"$V1\"" "$ARTIFACTS/ok-status-after-install.txt" \
    && pass "status reports installed $V1" || fail "status did not report $V1"

# ------------------------------------------------------------ rc.1 assets differ from the repo tree
# Mark the INSTALLED rc.1 launcher, static file and unit so a later rollback can prove it
# restored the previous release's own copies instead of leaving the (identical-looking)
# current tree in place. The markers are comments; the running unit is unaffected.
printf '\n# rc1-asset-marker\n' >> "$RUN_DEST"
printf '\n/* rc1-asset-marker */\n' >> "$STATIC_PARENT/static/style.css"
printf '\n# rc1-asset-marker\n' >> "$UNIT_DEST"
systemctl daemon-reload
sleep 0.5
RUN1_SHA="$(sha_of "$RUN_DEST")"
STYLE1_SHA="$(sha_of "$STATIC_PARENT/static/style.css")"
UNIT1_SHA="$(sha_of "$UNIT_DEST")"
[ "$(systemctl is-active "$UNIT_NAME" 2>&1 || true)" = "active" ] \
    && pass "unit still active after marking rc.1's installed assets (comments only)" \
    || fail "unit not active after asset markers"
state_json > "$ARTIFACTS/state-rc1.json" 2>/dev/null || true
sha256sum "$BIN_DEST" "$RUN_DEST" "$UNIT_DEST" "$STATIC_PARENT/static"/* > "$ARTIFACTS/sha256-rc1.txt" 2>&1 || true

# ------------------------------------------------------------ upgrade rc.2 --
echo "== upgrade $V1 -> $V2 =="
expect_ok "upgrade-rc2" bash "$INSTALLER" upgrade --release-dir "$ROOT/rel2" \
    --pin-file "$PIN2" --static-source "$STATIC_SRC" || die "upgrade to rc.2 failed"

[ "$(state_val installed.version)" = "$V2" ] && pass "state records installed $V2" \
    || fail "state installed.version = $(state_val installed.version)"
[ "$(state_val previous.version)" = "$V1" ] && pass "state records previous $V1" \
    || fail "state previous.version = $(state_val previous.version)"
[ "$(state_val installed.sha256)" = "$sha2" ] && pass "state digest equals the rc.2 artifact digest" \
    || fail "state digest $(state_val installed.sha256) != $sha2"
cur_identity="$(binary_version)"
[ "$(printf '%s' "$cur_identity" | jq -r '.version // ""')" = "$V2" ] \
    && pass "installed binary --version reports $V2" || fail "binary version: $cur_identity"
[ "$(systemctl is-active "$UNIT_NAME" 2>&1 || true)" = "active" ] \
    && pass "unit active after upgrade" || fail "unit not active after upgrade"
[ "$(mainpid_exe)" = "$BIN_DEST" ] \
    && pass "MainPID after upgrade is the installed Go binary" || fail "MainPID after upgrade exe=$(mainpid_exe)"
# the rc.2 upgrade replaced the marked rc.1 assets with the current repo-tree copies
[ "$(sha_of "$RUN_DEST")" = "$(sha_of "$LAUNCHER")" ] \
    && pass "upgrade installed the rc.2 launcher (marker gone)" || fail "launcher not replaced by the rc.2 copy"
[ "$(sha_of "$STATIC_PARENT/static/style.css")" = "$(manifest_sha style.css)" ] \
    && pass "upgrade installed the rc.2 static shell (marker gone)" || fail "static not replaced by the rc.2 copy"
[ "$(sha_of "$UNIT_DEST")" = "$(sha_of "$UNIT_SRC")" ] \
    && pass "upgrade installed the rc.2 unit (marker gone)" || fail "unit not replaced by the rc.2 copy"
sleep 1
session_ok && pass "session endpoint healthy after upgrade" || fail "session unhealthy after upgrade"
[ "$(sha_of "$DATA_DIR/auth.json")" = "$AUTH_SHA_BEFORE" ] \
    && pass "auth.json untouched by upgrade" || fail "auth.json changed during upgrade"
[ "$(sha_of "$DATA_DIR/access.json")" = "$ACCESS_SHA_BEFORE" ] \
    && pass "access.json untouched by upgrade" || fail "access.json changed during upgrade"
[ "$(stat -c '%i' "$DB_PATH")" = "$DB_INODE_BEFORE" ] \
    && pass "history database is the SAME file (inode) after upgrade" \
    || fail "history database inode changed across upgrade"
python3 - "$DB_PATH" <<'PY' && pass "history database still integrity ok, schema 5 after upgrade" || fail "history DB check after upgrade failed"
import sqlite3, sys
con = sqlite3.connect("file:%s?mode=ro" % sys.argv[1], uri=True)
assert con.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
assert str(con.execute("SELECT value FROM meta WHERE key='schema_version'").fetchone()[0]) == "5"
con.close()
PY
[ "$(sha_of "$BIN_DEST")" = "$sha2" ] \
    && pass "installed binary digest equals the pinned rc.2 digest" || fail "installed rc.2 digest mismatch"
state_json > "$ARTIFACTS/state-rc2.json" 2>/dev/null || true
sha256sum "$BIN_DEST" "$RUN_DEST" "$UNIT_DEST" "$STATIC_PARENT/static"/* > "$ARTIFACTS/sha256-rc2.txt" 2>&1 || true
if run_http_suite "http-upgrade"; then
    pass "full DARK HTTP/disk suite (41 checks) passed after upgrade"
else
    fail "HTTP/disk suite failed after upgrade"
fi

expect_refusal "downgrade-upgrade" "older version" \
    bash "$INSTALLER" upgrade --release-dir "$ROOT/rel1" --pin-file "$PIN1" \
    --static-source "$STATIC_SRC"
[ "$(binary_version | jq -r '.version // ""')" = "$V2" ] \
    && pass "downgrade refusal left $V2 installed" || fail "downgrade refusal changed the installed binary"
[ "$(systemctl is-active "$UNIT_NAME" 2>&1 || true)" = "active" ] \
    && pass "service still active after downgrade refusal" || fail "service not active after downgrade refusal"

# Keep a healthy rc.2 online if the rc.1 slot cannot restore every asset.
before_pid="$(systemctl show -p MainPID --value "$UNIT_NAME")"
before_state="$(sha_of "$STATE_FILE")"
for missing in "$UNIT_BACKUP" "$STATIC_PARENT/static.prev/app.js"; do
    mv -- "$missing" "$ROOT/held-file"
    expect_refusal "rollback-missing-$(basename "$missing")" "previous release incomplete" \
        bash "$INSTALLER" rollback
    mv -- "$ROOT/held-file" "$missing"
    [ "$before_pid" = "$(systemctl show -p MainPID --value "$UNIT_NAME")" ] \
        && [ "$before_state" = "$(sha_of "$STATE_FILE")" ] \
        && [ "$(sha_of "$BIN_DEST")" = "$sha2" ] && session_ok \
        && pass "missing $missing left rc.2 process, binary and state intact" \
        || fail "missing $missing disrupted rc.2"
done

# N1 guard: a saved "previous" slot that is NOT the release state.json names (what a
# failed post-start upgrade step could leave behind) must make rollback REFUSE rather
# than install the wrong version under the old name. Corrupt the slot on purpose, expect
# the refusal, then restore the good slot and let the rest of the drill continue.
cp -p -- "$BIN_BACKUP" "$ROOT/bin-backup.good"
cp -p -- "$BIN_DEST" "$BIN_BACKUP"
CORRUPT_SLOT_SHA="$(sha_of "$BIN_BACKUP")"
[ "$CORRUPT_SLOT_SHA" != "$sha1" ] || fail "the corrupted slot still looks like the rc.1 binary"
expect_refusal "rollback-inconsistent-slot" "inconsistent" bash "$INSTALLER" rollback
[ "$(binary_version | jq -r '.version // ""')" = "$V2" ] \
    && [ "$(systemctl is-active "$UNIT_NAME" 2>&1 || true)" = "active" ] \
    && [ "$(state_val installed.version)" = "$V2" ] && [ "$(state_val previous.version)" = "$V1" ] \
    && pass "inconsistent-slot refusal left $V2 running and the state untouched" \
    || fail "inconsistent-slot refusal changed the running release or the state"
[ "$(sha_of "$BIN_BACKUP")" = "$CORRUPT_SLOT_SHA" ] \
    && pass "refused rollback did not consume or alter the saved slot" \
    || fail "refused rollback altered the saved slot"
cp -p -- "$ROOT/bin-backup.good" "$BIN_BACKUP"
[ "$(sha_of "$BIN_BACKUP")" = "$sha1" ] \
    && pass "the genuine rc.1 previous slot was restored for the remaining drill" \
    || fail "could not restore the genuine previous slot"

# ------------------------------------------------------------ failed upgrade (file-install phase)
echo "== failed upgrade at the FILE-INSTALL phase must restore $V2 =="
# The launcher SOURCE is missing for the duration of this call, so apply_release_files
# fails after the pending backup was taken. (The installed launcher is already the rc.2
# one; the pending copy is what the restore must put back.)
mv -- "$LAUNCHER" "$LAUNCHER.moved-aside"
LAUNCHER_MOVED=1
expect_refusal "upgrade-failed-installs-files" "was rolled back" \
    bash "$INSTALLER" upgrade --release-dir "$ROOT/rel3" --pin-file "$PIN3" \
    --static-source "$STATIC_SRC"
mv -- "$LAUNCHER.moved-aside" "$LAUNCHER"
LAUNCHER_MOVED=0
[ "$(state_val installed.version)" = "$V2" ] \
    && pass "failed file-phase upgrade kept state at installed $V2" \
    || fail "failed file-phase upgrade changed state to $(state_val installed.version)"
[ "$(state_val previous.version)" = "$V1" ] \
    && pass "failed file-phase upgrade kept previous $V1 for rollback" \
    || fail "failed file-phase upgrade changed previous to $(state_val previous.version)"
state_json > "$ARTIFACTS/state-after-failed-file-upgrade.json" 2>/dev/null || true
[ "$(binary_version | jq -r '.version // ""')" = "$V2" ] \
    && pass "failed file-phase upgrade restored the $V2 binary" || fail "after file-phase failure binary reports $(binary_version)"
[ "$(sha_of "$BIN_DEST")" = "$sha2" ] \
    && pass "restored binary digest is the $V2 digest" || fail "restored binary digest mismatch"
[ "$(sha_of "$RUN_DEST")" = "$(sha_of "$LAUNCHER")" ] \
    && pass "restored launcher is the rc.2 launcher" || fail "launcher not restored to rc.2 after file-phase failure"
[ "$(sha_of "$STATIC_PARENT/static/style.css")" = "$(manifest_sha style.css)" ] \
    && pass "restored static/style.css is the rc.2 copy" || fail "static not restored after file-phase failure"
[ "$(sha_of "$UNIT_DEST")" = "$(sha_of "$UNIT_SRC")" ] \
    && pass "restored unit is the rc.2 unit" || fail "unit not restored after file-phase failure"
[ "$(systemctl is-active "$UNIT_NAME" 2>&1 || true)" = "active" ] \
    && pass "service active on restored $V2 after file-phase failure" \
    || fail "service not active after file-phase restore"
sleep 1
session_ok && pass "session healthy on restored $V2 after file-phase failure" \
    || fail "session unhealthy after file-phase restore"
[ "$(stat -c '%i' "$DB_PATH")" = "$DB_INODE_BEFORE" ] \
    && pass "history database still the same file after file-phase failure" \
    || fail "history database changed across file-phase failure"
[ "$(sha_of "$DATA_DIR/auth.json")" = "$AUTH_SHA_BEFORE" ] \
    && pass "auth.json untouched by the failed file-phase upgrade" \
    || fail "auth.json changed during failed file-phase upgrade"

# ------------------------------------------------------------ failed upgrade (start phase)
echo "== failed upgrade at the START phase must restore $V2 (including its launcher) =="
# The repo launcher is replaced by a broken one for this call only. The upgrade stages
# the working rc.2 launcher, installs the broken copy as the new launcher, and the unit
# then fails to start / never becomes healthy as the installed binary. The restore must
# bring back the STAGED rc.2 launcher (not the broken source), and rc.2 must run again.
cp -p -- "$LAUNCHER" "$LAUNCHER_ORIG"
printf '#!/bin/sh\nexit 1\n' > "$LAUNCHER"
chmod 0755 "$LAUNCHER"
BROKEN_LAUNCHER=1
expect_refusal "upgrade-failed-start" "was rolled back" \
    bash "$INSTALLER" upgrade --release-dir "$ROOT/rel3" --pin-file "$PIN3" \
    --static-source "$STATIC_SRC"
cp -p -- "$LAUNCHER_ORIG" "$LAUNCHER"
BROKEN_LAUNCHER=0
[ "$(state_val installed.version)" = "$V2" ] \
    && pass "failed start-phase upgrade kept state at installed $V2" \
    || fail "failed start-phase upgrade changed state to $(state_val installed.version)"
[ "$(state_val previous.version)" = "$V1" ] \
    && pass "failed start-phase upgrade kept previous $V1 for rollback" \
    || fail "failed start-phase upgrade changed previous to $(state_val previous.version)"
state_json > "$ARTIFACTS/state-after-failed-start-upgrade.json" 2>/dev/null || true
[ "$(binary_version | jq -r '.version // ""')" = "$V2" ] \
    && pass "failed start-phase upgrade restored the $V2 binary" || fail "after start-phase failure binary reports $(binary_version)"
[ "$(sha_of "$BIN_DEST")" = "$sha2" ] \
    && pass "restored binary digest is the $V2 digest after start-phase failure" \
    || fail "restored binary digest mismatch after start-phase failure"
[ "$(sha_of "$RUN_DEST")" = "$(sha_of "$LAUNCHER")" ] \
    && pass "restored launcher is the working rc.2 launcher (broken copy gone)" \
    || fail "launcher after start-phase failure: $(head -1 "$RUN_DEST" 2>/dev/null | tr '\n' ' ')"
[ "$(sha_of "$STATIC_PARENT/static/style.css")" = "$(manifest_sha style.css)" ] \
    && pass "restored static/style.css is the rc.2 copy after start-phase failure" \
    || fail "static not restored after start-phase failure"
[ "$(sha_of "$UNIT_DEST")" = "$(sha_of "$UNIT_SRC")" ] \
    && pass "restored unit is the rc.2 unit after start-phase failure" \
    || fail "unit not restored after start-phase failure"
[ "$(systemctl is-active "$UNIT_NAME" 2>&1 || true)" = "active" ] \
    && pass "service active on restored $V2 after start-phase failure" \
    || fail "service not active after start-phase restore"
[ "$(mainpid_exe)" = "$BIN_DEST" ] \
    && pass "MainPID after start-phase restore is the installed Go binary" \
    || fail "MainPID exe after start-phase restore: $(mainpid_exe)"
sleep 1
session_ok && pass "session healthy on restored $V2 after start-phase failure" \
    || fail "session unhealthy after start-phase restore"
[ "$(stat -c '%i' "$DB_PATH")" = "$DB_INODE_BEFORE" ] \
    && pass "history database still the same file after start-phase failure" \
    || fail "history database changed across start-phase failure"

# ------------------------------------------------------------ manual rollback
echo "== manual rollback $V2 -> $V1 (restores rc.1's marked assets) =="
expect_ok "rollback-rc1" bash "$INSTALLER" rollback || die "manual rollback failed"
[ "$(state_val installed.version)" = "$V1" ] && pass "rollback restored installed $V1" \
    || fail "after rollback installed=$(state_val installed.version)"
[ -z "$(state_val previous.version)" ] && pass "rollback consumed the previous slot" \
    || fail "previous slot not cleared: $(state_val previous.version)"
[ "$(binary_version | jq -r '.version // ""')" = "$V1" ] \
    && pass "binary reports $V1 after rollback" || fail "after rollback binary reports $(binary_version)"
[ "$(sha_of "$BIN_DEST")" = "$sha1" ] \
    && pass "binary digest is the $V1 digest after rollback" || fail "rolled-back binary digest mismatch"
[ "$(sha_of "$RUN_DEST")" = "$RUN1_SHA" ] && grep -q 'rc1-asset-marker' "$RUN_DEST" \
    && pass "rollback restored the MARKED rc.1 launcher from the previous slot" \
    || fail "launcher after rollback is not the marked rc.1 launcher"
[ "$(sha_of "$STATIC_PARENT/static/style.css")" = "$STYLE1_SHA" ] \
    && grep -q 'rc1-asset-marker' "$STATIC_PARENT/static/style.css" \
    && pass "rollback restored the MARKED rc.1 static file from the previous slot" \
    || fail "style.css after rollback is not the marked rc.1 copy"
[ "$(sha_of "$UNIT_DEST")" = "$UNIT1_SHA" ] && grep -q 'rc1-asset-marker' "$UNIT_DEST" \
    && pass "rollback restored the MARKED rc.1 unit from the previous slot" \
    || fail "unit after rollback is not the marked rc.1 unit"
[ "$(systemctl is-active "$UNIT_NAME" 2>&1 || true)" = "active" ] \
    && pass "service active after rollback" || fail "service not active after rollback"
[ "$(mainpid_exe)" = "$BIN_DEST" ] \
    && pass "MainPID after rollback is the installed Go binary" || fail "MainPID exe after rollback: $(mainpid_exe)"
sleep 1
session_ok && pass "session healthy after rollback" || fail "session unhealthy after rollback"
if run_http_suite "http-after-rollback"; then
    pass "full DARK HTTP/disk suite (41 checks) passed after rollback"
else
    fail "HTTP/disk suite failed after rollback"
fi
[ "$(sha_of "$DATA_DIR/auth.json")" = "$AUTH_SHA_BEFORE" ] \
    && pass "auth.json untouched by rollback" || fail "auth.json changed during rollback"
[ "$(stat -c '%i' "$DB_PATH")" = "$DB_INODE_BEFORE" ] \
    && pass "history database still the same file after rollback" \
    || fail "history database inode changed across rollback"
python3 - "$DB_PATH" <<'PY' && pass "history database integrity ok, schema 5 after rollback" || fail "history DB check after rollback failed"
import sqlite3, sys
con = sqlite3.connect("file:%s?mode=ro" % sys.argv[1], uri=True)
assert con.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
assert str(con.execute("SELECT value FROM meta WHERE key='schema_version'").fetchone()[0]) == "5"
con.close()
PY
state_json > "$ARTIFACTS/state-after-rollback.json" 2>/dev/null || true

# ------------------------------------------------------------ SemVer: rc -> final accepted
echo "== SemVer precedence: rc.1 -> final $VF accepted; final -> rc.2 refused =="
expect_ok "upgrade-final" bash "$INSTALLER" upgrade --release-dir "$ROOT/relf" \
    --pin-file "$PINF" --static-source "$STATIC_SRC" || die "upgrade rc.1 -> final failed"
[ "$(state_val installed.version)" = "$VF" ] && pass "state records installed final $VF" \
    || fail "state installed.version = $(state_val installed.version)"
[ "$(state_val previous.version)" = "$V1" ] && pass "state records previous $V1" \
    || fail "state previous.version = $(state_val previous.version)"
[ "$(binary_version | jq -r '.version // ""')" = "$VF" ] \
    && pass "binary reports final $VF after rc.1 -> final upgrade" \
    || fail "after rc.1 -> final binary reports $(binary_version)"
[ "$(systemctl is-active "$UNIT_NAME" 2>&1 || true)" = "active" ] \
    && pass "service active after rc.1 -> final upgrade" || fail "service not active after rc.1 -> final upgrade"
sleep 1
session_ok && pass "session healthy after rc.1 -> final upgrade" || fail "session unhealthy after rc.1 -> final upgrade"
expect_refusal "downgrade-final-to-rc" "older version" \
    bash "$INSTALLER" upgrade --release-dir "$ROOT/rel2" --pin-file "$PIN2" \
    --static-source "$STATIC_SRC"
[ "$(binary_version | jq -r '.version // ""')" = "$VF" ] \
    && pass "final -> rc.2 downgrade refusal left final $VF installed" \
    || fail "final -> rc.2 refusal changed the installed binary"
expect_ok "rollback-final-to-rc1" bash "$INSTALLER" rollback
[ "$(state_val installed.version)" = "$V1" ] && [ -z "$(state_val previous.version)" ] \
    && pass "rollback from final restored rc.1 and cleared the previous slot" \
    || fail "after final rollback: installed=$(state_val installed.version) previous=$(state_val previous.version)"
[ "$(binary_version | jq -r '.version // ""')" = "$V1" ] \
    && pass "binary reports rc.1 after rolling back from final" \
    || fail "binary after final rollback reports $(binary_version)"
[ "$(sha_of "$RUN_DEST")" = "$RUN1_SHA" ] \
    && pass "rollback from final restored the marked rc.1 launcher" \
    || fail "launcher after final rollback is not the marked rc.1 launcher"
[ "$(systemctl is-active "$UNIT_NAME" 2>&1 || true)" = "active" ] \
    && pass "service active after rolling back from final" \
    || fail "service not active after rolling back from final"

expect_refusal "rollback-with-no-previous" "no previous release" bash "$INSTALLER" rollback
expect_refusal "upgrade-same-version" "already installed" \
    bash "$INSTALLER" upgrade --release-dir "$ROOT/rel1" --pin-file "$PIN1" \
    --static-source "$STATIC_SRC"

# ------------------------------------------------------------ uninstall -----
echo "== uninstall keeps data; --purge-state removes it =="
expect_ok "uninstall" bash "$INSTALLER" uninstall
[ ! -e "$BIN_DEST" ] && [ ! -e "$RUN_DEST" ] && [ ! -e "$UNIT_DEST" ] \
    && pass "uninstall removed binary, launcher and unit" || fail "uninstall left unit/binary behind"
[ ! -e "$STATE_DIR" ] && pass "uninstall removed installer state" || fail "state dir left behind"
[ -f "$DATA_DIR/diagnostics/history.sqlite3" ] && [ -f "$DATA_DIR/auth.json" ] \
    && pass "uninstall (without --purge-state) kept the data root" \
    || fail "uninstall removed data root without --purge-state"
[ ! -e "$STATIC_PARENT" ] && pass "uninstall removed the static shell" || fail "static parent left behind"
expect_ok "uninstall-purge" bash "$INSTALLER" uninstall --purge-state
[ ! -e "$DATA_DIR" ] && [ ! -e "$CONF_DIR" ] \
    && pass "uninstall --purge-state removed data root and config" \
    || fail "purge-state left data root/config behind"

echo
echo "== result: PASS=$PASS FAIL=$FAIL =="
if [ "$FAIL" -ne 0 ]; then exit 1; fi
exit 0