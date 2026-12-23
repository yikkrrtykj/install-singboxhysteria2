#!/usr/bin/env bash
# UM-G2-B B3: REAL install / upgrade / rollback drill for `um-monitor-service`.
#
# Runs only on a disposable ubuntu-24.04 CI runner (root via sudo). It builds three
# RELEASE-CLASS component artifacts (rc.1, rc.2, rc.3) from the checkout, writes test
# pin files with the real digests, and drives the real `install-monitor-service.sh`
# against the real systemd unit and a real Python-oracle credential store.
#
# What this proves:
#   * refusals before any mutation: non-root; unpublished pin; digest mismatch (bytes
#     NOT executed); dev-class manifest; tampered static shell; upgrade when absent;
#     downgrade attempt;
#   * install: verified release binary + static + unit land at canonical paths;
#     identity is the pinned release; unit runs as sboxweb; DARK HTTP surface answers
#     (oracle checks reused); history lives at <data-dir>/diagnostics;
#   * upgrade rc.1 -> rc.2: new binary identity, previous recorded, data root and
#     history database untouched (same inode, schema 5, credentials unchanged);
#   * automatic rollback: a file-install failure during an upgrade (launcher source
#     removed for the duration of that call) restores the previous release and brings
#     it back active -- state still says rc.2;
#   * manual rollback: rc.2 -> rc.1, data untouched;
#   * uninstall keeps data; uninstall --purge-state removes it.
#
# Env: MONITOR_INSTALL_WORK (scratch), MONITOR_INSTALL_ARTIFACTS (uploaded evidence).
set -euo pipefail

ROOT="${MONITOR_INSTALL_WORK:-${RUNNER_TEMP:-/tmp}/um-monitor-install-lab}"
ARTIFACTS="${MONITOR_INSTALL_ARTIFACTS:-${RUNNER_TEMP:-/tmp}/um-monitor-install-artifacts}"
REPO="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../../.." && pwd)"
INSTALLER="$REPO/um/deploy/linux/install-monitor-service.sh"
LAUNCHER="$REPO/um/deploy/linux/um-monitor-service-run"
STATIC_SRC="$REPO/monitor-v2/web/static"
DATA_DIR="/var/lib/singbox-monitor"
CONF_DIR="/etc/singbox-monitor"
STATIC_PARENT="/usr/local/share/singbox-monitor"
BIN_DEST="/usr/local/libexec/um-monitor-service"
RUN_DEST="/usr/local/libexec/um-monitor-service-run"
UNIT_DEST="/etc/systemd/system/singbox-monitor.service"
BIN_BACKUP="$BIN_DEST.prev"
UNIT_BACKUP="/etc/systemd/system/singbox-monitor.service.prev"
UNIT_NAME="singbox-monitor.service"
STATE_DIR="/var/lib/um-monitor-service-install"
STATE_FILE="$STATE_DIR/state.json"
PORT=9191
PASSWORD="g2b-b3-install-lab-2026"
EXPECTED_VERSION="$(cat "$REPO/monitor-v2/VERSION" 2>/dev/null || echo 0.10.0)"

V1="0.10.0-rc.1"
V2="0.10.0-rc.2"
V3="0.10.0-rc.3"

PASS=0
FAIL=0
CREATED_USER=0
CREATED_GROUP=0
LAUNCHER_MOVED=0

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
    systemctl disable --now "$UNIT_NAME" >/dev/null 2>&1
    rm -f -- "$UNIT_DEST" "$UNIT_BACKUP" "$BIN_DEST" "$BIN_BACKUP" "$RUN_DEST"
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
    fail "$name failed (exit $rc): $(tail -6 "$out" | tr '\n' ' ' | cut -c1-900)"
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

mkdir -p "$ROOT" "$ARTIFACTS"
trap 'report' EXIT

echo "== build three release-class component artifacts from the checkout =="
for spec in "1:$V1" "2:$V2" "3:$V3"; do
    n="${spec%%:*}"; v="${spec#*:}"
    out="$ROOT/rel$n"
    if ! ( cd "$REPO/um" && COMPONENT=um-monitor-service VERSION="$v" \
            TARGETS="linux/amd64" ARTIFACT_CLASS=release OUT="$out" \
            bash scripts/build-release.sh ) > "$ARTIFACTS/build-rel$n.log" 2>&1; then
        die "build of $v failed: $(tail -12 "$ARTIFACTS/build-rel$n.log" | tr '\n' ' ')"
    fi
    art="$out/um-monitor-service-$v-linux-amd64"
    [ -f "$art" ] || die "build produced no artifact for $v"
    pass "built release-class $v artifact ($(stat -c %s "$art") bytes)"
done
# a dev-class build for the manifest-class refusal
if ! ( cd "$REPO/um" && COMPONENT=um-monitor-service VERSION="$V1" \
        TARGETS="linux/amd64" ARTIFACT_CLASS=dev OUT="$ROOT/reldev" \
        bash scripts/build-release.sh ) > "$ARTIFACTS/build-reldev.log" 2>&1; then
    die "dev-class build failed: $(tail -6 "$ARTIFACTS/build-reldev.log" | tr '\n' ' ')"
fi

# ------------------------------------------------------------ test pins -----
# A test pin is the reviewed-file shape the installer reads; the digests are the real
# digests of the artifacts just built from the checkout.
write_pin() { # <file> <state> <version> <sha>
    cat > "$1" <<EOF
SBXCM_UM_MONITOR_SERVICE_PIN_STATE="$2"
SBXCM_UM_MONITOR_SERVICE_PIN_VERSION="$3"
SBXCM_UM_MONITOR_SERVICE_PIN_BASE_URL="https://invalid.example/unused-because-release-dir-is-given"
SBXCM_UM_MONITOR_SERVICE_PIN_SHA256_AMD64="$4"
SBXCM_UM_MONITOR_SERVICE_PIN_SHA256_ARM64=""
EOF
    chmod 0644 "$1"
}
sha1="$(sha256sum "$ROOT/rel1/um-monitor-service-$V1-linux-amd64" | awk '{print $1}')"
sha2="$(sha256sum "$ROOT/rel2/um-monitor-service-$V2-linux-amd64" | awk '{print $1}')"
sha3="$(sha256sum "$ROOT/rel3/um-monitor-service-$V3-linux-amd64" | awk '{print $1}')"
shadev="$(sha256sum "$ROOT/reldev/um-monitor-service-$V1-linux-amd64" | awk '{print $1}')"
PIN1="$ROOT/pin-rc1.sh"; PIN2="$ROOT/pin-rc2.sh"; PIN3="$ROOT/pin-rc3.sh"
PINDEV="$ROOT/pin-dev.sh"; PINUNPUB="$ROOT/pin-unpublished.sh"; PINBAD="$ROOT/pin-bad.sh"
write_pin "$PIN1" published "$V1" "$sha1"
write_pin "$PIN2" published "$V2" "$sha2"
write_pin "$PIN3" published "$V3" "$sha3"
write_pin "$PINDEV" published "$V1" "$shadev"
write_pin "$PINUNPUB" unpublished "" ""
write_pin "$PINBAD" published "$V1" "$(printf '0%.0s' $(seq 1 64))"
chmod 0644 "$PIN1" "$PIN2" "$PIN3" "$PINDEV" "$PINUNPUB" "$PINBAD"
chmod 0755 "$ROOT" "$ROOT/rel1" "$ROOT/rel2" "$ROOT/rel3" "$ROOT/reldev"

# A tampered static source: everything valid except app.js has one extra byte.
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
AUTH_SHA_BEFORE="$(sha256sum "$DATA_DIR/auth.json" | awk '{print $1}')"
ACCESS_SHA_BEFORE="$(sha256sum "$DATA_DIR/access.json" | awk '{print $1}')"

# ------------------------------------------------------------ pre-install refusals
echo "== refusals before any mutation =="
# The checkout lives under /home/runner, which the non-root sboxweb user cannot
# traverse; bash itself could not read the installer there (exit 126 in the first
# drill run). Run a world-readable copy from /tmp for the root-refusal check.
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

# ------------------------------------------------------------ install rc.1 ---
echo "== install $V1 =="
expect_ok "install-rc1" bash "$INSTALLER" install --release-dir "$ROOT/rel1" \
    --pin-file "$PIN1" --static-source "$STATIC_SRC" || die "install rc.1 failed"

[ "$(state_val installed.version)" = "$V1" ] && pass "state records installed $V1" \
    || fail "state installed.version = $(state_val installed.version)"
[ "$(state_val installed.sha256)" = "$sha1" ] && pass "state digest equals the built artifact digest" \
    || fail "state digest $(state_val installed.sha256) != $sha1"
cur_identity="$(binary_version)"
[ "$(printf '%s' "$cur_identity" | jq -r '.version // ""')" = "$V1" ] \
    && pass "installed binary --version reports $V1" \
    || fail "installed binary version: $cur_identity"
[ "$(printf '%s' "$cur_identity" | jq -r '.build_class // ""')" = "release" ] \
    && pass "installed binary is build_class=release" || fail "build_class: $cur_identity"
HEAD_COMMIT="$(git -C "$REPO" rev-parse HEAD)"
HEAD_TREE="$(git -C "$REPO" rev-parse 'HEAD^{tree}')"
[ "$(printf '%s' "$cur_identity" | jq -r '.source_commit // ""')" = "$HEAD_COMMIT" ] \
    && pass "binary source_commit equals the checkout HEAD ($HEAD_COMMIT)" \
    || fail "source_commit mismatch: $cur_identity"
[ "$(printf '%s' "$cur_identity" | jq -r '.source_tree // ""')" = "$HEAD_TREE" ] \
    && pass "binary source_tree equals HEAD tree ($HEAD_TREE)" \
    || fail "source_tree mismatch"
[ "$(sha256sum "$BIN_DEST" | awk '{print $1}')" = "$sha1" ] \
    && pass "installed binary digest equals the pinned digest" || fail "installed digest mismatch"
printf '%s\n' "$cur_identity" > "$ARTIFACTS/binary-identity-rc1.json"

[ -x "$RUN_DEST" ] && [ -f "$UNIT_DEST" ] && pass "launcher and unit installed at canonical paths" \
    || fail "launcher/unit missing"
for name in index.html app.js style.css favicon.svg; do
    got="$(sha256sum "$STATIC_PARENT/static/$name" | awk '{print $1}')"
    want="$(awk -v n="$name" '$2==n {print $1}' "$REPO/lib/um-monitor-service-static.sha256")"
    if [ "$got" = "$want" ]; then pass "installed static/$name matches the reviewed manifest"; else fail "static/$name mismatch"; fi
done
[ "$(systemctl show -p User --value "$UNIT_NAME")" = "sboxweb" ] \
    && pass "unit runs with User=sboxweb" || fail "unit User=$(systemctl show -p User --value "$UNIT_NAME")"
MPID="$(systemctl show -p MainPID --value "$UNIT_NAME")"
[ -n "$MPID" ] && [ "$MPID" -gt 1 ] && [ "$(awk '/^Uid:/{print $2}' "/proc/$MPID/status")" = "$(id -u sboxweb)" ] \
    && pass "MainPID $MPID runs as sboxweb" || fail "MainPID $MPID is not sboxweb"
sleep 1
session_ok && pass "session endpoint healthy after install" || fail "session unhealthy after install"

mkdir -p "$ARTIFACTS/http-install"
if python3 "$REPO/um/deploy/lab/monitor_systemd_checks.py" \
        --data-dir "$DATA_DIR" --static-dir "$STATIC_PARENT/static" \
        --password "$PASSWORD" --port "$PORT" --expected-version "$EXPECTED_VERSION" \
        --artifacts "$ARTIFACTS/http-install"; then
    pass "full DARK HTTP/disk suite passed on the installed release"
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
[ "$(sha256sum "$DATA_DIR/auth.json" | awk '{print $1}')" = "$AUTH_SHA_BEFORE" ] \
    && pass "installer did not rewrite auth.json" || fail "auth.json changed during install"
expect_ok "status-after-install" bash "$INSTALLER" status
grep -q "\"version\": \"$V1\"" "$ARTIFACTS/ok-status-after-install.txt" \
    && pass "status reports installed $V1" || fail "status did not report $V1"

# save installed-state evidence
state_json > "$ARTIFACTS/state-rc1.json" 2>/dev/null || true
sha256sum "$BIN_DEST" "$UNIT_DEST" "$STATIC_PARENT/static"/* > "$ARTIFACTS/sha256-rc1.txt" 2>&1 || true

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
MPID="$(systemctl show -p MainPID --value "$UNIT_NAME")"
[ -n "$MPID" ] && [ "$MPID" -gt 1 ] && [ "$(awk '/^Uid:/{print $2}' "/proc/$MPID/status")" = "$(id -u sboxweb)" ] \
    && pass "MainPID $MPID after upgrade runs as sboxweb" || fail "MainPID $MPID after upgrade is not sboxweb"
sleep 1
session_ok && pass "session endpoint healthy after upgrade" || fail "session unhealthy after upgrade"
[ "$(sha256sum "$DATA_DIR/auth.json" | awk '{print $1}')" = "$AUTH_SHA_BEFORE" ] \
    && pass "auth.json untouched by upgrade" || fail "auth.json changed during upgrade"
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
[ "$(sha256sum "$BIN_DEST" | awk '{print $1}')" = "$sha2" ] \
    && pass "installed binary digest equals the pinned rc.2 digest" || fail "installed rc.2 digest mismatch"
state_json > "$ARTIFACTS/state-rc2.json" 2>/dev/null || true
sha256sum "$BIN_DEST" "$UNIT_DEST" "$STATIC_PARENT/static"/* > "$ARTIFACTS/sha256-rc2.txt" 2>&1 || true
mkdir -p "$ARTIFACTS/http-upgrade"
python3 "$REPO/um/deploy/lab/monitor_systemd_checks.py" \
    --data-dir "$DATA_DIR" --static-dir "$STATIC_PARENT/static" \
    --password "$PASSWORD" --port "$PORT" --expected-version "$EXPECTED_VERSION" \
    --artifacts "$ARTIFACTS/http-upgrade" > "$ARTIFACTS/http-after-upgrade.log" 2>&1 \
    && pass "full DARK HTTP/disk suite passed after upgrade" \
    || fail "HTTP/disk suite failed after upgrade: $(tail -3 "$ARTIFACTS/http-after-upgrade.log" | tr '\n' ' ')"

expect_refusal "downgrade-upgrade" "older version" \
    bash "$INSTALLER" upgrade --release-dir "$ROOT/rel1" --pin-file "$PIN1" \
    --static-source "$STATIC_SRC"
[ "$(binary_version | jq -r '.version // ""')" = "$V2" ] \
    && pass "downgrade refusal left $V2 installed" || fail "downgrade refusal changed the installed binary"
[ "$(systemctl is-active "$UNIT_NAME" 2>&1 || true)" = "active" ] \
    && pass "service still active after downgrade refusal" || fail "service not active after downgrade refusal"

# ------------------------------------------------------------ failed upgrade -> automatic restore
echo "== failed upgrade (file-install phase) must restore $V2 =="
# Deterministically make the file-install phase fail AFTER the backup: the launcher
# source is missing for the duration of this call. apply_release_files fails at
# install_launcher; the installer must restore the saved binary/static/unit and bring
# the previous release back active, leaving state at $V2.
mv -- "$LAUNCHER" "$LAUNCHER.moved-aside"
LAUNCHER_MOVED=1
expect_refusal "upgrade-failed-installs-files" "was rolled back" \
    bash "$INSTALLER" upgrade --release-dir "$ROOT/rel3" --pin-file "$PIN3" \
    --static-source "$STATIC_SRC"
mv -- "$LAUNCHER.moved-aside" "$LAUNCHER"
LAUNCHER_MOVED=0
[ "$(state_val installed.version)" = "$V2" ] \
    && pass "failed upgrade kept state at installed $V2" \
    || fail "failed upgrade changed state to $(state_val installed.version)"
[ "$(state_val previous.version)" = "$V1" ] \
    && pass "failed upgrade kept previous $V1 for rollback" \
    || fail "failed upgrade changed previous to $(state_val previous.version)"
[ "$(binary_version | jq -r '.version // ""')" = "$V2" ] \
    && pass "failed upgrade restored the $V2 binary" || fail "after failed upgrade binary reports $(binary_version)"
[ "$(sha256sum "$BIN_DEST" | awk '{print $1}')" = "$sha2" ] \
    && pass "restored binary digest is the $V2 digest" || fail "restored binary digest mismatch"
for name in index.html app.js style.css favicon.svg; do
    got="$(sha256sum "$STATIC_PARENT/static/$name" | awk '{print $1}')"
    want="$(awk -v n="$name" '$2==n {print $1}' "$REPO/lib/um-monitor-service-static.sha256")"
    [ "$got" = "$want" ] || fail "restored static/$name mismatch"
done
pass "restored static shell bytes match the reviewed manifest"
[ "$(systemctl is-active "$UNIT_NAME" 2>&1 || true)" = "active" ] \
    && pass "service active on restored $V2 after failed upgrade" \
    || fail "service not active after automatic restore"
sleep 1
session_ok && pass "session healthy on restored $V2" || fail "session unhealthy after automatic restore"
[ "$(stat -c '%i' "$DB_PATH")" = "$DB_INODE_BEFORE" ] \
    && pass "history database still the same file after failed upgrade" \
    || fail "history database changed across failed upgrade"

# ------------------------------------------------------------ manual rollback
echo "== manual rollback $V2 -> $V1 =="
expect_ok "rollback-rc1" bash "$INSTALLER" rollback || die "manual rollback failed"
[ "$(state_val installed.version)" = "$V1" ] && pass "rollback restored installed $V1" \
    || fail "after rollback installed=$(state_val installed.version)"
[ -z "$(state_val previous.version)" ] && pass "rollback consumed the previous slot" \
    || fail "previous slot not cleared: $(state_val previous.version)"
[ "$(binary_version | jq -r '.version // ""')" = "$V1" ] \
    && pass "binary reports $V1 after rollback" || fail "after rollback binary reports $(binary_version)"
[ "$(sha256sum "$BIN_DEST" | awk '{print $1}')" = "$sha1" ] \
    && pass "binary digest is the $V1 digest after rollback" || fail "rolled-back digest mismatch"
[ "$(systemctl is-active "$UNIT_NAME" 2>&1 || true)" = "active" ] \
    && pass "service active after rollback" || fail "service not active after rollback"
sleep 1
session_ok && pass "session healthy after rollback" || fail "session unhealthy after rollback"
[ "$(sha256sum "$DATA_DIR/auth.json" | awk '{print $1}')" = "$AUTH_SHA_BEFORE" ] \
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