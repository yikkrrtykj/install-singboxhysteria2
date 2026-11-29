#!/usr/bin/env bash
# Read-only operator audit for the UM-LT rev-7 Linux monitor export boundary.
#
# Verifies rev-7 §4.1 and UM-LT-SOURCE-AUDIT-v1 invariants without modifying
# any file, user, group, ACL or service:
#   - non-root monitor owner UID (>0) and dedicated export group GID (>0);
#   - export directory is non-symlink, owned by monitor:group, exact mode 2750,
#     and carries no extended POSIX ACLs;
#   - export group has ONLY the non-root agent user (no root, no monitor user,
#     no extra members, and no other user with this primary GID);
#   - when traffic.json exists: non-symlink regular file (not FIFO/device/dir),
#     size <= 65536 bytes, owned by monitor:group, exact mode 0640, no ACLs;
#   - optional agent env file check: when UM_AGENT_MONITOR_EXPORT_FILE is set,
#     all four UM_AGENT_MONITOR_EXPORT_* variables are present, well-formed,
#     and match the audited owner UID, group GID and 0640 mode;
#   - optional live non-root boundary checks (when run as root with runuser):
#     agent user can read traffic.json, cannot write/delete in export dir, and
#     cannot read monitor secret/state paths if supplied.
set -euo pipefail

EXPORT_DIR="/run/singbox-monitor-export"
EXPORT_FILE=""
MONITOR_USER="sboxweb"
AGENT_USER="umagent"
EXPORT_GROUP="sboxmon-export"
AGENT_ENV_FILE=""
MONITOR_SECRET_FILE=""
MONITOR_STATE_DIR=""
REQUIRE_FILE=0

die()  { printf '[audit-monitor-export] FAIL: %s\n' "$*" >&2; exit 1; }
pass() { printf '[audit-monitor-export] PASS: %s\n' "$*"; }

usage() {
  cat <<'EOF'
Usage: audit-monitor-export.sh [options]
  --export-dir DIR          Export directory (default: /run/singbox-monitor-export)
  --export-file PATH        Export file (default: <export-dir>/traffic.json)
  --monitor-user USER       Non-root monitor user (default: sboxweb)
  --agent-user USER         Non-root agent user (default: umagent)
  --export-group GROUP      Dedicated export group (default: sboxmon-export)
  --agent-env FILE          Optional agent.env file to audit for fail-closed vars
  --monitor-secret FILE     Optional monitor service.api secret path (must be unreadable by agent)
  --monitor-state-dir DIR   Optional monitor state dir (must be unreadable by agent)
  --require-file            Fail if export file does not exist yet
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --export-dir) shift; EXPORT_DIR="${1:-}" ;;
    --export-file) shift; EXPORT_FILE="${1:-}" ;;
    --monitor-user) shift; MONITOR_USER="${1:-}" ;;
    --agent-user) shift; AGENT_USER="${1:-}" ;;
    --export-group) shift; EXPORT_GROUP="${1:-}" ;;
    --agent-env) shift; AGENT_ENV_FILE="${1:-}" ;;
    --monitor-secret) shift; MONITOR_SECRET_FILE="${1:-}" ;;
    --monitor-state-dir) shift; MONITOR_STATE_DIR="${1:-}" ;;
    --require-file) REQUIRE_FILE=1 ;;
    -h|--help) usage; exit 0 ;;
    *) die "unknown argument: $1" ;;
  esac
  shift
done

if [ -z "$EXPORT_FILE" ]; then
  EXPORT_FILE="$EXPORT_DIR/traffic.json"
fi

case "$EXPORT_DIR" in
  /*) ;;
  *) die "export dir must be an absolute path: $EXPORT_DIR" ;;
esac
case "$EXPORT_FILE" in
  /*) ;;
  *) die "export file must be an absolute path: $EXPORT_FILE" ;;
esac

check_no_symlink_components() {
  local target="$1"
  local cur="$target"
  while [ "$cur" != "/" ] && [ "$cur" != "." ]; do
    [ ! -L "$cur" ] || die "symlink forbidden in path component: $cur"
    cur="$(dirname "$cur")"
  done
}

check_no_extended_acl() {
  local target="$1"
  if ! command -v getfacl >/dev/null 2>&1; then
    die "getfacl is required to audit POSIX ACL absence (install acl package)"
  fi
  local extra
  extra="$(getfacl -p --omit-header "$target" 2>/dev/null | grep -E '^(user:[^:]+:|group:[^:]+:|mask:|default:)' || true)"
  [ -z "$extra" ] || die "extended or default POSIX ACL present on $target: $extra"
}

# 1. Principals (non-root monitor & agent, distinct users, dedicated group)
MONITOR_UID="$(id -u "$MONITOR_USER" 2>/dev/null)" || die "monitor user not found: $MONITOR_USER"
AGENT_UID="$(id -u "$AGENT_USER" 2>/dev/null)" || die "agent user not found: $AGENT_USER"
[ "$MONITOR_UID" -gt 0 ] || die "monitor user must be non-root (uid=$MONITOR_UID)"
[ "$AGENT_UID" -gt 0 ] || die "agent user must be non-root (uid=$AGENT_UID)"
[ "$MONITOR_UID" -ne "$AGENT_UID" ] || die "monitor user and agent user must be distinct non-root principals"
pass "non-root distinct principals ($MONITOR_USER uid=$MONITOR_UID, $AGENT_USER uid=$AGENT_UID)"

GROUP_LINE="$(getent group "$EXPORT_GROUP" 2>/dev/null)" || die "export group not found: $EXPORT_GROUP"
EXPORT_GID="$(printf '%s' "$GROUP_LINE" | awk -F: '{print $3}')"
GROUP_MEMBERS="$(printf '%s' "$GROUP_LINE" | awk -F: '{print $4}')"
[ -n "$EXPORT_GID" ] && [ "$EXPORT_GID" -gt 0 ] || die "export group gid must be > 0 (got $EXPORT_GID)"
[ "$GROUP_MEMBERS" = "$AGENT_USER" ] || die "export group $EXPORT_GROUP must contain ONLY $AGENT_USER (got: '$GROUP_MEMBERS')"

PRIMARY_USERS="$(getent passwd | awk -F: -v gid="$EXPORT_GID" '$4 == gid {print $1}')"
[ -z "$PRIMARY_USERS" ] || die "export group $EXPORT_GROUP (gid=$EXPORT_GID) must not be a primary group for any user (found: $PRIMARY_USERS)"
pass "dedicated export group $EXPORT_GROUP (gid=$EXPORT_GID) contains only $AGENT_USER"

# 2. Export directory checks (no symlinks, owner, group, exact 2750, no ACL)
check_no_symlink_components "$EXPORT_DIR"
[ -d "$EXPORT_DIR" ] || die "export directory missing: $EXPORT_DIR"
DIR_META="$(stat -c '%u %g %a' "$EXPORT_DIR")"
read -r DIR_UID DIR_GID DIR_MODE <<<"$DIR_META"
[ "$DIR_UID" = "$MONITOR_UID" ] || die "export dir owner uid=$DIR_UID want $MONITOR_UID"
[ "$DIR_GID" = "$EXPORT_GID" ] || die "export dir group gid=$DIR_GID want $EXPORT_GID"
[ "$DIR_MODE" = "2750" ] || die "export dir mode=$DIR_MODE want 2750"
check_no_extended_acl "$EXPORT_DIR"
pass "export dir $EXPORT_DIR verified (uid=$DIR_UID gid=$DIR_GID mode=$DIR_MODE, no symlink, no ACL)"

# 3. Export file checks (when present or required)
if [ -e "$EXPORT_FILE" ] || [ -L "$EXPORT_FILE" ]; then
  check_no_symlink_components "$EXPORT_FILE"
  [ -f "$EXPORT_FILE" ] || die "export path is not a regular file (e.g. FIFO/dir/device): $EXPORT_FILE"
  [ ! -p "$EXPORT_FILE" ] || die "export path is a FIFO: $EXPORT_FILE"
  FILE_META="$(stat -c '%u %g %a %s' "$EXPORT_FILE")"
  read -r FILE_UID FILE_GID FILE_MODE FILE_SIZE <<<"$FILE_META"
  [ "$FILE_UID" = "$MONITOR_UID" ] || die "export file owner uid=$FILE_UID want $MONITOR_UID"
  [ "$FILE_GID" = "$EXPORT_GID" ] || die "export file group gid=$FILE_GID want $EXPORT_GID"
  [ "$FILE_MODE" = "640" ] || [ "$FILE_MODE" = "0640" ] || die "export file mode=$FILE_MODE want 0640"
  [ "$FILE_SIZE" -le 65536 ] || die "export file size=$FILE_SIZE exceeds 65536 bytes"
  check_no_extended_acl "$EXPORT_FILE"
  pass "export file $EXPORT_FILE verified (regular, uid=$FILE_UID gid=$FILE_GID mode=$FILE_MODE size=$FILE_SIZE, no ACL)"
elif [ "$REQUIRE_FILE" -eq 1 ]; then
  die "export file is required but absent: $EXPORT_FILE"
else
  pass "export file absent (optional; agent will report honest unavailable)"
fi

# 4. Agent env file check (fail-closed completeness & match)
if [ -n "$AGENT_ENV_FILE" ]; then
  [ -f "$AGENT_ENV_FILE" ] || die "agent env file not found: $AGENT_ENV_FILE"
  ENV_FILE_VAL="$(awk -F= '/^[[:space:]]*UM_AGENT_MONITOR_EXPORT_FILE=/{print $2}' "$AGENT_ENV_FILE" | tail -n 1 | tr -d '\r')"
  if [ -n "$ENV_FILE_VAL" ]; then
    [ "$ENV_FILE_VAL" = "$EXPORT_FILE" ] || die "agent env UM_AGENT_MONITOR_EXPORT_FILE=$ENV_FILE_VAL != $EXPORT_FILE"
    ENV_UID="$(awk -F= '/^[[:space:]]*UM_AGENT_MONITOR_EXPORT_OWNER_UID=/{print $2}' "$AGENT_ENV_FILE" | tail -n 1 | tr -d '\r')"
    ENV_GID="$(awk -F= '/^[[:space:]]*UM_AGENT_MONITOR_EXPORT_GROUP_GID=/{print $2}' "$AGENT_ENV_FILE" | tail -n 1 | tr -d '\r')"
    ENV_MODE="$(awk -F= '/^[[:space:]]*UM_AGENT_MONITOR_EXPORT_MODE=/{print $2}' "$AGENT_ENV_FILE" | tail -n 1 | tr -d '\r')"
    [ "$ENV_UID" = "$MONITOR_UID" ] || die "agent env UM_AGENT_MONITOR_EXPORT_OWNER_UID='$ENV_UID' != $MONITOR_UID"
    [ "$ENV_GID" = "$EXPORT_GID" ] || die "agent env UM_AGENT_MONITOR_EXPORT_GROUP_GID='$ENV_GID' != $EXPORT_GID"
    [ "$ENV_MODE" = "0640" ] || [ "$ENV_MODE" = "640" ] || die "agent env UM_AGENT_MONITOR_EXPORT_MODE='$ENV_MODE' != 0640"
    pass "agent env $AGENT_ENV_FILE matches fail-closed local source authorization"
  else
    pass "agent env $AGENT_ENV_FILE has monitor export disabled"
  fi
fi

# 5. Live non-root access boundary checks (when run as root with runuser)
if [ "$(id -u)" -eq 0 ] && command -v runuser >/dev/null 2>&1; then
  runuser -u "$AGENT_USER" -- test -r "$EXPORT_DIR" -a -x "$EXPORT_DIR" || die "$AGENT_USER cannot traverse/read $EXPORT_DIR"
  if runuser -u "$AGENT_USER" -- test -w "$EXPORT_DIR"; then
    die "$AGENT_USER has write permission on $EXPORT_DIR"
  fi
  if [ -f "$EXPORT_FILE" ]; then
    runuser -u "$AGENT_USER" -- test -r "$EXPORT_FILE" || die "$AGENT_USER cannot read $EXPORT_FILE"
    if runuser -u "$AGENT_USER" -- test -w "$EXPORT_FILE"; then
      die "$AGENT_USER has write permission on $EXPORT_FILE"
    fi
  fi
  if [ -n "$MONITOR_SECRET_FILE" ] && [ -e "$MONITOR_SECRET_FILE" ]; then
    if runuser -u "$AGENT_USER" -- test -r "$MONITOR_SECRET_FILE"; then
      die "$AGENT_USER can read monitor service.api secret $MONITOR_SECRET_FILE"
    fi
    pass "$AGENT_USER cannot read monitor secret $MONITOR_SECRET_FILE"
  fi
  if [ -n "$MONITOR_STATE_DIR" ] && [ -e "$MONITOR_STATE_DIR" ]; then
    if runuser -u "$AGENT_USER" -- test -r "$MONITOR_STATE_DIR"; then
      die "$AGENT_USER can read monitor state dir $MONITOR_STATE_DIR"
    fi
    pass "$AGENT_USER cannot read monitor state dir $MONITOR_STATE_DIR"
  fi
  pass "live non-root OS access boundary verified as $AGENT_USER"
fi

printf '[audit-monitor-export] ALL CHECKS PASSED\n'
