#!/usr/bin/env bash
# UM-G2-B B3: installer for the PUBLISHED um-monitor-service component.
#
#   install-monitor-service.sh install   [--release-dir DIR] [--pin-file FILE]
#                                        [--static-source DIR] [--cutover-from-python] [--no-start]
#   install-monitor-service.sh upgrade   [--release-dir DIR] [--pin-file FILE] [--static-source DIR] [--no-start]
#   install-monitor-service.sh rollback
#   install-monitor-service.sh status
#   install-monitor-service.sh uninstall [--purge-state]
#
# This installer ONLY manages the Monitor service component: it never touches
# sing-box, the sbox-cm daemon/socket or its privileged worker, /root/sbox, P6
# publications, or the config engine. It never writes credentials: auth.json and
# access.json stay as the real Python oracle / existing deployment wrote them. It never
# runs when not root.
#
# TRUST. Expected digests, version and source commit/tree come from
# lib/um-monitor-service-pin.sh (reviewed source) or --pin-file (tests), never from the
# download. --release-dir selects local bytes instead of the pinned URL; digest and
# identity must still match the pin. Bytes are never executed before the digest matches;
# then `--version` is run and its identity compared field by field, and the static shell
# is checked against lib/um-monitor-service-static.sha256, before anything is installed.
#
# CUTOVER FROM THE PYTHON MONITOR. A host upgraded from monitor-v2 has an unmanaged
# /etc/systemd/system/singbox-monitor.service (and often an active Python process).
# `install` refuses to touch an unmanaged unit. `--cutover-from-python` is the explicit
# opt-in: it stops that unit, saves its unit file at
# /var/lib/um-monitor-service-install/python-unit.backup, installs the Go release, and
# requires the running MainPID's executable to be the installed Go binary before it
# reports success. Rolling back to Python is a manual restore of that saved unit (the
# data root and the shared diagnostics history are never modified).
#
# UPGRADE / ROLLBACK. An upgrade stages the current binary, launcher, static tree and
# unit in a PENDING slot, installs the new files, starts the unit and requires a healthy
# point whose MainPID executable is the installed binary. Any failure after staging
# restores from pending and restarts the previous release; the rollback slot (.prev) is
# only replaced by a SUCCESSFUL upgrade. Rollback restores binary, launcher, static tree
# and unit from that slot. The data root, credentials and history DB are never touched.
set -Eeuo pipefail

DEPLOY_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "$DEPLOY_DIR/../../.." && pwd)"

DATA_DIR="/var/lib/singbox-monitor"
CONF_DIR="/etc/singbox-monitor"
STATIC_PARENT="/usr/local/share/singbox-monitor"
STATIC_DIR="$STATIC_PARENT/static"
STATIC_BACKUP="$STATIC_PARENT/static.prev"
BIN_DEST="/usr/local/libexec/um-monitor-service"
RUN_DEST="/usr/local/libexec/um-monitor-service-run"
BIN_BACKUP="$BIN_DEST.prev"
RUN_BACKUP="$RUN_DEST.prev"
UNIT_DEST="/etc/systemd/system/singbox-monitor.service"
UNIT_BACKUP="/etc/systemd/system/singbox-monitor.service.prev"
STATE_DIR="/var/lib/um-monitor-service-install"
STATE_FILE="$STATE_DIR/state.json"
CUTOVER_UNIT_BACKUP="$STATE_DIR/python-unit.backup"
# An upgrade stages the current files here first. Only a SUCCESSFUL upgrade promotes them
# to the .prev slot that rollback restores from; a failed attempt restores from this
# pending copy and discards it, so the real previous release is never overwritten by the
# half-upgraded candidate.
PENDING_DIR="$STATE_DIR/pending"
PENDING_BIN="$PENDING_DIR/um-monitor-service"
PENDING_RUN="$PENDING_DIR/um-monitor-service-run"
PENDING_STATIC="$PENDING_DIR/static"
PENDING_UNIT="$PENDING_DIR/singbox-monitor.service"
UNIT_NAME="singbox-monitor.service"
SERVICE_PORT=9191
STATIC_NAMES="index.html app.js style.css favicon.svg"

PIN_FILE="${SB_UM_MONITOR_SERVICE_PIN_LIB:-$REPO_ROOT/lib/um-monitor-service-pin.sh}"
STATIC_MANIFEST="$REPO_ROOT/lib/um-monitor-service-static.sha256"
RELEASE_DIR=""
STATIC_SOURCE="$REPO_ROOT/monitor-v2/web/static"
START_AFTER=1
PURGE_STATE=0
CUTOVER_FROM_PYTHON=0
WORK=""

usage() {
    cat <<'EOF'
UM-G2-B B3 um-monitor-service installer

usage: install-monitor-service.sh <command> [flags]

commands:
  install      install the pinned component release (DARK by default; starts the unit)
  upgrade      replace an installed release; automatic rollback if the new one is unhealthy
  rollback     restore the previous binary/launcher/static tree/unit saved by the last upgrade
  status       print install state, binary identity and unit activity (read-only)
  uninstall    remove the unit/binary/launcher/static shell; --purge-state also removes data

flags:
  --release-dir DIR       take the binary + manifest from DIR instead of the pinned URL
  --pin-file FILE         read the trusted digests/source from FILE (tests only; default: repo pin)
  --static-source DIR     verify + install the static shell from DIR (default: monitor-v2/web/static)
  --cutover-from-python   install: explicitly adopt an existing unmanaged unit (stops it and saves it)
  --no-start              install/upgrade without starting the unit
  --purge-state           uninstall: also remove /var/lib/singbox-monitor and /etc/singbox-monitor
EOF
}

die() { printf 'install-monitor-service: %s\n' "$*" >&2; exit 1; }
log() { printf '[monitor-install] %s\n' "$*"; }

need_root() { [ "$(id -u)" -eq 0 ] || die "this command must run as root"; }
need_cmd() { command -v "$1" >/dev/null 2>&1 || die "required command missing: $1"; }
need_install_tools() {
    need_cmd sha256sum; need_cmd jq; need_cmd curl; need_cmd systemctl
    need_cmd install; need_cmd awk; need_cmd sed; need_cmd mktemp; need_cmd readlink
}

# Read one value from the pin file WITHOUT sourcing it: the file is data, not code.
pin_value() { # <variable-name>
    local key="$1" val=""
    val="$(sed -n "s/^${key}=\"\\(.*\\)\"\$/\\1/p" "$PIN_FILE" 2>/dev/null | head -1)"
    [ -n "$val" ] || return 1
    printf '%s' "$val"
}

# ---------------------------------------------------------------- semver -------
# SemVer 2.0.0 precedence. `sort -V` is NOT semver: GNU version sort ranks
# 0.10.0-rc.2 ABOVE 0.10.0, so an rc.N -> final upgrade was refused as "older" and a
# final -> rc.N downgrade was accepted. Prints -1, 0 or 1 for A < B, A == B, A > B.
semver_compare() { # <a> <b>
    local a="$1" b="$2" a_core a_pre b_core b_pre x y k
    case "$a" in *-*) a_core="${a%%-*}"; a_pre="${a#*-}" ;; *) a_core="$a"; a_pre="" ;; esac
    case "$b" in *-*) b_core="${b%%-*}"; b_pre="${b#*-}" ;; *) b_core="$b"; b_pre="" ;; esac
    local IFS='.'
    local -a aparts=() bparts=()
    read -r -a aparts <<< "$a_core"
    read -r -a bparts <<< "$b_core"
    local i
    for i in 0 1 2; do
        x="${aparts[$i]:-0}"; y="${bparts[$i]:-0}"
        x=$((10#$x)); y=$((10#$y))
        if [ "$x" -lt "$y" ]; then printf '%s\n' -1; return 0; fi
        if [ "$x" -gt "$y" ]; then printf '%s\n' 1; return 0; fi
    done
    # Equal core: a release outranks any pre-release of the same core.
    if [ -z "$a_pre" ] && [ -z "$b_pre" ]; then printf '%s\n' 0; return 0; fi
    if [ -z "$a_pre" ]; then printf '%s\n' 1; return 0; fi
    if [ -z "$b_pre" ]; then printf '%s\n' -1; return 0; fi
    local -a apre=() bpre=()
    read -r -a apre <<< "$a_pre"
    read -r -a bpre <<< "$b_pre"
    local max=${#apre[@]}
    [ "${#bpre[@]}" -gt "$max" ] && max=${#bpre[@]}
    for ((k = 0; k < max; k++)); do
        x="${apre[$k]:-}"; y="${bpre[$k]:-}"
        if [ -z "$x" ] && [ -z "$y" ]; then break; fi
        if [ -z "$x" ]; then printf '%s\n' -1; return 0; fi
        if [ -z "$y" ]; then printf '%s\n' 1; return 0; fi
        if [[ "$x" =~ ^[0-9]+$ ]] && [[ "$y" =~ ^[0-9]+$ ]]; then
            x=$((10#$x)); y=$((10#$y))
            if [ "$x" -lt "$y" ]; then printf '%s\n' -1; return 0; fi
            if [ "$x" -gt "$y" ]; then printf '%s\n' 1; return 0; fi
        elif [[ "$x" =~ ^[0-9]+$ ]]; then
            printf '%s\n' -1; return 0
        elif [[ "$y" =~ ^[0-9]+$ ]]; then
            printf '%s\n' 1; return 0
        else
            if [[ "$x" < "$y" ]]; then printf '%s\n' -1; return 0; fi
            if [[ "$x" > "$y" ]]; then printf '%s\n' 1; return 0; fi
        fi
    done
    printf '%s\n' 0
}

# ---------------------------------------------------------------- state ------
state_get() { # <jq path> e.g. installed.version
    [ -f "$STATE_FILE" ] || return 1
    jq -r ".$1 // empty" "$STATE_FILE"
}

state_write() { # <installed-json> <previous-json|"null"> [cutover_from]
    local installed="$1" previous="$2" cutover="${3:-}"
    mkdir -p "$STATE_DIR" || return 1
    chmod 0700 "$STATE_DIR" || return 1
    jq -n --argjson installed "$installed" --argjson previous "$previous" \
        --arg cutover "$cutover" \
        '{schema:"um-monitor-service-install/1",installed:$installed,previous:$previous}
         + (if $cutover != "" then {cutover_from:$cutover} else {} end)' \
        > "$STATE_FILE.tmp.$$" || return 1
    chmod 0600 "$STATE_FILE.tmp.$$" || return 1
    mv -f -- "$STATE_FILE.tmp.$$" "$STATE_FILE" || return 1
    return 0
}

# ---------------------------------------------------------------- pin/verify --
HOST_ARCH=""
VERSION=""
CANDIDATE=""
CANDIDATE_SHA=""
PIN_SHA=""
PIN_COMMIT=""
PIN_TREE=""
IDENTITY_JSON=""
IDENTITY_COMMIT=""
IDENTITY_TREE=""

resolve_host() {
    case "$(uname -s)" in
        Linux) ;;
        *) die "um-monitor-service publishes Linux artifacts only (this host is $(uname -s))" ;;
    esac
    case "$(uname -m)" in
        x86_64|amd64) HOST_ARCH="amd64" ;;
        aarch64|arm64) HOST_ARCH="arm64" ;;
        *) die "no um-monitor-service artifact for this architecture: $(uname -m)" ;;
    esac
}

# Read + validate the pin for this host. Refusals happen BEFORE any download or exec.
resolve_pin() {
    [ -f "$PIN_FILE" ] || die "pin file missing: $PIN_FILE (cannot prove what to install)"
    local state
    state="$(pin_value SBXCM_UM_MONITOR_SERVICE_PIN_STATE || true)"
    case "$state" in
        published) ;;
        unpublished)
            die "um-monitor-service is not published yet: pin declares PIN_STATE=unpublished, so there is no trusted digest to install against" ;;
        *) die "pin PIN_STATE is not recognisable ('$state'): refusing" ;;
    esac
    VERSION="$(pin_value SBXCM_UM_MONITOR_SERVICE_PIN_VERSION || true)"
    [ -n "$VERSION" ] || die "pin has no PIN_VERSION: refusing"
    printf '%s' "$VERSION" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z][0-9A-Za-z.-]*)?$' \
        || die "pin PIN_VERSION '$VERSION' is not a version: refusing"
    case "$HOST_ARCH" in
        amd64) PIN_SHA="$(pin_value SBXCM_UM_MONITOR_SERVICE_PIN_SHA256_AMD64 || true)" ;;
        arm64) PIN_SHA="$(pin_value SBXCM_UM_MONITOR_SERVICE_PIN_SHA256_ARM64 || true)" ;;
    esac
    printf '%s' "$PIN_SHA" | grep -Eq '^[0-9a-f]{64}$' \
        || die "pin digest for linux/$HOST_ARCH is not a 64-char lowercase SHA-256: refusing (never run unverified bytes)"
    # Source binding in the reviewed pin: the digest proves WHICH BYTES; these prove the
    # binary does not merely CLAIM some other commit/tree. Unlike the digest, they cannot
    # come from the download at all.
    PIN_COMMIT="$(pin_value SBXCM_UM_MONITOR_SERVICE_PIN_COMMIT || true)"
    PIN_TREE="$(pin_value SBXCM_UM_MONITOR_SERVICE_PIN_TREE || true)"
    printf '%s' "$PIN_COMMIT" | grep -Eq '^[0-9a-f]{40}$' \
        || die "pin PIN_COMMIT is not a 40-char git commit: refusing"
    printf '%s' "$PIN_TREE" | grep -Eq '^[0-9a-f]{40}$' \
        || die "pin PIN_TREE is not a 40-char git tree: refusing"
}

# Download (or copy from --release-dir) the artifact and compare it to the pin digest.
fetch_and_verify_bytes() {
    local name="um-monitor-service-${VERSION}-linux-${HOST_ARCH}" base src got
    WORK="$(mktemp -d "${TMPDIR:-/tmp}/um-monitor-service-install.XXXXXX")"
    chmod 0700 "$WORK"
    CANDIDATE="$WORK/$name"
    if [ -n "$RELEASE_DIR" ]; then
        src="$RELEASE_DIR/$name"
        [ -f "$src" ] || die "release dir has no $name: $RELEASE_DIR"
        [ ! -L "$src" ] || die "artifact in release dir is a symlink: refusing"
        cp -- "$src" "$CANDIDATE"
    else
        base="$(pin_value SBXCM_UM_MONITOR_SERVICE_PIN_BASE_URL || true)"
        [ -n "$base" ] || die "pin has no PIN_BASE_URL and no --release-dir was given: refusing"
        log "downloading $name from $base"
        curl -fsSL --connect-timeout 20 --max-time 600 -o "$CANDIDATE" "${base%/}/$name" \
            || die "download failed: ${base%/}/$name"
    fi
    # verify_identity EXECUTES the candidate (`--version`) after the digest matched. The
    # staging copy must therefore be executable; a 0600 copy failed with Permission
    # denied at that step (observed in the first drill run).
    chmod 0700 "$CANDIDATE" || die "could not mark the staged candidate executable"
    got="$(sha256sum -- "$CANDIDATE" | awk '{print $1}')"
    [ -n "$got" ] || die "cannot hash the candidate: refusing"
    [ "$got" = "$PIN_SHA" ] \
        || die "candidate digest does not match the trusted pin for linux/$HOST_ARCH (expected $PIN_SHA, got $got): refusing, bytes NOT executed"
    CANDIDATE_SHA="$got"
    log "candidate digest matches the pin ($CANDIDATE_SHA)"
}

# If the distribution directory carries a manifest, it must describe this exact file.
verify_release_manifest() {
    [ -n "$RELEASE_DIR" ] || return 0
    local manifest="$RELEASE_DIR/artifact.json" sums="$RELEASE_DIR/SHA256SUMS" name msha
    name="um-monitor-service-${VERSION}-linux-${HOST_ARCH}"
    if [ -f "$manifest" ]; then
        [ "$(jq -r '.schema // ""' "$manifest")" = "um-monitor-service-artifact/1" ] \
            || die "artifact.json schema is not um-monitor-service-artifact/1"
        [ "$(jq -r '.component // ""' "$manifest")" = "um-monitor-service" ] \
            || die "artifact.json names a different component"
        [ "$(jq -r '.class // ""' "$manifest")" = "release" ] \
            || die "artifact.json class is not release: dev artifacts are not installable"
        [ "$(jq -r '.version // ""' "$manifest")" = "$VERSION" ] \
            || die "artifact.json version is not the pinned $VERSION"
        msha="$(jq -r --arg n "$name" '[.artifacts[] | select(.name == $n) | .sha256] | join("")' "$manifest")"
        [ "$msha" = "$CANDIDATE_SHA" ] \
            || die "artifact.json lists $name as '${msha:-missing}', not the verified digest"
    fi
    if [ -f "$sums" ]; then
        msha="$(awk -v n="$name" '$2==n {print $1}' "$sums" | head -1)"
        [ "$msha" = "$CANDIDATE_SHA" ] \
            || die "SHA256SUMS in the release dir does not list $name with the verified digest"
    fi
}

# Execute -- only after the digest matched. Compare the identity to the pin/manifest.
verify_identity() {
    local raw
    raw="$("$CANDIDATE" --version 2>"$WORK/version.err")" \
        || die "candidate --version failed: $(cat "$WORK/version.err" 2>/dev/null || true)"
    printf '%s' "$raw" | jq -e . >/dev/null 2>&1 \
        || die "candidate --version is not JSON: $raw"
    IDENTITY_JSON="$raw"
    [ "$(printf '%s' "$raw" | jq -r '.component // ""')" = "um-monitor-service" ] \
        || die "candidate reports a different component"
    [ "$(printf '%s' "$raw" | jq -r '.version // ""')" = "$VERSION" ] \
        || die "candidate reports version '$(printf '%s' "$raw" | jq -r '.version // ""')', pin is $VERSION"
    [ "$(printf '%s' "$raw" | jq -r '.goos // ""')" = "linux" ] \
        || die "candidate is not a linux artifact"
    [ "$(printf '%s' "$raw" | jq -r '.architecture // ""')" = "$HOST_ARCH" ] \
        || die "candidate architecture '$(printf '%s' "$raw" | jq -r '.architecture // ""')' is not linux/$HOST_ARCH"
    [ "$(printf '%s' "$raw" | jq -r '.build_class // ""')" = "release" ] \
        || die "candidate build_class is not release"
    IDENTITY_COMMIT="$(printf '%s' "$raw" | jq -r '.source_commit // ""')"
    IDENTITY_TREE="$(printf '%s' "$raw" | jq -r '.source_tree // ""')"
    [ "$IDENTITY_COMMIT" = "$PIN_COMMIT" ] \
        || die "candidate source_commit '$IDENTITY_COMMIT' is not the pinned commit '$PIN_COMMIT'"
    [ "$IDENTITY_TREE" = "$PIN_TREE" ] \
        || die "candidate source_tree '$IDENTITY_TREE' is not the pinned tree '$PIN_TREE'"
    if [ -n "$RELEASE_DIR" ] && [ -f "$RELEASE_DIR/artifact.json" ]; then
        [ "$(jq -r '.commit // ""' "$RELEASE_DIR/artifact.json")" = "$IDENTITY_COMMIT" ] \
            || die "artifact.json commit does not match the binary's own source_commit"
        [ "$(jq -r '.commit_tree // ""' "$RELEASE_DIR/artifact.json")" = "$IDENTITY_TREE" ] \
            || die "artifact.json commit_tree does not match the binary's own source_tree"
        [ "$(jq -r '.go // ""' "$RELEASE_DIR/artifact.json")" = \
          "$(printf '%s' "$raw" | jq -r '.go_toolchain // ""')" ] \
            || die "artifact.json toolchain does not match the binary's own go_toolchain"
    fi
    log "binary identity verified against the pin: $VERSION commit ${IDENTITY_COMMIT:0:12} tree ${IDENTITY_TREE:0:12}"
}

verify_static_source() {
    local name src want got
    [ -f "$STATIC_MANIFEST" ] || die "static manifest missing: $STATIC_MANIFEST"
    for name in $STATIC_NAMES; do
        src="$STATIC_SOURCE/$name"
        [ -f "$src" ] || die "static source file missing: $src"
        [ ! -L "$src" ] || die "static source file is a symlink: refusing"
        want="$(awk -v n="$name" '$2==n {print $1}' "$STATIC_MANIFEST")"
        printf '%s' "$want" | grep -Eq '^[0-9a-f]{64}$' \
            || die "static manifest has no SHA-256 for $name"
        got="$(sha256sum -- "$src" | awk '{print $1}')"
        [ "$got" = "$want" ] \
            || die "static file $name does not match the reviewed manifest (expected $want, got $got)"
    done
    log "static shell matches lib/um-monitor-service-static.sha256"
}

# ---------------------------------------------------------------- filesystem --
ensure_service_user() {
    getent group sboxweb >/dev/null || groupadd --system sboxweb \
        || die "could not create the sboxweb group"
    id -u sboxweb >/dev/null 2>&1 || useradd --system --gid sboxweb \
        --home-dir /nonexistent --shell /usr/sbin/nologin sboxweb \
        || die "could not create the sboxweb user"
}

ensure_data_dir() {
    if [ -d "$DATA_DIR" ]; then
        local uid gid mode
        uid="$(stat -c '%u' "$DATA_DIR")"; gid="$(stat -c '%g' "$DATA_DIR")"
        mode="$(stat -c '%a' "$DATA_DIR")"
        [ "$uid" = "$(id -u sboxweb)" ] && [ "$gid" = "$(id -g sboxweb)" ] \
            || die "$DATA_DIR exists but is not owned by sboxweb:sboxweb (uid=$uid gid=$gid); refusing to take over existing data"
        [ "$mode" = "700" ] || die "$DATA_DIR mode is $mode, expected 700; refusing an unsafe data root"
    else
        install -d -m 0700 -o sboxweb -g sboxweb "$DATA_DIR" \
            || die "could not create $DATA_DIR"
    fi
    install -d -m 0755 "$CONF_DIR" || die "could not create $CONF_DIR"
}

install_binary() {
    local staged="/usr/local/libexec/.um-monitor-service.install.$$"
    install -d -m 0755 /usr/local/libexec || return 1
    install -m 0755 -- "$CANDIDATE" "$staged" || return 1
    mv -f -- "$staged" "$BIN_DEST" || return 1
    [ "$(sha256sum -- "$BIN_DEST" | awk '{print $1}')" = "$CANDIDATE_SHA" ] || return 1
    return 0
}

install_launcher() {
    install -d -m 0755 /usr/local/libexec || return 1
    [ -f "$DEPLOY_DIR/um-monitor-service-run" ] || return 1
    install -m 0755 -- "$DEPLOY_DIR/um-monitor-service-run" "$RUN_DEST" || return 1
    return 0
}

install_static() {
    local name
    install -d -m 0755 "$STATIC_PARENT" || return 1
    rm -rf -- "$STATIC_DIR"
    install -d -m 0755 "$STATIC_DIR" || return 1
    for name in $STATIC_NAMES; do
        install -m 0644 -- "$STATIC_SOURCE/$name" "$STATIC_DIR/$name" || return 1
    done
    return 0
}

install_unit() {
    install -m 0644 -- "$DEPLOY_DIR/singbox-monitor.service" "$UNIT_DEST" || return 1
    return 0
}

# Apply the files of a release in the order that keeps a half-updated host coherent:
# launcher and static first (old binary can still read them), then the binary, then the
# unit. Each step reports failure to the caller so an upgrade can restore the backup.
apply_release_files() {
    install_launcher || return 1
    install_static || return 1
    install_binary || return 1
    install_unit || return 1
    return 0
}

# A missing unit must never leave an older binary running with the new unit.
# Check completeness before stopping a healthy service and again before copying.
check_release_files() { # binary launcher static-dir unit
    local file
    for file in "$1" "$2" "$4"; do
        [ -f "$file" ] && [ ! -L "$file" ] && [ -s "$file" ] || {
            log "missing or invalid release file: $file"; return 1;
        }
    done
    [ -d "$3" ] && [ ! -L "$3" ] || { log "invalid static directory: $3"; return 1; }
    for file in $STATIC_NAMES; do
        [ -f "$3/$file" ] && [ ! -L "$3/$file" ] && [ -s "$3/$file" ] || {
            log "missing or invalid static file: $3/$file"; return 1;
        }
    done
}

# Stage the currently installed files -- binary, LAUNCHER, static tree AND unit -- into
# the pending slot for an in-progress upgrade. The launcher is staged too because a
# rollback to an older binary with a NEWER launcher would pass flags that binary does
# not know (the runbook expects export/journal flags in a later launcher).
save_pending_backup() {
    rm -rf -- "$PENDING_DIR" || return 1
    mkdir -p "$PENDING_DIR" || return 1
    chmod 0700 "$PENDING_DIR" || return 1
    [ -f "$BIN_DEST" ] || return 1
    cp -p -- "$BIN_DEST" "$PENDING_BIN" || return 1
    [ -f "$RUN_DEST" ] || return 1
    cp -p -- "$RUN_DEST" "$PENDING_RUN" || return 1
    [ -d "$STATIC_DIR" ] || return 1
    cp -a -- "$STATIC_DIR" "$PENDING_STATIC" || return 1
    [ -f "$UNIT_DEST" ] || return 1
    cp -p -- "$UNIT_DEST" "$PENDING_UNIT" || return 1
    return 0
}

# Restore the files staged by a failed upgrade attempt. The pending copy is removed ONLY
# after every file was restored; on failure it is kept for manual recovery.
restore_pending() {
    check_release_files "$PENDING_BIN" "$PENDING_RUN" "$PENDING_STATIC" "$PENDING_UNIT" || return 1
    local rc=0
    if [ -f "$PENDING_BIN" ]; then cp -p -- "$PENDING_BIN" "$BIN_DEST" || rc=1; else rc=1; fi
    if [ -f "$PENDING_RUN" ]; then cp -p -- "$PENDING_RUN" "$RUN_DEST" || rc=1; else rc=1; fi
    if [ -d "$PENDING_STATIC" ]; then
        rm -rf -- "$STATIC_DIR"; cp -a -- "$PENDING_STATIC" "$STATIC_DIR" || rc=1
    else
        rc=1
    fi
    cp -p -- "$PENDING_UNIT" "$UNIT_DEST" || rc=1
    systemctl daemon-reload >/dev/null 2>&1 || true
    if [ "$rc" -eq 0 ]; then rm -rf -- "$PENDING_DIR"; fi
    return $rc
}

# A successful upgrade turns the staged current release into the rollback slot. Staged in
# a temp directory first so a failure cannot leave a half-replaced previous slot.
promote_pending_to_previous() {
    local stage="$STATE_DIR/prev-stage"
    [ -f "$PENDING_BIN" ] || return 1
    [ -f "$PENDING_RUN" ] || return 1
    [ -d "$PENDING_STATIC" ] || return 1
    [ -f "$PENDING_UNIT" ] || return 1
    rm -rf -- "$stage"
    mkdir -p "$stage" || return 1
    chmod 0700 "$stage" || return 1
    cp -p -- "$PENDING_BIN" "$stage/um-monitor-service" || return 1
    cp -p -- "$PENDING_RUN" "$stage/um-monitor-service-run" || return 1
    cp -a -- "$PENDING_STATIC" "$stage/static" || return 1
    cp -p -- "$PENDING_UNIT" "$stage/singbox-monitor.service" || return 1
    rm -rf -- "$STATIC_BACKUP"
    rm -f -- "$BIN_BACKUP" "$RUN_BACKUP" "$UNIT_BACKUP"
    mv -f -- "$stage/static" "$STATIC_BACKUP" || return 1
    mv -f -- "$stage/um-monitor-service" "$BIN_BACKUP" || return 1
    mv -f -- "$stage/um-monitor-service-run" "$RUN_BACKUP" || return 1
    mv -f -- "$stage/singbox-monitor.service" "$UNIT_BACKUP" || return 1
    rm -rf -- "$stage" "$PENDING_DIR"
    return 0
}

# Restore the previous release saved in the rollback slot (binary + launcher + static +
# unit). The slot is left in place for the caller to clear after a healthy restart.
restore_current() {
    check_release_files "$BIN_BACKUP" "$RUN_BACKUP" "$STATIC_BACKUP" "$UNIT_BACKUP" || return 1
    local rc=0
    if [ -f "$BIN_BACKUP" ]; then cp -p -- "$BIN_BACKUP" "$BIN_DEST" || rc=1; else rc=1; fi
    if [ -f "$RUN_BACKUP" ]; then cp -p -- "$RUN_BACKUP" "$RUN_DEST" || rc=1; else rc=1; fi
    if [ -d "$STATIC_BACKUP" ]; then
        rm -rf -- "$STATIC_DIR"; cp -a -- "$STATIC_BACKUP" "$STATIC_DIR" || rc=1
    else
        rc=1
    fi
    cp -p -- "$UNIT_BACKUP" "$UNIT_DEST" || rc=1
    systemctl daemon-reload >/dev/null 2>&1 || true
    return $rc
}

# ---------------------------------------------------------------- service ----
unit_active() { systemctl is-active --quiet "$UNIT_NAME"; }

# The unit must actually be running the installed Go binary. Without this, an existing
# ACTIVE Python unit whose old process survives the file swap would answer the health
# probe (authenticated:false / monitor_running:true are identical in both runtimes), and
# an install/cutover/rollback could report success while the old process kept serving.
unit_runs_installed_binary() {
    local pid exe want
    pid="$(systemctl show -p MainPID --value "$UNIT_NAME" 2>/dev/null || echo 0)"
    [ -n "$pid" ] && [ "$pid" -gt 1 ] 2>/dev/null || return 1
    exe="$(readlink -f "/proc/$pid/exe" 2>/dev/null || true)"
    want="$(readlink -f "$BIN_DEST" 2>/dev/null || printf '%s' "$BIN_DEST")"
    [ -n "$exe" ] && [ "$exe" = "$want" ]
}

wait_healthy() { # <timeout-seconds>
    local deadline=$(( $(date +%s) + ${1:-45} )) body
    while [ "$(date +%s)" -lt "$deadline" ]; do
        if unit_active && unit_runs_installed_binary; then
            body="$(curl -fsS --max-time 3 "http://127.0.0.1:$SERVICE_PORT/api/v1/session" 2>/dev/null || true)"
            if printf '%s' "$body" | jq -e '.monitor_running == true and .authenticated == false' >/dev/null 2>&1; then
                return 0
            fi
        fi
        sleep 0.5
    done
    return 1
}

start_unit() {
    systemctl daemon-reload || return 1
    systemctl enable "$UNIT_NAME" >/dev/null 2>&1 || return 1
    # Clear any prior failed/start-limit state. A new candidate that crashes on start is
    # restarted by Restart=on-failure a few times during the health window; without this
    # the restored previous release could be refused by systemd with "start request
    # repeated too quickly" -- turning a recoverable failed upgrade into a dead unit.
    systemctl reset-failed "$UNIT_NAME" >/dev/null 2>&1 || true
    systemctl start "$UNIT_NAME" || return 1
    wait_healthy 45
}

stop_unit() {
    systemctl stop "$UNIT_NAME" || return 1
    local i
    for i in $(seq 1 40); do
        if ! unit_active; then return 0; fi
        sleep 0.5
    done
    return 1
}

# ---------------------------------------------------------------- helpers ----
installed_json() { # version sha commit tree
    jq -n --arg version "$1" --arg sha256 "$2" --arg commit "$3" --arg tree "$4" \
        --arg arch "$HOST_ARCH" --arg installed_at "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
        '{version:$version, sha256:$sha256, commit:$commit, tree:$tree, architecture:$arch, installed_at:$installed_at}'
}

# ---------------------------------------------------------------- commands ---
cmd_install() {
    need_root
    need_install_tools
    [ ! -e "$STATE_FILE" ] || die "um-monitor-service is already installed ($(state_get installed.version)); use upgrade"
    [ ! -e "$BIN_DEST" ] || die "an unmanaged $BIN_DEST exists; refusing to overwrite it"
    resolve_host
    resolve_pin
    fetch_and_verify_bytes
    verify_release_manifest
    verify_identity
    verify_static_source

    local cutover=""
    if [ -e "$UNIT_DEST" ]; then
        if [ "$CUTOVER_FROM_PYTHON" != 1 ]; then
            die "an existing unmanaged $UNIT_DEST is present (for example the Python Monitor). This installer will not overwrite it implicitly: back it up and remove it, or pass --cutover-from-python to adopt it explicitly (stops it, saves the unit, requires an sboxweb-owned data root)"
        fi
        cutover="python"
    elif [ "$CUTOVER_FROM_PYTHON" = 1 ]; then
        die "--cutover-from-python was given but there is no existing $UNIT_DEST to adopt"
    fi

    ensure_service_user
    ensure_data_dir
    if [ "$cutover" = "python" ]; then
        mkdir -p "$STATE_DIR" || die "could not create $STATE_DIR"
        chmod 0700 "$STATE_DIR" || die "could not protect $STATE_DIR"
        cp -p -- "$UNIT_DEST" "$CUTOVER_UNIT_BACKUP" \
            || die "could not save the existing unit before cutover; nothing was changed"
        if unit_active; then
            log "stopping the existing unmanaged unit for the explicit Python cutover"
            stop_unit || die "could not stop the existing $UNIT_NAME cleanly; cutover aborted before changing files"
        fi
    fi

    apply_release_files || die "could not install the release files"
    state_write "$(installed_json "$VERSION" "$CANDIDATE_SHA" "$IDENTITY_COMMIT" "$IDENTITY_TREE")" "null" "$cutover" \
        || die "could not write install state"
    log "installed files; credentials are NOT written by this installer (kept as they are)"

    if [ "$START_AFTER" = 1 ]; then
        if start_unit && wait_healthy 30; then
            log "singbox-monitor.service active and healthy as the installed Go binary (DARK by default)"
        else
            die "unit did not become healthy as the installed Go binary; inspect journalctl -u $UNIT_NAME"
        fi
    else
        log "installed without starting (--no-start)"
    fi
    if [ "$cutover" = "python" ]; then
        log "cutover from the existing unit complete; its unit file is saved at $CUTOVER_UNIT_BACKUP (manual restore; no Go rollback slot exists)"
    fi
    log "installed um-monitor-service $VERSION"
}

cmd_upgrade() {
    need_root
    need_install_tools
    [ -f "$STATE_FILE" ] || die "um-monitor-service is not installed; use install"
    local cur_ver cur_json new_json cutover cmp
    cur_ver="$(state_get installed.version)"
    [ -n "$cur_ver" ] || die "install state has no installed version"
    cutover="$(state_get cutover_from || true)"
    resolve_host
    resolve_pin
    cmp="$(semver_compare "$VERSION" "$cur_ver")"
    if [ "$cmp" -eq 0 ]; then
        die "version $VERSION is already installed; nothing to upgrade"
    fi
    if [ "$cmp" -lt 0 ]; then
        die "refusing an upgrade to older version $VERSION (installed: $cur_ver; SemVer precedence); use rollback"
    fi
    fetch_and_verify_bytes
    verify_release_manifest
    verify_identity
    verify_static_source

    cur_json="$(jq -c '.installed' "$STATE_FILE")"
    check_release_files "$BIN_DEST" "$RUN_DEST" "$STATIC_DIR" "$UNIT_DEST" \
        || die "current release incomplete; upgrade aborted before stopping the service"
    stop_unit || die "could not stop $UNIT_NAME cleanly; upgrade aborted before changing files"
    if ! save_pending_backup; then
        start_unit || true
        die "could not stage the current release for restore; upgrade aborted before changing files"
    fi
    new_json="$(installed_json "$VERSION" "$CANDIDATE_SHA" "$IDENTITY_COMMIT" "$IDENTITY_TREE")"

    # A failure at ANY step after staging -- writing a file, starting the unit, the
    # health probe -- converges the host back to the previous release, so a failed
    # upgrade never leaves a half-new host and never consumes the rollback slot.
    upgrade_ok=0
    if apply_release_files && start_unit && wait_healthy 30; then
        upgrade_ok=1
    fi
    if [ "$upgrade_ok" = 1 ]; then
        if ! promote_pending_to_previous; then
            log "could not rotate the rollback slot; restoring $cur_ver"
            systemctl stop "$UNIT_NAME" >/dev/null 2>&1 || true
            if restore_pending && start_unit && wait_healthy 30; then
                log "restored and restarted $cur_ver"
                die "upgrade to $VERSION could not record its rollback slot and was rolled back to $cur_ver"
            fi
            die "upgrade to $VERSION failed after start and the restore did not bring $cur_ver back; inspect journalctl -u $UNIT_NAME"
        fi
        if ! state_write "$new_json" "$cur_json" "$cutover"; then
            log "could not record the upgrade state; restoring $cur_ver from the rollback slot"
            systemctl stop "$UNIT_NAME" >/dev/null 2>&1 || true
            if restore_current && start_unit && wait_healthy 30; then
                # The rollback slot now holds the running release's own copy (promotion
                # already happened before the failed state write), so the honest state is
                # "installed=$cur_ver, previous=null". If this write also fails the old
                # state names a previous release that no longer matches the slot; rollback
                # then refuses on the digest guard instead of installing the wrong version.
                state_write "$cur_json" "null" "$cutover" \
                    || log "WARNING: state could not be reconciled; rollback will refuse the stale slot"
                log "restored and restarted $cur_ver"
                die "upgrade to $VERSION was not recorded and was rolled back to $cur_ver"
            fi
            die "upgrade state write failed AND the rollback did not bring $cur_ver back; inspect journalctl -u $UNIT_NAME"
        fi
        log "upgraded $cur_ver -> $VERSION; previous kept for rollback; data root untouched"
        return 0
    fi

    log "upgrade to $VERSION failed; restoring $cur_ver"
    systemctl stop "$UNIT_NAME" >/dev/null 2>&1 || true
    if restore_pending; then
        if start_unit && wait_healthy 30; then
            log "restored and restarted $cur_ver"
            die "upgrade to $VERSION failed and was rolled back to $cur_ver"
        fi
        die "upgrade to $VERSION failed; files restored to $cur_ver but the unit did not become healthy; inspect journalctl -u $UNIT_NAME"
    fi
    die "upgrade to $VERSION failed AND restoring the staged $cur_ver files failed (pending copy kept at $PENDING_DIR); manual repair needed"
}

cmd_rollback() {
    need_root
    need_install_tools
    [ -f "$STATE_FILE" ] || die "not installed: no state file"
    local prev_json prev_ver old_json cutover
    prev_json="$(jq -c '.previous // empty' "$STATE_FILE")"
    if [ -z "$prev_json" ]; then
        if [ "$(state_get cutover_from || true)" = "python" ]; then
            die "no previous release recorded (this install was the Python cutover); rolling back to Python is a manual restore of $CUTOVER_UNIT_BACKUP, not an installer rollback"
        fi
        die "no previous release recorded; nothing to roll back to"
    fi
    prev_ver="$(printf '%s' "$prev_json" | jq -r '.version // empty')"
    [ -n "$prev_ver" ] || die "previous release has no version"
    check_release_files "$BIN_BACKUP" "$RUN_BACKUP" "$STATIC_BACKUP" "$UNIT_BACKUP" \
        || die "previous release incomplete; refusing rollback before stopping the service"
    # The saved slot must BE the release state.json names. If an earlier upgrade started
    # the new release and then failed while rotating the slot or writing state, the
    # `previous` entry can name a release whose backups were already replaced. Restoring
    # that slot would install the WRONG version under the recorded name; refuse instead.
    # (B3-H re-review N1, MINOR.)
    prev_sha="$(printf '%s' "$prev_json" | jq -r '.sha256 // empty')"
    [ -n "$prev_sha" ] || die "previous release record has no sha256; refusing rollback"
    got_prev_sha="$(sha256sum -- "$BIN_BACKUP" | awk '{print $1}')"
    [ "$got_prev_sha" = "$prev_sha" ] || die "the saved previous binary ($got_prev_sha) is not the previous release recorded in state ($prev_ver sha256 $prev_sha): the rollback slot is inconsistent (a failed post-start upgrade step may have rotated it). Refusing to install the wrong version; data and running service are untouched. Re-run an upgrade or install the wanted release to rebuild the slot"
    old_json="$(jq -c '.installed' "$STATE_FILE")"
    cutover="$(state_get cutover_from || true)"
    stop_unit || die "could not stop $UNIT_NAME cleanly; rollback aborted"
    restore_current || die "could not restore the previous files; manual repair needed"
    if ! start_unit || ! wait_healthy 30; then
        die "rollback to $prev_ver did not become healthy as the installed binary; inspect journalctl -u $UNIT_NAME"
    fi
    state_write "$prev_json" "null" "$cutover" || die "rollback healthy but state write failed; inspect $STATE_FILE"
    rm -rf -- "$STATIC_BACKUP" "$PENDING_DIR" "$STATE_DIR/prev-stage"
    rm -f -- "$BIN_BACKUP" "$RUN_BACKUP" "$UNIT_BACKUP"
    log "rolled back to $prev_ver (was $(printf '%s' "$old_json" | jq -r .version)); previous slot consumed"
    log "data root and history database were not touched (schema is never downgraded)"
}

cmd_status() {
    if [ -f "$STATE_FILE" ]; then
        jq '.' "$STATE_FILE"
    else
        log "no install state at $STATE_FILE (not installed by this installer)"
    fi
    if [ -x "$BIN_DEST" ]; then
        log "binary: $("$BIN_DEST" --version 2>&1 || echo "version query failed")"
    else
        log "binary: missing ($BIN_DEST)"
    fi
    log "unit: $(systemctl is-active "$UNIT_NAME" 2>&1 || true) / enabled=$(systemctl is-enabled "$UNIT_NAME" 2>&1 || true)"
    return 0
}

cmd_uninstall() {
    need_root
    need_cmd systemctl
    systemctl disable --now "$UNIT_NAME" >/dev/null 2>&1 || true
    rm -f -- "$UNIT_DEST" "$UNIT_BACKUP"
    systemctl daemon-reload >/dev/null 2>&1 || true
    rm -f -- "$BIN_DEST" "$BIN_BACKUP" "$RUN_DEST" "$RUN_BACKUP"
    rm -rf -- "$STATIC_PARENT"
    rm -rf -- "$STATE_DIR"
    if [ "$PURGE_STATE" = 1 ]; then
        rm -rf -- "$DATA_DIR" "$CONF_DIR"
        log "uninstalled with --purge-state (data root and config removed)"
    else
        log "uninstalled; data root $DATA_DIR and config $CONF_DIR kept"
    fi
}

cleanup() { if [ -n "$WORK" ]; then rm -rf -- "$WORK" || true; fi; return 0; }
trap cleanup EXIT

# ---------------------------------------------------------------- dispatch ---
cmd="${1:-}"
if [ $# -gt 0 ]; then shift; fi
case "$cmd" in
    install|upgrade|rollback|status|uninstall) ;;
    -h|--help|help|"") usage; exit 0 ;;
    *) usage >&2; die "unknown command: $cmd" ;;
esac

while [ $# -gt 0 ]; do
    case "$1" in
        --release-dir) [ $# -ge 2 ] || die "--release-dir needs a value"; RELEASE_DIR="$2"; shift 2 ;;
        --pin-file) [ $# -ge 2 ] || die "--pin-file needs a value"; PIN_FILE="$2"; shift 2 ;;
        --static-source) [ $# -ge 2 ] || die "--static-source needs a value"; STATIC_SOURCE="$2"; shift 2 ;;
        --cutover-from-python) CUTOVER_FROM_PYTHON=1; shift ;;
        --no-start) START_AFTER=0; shift ;;
        --purge-state) PURGE_STATE=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) usage >&2; die "unknown flag: $1" ;;
    esac
done

case "$cmd" in
    install)   cmd_install ;;
    upgrade)   cmd_upgrade ;;
    rollback)  cmd_rollback ;;
    status)    cmd_status ;;
    uninstall) cmd_uninstall ;;
esac