#!/usr/bin/env bash
# install-sbox-cm.sh -- deploy the sbox-cm privileged execution plane (E3 M1).
#
# M1 is NOT an activation. `install` converges the files and the units but
# leaves both units DISABLED and INACTIVE: the default safe state is "capability
# present, management plane closed". Enabling is an explicit, separate action.
#
# Guarantees:
#   * never touches sbconfig_server.json / sing-box / its unit;
#   * never enables or starts the units implicitly;
#   * disabling the plane stops BOTH the socket and the service -- stopping the
#     service alone is NOT enough, because the socket would restart it;
#   * never removes /var/lib/sbox-cm unless --purge-state is given.
#
# Commands:
#   install [--enable]     stage files + units (disabled/inactive by default)
#   enable                 enable --now socket + service (opens the channel)
#   disable                stop + disable socket AND service (closes it)
#   uninstall [--purge-state]
#   status
#   reconcile              run startup reconciliation once, report the result
#
# Fixture/test overrides: SBXCM_PREFIX, SBXCM_LIBEXEC, SBXCM_UNIT_DIR,
# SBXCM_SYSTEMCTL, SBXCM_GROUP, SB_CM_STATE_DIR, SBXCM_DEPLOY_DIR.

set -uo pipefail

DEPLOY_DIR="${SBXCM_DEPLOY_DIR:-$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)}"
SRC_DIR="$(cd -- "$DEPLOY_DIR/.." && pwd)"

# Shared capability contract: ONE source for the sbox-cm unit directory, unit
# names and the libexec file list (also consumed by E3 preflight/rollback).
# Names/paths only -- install/uninstall ordering, fail-closed behavior and
# state policy stay here. The existing fixture override SBXCM_UNIT_DIR is
# preserved; its default now comes from the shared contract.
# shellcheck source=../../lib/sbox-cm-capability.sh
. "$SRC_DIR/../lib/sbox-cm-capability.sh" \
    || { printf '[sbox-cm-deploy] 缺少共享 capability 合同\n' >&2; exit 1; }

PREFIX="${SBXCM_PREFIX:-}"
LIBEXEC="${SBXCM_LIBEXEC:-/usr/local/lib/sbox-cm}"
UNIT_DIR="${SBXCM_UNIT_DIR:-$SBXCM_UNIT_DIR_DEFAULT}"
STATE_DIR="${SB_CM_STATE_DIR:-/var/lib/sbox-cm}"
SYSTEMCTL="${SBXCM_SYSTEMCTL:-systemctl}"
GROUP="${SBXCM_GROUP:-sboxweb}"
SOCKET_UNIT="$SBXCM_SOCKET_UNIT_NAME"
SERVICE_UNIT="$SBXCM_SERVICE_UNIT_NAME"

tgt() { printf '%s%s' "${PREFIX%/}" "$1"; }

warn() { printf '[sbox-cm-deploy] %s\n' "$*" >&2; }
die()  { warn "$*"; exit 1; }

need_file() { [ -f "$1" ] || die "缺少文件: $1"; }

check_public_parent() {
    [ -z "${SBXCM_PREFIX:-}" ] || return 0
    # Root access alone cannot prove that the Monitor user can read the build.
    python3 -I - "$1" <<'PY'
import os, stat, sys
path = os.path.abspath(sys.argv[1])
while True:
    st = os.lstat(path)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o022 or not st.st_mode & 0o001:
        raise SystemExit(1)
    parent = os.path.dirname(path)
    if parent == path:
        break
    path = parent
PY
}

# ------------------------------------------------------------------ install --
render_unit() { # <template> <destination>
    local tmpl="$1" dest="$2" tmp
    need_file "$tmpl"
    mkdir -p -- "$(dirname -- "$dest")" || die "无法创建 unit 目录"
    tmp="$(mktemp "$(dirname -- "$dest")/.sbox-cm-unit.XXXXXX")" || die "无法创建临时 unit"
    sed -e "s|@SBXCM_GROUP@|$GROUP|g" -e "s|@SBXCM_LIBEXEC@|${LIBEXEC%/}|g" \
        "$tmpl" > "$tmp" || { rm -f -- "$tmp"; die "unit 渲染失败: $tmpl"; }
    chmod 0644 "$tmp" || { rm -f -- "$tmp"; die "unit 权限设置失败"; }
    if ! mv -f -- "$tmp" "$dest"; then
        rm -f -- "$tmp"
        die "unit 原子写入失败: $dest"
    fi
}

# ------------------------------------------------------- config engine (Go) --
# um-config-txn performs the config transaction steps. It is installed here, next to the
# worker that calls it, because that is the only tree the privileged side already owns.
#
# It is NEVER built on the target and NEVER fetched from an unverified URL: a production
# host has no Go toolchain, and compiling the code that moves the configuration on the
# machine whose configuration is being moved is not a deployment, it is a hope. The
# artifact comes from the release build (um/scripts/build-release.sh), and it is accepted
# only when its digest and its self-reported version both match what the caller expected.
#
# The caller names THREE things, and all three are required for a real install:
#   SBXCM_UM_CONFIG_TXN          the artifact file
#   SBXCM_UM_CONFIG_TXN_VERSION  the component version it must report
#   SBXCM_UM_CONFIG_TXN_SHA256   the digest it must match
# The digest normally comes from the pinned trust anchor in this repository, not from the
# download: a SHA256SUMS fetched from the same place as the binary proves only that the two
# agree with each other.
#
# A MISSING artifact is FATAL for a real install. The Shell path still exists, but it is a
# rollback and a compatibility oracle now, not the default -- so "installed without an
# engine" would mean a host whose config plane cannot commit anything. Sandbox installs
# (SBXCM_PREFIX) keep the old non-fatal behaviour: there is no worker there to break, and
# the packaging suite provisions the engine itself.
#
# What is fatal in BOTH cases is installing a binary that cannot be identified, so every
# identity check below refuses instead of warning.
install_config_engine() { # <dest_libexec>
    local dest="$1" src="${SBXCM_UM_CONFIG_TXN:-}" want_version="${SBXCM_UM_CONFIG_TXN_VERSION:-}"
    local want_sha="${SBXCM_UM_CONFIG_TXN_SHA256:-}" got_version="" got_sha="" staged prev
    local staged_sha="" staged_version="" rollback_done=false

    if [ -z "$src" ] && [ -f "$SRC_DIR/um-config-txn" ]; then
        src="$SRC_DIR/um-config-txn"
    fi
    if [ -z "$src" ]; then
        if [ -n "${SBXCM_PREFIX:-}" ]; then
            warn "未提供 um-config-txn artifact（SBXCM_UM_CONFIG_TXN），配置引擎未安装"
            warn "  沙箱安装：无 worker 受影响"
            return 0
        fi
        # A real host is left WITHOUT the engine by this path, and the library that is
        # installed after it defaults to `go` with no fallback. So this is not a warning.
        die "生产安装必须提供 um-config-txn artifact（SBXCM_UM_CONFIG_TXN）；拒绝安装没有配置引擎的部署"
    fi

    # ---------------------------------------------------------------------------
    # ORDER MATTERS, AND THIS IS THE ORDER.
    #
    # An earlier version ran `"$src" version` before hashing the artifact. That
    # executed an UNVERIFIED binary -- whichever bytes happened to be at that path
    # -- as root, and read a self-report from those bytes to decide whether to
    # trust them. The digest check came afterwards, so the only thing it could
    # prove was that the binary had already run.
    #
    # The sequence below never executes a byte that has not passed the trusted
    # digest, and the version self-report is only consulted on the STAGED COPY,
    # after the copy has been hashed against the expected digest. If the trusted
    # digest is wrong the artifact is rejected with the binary never invoked.
    #
    #   1. read the expected version and digest from the caller
    #   2. prove the SOURCE is a regular, non-symlink file
    #   3. hash the SOURCE and compare to the expected digest
    #   4. copy to a protected staging path inside the destination
    #   5. hash the STAGED copy and compare again
    #   6. ONLY NOW run `version` on the staged copy
    #   7. compare the reported version and architecture
    #   8. atomically rename over the installed path, keeping .prev
    #   9. re-hash the installed file
    #  10. on any failure after the rename, restore .prev
    # ---------------------------------------------------------------------------

    # (2) The source has to be a file this process can reason about. A symlink could
    # be re-pointed between the hash and the copy; an executable bit on something that
    # is not a regular file is not an artifact.
    [ -f "$src" ] && [ ! -L "$src" ] || die "配置引擎 artifact 不是普通文件: $src"

    # (3) Digest of the SOURCE, before anything is copied or executed.
    got_sha="$(sha256sum -- "$src" 2>/dev/null | awk '{print $1}')"
    [ -n "$got_sha" ] || die "无法计算配置引擎 artifact 摘要（拒绝安装）"
    if [ -n "$want_sha" ]; then
        [ "$got_sha" = "$want_sha" ] \
            || die "配置引擎 artifact 摘要不匹配（期望 $want_sha，实际 $got_sha）"
    elif [ -z "${SBXCM_PREFIX:-}" ]; then
        # A real install has no way to prove the artifact is the published one without a
        # digest, and "we installed whatever was on disk" is how an unverified binary
        # becomes a privileged component. Sandbox installs (SBXCM_PREFIX) are exempt
        # because there is nothing to protect and no published artifact to compare to.
        #
        # This is the ONE exemption, and it is keyed on the sandbox prefix existing --
        # not on a separate flag. Production installs set no prefix, so the requirement
        # cannot be dropped by setting a variable to empty.
        die "生产安装必须提供 SBXCM_UM_CONFIG_TXN_SHA256（拒绝安装未校验的二进制）"
    fi

    # (4) Stage INSIDE the target directory so the final step is a rename on one
    # filesystem, at a mode the worker can execute.
    staged="$dest/.um-config-txn.stage.$$"
    prev="$dest/um-config-txn.prev"
    install -m 0755 -- "$src" "$staged" || die "暂存配置引擎失败"

    # (5) The staged copy's digest is checked BEFORE it is executed. It should equal
    # $got_sha by construction; the check exists because "should" is what a full disk
    # or a filesystem that mangled the copy breaks.
    staged_sha="$(sha256sum -- "$staged" 2>/dev/null | awk '{print $1}')"
    if [ "$staged_sha" != "$got_sha" ]; then
        rm -f -- "$staged"
        die "暂存副本与 artifact 摘要不一致（拒绝安装，二进制未执行）"
    fi

    # (6)+(7) The staged copy has now been hashed against the trusted digest, so it is
    # the artifact the caller pinned. Running it to read a version is safe: these are the
    # bytes the digest describes. The version is a CONTRACT with the release manifest,
    # so a mismatch means the manifest and the artifact disagree about what was built.
    staged_version="$("$staged" version 2>/dev/null | awk '{print $1}')"
    if [ -z "$staged_version" ]; then
        rm -f -- "$staged"
        die "配置引擎 artifact 无法报告版本（拒绝安装）"
    fi
    if [ "$staged_version" = "dev" ]; then
        rm -f -- "$staged"
        die "配置引擎 artifact 版本为 dev（本地构建，不可部署）"
    fi
    if [ -n "$want_version" ] && [ "$staged_version" != "$want_version" ]; then
        rm -f -- "$staged"
        die "配置引擎版本不匹配（期望 $want_version，实际 $staged_version）"
    fi
    got_version="$staged_version"

    # The architecture is reported on the same line and compared to the host, so an
    # amd64 artifact cannot be installed on an arm64 host and fail at the first commit
    # with an unrelated error.
    #
    # The OS half is compared only on Linux, where the product is deployed. This script
    # is also exercised on a CI sandbox whose `uname -s` reports MINGW64_NT-10.0, which
    # is not a target this product ships; refusing on that string would fail for a
    # reason unrelated to the artifact. The MACHINE half is compared everywhere, because
    # it is the half that makes a binary unrunnable.
    local art_target="" host_os="" host_machine=""
    art_target="$("$staged" version 2>/dev/null | awk '{print $2}')"
    case "$(uname -s)" in
        Linux) host_os=linux ;;
        Darwin) host_os=darwin ;;
        MINGW*|MSYS*|CYGWIN*) host_os=windows ;;
        *) host_os="" ;;
    esac
    case "$(uname -m)" in
        x86_64|amd64) host_machine=amd64 ;;
        aarch64|arm64) host_machine=arm64 ;;
        *) host_machine="$(uname -m)" ;;
    esac
    if [ -n "$art_target" ] && [ -n "$host_machine" ]; then
        case "$art_target" in
            */"$host_machine") ;;
            *)
                rm -f -- "$staged"
                die "配置引擎架构不匹配（artifact $art_target，主机 $host_os/$host_machine，拒绝安装）"
                ;;
        esac
        if [ "$host_os" = "linux" ] && [ "$art_target" != "linux/$host_machine" ]; then
            rm -f -- "$staged"
            die "配置引擎架构不匹配（artifact $art_target，主机 linux/$host_machine，拒绝安装）"
        fi
    fi

    # (8) Keep the previous binary so an upgrade can be undone without a rebuild.
    if [ -f "$dest/um-config-txn" ] && [ ! -L "$dest/um-config-txn" ]; then
        cp -p -- "$dest/um-config-txn" "$prev" 2>/dev/null \
            || { rm -f -- "$staged"; die "无法保留上一版配置引擎（拒绝升级）"; }
    fi
    if ! mv -f -- "$staged" "$dest/um-config-txn"; then
        rm -f -- "$staged"
        die "原子替换配置引擎失败（旧版本未被替换）"
    fi

    # (9) Post-move re-check, while .prev is still on disk to restore from. A rename
    # that landed on a different inode, or a filesystem that did something other than
    # rename(2) promises, is caught here.
    #
    # (10) The rollback is verified rather than attempted: a failed restore must say so,
    # because "we rolled back" and "we tried to roll back" are different states and the
    # operator acts differently on each.
    if [ "$(sha256sum -- "$dest/um-config-txn" 2>/dev/null | awk '{print $1}')" != "$got_sha" ]; then
        if [ -f "$prev" ]; then
            if mv -f -- "$prev" "$dest/um-config-txn"; then
                rollback_done=true
                warn "配置引擎摘要校验失败，已回滚到上一版"
            else
                warn "配置引擎摘要校验失败，且回滚失败（请人工恢复 $prev）"
            fi
        else
            rm -f -- "$dest/um-config-txn"
        fi
        if [ "$rollback_done" = "true" ]; then
            die "配置引擎安装后摘要校验失败（已回滚到上一版）"
        fi
        die "配置引擎安装后摘要校验失败（未能回滚，需人工介入）"
    fi
    warn "配置引擎已安装: $dest/um-config-txn ($got_version)"
    return 0
}

cmd_install() {

    local enable_now=0
    while (($# > 0)); do
        case "$1" in
            --enable) enable_now=1 ;;
            *) die "未知参数: $1" ;;
        esac
        shift
    done

    local dest_libexec dest_units
    dest_libexec="$(tgt "$LIBEXEC")"
    dest_units="$(tgt "$UNIT_DIR")"

    need_file "$SRC_DIR/sbox-cm"
    need_file "$SRC_DIR/sbox-cm-ops"
    need_file "$SRC_DIR/p6_provision.py"
    need_file "$SRC_DIR/p6_ingress.py"
    need_file "$SRC_DIR/p6_bundle.py"
    need_file "$SRC_DIR/../monitor-v2/p6_artifact.py"
    need_file "$SRC_DIR/../monitor-v2/p6_distribution.py"
    need_file "$SRC_DIR/../tools/publish-p6-windows.py"
    need_file "$SRC_DIR/../tools/build-p6-artifact.py"
    need_file "$SRC_DIR/../lib/client-management.sh"
    need_file "$SRC_DIR/../lib/sbox-cm-state.sh"

    mkdir -p -- "$dest_libexec/lib" "$dest_units" "$STATE_DIR" || die "无法创建目标目录"
    chmod 0700 -- "$STATE_DIR" 2>/dev/null || true
    # Fail-closed ownership (E3 M1 review B8): a pre-existing state directory
    # owned by anyone else must never keep that owner (the ledger/audit are
    # root-only). Real installs run as root; sandboxed test prefixes skip this.
    if [ -z "${SBXCM_PREFIX:-}" ] && [ "$(id -u 2>/dev/null)" = "0" ]; then
        chown root:root "$STATE_DIR" 2>/dev/null \
            || die "无法将状态目录 chown 为 root:root（fail-closed）"
        [ "$(stat -c '%u %g' "$STATE_DIR" 2>/dev/null)" = "0 0" ] \
            || die "状态目录所有权不是 root:root（fail-closed）"
    fi

    install -m 0755 "$SRC_DIR/sbox-cm" "$dest_libexec/sbox-cm" || die "安装 sbox-cm 失败"
    install -m 0755 "$SRC_DIR/sbox-cm-ops" "$dest_libexec/sbox-cm-ops" || die "安装 sbox-cm-ops 失败"
    install -m 0644 "$SRC_DIR/p6_provision.py" "$dest_libexec/p6_provision.py" || die "安装 P6 lifecycle worker 失败"
    install -m 0644 "$SRC_DIR/p6_ingress.py" "$dest_libexec/p6_ingress.py" || die "安装 P6 ingress worker 失败"
    install -m 0644 "$SRC_DIR/p6_bundle.py" "$dest_libexec/p6_bundle.py" || die "安装 P6 bundle worker 失败"
    install -m 0644 "$SRC_DIR/../monitor-v2/p6_distribution.py" "$dest_libexec/p6_distribution.py" || die "安装 Windows distribution validator 失败"
    install -m 0644 "$SRC_DIR/../tools/publish-p6-windows.py" "$dest_libexec/publish-p6-windows.py" || die "安装 Windows distribution publisher 失败"
    install -m 0644 "$SRC_DIR/../monitor-v2/p6_artifact.py" "$dest_libexec/p6_artifact.py" || die "安装 P6 artifact validator 失败"
    # Public generic code only. No device/YAML/key is ever written here.
    # During a two-file upgrade a mismatched digest refuses export; no stale
    # credential ZIP is cached. All new builder failures are explicit.
    # Public generic code must not live below the 0700 privileged helper.
    # Preserve helper/ledger permissions; publish one shared read-only artifact.
    local artifact_parent artifact_dir artifact_stage
    artifact_parent="$(tgt /usr/local/share)"
    artifact_dir="$artifact_parent/sbox-p6-artifact"
    if [ -e "$artifact_parent" ] || [ -L "$artifact_parent" ]; then
        [ -d "$artifact_parent" ] && [ ! -L "$artifact_parent" ] || die "P6 public parent 不安全"
    else
        mkdir -m 0755 "$artifact_parent" || die "无法创建 P6 public parent"
    fi
    check_public_parent "$artifact_parent" || die "P6 public parent ownership/mode 不安全"
    if [ -e "$artifact_dir" ] || [ -L "$artifact_dir" ]; then
        [ -d "$artifact_dir" ] && [ ! -L "$artifact_dir" ] || die "P6 artifact 目录不安全"
        if [ -z "${SBXCM_PREFIX:-}" ]; then
            [ "$(stat -c '%u %g %a' "$artifact_dir")" = "0 0 755" ] || die "P6 artifact 目录权限不安全"
        fi
    else
        mkdir -m 0755 "$artifact_dir" || die "无法创建 P6 artifact 目录"
    fi
    artifact_stage="$(mktemp -d "$artifact_parent/.p6-artifact.XXXXXX")" || die "无法暂存 P6 artifact"
    if ! python3 -I "$SRC_DIR/../tools/build-p6-artifact.py" "$artifact_stage"; then
        rm -r -- "$artifact_stage"
        die "P6 artifact 生成失败"
    fi
    for artifact_name in p6-agent.pyz artifact.json; do
        if [ -e "$artifact_dir/$artifact_name" ] || [ -L "$artifact_dir/$artifact_name" ]; then
            [ -f "$artifact_dir/$artifact_name" ] && [ ! -L "$artifact_dir/$artifact_name" ] || die "P6 artifact 文件不安全"
            if [ -z "${SBXCM_PREFIX:-}" ]; then
                [ "$(stat -c '%u %g %a %h' "$artifact_dir/$artifact_name")" = "0 0 644 1" ] || die "P6 artifact 文件权限不安全"
            fi
        fi
        chmod 0644 "$artifact_stage/$artifact_name" || die "P6 artifact 权限设置失败"
        mv -f -- "$artifact_stage/$artifact_name" "$artifact_dir/$artifact_name" || die "P6 artifact 发布失败"
    done
    rmdir -- "$artifact_stage" || die "P6 artifact 暂存清理失败"
    # ORDER IS THE SAFETY ARGUMENT, on two levels.
    #
    # 1. The engine goes in BEFORE the shared library that makes `go` the default. The
    #    library's `cm_config_engine_mode` now returns `go` when SB_CONFIG_ENGINE is unset,
    #    and there is deliberately no fallback to the Shell path. So a host that has the
    #    library but not the binary does not degrade to the old behaviour -- it stops
    #    committing configuration entirely. Installing the library first would create
    #    exactly that state for the duration of the install, and permanently if the engine
    #    step then failed.
    #
    # 2. If the engine cannot be installed, this script exits BEFORE overwriting the
    #    library. On an upgrade that leaves the previous library -- and its previous
    #    default -- in place; on a fresh install it leaves no library at all, which is a
    #    worker that refuses to start rather than a worker that quietly runs the engine
    #    nobody installed.
    install_config_engine "$dest_libexec"
    install -m 0644 "$SRC_DIR/../lib/client-management.sh" \
        "$dest_libexec/lib/client-management.sh" || die "安装共享库失败"
    install -m 0644 "$SRC_DIR/../lib/sbox-cm-state.sh" \
        "$dest_libexec/lib/sbox-cm-state.sh" || die "安装状态库失败"
    # The shared descriptor is the authoritative capability set: fail closed if
    # the installed tree and the shared list ever diverge.
    local rel
    for rel in "${SBXCM_LIBEXEC_FILE_LIST[@]}"; do
        [ -f "$dest_libexec/$rel" ] || die "安装后 capability 文件缺失: $rel"
    done

    render_unit "$DEPLOY_DIR/sbox-cm.socket.in" "$dest_units/$SOCKET_UNIT"
    render_unit "$DEPLOY_DIR/sbox-cm.service.in" "$dest_units/$SERVICE_UNIT"

    "$SYSTEMCTL" daemon-reload >/dev/null 2>&1 || warn "daemon-reload 失败"

    warn "已安装（units 默认 disabled + inactive：默认安全态，管理面未开启）"
    warn "  libexec : $dest_libexec"
    warn "  units   : $dest_units/$SOCKET_UNIT, $dest_units/$SERVICE_UNIT"
    warn "  state   : $STATE_DIR"
    if [ "$enable_now" = "1" ]; then
        cmd_enable
    fi
    return 0
}

# ------------------------------------------------------------------- enable --
# Enablement is SOCKET-ONLY. The service unit carries no independent enable
# requirement: systemd pulls it up on the first accepted connection, which keeps
# boot-time surface at "a listening socket, not a running root daemon". An
# operator MAY additionally `systemctl enable sbox-cm.service` as an explicit,
# documented opt-in (the unit keeps its [Install] section for that), but this
# script never does it.
cmd_enable() {
    "$SYSTEMCTL" enable --now "$SOCKET_UNIT" >/dev/null 2>&1 \
        || die "enable 失败（$SOCKET_UNIT）"
    warn "privileged plane 已开启（$SOCKET_UNIT enabled/active；service 由 socket activation 按需拉起）"
    return 0
}

# ------------------------------------------------------------------ disable --
# Stopping the SERVICE alone does not close the plane: the socket would start it
# again on the next connection. Rollback order is therefore:
#     stop socket -> stop service -> disable socket -> disable service (iff it
#     was enabled) -- so a disabled plane cannot be re-armed by anything.
cmd_disable() {
    local rc=0 svc_enabled
    svc_enabled="$("$SYSTEMCTL" is-enabled "$SERVICE_UNIT" 2>/dev/null || true)"
    "$SYSTEMCTL" stop "$SOCKET_UNIT"    >/dev/null 2>&1 || rc=1
    "$SYSTEMCTL" stop "$SERVICE_UNIT"   >/dev/null 2>&1 || rc=1
    "$SYSTEMCTL" disable "$SOCKET_UNIT" >/dev/null 2>&1 || rc=1
    if [ "$svc_enabled" = "enabled" ]; then
        "$SYSTEMCTL" disable "$SERVICE_UNIT" >/dev/null 2>&1 || rc=1
    fi
    [ "$rc" = "0" ] || die "disable 未完全成功：请人工检查 $SOCKET_UNIT / $SERVICE_UNIT"
    warn "privileged plane 已关闭（socket + service stopped；socket 已 disable）"
    return 0
}

# ---------------------------------------------------------------- uninstall --
cmd_uninstall() {
    local purge_state=0
    while (($# > 0)); do
        case "$1" in
            --purge-state) purge_state=1 ;;
            *) die "未知参数: $1" ;;
        esac
        shift
    done

    # Remove only these two public, generic files. Never remove share itself
    # or follow a substituted directory/file; credentials are elsewhere.
    local artifact_dir artifact_name
    artifact_dir="$(tgt /usr/local/share)/sbox-p6-artifact"
    if [ -e "$artifact_dir" ] || [ -L "$artifact_dir" ]; then
        check_public_parent "$(dirname -- "$artifact_dir")" || die "P6 public parent ownership/mode 不安全"
        [ -d "$artifact_dir" ] && [ ! -L "$artifact_dir" ] || die "P6 artifact 目录不安全，拒绝卸载"
        if [ -z "${SBXCM_PREFIX:-}" ]; then
            [ "$(stat -c '%u %g %a' "$artifact_dir")" = "0 0 755" ] || die "P6 artifact 目录权限不安全"
        fi
        for artifact_name in p6-agent.pyz artifact.json; do
            if [ -e "$artifact_dir/$artifact_name" ] || [ -L "$artifact_dir/$artifact_name" ]; then
                [ -f "$artifact_dir/$artifact_name" ] && [ ! -L "$artifact_dir/$artifact_name" ] || die "P6 artifact 文件不安全"
                if [ -z "${SBXCM_PREFIX:-}" ]; then
                    [ "$(stat -c '%u %g %a %h' "$artifact_dir/$artifact_name")" = "0 0 644 1" ] || die "P6 artifact 文件权限不安全"
                fi
            fi
        done
    fi

    cmd_disable || warn "disable 未完全成功，继续卸载"

    local dest_libexec dest_units
    dest_libexec="$(tgt "$LIBEXEC")"
    dest_units="$(tgt "$UNIT_DIR")"

    case "$dest_libexec" in
        ""|"/") die "拒绝删除空路径（fail-closed）" ;;
    esac

    rm -f -- "$dest_units/$SOCKET_UNIT" "$dest_units/$SERVICE_UNIT" 2>/dev/null || true
    rm -rf -- "$dest_libexec" 2>/dev/null || die "删除 $dest_libexec 失败"
    if [ -d "$artifact_dir" ]; then
        rm -f -- "$artifact_dir/p6-agent.pyz" "$artifact_dir/artifact.json" || die "删除 P6 generic artifact 失败"
        rmdir -- "$artifact_dir" 2>/dev/null || warn "保留包含其他文件的 P6 artifact 目录"
    fi
    "$SYSTEMCTL" daemon-reload >/dev/null 2>&1 || warn "daemon-reload 失败"

    if [ "$purge_state" = "1" ]; then
        case "$STATE_DIR" in
            ""|"/") die "拒绝删除空状态路径（fail-closed）" ;;
        esac
        rm -rf -- "$STATE_DIR" 2>/dev/null || die "删除 $STATE_DIR 失败"
        warn "已删除运行时状态: $STATE_DIR"
    else
        warn "保留运行时状态（ledger/journal/audit/marker）: $STATE_DIR"
    fi
    warn "sbox-cm 已卸载"
    return 0
}

# ------------------------------------------------------------------- status --
# Read-ONLY. This is the deployment/operator CLI status, NOT the RPC
# management.status. Neither of them may trigger reconciliation or any repair:
# reconciliation runs exactly once, in the daemon's startup path, before the
# first request is served. Here we only surface the durable reconcile state.
cmd_status() {
    printf 'libexec      : %s\n' "$(tgt "$LIBEXEC")"
    printf 'socket unit  : %s\n' "$(tgt "$UNIT_DIR")/$SOCKET_UNIT"
    printf 'service unit : %s\n' "$(tgt "$UNIT_DIR")/$SERVICE_UNIT"
    printf 'state dir    : %s\n' "$STATE_DIR"
    if [ -f "$STATE_DIR/degraded.json" ]; then
        printf 'reconcile    : %s\n' \
            "$(jq -r '.reconcile // "manual_intervention"' "$STATE_DIR/degraded.json" 2>/dev/null || printf manual_intervention)"
        warn "helper 处于 degraded：状态无法被证明安全，需 root 修复后手动 reconcile"
    else
        printf 'reconcile    : clean\n'
    fi
    local unit state
    for unit in "$SOCKET_UNIT" "$SERVICE_UNIT"; do
        state="$("$SYSTEMCTL" is-active "$unit" 2>/dev/null || true)"
        printf '%-13s: active=%s' "$unit" "${state:-unknown}"
        state="$("$SYSTEMCTL" is-enabled "$unit" 2>/dev/null || true)"
        printf ' enabled=%s\n' "${state:-unknown}"
    done
    return 0
}

# ---------------------------------------------------------------- reconcile --
cmd_reconcile() {
    local dest_libexec
    dest_libexec="$(tgt "$LIBEXEC")"
    [ -x "$dest_libexec/sbox-cm" ] || die "未安装: $dest_libexec/sbox-cm"
    exec "$dest_libexec/sbox-cm" reconcile
}

# ------------------------------------------------------------------ recover --
# active_stale recovery: the ONLY sanctioned path is this root CLI. Operators
# must never hand-delete the marker file.
cmd_recover() {
    local dest_libexec
    dest_libexec="$(tgt "$LIBEXEC")"
    [ -x "$dest_libexec/sbox-cm" ] || die "未安装: $dest_libexec/sbox-cm"
    warn "root recovery: mgmt-deactivate（删除激活标记并写审计；不手工 rm 标记文件）"
    exec "$dest_libexec/sbox-cm" mgmt-deactivate
}

usage() {
    cat <<'EOF'
用法: install-sbox-cm.sh <command> [flags]
  install [--enable]          部署文件与 units（默认 disabled/inactive）
  enable                      开启特权通道（socket + service）
  disable                     关闭特权通道（socket + service 同时停止并 disable）
  uninstall [--purge-state]   卸载（默认保留运行时状态）
  status                      路径 + 单元状态
  reconcile                   运行一次启动调和
  recover                     active_stale 恢复（root CLI mgmt-deactivate）
EOF
}

main() {
    local cmd="${1:-}"
    [ -n "$cmd" ] || { usage; exit 1; }
    shift
    case "$cmd" in
        install)   cmd_install "$@" ;;
        enable)    cmd_enable ;;
        disable)   cmd_disable ;;
        uninstall) cmd_uninstall "$@" ;;
        status)    cmd_status ;;
        reconcile) cmd_reconcile ;;
        recover)   cmd_recover ;;
        -h|--help) usage ;;
        *) usage; die "未知命令: $cmd" ;;
    esac
}

main "$@"
