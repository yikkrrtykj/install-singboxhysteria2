# shellcheck shell=bash
# Shared fixture: give a suite the config engine the product now DEFAULTS to.
#
# WHY THIS EXISTS. UM-G1 §7 made `go` the default backend and removed the Shell fallback, so
# every suite that drives a real install or a real worker now drives the Go engine whether it
# meant to or not. Without a binary those suites fail at the first transaction, and the
# tempting repair is to set SB_CONFIG_ENGINE=shell in each of them -- which would quietly turn
# a growing part of the matrix back into coverage of an implementation the product no longer
# uses by default. So the fixture provides an engine instead: what the suites exercise is then
# the shipped path.
#
# WHAT IT IS NOT. It is not a published artifact and must never be described as one: it is a
# local build of the current tree, which is exactly what a compatibility suite needs and
# exactly what an acceptance test of a RELEASE must not substitute for. Release acceptance
# uses the published candidate and its pinned digest (see the packaging suite).
#
# Usage:
#   . "$HERE/lib/config-engine-fixture.sh"     # defines the functions
#   require_config_engine                      # builds once, exports SB_UM_CONFIG_TXN
#
# The build is cached per (repository, go version) inside the caller's TMP so a suite that
# sources this early is not paying for it twice, and it is never written into the repository.

# Build (once) and export SB_UM_CONFIG_TXN. Returns non-zero with a message when the engine
# cannot be produced: callers decide whether that is a SKIP or a FAIL. A suite whose SUBJECT
# is the transaction must treat it as FAIL -- skipping there would report a green lane for
# behaviour that never ran.
# Can this directory actually EXECUTE a file? A directory can be mounted noexec, in which
# case a build into it succeeds and every later execution fails with EACCES -- which reads
# as "the binary is broken" rather than "the directory forbids running anything".
probe_exec_dir() { # <dir>
    local dir="$1" probe
    probe="$dir/.exec-probe.$$"
    printf '#!/bin/sh\nexit 0\n' > "$probe" 2>/dev/null || return 1
    chmod 0755 "$probe" 2>/dev/null || { rm -f "$probe" 2>/dev/null; return 1; }
    if "$probe" >/dev/null 2>&1; then
        rm -f "$probe" 2>/dev/null
        return 0
    fi
    rm -f "$probe" 2>/dev/null
    return 1
}

require_config_engine() {
    local root="$1" dest="$2" cached="" builddir=""

    if [ -n "${SB_UM_CONFIG_TXN:-}" ] && [ -x "${SB_UM_CONFIG_TXN}" ]; then
        return 0
    fi

    if ! command -v go >/dev/null 2>&1; then
        printf '  (no Go toolchain: the config engine the worker defaults to cannot be built)\n' >&2
        return 1
    fi

    # mkdir can fail silently as non-root when the caller's destination is under /run, and a
    # silent failure here reads downstream as "the engine could not be built" -- naming the
    # compiler when the real cause is a directory this process may not create. Say which.
    if ! mkdir -p "$dest" 2>/dev/null; then
        printf '  (cannot create the engine directory %s -- check ownership/permissions)\n' "$dest" >&2
        return 1
    fi

    # THE DESTINATION IS A REQUEST, NOT A PROMISE. The binary is executed here (version) and
    # by every caller, so the directory it is built into must be able to execute files. Four
    # suites ask for a path under /run, and runner images mount /run noexec -- measured on
    # ubuntu-24.04, where the build succeeded and the first execution failed with EACCES,
    # which reads downstream as "the engine is broken". Refusing the suite over a directory
    # choice the fixture itself made is the wrong answer, so the build moves to a scratch
    # directory instead. The note stays on stderr: a suite that silently built somewhere
    # else would hide a destination that no longer works.
    builddir="$dest"
    if ! probe_exec_dir "$dest"; then
        printf '  (engine directory %s cannot execute files; building in a scratch directory instead)\n' "$dest" >&2
        builddir="$(mktemp -d 2>/dev/null)" || builddir=""
        if [ -z "$builddir" ]; then
            printf '  (cannot create a scratch directory for the engine build)\n' >&2
            return 1
        fi
        if ! probe_exec_dir "$builddir"; then
            printf '  (scratch directory %s cannot execute files either -- noexec system temp?)\n' "$builddir" >&2
            return 1
        fi
    fi
    cached="$builddir/um-config-txn"
    # Rebuild only when the source tree is newer than the cached binary, so a suite that
    # sources this in several places does not pay for the build repeatedly. `-trimpath` keeps
    # the local path out of the binary; the version is a fixture value, never "dev", because
    # an installed engine reporting "dev" is refused on purpose.
    if [ -x "$cached" ] && [ -z "$(find "$root/um" -newer "$cached" -name '*.go' -print -quit 2>/dev/null)" ]; then
        SB_UM_CONFIG_TXN="$cached"
        export SB_UM_CONFIG_TXN
        return 0
    fi

    # Keep the build's own stderr: a discarded compile error turns "the fixture could not
    # build the engine" into a message that names no cause, and the next person has to
    # reproduce the whole lane to learn what the compiler said. The log is a mktemp file,
    # not a path under $dest, so a read-only destination cannot hide the reason it failed.
    # (mktemp with no template uses the system temp dir, which is what this needs and what
    # the scratch-hygiene gate in tests.yml expects a suite to do.)
    local blog="" build_rc=0
    blog="$(mktemp 2>/dev/null)" || blog=""
    if [ -n "$blog" ]; then
        ( cd "$root/um" && go build -trimpath \
            -ldflags "-s -w -X main.version=0.0.0-fixture" \
            -o "$cached" ./cmd/um-config-txn ) 2> "$blog" || build_rc=$?
    else
        ( cd "$root/um" && go build -trimpath \
            -ldflags "-s -w -X main.version=0.0.0-fixture" \
            -o "$cached" ./cmd/um-config-txn ) 2>/dev/null || build_rc=$?
    fi
    if [ "$build_rc" -ne 0 ]; then
        printf '  (the config engine failed to build; compiler said:\n' >&2
        [ -n "$blog" ] && sed 's/^/     /' "$blog" >&2 2>/dev/null
        printf '  )\n' >&2
        [ -n "$blog" ] && rm -f "$blog" 2>/dev/null
        return 1
    fi
    [ -n "$blog" ] && rm -f "$blog" 2>/dev/null
    # A build that reported success but produced nothing runnable is its own failure mode,
    # and it is not the same one as "the compiler failed": say which happened.
    if [ ! -x "$cached" ]; then
        printf '  (the engine build reported success but %s is not executable)\n' "$cached" >&2
        return 1
    fi
    SB_UM_CONFIG_TXN="$cached"
    export SB_UM_CONFIG_TXN
    return 0
}

# The digest and version an install step must pin for a LOCAL fixture build. Reading them
# from the built bytes is the correct trust model here (the caller pinned these bytes), and
# it is NOT how a release install works -- that one reads the reviewed pin file, because its
# artifact arrives from a network the pin file is independent of.
config_engine_fixture_sha() { sha256sum -- "${SB_UM_CONFIG_TXN:?}" 2>/dev/null | awk '{print $1}'; }
config_engine_fixture_version() { "${SB_UM_CONFIG_TXN:?}" version 2>/dev/null | awk '{print $1}'; }

# Build the engine and export the three values a REAL installer needs, then leave them in
# the environment. Callers that run `install-sbox-cm.sh install` for real call this once
# and then install; without it the production-strict installer refuses, because UM-G1 §7
# made the engine part of what installing means and removed the Shell fallback.
#
# Returns non-zero when a toolchain or a successful build is missing, so the caller can
# fail with a message that names the cause instead of reporting a broken installer.
require_config_engine_for_install() { # <repo-root> <destination-dir>
    local root="$1" dest="$2" staged=""
    require_config_engine "$root" "$dest" || return 1
    # Follow the build rather than assuming it landed in $dest: when that directory cannot
    # execute files the fixture builds in a scratch directory instead, and the installer
    # must be pointed at the bytes that actually exist.
    staged="${SB_UM_CONFIG_TXN:-}"
    [ -n "$staged" ] || staged="$dest/um-config-txn"
    SBXCM_UM_CONFIG_TXN="$staged"
    SBXCM_UM_CONFIG_TXN_SHA256="$(config_engine_fixture_sha)" || return 1
    SBXCM_UM_CONFIG_TXN_VERSION="$(config_engine_fixture_version)" || return 1
    [ -n "$SBXCM_UM_CONFIG_TXN_SHA256" ] && [ -n "$SBXCM_UM_CONFIG_TXN_VERSION" ] || return 1
    export SBXCM_UM_CONFIG_TXN SBXCM_UM_CONFIG_TXN_SHA256 SBXCM_UM_CONFIG_TXN_VERSION
    return 0
}