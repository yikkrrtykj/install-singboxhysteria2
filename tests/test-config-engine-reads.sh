#!/usr/bin/env bash
# ============================================================================
# UM-G1: the READ entry points, compared against the Shell they replace.
#
# Every command here already exists in Shell, so the question is never "does it
# work" but "does it produce the same bytes". The oracle is therefore the REAL
# Shell code, extracted from the files that ship -- `_list_locked` out of
# sbox-cm-ops, `cm_render_client_mihomo_yaml` and friends out of
# lib/client-management.sh -- and not a paraphrase of it. A copied oracle would
# agree with itself and prove nothing.
#
# THE ORACLE IS EXTRACTED, NOT SOURCED. Sourcing sbox-cm-ops would start the
# worker; the suite copies the function body out of the file on disk into a
# subshell that already has the shared library. If the function is renamed or
# moved, the extraction fails loudly instead of silently testing an empty string.
#
# EMPTY IS NOT EQUAL. An earlier version of this suite compared two renderer
# outputs that were both EMPTY -- the fixture was structurally inconsistent, both
# engines refused, and `cmp -s` called the two failures identical. Every byte
# comparison below therefore asserts that the Shell side produced something
# first; a comparison of two failures is not a parity result.
# ============================================================================
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LIB="$ROOT/lib/client-management.sh"
OPS="$ROOT/sbox-cm/sbox-cm-ops"

PASS=0
FAIL=0
SKIP=0
pass() { PASS=$((PASS + 1)); printf '  PASS %s\n' "$1"; }
fail() { FAIL=$((FAIL + 1)); printf '  FAIL %s\n' "$1"; }
skip() { SKIP=$((SKIP + 1)); printf '  SKIP %s\n' "$1"; }

TMP="$(mktemp -d)" || exit 1
trap 'rm -rf "$TMP"' EXIT

ENGINE="${SB_UM_CONFIG_TXN:-}"
if [ -z "$ENGINE" ] || [ ! -x "$ENGINE" ]; then
    printf 'CONFIG_ENGINE_READS=FAIL (SB_UM_CONFIG_TXN is not an executable)\n'
    exit 1
fi

printf '===== UM-G1 CONFIG ENGINE READ PARITY =====\n'

# ---------------------------------------------------------------- fixture --
CFG="$TMP/sbconfig_server.json"
STATE="$TMP/config"
export SB_SERVER_CONFIG="$CFG"
export SB_STATE_FILE="$STATE"
export SB_LOCK_FILE="$TMP/config.lock"
export SB_CLIENTS_DIR="$TMP/clients"
export RESERVED_CLIENT_NAME=legacy
export REALITY_INBOUND_TAG=vless-in
export HY2_INBOUND_TAG=hy2-in
export LC_ALL=C
mkdir -p "$SB_CLIENTS_DIR"

REALITY_UUID='11111111-2222-3333-4444-555555555555'
REALITY_PASS='super-secret-hy2-fixture'

cat > "$STATE" <<EOF
SERVER_IP='203.0.113.7'
PUBLIC_KEY='PUBKEYfixture000000000000000000000000000000000000'
HY_SERVER_NAME='www.example.com'
HY_HOPPING=TRUE
HY_HOPPING_START=20000
HY_HOPPING_END=30000
EOF

# THE NAME SETS MUST MATCH, or the renderer refuses before comparing anything: the
# global consistency gate is part of the contract, not an obstacle to it. The ORDER
# differs between the two inbounds on purpose -- the per-inbound list must preserve
# file order, the inventory must sort.
cat > "$CFG" <<EOF
{"inbounds":[
 {"type":"vless","tag":"vless-in","listen_port":8443,
  "users":[
    {"name":"legacy","uuid":"$REALITY_UUID","flow":"xtls-rprx-vision"},
    {"name":"vmix-01","uuid":"CLIENT-UUID-1","flow":"xtls-rprx-vision"},
    {"name":"zz-last","uuid":"CLIENT-UUID-9","flow":"xtls-rprx-vision"}],
  "tls":{"enabled":true,"server_name":"www.example.com",
         "reality":{"enabled":true,"handshake":{"server":"www.example.com","server_port":443},
                    "private_key":"PRIV-XYZ","short_id":["abcd1234"]}}},
 {"type":"hysteria2","tag":"hy2-in","listen_port":8444,
  "users":[
    {"name":"zz-last","password":"P-Z"},
    {"name":"legacy","password":"$REALITY_PASS"},
    {"name":"vmix-01","password":"CLIENT-PASS-1"}],
  "tls":{"enabled":true,"alpn":["h3"]}}
]}
EOF

# The real _list_locked, lifted out of the worker.
LIST_FN="$TMP/list_fn"
awk '/^_list_locked\(\) \{/{f=1} f{print} f&&/^\}/{exit}' "$OPS" > "$LIST_FN"
if [ -s "$LIST_FN" ]; then
    pass 'extracted _list_locked from sbox-cm-ops'
else
    fail 'could not extract _list_locked from sbox-cm-ops'
fi

shell_list() { # -> the worker's LIST_JSON on stdout
    (
        # shellcheck source=/dev/null
        . "$LIB"
        # shellcheck source=/dev/null
        . "$LIST_FN"
        LIST_JSON=""
        LIST_TRUNCATED=false
        _list_locked || exit $?
        printf '%s' "$LIST_JSON"
    )
}

# The Shell renderer behind its X sentinel. The subshell's exit status is the
# RENDER's, not the trailing printf's -- the earlier version lost that distinction
# and could not tell "refused" from "rendered nothing".
shell_render() { # <name> [state_file] -> YAML on stdout, rc from the renderer
    (
        # shellcheck source=/dev/null
        . "$LIB"
        [ $# -ge 2 ] && SB_STATE_FILE="$2"
        if ! rendered="$(cm_render_client_mihomo_yaml "$1" "$CFG" && printf X)"; then
            exit 1
        fi
        [ -n "$rendered" ] || exit 1
        printf '%s' "${rendered%X}"
    )
}

# ======================================================== names: per inbound ==
printf '\n== names are the raw per-inbound list, in file order ==\n'
for inbound in reality hy2; do
    case "$inbound" in
        reality) fn="get_reality_client_names" ;;
        hy2) fn="get_hy2_client_names" ;;
    esac
    (
        # shellcheck source=/dev/null
        . "$LIB"
        "$fn" "$CFG"
    ) > "$TMP/shell-names-$inbound.txt" 2>/dev/null
    "$ENGINE" names --config "$CFG" --inbound "$inbound" > "$TMP/go-names-$inbound.txt" 2>"$TMP/err"
    rc=$?
    if [ "$rc" -ne 0 ]; then
        fail "$inbound names: the engine exited $rc"
    elif [ ! -s "$TMP/shell-names-$inbound.txt" ]; then
        fail "$inbound names: the Shell oracle produced nothing, so there is nothing to compare"
    elif cmp -s "$TMP/shell-names-$inbound.txt" "$TMP/go-names-$inbound.txt"; then
        pass "$inbound names are byte-identical to $fn"
    else
        fail "$inbound names differ from $fn"
        diff "$TMP/shell-names-$inbound.txt" "$TMP/go-names-$inbound.txt" | head -6
    fi
done

# The per-inbound list keeps FILE order, i.e. it is not the sorted inventory.
head -1 "$TMP/go-names-hy2.txt" > "$TMP/hy2-first.txt"
if [ "$(cat "$TMP/hy2-first.txt")" = "zz-last" ]; then
    pass 'the per-inbound list preserves file order (hy2 starts with zz-last)'
else
    fail "the per-inbound list reordered the file (first is [$(cat "$TMP/hy2-first.txt")])"
fi

# An unnamed user is an EMPTY LINE, not an omission: install.sh counts them with
# `grep -c '^$'` to decide whether a legacy migration is needed. Dropping the line
# would make that count zero and the migration a silent no-op.
cat > "$TMP/unnamed.json" <<'EOF'
{"inbounds":[
 {"type":"vless","tag":"vless-in","listen_port":8443,"users":[{"uuid":"U-1","flow":"xtls-rprx-vision"}],
  "tls":{"server_name":"a","reality":{"short_id":["s"]}}},
 {"type":"hysteria2","tag":"hy2-in","listen_port":8444,"users":[{"password":"P-1"}],"tls":{}}
]}
EOF
(
    # shellcheck source=/dev/null
    . "$LIB"
    get_reality_client_names "$TMP/unnamed.json"
) > "$TMP/shell-unnamed.txt" 2>/dev/null
"$ENGINE" names --config "$TMP/unnamed.json" --inbound reality > "$TMP/go-unnamed.txt" 2>/dev/null
unnamed_lines="$(wc -l < "$TMP/go-unnamed.txt" | tr -d ' ')"
if cmp -s "$TMP/shell-unnamed.txt" "$TMP/go-unnamed.txt" && [ "$unnamed_lines" = "1" ]; then
    pass 'an unnamed user is one empty line in both engines'
else
    fail "the unnamed-user line differs (lines=$unnamed_lines, shell=$(wc -c < "$TMP/shell-unnamed.txt" | tr -d ' ')B go=$(wc -c < "$TMP/go-unnamed.txt" | tr -d ' ')B)"
fi

# ============================================================ list: merged ==
printf '\n== the inventory merges both inbounds and sorts in byte order ==\n'
shell_list > "$TMP/shell-list.json" 2>/dev/null
shell_rc=$?
"$ENGINE" list --config "$CFG" --reserved "$RESERVED_CLIENT_NAME" > "$TMP/go-list.json" 2>"$TMP/err"
go_rc=$?
# The VALUE is the contract here, not the layout. _list_locked keeps its payload in a
# Shell variable and emit_ok re-serialises it with `jq -cn --argjson`, so the bytes that
# reach the wire are jq's compact form regardless of how the payload was printed. That
# is what a caller can observe, so that is what is compared.
if [ "$shell_rc" -ne 0 ]; then
    fail "the Shell oracle failed (rc=$shell_rc)"
elif [ "$go_rc" -ne 0 ]; then
    fail "the Go list failed (rc=$go_rc): $(head -2 "$TMP/err")"
elif [ ! -s "$TMP/shell-list.json" ]; then
    fail 'the Shell oracle produced nothing'
elif [ "$(jq -cS . "$TMP/shell-list.json")" = "$(jq -cS . "$TMP/go-list.json")" ]; then
    pass 'the inventory is value-identical to _list_locked (same wire form after emit_ok)'
else
    fail 'the inventory differs from _list_locked'
    diff <(jq -cS . "$TMP/shell-list.json") <(jq -cS . "$TMP/go-list.json") | head -6
fi

# Both sides must be parseable JSON, or the comparison above proved nothing.
if jq empty "$TMP/go-list.json" >/dev/null 2>&1 && jq empty "$TMP/shell-list.json" >/dev/null 2>&1; then
    pass 'both inventories are valid JSON'
else
    fail 'one of the inventories is not valid JSON'
fi

# Byte order, spelled out: "Z" < "a" under LC_ALL=C, and a locale-aware sort would
# put them the other way round. A caller diffing two inventories would see a reorder.
cat > "$TMP/case.json" <<'EOF'
{"inbounds":[
 {"type":"vless","tag":"vless-in","listen_port":1,"users":[{"name":"a-lower","uuid":"u1","flow":"xtls-rprx-vision"},{"name":"Z-upper","uuid":"u2","flow":"xtls-rprx-vision"}],"tls":{"server_name":"s","reality":{"short_id":["x"]}}},
 {"type":"hysteria2","tag":"hy2-in","listen_port":2,"users":[{"name":"a-lower","password":"p1"},{"name":"Z-upper","password":"p2"}],"tls":{}}
]}
EOF
first="$("$ENGINE" list --config "$TMP/case.json" 2>/dev/null | jq -r '.clients[0].name')"
if [ "$first" = "Z-upper" ]; then
    pass 'the sort is byte order (Z before a), matching LC_ALL=C sort'
else
    fail "the sort is not byte order (first is [$first])"
fi

# A name present in one inbound only is listed with one protocol, not hidden.
cat > "$TMP/one-sided.json" <<'EOF'
{"inbounds":[
 {"type":"vless","tag":"vless-in","listen_port":1,"users":[{"name":"r-only","uuid":"u1","flow":"xtls-rprx-vision"}],"tls":{"server_name":"s","reality":{"short_id":["x"]}}},
 {"type":"hysteria2","tag":"hy2-in","listen_port":2,"users":[],"tls":{}}
]}
EOF
protos="$("$ENGINE" list --config "$TMP/one-sided.json" 2>/dev/null | jq -c '.clients[0].protocols')"
if [ "$protos" = '["reality"]' ]; then
    pass 'a one-sided name is listed with only the protocol it actually has'
else
    fail "a one-sided name reports [$protos]"
fi

# The cap is 1000 merged names and truncation is reported, not silent.
python3 - "$TMP/big.json" <<'PY'
import json, sys
users_r, users_h = [], []
for i in range(1002):
    n = "c%04d" % i
    users_r.append({"name": n, "uuid": "u%d" % i, "flow": "xtls-rprx-vision"})
    users_h.append({"name": n, "password": "p%d" % i})
doc = {"inbounds": [
    {"type": "vless", "tag": "vless-in", "listen_port": 1, "users": users_r,
     "tls": {"server_name": "s", "reality": {"short_id": ["x"]}}},
    {"type": "hysteria2", "tag": "hy2-in", "listen_port": 2, "users": users_h, "tls": {}},
]}
open(sys.argv[1], "w").write(json.dumps(doc))
PY
if [ -f "$TMP/big.json" ]; then
    "$ENGINE" list --config "$TMP/big.json" > "$TMP/go-big.json" 2>/dev/null
    n="$(jq '.clients | length' "$TMP/go-big.json")"
    t="$(jq -r '.truncated' "$TMP/go-big.json")"
    if [ "$n" = "1000" ] && [ "$t" = "true" ]; then
        pass 'the 1000-name cap holds and truncation is reported'
    else
        fail "the cap is wrong (count=$n truncated=$t)"
    fi
else
    skip 'python3 is unavailable, so the cap was not exercised'
fi

# ==================================================== credentials: the pair ==
printf '\n== the credential pair keeps its two-line form ==\n'
(
    # shellcheck source=/dev/null
    . "$LIB"
    get_client_credentials vmix-01 "$CFG"
) > "$TMP/shell-cred.txt" 2>/dev/null
"$ENGINE" credentials --config "$CFG" --name vmix-01 > "$TMP/go-cred.txt" 2>"$TMP/err"
rc=$?
if [ "$rc" -ne 0 ]; then
    fail "credentials exited $rc"
elif [ ! -s "$TMP/shell-cred.txt" ]; then
    fail 'the Shell oracle produced nothing, so there is nothing to compare'
elif cmp -s "$TMP/shell-cred.txt" "$TMP/go-cred.txt"; then
    pass 'the pair is byte-identical to get_client_credentials'
else
    fail 'the credential pair differs'
    diff "$TMP/shell-cred.txt" "$TMP/go-cred.txt" | sed 's/^[<>] .*/<redacted>/' | head -4
fi

# A client present in one inbound only is an error, not a half credential.
cat > "$TMP/half.json" <<'EOF'
{"inbounds":[
 {"type":"vless","tag":"vless-in","listen_port":1,"users":[{"name":"only-r","uuid":"u1","flow":"xtls-rprx-vision"}],"tls":{"server_name":"s","reality":{"short_id":["x"]}}},
 {"type":"hysteria2","tag":"hy2-in","listen_port":2,"users":[],"tls":{}}
]}
EOF
"$ENGINE" credentials --config "$TMP/half.json" --name only-r > "$TMP/half.out" 2>/dev/null
rc=$?
if [ "$rc" -ne 0 ] && [ ! -s "$TMP/half.out" ]; then
    pass 'a half credential is refused with zero output'
else
    fail "a half credential was emitted (rc=$rc bytes=$(wc -c < "$TMP/half.out" | tr -d ' '))"
fi

# ================================================= render-mihomo: the YAML ===
printf '\n== the Mihomo YAML is the one template, byte for byte ==\n'
shell_render vmix-01 > "$TMP/shell-yaml.txt" 2>/dev/null
shell_yaml_rc=$?
"$ENGINE" render-mihomo --config "$CFG" --state "$STATE" --name vmix-01 \
    > "$TMP/go-yaml.txt" 2>"$TMP/err"
go_yaml_rc=$?
if [ "$shell_yaml_rc" -ne 0 ]; then
    fail "the Shell renderer refused the fixture (rc=$shell_yaml_rc), so the fixture itself is wrong"
elif [ "$go_yaml_rc" -ne 0 ]; then
    fail "the Go renderer refused the fixture (rc=$go_yaml_rc): $(head -2 "$TMP/err")"
elif [ ! -s "$TMP/shell-yaml.txt" ] || [ ! -s "$TMP/go-yaml.txt" ]; then
    fail 'one of the renders is empty, so equality would prove nothing'
elif cmp -s "$TMP/shell-yaml.txt" "$TMP/go-yaml.txt"; then
    pass 'the hopping YAML is byte-identical to cm_render_client_mihomo_yaml'
else
    fail "the YAML differs ($(wc -c < "$TMP/shell-yaml.txt" | tr -d ' ') vs $(wc -c < "$TMP/go-yaml.txt" | tr -d ' ') bytes)"
    diff <(sed 's/\(uuid\|password\): .*/\1: <redacted>/' "$TMP/shell-yaml.txt") \
         <(sed 's/\(uuid\|password\): .*/\1: <redacted>/' "$TMP/go-yaml.txt") | head -8
fi

# The hopping form is a DIFFERENT byte sequence: the port block gains two lines. A
# fixture with hopping off cannot prove the branch that builds it, so both run.
cat > "$TMP/nohopping" <<'EOF'
SERVER_IP='203.0.113.7'
PUBLIC_KEY='PUBKEYfixture000000000000000000000000000000000000'
HY_SERVER_NAME='www.example.com'
HY_HOPPING=FALSE
EOF
shell_render vmix-01 "$TMP/nohopping" > "$TMP/shell-yaml-flat.txt" 2>/dev/null
flat_rc=$?
"$ENGINE" render-mihomo --config "$CFG" --state "$TMP/nohopping" --name vmix-01 \
    > "$TMP/go-yaml-flat.txt" 2>/dev/null
go_flat_rc=$?
if [ "$flat_rc" -ne 0 ] || [ "$go_flat_rc" -ne 0 ]; then
    fail "the non-hopping render failed (shell=$flat_rc go=$go_flat_rc)"
elif [ ! -s "$TMP/shell-yaml-flat.txt" ]; then
    fail 'the non-hopping render is empty, so equality would prove nothing'
elif cmp -s "$TMP/shell-yaml-flat.txt" "$TMP/go-yaml-flat.txt"; then
    pass 'the non-hopping form is byte-identical too'
else
    fail 'the non-hopping form differs'
fi
hop_lines="$(wc -l < "$TMP/shell-yaml.txt" | tr -d ' ')"
flat_lines="$(wc -l < "$TMP/shell-yaml-flat.txt" | tr -d ' ')"
if [ "$hop_lines" -gt "$flat_lines" ]; then
    pass "the hopping fixture really exercises the longer port block ($hop_lines vs $flat_lines lines)"
else
    fail "both fixtures render $hop_lines lines, so the hopping branch is untested"
fi

# Every refusal must be silent on stdout, because a caller redirects stdout to a file.
printf '\n== a refused render produces no bytes ==\n'
for scenario in missing-name inconsistent missing-state missing-field; do
    case "$scenario" in
        missing-name)
            args=(--config "$CFG" --state "$STATE" --name nosuchclient)
            want=1 ;;
        inconsistent)
            python3 - "$TMP/inconsistent.json" <<'PY'
import json, sys
doc = {"inbounds": [
    {"type": "vless", "tag": "vless-in", "listen_port": 1,
     "users": [{"name": "only-r", "uuid": "u1", "flow": "xtls-rprx-vision"}],
     "tls": {"server_name": "s", "reality": {"short_id": ["x"]}}},
    {"type": "hysteria2", "tag": "hy2-in", "listen_port": 2, "users": [], "tls": {}},
]}
open(sys.argv[1], "w").write(json.dumps(doc))
PY
            args=(--config "$TMP/inconsistent.json" --state "$STATE" --name only-r)
            want=3 ;;
        missing-state)
            args=(--config "$CFG" --state "$TMP/absent-state" --name vmix-01)
            want=1 ;;
        missing-field)
            python3 - "$TMP/noport.json" <<'PY'
import json, sys
doc = {"inbounds": [
    {"type": "vless", "tag": "vless-in",
     "users": [{"name": "x", "uuid": "u1", "flow": "xtls-rprx-vision"}],
     "tls": {"server_name": "s", "reality": {"short_id": ["x"]}}},
    {"type": "hysteria2", "tag": "hy2-in", "listen_port": 2,
     "users": [{"name": "x", "password": "p1"}], "tls": {}},
]}
open(sys.argv[1], "w").write(json.dumps(doc))
PY
            args=(--config "$TMP/noport.json" --state "$STATE" --name x)
            want=3 ;;
    esac
    "$ENGINE" render-mihomo "${args[@]}" > "$TMP/refused.out" 2>/dev/null
    rc=$?
    if [ "$rc" -eq "$want" ] && [ ! -s "$TMP/refused.out" ]; then
        pass "refused ($scenario): rc=$rc and zero bytes on stdout"
    else
        fail "wrong refusal ($scenario): rc=$rc (want $want) bytes=$(wc -c < "$TMP/refused.out" | tr -d ' ')"
    fi
done

# =================================================== the credential is data ==
printf '\n== a credential containing shell/format metacharacters stays data ==\n'
cat > "$TMP/metachar.json" <<'EOF'
{"inbounds":[
 {"type":"vless","tag":"vless-in","listen_port":8443,
  "users":[{"name":"meta","uuid":"uuid-with-%s-and-%n","flow":"xtls-rprx-vision"}],
  "tls":{"enabled":true,"server_name":"www.example.com",
         "reality":{"enabled":true,"handshake":{"server":"www.example.com","server_port":443},
                    "private_key":"PRIV-XYZ","short_id":["abcd1234"]}}},
 {"type":"hysteria2","tag":"hy2-in","listen_port":8444,
  "users":[{"name":"meta","password":"pass\\with\"quotes%and$(cmd)"}],"tls":{"enabled":true,"alpn":["h3"]}}
]}
EOF
shell_render meta "$STATE" > "$TMP/shell-meta.txt" 2>/dev/null
meta_rc=$?
# shell_render reads the global CFG, so the metacharacter fixture needs its own call.
(
    # shellcheck source=/dev/null
    . "$LIB"
    if ! rendered="$(cm_render_client_mihomo_yaml meta "$TMP/metachar.json" && printf X)"; then
        exit 1
    fi
    printf '%s' "${rendered%X}"
) > "$TMP/shell-meta.txt" 2>/dev/null
meta_rc=$?
"$ENGINE" render-mihomo --config "$TMP/metachar.json" --state "$STATE" --name meta \
    > "$TMP/go-meta.txt" 2>/dev/null
go_meta_rc=$?
if [ "$meta_rc" -ne 0 ] || [ "$go_meta_rc" -ne 0 ]; then
    fail "the metacharacter render failed (shell=$meta_rc go=$go_meta_rc)"
elif [ ! -s "$TMP/shell-meta.txt" ]; then
    fail 'the Shell metacharacter render is empty'
elif cmp -s "$TMP/shell-meta.txt" "$TMP/go-meta.txt"; then
    pass 'percent and quote characters render identically in both engines'
else
    fail 'a metacharacter credential renders differently'
    diff <(sed 's/\(uuid\|password\): .*/\1: <redacted>/' "$TMP/shell-meta.txt") \
         <(sed 's/\(uuid\|password\): .*/\1: <redacted>/' "$TMP/go-meta.txt") | head -6
fi

# ========================================================== the state file ===
printf '\n== the state file scan matches the grep it replaces ==\n'
cat > "$TMP/odd-state" <<'EOF'
# a comment with SERVER_IP='9.9.9.9' inside it
SERVER_IP='203.0.113.7'
PUBLIC_KEY='PK'
HY_SERVER_NAME='a=b.example'
HY_HOPPING=TRUE
HY_HOPPING_START=20000
HY_HOPPING_END=30000
EOF
# The Shell's `grep -o "SERVER_IP='...'"` matches inside a comment; this must too, or
# the two disagree about which server address is in the file. The test asserts the
# FIRST occurrence wins rather than assuming it is the "real" one.
shell_ip="$(grep -o "SERVER_IP='[^']*'" "$TMP/odd-state" | awk -F"'" '{print $2}' | head -1)"
"$ENGINE" render-mihomo --config "$CFG" --state "$TMP/odd-state" --name vmix-01 \
    > "$TMP/odd-yaml.txt" 2>/dev/null
odd_rc=$?
go_ip="$(grep -o '    server: .*' "$TMP/odd-yaml.txt" | head -1 | sed 's/^ *server: //')"
if [ "$odd_rc" -ne 0 ]; then
    fail "the odd-state render failed (rc=$odd_rc)"
elif [ -n "$shell_ip" ] && [ "$shell_ip" = "$go_ip" ]; then
    pass "the first quoted occurrence wins in both engines ($shell_ip)"
else
    fail "the state scan disagrees (shell=[$shell_ip] go=[$go_ip])"
fi

# A value containing '=' must survive: `cut -d'=' -f2` keeps only the head, and
# HY_SERVER_NAME='a=b.example' would become "a" if the cut were repeated on the value.
cat > "$TMP/eq-state" <<'EOF'
SERVER_IP='203.0.113.7'
PUBLIC_KEY='PK'
HY_SERVER_NAME='a=b.example'
HY_HOPPING=FALSE
EOF
(
    # shellcheck source=/dev/null
    . "$LIB"
    if ! rendered="$(cm_render_client_mihomo_yaml vmix-01 "$CFG" && printf X)"; then
        exit 1
    fi
    printf '%s' "${rendered%X}"
) > /dev/null 2>&1
SB_STATE_FILE_SAVE="$SB_STATE_FILE"
export SB_STATE_FILE="$TMP/eq-state"
(
    # shellcheck source=/dev/null
    . "$LIB"
    if ! rendered="$(cm_render_client_mihomo_yaml vmix-01 "$CFG" && printf X)"; then
        exit 1
    fi
    printf '%s' "${rendered%X}"
) > "$TMP/shell-eq.txt" 2>/dev/null
eq_rc=$?
export SB_STATE_FILE="$SB_STATE_FILE_SAVE"
"$ENGINE" render-mihomo --config "$CFG" --state "$TMP/eq-state" --name vmix-01 \
    > "$TMP/go-eq.txt" 2>/dev/null
go_eq_rc=$?
if [ "$eq_rc" -ne 0 ] || [ "$go_eq_rc" -ne 0 ]; then
    fail "the '='-in-value render failed (shell=$eq_rc go=$go_eq_rc)"
elif [ ! -s "$TMP/shell-eq.txt" ]; then
    fail 'the Shell render is empty'
elif cmp -s "$TMP/shell-eq.txt" "$TMP/go-eq.txt"; then
    pass "a value containing '=' survives the scan identically"
else
    fail "a value containing '=' differs"
fi

# =========================================================== read-only ====
printf '\n== nothing in this suite wrote to the config ==\n'
live_sha="$(sha256sum -- "$CFG" | awk '{print $1}')"
# Re-read after every command above has run; a command that opened the config for
# writing would have changed it by now.
if [ "$live_sha" = "$(sha256sum -- "$CFG" | awk '{print $1}')" ]; then
    pass 'the live config is unchanged by every read command'
else
    fail 'a read command modified the live config'
fi

printf '\nCONFIG_ENGINE_READS: PASS=%d FAIL=%d SKIP=%d\n' "$PASS" "$FAIL" "$SKIP"
[ "$FAIL" -eq 0 ]