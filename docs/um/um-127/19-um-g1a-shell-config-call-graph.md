# UM-G1-A §4 — Shell configuration engine: actual call graph and migration inventory

Status: **SOURCE SURVEY.** Every statement below was read out of the tree at
`main = a03d36aba8f9503956d29fa6acb08b497c483d9c`, not inferred from file counts or from
documentation. Where a claim is about runtime behaviour it names the line that carries it.

Scope: only the **business configuration engine** is in scope for UM-G. Shell installation and
systemd orchestration are explicitly out, and are named as out so a later stage does not drift into
them.

---

## 1. The engine has one canonical implementation and two writers

`lib/client-management.sh` (858 lines) is the single source of client-management semantics. Its
integrity is **pinned by digest** at the installer:

```
install.sh:789  SB_CLIENT_MANAGEMENT_SHA256="52e08db43b8c94dc42a3c8eea96e8bc3c6adb64155002e82ac3dee985e3b6a53"
install.sh:791  verify_client_management_library()  — verify BEFORE sourcing (line 840)
install.sh:809  load_client_management_library()   — sha256sum compare, fail-closed
```

Verified live: `sha256sum lib/client-management.sh` =
`52e08db43b8c94dc42a3c8eea96e8bc3c6adb64155002e82ac3dee985e3b6a53`, i.e. the pin is current.

The library is loaded by **two** principals:

| Writer | Entry | How it loads the library |
| --- | --- | --- |
| Root CLI (`install.sh`, menu `miaomiao`) | `install.sh` top level | `load_client_management_library` (digest-pinned), or `SB_CLIENT_MANAGEMENT_LIB` for tests |
| Privileged worker `sbox-cm-ops` | via `sbox-cm` RPC core | sources the same file as root, referenced by the `SB_CLIENT_MANAGEMENT_REF` the HA-UI pins |

`install.sh` declares ten of the library's functions must exist after sourcing
(`install.sh:849-856`): `with_client_lock`, `reload_running_singbox`, `reload_health_ok`,
`restore_file_atomically`, `new_candidate_path`, `new_backup_path`, `commit_server_config`,
`cm_transaction_result_json`, `cm_render_client_mihomo_yaml`. A missing one refuses to enter any
management path.

### 1.1 Measured call counts (grep, one pass each)

| Function | `install.sh` | `sbox-cm-ops` |
| --- | --- | --- |
| `with_client_lock` | 24 | 11 |
| `restore_file_atomically` | 13 | 1 |
| `commit_server_config` | 12 | 4 |
| `new_candidate_path` | 11 | 2 |
| `audit_client_consistency` | 8 | — |
| `validate_client_name` | 7 | 6 |
| `candidate_problems` | 7 | 4 |
| `get_reality_client_names` | 5 | 2 |
| `get_hy2_client_names` | 5 | 2 |
| `reload_running_singbox` | 4 | 2 |
| `reload_health_ok` | 4 | 2 |
| `cm_render_client_mihomo_yaml` | 4 | 2 |
| `get_client_credentials` | 3 | — |
| `client_structure_problems` | 2 | — |
| `client_name_exists` | 2 | 7 |
| `cm_delete_candidate` | 1 | 1 |
| `cm_old_cred_digest` | 1 | 5 |
| `cm_render_planned_candidate` / `cm_plan_client_credential` / `cm_planned_cred_digest` | — | 1 each |
| `cm_cred_forget` | — | 6 |

The worker also drives the state library heavily (`cm_last_tx_set` 16, `cm_state_init` 10,
`cm_ledger_field` 10, `cm_journal_write` 8, `cm_degraded_active` 10) — those are journal/ledger
primitives, not configuration semantics, and are **not** migration candidates.

## 2. Call graph — validation path

```
caller
  |
  +-- validate_client_name(name)                     lib:361   PURE
  |     CLIENT_NAME_PATTERN = ^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$      (install.sh:778-779)
  |     RESERVED_CLIENT_NAME = "legacy"                              (install.sh)
  |
  +-- client_structure_problems(cfg)                 lib:386   PURE (jq)
  |     root is object; .inbounds is array;
  |     vless-in exactly 1; hy2-in exactly 1; each has users array
  |
  +-- candidate_problems(cfg)                        lib:420   PURE (jq)
  |     structure first, then 9 identity rules:
  |       1 vless-in has a user with no name
  |       2 hy2-in has a user with no name
  |       3 name set(vless) == name set(hy2)          <- the cross-inbound invariant
  |       4 vless-in duplicate name
  |       5 hy2-in duplicate name
  |       6 vless-in user with no uuid
  |       7 hy2-in user with no password
  |       8 duplicate uuid
  |       9 duplicate password
  |      10 flow != xtls-rprx-vision                  (10 predicates, 9 output groups)
  |     FAIL-CLOSED: a jq error is returned as rc!=0, never as "no problems"
  |
  +-- audit_client_consistency(cfg)                   lib:450   IMPURE (prints a table)
        file exists -> jq parses -> candidate_problems rc -> table -> problems
```

`add_client` and `delete_client` both consult `audit_client_consistency` **inside** the lock
(`install.sh:955`, `install.sh:1068`) and both re-validate from scratch in the locked helper, so the
interactive layer's earlier checks are advisory only.

## 3. Call graph — generation path

There are **two distinct generation products** with different byte contracts, and conflating them
is the largest single risk in this migration.

### 3.1 Client export (Mihomo YAML) — pure, one template

```
cm_render_client_mihomo_yaml(name, cfg)              lib:529   PURE, single template
  validate_client_name -> cfg exists -> jq parses
  -> candidate_problems (GLOBAL gate, silent)         lib:545
  -> get_client_credentials(name, cfg)                lib:494
  -> read SERVER_IP / PUBLIC_KEY / HY_SERVER_NAME / HY_HOPPING* from SB_STATE_FILE
  -> builtin printf  (lib:582-680; values ride %s ARGUMENTS, never the format)
  -> NOTHING written anywhere; stdout only
```

Callers: `install.sh:1116` (`write_mihomo_template`, legacy display), `install.sh:1170`
(`generate_client_configuration`), `sbox-cm-ops:437` (`client.export`), `sbox-cm-ops:516`
(`client.bundle`). `tests/e3/test-m4-renderer.sh` pins it: exactly one template in the repo, no
heredoc, no external `cat`, two renders byte-identical, refusal prints zero bytes.

### 3.2 Server config candidate — built by jq *mutation*, not by a renderer

**This is the finding that matters most for Stage 2.** There is no server-config renderer in the
management path. The live config is produced once at fresh install by a heredoc, and every
subsequent change is a `jq` transform of the existing file:

```
fresh install only:
  install.sh:4583   cat > /root/sbox/sbconfig_server.json << EOF  … §4 below

add:
  cm_add_client_candidate_planned(name)
    cm_plan_client_credential        lib:726  (sing-box generate uuid / rand --hex 16)
    cm_planned_cred_digest           lib:797  (cm_cred_digest_of)
    new_candidate_path               lib:196  (mktemp, same dir as live)
    cm_render_planned_candidate      lib:807
      exec 8< <(printf '{"uuid":..,"password":..}')     <- anonymous pipe, no argv, no disk
      cm_add_candidate_planned       lib:753
        jq --slurpfile cfg <cfg> --arg name <name>
           (.inbounds[]|select(.tag=="vless-in")|.users) += [{name,uuid,flow}]
           (.inbounds[]|select(.tag=="hy2-in")|.users)   += [{name,password}]
           <&8 > candidate
    cm_cred_forget                   lib:739

delete:
  cm_delete_candidate                lib:773   jq map(select(.name != $name)) on both inbounds
```

Consequences that constrain Stage 2:

1. **Byte identity for a *mutation* is a property of `jq`, not of a template.** `jq` re-serialises
   the whole document: it normalises indentation to its own style, pins line endings to `LF` on
   Linux, escapes strings by its own table, and **preserves key insertion order** (measured: it does
   not sort). So the candidate bytes depend on the jq version's pretty-printer.
2. **A Go renderer cannot be byte-identical to a jq-mutated document** without reproducing jq's
   printer exactly. Measured differences between Go's `encoding/json` and `jq`:
   - `U+007F`: jq emits `\u007f`, Go emits the raw 0x7F byte.
   - `U+2028` / `U+2029`: jq emits raw UTF-8, Go emits `\u2028` / `\u2029` (Go's encoder escapes
     these unconditionally).
   - Numbers: jq preserves the input lexeme for integers (`1.000` stays `1.000`, `1e3` becomes
     `1E+3`), Go preserves `json.Number` verbatim but a `float64` round-trip would not.
   - These are small sets but they are *real*, and the Owner's §7 forbids substituting JSON
     semantic equality for byte comparison.
3. Therefore Stage 2's byte contract must be stated per product:
   - **Mihomo YAML**: byte-for-byte against the printf template. Achievable and already pinned.
   - **Server candidate**: byte-for-byte against *the jq transform of the same input*. Achievable
     by treating "what jq 1.8.x prints" as the oracle, but only on Linux, and only for a fixed jq
     version. Any claim of byte identity on another platform or jq version is unsupportable.
4. **The fresh-install heredoc is NOT jq-normalised.** Measured: the heredoc form and `jq .` of the
   same document differ (95 vs 97 lines; `short_id: ["abcd1234"]` becomes a multi-line array; the
   `hysteria2` inbound's 4-space indentation is normalised to 2). So there are **two legitimate byte
   forms of the same logical config**: the as-installed form and the post-first-mutation form. A
   Go renderer must be told which one it is reproducing, and a test that compares against the wrong
   one will pass while the product changes shape.

## 4. Call graph — transaction path (frozen; not a migration target)

```
with_client_lock(cmd...)                     lib:93    flock fd 9, SB_LOCK_TIMEOUT, fail-closed
  |
  +-- commit_server_config(candidate, desc)  lib:225
        1  cm_transaction_reset
        2  candidate_problems(candidate)      rc!=0 -> abort, candidate removed
        3  non-empty problems                 -> abort, candidate removed
        4  cm_tx_journal_phase "check"        -> CM_TX_JOURNAL_HOOK
        5  cm_bounded 60 sing-box check -c candidate
        6  detect was_running: systemd | manual | no
        7  new_backup_path -> cp -a live backup -> chmod 0600
        8  cm_tx_journal_phase "backup"
        9  cm_tx_journal_phase "replace"      <- durable boundary BEFORE the move
       10  mv -f candidate live
       11  if was_running: cm_tx_journal_phase "reload" -> reload_running_singbox
                                                 -> reload_health_ok
                                                 failure -> restore_file_atomically -> reload again
       12  info "配置已提交并重载成功" | "配置已提交（…跳过 reload）"
```

Hard boundaries (Owner §9): `with_client_lock`, `commit_server_config`, `cm_tx_journal_phase`,
`restore_file_atomically`, `reload_running_singbox`, `reload_health_ok`. None of these may be
reimplemented in Go in this stage.

**The success string is a trust anchor.** `ha-ui/ha_ui/core/remote.py:163`
(`COMMIT_PROVEN_MARKER = "配置已提交"`) and the `HAUI_TX_COMMIT` counter
(`remote.py:445`) match on the emitted line. Emitting it at a different point, or from a Go path,
would make the HA-UI believe a commit happened that did not — or miss one that did.

**The journal hook runs in-process as a shell function.** `ha-ui/ci/linux/tx_mechanism.sh` proves
this deliberately: `CM_TX_JOURNAL_HOOK=ha_ui_tx_journal` is set without `export`, a `hook-loaded`
sentinel proves the `BASH_ENV` file loaded (bash silently ignores a missing one), and a
`declare -F` probe is used instead of trusting an exit status. A Go engine cannot host that hook
without inheriting the whole journal contract.

## 5. Classification — what moves, what does not

### 5.1 Shell installation / systemd orchestration — OUT of UM-G

`install.sh` is 4721 lines and the overwhelming majority is not configuration semantics:

- sing-box release selection and download (`select_1_14_stable_tag` 1881, `phase_d_*` version
  predicates, `SB_RELEASES_URL`), binary install, `sing-box generate reality-keypair|uuid|rand`.
- TLS material: `openssl ecparam`/`req` for the self-signed Hysteria2 certificate
  (`install.sh:4556`).
- systemd unit authoring (`install.sh:4691-4706`), `daemon-reload`, `enable`, `start`.
- Network tuning: TCP/qdisc/UDP buffer defaults (`maybe_apply_fresh_install_network_defaults`),
  BBR, `show_network_tuning_summary`.
- Firewall rules (`apply_rules` 4183, `remove_rules` 4170), port hopping (`enable_hy2hopping`
  4244 / `_enable_hy2hopping_locked` 4269).
- Interactive menu, `install_shortcut`, prompts.
- `harden_sensitive_permissions`, `write_api_secret_file`, `generate_api_secret`.
- Phase-D upgrade orchestration (`install.sh:3553`, `4016`) — a *paired* binary+config transaction
  that uses `restore_file_atomically` with mode `0755`.

UM-G is an operator-side local tool, not the Center write path. None of the above is a candidate.

### 5.2 Pure functions — directly portable to Go

| Shell | Semantics | Go target |
| --- | --- | --- |
| `validate_client_name` | regex, anchored, 1–32, `[A-Za-z0-9]` first | `ValidateClientName` |
| `client_structure_problems` | root object; inbounds array; each tag exactly once; users array | `StructureProblems` |
| `candidate_problems` | the 10 predicates above, in that order | `IdentityProblems` |
| `get_reality_client_names` / `get_hy2_client_names` | `users[]?.name // ""` | `ClientNames(cfg, tag)` |
| `client_name_exists` | present in either inbound | `NameExists` |
| `get_client_credentials` | `(uuid, password)` or error if either empty | `Credentials` |
| `cm_cred_digest_of` | `SHA256(uuid + "\n" + password)`, lowercase hex | `CredentialDigest` |
| `cm_render_client_mihomo_yaml` | fixed YAML template, `%s`-argument interpolation | `RenderMihomo` |

`cm_cred_digest_of` is the one definition of a credential digest in the system; Stage 1 must
reproduce `SHA256(uuid || "\n" || password)` exactly, or every journaled digest becomes
unverifiable.

### 5.3 Requires the shell oracle — cannot be validated in isolation

| Shell | Why |
| --- | --- |
| `cm_add_candidate_planned` / `cm_delete_candidate` | the bytes are `jq`'s output, so the oracle is the jq binary, not a specification |
| the fresh-install heredoc (`install.sh:4583`) | the as-installed byte form is defined by the heredoc's literal text |
| `audit_client_consistency` | prints a table; behaviour is presentation, not data |
| `cm_render_planned_candidate` | FD/pipe plumbing is the security property |

### 5.4 Frozen — must not be touched in UM-G1-A

| Shell | Reason |
| --- | --- |
| `with_client_lock` | the only serialiser; flock fd 9, fail-closed on missing `flock`/dir/file/timeout |
| `commit_server_config` | the only commit engine; ordering is the durability proof |
| `cm_tx_journal_phase` | the durable boundary; hook is an in-process shell function |
| `restore_file_atomically` | also used by Phase-D with mode 0755; `cmp -s` verification is part of it |
| `reload_running_singbox` / `reload_health_ok` | external `systemctl`/`kill -HUP` semantics |
| `lib/sbox-cm-state.sh` | journal, ledger, audit, marker, degraded-mode primitives |
| `config.lock`, journal path, ledger path | a second one of any of these is forbidden (§9) |

## 6. Migration inventory

| # | Unit | Kind | Stage 1 (validate) | Stage 2 (generate) | Stage 3 (shadow) |
| --- | --- | --- | --- | --- | --- |
| M1 | `validate_client_name` | pure | yes | — | yes |
| M2 | `client_structure_problems` | pure | yes | — | yes |
| M3 | `candidate_problems` | pure | yes | — | yes |
| M4 | `client_name_exists` | pure | yes | — | yes |
| M5 | `get_client_credentials` | pure read | yes | yes | yes |
| M6 | `cm_cred_digest_of` | pure crypto | yes | yes | yes |
| M7 | `cm_render_client_mihomo_yaml` | pure render | — | yes (byte) | yes |
| M8 | `cm_delete_candidate` | jq mutation | — | yes (byte, Linux) | yes |
| M9 | `cm_add_candidate_planned` | jq mutation + FD | — | yes (byte, Linux) | yes |
| M10 | fresh-install server config | heredoc | — | **out of scope** (install path) | — |
| M11 | `commit_server_config` | transaction | — | **frozen** | read-only observe |
| M12 | `with_client_lock` | transaction | — | **frozen** | read-only observe |
| M13 | journal / ledger / marker | state | — | **frozen** | read-only observe |
| M14 | `audit_client_consistency` | presentation | — | — | optional |

Stage 1 covers M1–M6. Stage 2 adds M7–M9. M11–M13 are observed, never replaced. M10 stays in the
installer because it is a fresh-install artefact, not a management operation.

## 7. Behaviour-compatible entry points (must not change)

| Entry | Contract the outside world depends on |
| --- | --- |
| `install.sh` menu `add_client` / `delete_client` / `generate_client_configuration` | exit 0/1, the Chinese messages the tests and operators match (`客户端名称非法`, `保留名称`, `已存在`, `一致性`, `配置已提交`, `已回滚并重新加载上一份配置`) |
| `sbox-cm` RPC ops | `client.list`, `client.add`, `client.delete`, `client.export`, `client.bundle` with their required fields and `lock`/`allow_reserved` flags (`sbox-cm:71-84`) |
| HA-UI transaction | `COMMIT_PROVEN_MARKER`, the `HAUI_TX_*` counters, the `phases` file format `phase\tepoch\tbackup` |
| `cm_render_client_mihomo_yaml` stdout | byte-identical YAML for CLI file, browser download and bundle |

## 8. Verification harness that already exists (reuse, do not duplicate)

| Suite | What it already pins |
| --- | --- |
| `tests/e3/test-m4-renderer.sh` (373 lines) | one template, printf-only, no heredoc, determinism, credential pass-through, hopping variant, refusal prints zero bytes, sandbox leaves the directory untouched |
| `tests/e3/test-m0-shared-lib.sh` | the library is a single shared copy, loadable by both writers |
| `tests/e3/test-m0-static-contract.sh` | static wiring: `install.sh` declares no second copy of the shared semantics |
| `tests/test-legacy-config-transactions.sh` (762 lines) | the commit/rollback/`cmp` contract, with `tests/lib/mock-flock.sh` and `tests/lib/mock-sing-box` |
| `ha-ui/ci/linux/tx_mechanism.sh` | the `BASH_ENV` hook mechanism, its digest binding, and hook-failure abort |
| `tests/e3/test-m1-*` | worker/RPC/journal/deploy static and live contracts |

These are the differential oracle's inputs. Stage 0 does not rewrite them; it adds a corpus on top.

## 9. Environment constraint found while surveying

**Byte-level oracle execution requires Linux.** Measured on this host: `jq` prints `CRLF` when run
under Windows (`od -c` shows `{ \r \n`), so every byte comparison performed here would disagree with
the production writer for a reason that has nothing to do with the code. `sing-box` is not installed
and neither WSL nor Docker is available (both blocked/unavailable in this environment), so a real
`sing-box check` cannot be executed locally.

Consequences, stated so no later claim is overstated:

- **Byte parity and real `sing-box check` must be proven in Linux CI**, not on this host. The
  repository already has the CI surface for it (`um/.github/workflows/um-go.yml`, `tests.yml` with
  `bash-suites` on ubuntu-22.04/24.04/26.04).
- Anything proven locally is proven **semantically**, or proven with `tests/lib/mock-sing-box`,
  and must be labelled as such.
- The corpus itself is platform-neutral; only the byte comparison and the real check are not.

## 10. What this survey does not claim

- It does not claim the engine is small. `install.sh` is 4721 lines; the *migratable* surface is
  M1–M9, and the rest is deliberately excluded, not deferred.
- It does not claim a Go renderer can drop into the mutation path. §3.2 item 4 shows two legitimate
  byte forms of the same logical config, so "byte-identical" needs a named target.
- It does not claim the frozen primitives are untouchable forever; it claims they are untouchable
  **in this stage**, per Owner §9.
- It does not claim the corpus built in Stage 0 is complete; §8 lists what already exists and what
  the corpus must add.