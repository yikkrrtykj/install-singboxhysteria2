# 21 — UM-G1-B: the config transaction, migrated

**Date:** 2026-12-04
**Branch:** `codex/um-g1b-config-transaction` · **PR:** Draft · **Refs:** #127
**Baseline:** `main = 935bcec0d720610533e52d402e217e68d434d3cf` (UM-G1-A merge, #142)

This record covers Stage 4 (the transaction steps move to Go) and Stage 5 (a controlled,
isolated cutover behind one switch). It is written around the constraint that decided the
whole design, because that constraint is the difference between this migration and the
obvious one.

---

## 1. Why the Go side is a library of steps and not a commit engine

The obvious shape is a Go `Commit()` that drives the transaction and calls the Shell for
nothing. It is not available here, and the reason is measured rather than stylistic.

The durable phase journal is written by a **Shell function held by one process**.
`commit_server_config` calls `cm_tx_journal_phase <phase>`, which invokes
`$CM_TX_JOURNAL_HOOK` in the calling shell. The HA-UI sets that variable **without
exporting it** and its env file ends with `unset BASH_ENV`, so the function exists in
exactly one process. Measured:

| Context | `CM_TX_JOURNAL_HOOK` | `type -t ha_ui_tx_journal` | A phase write |
| --- | --- | --- | --- |
| the transaction shell | `ha_ui_tx_journal` | `function` | `rc=0`, journal gets the phase |
| a child `bash -c` | unset | none | **`rc=0`, journal gets NOTHING** |

The last row is the whole argument. A process that does not host the hook writes no
journal entry **and reports success**. A Go orchestrator would therefore produce
transactions whose journal is empty while every phase claimed to have been recorded — a
fail-open hole in exactly the property the journal exists to provide.

So the Shell stays the orchestrator. It keeps the lock, the phase ordering, the hook, the
reload, the health check and the `配置已提交` marker. Go owns the steps that were jq
pipelines and `cp`/`mv`/`chmod`/`cmp` sequences. There is no second commit engine, no
second lock and no second reload, because there is no second orchestrator.

---

## 2. What landed

| Path | Lines | Role |
| --- | --- | --- |
| `um/internal/configtxn/txn.go` | 422 | the steps: audit, backup, replace (+ post-verify), restore, cleanup, with injectable primitives |
| `um/internal/configtxn/syncdir_posix.go` | 20 | directory fsync, so a rename is durable |
| `um/internal/configtxn/syncdir_windows.go` | 23 | the documented no-op and why the guarantee narrows there |
| `um/internal/configtxn/txn_test.go` | 458 | the fault matrix and the refusal/failure distinction |
| `um/cmd/um-config-txn/main.go` | 194 | dispatch, the exit-code contract, stdout discipline |
| `um/cmd/um-config-txn/commands.go` | 248 | one subcommand per step |
| `um/cmd/um-config-txn/cred.go` | 131 | the descriptor-only credential source |
| `um/cmd/um-config-txn/main_test.go` | 462 | exit codes, refusal output, credential containment |
| `lib/client-management.sh` | +246/−23 | the adapter: four step functions, each with a three-way backend branch |
| `tests/test-config-engine-adapter.sh` | 281 | both backends against the same entry point |
| `tests/test-config-engine-locking.sh` | 178 | the single-lock invariant |

### What moved, and what did not

| Transaction step | Where it lives now |
| --- | --- |
| candidate generation (`add` / `delete`) | Go (`configengine`, since G1-A) |
| structural + consistency audit | Go, **or** `candidate_problems` (see §6) |
| credential digest | Go, **or** `cm_cred_digest_of` |
| backup + `chmod 0600` + byte verify | Go, or `cp -a` + `chmod` |
| atomic replace + re-audit + post-verify | Go, or `mv -f` |
| rollback restore | Go, or `restore_file_atomically` |
| **lock (`config.lock`, fd 9)** | **Shell — unchanged** |
| **journal phases and their order** | **Shell — unchanged** |
| **reload / health check** | **Shell — unchanged** |
| **`配置已提交` marker, `COMMIT_PROVEN_MARKER`, `HAUI_TX_*`** | **Shell — unchanged** |

---

## 3. The exit-code contract, and the one behaviour the cutover forced

`um-config-txn` returns `0` ok, `1` failure, `2` usage, `3` refused (nothing produced),
`4` **unverified**.

`3` versus `1` preserves the distinction `commit_server_config` already made between
"candidate 结构一致性检查失败" (this candidate is wrong) and "candidate 结构审计执行失败"
(the engine is broken). Collapsing them reports a broken deployment as a bad client name.

`4` exists because of a real hazard the cutover introduced. `mv` either moved the file or
did not, so the legacy code could treat a non-zero `mv` as "the live config is unchanged".
The Go `replace` **also verifies after the rename**, so its failure has two meanings: it
did not move, or it moved and could not confirm the result. A caller that treated both the
same would return `1` while leaving an unverified configuration live.

So `commit_server_config` branches on it:

```
cm_commit_replace_live ... || replace_rc=$?
if [ "$replace_rc" -eq 4 ]; then
    CM_TX_CHANGED=true                     # the bytes DID move
    cm_tx_journal_phase "rollback" || ...
    cm_commit_restore_live "$backup_path" "$SB_SERVER_CONFIG"
    ...
fi
```

Note what this rollback does **not** do: it does not reload. The service was never
reloaded, so the running process still holds the previous configuration; restoring the
bytes is what makes disk and memory agree again, and reloading here would apply a
configuration that was just judged untrustworthy. That is deliberately different from the
existing reload-failure rollback, which does reload because it must.

### A residual the worker path carries, and why it was not "fixed" here

`sbox-cm-ops::_commit_failed` maps a failed commit onto the M1 failure matrix using
`CM_TX_PHASE`. The exit-4 rollback sets `CM_TX_PHASE="rollback"` — the same phase the
reload-failure rollback sets — so the worker would describe it as
"reload/健康检查失败，已自动回滚", which is the wrong cause: nothing was reloaded.

The distinction is **already available** in the existing structured result, without any
schema change: `phase=rollback` together with `reload_performed=false` is the unverified
replace, while `reload_performed=true` is the reload failure. So the fix is a consumer
change, not a format change, and it is deliberately left out of this PR:

- the path is unreachable today — `SB_CONFIG_ENGINE` defaults to `shell`, and the worker
  never sets it, so `commit_server_config` cannot reach exit 4 in the worker;
- changing the phase vocabulary or the result schema is a change to a frozen format, and
  doing that in a Draft PR to serve an unreachable branch is the wrong order of work.

**UM-H prerequisite:** before the Go backend becomes the default, `_commit_failed` must
read `reload_performed` to tell the two rollback causes apart. Recorded here so it cannot
be lost.

---

## 4. Credential transport

The planned credential reaches the engine on an **inherited file descriptor** only. There
is no flag that accepts a uuid or a password: `--password ...` is an unknown flag and
exits `2`. The environment is checked explicitly, because "we do not read it" and "we
refuse to run when it is there" are different promises and only the second is testable —
the first still leaves the credential in `/proc/<pid>/environ` and in every child's
inherited environment.

The read is bounded at 64 KiB and **no error message quotes input bytes**: a malformed
credential is still a credential. `Credentials` in `configengine` has no `String` method
and no JSON tags for the same reason.

The candidate is written to a `0600` temp file in the target directory and renamed, so it
is never observable half-written and never exists at a wider mode.

Measured surfaces checked by the sentinel tests: stdout, stderr, argv, the journal, and
every file in the sandbox except the live config and its backup.

---

## 5. Durability is a POSIX guarantee, and says so

The steps fsync the backup, the backup directory and the live directory, because a rename
that lives only in the page cache can be undone by a power loss while the journal already
claims the phase happened.

Windows cannot flush a directory handle: `FlushFileBuffers` on one returns
`ERROR_ACCESS_DENIED`, and Go's `os.Rename` uses `MoveFileEx` without
`MOVEFILE_WRITE_THROUGH`. So `syncdir_windows.go` is a no-op, `DurableDirectorySync` is
`false` there, and the promise narrows to "atomic and verified", **not** "durable". The
product runs on Linux under systemd, where `syncdir_posix.go` provides the full guarantee.
`TestDurableDirectorySyncMatchesThePlatform` asserts the difference instead of hiding it
behind a green run.

The same platform boundary applies to the descriptor transport: `os.NewFile` takes an OS
handle on Windows, not a CRT descriptor, so only `0`/`1`/`2` are addressable by number
there. The arbitrary-descriptor case is Unix-only, which is what the Shell transport is.

---

## 6. What was deliberately NOT changed

`candidate_problems`, `cm_cred_digest_of`, `restore_file_atomically`, `cm_add_candidate_planned`
and `cm_delete_candidate` are **all still present and still the default**. Two reasons:

1. **They are the compatibility oracle.** A cutover that deleted the old implementation
   would have nothing left to compare against, and §A2 of the G1-A work established that
   the two engines refuse at different layers — a difference you can only keep observing
   while both exist.
2. **They are still used by production entry points.** `candidate_problems` is called by
   the read-only audit paths, `restore_file_atomically` by the Phase-D binary rollback
   (mode `0755`), and `cm_add_candidate_planned` by callers that are not `commit_server_config`.

Also unchanged: Shell installation, systemd, TLS, firewall, BBR and the menu. Nothing in
the Python Monitor or `sbox-cm` was touched.

### Deferred to UM-H

| Item | Why it is not deleted now |
| --- | --- |
| the jq branch of `cm_commit_audit_candidate` | still the default backend |
| `cp -a`/`chmod` backup branch | still the default backend |
| `mv -f` replace branch | still the default backend |
| `candidate_problems` / `cm_cred_digest_of` | compat oracle + non-commit callers |
| `restore_file_atomically` | Phase-D binary rollback (0755) |
| `cm_add_candidate_planned` / `cm_delete_candidate` | non-commit callers, and the differential corpus |

Deleting these is a separate, authorised step that requires the Go backend to be the
default in production first. UM-G1-B does **not** make it the default: `SB_CONFIG_ENGINE`
defaults to `shell`.

---

## 7. Evidence

All numbers below are from the exact head of this branch.

### Go

| Suite | Result |
| --- | --- |
| `go build ./...` / `go vet ./...` | clean |
| `go test ./...` (whole module) | **all packages ok** |
| `go test ./internal/configtxn` | 11 tests, incl. a 7-case fault matrix |
| `go test ./cmd/um-config-txn` | 12 tests (2 platform-gated) |
| `go test ./internal/configengine` | unchanged, jq 1.8.2 oracle |

The fault matrix asserts one invariant for every injected fault: **the live file is always
a complete config, either the old bytes or the new ones**. The cases are: candidate read
fails; backup write fails; `chmod 0600` fails; backup fsync fails; backup-directory fsync
fails; the rename fails; the directory fsync after the rename fails (the rollback case).

The backup's survival is asserted per case and follows the Shell: it is removed only when
the backup itself is untrustworthy (`write`/`chmod` failure), and kept when the backup is
correct but a later step failed — `commit_server_config` says `已保留备份` on exactly that
path.

The adapter is stricter than the library at one point, deliberately: `cm_commit_take_backup`
removes the backup on **any** failed backup step, including an fsync failure that the
library itself would tolerate. That is because the commit aborts there, `CM_TX_BACKUP_PATH`
is cleared, and the journal never records the path — so a surviving file would be an
orphan with unproven durability. The library keeps it because a step library must not
decide cleanup policy; the orchestrator does, and this is the orchestrator deciding.

### Shell

| Suite | Result |
| --- | --- |
| `tests/e3/test-m0-shared-lib.sh` | **27 PASS / 0 FAIL** (was 22; +5 fail-closed selector cases) |
| `tests/test-config-engine-adapter.sh` | **21 PASS / 0 FAIL**, 2 platform skips |
| `tests/test-config-engine-locking.sh` | 3 static PASS; runtime gated on `flock` |
| `install.sh` digest pin | updated `52e08db4…` → `564dcd19…`, verified by the suite |

The adapter suite runs the **same** `commit_server_config` on both backends and compares
return code, live bytes, backup bytes and mode, journal phase sequence and the structured
transaction result — across four scenarios: service stopped, service running, reload
failure → rollback, and a refused candidate. It reaches Go through a **logging shim**, and
asserts the engine was actually asked to `audit`, `backup` and `replace` (and `restore` in
the rollback case), so the comparison cannot pass by silently staying on the Shell path.

The selector fails closed, and this is asserted without needing a toolchain:

| Situation | Result |
| --- | --- |
| `SB_CONFIG_ENGINE` unset | `go` (**UM-G1 §7 default**; was `shell` through UM-G1-B) |
| `SB_CONFIG_ENGINE=go`, binary missing | commit fails, **no fallback**, live config untouched |
| `SB_CONFIG_ENGINE=<anything else>` | commit fails, live config untouched |

**Where the selector can be set, and where it cannot** (measured by
`tests/test-backend-selector-reach.sh`): the root CLI sources the library in its own
process, so `SB_CONFIG_ENGINE=shell` there is a real rollback and a real oracle. The
production **worker** refuses *any* `SB*` environment injection, fail-closed, and
`SB_CONFIG_ENGINE` starts with `SB_` — so the worker always runs the default. That guard is
not excepted for this one name: it is what stops a caller from redirecting the privileged
process. Rolling the worker's *backend* back is therefore a file-level action (restore the
previous library or engine), not an environment change. An earlier version of this table
implied the environment switch worked everywhere; it does not, and the suite now measures
the difference.

There is no automatic retry on the Shell path after a Go failure. A silent fallback would
turn a broken deployment into a successful-looking commit and would run the transaction
twice.

---

## 8. What is NOT proven here, and where it is proven instead

This is the honest boundary of the local evidence. It is not a gap in the design; it is a
gap in what a Windows development host can execute.

| Claim | Where it is proven |
| --- | --- |
| `flock` serialization of concurrent commits | Linux CI (`config-engine-adapter` job); local run is static-only |
| `0600` on backup and candidate | Linux CI (file modes are not meaningful on the dev host) |
| Symlink refusal for candidate and backup | Linux CI (symlink creation needs a privilege the suite does not require) |
| Arbitrary-descriptor credential inheritance | Linux CI (`os/exec` `ExtraFiles` is Unix-only) |
| `-race` | Linux CI `race` job (no C compiler on the dev host) |
| Real `sing-box check` on a validator-accepted corpus | Linux CI `config engine` job (unchanged from G1-A) |
| Byte parity against the production jq | Linux CI `config-engine-production-jq` job (unchanged from G1-A) |

The two `SKIP`s in the adapter suite and the one in the locking suite are all of this
kind — an absent platform capability, printed with its reason. None of them is a business
refusal being hidden, which is the failure mode G1-A §A2 was about.

---

## 9. Boundaries held

- **PRODUCTION HOLD**, **R1 HOLD**, `singbox_api` **DISABLED**, P1-10 **FAIL / NOT PROVEN**, **UM-F DEFERRED** — all unchanged.
- UM-G1-B did not change the default (`SB_CONFIG_ENGINE=shell`). **UM-G1 §7 does**: the
  default is now `go`, the installer installs the engine before the library that defaults
  to it, and a real install without an engine is fatal. See §11.
- No real server was contacted. Every path in every test is inside a `mktemp` sandbox.
- No production entry point was removed, and the Shell install/systemd/TLS/firewall/BBR paths are untouched.
- The PR is **Draft** and is not merged; #127 remains open.
- The trust anchor moved (the `install.sh` digest pin), and only because the pinned file
  changed. The pin is the mechanism that binds an installer to the reviewed bytes; leaving
  it stale would have made every fresh install fail closed.

---

## 10. UM-G1 hardening pass (identity, interruption, packaging)

G1-B shipped the steps; this pass closed the gaps that a source review of those steps
found, and turned the engine from a build into a component.

### 10.1 The two claims that were not checked

`Replace` performed two separate reads of a path: the audit, then the rename. A
substitute that is structurally CONSISTENT passes the audit, so "we validated a candidate"
and "we committed the file we validated" were different claims with nothing between them.
The orchestrator now captures the candidate's SHA-256 **before** `sing-box check` runs and
passes it as `--expect-sha256`; the engine refuses the rename when the file no longer
hashes to it, and re-hashes the live file afterwards so the committed bytes are the
validated bytes and not merely a valid document.

Before the check, not after: a digest taken after the checker returns only proves that
nothing changed since it returned, leaving the checker's own execution window — the window
a substituted document would be read in — uncovered.

The adapter suite's scenario 5 is the measurement: a checker that accepts the candidate
and then rewrites its credential, keeping the document consistent. The Shell backend
commits those bytes (`mv` has no notion of identity); the Go backend refuses, the live
config is untouched, and the transaction never claims a change.

### 10.2 An engine that dies inside the replace step

A killed process reports nothing, so a rename that already happened and a rename that never
started are the same exit code. `commit_server_config` treated every non-zero, non-4 exit as
"the file did not move" and told the operator the config was unchanged — while the live
path could already hold the new configuration.

The outcome is now decided from the file, on every outcome including success: the live
digest is either still the backup's, already the candidate's, or neither. "Already the
candidate" from a step that did not report success becomes the unverified-replace path
(roll back, never reload). "Neither" becomes manual intervention with `changed=true`, the
journal kept and no reload. `tests/test-config-engine-interrupt.sh` injects each of those
deaths; `tests/e3/test-m1-crash.sh` now also runs on the Go backend in CI, so the
orchestrator-kill contract is proven on the backend that is becoming the default.

### 10.3 Preconditions instead of degraded guarantees

Refused, because in each case the guarantees would be about a file somebody else can
change: a candidate that is not a regular file, a candidate with more than one hard link, a
backup path that already holds bytes, and a live directory whose mode lets group or others
write. The hard-link and directory checks answer "unknown" on Windows rather than guessing
(Go synthesises 0666/0777 there), so they skip instead of failing every commit on a
platform where the answer would be fiction.

### 10.4 Metadata compatibility with the Shell path

| Aspect | `cp -a` / `restore_file_atomically` | Go step |
| --- | --- | --- |
| backup mode | source mode, then `chmod 0600` | created `0600`, then `chmod 0600` |
| backup owner/group | preserved from the live file | the invoking user (root in production) |
| backup timestamps | preserved | now |
| restore mode | `chmod <mode>` on the temp, then rename | same |
| restore owner | from the backup via `cp -a` | the invoking user (root in production) |
| restore fsync | none | file and directory |
| restore verification | `cmp -s` | byte compare of the read-back file |

Both end with a root-owned file at the requested mode, which is what the product requires:
the config is `0600` and the Phase-D binary rollback is `0755` and executable
(`TestRestoreKeepsTheBinaryExecutable` pins the execute bit explicitly, because a mode that
round-trips for a config and loses the execute bit would break a binary rollback and no
config test would notice). The differences are the backup's owner and timestamps — the
filename carries the time, and nothing reads a backup's mtime — and ACLs/xattrs, which
`cp -a` carries and this does not. The config is root-owned `0600`; an ACL on it is not
part of the contract the rollback needs, and inventing one would be a second policy.

### 10.5 Worker rollback reasons

`_commit_failed` reported "reload/健康检查失败，已自动回滚" for the unverified-replace
rollback, where no reload ever happened — sending the operator to the service for a
disk-level outcome. `rollback` is now split on `reload_performed`, the two `rollback_manual`
causes are told apart, and the unverified-replace rollback keeps `E_COMMIT_FAILED` with an
accurate message rather than inventing a new frozen error code. No journal field, phase or
code was added or redefined.

### 10.6 Packaging: a component with a provable identity

`um/scripts/build-release.sh` produces `um-config-txn-<version>-<goos>-<goarch>` for
linux/amd64 and linux/arm64 only, plus `SHA256SUMS` and an `artifact.json` carrying the
version, commit, toolchain and every digest. `-trimpath`, and the version is passed in
rather than taken from the clock.

The installer proves identity before anything is placed: regular file, not a symlink,
version present and not `dev`, digest matching — mandatory outside a sandbox prefix. The
staged copy is re-checked, the previous binary is kept as `um-config-txn.prev`, the rename
is the last step, and the installed file is hashed again afterwards so a rename that landed
on the wrong inode rolls back instead of shipping.

Resolution is from absolute protected paths only, never `PATH`, and a candidate that group
or others can write is refused: replacing it would be privilege escalation dressed up as a
configuration change.

### 10.7 What this pass does NOT close

The default backend is **still `shell`**. Turning it on requires a published release
artifact with a pinned digest, and nothing in this repository publishes one. The code path
is complete and tested against locally built artifacts; the missing input is the published
digest, and until it exists a `go` default would make every fresh install fail closed at
the first configuration change. That is the single remaining gate for the cutover, and it
is a release-engineering step, not a code step.
