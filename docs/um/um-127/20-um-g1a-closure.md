# 20 — UM-G1-A closure: the read-only config engine, and what CI found

**Date:** 2026-12-04
**Branch:** `codex/um-g1a-config-engine` · **PR:** #142 · **Refs:** #127
**Baseline:** `main = a03d36aba8f9503956d29fa6acb08b497c483d9c`

This record closes UM-G1-A. It is the evidence for the stage, and it is deliberately
written around the three things that were **wrong** rather than the thing that was built:
a green run that was green for the wrong reason is the failure mode this stage could most
easily have shipped.

---

## 1. What landed

Stages 1–3 of the engine, in `um/internal/configengine`. Read-only by construction: it
validates, generates a candidate into a caller-supplied path, and compares. It never
writes the live configuration, never takes `config.lock`, never journals, never reloads or
restarts `sing-box`, and replaces no production entry point.

| File | Lines | What it reproduces |
| --- | --- | --- |
| `ordered.go` | 841 | ordered JSON document: key **insertion** order, number lexemes preserved, jq's `==` and `//` |
| `jqprint.go` | 322 | jq's printer: `to-scientific-string`, escape table, two-space layout |
| `validate.go` | 674 | `client_structure_problems` + `candidate_problems` as typed codes |
| `generate.go` | 242 | `cm_add_candidate_planned` / `cm_delete_candidate`, byte-identical |
| `digest.go` | 259 | the frozen `SHA256(uuid + "\n" + password)` and the Mihomo renderer |
| `shadow.go` | 287 | the differential harness |

Why an ordered model rather than `encoding/json`: `19` established that there is no
server-config renderer — every change is a `jq` transform of the existing file — so a
candidate's bytes are a property of jq's printer. `encoding/json` sorts map keys, which
would reorder every object and break byte parity for a reason unrelated to the operation.

### The refusal happens at a different layer in each engine

| Engine | Where an add is refused |
| --- | --- |
| Go | `GenerateAddCandidate` audits the **live** document before any bytes exist |
| Shell | `cm_add_candidate_planned` does **not** audit the live document; the missing inbound makes `select()` match nothing and `+=` land on `null`, which jq accepts. The refusal is one layer up, in `commit_server_config`, which audits the **candidate** |

Measured: for all four corpus documents the audit refuses, the Shell **writes** a
candidate with `rc=0`, and the commit gate is what rejects it. "The Shell writes no file"
is therefore false, and the only checkable claim is "no **committable** candidate exists".

### Type identity, not text

An earlier version rendered each field to a string before comparing. Measured against jq
1.8.2, that inverted both directions at once:

| Case | jq | text-flattening | consequence |
| --- | --- | --- | --- |
| names `[0]` vs `["0"]` | differ | equal | **fail-open** — would commit what the Shell refuses |
| names `[0,"0"]` on one side | no duplicate | duplicate | **fail-closed** — would refuse what the Shell accepts |

Fixed by carrying the value: `DashSlashDash` reproduces `//` (collapses **only** absent /
null / false; `0`, `""`, `{}`, `[]` survive), `Equal` reproduces `==`. `null` **elements**
in `inbounds`/`users` are tolerated (jq reads `.tag` on null as null, `rc=0`); every other
non-object is a jq runtime error and is modelled as `ErrNotValidated`.

`GetCredentials` refuses an empty name **before** matching. The earlier comparison made
`""` match an unnamed user and return its uuid and password — a credential leak.

---

## 2. Three CI defects, one of which was hiding the others

The previous exact-head run (`47384749941`) failed four jobs. All three causes are fixed
at the cause, not at the assertion.

### 2.1 The jq pin existed in one job out of five

`TestOracleIsThePinnedVersion` failed in `postgres`, `coverage`, `native (ubuntu-24.04)`
and `linux-race` with `oracle is "jq-1.7", but the parity table was measured against
jq-1.8`. The pin lived only inside the `configengine` job, so every other job that ran
`./...` picked up the runner's distro jq.

One shared install path, `.github/actions/pinned-jq`, now used by all four. Provenance is
enforced by digest, verified against the release's own `sha256sum.txt`
(`b1c22172…870f`, `2267912` bytes). **The assertion was not relaxed, the test was not
skipped, and the expectation was not edited.**

### 2.2 A skip gate that was passing on skips

`config engine (byte parity + real sing-box)` failed its "no oracle-dependent test may
skip" step on four corpus documents. Those four are legitimate **business rejections**, so
they are now asserted rather than skipped (`assertAddRefusedByBothEngines`).

### 2.3 Ten tests that were not running at all

`runShellAdd` passed the planned credential as a bash **positional argument**. On Windows
the MSYS runtime re-parses an argv element containing JSON quotes and empties **every**
positional parameter, so the shell ran `jq` with no input: zero bytes, exit zero, and the
test read the empty candidate as "the Shell refused the add". Ten of fourteen documents
took that branch and were reported as skips.

Two changes:

- the credential travels on **stdin**, duplicated to fd 8 inside the shell (`exec 8<&0`) —
  which is also the transport the product uses, so the secret is no longer in bash's argv;
- `readCandidate` distinguishes a **non-zero exit** (a refusal) from a zero exit with a
  missing, empty or unparseable candidate (a broken run, which fails the test).

### 2.4 "Both engines rejected it" is not evidence

Every corpus document carries a placeholder Reality key and a `/root/sbox` TLS path, so
`sing-box` rejects all of them at load time. The suite could prove agreement on a
rejection — which two engines reach on garbage — but never that a legal candidate is
**accepted**. That is half of what the job is named for, and it was missing.

`testdata/validator/server-config.json` is a document the binary accepts. The test fills
two placeholders from the oracle's own generators (`generate reality-keypair`,
`generate tls-keypair`), requires the **pristine** document to pass `sing-box check` before
asserting anything about a candidate, and then requires both engines' add and delete
candidates to be accepted, byte-identical, and committable by the Shell's own
`candidate_problems` audit.

---

## 3. Production does not run the jq the contract was measured on

`install.sh` installs jq through the distro package manager with no version pin. The first
version of the conformance job downloaded the **1.7.1 release asset** and would have
certified it — then the job failed on its own premise check and produced the finding:

| | |
| --- | --- |
| apt package version | `1.7.1-3ubuntu0.24.04.3` |
| `/usr/bin/jq --version` | **`jq-1.7`** |

Ubuntu's build of jq 1.7.1 **reports itself as 1.7**, so the release asset is not the
binary production has, and no version string identifies the distro build. The job
therefore runs the **packaged executable**, asserts the **1.7 series** (a new jq whose
behaviour was never checked fails with a re-measure instruction rather than quietly
certifying something production does not run), and requires the pin test to still
**reject** it for the stated reason.

**The pin stays strict at 1.8.2.** Two jq versions are not "naturally equivalent", and
treating them as such is the mistake the pin test exists to prevent. What is claimed is
narrower and checked: on this corpus the two agree, so an engine that matches one matches
the other for the operations this product performs.

---

## 4. Independent review: one defect, and it was a silent one

`formatNumber` refuses a coefficient longer than `maxCoefficientDigits`, and returns the
literal `0` on refusal. The comment above that constant claimed the caller would "produce
a file jq rejects, which fails loudly at the next step". **That was false**: `0` is valid
JSON, so nothing failed and the number was silently replaced.

The bound that was supposed to make it unreachable was only half there: `Parse` gated the
**exponent** and left the **coefficient** unbounded, so a hand-edited config carrying a
5000-digit integer parsed, printed as `0`, and would have been committed as `0`.

Fixed by gating the coefficient in `Parse` — significant digits, leading zeros dropped and
trailing kept, because that is exactly the quantity the printer bounds. Silent corruption
becomes a refused parse with a position.

`TestEveryParsedNumberIsPrintable` now asserts **value preservation**, not just "the output
still parses". The old assertion passed on `0` for every input, which is why this went
unnoticed: a validity check cannot see a number that changed.

Two comments that had drifted from the code were also corrected — one still pointed at a
`FieldText` helper that no longer exists, the other still said every non-string field reads
as `""`, which is the exact collapse the type-identity fix removed. Either would have
invited a future maintainer to "restore" measured-wrong behaviour.

---

## 5. Exact-head evidence

Head `0b99ed09`. Two runs, both green:

| Run | Scope | Result |
| --- | --- | --- |
| [`47406468722`](https://github.com/yikkrrtykj/install-singboxhysteria2/actions/runs/47406468722) | push (`b0af782d`) | **8 / 8 jobs success** |
| [`47406481003`](https://github.com/yikkrrtykj/install-singboxhysteria2/actions/runs/47406481003) | pull_request | **success**, `mergeStateStatus: CLEAN` |

The engine job is required to pass a specific list rather than merely not fail, so a green
run cannot be a run where the assertions did not execute.

- Byte parity / shadow / real `sing-box` / accept gate: **0 skips**. Linux log:
  `accept gate: pristine accepted, 1 delete candidate(s) accepted, add of "alice" accepted by both engines`.
- Production conformance: `jq-1.7 (Ubuntu 1.7.1-3ubuntu0.24.04.3) agrees with every differential assertion`.
- Local (Windows + Git Bash, `sing-box 1.14.3`): 212 PASS / 0 SKIP / 0 FAIL. The same suite
  with jq 1.7.1 on `PATH`: 211 PASS / 0 SKIP, the only failure being the deliberate pin
  assertion.

Byte parity, the shadow run, a real `sing-box check` and the accept gate are all proven
**in Linux CI**, which is where `19` recorded they could only be proven.

---

## 6. Boundaries held, and what is carried forward

PRODUCTION HOLD · R1 HOLD · `singbox_api` DISABLED · P1-10 FAIL / NOT PROVEN · UM-F
DEFERRED. No production config or key was read, written or committed; all fixtures are
synthetic. No second `config.lock`, commit engine, journal, renderer or digest was created.
UM-G1 Stage 4–6, UM-G2, UM-H, UM-F and Final Release are not started. #127 is not closed.

- **`G1A-C1..C3`** capacity gates stay open to Final Release (30 s full-fleet projection
  FAIL at 117 % of 32 GiB). **MEASURED is not PASS.**
- `MaxDepth = 100` and the numeric magnitude bounds are documented divergences from jq's
  own limits, asserted in tests rather than left implicit.
- The Windows/Git Bash environment cannot host the byte-parity or `sing-box` oracles;
  local results are semantic, and the Linux runs above are the authority.
- Stage 4 (the write transaction) is **not** authorized by this record; it is the next
  stage, and it must preserve `config.lock` as the only lock, the journal format and phase
  ordering, and the `cm_tx_journal_phase` in-process hook boundary.
