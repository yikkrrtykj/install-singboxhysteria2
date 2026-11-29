# UM-LT implementation evidence — final security closure (L1–L5)

Status: final implementation evidence for Implementation PR #136 (branch
`codex/um-linux-traffic-export`) on top of the published/frozen rev-7 contract.
This file records only commands/results actually observed in isolated local/CI
environments. No production, Cloudflare, DNS, certificate, VPS, SSH, R1 or paid
resource was touched. `singbox_api` stays **DISABLED**; P1-10 remains **FAIL**;
PRODUCTION HOLD, R1 PRODUCTION HOLD and UM-F DEFERRED remain in force.

## 0. Baselines (verified against GitHub and local git)

- Contract publication: PR #135 merged by ordinary Merge Commit
  `8a3759ba1e9b830dc0cf7f93c25b69b9096fc3e3` (parents
  `3bf1fadf32f84aead0433b1534619cb9820d2e44` +
  `f24cc3d15ce87fa0ca746e199d3a3a5fef34b0ce`, tree
  `834d99610b93a1e2a1ba7918debe7420f8731043`).
- rev-7 publication-status correction (L2): PR #137 merged `c99390db3c4dccffd706f08640bc17c1c443409f`
  (parents `8a3759ba…` + `251a75665eaf3f53770a1234fba1839c09fa4e35`, tree
  `f7ff201b724017296e1c499f19574439ced550d1`; docs-only, 10 rev-7 markdown files).
- Implementation branch merged `main` (`c99390db`) in commit `a9a7ebd4`;
  reviewed code head `d01f1f40`; reviewed docs head `1e1503e2` before this
  closure work.
- Frozen `docs/um/contracts/v1/rev7/*` schemas/fixtures/vectors are byte-identical
  to `8a3759ba`; rev-5/rev-6 contract files are untouched.

## 1. L1 — fail-closed export authorization (FIXED)

### Code

- `um/cmd/um-agent/main.go`: `--monitor-export-owner-uid`,
  `--monitor-export-group-gid` and `--monitor-export-mode` are now **required**
  when `--monitor-export-file` is set. Missing, empty, negative, zero/root,
  non-decimal, non-octal, uint32-overflow or non-`0640` values make the export
  source **not collected** (honest unavailable sentinel) while system/services
  and all other sources keep working. There is **no no-check bypass mode** and
  the values are never center-supplied.
- `um/internal/linuxobs/monitor_export.go`: `ValidateMonitorExportAuth`
  enforces non-root owner UID > 0, dedicated group GID > 0 and exact file mode
  `0640` on every read.
- `um/internal/linuxobs/monitor_export_open_linux.go` (new): Linux reader uses
  descriptor-relative traversal (`openat` with `O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC`
  per component), opens the final file `O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK`
  (so a FIFO cannot block), and verifies the **actual opened descriptors**:
  parent directory regular dir / non-root owner / dedicated group / exact
  `2750` / no POSIX ACL; final file regular / non-root owner / dedicated group /
  exact `0640` / no POSIX ACL / ≤ 64 KiB. It also requires the effective/real
  UIDs be non-root and that the `sboxmon-export` group has exactly the
  non-root agent user (no extra member, no other user with that primary GID).
- `um/deploy/linux/audit-monitor-export.sh` (new): read-only operator audit for
  the whole boundary (principals, dedicated group membership, dir `2750`, file
  `0640`, no ACL, env-var completeness/match, plus live `runuser` OS checks).
- `um/deploy/linux/um-agent.service` / `install-agent.sh` / `um/docs/um-b3-runbook.md`
  / `docs/monitor-v2-traffic-export.md`: document the required four variables,
  fail-closed semantics and the diagnosis/audit commands; the previous
  "backward-compatible no-check mode" text is removed.
- `um-agent diagnose-export` (new CLI): closed-code, payload-free diagnosis
  (`ok|disabled|path_invalid|auth_config_invalid|missing|open_rejected|not_regular|dir_invalid|acl_present|group_invalid|root_forbidden|too_large|empty|parse_invalid`).
- `monitor-v2/export/writer.py`: POSIX `fchmod(0640)` is now fail-closed on the
  temp file before the atomic rename.

### Tests (red-first → green)

- `um/internal/linuxobs/monitor_export_auth_test.go`: the original code was
  demonstrated red (13/13 fail-closed cases silently **succeeded** through the
  no-check path) and now green: all-unset, missing owner/group/mode, negative,
  zero/root, overflow, `0660`/`0644`/`0600`/`0750`/`04640`; system/services stay
  `ok` in every case; export-disabled behavior is unchanged and byte-identical.
- `um/cmd/um-agent/monitor_export_cli_test.go`: 21 fail-closed parse cases plus
  3 positive cases (0640/640/uint32-max ids) and `platformCollector` wiring.
- `um/internal/linuxobs/monitor_export_owner_unix_test.go`: real POSIX matrix —
  wrong owner/group, `0600`/`0660`/`0644` file modes, `2770`/`0750`/`2755`
  directory modes, extra group member, foreign user with the group as primary
  GID, symlinked parent directory, symlinked final file, FIFO (must not block,
  2 s bound), foreign POSIX ACL (`setfacl`, plus a binary xattr parser case),
  concurrent atomic replacement (40 reads, never torn/invalid), and the
  matching owner/group/mode positive case.
- `um/deploy/lab/linux-source-auth-systemd-lab.sh` (new, isolated Linux root CI
  lab, never a production host): real distinct non-root OS users
  (`sboxweb`/`umagent`), real dedicated `sboxmon-export` group, real
  `/run/singbox-monitor-export` `2750`, real monitor-v2 writer publishing as
  `sboxweb`, real `um-agent` binary. **34/34 PASS**, including:
  - positive authorized non-root read via `diagnose-export` → `ok`;
  - the full negative matrix with closed codes (disabled, path_invalid,
    auth_config_invalid ×8, dir_invalid ×5, not_regular ×3, acl_present,
    group_invalid, open_rejected ×2, too_large, non-blocking FIFO);
  - real OS EACCES: `umagent` cannot write/delete the export, cannot create in
    the export directory, cannot read the monitor `service.api` secret or the
    monitor state directory;
  - `audit-monitor-export.sh` PASS on the compliant boundary and REJECT on a
    group-writable export file;
  - real non-root end-to-end: `sboxweb` export → real `um-agent run --once` as
    `umagent` → real `um-center` SQLite `ok|fresh` (2 inbounds);
  - real isolated **systemd** coexistence: hardened monitor exporter unit
    (`ProtectSystem=strict`, `ReadWritePaths=-/run/singbox-monitor-export`) plus
    the **real** `um-agent.service` unit (its sandbox, `NoExecPaths` drop-in,
    `CapabilityBoundingSet=`, `User=umagent`) reading the export `ok`.
- `um/deploy/lab/linux_traffic_e2e_lab.py` now runs `diagnose-export` before
  observation-expecting agent runs and fails with the closed code instead of a
  generic unavailable result.

## 2. L2 — rev-7 published-status correction (FIXED / MERGED)

- PR #137 (docs-only, 10 rev-7 markdown files): `8a3759ba` status replaced with
  PUBLISHED/FROZEN provenance (merge commit, parents, tree, exact-head CI
  `46177462500` et al. 30/30, post-merge `main` CI `46178501631` et al.,
  independent delta review CLEAN, Codex Review 0 findings).
- Merged by ordinary Merge Commit `c99390db` (tree `f7ff201b`, identical to the
  reviewed HEAD tree); CI on the exact PR head 20/20 SUCCESS; independent review
  of the final head: **CLEAN, no P0/P1/P2/P3**.
- No normative rule, schema, fixture, vector or rev-5/rev-6 history was changed;
  `docs/um/contracts/v1/rev7/*` remain byte-identical to `8a3759ba`.

## 3. L3 — history storage and capacity bounds (FIXED + MEASURED)

### Retained approved semantics (unchanged)

64-report raw ring per node; 900 s history buckets; 30 d active retention (+30 d
Policy-B archive tail); independent `source_epoch`; lower-bound semantics;
bounded status; normalized projection. The full signed `traffic_observation` is
**not** retained as a 30-day raw copy (`snapshots.payload_json` stores the rev-5
base projection; both `traffic_observation` and the dangling
`contract_revision` are stripped before storage).

### Minimal bounded-growth fix (epoch churn)

The bucket key includes `source_epoch`, so a monitor restarting every few
seconds would create an unbounded number of bucket rows for one 900 s window.
`trafficMaxEpochsPerBucket = 2` now keeps only the newest two epoch samples per
`(node, inbound_tag, bucket_start)` inside the ingest transaction. This is a
storage bound only: retained rows keep their own `source_epoch`, nothing is
merged, and no query differences across epochs (history rows keep
`gap_before_seconds = nil` across epoch changes).

### Edge-case tests (`um/internal/store/b2_traffic_l3_test.go`)

- frequent monitor restarts: 5 epochs in one 900 s window → exactly 2 newest
  retained, each with its own epoch; no cross-epoch gap/delta; direct SQL
  confirms the retained set;
- late report / spool replay: newer report first then a late older report →
  newer metadata retained, replay is `duplicate`, spool-replay idempotent;
  `NULL` downlink stays `NULL` (never coerced to `0`); same-timestamp lower
  sequence cannot regress the bucket;
- boundary-bucket dedupe: an unavailable raw row does not hide a measured
  bucket row (`traffic_history_view` fix uses tag/kind/epoch/measured-value
  correlation); status-only real-epoch report supersedes latest values and
  creates **no** bucket rows; zero epoch is never a bucket key;
- retention/archive/purge/quota: 30 d active rolling delete of reports,
  observations and buckets; archive tail retained before T+30 d and fully
  deleted after; explicit purge removes all rev-7 tables; Policy-B overlap
  quota rejects when traffic bytes exceed the (test) budget; capacity
  accounting counts report + bucket bytes (calibrated ~416 B/bucket to cover
  real table+index overhead, previously undercounted).

### Measured SQLite capacity (`UM_LT_CAPACITY=1 go test ./internal/store -run TestUMTLTrafficCapacityMeasurement`)

150 nodes / 30 days / 30 s cadence, actual SQLite `dbstat` bytes with **table +
all indexes**, plus high-frequency restart churn (4 epochs per 900 s window,
capped at 2 retained):

| scenario | projected bucket rows | table-only | with all indexes | 2× overlap (traffic only) |
| --- | --- | --- | --- | --- |
| stable, 2 inbounds | 864,000 | 0.17 GiB | **0.36 GiB** | 0.73 GiB |
| stable, 8 inbounds | 3,456,000 | 0.67 GiB | **1.40 GiB** | 2.79 GiB |
| churn 4 epochs/window, 2 in | 1,728,000 | 0.42 GiB | **0.79 GiB** | 1.58 GiB |
| churn 4 epochs/window, 8 in | 6,912,000 | 1.67 GiB | **3.10 GiB** | 6.19 GiB |

Full DB+WAL sample in the same run: db ≈ 30–57 MB, WAL 0 after `wal_checkpoint(TRUNCATE)`.
Separate categories are reported, never conflated: (1) new rev-7 traffic tables
(above), (2) existing B1–C data measured in the same DB — the rev-5 snapshot
base projection alone projects to ≈13.5 GiB at 150 nodes/30 s/30 d, so
**combined active** traffic+base ≈16.6 GiB and combined 2× overlap ≈33 GiB;
(3) full DB+WAL; (4) active/archive overlap. **This is NOT a whole-Center
capacity acceptance PASS**: rev-7 traffic tables are bounded and below the 5 GiB
planning basis even under restart churn, but the pre-existing rev-5
snapshot-body retention already exceeds the 5 GiB planning basis at the 30 s
fleet-wide worst case. Production capacity/backup/restore acceptance remains
**UM-E** (owner sizing/cadence decision), and no retention/bucket/capacity
contract was changed.

## 4. L4 — real protocol, installation and deployment boundaries

- **Real Reality + Hysteria2 lab** (exact head): workflow run `46241568896`,
  job `real-protocol-traffic-lab` = SUCCESS, **15/15 stages, 316 assertions**.
  Real sing-box 1.14.5 pinned SHA
  `ca57e405be6b7dc79a0efa91823a0cc4d81138cbe4a9aacbfd749c65e6fca3b2`; real
  `vless-in` Reality, real `hy2-in` Hysteria2 (no `mixed`), real monitor-v2
  web/export, real Linux agent, real center/SQLite/query; upload/download
  direction, per-inbound attribution, epoch reset, stale, stream gap,
  short/long connections, replay, no double counting, privacy and no-fake-peak
  assertions.
- **Real multi-user permission + isolated systemd lab** (exact head): same run,
  job `source-authorization-and-systemd-lab` = SUCCESS, **34/34 PASS** (details
  §1).
- **Installation matrix**: `monitor packaging on debian-12` SUCCESS; the
  ubuntu-24.04 job failed on apt network connectivity to `archive.ubuntu.com`
  (external flake, recorded honestly) and was rerun on the same SHA.
  The matrix is a real container install/upgrade/rollback/uninstall run of the
  real monitor deploy code with a recording `systemctl` mock — it is **not** a
  privileged live-VPS systemd acceptance.
- **VPS/production remains HOLD.** Real VPS deployment, real production
  Monitor upgrade and real non-root production permission/flow acceptance are
  **NOT RUN** and are not claimed.

## 5. L5 — remaining P3 closure and UM-D interface

| P3 item | Conclusion |
| --- | --- |
| evidence run-ID label | **FIXED** — this document records exact run/job IDs bound to the exact final head |
| stage count | **VERIFIED** — 15/15 stages, 316 assertions (real lab); 34/34 assertions (source-auth/systemd lab) |
| admin/base projection `contract_revision` | **FIXED** — `projectSnapshotStorageBody` strips `traffic_observation` **and** dangling `contract_revision`; center/lab tests assert both absent |
| owner env fail-closed | **FIXED** — required, no no-check mode, malformed values fail closed (§1) |
| FIFO / operator negative tests | **FIXED/VERIFIED** — FIFO non-blocking rejection + `audit-monitor-export.sh` negative matrix in the real lab |
| frozen rev-7 overlay actually loaded | **FIXED** — center rev-7 tests load the **real** `docs/um/contracts/v1` + `rev7/` overlay via `Config.LoadContracts()` (no synthetic candidate schemas); lab self-check also validates the committed fixture |
| bucket boundary dedupe | **FIXED/VERIFIED** — `traffic_history_view` correlation fix + L3 boundary test (§3) |
| source-audit rollout version | **FIXED** — `-monitor-export-source-audit UM-LT-SOURCE-AUDIT-v1`; missing/mismatched value omits `collect.monitor_export` and rejects rev-7 ingest (tested) |
| store quota calibration undercount (final-review P3) | **FIXED** — bucket base raised to 496 B (measured 421–486), report-ring inbound estimate raised 128→448 B |
| in-place `traffic_history_view` edit inside unreleased migration v14 (final-review P3) | **DEFERRED WITH REASON** — schema v14 has never been released/deployed (implementation PR unmerged); append-only migration discipline applies to released schemas and the code now documents that any post-release view change must be a new v15 migration |
| zero-epoch defense-in-depth guard test coverage (final-review P3) | **FIXED** — `TestTrafficL3ZeroEpochNeverKeyedAsBucket` proves a zero epoch with data never creates a bucket row |
| rev-7 config omission caused by schema vs audit gate (final-review P3) | **VERIFIED** — the audit gate has its own isolated test (`TestRev7SourceAuditRolloutVersionGate`); the schema-gate test intentionally loads a center without the rev-7 overlay |
| evidence run-ID/stage-count labels (final-review P3) | **FIXED** — counts corrected in this document and the final run IDs are bound to the final head |

UM-D consumption contract: [`um-lt-umd-consumption-contract.md`](um-lt-umd-consumption-contract.md)
defines latest/raw-ring vs 900 s bucket resolution (no 30-day 30 s raw history),
byte-vs-bit rate units (`*_rate_bps` are **bytes/second**), observation epoch
and no cross-epoch differencing, lower-bound labelling, freshness/staleness,
gaps, unavailable vs zero, bounded per-window epoch samples and cross-node
aggregation limits.

## 5.1 Codex Review finding on the pre-merge head (FIXED)

Codex Review completed on head `31302c09` with one **P2** finding: in
`QueryLatestTraffic`, the "newest state is unavailable → suppress value rows"
subquery did not apply the caller's requested `from`/`to` window, while
`QueryLatestTrafficStates` did. A later outage could therefore erase valid
values from an earlier requested historical range and disagree with the state
header.

Fix: the suppression sub-selection now applies the identical
`(event_id, node_id, observed_at)` window predicates to both the candidate state
and its newest-row choice, so `/web/api/traffic/latest` (points) and its
`observations` header always describe the same window. Regression:
`TestTrafficQueryLatestRespectsRangeForUnavailableSuppression` (unbounded
suppresses after an outage; a window ending before the outage returns the value
**and** the matching `ok` state; an outage-inclusive window suppresses).
Re-reviewed after the fix (see final archive comment).

## 6. Exact-head quality evidence (final closure head)

Branch head when this evidence was written: `b3eb7291f64512766567192e435d1d1479db4be3`
(tree `c4da443fecb90f40e3538e8817b10e561399223d`). This docs commit is the
last commit; the final exact-head CI/lab results that bind to the final HEAD are
recorded in the PR #136 archive comment and on Issue #127.

| Workflow | Result (b3eb7291) |
| --- | --- |
| UM-LT real-protocol traffic lab (real-protocol + source-auth/systemd jobs) | SUCCESS (run `46241568896`) |
| Unified Monitor Go (native ubuntu/windows, linux-race, coverage, govulncheck) | SUCCESS (run `46241568995`) |
| shell-tests | SUCCESS (run `46241569017`) |
| p6b2-foundations | SUCCESS (run `46241568938`) |
| monitor-packaging | SUCCESS (run `46241568872`) |
| quality-receiver | SUCCESS (run `46241568873`) |
| UM-C Web and Browser Lab | SUCCESS (run `46241568876`) |
| HY2 BBR defaults | SUCCESS (run `46241568964`) |
| UM-LT installation matrix | debian-12 SUCCESS; ubuntu-24.04 apt-network flake → same-SHA rerun (see PR archive) |

Local full regression before push: `cd um && go vet ./...`,
`go test -count=1 ./...` all packages PASS (including `cmd/um-agent`,
`internal/linuxobs`, `internal/center`, `internal/store`, `internal/contract`,
`internal/schema`, `internal/web`); Python: monitor export suite 57 tests OK
(3 skipped on Windows), lab contract suite 58 tests OK, lab self-check PASS
(20 checks, 1 skip), `gofmt` clean on changed files.

## 7. Holds and non-goals (unchanged)

PRODUCTION HOLD; R1 PRODUCTION HOLD; `singbox_api` DISABLED / P1-10 FAIL; UM-F
DEFERRED; no UM-D/E/F/G start; no #48 reopen; no #127 close; no
Cloudflare/DNS/certificate/VPS/SSH/paid resource; real VPS deployment and
production Monitor upgrade remain HOLD and must be authorized separately.
