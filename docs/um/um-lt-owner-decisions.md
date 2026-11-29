# UM-LT — Owner decisions, assumptions and requests

Status: **PUBLISHED / FROZEN decision record for the rev-7 contract package on
`main`** (merged via PR #135 ordinary Merge Commit
`8a3759ba1e9b830dc0cf7f93c25b69b9096fc3e3` on 2026-11-28, reviewed contract HEAD
`f24cc3d15ce87fa0ca746e199d3a3a5fef34b0ce`, tree
`834d99610b93a1e2a1ba7918debe7420f8731043`). **Contract publication does not
grant production deployment or `service.api` authorization.** Implementation
and runtime acceptance evidence are tracked in Implementation PR #136
(`um/docs/um-lt-implementation-evidence.md`) and Issue #127.

## 1. Decisions already made / carried into this revision

| ID | Decision | Source / scope |
| --- | --- | --- |
| OD-LT-01 | Linux traffic capability is delivered through a new **read-only local monitor-v2 file export** consumed by the unprivileged agent, not through `service.api` | UM-LT goal brief; B4 read-only investigation follow-up; existing `docs/um/um-b4-data-source-investigation.md` |
| OD-LT-02 | The rev-7 source is a **lower bound from the monitor observation epoch**, never a daemon-lifetime total or exact counter | goal brief; [`um-lt-data-semantics.md`](um-lt-data-semantics.md) |
| OD-LT-03 | `singbox_api` stays **DISABLED**; P1-10 remains **FAIL**; no `service.api` credential is accepted/delivered by the agent or center and no security gate is weakened | owner decision `docs/um/um-127/10-owner-decisions-rev6.md` §3, retained |
| OD-LT-04 | No new write-capable credential holder; the monitor keeps its existing secret internally and exports none; the agent gets only read access to one aggregate file | goal brief; [`um-lt-source-authorization-audit.md`](um-lt-source-authorization-audit.md) |
| OD-LT-05 | The export file shape is the cross-agent reconciled format `schema: singbox-monitor-traffic-export`, `schema_version: 1`, `source: monitor-v2`, with file-only observability (`generated_at`, `monitor_stale`, `monitor_last_success_at`); the report source token remains `monitor_readonly_export` | lead reconciliation (umlt-monitor/umlt-go/umlt-e2e), recorded in overlay §4.3 |
| OD-LT-06 | Rev-7 is an **additive, default-disabled** overlay: no new endpoint/header/signing string/error code; base `v` stays 1; `contract_revision: 7` is the discriminator | goal brief; overlay §0 |
| OD-LT-07 | The contract PR is **conditionally mergeable but not merged by its author**; independent review PASS + exact-head CI + Owner conditional authorization + normal Merge Commit only | goal brief; §4 below |
| OD-LT-08 | The implementation PR is a separate deliverable and is **not merged/authorized** by this contract PR; real labs and production remain unauthorized | goal brief; [`um-lt-scope-and-acceptance.md`](um-lt-scope-and-acceptance.md) |
| OD-LT-18 | Explicit rev-7 agent-version gate (`CFG-REV7`): the rev-7 Linux agent build advertises signed `agent.version >= 1.1.0` (`MIN_REV7_AGENT_VERSION`; current rev-5 agent is `1.0.0`). The center tracks the latest version from a successfully authenticated signed snapshot and MUST omit `collect.monitor_export` entirely—not emit `false`—while the version is unknown, missing or older; once a signed snapshot reports `>=1.1.0`, a stored source-enable flag becomes effective at the next config pull, and a later older reported version (agent rollback) makes the center omit the key again. This is a compatibility gate, not an authorization; comparison is numeric `major.minor.patch` (eligible iff `major > 1` or `major == 1 and minor >= 1`) | lead review correction 2026-11-28; normative in overlay §11.1, config schema description, `rev7/negative-vectors.json` `gating_rules`/`NEG7-CFG-04..07`, compatibility §2–§3 and runbook §0/§3/§8 |
| OD-LT-19 | Independent-review correction record (PR #135, reviewed HEAD `1aa71abe`): (P1) export permission model corrected to operator-created `/run/singbox-monitor-export/` owned by the non-root monitor user, group `sboxmon-export` containing only the non-root agent user, `2750`/`0640`, no ACL (the earlier root-owned directory could not be written by the non-root monitor and would have required agent group-write); (P2) `rev7/traffic-export.schema.json` + positive/negative export vectors added and executed to the schema stage, export fixture/report fixture `agent.version` set to `1.1.0`, `EXPORT_MAX_AGE_SECONDS=86400` defined with age measured from `observed_at`, observation-epoch pre-epoch-totals caveat made explicit, center sentinel/status-only storage/query rules added with expected implementation tests, A5/rev-5-config failure mode corrected (immediate config retry, no backoff, no new snapshots), raw-body lexical vector form added, evidence/provenance refreshed with the schema-stage runner command and reviewed-head Unified Go run `46156909313`; (P3) rate/window wording, `CFG-REV7-05` mapping, fixture pointers, quarantine exception, capacity units/bucket policy, effective-dated-cadence freshness, schema descriptions, structural/stage vector assertions, lexical-field list and monitor collector-loop behavior corrected | applied in the review-fix commit on this branch; still docs/schema/test-only, no push/merge by the author |

## 2. Decisions requested (review/owner confirmation)

| ID | Request | Why needed / impact if rejected |
| --- | --- | --- |
| OD-LT-09 | Approve the narrow rev-5 coherence exception for rev-7 Linux bodies: base `traffic` MUST stay `[]` while `availability.traffic` may be `partial` (observation available but not a total), and MUST NOT be `ok` | the frozen rev-5 rule says `partial` requires a non-empty traffic array; rev-7 sets the array empty honestly. If rejected, the only alternative is `availability.traffic=unavailable` for all rev-7 bodies, which under-describes available lower bounds. Negative vector `NEG7-SNAP-24` covers the forbidden direction |
| OD-LT-10 | Approve the rev-7 numeric bound `MAX_SAFE_BYTES = 2^53−1` for byte counters (stricter than rev-5 `MAX_NUMERIC=2^63−2`), with exact integer accumulation required by the implementation; any legacy float conversion must truncate toward zero and publish null/partial on overflow, never round up/clamp | keeps values exact for JSON/JS consumers and keeps a lower bound from rounding up; deliberately stricter, not weaker |
| OD-LT-11 | Approve the freshness derivation (`fresh iff age ≤ max(2×cadence,120)s`; `stale` up to 86400 s; else unavailable) and the documented no-observation sentinel | needed for deterministic agent/center behavior and negative vectors |
| OD-LT-12 | Approve the storage requirement: extract the observation into bounded structured latest/5-minute-bucket rows; do **not** retain a second 30-day raw copy of `traffic_observation` per report | at 150 nodes/30 s cadence, full-body retention adds ~13 GB and breaches the frozen 5 GiB planning basis; the form is capacity-driven, exact table/bucket choice is implementation-reviewable |
| OD-LT-13 | Approve the minimal permission model: one new system group `sboxmon-export` containing **only** the non-root agent service user; operator-created `/run/singbox-monitor-export/` owned by the non-root **monitor** service user, mode `2750` setgid; `traffic.json` `0640`; no POSIX ACLs; the monitor's only new writable path is `ReadWritePaths=-/run/singbox-monitor-export`; no other permission change and no root-owned directory | the earlier "root-owned directory" draft was unusable (a non-root monitor could not create/replace the file, while group-write would let the agent write); this model lets the monitor write as owner and the agent only traverse/read via group |
| OD-LT-14 | Approve the compatibility/rollback semantics: a rev-5 agent's strict config validator rejects a seventh `collect` key (fail-closed; the frozen agent then retries config pulls immediately without exponential backoff and does not queue new snapshots), so the center-side `CFG-REV7` gate is mandatory; queued rev-7 records are quarantined byte-identically on downgrade (a location move, never a rewrite/re-sign) and are not auto-resent in v1 | prevents a silent availability/rollback defect and avoids rewriting fsynced identities; quarantine exception is recorded in overlay §14 |
| OD-LT-15 | Confirm the goal-gate labels: this package uses **H-LT-01…H-LT-12** restated from the UM-LT goal brief; if the brief uses different H labels, the lead maps them to this matrix | no gate is claimed PASS; labeling only |
| OD-LT-16 | Confirm that modifying the existing `monitor-v2` writer is authorized **only in the implementation PR**, while this contract PR stays docs/schema/fixtures-only | keeps the contract PR boundary as required by the goal |
| OD-LT-17 | Confirm the reference names may be extended/confirmed by the implementation PR provided the audit invariants are preserved: `/run/singbox-monitor-export/` (operator-created on tmpfs, owned by the non-root monitor user), `traffic.json`, group `sboxmon-export` (only the non-root agent user), `2750` setgid dir / `0640` file / no ACL, monitor unit `ReadWritePaths=-/run/singbox-monitor-export` | runbook/operator setup need exact names; the contract fixes invariants, not packaging details |

## 3. Assumptions (recorded, not approvals)

1. The goal brief's field list for `traffic_observation` is authoritative; the
   report schema follows it exactly (source token `monitor_readonly_export`,
   `exactness=lower_bound`, `counter_scope=observation_epoch`, byte/rate bounds,
   ≤8 inbounds, frozen tag grammar).
2. The export file shape is the lead-reconciled format in OD-LT-05, schema-pinned
   in `rev7/traffic-export.schema.json`; the permission model is OD-LT-13
   (superseding any earlier root-owned-directory draft). If the implementation
   diverges, the normative overlay and lab must be updated through the same
   review, not silently.
3. Labs for the implementation PR are synthetic/local only (`um/deploy/lab/**`,
   `tests/um-lt/**`); no real production, Cloudflare/DNS/certificates, VPS/SSH or
   paid resources.
4. Production capacity acceptance is UM-E; the contract PR provides only
   parameterized estimates.
5. The frozen rev-5/rev-6 files are not edited; new rev-7 artifacts are additive
   and the existing schemas/examples/vectors stay byte-unchanged.
6. Windows terminal, rev-5 Linux base telemetry, metrics/events, enrollment,
   rotation, revocation, RBAC/session/TOTP/CSRF and UM-C behavior are unchanged.
7. `monitor_stale`/`monitor_last_success_at` are monitor-side observability only
   and are never forwarded; the agent derives freshness from its own clock.
8. The rev-7 implementation bumps the Linux agent's `agent.version` from the
   current `1.0.0` to at least `1.1.0`; the center uses the version in the latest
   **signed snapshot** only as the `CFG-REV7` compatibility gate (OD-LT-18), and
   the exact comparator/omission behavior is testable in the implementation PR.
   If the implementation chooses a different minimum version, that is a contract
   change requiring the same review, not a silent divergence.

## 4. Conditional contract merge authorization (exercised via PR #135)

- The Owner's conditional contract merge authorization for PR #135 was
  exercised on 2026-11-28 by ordinary Merge Commit
  `8a3759ba1e9b830dc0cf7f93c25b69b9096fc3e3` (parents
  `3bf1fadf32f84aead0433b1534619cb9820d2e44` +
  `f24cc3d15ce87fa0ca746e199d3a3a5fef34b0ce`, merged tree
  `834d99610b93a1e2a1ba7918debe7420f8731043`) after exact-head CI 30/30
  SUCCESS, independent delta review CLEAN, and Codex Review 0 findings, followed
  by post-merge `main` CI all SUCCESS.
- Normal Merge Commit only; no squash/rebase/force-push; no protected-branch
  bypass.
- That contract merge made rev-7 **PUBLISHED / FROZEN** on `main`. It did
  **not** by itself approve: Implementation PR #136 merge (which carries its
  own separate conditional merge gates), any production deployment, real R1,
  `singbox_api` enablement, monitor permission expansion beyond OD-LT-13,
  UM-B4/C/D/E/F/G scope changes, or paid/cloud/VPS resources.

## 5. Explicit non-approvals / retained holds

- PRODUCTION HOLD, R1 PRODUCTION HOLD, `singbox_api` DISABLED, UM-F DEFERRED,
  issue #127 remains OPEN.
- No permission expansion: no widening of sing-box/Monitor/`sbox-cm`/HA
  permissions, no new root process, no setuid, no new listener, no new
  write-capable credential holder, no center→agent command channel.
- P1-10 remains FAIL; real Reality/Hysteria2 traffic acceptance remains
  **NOT RUN** until the implementation/lab proves it.
