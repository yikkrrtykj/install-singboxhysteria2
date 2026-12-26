# UM-127 — 统一监控开发基线与 Go 迁移计划（Round 2 同步）

- 状态：**rev-6 契约发布材料（Draft PR #132）· rev-5 历史保留**。Owner 已批准 rev-6 方向；在独立审查/精确 CI/合并且 main 验证前，rev-6 不得标记 PUBLISHED/FROZEN。不构成 B3 合并、部署或生产授权。
- 唯一跟踪 Issue：[#127 Unified Monitor｜统一监控与 Go 迁移](https://github.com/yikkrrtykj/install-singboxhysteria2/issues/127)
- 最终契约：[PR #126](https://github.com/yikkrrtykj/install-singboxhysteria2/pull/126)（UM-A revision 5，HEAD `048fc170`，tree `1b726de9…`）
- 设计基线与计划修订：[PR #128](https://github.com/yikkrrtykj/install-singboxhysteria2/pull/128)（本 PR，保留原 PR，不做 PR-A2）
- Go 开发分支：`codex/um-windows-foundation`（HEAD `24cfd2ff`，保留不动；仅在 Owner 授权的门禁后同步）

本目录是 UM-127 第二轮交付：**结束设计阶段的重复工作，把恢复语义、双平台契约、数值/存储规则和 Windows 遥测冻结进 #126 rev-5，并把 #128 的规划基线同步到该最终契约**。独立审查、Owner 合并授权与生产部署仍单独进行。

## 1. 本轮完成范围

| 内容 | 状态 |
| --- | --- |
| 在 #126 原分支纳入 rev-5 targeted amendment（不创建 PR-A2） | **完成**，见 #126 HEAD `048fc170` |
| A-1..A-5 恢复语义、bounded generation jump、首接触 `seq>1`、ACK `next_seq`、rotation 全量校验 | 已冻结进 `04` §5–§7/§13；`negative-vectors` 新增用例 |
| uint64 边界、ACK exhaustion、SQLite 存储语义 | 已冻结（`MAX_NUMERIC=2^63−2`，`MAX_BOOT_GAP=65535`，INTEGER + CHECK） |
| `node_class`（linux_vps/windows_terminal）、token scope 绑定事件与类别、平台隔离 | 已冻结进 enrollment/schema/`04` §4/§9.1 |
| Windows 六路径遥测（a_reality/a_hy2/b_reality/b_hy2/direct/unknown）、独立采样、UNKNOWN/UNAVAILABLE、版本化 A/B 映射、隐私负例、签名向量 | 已冻结进 `report-snapshot`/`report-events`/`enroll`/agent 规则与 `examples/` |
| 更新旧行为向量中与 rev-5 冲突的期望，保留历史追溯 | `superseded_rev4_expectations` + `historical_rev4_enroll_vector` |
| #128 保留 30 个 REC 用例、Owner 决策登记、UM-B1..UM-G 路线、Go 复用资产、迁移阶段/验收门禁 | **本 PR 同步**；移除独立 PR-A2 前置 |
| 独立审查 / Owner 合并授权 / 合并 #126 / 合并 #128 / 同步 Go 分支 / UM-B1 实现 / 部署 | **历史行（2026-11-26 rev-5 状态）**；#126/#128 已合并；rev-6 见 §5，B3 #131/生产仍等待授权 |

## 2. 基线与审查记录

| 对象 | 状态（2026-11-26 核对） |
| --- | --- |
| `main` | `54efc81c`（PR #130 merge），rev-5 已发布；CI 绿 |
| PR #126 | **MERGED**（merge `8f1b9ac1`，2026-11-26）——rev-5 publication |
| PR #128 | **MERGED**（merge `e889a191`，2026-11-26）——规划同步 |
| PR #132 | OPEN + Draft；rev-6 overlay/fixture/Owner 决策；条件式 Owner merge 授权；待独立审查/CI/merge |
| PR #131 | OPEN + Draft；B3 候选 HEAD `564f658d`；rev-6 合并后同步并重审；**无合并授权** |
| Go 分支 | `codex/um-windows-foundation` @ `24cfd2ff`；3 个开发提交（`17b2f3e2`/`758e75be`/`24cfd2ff`）；CI run `45706557111` 双平台绿；基于 rev-3，不含 rev-5；**分支与提交保持不动** |
| #48 | **CLOSED / completed**（2026-11-25T20:49:12Z，已实时核实）；#33/#67 OPEN 且未变 |
| Owner Round-2 结论 | #128 计划 PASS；恢复设计方向 ACCEPTED；双平台架构 PASS；Go 路线 PASS；最终契约需 targeted update（已在 #126 rev-5 完成）；CI PASS with recorded rerun；**merge/deployment 仍需单独 Owner 授权** |

## 3. 关键结论（rev-5 最终契约）

1. **恢复语义**：center 接受 `1..65535` 的 generation 前跳；新 generation 首个**被接受**请求的 `seq` 可大于 1；ACK `next_seq` 由 agent 采纳；被取代 attempt 的迟到响应被忽略；rotation retry 必须完整执行 boot/seq/nonce/identity 校验，intent replay 不得绕过 high-water。旧 generation、身份冲突、撤销与不安全恢复继续 fail-closed。
2. **数值/存储**：gen/seq 为 canonical decimal，范围 `1..2^63−2`；SQLite 以 signed INTEGER + CHECK 存储，禁止 TEXT/BLOB/REAL/wrap；`next_seq:null` 表示 generation 数值耗尽，agent 必须重启新一代或进入 operator recovery。
3. **双平台与平台隔离**：`node_class` 由 admin bootstrap token scope 绑定 event+class，注册即固化，不能自选；Linux 与 Windows 只允许各自 payload/kind/source，`platform_mismatch` 在存储前拒绝。
4. **Windows 六路径**：`a_reality/a_hy2/b_reality/b_hy2/direct/unknown`（与现有 `windowsobs` 角色枚举一致）；center 做 A/B 聚合与协议下钻；selection 与 active_connections 独立采样；未映射/歧义一律 `unknown`，**绝不自动 DIRECT**；A/B→VPS ID 映射由 center 以**版本 + effective_from** 管理，历史归属不被新映射改写；本地代理名/私有 YAML/凭据/原始目标不上传；**R2 真正只读源优先**，R1（写能力 controller 凭据）需后续单独 Owner 风险接受，不自动启用。
5. **Controller 事实**：Mihomo external controller 凭据可写（`PUT/PATCH /configs`、`/restart`、`PUT/DELETE /proxies`、`DELETE /connections` 等）；GET 白名单不是授权证明，任何“安全只读”表述都被禁止。

## 4. 文档索引（本轮已同步 rev-5）

| 文件 | 内容 |
| --- | --- |
| [01-baseline-status.md](01-baseline-status.md) | #126 rev-5 HEAD/tree/CI/审查、main、Go 分支、Issue 状态、复现命令；Round-1→rev-5 差异 |
| [02-dual-platform-contract.md](02-dual-platform-contract.md) | node_class、六路径 Windows 遥测、版本化映射、R2/R1、平台隔离与隐私（最终契约版） |
| [03-recovery-semantics.md](03-recovery-semantics.md) | A-1..A-5 在 rev-5 中的规范性结果、REC-01..REC-30 关联、数值/存储与旋转规则、决策状态 |
| [04-implementation-plan.md](04-implementation-plan.md) | 实施门禁与顺序、Go 复用/差距、UM-B1..UM-G、Go 分支同步、CI 要求（无 PR-A2） |
| [05-owner-decisions.md](05-owner-decisions.md) | 18 项既有 + rev-5 方向/运行参数 + rev-6 有限批准/门禁；其余 PENDING |
| [conformance/transport-recovery.cases.json](conformance/transport-recovery.cases.json) | UM-B1/B2/B3 规范性恢复用例（REC-01..REC-30，rev-5 绑定） |
| [09-power-loss-generation-amendment-draft.md](09-power-loss-generation-amendment-draft.md) | proposal/history for the power-loss/process-restart amendment and old REC-27 remap; superseded normatively by the rev-6 overlay once merged |
| [10-owner-decisions-rev6.md](10-owner-decisions-rev6.md) | **Owner decision record (2026-11-27)**: OD-P3 R1 architecture, OD-P7 virtual account, Linux sing-box limitation, power-loss/rev-6 approval, merge scope/limits |
| [power-loss-generation.rev6.json](../contracts/v1/power-loss-generation.rev6.json) | **normative rev-6 fixture** AMEND-REC-27-A..F with executable requirements |

## 5. 下一步（需 Owner 授权）

0. rev-6: Owner 决策已记录；#132 需独立审查 PASS、required checks 全绿、无阻塞线程和精确基线，随后按普通 Merge Commit 合并并验证 main；只有合并后的 main 状态才可标记 `REV-6 PUBLISHED / FROZEN / VERIFIED`。#131 不获合并授权，需在 rev-6 基线下重新审查/CI 并等待 Owner 单独授权。

1. rev-6：在独立审查 PASS、exact HEAD CI 全绿、无阻塞线程、精确 base 一致后，按普通 Merge Commit 合并 PR #132，并验证 merge parents/tree/main CI；只有该状态可标记 `REV-6 PUBLISHED / FROZEN / VERIFIED`。
2. rev-6 合并后，普通 merge main 到 B3 分支 `codex/um-b3-agents`（不 rebase/force）；更新 amendment-pending 文档并接入正式 REC-27-A..F。
3. B3 最终回归/真实 lab/独立 review；#131 仍保持 Draft，等待 Owner 单独合并授权。
4. 不创建 PR-A2/重复 B3 PR；UM-B4+ 与生产部署继续 HOLD。

## 6. 开发边界（本轮再次确认）

- #127 为唯一长期跟踪 Issue；不新增重复设计 PR 或长期 Issue；不创建 PR-A2。
- 不修改 main；不未经授权合并 PR；本 PR 为 Draft。
- 不将两个 Coding AI 分支的旧协议或重复实现直接混合；签名库/观察器不重复实现。
- 不操作生产 VPS；不修改 Clash Verge、HA-UI、monitor-v2、sbox-cm、#67；不购买 VPS、不创建 Cloudflare 应用、不索取生产凭据。
- 不把旧版 UM-A 文档覆盖到新 main；Go 分支同步时 `docs/um` 冲突一律取 main。
- 已知 Windows harness flake 单独处理，不混入设计 PR；UM-F 继续 DEFERRED；生产部署继续 HOLD。

## 7. 验证说明

- 本 PR 为 docs-only；#126 rev-5 的 schema/向量验证结果为：10 个 schema 有效、10 个正例通过、7 个 schema 负例被拒绝、2 个 runtime-only 负例 schema 有效；report/Windows-terminal/enroll/rotate/config 签名向量全部验证通过；45→67 个 behavioural cases（22 个 rev-5 新增）；历史向量可追溯。
- 本 PR 的 JSON 用例、链接、编码与敏感值检查在本地完成；CI 只运行仓库既有回归检查（现有 workflow 不读取 `docs/um/`）。
- rev-6 有限 Owner 决策已记录；其余 owner 决策仍 PENDING。rev-6 需独立 review/CI/merge；B3 #131 仍需 Owner 单独合并授权。

## 8. Amendment index — PostgreSQL Center database (2026-11-29)

**Baseline:** this worktree, branch `docs/um-127-postgresql-architecture`, a git
worktree of `yikkrrtykj/install-singboxhysteria2` at `main` **`52939169`**.
**Authority:** the formal Owner directive of **2026-11-29** (recorded in
[12](12-postgresql-owner-decisions.md)) superseding `02` ADR-UM-004 (L94–118) and
`05` §5 (L157–169) as the Center-database plan.
**Status:** `ACCEPTED-BY-OWNER-DIRECTIVE-2026-11-29` for the architecture; every
implementation, migration, capacity, backup, security and cutover item remains
`NOT-RUN` / `OWNER-DECISION-REQUIRED`. No merge, deployment or production
authorization is implied.

| File | Contents |
| --- | --- |
| [11-postgresql-architecture-adr.md](11-postgresql-architecture-adr.md) | **ADR-UM-005: PostgreSQL as the Center database** — context/decision/status, the exact superseded statements with file+line cites and their "Center database only" boundary, scope, technology baseline (PG 17, pgx/v5, pgxpool, migrations, single instance), explicit non-introductions, durability floor, unchanged retention/quota, role/SCRAM/network security model, transaction & concurrency semantics, partition strategy with the global-identity rule, Policy-B drop guard, offline migration tool contract, backup/WAL/PITR + independent ledger + signed checkpoint + latestness + quarantine, capacity-model statement (no PG capacity claim), E0–E7 summary, risks, consequences, change control |
| [12-postgresql-owner-decisions.md](12-postgresql-owner-decisions.md) | Owner-decision register: the 2026-11-29 directive recorded **verbatim in bullet form** (status APPROVED), the exact scope it changes, the explicit **NOT approved** list (production quota increase, retention shortening, cadence change, bigger server purchase, real off-host destination, PG HA, real R1, production deployment), and the prior decisions that remain **PENDING** (Q-RET, Q-SIZE, Q-HOST, Q-BACKUP, Q-LEDGER, Q-HA, OD-P5, OD-P7) |
| [13-postgresql-storage-and-transaction-semantics.md](13-postgresql-storage-and-transaction-semantics.md) | Storage/transaction contract: type mapping (`BIGINT` for wire integers; `BIGINT` epoch seconds canonical, `TIMESTAMPTZ` only for non-contract operator metadata; `BYTEA` for signed payload bytes; `JSONB` projections only and never signed-payload identity), `NULL` vs zero, immutable history tables, trigger/enforcement strategy for append-only route mappings, the exact transaction boundaries and lock ordering, idempotence protocol, retry/timeouts/cancellation, ambiguous-commit recovery, pool sizing and workload isolation, maintenance policy (`VACUUM FULL` only in an approved window), disk-pressure behaviour mapping |
| [14-postgresql-migration-and-acceptance-matrix.md](14-postgresql-migration-and-acceptance-matrix.md) | SQLite schema v17 → PostgreSQL mapping (one row per SQLite table: destination/partitioning/key changes/NULL and type notes/retention class), the migration tool CLI contract, canonical verification (row counts, PK/FK/unique re-validation, timestamp/NULL/byte/JSON equivalence, security-state equivalence incl. revoked keys/nodes, wipe/high-water non-regression, credential epoch, TOTP, recovery codes, sessions, RBAC, ledger, mapping history), rollback classes (before/after new writes), and the **E0–E7** acceptance matrix with requirement / evidence type / gate status (`IMPLEMENTED` / `VERIFIED-IN-ISOLATION` / `OWNER-DECISION-REQUIRED` / `NOT-RUN`) plus the rule that **no gate may be marked PASS without bound evidence at the exact final HEAD** |
| [15-postgresql-capacity-amendment.md](15-postgresql-capacity-amendment.md) | **Dated Owner amendment (2026-12-03)** re-basing the **PostgreSQL planning budget** to 32 GiB active / 64 GiB active+archive, with the 60 s default cadence retained (30 s for high-frequency events) inside the unchanged 30–300 s range. Records the measurement the basis rests on, fixes ONE capacity-accounting basis (what the 32/64 GiB do and do not count), withdraws the 40 GB disk assumption for PostgreSQL and replaces it with a 160 GiB-class budget, re-points the historical 24 GB and 80 %-of-budget gates, and states that **amending a constant is not an E1 pass**. It changes no retention window, dedupe window, quota, ledger rule or wire protocol |
| [16-e61-privilege-boundary-amendment.md](16-e61-privilege-boundary-amendment.md) | **Dated Owner amendment (2026-12-03)** closing the E6.1 privilege boundary. Records the reproduced forged-receipt attack chain, states the threat model (in scope: a stolen `umc_runtime` credential WITHOUT the Center host, the security credential or DBA rights; explicitly out of scope: a compromised Center process, host root, superuser), places the privileged credential outside the database (`UM_CENTER_PG_SECURITY_DSN` / `_FILE`), lists the per-table zero-privilege chain `umc_runtime` no longer holds, and records the two bounded residuals. Adds one role (`umc_security`); changes no wire value, retention number, quota, cadence or capacity budget |
| [17-e2-disk-pressure-amendment.md](17-e2-disk-pressure-amendment.md) | **Dated Owner amendment (2026-12-03)** replacing the three DESTRUCTIVE disk-pressure rung behaviours (`degrade_granularity`, `stop_client_summaries`, `emergency_latest_only`) with non-destructive protection. Specifies the real filesystem measurement (`Bavail` / `GetDiskFreeSpaceEx`, volume-deduplicated, bounded sampling), the hysteresis band, the per-rung behaviour (due retention, paused reads, limited enrolment/archive, retryable ingest refusal), the unmeasurable-is-not-healthy state, the spool report, and the startup refusal when no volume is configured. Changes no rung threshold, retention window, quota or cadence |
| [18-um-g1a-stage0-um-e-archive.md](18-um-g1a-stage0-um-e-archive.md) | **UM-G1-A Stage 0 archive (2026-12-04)**. Re-verified merge evidence for `main = a03d36ab` (parents, tree identity with the reviewed head, 37/37 check runs, 9/9 workflows). Records the scoped independent review of the final three gates: one **MEDIUM** defect found and fixed (an incomplete disk sample anchored the hysteresis band on the controlled `unknown` class, whose threshold is 0, so one failed probe released a 90 % refusal at 88 % usage — now anchored on the last COMPLETE measurement, with two regressions), plus the total-loss behaviour examined and deliberately left as contract §3 requires. States the capacity gate as **30 s full-fleet FAIL** (37.478 GiB = 117 % of 32 GiB; the 60 s rows are projected from measured per-row cost over a 10-day seed, not a 30-day run), and audits the four named capabilities: archive-overlap accounting and capacity warning **present**, cadence-aware accounting and mixed-cadence admission **ABSENT** and recorded as internal gates `G1A-C1..C3` that must close before Final Release |
| [19-um-g1a-shell-config-call-graph.md](19-um-g1a-shell-config-call-graph.md) | **UM-G1-A §4 source survey (2026-12-04)**. The Shell configuration engine as it actually is: one canonical implementation (`lib/client-management.sh`, digest-pinned at `install.sh:789`), two writers (root CLI + `sbox-cm-ops`), measured call counts, the validation and transaction call graphs, and the finding that carries the most risk — **there is no server-config renderer in the management path**; every change is a `jq` transform, so byte identity for a mutation is a property of jq's printer (key insertion order preserved, `U+007F`/`U+2028`/`U+2029` escaping differs from Go's encoder), and the fresh-install heredoc is a **second** legitimate byte form of the same logical config. Classifies installation/systemd/firewall/TLS/menu as out of scope, M1–M9 as the migratable surface, M11–M13 (lock / commit / journal) as frozen, and records the environment constraint that byte parity and a real `sing-box check` can only be proven in Linux CI |
| [20-um-g1a-closure.md](20-um-g1a-closure.md) | **UM-G1-A closure (2026-12-04)**. Stages 1–3 of the read-only Go engine (`um/internal/configengine`, 2625 lines of code) with the evidence that matters: the three CI defects that made a previous run green-for-the-wrong-reason (the jq pin existed in one job out of five; a "no skips" gate was passing on skips; and ten tests never ran because a credential passed as an argv element was mangled by the MSYS runtime into an empty shell invocation, whose zero-byte output was read as a refusal). Records that the refusal happens at a **different layer** in each engine (Go audits the live document, the Shell audits the candidate at commit), that a placeholder Reality key meant the real validator rejected every corpus document — so agreement on a rejection was all the suite could prove until a validator-accepted fixture was materialised from `sing-box`'s own generators — and that **Ubuntu's jq 1.7.1 package reports itself as `jq-1.7`**, so production conformance had to be tested against the packaged executable rather than a release asset. Also records the one defect the independent review found: an out-of-range coefficient was silently printed as `0`, because the bound that was supposed to make that unreachable gated only the exponent |
| [21-um-g1b-config-transaction.md](21-um-g1b-config-transaction.md) | **UM-G1-B (2026-12-04)**. Stage 4/5 of the config migration: the transaction STEPS move to Go (`um/internal/configtxn` + `um/cmd/um-config-txn`), while the lock, the phase journal, the reload, the health check and the `配置已提交` marker stay in `commit_server_config`. Records the constraint that decided the design — `$CM_TX_JOURNAL_HOOK` is a Shell function held by one process, and a child that does not host it writes **no journal entry while returning 0** (measured), so a Go orchestrator would produce transactions with an empty journal that every phase claimed to have recorded. Adds exit code `4` (unverified) because `replace` verifies after the rename, so its failure can mean "the bytes already moved" and the caller must roll back rather than report "nothing changed"; and records that the fsync-on-directory durability guarantee is POSIX-only, with `DurableDirectorySync` making the Windows narrowing explicit instead of green. Credentials reach the engine on an inherited descriptor only, with no flag that accepts a secret and an explicit refusal when one appears in the environment. Both backends are run through the same entry point and compared on return code, live bytes, backup, journal sequence and structured result — with a logging shim so the comparison cannot pass by staying on the Shell path. `SB_CONFIG_ENGINE` defaults to `shell`; the legacy implementations remain as the compatibility oracle and are deferred to UM-H |
| [22-um-g2a-monitor-core-inventory.md](22-um-g2a-monitor-core-inventory.md) | **UM-G2-A §4 source survey (2026-12-05)**. `monitor-v2` measured rather than described: 70 Python files / 26,675 lines, split into eight inventory categories with the responsibility of every file recorded. Establishes the migration responsibility matrix (**A** = migrated in G2-A: wire, tracker, collector, broker, history, journal core, probes, resource sampling, incident classifier, UM-LT export; **B** = G2-B: router, auth, session/step-up/CSRF, management RPC, remote ingest, artifact distribution, frontend; **C** = retained: `lifecycle_gate.py` as an independent acceptance gate, `mihomo/`, `remote_probe/`, release builders; **D** = UM-H deletion candidates, nothing deleted this round). Also records the five storage formats and their version markers, the 21 `/api/v1` paths plus ingest and 8 artifact routes grouped by projection, the external consumer inventory (the Go Agent is the only contract this round owns), the seven security boundaries and which of them G2-A is allowed to touch, and eight recorded deviations — including that Python's `ipaddress.is_global` is not "not private", that the probe result schema is deliberately non-uniform, and that WAL is **not** adopted. No wire value, retention number, quota or security boundary is changed |
| [23-um-g2a-monitor-core-qualification.md](23-um-g2a-monitor-core-qualification.md) | **UM-G2-A final qualification (2026-12-05)**. The Go monitor core as qualified rather than as intended: 20 commits / 91 files, seven CI jobs green on the exact head (three Ubuntu baselines, `-race`, corpus regeneration, dependency audit, real protocol), and a six-stage real-protocol lab against **sing-box 1.14.5** ending with the shipped `um-agent` accepting the Go-written export through its own fail-closed `diagnose-export` path (`code=ok`, 2 inbounds, matching `source_epoch`). Records what the five failed runs actually exposed, because each was a defect in this round's work rather than CI noise: provenance digests computed over a CRLF working tree instead of the commit; corpora that were not byte-reproducible (text-mode stdout, full interpreter version, and a live `os.statvfs` reading stored as data); `t.TempDir()`'s 0755 defeating the store's own 0700 rule on Linux only; a real data race in `export.Writer.recordError`; a test that read the failure sink the moment a counter moved; three lab defects that reported one stage's failure as the next stage's; and the four live-oracle tests turning the shared `Unified Monitor Go` workflow red — green on `main` for eight runs — because it replays a CPython 3.13 corpus with the runner's default 3.12, which is why those tests now state the interpreter as a precondition. States the parity boundary honestly — the corpus is pinned to **CPython 3.13** because `ipaddress`'s tables ship inside the interpreter, so a different production minor can classify addresses differently — and separates implemented / verified / not verified, with CPU-RSS, soak, history-database performance and any production-host behaviour left as `NOT RUN` rather than implied. Latency: 0.1125 ms vs 5.37 ms per event, but that factor belongs to the event path alone, not to the service. Ends at `UM-G2-A COMPLETE / GO MONITOR CORE VERIFIED / PYTHON PARITY VERIFIED / DRAFT PR / SERVICE CUTOVER NOT STARTED` with a G2-B handover list; no merge, no runtime switch, no artifact publication |

| [24-um-g2b-b1-checkpoint.md](24-um-g2b-b1-checkpoint.md) | **UM-G2-B B1 checkpoint (2026-12-06)**. The Go service as a complete runtime and an inventoried (not yet mounted) HTTP surface: the four porting defects the Python original did not have, the route inventory transcribed from `monitor-v2/web/server.py`'s actual dispatch, and an explicit NOT MOUNTED list so "the service starts" cannot stand in for "the service serves". |
| [25-um-g2b-b2-checkpoint.md](25-um-g2b-b2-checkpoint.md) | **UM-G2-B B2 checkpoint (COMPLETE)**. Live record of the security/database/runtime integration round: Linux formal-service smoke, P6 eight-route and Remote Probe business closure against the REAL `sbox-cm` worker and non-root Monitor runtime (Checkpoint A, 22/22 stages PASS), the blocking product defects the lanes found and fixed (configured machine-ingest dispatched under the wrong handler key; `/api/v1/snapshot` serving `pyval` internals instead of the document; SSE blocking Shutdown), and the exact evidence for the API/browser, real-protocol and active-soak lanes. Checkpoint C is PASS (10/10 stages, re-run green at the final head) and Checkpoint D is PASS (18/18 assertions, 60.00/60.00 min, run `47720943336` at head `0dbaa6c0`) — the old "wiring smoke PASS / full soak NOT RUN" record is superseded by the measured result.  Stale NOT MOUNTED/conflicting records are removed rather than left to disagree with the evidence. §27 records **B3-A** (limited pre-release verification, PASS). §28 records **B3 progress after B3-A**: component identity and `um-monitor-service-release.yml` (code landed; tag release NOT RUN), the shared Python-compatible `<data-dir>/diagnostics` history with v1–v4 business-row and retention evidence (aa2e6f75), and the 651d12e8 CI repair (data-directory 0700 parity with monitor-v2 ensure_data_dir; Go 1.27.5 for four called stdlib advisories). **B3 is IN PROGRESS**: §29 (code HEAD `1f8d3053`) records the real systemd unit + lab (12/12 + 41/0), the installer and the install/cutover/upgrade/rollback drill (142/142, four 41/0 HTTP suites), the B3-H independent review FAIL and the fixes for its 5 MAJOR + 6 MINOR findings. Still NOT RUN: tag release/pin publication, real-host Python→Go cutover and the default switch; the unrelated quality-receiver windows-exe UI lab remains red on the new Windows runner image. **2026-12-25 addendum (§29.9, code HEAD `b3445619`)**: cutover drill now uses the REAL monitor-v2 Python runtime (shared history schema 5 adopted by Go, same inode, samples kept); N1 rollback-slot digest guard implemented; install lab 152/0 on run `51778500192`. Still NOT RUN: tag release/pin, real-host cutover, default switch. **2026-12-26 addendum (§29.10)**: the release workflow now runs as a NON-PUBLISHING `workflow_call` dry run from Service Qualification (`0.0.0-dryrun`): both archs built + qemu-executed, manifest/identity/notes/pin block produced, publish skipped, aggregator DRY RUN PASSED; no tag/release/pin change. Tag-push publication itself still NOT RUN. **Second 2026-12-26 addendum (§29.11)**: the systemd lab now also rehearses the opt-in switch plumbing on the installed unit in CI (secret file -> --secret-file path only, token never in argv/env, removal drops it; probe target document arms production probes (one accepted cycle per restart), persists across restart, removal returns to DARK; systemd lab 33/0 on run `51906387306`). Real-host default switch still NOT RUN. |
| [26-um-g2b-b3-release-checklist.md](26-um-g2b-b3-release-checklist.md) | **B3 checklist (IN PROGRESS — see checkpoint §27–§29 for what has actually run)**. Ordered release/install/upgrade/rollback/default-switch gates for the monitor service, the config engine and the P6 authorities: artifact identity and SHA-256SUMS, DARK-by-default install, component-ordered upgrade, schema-never-downgraded rollback, explicit opt-in default switch, and the evidence that must exist before B3 may be called complete. Holds `PRODUCTION HOLD` / `R1 HOLD` / `singbox_api DISABLED` / `P1-10 FAIL-NOT-PROVEN`. |
| [27-um-h-cleanup-inventory.md](27-um-h-cleanup-inventory.md) | **UM-H cleanup inventory (IDENTIFIED, NOT EXECUTED)**. Measured code-size breakdown of PR #146 (197 files, +74,601 / -31) and the migration-era cleanup candidates: the old Python runtime `monitor-v2/` (70 files, 26,675 lines, still the comparison oracle and therefore not yet removable), the 13,001 lines of Python lab drivers, the duplicate-evidence assessment, the 11 `um-*` workflows (no redundancy found), and the stale comment in `pg_grants_test.go` that references a non-existent test. Records what UM-H must NOT do: no deletion of long-term regression tests, no lowering of gate strength, no Git history rewrite. |

**Scope statement:** these documents amend **only the Center database
runtime** (engine, data path, storage/transaction semantics, migration, backup
mechanism, roles, and — through `15` — the PostgreSQL planning byte budget). They
do **not** amend, weaken, re-interpret or re-version the frozen wire protocol
revisions rev-5 / rev-6 / rev-7 (`docs/um/um-a/04-node-protocol-v1*.md`),
`docs/um/contracts/**`, `docs/um/um-lt-*.md`, or any UM-D feature; no frozen file
under those paths is edited by this amendment. Durability, report identity,
dedupe, high-water, ACK-after-commit, RBAC/auth/TOTP/session/CSRF, purge
confirmation, retention values and quotas all remain in force unchanged.

**The planning byte basis is the one number these documents DO change**, and only
through `15`: the frozen `05` text still says **5 GiB active / 10 GiB overlap**,
and `15` is the authoritative PostgreSQL override (**32 GiB / 64 GiB**, multiplier
unchanged at 2×). The frozen document keeps its text; the override is dated,
scoped and separate, which is the same discipline `11` §4 used. Everything else
listed in the preceding paragraph is untouched.

**Known defect recorded here:** `docs/um/um-a/02-technology-selection-adr.md` L120
already assigns the identifier `ADR-UM-005` to *Deployment: systemd on the center
VPS*. The directive fixes the new document's title as `ADR-UM-005: PostgreSQL as
the Center database`, so one identifier currently names two decisions; cite the
new one as **`ADR-UM-005-DB`** until an authorized amendment renumbers it
([11](11-postgresql-architecture-adr.md) §Identifier note).
