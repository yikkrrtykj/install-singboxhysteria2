# UM-G2-B — B2 Checkpoint：安全、数据库与运行时集成（进行中）

- 阶段：**UM-G2-B M2 = B2（安全、数据库、实际运行时集成验收）**
- Issue：**#127（OPEN）**
- PR：**#146（Draft）**
- 状态口径：`B2 IN PROGRESS / CHECKPOINT A PASS (P6 + REMOTE PROBE FORMAL-SERVICE E2E) / B2-B/C/D IN FLIGHT / DRAFT PR`
- 本文件只记录**实际发生过的事**。未执行的测量写 `NOT RUN`。
- 本轮（2026-12-06 后半段）开始执行时远端 HEAD 实际为 `bfc79985`（不是 `9974ec75`）；本节所有 run/job 均以实际 SHA 为准。

---

## 1. 基线

| 项 | 值 |
|---|---|
| 分支 | `codex/um-g2b-monitor-service` |
| 上游 main | `e1648f25859d41fd0f4643bf3bbf98e102507684`（#145 合并提交） |
| 本 checkpoint 起点 HEAD | `bfc79985` |
| Checkpoint A 代码 HEAD | `0459a4ba`（业务 lane 全绿） |
| 工作树 | `sinbox-g2b` |
| 提交身份 | `yikkrrtykj <152189277+yikkrrtykj@users.noreply.github.com>` |

### 1.1 本阶段提交

| 提交 | 内容 |
|---|---|
| `7c2c8ca3` | Checkpoint A Linux lane 首次落地（P6 authority + Remote Probe 驱动 + workflow job） |
| `9974ec75` | 记录已通过的 Linux 正式服务基础 smoke（run `47665325079`） |
| `bfc79985` | P6 负控（bundle_busy / result_unknown / quality recipient 缺失 / windows 非空 body） |
| `6089ffaf`..`4dee54c6` | 业务 lane 的诊断与身份修正（日志/阶段/主组） |
| `99f3169e` | **真实缺陷修复**：已配置的 machine-ingest 路由按错 key 挂载（见 §20） |
| `4e37fd58` | **真实缺陷修复**：`/api/v1/snapshot` 返回 pyval 结构体而不是文档（见 §21） |
| `0459a4ba` | 业务 lane 全部 22 个 stage PASS 的代码 HEAD |


---

## 2. 本轮发现的真实缺陷

全部是**移植暴露的、Python 原版没有的**问题，不是"补测试"。

| # | 缺陷 | 后果 | 修法 |
|---|---|---|---|
| 1 | `access.json` 读取 `hosts` 键 | 真实部署的白名单加载为 **0 条**：远程启动被拒、所有远程客户端 403 | 改为 oracle 的 `whitelist` 键 |
| 2 | `auth.json` 读取 `password_hash`/`recovery_key_hash` | 真实部署被判为"未配置口令/恢复键"，远程监听器拒绝启动 | 委托 `monitorauth` 读取真实 scrypt 记录 |
| 3 | session cookie 使用 `__Host-um_session` | `__Host-` 强制 Secure，loopback HTTP 上浏览器拒收 → 本地登录不可用 | 改为 `monitor_session`，Secure 跟随传输 |
| 4 | 拒绝词汇自造 | 401/403/step-up 的 `error` 与 oracle 不同，前端按状态码分支但合同已漂移 | `login required` / `missing or invalid CSRF token` / `reauth_required` |
| 5 | `readBody` 静默截断超限 body | 声明长度超 64 KiB 但未经 header 表达时，handler 解析到截断文档 | 超限 → 413，不再截断 |
| 6 | GET `/api/v1/clients/convergence`、`/diagnostics/timeline` 返回 405 | 两条只读路由不可达 | 移入 read family；POST 才 405 `Allow: GET` |

### 2.1 仍然存在的响应差异（已登记，未修）

incident 读族的部分错误文本仍是 Go 自造（`invalid request` / `not available`），oracle 使用 `incident history not enabled` / `unavailable`、`invalid_section`、`invalid_window`、`marker_not_found`。属于 §6 "error code" 逐项核验的剩余项，见 §7。

---

## 3. 已实现并验证

| 项 | 证据 |
|---|---|
| scrypt 哈希与 `auth.json` 双向兼容 | `TestPythonHashIsAccepted` / `TestGoHashIsAcceptedByPython`（真实 CPython 3.13.15） |
| `access.json` 双向兼容 + 可变白名单 | `TestPythonAccessDocumentLoads` / `TestGoAccessDocumentLoadsInPython` |
| 会话 8h 上限 / 15m 空闲 / 显式活动续期 | `monitorauth` 会话测试（注入时钟，逐边界） |
| 登录即授权（Issue #67）与 300s 显式 step-up | `TestPasswordLoginGrantsStepUpForTheWholeSession` / `TestExplicitStepUpGrantsTheShortWindow` |
| step-up 指纹轮换与撤销 | `TestRegrantRotatesTheFingerprint` / `TestRevokeAllStepUpsKeepsSessionsAlive` |
| 登录限速 5/15m→15m，recovery 3/15m→30m + 全局 20/60s + 并发 2 | `limiter`/`recovery` 测试 + handler 注入 |
| 密码修改撤销全部会话 | `TestPasswordChangeDropsEverySession`（store/handler/live 三层） |
| 恢复流程只添加真实 peer /32-/128，且不建立会话 | `TestRecoveryAddsOnlyTheCallerAddress` |
| 白名单自锁确认（409） | `TestWhitelistAddAndRemove` |
| 真实 socket 全链路 | `TestLiveLoginSessionAndPasswordFlow` 等 6 项 |
| 静态 shell 从既有文件加载、缺失即拒绝启动 | `StaticFromDir` + live 测试 |
| 监听器先绑定后启动组件、关停先 drain HTTP | `cmd/um-monitor-service/main.go` |

`go test ./internal/monitorcore/monitorauth ./internal/monitorcore/monitorweb ./internal/monitorservice -v`：**176 PASS**。

---

## 4. 真实二进制 smoke（非 mock）

构建 `um-monitor-service.exe`，数据目录中放入 **Python `web.auth.hash_secret`** 写出的 `auth.json`，静态目录指向 `monitor-v2/web/static`，监听 `127.0.0.1:19191`。

| 请求 | 实际结果 |
|---|---|
| `GET /api/v1/session`（匿名） | `200`，`authenticated:false`、`password_configured:true`、`version:"0.10.0"` |
| `POST /api/v1/login` 正确口令 | `200 {"status":"ok"}` + `Set-Cookie: monitor_session=…; Path=/; Max-Age=28800; HttpOnly; SameSite=Strict`（loopback 无 Secure） |
| `GET /api/v1/session`（cookie） | `200`，`authenticated:true`、`csrf_token`、`step_up_active:true`、`idle_remaining_seconds≈899.4` |
| `GET /api/v1/snapshot`（cookie） | `200`（collector 已发布） |
| `GET /` | `200 text/html`，22,465 字节（既有 shell） |
| `POST /api/v1/password` 错误当前口令 | `403` |
| `POST /api/v1/password` 正确 | `200`；随后旧 cookie `401`，旧口令登录 `401`，新口令 `200` |
| `POST /api/v1/login` 带 `Origin: https://evil.example` | `403 cross-origin request rejected` |
| `GET /api/v1/clients/export` | `405`，`Allow: POST` |
| `POST /api/v1/recovery`（未配置恢复键） | `403 invalid recovery key` |
| `POST /api/v1/logout` | `200`；同 cookie 再访问 `401 login required` |

启动日志：`history: enabled`、`probes: DARK (target_file_not_configured)`、`journal: not configured`、`listening on 127.0.0.1:19191`。

进程在 Windows 上以强制终止结束：**优雅关停未在本机验证**（见 §7）。

---

## 5. CI

| 项 | 结果 |
|---|---|
| `3f136a97` 的 `UM-G2-A Go Monitor Core` | **FAIL**：依赖审计拒绝 `x/crypto/{scrypt,pbkdf2}` |
| 修法 | `8f1eda0a` 将二者以"auth KDF 是 wire contract"理由纳入 allow-list；本地 `go list` 复刻审计 39 项 clean |
| `8f1eda0a` 的全部 run | 见 PR #146 checks（本文件写作时排队中，结果以 PR 为准） |

---

## 6. 数据库

本节写于本轮之前，已被后续实验取代：SQLite 8 步接管的实际结果见 §12（**PASS**，真实 Python v5 业务数据 → Go 读写 → Python 回读）；history schema v1..v5 阶梯与 host-evidence / remote-probe / auth-access 双向接管的 Linux CI 结果见 §22（Checkpoint B lane）。

`journal_mode=DELETE` / `synchronous=FULL` 未改动。

---

## 7. 明确 NOT RUN / NOT MOUNTED

本节原表写于 P6/ingest/SSE 尚未接线的阶段，与 §11–§21 的实际结果矛盾，现按**当前实际状态**重写（过时的 NOT MOUNTED 记录已删除）：

| 项 | 状态（实际） |
|---|---|
| management RPC / `um-config-txn` privileged worker | **已挂载并经真实 worker 验证**：activate/status/list/add/delete/export + P6 八路由（§16、§20） |
| P6 / quality / Windows bundle / artifact download | **已挂载且真实成功**：root-owned artifact、不可变 Windows release、quality recipient、真实 sbox-cm worker，Linux CI `PASS`（§20） |
| `POST /api/v1/remote-probes/ingest` 机器认证 | **已挂载且真实成功**：DARK→enroll→active→ingest→duplicate→revoke→refused→resume + restart persistence（§20）；曾因 dispatcher/mount key 不一致而恒 503，已修复（§20.2） |
| `/api/v1/stream`（SSE） | **已挂载**：64 分钟 soak 中 14,352 帧 / 0 错误（§11） |
| `/api/v1/diagnostics/timeline` 投影 | **已挂载**（§10） |
| incident 读族错误文本对齐 | **已登记偏差**，见 §2.1 与 Checkpoint B parity 矩阵（§22） |
| SQLite 隔离接管 8 步 | **PASS**（§12） |
| CPython 3.10/3.12/3.13 地址判定差分 | **PASS（真实解释器，无 SKIP）**：见 §22；exact docs HEAD 复跑 run `47728351669`（job `CPython address differential (ubuntu-24.04)` success），该 lane 记录了 3.10/3.12/3.13 三个真实解释器路径并执行 differential。**本项不再是 NOT RUN。** |
| active 数据面 ≥60 分钟持续运行与性能 | **PASS**：见 §24（Checkpoint D lane；18/18 断言，60.00/60.00 min） |
| 真实浏览器验收 | 见 §22（Checkpoint B lane，真实 Chromium） |
| 真实协议 Reality/Hysteria2 → 正式服务 | 见 §23（Checkpoint C lane） |
| Systemd / installer / 默认切换 / 升级回滚 | **NOT RUN（B3）** |
| 组件发布 | **NOT RUN（B3）** |
| 优雅关停（Linux SIGTERM） | **PASS**：正式服务 SIGTERM exit 0（run `47665325079`、§18；remote-probe restart persistence 再次验证，§20） |

---

## 8. 约束

`PRODUCTION HOLD` / `R1 HOLD` / `singbox_api DISABLED` / `P1-10 FAIL-NOT PROVEN` / `UM-F DEFERRED` / `UM-E G1A-C1..C3` / Issue #127 OPEN / PR #146 Draft —— 全部保持。未接触真实生产服务器，未申请付费资源，未改前端，未删旧 Python 运行时代码。
---

## 9. B2 追加进度：管理面（`3f131ee2` → `ff781a85`）

### 9.1 传输与 broker

| 包 | 内容 |
|---|---|
| `monitorcore/e3rpc` | AF_UNIX、每连接一次请求、4-byte 大端长度帧、per-op caller budget、无重试；`connect/send/read/frame` 四阶段，只有 `connect` 是确定未派发 |
| `monitorcore/e3broker` | status/list TTL 缓存、单飞、熔断（3 次失败/10s）、helper verdict 不触发熔断、generation epoch 使在飞快照不得回填、fresh-only 可写判定、client.export 的严格前置门 |

测试使用**真实 unix socket**覆盖帧、预算、peer close、非法帧长、超大请求与 verdict 语义。

### 9.2 HTTP 面

| 路由 | 状态 |
|---|---|
| `GET /api/v1/management/status` | 200/423/503 等按 helper verdict 表；`data` 经 deny-by-default 白名单（`lock.path`、helper build 细节、`backup` 均不出现） |
| `GET /api/v1/clients` | 同上；行只保留 `name/protocols/reserved/mutable/source` |
| `GET /api/v1/clients/convergence` | 强制刷新 status+list，all-or-nothing |
| `POST /api/v1/clients/add` | session+CSRF；Idempotency-Key header-only；name 正则；`legacy` 保留；确认成功后失效缓存 |
| `POST /api/v1/clients/delete` | + step-up；`confirm == name`；**fresh list 前置**，缺失即 404，未 fresh 即 503 且不派发 |
| `POST /api/v1/management/activate|deactivate` | + step-up；无 payload；post-send 失败 504 `result_unknown` + recovery 指引 |
| `POST /api/v1/clients/export` | + step-up；body 恰好 `{"name"}`；无 Idempotency-Key；48 KiB 上限；`application/x-yaml` 附件，安全头保留 |

`management_active` 在 session probe 中改为 broker 的 **fresh-only** 判定。

### 9.3 又一处真实缺陷

**`Broker.Stop` 不 join goroutine**：关闭 stopCh 后立即返回，`Running()` 在最多一个 poll 周期内仍为 true，服务可能已在 broker 仍在 publish 时关闭 history store 与 export writer。CI 的 `linux-race` 车道在 `7d6047e9` 上以 `TestStopStopsTheBrokerBeforeTheStore` 失败**实际复现**了它。修法：Start 为两个 goroutine 派生可取消 ctx，Stop 取消并 `done.Wait()`（每次 Stop 都等待）；新增 3 项 join 测试。

### 9.4 CI 实测

| 项 | 结果 |
|---|---|
| `7d6047e9` `UM-G2-A Go Monitor Core` | **FAIL**：`gofmt` 要求 `monitorauth/recovery.go` 尾行换行；`3ff9090d` 修复 |
| `7d6047e9` `Unified Monitor Go` (linux-race) | **FAIL**：上述 `Broker.Stop` 缺陷；`3f131ee2` 修复 |
| 其余 7 条 lane | `success` |
| `ff781a85` 的 runs | GitHub 侧持续排队；最新 head 结果以 PR #146 Checks 为准 |

### 9.5 仍未挂载

P6 8 条（probe enroll/revoke/resume/list、bundle、windows download/bundle、quality bundle）、`POST /api/v1/remote-probes/ingest`、incident presenter/remote evidence。均答 503，不伪造。
---

## 10. B2 追加：时间线与本地运维写（`81c8e84c` → `be35807b`）

| 路由 | 状态 |
|---|---|
| `GET /api/v1/diagnostics/timeline` | 200；samples/device_states/probe_rows + probes/incident_runtime 闭集投影；`since`/`limit` 按 oracle 句子与 2000 上限；未知 query key 忽略 |
| `POST /api/v1/markers` | + step-up；body 恰好 `{kind[,epoch]}`；kind 闭集；epoch 有限非负且在 store retention 内；200/400/503 |
| `POST /api/v1/incidents/rearm` | + step-up；当前投影非 rearmable 即 409；store 原子复检；200/409/503 |
| `GET /api/v1/markers` | 增加 `limit` 与闭集 label（map 外为 null） |
| `GET /api/v1/incidents` | 错误 token 改为 `invalid_state` / `invalid_limit`；增加 runtime/history/limit 信封（行投影与 marker_count 连接仍未迁移） |

`history.QueryLimitDefault/QueryLimitMax` 导出，并由测试钉死等于内嵌 oracle schema；`Store.RetentionSeconds()` 使 HTTP epoch 检查与 store 边界是同一个数。

### 10.1 CI 实测（runner 已追上）

| head | 结果 |
|---|---|
| `ee6d8ddc` | 相关 lane 全 `success`；`monitor-packaging` / `shell-tests` 因后续 push 并发取消（`cancelled`，非失败） |
| `8244c002` | 同上，全 `success` |
| `81c8e84c` | `UM-LT real-protocol traffic lab` 一条 `failure`：`singbox-reset` 阶段 30s 内未等到重启后流量入账（真实 sing-box 时序）；**同 SHA 的 PR-trigger run 为 `success`**，判定为 flake，非本分支回归 |

### 10.2 CI 与 flake

已确认 `ee6d8ddc` / `8244c002` 的相关 lane 全 `success`；`81c8e84c` 的 `UM-LT real-protocol traffic lab` 有一次 `singbox-reset` 超时失败，同 SHA 的 PR run 通过，记为环境时序 flake。

---

## 11. 持续运行实验（64 分钟）

真实二进制、真实 TCP、4 条 SSE 读者、每 2s 一轮 login/session/snapshot/management/logout、每分钟进程采样。证据目录：`docs/um/um-127/conformance/g2b-b2-soak/`。

**范围必须如实限定**：本机没有 sing-box `service.api`，collector 处于 DARK/STALE，因此这是 **service/HTTP 平面** 的持续运行实验，**不是** 数据面事件吞吐、历史容量或真实采集频率的测量。24h soak 未启动。

| 项 | 值 |
|---|---|
| 时长 | 64.05 min（64 个分钟样本，61 个 HTTP 窗口） |
| RSS | 首次 53.4 MiB → 末次 36.8 MiB；峰值 59.0 MiB；16–56 min 平台约 57–59 MiB |
| Handles | 182 → 202；峰值 206；16–48 min 平台 198，随后一次性 +8 |
| Threads | 12 → 15；峰值 15 |
| CPU | 总 15.55 s；每分钟增量中位 0.234 s、峰值 0.391 s |
| SSE | 14,352 帧；`sse_errors=0` |
| HTTP 错误 | 0；登录失败 0；logout 123 次 |
| Snapshot / management | 各 1,854 次；management 每次 503（无 helper） |
| 中位延迟 | login 39.8 ms / snapshot 14.8 / session 15.3 / management 14.3 |
| 单窗口 p95 峰值 | snapshot 26.1 ms / session 110.0 / login 54.7 / management 17.8 |

结论：**PASS（仅 service/HTTP 平面）**。Handles 在 16–48 min 持平后出现 +8 阶跃，不能据此判定泄漏，也不能据此判定无泄漏；更长 soak 与句柄分类留到 Final Release。RSS 末次下降是 GC 回收，非持续增长。
---

## 12. SQLite 接管实验（8 步，真实 Python v5 业务数据）

测试：`history/takeover_test.go`；夹具：`history/testdata/seed_takeover.py`（用 oracle 自己的 schema builder，再写入真实业务行）。

| 步 | 实际内容 |
|---|---|
| 1 | Python 建 v5 schema，写入 3 条 samples、1 条 probe row（闭集 CHECK 内）、2 条 markers、1 条 **closed** incident window、3 个 journal run + 3 条 events，并把 continuity 推进到 seq 3 |
| 2 | seeder 子进程退出（Python 服务停止），无进程持有文件 |
| 3 | 字节级备份，sha256 与 seeder 报告一致 |
| 4 | Go `Open` 同一目录，`Health().Enabled=true` |
| 5 | Go 读取：markers=2、incidents=1（id=1, closed/vps_outbound）、detail、evidence samples=3、timeline samples=3/probe_rows=1 |
| 6 | Go 写入：marker（id=3）、probe cycle（真实 global egress 1.1.1.1，`unchanged`）、完整 incident open+close（id=2） |
| 7 | `Close` 后进程释放文件 |
| 8 | **真实 IncidentHistory** 重新打开：enabled、无 error、incidents=2、markers=3、samples=3、probe_rows=2、evidence=3、journal terminal=3 |

附加断言：

- `sqlite_master` 对象集 digest 接管前后**完全一致**（Go 未新增表/索引）；
- schema_version 仍为 `5`；
- 未知 schema（bump 到 6）被 **fail-closed 拒绝**，且文件 sha256 前后一致（拒绝不改原文件）；
- 种子 probe 初版使用 TEST-NET，被 store 按"egress 必须是 global unicast"正确拒绝；改用真实 global 基线后通过——该拒绝是产品按设计工作的证据。

限制：本实验是**停止写入后的接管**，不是并发在线切换；并发交接与更长回滚链留到 staged cutover / Final Release。
---

## 13. incident 列表行投影（`14a0df77`）

`GET /api/v1/incidents` 现在返回 oracle 的 11 个闭集行键 + `marker_count`（按每行自己的 analysis window 连接）：

- 行投影是闭集：测试遍历返回行，任何未登记键即失败；
- marker 表不可读 → **503**，绝不返回伪造的 0（该列表上 0 的含义是"窗口内没有 marker"）；
- detail 仍缺 presenter 的 `evidence`/`unknowns`/`summary`（incident_presenter 未迁移），保持登记为缺口。

测试使用独立 store + 固定时钟：fixture 的 store 同时被 publisher 与**已激活的 scanner** 使用，scanner 的 activation floor 会正确拒绝信号早于它的手工窗口；最初遇到的拒绝是产品在维护该不变式，不是缺陷。
---

## 14. subject-bound evidence（`56c4f7cb`）

`GET /api/v1/evidence` 改为 oracle 的 subject-bound 读取：

- 恰好一个 subject（`incident_id` 或 `marker_id`）；两者/全无/非规范 id → 400 `invalid_subject`；
- 窗口由 **SERVER** 派生：incident 的 analysis span，或 marker 的 ±900s（下界截 0）；旧的 `?start=&end=` 现在为 `invalid_subject`，调用方不能自选窗口；
- section 使用 oracle 的 5 名闭集；store 的 `classifierSections` 已为全部 5 个节提供读取规格（samples / device_states / probe_rows / journal_events / audit），此处没有"只支持 3 个"的限制；
- 缺失 subject → 404 `incident_not_found` / `marker_not_found`；存储失败 → 503 `evidence unavailable`；
- 响应含 subject/section/window/rows/truncated/retention_cutoff_epoch。

同时修复真实路由洞：`/incidents/{id}/host-evidence` 与 `/remote-probes` 原先落入 incident detail 处理器（对的状态码、错的文档），现明确 503 `not available`（对应 plane 未挂载）。

---

## 15. B2 剩余读平面与机器 ingest（`b1e044c4`）

| 组件 | 状态 |
|---|---|
| `incidentpresenter`（presenter + remote evidence） | 已移植并接线：detail 的 evidence/unknowns/summary/markers、`/incidents/{id}/remote-probes` |
| `remoteprobe/{wire,store,registry,ingest}` | 已移植；`POST /api/v1/remote-probes/ingest` 已接线（DARK 404 → 16 KiB framing → 五头 HMAC） |
| host evidence | 复用既有 `monitorcore/resource`；`/incidents/{id}/host-evidence` 已接线 |
| `p6`（artifact/release/bundle/windows/quality 读取侧） | **已移植，未接线**；8 条 P6 路由仍 503 |

验证：`monitorweb` + `monitorservice` 全绿；三个新包 `go build`/`go vet`/`go test` 通过；Python 差分/oracle 测试在解释器可用时通过（presenter 58/36 bitsets、32 summary、34 remote cases；remoteprobe Python→Go→Python 三进程互操作；p6 canonical JSON/ZIP 差分）。

P6 接线（8 条路由的附件/错误/registry/RPC 语义）是下一步 Checkpoint B 的剩余部分；真实浏览器、真实协议、数据面性能与 Linux shutdown 仍为 NOT RUN。

---

## 16. P6 八条路由接线（`19eab7f6` / `d3289f79`）

8 条 P6 路由全部挂载，按 oracle 顺序：闭集 schema → 单一 bundle slot → fresh management gate → artifact/publication 读取 → 凭证 RPC。

- probe.list/enroll/revoke/resume：严格 key 集、name/probe_id/cursor 语法、保留名、仅 enroll 需要 Idempotency-Key；public device 投影逐字段校验，畸形 helper 行返回 `E_P6_BUNDLE` 而不回显；
- client.bundle：artifact → `client.bundle` RPC → `AssembleBundle`，附件头由 p6 包给出；
- windows.download：artifact → immutable release，按 manifest size 输出并带 scope 头；
- windows.bundle：额外 `RequireClientPackage` + 有界组合包；
- quality.bundle：held recipient → RPC → `PackageQuality`；
- 错误映射：`BrokerUnavailable` → 503 `e3_unavailable`；connect 阶段 → 503；其后阶段 → 504 `result_unknown`；helper/p6 code → P6 错误表；slot 冲突 → 429 `bundle_busy`。

同时修复本分支引入的 CI 回归：Remote Probes store 在 POSIX 要求 0600，0400 库必须按 unsafe-DB **拒绝且不改文件**；原测试错误地期望打开成功（仅在 Windows 跳过 chmod 时通过）。

验证：monitorservice + monitorweb 全绿；P6 成功路径已通过真实 broker/pipeline 测试（probe 四路由）；`client.bundle` 在无 artifact 时返回 `E_P6_ARTIFACT` 且不派发 RPC。bundle/windows/quality 的 root-owned artifact 成功路径未在本机执行（Windows 无 POSIX authority fixture）。

仍未执行：完整 API parity 矩阵、CPython 3.10/3.12、浏览器、真实协议、数据面 ≥60min、Linux shutdown、独立审查。exact-head CI 对 `19eab7f6`/`d3289f79` 仍在排队。

---

## 17. Linux 资格入口与 core 门禁修复（`cc9125fb`）

- `19eab7f6` 的 `UM-G2-A Go Monitor Core` 失败原因是 **p6 native DAC 测试以非 root 运行被 SKIP**，而该门禁把任何 SKIP 视为 oracle 未执行。修复：core 作业内以 `sudo` 重跑两个 root-only 测试（独立 GOCACHE/GOMODCACHE），要求 PASS 且无 SKIP；其余 SKIP 仍然失败（Windows-only 的 `TestDefaultBackendRefusesWithoutPosixAuthority` 明确记录为平台门控）。
- 新增 `UM-G2-B Service Qualification`：ubuntu-24.04 上构建正式 `um-monitor-service`，用真实 Python oracle 写 auth.json/access.json，非 root 运行，验证 401 → 登录 → session → DARK snapshot（200/503 JSON）→ DARK ingest 404 → SIGTERM 退出码 0。
- 该 job 明确不声称 SSE、P6 成功路径、真实协议或 soak；这些仍是独立门禁。

未完成：P6 真实 authority 成功下载、Remote Probe DARK→enroll→ingest→revoke→resume 正式 E2E、API parity、CPython 3.10/3.12、浏览器、真实协议 lab、active 数据面 ≥60min、满历史库性能、独立审查。

---

## 18. Linux 正式服务资格：PASS（`f193ae29`）

`UM-G2-B Service Qualification` 在 ubuntu-24.04 实际执行并通过（run 47665325079，job 146131859774）：

- 构建正式 `um-monitor-service`；
- 用真实 Python `AuthStore` / `AccessPolicy` 写 auth.json / access.json；
- 以非 root runner 启动；匿名 `/api/v1/session` = 200 `authenticated:false`；
- 登录（Python 写入的口令）= 200 + `monitor_session` cookie；
- 带会话 `/api/v1/session` = 200（csrf_token）；DARK `/api/v1/snapshot` = 200/503 的合法 JSON；
- DARK `POST /api/v1/remote-probes/ingest` = 404 `not found`；
- SIGTERM 后进程以 0 退出，无残留。

该 job 明确不覆盖：SSE 帧、P6 成功下载、Remote Probe enroll→ingest→revoke、真实协议、数据面 soak、浏览器。core 门禁的 root DAC 重跑修复（`cc9125fb`）尚待 exact-head CI 收敛。

---

## 19. 本轮方法：把剩余实验做成可重复的 Linux CI 任务

本轮不再重复已经通过的基础 smoke（run `47665325079`）、认证初始化、DARK snapshot 或简单 SIGTERM。四条 lane 全部以“真实二进制 + 真实权限边界 + 真实外部组件”为准则，作为独立 Linux CI job 运行，证据（JSON report、日志、附件观察值、DB 副本指标）无条件上传：

| Lane | Workflow | 证明对象 |
|---|---|---|
| A | `um-g2b-service-qualification.yml` job `business-e2e` | P6 八路由成功路径 + Remote Probe 正式服务全生命周期 |
| B | `um-g2b-api-browser.yml` | route/method parity、持久化接管、CPython 3.10/3.12、真实 Chromium |
| C | `um-g2b-service-protocol.yml` | 真实 Reality/Hysteria2 → 正式服务 → 导出 → Agent → PostgreSQL；关停验收 |
| D | `um-g2b-active-soak.yml` | active 数据面 ≥60 分钟 soak + Python/Go 同负载对比 + 近容量历史库 |

共同约束：loopback only、合成凭据、无仓库 secret、无生产/付费资源、无静默 SKIP（除显式平台门控）、固定 SHA-256 的 sing-box 下载是唯一外部网络操作。

---

## 20. Checkpoint A — P6 八路由与 Remote Probe 正式服务闭环：**PASS**

### 20.1 实际执行环境（真实边界，非 mock）

Linux CI job 以 root 建立产品真实的文件系统权威，然后以**非 root `sboxweb`** 运行正式 `um-monitor-service`：

| 组件 | 实际实现 |
|---|---|
| 特权 worker | 真实 `sbox-cm/sbox-cm`（AF_UNIX RPC core）+ 真实 `sbox-cm-ops`（bash 事务 worker）+ `p6_provision.py`/`p6_bundle.py`，安装到 `/usr/local/lib/sbox-cm`，daemon 以 root 运行、socket `0660 root:sboxweb`，peer 身份经 `SO_PEERCRED` 校验 |
| artifact authority | `tools/build-p6-artifact.py` 生成的真实 zipapp + `artifact.json`，`0:0 0755` 目录 / `0:0 0644` 单链接文件 |
| immutable release | 真实 `p6_distribution.publish()`：content-addressed `<archive_sha256>/` 目录 + `current.json` 原子指针 + 全部 SHA-256/成员/STORED 校验；归档内容为格式 fixture（Linux 从不验证 Authenticode，见 `monitor-v2/p6_distribution.py` 模块 docstring） |
| quality recipient | 真实 `tools/publish-quality-windows.py` + 真实 TLS quality receiver（`quality_failover.persistent`/`fleet`）：per-device pair、token、CA pin、`0:sboxweb 0750/0640` DAC |
| registry | 真实 `p6_provision.enroll` 发布 `/etc/singbox-monitor/remote-probes.json` + `remote-probes.d/*.key`（`root:sboxweb 0640/0750`）+ `*.lock` flock fence |
| Monitor runtime | `um-monitor-service` 以 `uid=gid=sboxweb` 运行，`--port 9191`（provisioning live proof 的固定回环端口） |
| 证书身份 | 真实 openssl 自签 `SAN=IP:192.0.2.10` + `p6-server.json/pem` 绑定；客户端 bundle 内 `server.pem`、`profile.certificate_sha256` 与绑定逐一核对 |

**证据（exact HEAD）**：head `0459a4ba7b9a6596e47b6b43fdb34400f54bc7a1`
- run `47672315410`（workflow_dispatch），job `146154048778`，ubuntu-24.04，1m19s，**success**
- artifact `g2b-business-e2e-evidence` → `g2b-business-e2e-report.json`（已归档到 `docs/um/um-127/conformance/g2b-b2-business/`），`overall: PASS`，22/22 stage PASS

### 20.2 由本 lane 发现并修复的真实缺陷（阻塞级）

**缺陷 1：machine-ingest 路由在“已配置”状态下恒 503。**
`resolvePost` 用 `Gated{Family: FamilyIngest, Operation: "remote.ingest"}` 生成 handler key，而 `mountRemotePlanes` 把 handler 挂在 `Gated{Family: FamilyIngest}`（无 Operation）下，`HandlerKey` 因此是 `ingest:remote.ingest` vs `ingest`。DARK 时 pipeline 在 handler 查找前就用 `IngestConfigured()` 回 404，所有 DARK 测试都通过；一旦 operator 发布 registry，真实探针收到的不是认证结果而是 503 `{"error":"not available"}`（unmounted-plane 回答）。修复：导出 `monitorweb.IngestOperation` 常量，dispatcher 与 mount 共用；并新增 surface 级回归测试 `TestConfiguredIngestRouteReachesItsHandler`，让“已配置 plane”走到 ingest 自己的 framing/认证回答，而不是 DARK 404 掩盖。提交 `99f3169e`。

**缺陷 2：`GET /api/v1/snapshot` 返回 pyval 编码器结构体。**
`snapshotResponse` 把 broker 的 `*pyval.Value` 放入 `Response.Payload`，`encoding/json` 输出 `{"Kind":...,"O":...}` 而不是 dashboard 文档；route 仍回 200，既有 CI 只做 `json.tool` 校验所以从未发现。SSE 路径编码正确，因此数据面 soak 的计数（走 SSE）不受影响，但任何 HTTP 消费者拿到的是不可用文档。修复：改回 broker 自己编码的字节（与 SSE 订阅者收到的完全一致）以 `application/json` 原始返回；新增 broker-backed 回归测试 `TestSnapshotRouteServesTheDocument`。提交 `4e37fd58`。

两项修复均通过 Go 目标测试与 Linux CI 实证；Checkpoint A 的 22 个 stage 在修复后的 `0459a4ba` 全绿。

### 20.3 22 个 stage（全部 PASS）

preflight；prepare-authorities；start-privileged；start-service；daemon-socket-probe；p6-dark-and-login；p6-management-activate；p6-enroll-list-resume；diagnose-live-proof；publish-authorities；p6-client-bundle；p6-windows-download；p6-windows-bundle；p6-quality-bundle；remote-ingest-accepted-duplicate；remote-oracle-store-verify；remote-restart-persistence；remote-ingest-negatives；p6-revoke-refuse-resume；negative-auth-csrf-recipient-artifact；negative-bundle-busy-and-result-unknown；remote-tls-pinning。

其中断言包含：

- **八路由真实成功**：enroll 返回 active + server/cert/ingest_url 与绑定一致；list 投影且不泄露 secret；resume 保持 probe_id；`client.bundle` 的 8 个 ZIP 成员、YAML 与 `client.export` 逐字节一致、`ingest.key` 等于 ledger secret、`server.pem` 等于发布证书、`agent/p6-agent.pyz` 等于安装 artifact；`windows.download` 等于不可变 release 字节且带 `X-P6-Distribution-Scope: lab`；`windows.bundle` 的 11 个软件成员逐字节一致 + `device-bundle.zip` 与 client bundle 成员一致 + lab 警告 README；`quality.bundle` 的 7 个成员、软件/notices 字节、CA pin、recipient token 经真实 receiver `authorize()` 绑定到设备。
- **Remote Probe 全生命周期**：真实 Python wire oracle 生成 canonical body/HMAC；accepted → byte-identical duplicate → re-signed duplicate；新 run 的 `sample_epoch_not_increasing`（409）、`sequence_not_increasing`（409）、equivocation（409）、bad signature/unknown identity/stale transport epoch（401）、non-canonical body（400）、window out-of-range（400）、framing 400/413；独立 Python `RemoteStore`（以 sboxweb 身份）核对 receipt digest、run `max_seq`、created_epoch；SIGTERM 后重启同一 data dir，重复帧仍 duplicate、新 seq 仍 accepted、run created_epoch 不变；revoke 后 key 文件删除、旧 secret 401、resume 被 `E_P6_REVOKED` 拒绝（不可复活），第二设备 resume 保持身份并继续 ingest。
- **负控**：未授权 401、缺 CSRF 403、跨源 403、未准备 recipient 404 `E_P6_NOT_ENROLLED`、篡改 artifact 在凭证 RPC 前被 `E_P6_ARTIFACT` 拒绝、`bundle_busy`（429，单交付槽真并发）与 `result_unknown`（504，post-dispatch 传输丢失，`uncertain:true`）由受控 e3 stub 在独立服务实例上验证、TLS pinning（错误 pin 被拒、正确 pin 成功 ingest）。
- **step-up**：本 surface 的合同是“密码登录即授予会话级 step-up”（Issue #67），因此公开 HTTP 面无法构造“已登录但无 step-up”的会话；lane 断言真实 session 文档 `step_up_active:true`，step-up 门本身由 dispatcher 单测/真实 socket 测试覆盖（不在 lane 里静默跳过）。

### 20.4 诚实边界

- Windows 归档的软件字节是**格式 fixture**（Linux 从不验证 Authenticode）；“签名/时间戳”属于 publisher/release 门禁（B3），本 lane 不声称已签。
- 未运行 systemd socket activation 单元沙箱；daemon 以真实生产模式（peer=sboxweb、固定路径、拒绝 SB_* 注入）直接 `run`，覆盖同一 DAC/peer/UDS 合同。
- 未执行 `client.add`/`delete` 的 reload/health 提交路径（8 条 P6 路由消费的是既有 Client 配置）；该路径由 B 的 API parity lane 与既有 G1 worker 测试覆盖。

---

## 21. 已删除的过时/矛盾记录

- §7 原表关于 P6/quality/windows/artifact、remote ingest、SSE、≥60min、SIGTERM 的 “NOT MOUNTED / NOT RUN” 已按实际结果重写；§6 原“SQLite 接管 NOT RUN”已被 §12 PASS 取代。
- 旧文档把 `81c8e84c` 的 UM-LT 失败方向写反（实际是 pull_request run 失败、同 SHA 的 push run 成功），以本文 §10.2 的措辞为准：同 SHA 一次失败一次成功，记为环境时序 flake。
- 旧 64 分钟 soak 的计数器有两个 reducer（doc 14,352 帧 vs artifact 头 14,408 帧）；该实验只作为 service/HTTP 平面证据，数据面容量结论改由 §24 的 active soak 提供，不再用 64 分钟数据声称数据面。

---

## 22–24. Checkpoint B / C / D

见本轮后续提交追加；在各 lane 的 exact-HEAD CI 完成前，这里不写推测性结论。lane 驱动与 workflow 已落地：
- `um-g2b-api-browser.yml`（parity / persistence / CPython differential / Chromium）
- `um-g2b-service-protocol.yml`（真实协议正式服务 + 关停验收）
- `um-g2b-active-soak.yml`（active ≥60min + Python/Go 对比 + 近容量历史库）

---

## 22. Checkpoint B — API / 数据库 / 浏览器（部分 PASS，剩余进行中）

lane：`um-g2b-api-browser.yml`（4 个并行 job）。

| 项 | 状态 | 证据（exact head） |
|---|---|---|
| Python→Go→Python 持久化接管（history / remote-probe store+registry / host evidence / auth / access） | **PASS** | head `5b844608`，run `47673207051`，job `146156936006`（"persistence takeover" success） |
| CPython 3.10 / 3.12 / 3.13 地址安全差分（真实解释器，无 SKIP） | **PASS** | head `5b844608`，run `47673207051`，job `146156935812`；job 记录了 3 个解释器路径并执行 differential |
| History schema v1..v5 ladder（Python 产出 → Go 迁移到 v5 → Python 再接管） | **PASS（schema）** | persistence job；**边界**：v1–v4 夹具只含 schema 与 journal/incident 状态行，不含业务行，因此证明的是"迁移到 v5 且可被 Python 重新接管"，不是"每个版本的业务行都保留" |
| API route/method parity（AST 提取 oracle dispatch + 真实 Go surface 观测 + 真实成功操作） | **PASS** | head `2be6fabd`，run `47675365199`，job `146163804668`（"API parity + real operations" success；matrix `api-parity-matrix.json` 归档于 `conformance/g2b-b2-api-browser/`） |
| 真实 Chromium（真实登录/渲染/下载/console） | **PASS** | head `2be6fabd`，run `47675365199`，job `146163804653`；真实 Playwright document，登录表单、dashboard、client-export 下载（YAML）与 console 断言全部通过；唯一已登记 CSP inline-style finding 恰好 1 条（shell 未修改） |
| lane 汇总 | **4/4 job PASS** | run `47675365199`：parity `146163804668`、persistence `146163804643`、cpython `146163804605`、browser `146163804653` |
| 已登记偏差 | **登记** | HEAD 方法闭包：oracle `BaseHTTPRequestHandler` 对 HEAD 回 501，Go 统一 405 `Allow: GET, POST`（设计差异，记录于 parity report）；incident/evidence 错误文本偏差由 §2.1 登记，lane 现在只在 token 同时出现在 oracle 源码与 Go 输出时 PASS |

## 23. Checkpoint C — 正式服务真实协议（PASS）

lane：`um-g2b-service-protocol.yml`（真实 sing-box 1.14.5 Reality/Hysteria2 + 正式 Go 服务 + PostgreSQL 17.8 center + 关停验收）。**最终在 code head `485014aa` / run `47683595602` 达到 10/10 stage PASS**（`outcome: PASS`），证据归档 `docs/um/um-127/conformance/g2b-b2-service-protocol/`（report + serving-role 权限表）。

| 项 | 状态 | 证据 |
|---|---|---|
| SIGTERM 关停验收（SSE drain / collector cancel / broker join / SQLite close / export flush / exit 0 / 无残留子进程；Python oracle 重新打开 history DB integrity ok） | **PASS** | head `633a03a5`，run `47672702487`，job `146155281494` |
| 真实协议 → 正式服务：stream-fresh（真实 service.api 批量、CONNECTED、web HEALTHY）、protocol-attribution（真实 Reality/Hysteria2 上下行，独立 curl ledger 对照、双客户端归属）、connection-lifecycle（open/close/reconnect）、export-agent-compat（rev-7 导出被 shipped um-agent `diagnose-export` 接受）、stale/recovery/rate-null、frozen contracts digest | **PASS（6/10 stage）** | head `e0c57605`，run `47673759979`；report `outcome: FAIL` 但上述 stage 均 PASS |
| sse-and-history | **FAIL（验收断言过严）** | 该 lane 的 probe plane 是 DARK（无 probe target），timeline 的 `probes.enabled=false`；断言却要求 `probe_rows` 为 list。已改为"probe plane 未配置时允许缺省" |
| service-restart-epoch | **FAIL（语义边界）** | 重启后新 epoch 仍出现 `vless-in` 计数（92/131229）：sing-box service.api 会重放监控重启时仍存在的连接，新 collector 合法观测到；断言"新 epoch 不得有计数"过强。已改为在关闭客户端后重启，并把"重放连接可被观测"作为边界记录 |
| center-postgres-compat | **PASS（本轮闭合）** | 真实 PG 17.8 + roles.sql + migrator 迁移 + least-privilege pair。最终失败原因由 PG 服务端日志定位：`INSERT ... ON CONFLICT DO UPDATE` 需要父表 UPDATE 权限，而权限矩阵只给了 SELECT/INSERT/DELETE（SQLite 不区分这一点），因此返回 `503 storage_unavailable`。产品修复：`pg_grants.go` 的 7 张 telemetry 父表给 `umc_runtime` 增加 `UPDATE`（upsert 必需，DELETE 保留用于保留期清理）；同时 `partitions_migration.go` 不再对没有 `collected_at` 的 `traffic_observations` 写 PG ERROR 日志。修复后 run `47683595602`（head `485014aa`）：rev-5 bootstrap + rev-7 观察均通过 admin 读回、report 字段/sequence/source_epoch/observations 与导出对齐、重复报告按设计去重 |

**结论口径**：Checkpoint C 的关停门禁 **PASS**；真实协议驱动与导出/Agent 兼容 **PASS**；`sse-and-history` 与 `restart-epoch` 的失败是 lane 断言过强（已修正）；**center PostgreSQL compatibility 已由 `8d1c1a3f` + `8e6f0685` 闭合**，并在最终 HEAD `0dbaa6c0` 复跑 PASS（run `47720943005`）。旧记录的「center PostgreSQL compatibility 仍是未闭合门禁」已过时。

## 24. Checkpoint D — active 数据面 soak（PASS，18/18 断言，60.00/60.00 min）

- 驱动与 workflow 已落地：`um-g2b-active-soak.yml`（`soak` 150 min 超时、`comparison` 90 min 超时），要求真实 collector（`stale=false`、`batch_count>0`、导出非 stale）、真实 curl through 两个 sing-box socks inbound、connection churn、history 写入、HTTP/SSE readers、export writer、incident pipeline，并逐分钟记录 CPU/RSS/FD/thread/事件/DB 增长/错误。
- **B1（review）已修**：非 smoke 运行现在在 driver 里要求 `--minutes >= 60`，且 workflow gate 拒绝 required/measured 小于 60 的 PASS，避免 5 分钟运行冒充 ≥60 分钟资格。
- **最终结果：PASS**（head `0dbaa6c0`，run `47720943336`，两个 job 均 success；artifact `g2b-active-soak-evidence` / `g2b-active-soak-comparison-evidence`，完整采样与日志留在 Actions Artifacts，仓库只留本摘要）。
- **soak 实测（61 样本 / 60.00 min，18/18 断言 PASS）**：
  - 运行时长 `duration_observed`：measured 60.00 min / required 60.00 min。
  - 真实 collector：`sing-box service.api` 1.14.5，`api=True`，`batch_count` 末值 44226（median 22873），warmup 后 stale 样本 0。
  - 真实代理负载：21795 次成功真实代理请求（门槛 100）。
  - 进程资源：RSS median 33.0 MiB（min 29.4 / max 66.2 MiB），RSS peak median 75.8 MiB；CPU total median 57.99 s（utime 49.52 / stime 8.47）；FD median 12（11–14）；threads 恒定 11。
  - HTTP：snapshot 200 = 7143、timeline 200 = 7146，延迟 median-of-medians snapshot 3.019 ms / timeline 7.622 ms / incidents 0.883 ms / session 0.691 ms，最大单次 timeline 20.185 ms。
  - SSE：3578 帧 / 30 次连接，0 流错误。
  - 历史库：`timeline_samples` +704（13→717），`device_protocol_states` +341（10→351），DB 110592 → 352256 bytes，journal/WAL 末值 0。
  - export writer：valid=241、sequence_delta=3518、max_age=1.289 s、invalid=0、`monitor_stale=False`。
  - incident pipeline：enabled/running，cycles_delta=118。
  - 错误分类：`zero_unclassified_errors` unexpected={}，`worker_errors=0`。
  - 关停：SIGTERM 后 `um-monitor-service` exit 0；drain 时 sing-box server 仍存活。
- **comparison 实测（同一 run，verdict PASS）**：
  - 近容量历史库两侧各 ~58.8 MB / `timeline_samples` ≈ 120.8k 行。
  - Go vs Python：RSS median 28.3 MB vs 101.1 MB（ratio **0.28**）；snapshot median 4.397 ms vs 4.604 ms（0.955）；timeline median 2.048 ms vs 2.201 ms（0.93）；`load_ok` 1814 = 1814、`sse_frames` 300 = 300、`history_rows_written` 55 = 55；CPU total 9.37 s vs 6.91 s（1.356）。
  - 近容量查询（15 次迭代，全部 200）：Go `timeline_limit_2000` median 52.03 ms / p95 55.33 ms，Python 37.663 ms / 39.078 ms；`snapshot` Go 0.661 ms vs Python 0.818 ms；`incidents_limit_500` Go 0.623 ms vs Python 0.785 ms；`markers_limit_500` Go 0.588 ms vs Python 0.721 ms。Go 侧 exit 0，Python oracle 侧 exit -15（SIGTERM，无 handler，仅记录不断言）。
- **本轮为闭合 D 而修的三个 harness 缺陷（均非产品缺陷，附真实证据）**：
  1. `88910682` — sampler 用无 session gate 的 `GET /api/v1/session` 判定登录态，该路由对未认证调用恒回 200，因此永远观察不到自身 401；900 s 后会话到达 oracle 的 15 分钟 inactivity deadline（`DefaultIdleTTL` 与 `web/auth.py` 的 `DEFAULT_IDLE_TTL = 15*60` 一致），所有 gated 路由开始回 401。改为用 gated 的 snapshot 路由判定并在 401 时重登录重试。
  2. `8111c5e3` — `ExportWatcher._run` 用 `(row.get("uplink") or {}).get("observed_bytes")` 读取 per-inbound 计数，但 `validate_export_document` 归一化后 `uplink`/`downlink` 是扁平 int，表达式抛 `AttributeError` 并静默杀死 watcher 线程（driver.log 第 18 行），导致 `export_valid` 冻结在 2、状态冻结在 sequence=0/stale=True。改为读取扁平字段。
  3. `0dbaa6c0` — `aggregate_export` 取 `states[-1]`，但最终样本在 `controller.stop()` 之后采集，watcher 线程已退出，该样本 `db.export == {}`；`_series` 因空 dict 非 None 而保留它，断言遂读到 `monitor_stale=None`。改为只聚合实际带读数的状态。门禁强度未降低（仍要求 valid>0、sequence_delta>=1、max_age<=60s、invalid==0、`last_monitor_stale is False`）。
- **已知边界（不作为 PASS 声称）**：`um-monitor-service` 未暴露 goroutine 数（`main.go` 未挂 `net/http/pprof`，无 status 路由返回 `runtime.NumGoroutine()`），该 lane 记录 `goroutines=null` 并以 `/proc/<pid>/status Threads` 作为代理；Go 与 monitor-v2 的历史库路径不同（`<data-dir>/history.sqlite3` vs `<data-dir>/diagnostics/history.sqlite3`）。

## 25. 本轮结束时的状态汇总（诚实口径）

- **Checkpoint A：PASS**（Linux CI，22/22 stage，真实 P6 authority + 真实 sbox-cm worker + 非 root Monitor + Remote Probe 全生命周期）。
- **Checkpoint B：PASS（4/4 job）**（head `2be6fabd`，run `47675365199`；parity / persistence / CPython 3.10·3.12·3.13 / Chromium）。
- **Checkpoint C：PASS（10/10 stage）**（head `485014aa`，run `47683595602`；真实协议/导出/Agent/SSE/History/restart epoch/关停 + center PostgreSQL compatibility 全部 PASS；center 的门禁由真实的 `UPDATE` 授权缺陷修复闭合）。**C 在最终 HEAD `0dbaa6c0` 复跑仍 PASS**（run `47720943005`）。
- **Checkpoint D：PASS（18/18 断言，60.00/60.00 min）**（head `0dbaa6c0`，run `47720943336`；soak 与 comparison 两个 job 均 success）。旧记录的「wiring smoke PASS / full soak NOT RUN」已由本节实测取代。
- **PostgreSQL 权限修复的有限复核**：`8d1c1a3f` 给 7 张 telemetry 父表的 `umc_runtime` 全部加 UPDATE，但只有 `traffic_observation_buckets` 的 serving 路径使用 `INSERT ... ON CONFLICT DO UPDATE`；`snapshots` 与 `traffic_observation_reports` 用 `DO NOTHING`，其余 4 张为纯 INSERT。该过度授权还破坏了既有不变量 `TestGrantMatrixRolesAreNotInterchangeable`（`umc_security` 必须是 `umc_runtime` 超集），导致 5 个 CI job 失败。`8e6f0685` 收窄到唯一需要的表并让 security 在该表也持有 UPDATE。唯一另一处 telemetry UPDATE 是 migration 2 的 `UPDATE traffic_observations SET collected_at`，由 migrator/owner 执行。auth/purge/ledger 安全链未被触碰，最小权限负控完好。
- **增量独立复审**：`f899128c` 的复审不覆盖其后的产品代码变更，因此对 `8d1c1a3f` + `8e6f0685` 单独做了增量复审，结论 **PASS with caveats，无 BLOCKER**（仅 nit）。未启动第三轮全量审查。
- 三个真实产品缺陷（ingest dispatch key、snapshot pyval、SSE 阻塞 Shutdown）已修复并有回归测试；独立安全 review 无 BLOCKER，其可修 findings 已修。
- 最终口径：A / B / C / D 四条 lane 均已在 exact code head `0dbaa6c0` 通过，该 HEAD 上全部 18 个 workflow run 均为 success。**`UM-G2-B B2 COMPLETE / FULL GO MONITOR FEATURE PARITY VERIFIED WITH DOCUMENTED LIMITATIONS / SERVICE QUALIFICATION PASS / DRAFT PR / B3 NOT STARTED`**。本轮不合并 #146、不发布、不启动 B3。

---

## 26. 单次最终复审（re-review）结果

在 code head `f899128c`（文档 head `eb5f59c0`；`git diff e36ebf61..eb5f59c0 -- um/ .github/` 为空）由独立 reviewer 完成**一次**复审，结论 **RE-REVIEW PASS**，无新增 blocker：

| 复审项 | 结论 | 关键证据 |
|---|---|---|
| SSE 不再阻塞 Shutdown；测试非空洞 | PASS | `main.go` 在 `Serve` 前注册 drain hook；`service.go` 注册 `Broker.Stop`；移除 hook 的 overlay 版本测试确实失败（2s deadline），真实 socket 测试 0.04s PASS |
| 测试证明性 | PASS | overlay 实验证明修复前必失败 |
| ingest 单一 key + 精确 401 | PASS | `IngestOperation` 单常量；overlay 回退旧 key 时测试失败；断言精确 `{"error":"unauthorized"}` |
| snapshot 返回文档 | PASS | 真实 broker publication 测试；恢复 pyval 时测试失败 |
| 静态路由测试固定精确映射 | PASS | 显式 4 项 map 双向比较 |
| soak ≥60min 双重强制 | PASS | driver `--minutes 5` → PRECONDITION FAILED exit 2；workflow gate 对伪造 report 的 5/5、60/59.9 均拒绝，60/60 接受，SKIP 拒绝 |
| B lane 证据硬化 | PASS（caveat） | self-test 进 CI、checkout 固定 PR head、head 交叉校验、逐命名测试断言、静态资源可读、CSP finding 恰好 1 条；caveat：persistence/browser 在 sudo 下 `git_head()` 回退到 `G2B_HEAD`（绑定仍正确，但该路径未被实际触发校验） |
| C lane head/迁移/raw/权限诊断 | PASS | head 记录、migrator 迁移、normalized raw、3 参 `has_table_privilege` 正确；minor：非 public schema 下诊断会空转 |
| 本机 lint/build/test | PASS | py_compile×4、node --check、yaml×4、go vet、gofmt、go build、指定回归测试全绿 |

复审同时确认两个已有但非本轮引入的行为（记录不修）：外层 Shutdown 超时路径仍 `exit 0`（已有 documented contract）、`server.Shutdown` 错误被丢弃。

---

## 27. Checkpoint B3-A — 发布前有限核验（PASS，含 3 项记录修正）

本节只做 B3 发布前的**有限**核验，不重新审查整个 B2。范围限定为：B2 exact-code-head evidence、docs-only 提交差异、最终 CI、独立复审结论、安装/升级/回滚相关的已登记限制。

### 27.1 实际基线（重新核验，非沿用任务书）

| 项 | 任务书记载 | **实际核验值** | 判定 |
|---|---|---|---|
| 分支 | `codex/um-g2b-monitor-service` | `codex/um-g2b-monitor-service`（独立 worktree `sinbox-g2b`） | 一致 |
| upstream main | `e1648f25` | `e1648f25859d41fd0f4643bf3bbf98e102507684` | 一致 |
| 已验收代码 HEAD | `0dbaa6c0d989923b242ae3c879b086424141beae` | 同 | 一致 |
| **Code Tree** | `2b400346` | **`a72bed6848ebc5566ca8d55f8c3af91b9826a77f`** | **不一致（已修正，见下）** |
| 文档 HEAD | `458c8b27d8f919b2b60e73b55d43d43b6ce06d5b` | 同 | 一致 |
| Docs Tree | `c4eafd58` | `c4eafd58063670e371a8dc70014477b46f22fa56` | 一致 |
| Ahead / Behind | 88 / 0 | 88 / 0 | 一致 |
| diff 规模 | 198 files / +74,707 / -31 | 198 files / +74,707 / -31 | 一致 |
| 工作树 | — | clean（`git status --porcelain` 空） | 一致 |

**记录偏差 1（Code Tree）**：任务书记载代码 HEAD `0dbaa6c0` 的 tree 为 `2b400346`。实际 `git cat-file -p 0dbaa6c0` 的 tree 是 `a72bed68`；`2b400346424305e918ec8e2041efcd359c85c10f` 确实是本分支上真实存在的 tree 对象，但它属于**前一个提交 `8111c5e3`**（`fix(um-g2b): read the export watcher's per-inbound counters as the flat ints the contract validator returns`），不是已验收代码 HEAD 的 tree。B3 全部 source binding 一律以 **`0dbaa6c0` / tree `a72bed68`** 为准；`2b400346` 不得用于任何 manifest、tag 或 provenance。

**docs-only 差异核验**：`git diff --stat 0dbaa6c0..458c8b27` 仅触及 3 个文件、+107/-8，全部在 `docs/um/um-127/` 下（`25-um-g2b-b2-checkpoint.md`、`27-um-h-cleanup-inventory.md`、`README.md`）。**无任何产品代码、测试、驱动或 CI 变更**，因此 `0dbaa6c0` 的 B2 资格不受文档 HEAD 影响。

### 27.2 最终 CI（exact docs HEAD `458c8b27`）

`458c8b27` 上 12 个 workflow run 全部 `completed/success`：

`47728351710` UM-G2-B Service Qualification · `47728351670` HY2 BBR defaults · `47728351759` shell-tests · `47728351751` Unified Monitor Go · `47728351684` quality-receiver · `47728351669` UM-G2-B API and Browser Qualification · `47728351690` UM-C Web and Browser Lab · `47728351719` UM-LT real-protocol traffic lab · `47728351687` p6b2-foundations · `47728351872` UM-G2-A Go Monitor Core · `47728351818` monitor-packaging · `47728351825` UM-G2-B Service Protocol (Checkpoint C)。

代码 HEAD `0dbaa6c0` 上 12 个 run 亦全部 success（含 D lane `47720943336`）。两处 HEAD 的 CI 均为全绿。

### 27.3 CPython 差分：撤销 NOT RUN 口径

run `47728351669`（`458c8b27`）的 `CPython address differential (ubuntu-24.04)` job **success**。`um-g2b-api-browser.yml` 的 `cpython-differential` lane 通过 `actions/setup-python` 取得 3.13 / 3.12，并以 deadsnakes 提供 3.10（workflow 内有 `CPython 3.10 not available from actions/setup-python; using deadsnakes` 的显式回退），随后对 `$PY310:3.10` `$PY312:3.12` `$PY313:3.13` 三对逐一执行差分，并在缺少任一真实解释器子测试时判 FAIL。

因此：**CPython 3.10/3.12/3.13 地址安全差分已有实际专项 CI 并通过，不得继续列为 NOT RUN**（§7 表格已据此改写）。本项只撤销这一条 NOT RUN；**不扩大**任何其它未经验证的 parity 结论——§22 的 v1–v4「只含 schema 与状态行、不含业务行」边界、§24 的 goroutine 未暴露与 Go/Python 历史库路径差异，全部原样保留。

### 27.4 缺陷定性（按真实性质归类）

| 变更 | 真实性质 | 依据 |
|---|---|---|
| `8e6f0685` PostgreSQL telemetry UPDATE 收窄 | **真实产品缺陷修复** | `8d1c1a3f` 对 7 张 telemetry 表全部授予 `umc_runtime` UPDATE，破坏 `TestGrantMatrixRolesAreNotInterchangeable`（`umc_security` 必须是 `umc_runtime` 超集），导致 5 个 CI job 失败；逐表扫描确认只有 `traffic_observation_buckets` 的 serving 路径使用 `INSERT ... ON CONFLICT DO UPDATE`（`snapshots`/`traffic_observation_reports` 为 `DO NOTHING`，其余 4 张纯 INSERT）。收窄后 9/9 Unified Monitor Go job 转绿 |
| `88910682` soak sampler 重认证 | **harness 缺陷** | sampler 用无 session gate、恒 200 的 `/api/v1/session` 判定登录态，900 s 后命中 15 分钟 idle TTL 而不自知 |
| `8111c5e3` ExportWatcher 扁平 int | **harness 缺陷** | 把 validator 归一化后的扁平 int 当 dict，线程因 `AttributeError` 静默死亡 |
| `0dbaa6c0` aggregate_export 过滤 | **harness 缺陷** | 聚合了 drain 之后无读数的样本，致 `monitor_stale=None`；门禁强度未降低 |

三项 harness 修复均未削弱断言门槛。PostgreSQL 修复为**真实产品缺陷**，与三项 harness 缺陷性质不同，不得混为一谈。

### 27.5 PostgreSQL 最小权限矩阵（保持，不重新放宽）

仅 `traffic_observation_buckets` 获得 serving UPDATE，且 `umc_runtime` 与 `umc_security` **都**持有（以维持 security 角色超集不变量）。其余 6 张 telemetry 表保持 INSERT-only 需求。唯一另一处 telemetry UPDATE 是 migration 2 的 `UPDATE traffic_observations SET collected_at`，由 migrator/owner 执行，不属于 serving 角色权限。

**不重新授予 7 张 telemetry 表全部 UPDATE。** auth / purge / ledger 安全链未被触碰，最小权限负控完好。

已有 PostgreSQL 实例经 migrator 更新权限的证据**已充分，无需重跑**：Checkpoint C lane（`um-g2b-service-protocol.yml`）在真实 PG 17.8 上以 `roles.sql` + migrator 迁移 + least-privilege pair 执行，并在最终代码 HEAD `0dbaa6c0` 复跑 PASS（run `47720943005`）。B3 不重新运行完整 UM-E。

### 27.6 独立复审结论（沿用，不重开）

增量独立复审覆盖 `8d1c1a3f` + `8e6f0685`，结论 **PASS with caveats，无 BLOCKER**（仅 nit）。B2 全量复审在 `f899128c` 完成一次（§26）。**不启动第三轮无边界全量审查**；B3-H 只审查本轮 release/installer/systemd/migration/rollback/default cutover 的实际变更及其直接影响。

### 27.7 证据统计口径修正（撤销「证据 JSON = 0」）

此前把生成 JSON / JSONL / 日志 / 截图混入「普通文档」后宣称证据为 0，**该口径错误**。按 `git diff --numstat origin/main...HEAD` 的真实分类：

| 类别 | 文件数 | 行数 |
|---|---|---|
| Go 业务源码（非 `_test.go`） | 83 | +21,788 / -24 |
| Go 测试（`_test.go`） | 59 | +20,961 / -3 |
| Python（实验驱动 + testdata oracle/seed） | 14 | +13,469 / -0 |
| Node（浏览器实验驱动 `.cjs`） | 1 | +277 / -0 |
| CI workflow（`.yml`） | 5 | +1,587 / -4 |
| 普通文档（`.md`） | 5 | +999 / -0 |
| **验收证据（JSON / JSONL / log / PNG / summary）** | **31** | **+15,626 / -0**（另含 2 个 PNG 为二进制） |
| 合计 | 198 | +74,707 / -31 |

**证据不是 0**：31 个文件、15,626 行文本证据加 2 个浏览器截图，位于 `docs/um/um-127/conformance/`（`g2b-b2-active-soak/`、`g2b-b2-api-browser/`、`g2b-b2-business/`、`g2b-b2-service-protocol/`、`g2b-b2-soak/`）。此后所有规模统计必须把该类独立列出，不得并入普通文档。

### 27.8 B3 继承的已登记限制（不得在 B3 中被扩大为 PASS）

1. `um-monitor-service` 未暴露 goroutine 数（无 pprof、无 status 路由返回 `runtime.NumGoroutine()`），D lane 以 `/proc/<pid>/status Threads` 作代理。
2. Go 与 monitor-v2 的历史库路径不同：Go `<data-dir>/history.sqlite3` vs Python `<data-dir>/diagnostics/history.sqlite3`。**B3-E 必须解决**（见 `26-um-g2b-b3-release-checklist.md`）。 → **已由 §28.3（`aa2e6f75`）关闭**：Go 打开 `<data-dir>/diagnostics/history.sqlite3`，同一数据库。
3. History v1–v4 夹具只含 schema 与 journal/incident 状态行，**不含业务行**；证明的是「迁移到 v5 且可被 Python 重新接管」，不是「每个版本的业务行都保留」。**B3-E 必须补齐业务行迁移证据。** → **已由 §28.3（`aa2e6f75` + `business_rows_test.go`）关闭**：v1..v4 业务行逐字节保留 + 保留期清理 + 未知版本拒绝不变。
4. 并发在线切换未运行；`systemd` / installer / default switch / upgrade rollback 全部 **NOT RUN（B3-A 当时）**。→ 其中 **systemd 单元 + 真实 systemd lab、installer、upgrade/rollback 演练** 已于 §29（`1f8d3053`）落地并真实执行 PASS；**Python→Go 真实主机 cutover、默认切换、tag release** 仍 **NOT RUN**。并发在线切换仍 NOT RUN。
5. 保持不变：`PRODUCTION HOLD` / `R1 HOLD` / `singbox_api DISABLED` / `P1-10 FAIL / NOT PROVEN` / `UM-F DEFERRED` / `UM-E G1A-C1..C3` / Issue #127 OPEN / PR #146 Draft。

### 27.9 B3-A 结论

**B3-A PASS**。B2 exact-code-head evidence 成立（`0dbaa6c0` / tree `a72bed68`）；docs-only 差异不含代码；exact docs HEAD 与 exact code HEAD 的 CI 均全绿；独立复审无未关闭 BLOCKER；CPython NOT RUN 口径已撤销；证据统计已按真实 diff 独立归类；PostgreSQL 最小权限矩阵保持未放宽。**记录修正 3 项**：Code Tree 偏差、CPython 口径、证据统计口径。

---

## 28. B3 进行记录（B3-A 之后）：组件发布身份（B3-B）与历史库升级一致性（B3-E）

状态：**B3 IN PROGRESS**，不是 B3 COMPLETE。B2 的 exact-code-head 结论（§25，`0dbaa6c0`）与 B3-A 的有限核验（§27）不变。本节记录 B3-A 之后落地的两项工作与 exact evidence，并列出尚未完成的 B3 交付；未运行的项目一律写 NOT RUN。

### 28.1 实际基线（2026-12-18 核验）

| 项 | 值 |
|---|---|
| 分支 / PR | `codex/um-g2b-monitor-service` / PR #146 **Draft / OPEN / MERGEABLE**（不合并） |
| origin/main | `e1648f25`（未动；`651d12e8` 时 ahead 92 / behind 0，§28 及文档提交后 ahead 95） |
| B2 验收代码 HEAD（不变） | `0dbaa6c0` / tree `a72bed68` |
| B3-A 记录 | `ec519b31`（`458c8b27` 的 docs-only 修订） |
| B3-B 组件身份与发布代码 | `b77a6cda` |
| B3-E 历史库升级一致性代码 | `aa2e6f75` |
| 本轮 CI 修复（§28 基线） | `651d12e8`（此后 §29 的代码 HEAD 为 `1f8d3053`） |

### 28.2 B3-B — `um-monitor-service` 构建身份与组件发布（代码已落地；tag release **NOT RUN**）

`b77a6cda` 把 Monitor 服务从"有用例的无标识二进制"推进到"可发布组件"：

| 变更 | 内容 |
|---|---|
| `um/cmd/um-monitor-service/buildinfo.go` | `--version` 在任何 flag/env 解析之前应答，输出单行 JSON 身份：component、version、source commit、source tree、goos/arch、Go toolchain、build class；无数据目录/监听/状态副作用（`TestVersionNeedsNoConfiguration` 断言数据目录仍不存在） |
| `buildinfo.go` | release-class 构建缺少 commit/tree/version 戳时**拒绝**（exit 2、空 stdout），不打印半身份；dev 构建诚实回答 `build_class=dev` 与空 commit/tree；`--monitor-version`（数据兼容版本）不得冒充构建身份（`TestMonitorVersionIsNotBuildIdentity`） |
| `um/scripts/build-release.sh` | 支持 `COMPONENT`；release-class ldflags 写入 commit/tree；target 白名单、clean-worktree、digest 复核、manifest 自洽共用；`um-config-txn` 的 `version` 输出格式不变 |
| `um/scripts/release-notes.sh` | 从 manifest 读组件；旧无组件 manifest 映射到 `um-config-txn`；未知组件拒绝 |
| `.github/workflows/um-monitor-service-release.yml` | 仅 `um-monitor-service-v*` tag 触发：preflight 校验 tag→commit 与版本格式、拒绝覆盖已有 release；pinned ubuntu-24.04 + qemu 实际执行 amd64/arm64；从外部重新核对上传字节的 `--version` 身份与 manifest；发布 **prerelease、绝不 Latest**；不改 pin 文件，digest 打印给后续 Integration Commit |

本地验证（2026-12-18，Go 1.27.5）：`go test ./cmd/um-monitor-service -count=1 -v` → **PASS**（7 个顶层测试 / 12 个子测试，含 5 个 refusal 子测试）。

**未验证边界（NOT RUN）**：该 release workflow 从未运行——仓库里没有 `um-monitor-service-v*` tag，也无法线产物。因此 tag→commit 绑定、qemu arm64 真实执行、manifest/digest 外部复核都还只是代码与本地测试，**不构成已发布构件或发布资格**。按 §26 §0 的发布门禁，必须先满足 exact-HEAD CI + 独立复审才允许产生 release candidate。

### 28.3 B3-E — 与 Python 共享 diagnostics 历史库、v1–v4 业务行与保留期（代码已落地，CI 验证）

`aa2e6f75` 关闭了 §27.8 的限制 2 与 3：

| 变更 | 内容 |
|---|---|
| `um/internal/monitorservice/service.go` | history 打开路径改为 `<data-dir>/diagnostics`（与 `monitor-v2/webapp.py` 的 `os.path.join(data_dir, "diagnostics")` 对齐）。升级时 Go 打开的是 Python 写下的同一个库；回滚时 Python 读到的仍是同一个文件；data-dir 根下不再出现第二份数据库 |
| `um/internal/monitorservice/service_test.go` | 新增 `TestPythonHistoryUpgradeAndRollback`：真实 Python 夹具 seed → Go `Start` 读到 timeline/probe 行 → Python 回读同一 inode 文件、根目录无第二库；`TestStartCreatesTheHistorySchema` 改断言 `diagnostics/history.sqlite3` 且根目录无库 |
| `um/internal/monitorcore/history/business_rows_test.go` | v1..v4 每一版由 Python 写入**真实业务行**（timeline/device、journal、probe、incident）；Go 迁移到 v5 后 timeline 非降级且行仍在；Python `rows`/`rollback` 两种模式均见 schema 5 且所有业务行**逐字节**等于迁移前；时钟拨到保留期之外后过期业务行被清理、continuity 行（`journal_ingest_state`、`incident_runtime_state`）保留；不支持的版本号（6/0/−1/not-a-version）被拒绝且文件字节不变 |
| `um/internal/monitorcore/history/testdata/{make_db.py,seed_takeover.py}` | `make-with-rows` 等模式：按精确历史版本建库并写入该版本真实存在的业务行（不在 v1 写 v3 才有的表）；`rows`/`rollback`/`bump` 检视模式 |
| 三个 lane 驱动 | `g2b_active_soak.py` / `g2b_api_browser_lab.py` / `g2b_service_protocol_lab.py`：Go 与 Python 统一使用 `<data-dir>/diagnostics/history.sqlite3`；soak 自检从"记录路径分歧"改为"两边必须都是 data-dir/diagnostics"；持久化 lane 断言升级/回滚全程 `os.path.samestat` 同一数据库、根目录无第二库 |

本地验证（2026-12-18，Go 1.27.5，Python 3.14 夹具）：`go test ./internal/monitorcore/history -run 'TestHistoricalBusinessRowsSurviveMigration|TestUnknownSchemaStillRefusedWithBusinessRows' -count=1 -v` → **PASS**（v1..v4 + 4 个拒绝子测试）；`./internal/monitorcore/history`、`./internal/monitorcore/resource`、指定 `./internal/monitorservice` 测试 → PASS。

**边界**：v1..v4 行保留由 Python 生成的 fixture 在临时 `diagnostics/` 目录里验证；真正的"旧 Python 主机 → Go 服务"的 systemd/installer 级升级演练尚未做（见 28.5）。Windows 侧的 Python 解释器前置条件不变。

### 28.4 `aa2e6f75` 的 CI 回归与 `651d12e8` 修复

`aa2e6f75` 的两个 Unified Monitor Go run（push `49101635008` / PR `49101641921`）各 5 个 job FAIL：

1. **数据目录准入回归（4 个 job 同因）**：`TestHostEvidenceAnswersFromTheResourcePlane` 报 `availability = unavailable`（native ubuntu、linux-race、coverage、postgres）。根因：monitor-v2 `ensure_data_dir()` 会在启动时 `os.chmod(data_dir, 0o700)`；Go 以前靠 `history.Open(cfg.DataDir)` 顺带把数据根目录 chmod 0700。历史库搬到 `diagnostics/` 后这一步消失，Linux 上 `t.TempDir()`（0755）的数据根被 host-evidence store 的 `checkPath`（"world-readable evidence directory is a privacy defect"）拒绝，host evidence 静默降级。**修复**：`monitorservice.Start` 先调用 `ensureDataDir`（`datadir.go`：MkdirAll 0700，POSIX chmod 0700，best effort 不致命，与 Python oracle 一致），新增 `datadir_test.go` 三个回归测试（端到端收窄+host evidence `recording`、helper 建目录/收窄、不可创建路径仍走降级契约）。Windows 的 natives 通过而 Linux 全挂，与 0755/0700 的 POSIX 检查一致。
2. **govulncheck（1 个 job）**：Go 1.27.4 上报告 **4 个被调用的标准库漏洞**（GO-2026-7052 / 7051 / 7049 / 7038，均 Fixed in `go1.27.5`）。**修复**：`um/go.mod` 与全部 32 处 exact workflow pin 升到 `1.27.5`；ADR-UM-B1-001 记录四漏洞与升级原因；历史运行证据中的 `go1.27.4` 字符串是当时运行的记录，**不改写**。扫描本身未削弱（`govulncheck@v1.10.0`、`GOTOOLCHAIN=local` 不变）。

**`651d12e8` 的 exact-HEAD CI**（2026-12-18/19，push + pull_request）：

| 结论 | runs |
|---|---|
| **success** | push：`50372142522` Service Qualification、`50372142640` API and Browser、`50372142594` Service Protocol、`50372142614` UM-B3 isolated labs、`50372142530` UM-LT、`50372142531` UM-C、`50372142695` UM-G2-A、`50372142671` Unified Monitor Go（attempt 2：coverage 首轮 upload-artifact `ECONNRESET` 基础设施抖动，`gh run rerun --failed` 后 9/9 success）；pull_request：`50372151171` A、`50372151203` B、`50372151379` C、`50372151364` Unified Monitor Go 9/9、`50372151262` HY2 BBR、`50372151324` UM-LT、`50372151351` UM-C、`50372151422` monitor-packaging、`50372151178` p6b2-foundations、`50372151386` shell-tests、`50372151562` UM-G2-A |
| **success（D lane）** | push `50372142520` Active Data-Plane Soak：soak job `155401568256`（success）与 comparison job `155401568857`（success） —— **60.00/60.00 min，61 样本，18/18 断言 PASS**；batch_count 末值 44030、真实代理请求 21640、snapshot_200 7091 / timeline_200 7094、SSE 3566 帧/30 连接、timeline_samples +702（DB 110592→352256 bytes）、export valid=241 / sequence_delta=3505 / max_age 1.213s / invalid 0 / monitor_stale=False、incident cycles +118、unexpected={}、worker_errors=0、SIGTERM exit 0、drain 时 sing-box 存活；`history_db_path_kind = data-dir/diagnostics`（新路径）。comparison job（verdict PASS，32/32 断言）见 28.4 |
| **failure（与本分支改动无关）** | pull_request `50372151399` quality-receiver → `contracts (windows-2022)` 的 `test_expired_leaf_can_be_replaced`，`ValueError: certificate_operation`（`persistent.issue_leaf` 的 `openssl x509 -req ... -days 0`）。同 run 重跑一次仍同点失败；对照 2026-12-07（`b77a6cda`）同一 workflow success 时 runner image 为 `20261129.381.1` / `git 2.56.1.windows.1`，失败时为 `20261213.394.1` / `git 2.56.1.windows.2`。该失败的代码路径在本分支**从未改动**（`tools/quality_failover/**`、`tests/test_quality_persistent.py` 均不在 `origin/main..HEAD` 的 diff 中），属于 Windows runner 镜像更新后暴露的既有测试夹具问题（用 `-days 0` 造过期叶子）；不计入 Monitor 门禁，也不以"环境问题"名义当作绿。下一步单独处理（让过期叶子夹具不依赖 `-days 0`，例如 `openssl ca -startdate/-enddate`），本轮不改无关工具代码 |

**在新历史路径上的真实负载复验**（`651d12e8` 的 soak comparison job `50372142520`，verdict PASS，32/32 断言）：
- 两侧同负载：`load_ok` 1816 = 1816、`snapshot_200` 611 = 611、`sse_frames` 300 vs 299、`history_rows_written` 55 = 55。
- RSS median 28.59 MB（Go）vs 101.13 MB（Python）；snapshot median 4.064 vs 3.066 ms；timeline median 2.010 vs 2.012 ms；CPU total 8.99 vs 7.07 s。
- 近容量库 `58810368` bytes = ceiling 67108864 的 87.63%；两侧均在真实 store 上完成 query/write/live-write-rate 测量。
- 两运行时现在都从 `<data-dir>/diagnostics/history.sqlite3` 读同一个库；不再是 §24 记录的路径分歧。

### 28.5 B3 仍未完成的交付（NOT RUN / 不做 PASS 声明）

1. **Monitor systemd unit**（`User=sboxweb`、`StateDirectoryMode=0700`、`ExecStart` flags、hardening、`systemd-analyze verify`）与 real systemd install/start/stop lab：**已于 §29 落地并真实 PASS**（`b39a5bd1` 单元+lab；`1f8d3053` 复审修复后 12/12 + 41/0）。
2. **Installer**（摘要/pin、版本与 static 清单、release-class 校验、默认 DARK）：**已于 §29 落地并真实 drill PASS**（`28b90b53`、`1f8d3053` 修复复审发现；`--cutover-from-python` 显式接管）。注：installer 不安装/不校验 config engine（`install.sh`/`install-sbox-cm.sh` 负责引擎）；它管理 Monitor 组件本身。
3. **Upgrade / rollback 脚本与演练**：**升级/回滚脚本与 systemd 级演练已于 §29 落地并 PASS**（pending→previous 槽、launcher/static/unit 一并恢复、失败自动恢复两种注入、SemVer、数据/凭据/历史库同 inode）。**真实主机演练、历史库备份整库恢复演练、P6 authority 回滚指针演练**仍 NOT RUN。
4. **默认切换**（DARK → 正式监控、显式 opt-in）：**NOT RUN**。
5. **Release candidate**：`um-monitor-service-release.yml` 未运行；无 tag、无 release、无 artifact。
6. **独立复审（B3-H）**：本轮新增的 `b77a6cda` / `aa2e6f75` / `651d12e8` 尚未经过独立审查（B2 的两轮复审只覆盖到 `f899128c`/`0dbaa6c0`）。
7. **quality-receiver Windows 夹具**：见 28.4，属既有 runner 环境问题，待单独修。

### 28.6 本轮结束时状态

- B2：**COMPLETE**（`0dbaa6c0`，不变；带 §25 已登记限制）。
- B3-A：**PASS**（不变）。
- B3：**IN PROGRESS** —— B3-B（release identity）与 B3-E（history upgrade parity / v1–v4 rows / retention）代码已落地并在 `651d12e8` 的 CI 通过；D lane 在 `651d12e8` 重新实测 **60.00/60.00 min、18/18 断言 PASS**（新历史路径）。§29 之后：systemd 单元+lab、installer、upgrade/rollback drill 已 PASS；default-switch / release-tag / 真实主机 仍 NOT RUN。
- 结论继续为 `UM-G2-B B2 COMPLETE … / DRAFT PR / B3 IN PROGRESS`；不合并 #146、不发布、不启动 B4/UM-H/Final Release。全部既有 HOLD 保持不变。

---

## 29. B3 进行记录（二）：Monitor systemd 单元、真实 installer 与升级/回滚演练（代码 HEAD `1f8d3053`）

状态：**B3 IN PROGRESS**，不是 B3 COMPLETE；B2 结论（§25，`0dbaa6c0`）与 B3-A（§27）不变。本节记录 §28 之后的落地、B3-H 独立复审与修复、exact evidence；未运行项一律 NOT RUN。

### 29.1 实际基线（2026-12-23 核验）

| 项 | 值 |
|---|---|
| 分支 / PR | `codex/um-g2b-monitor-service` / PR #146 **Draft / OPEN**（不合并） |
| origin/main | `e1648f25`（未动；`1f8d3053` 时 ahead 102 / behind 0） |
| 代码 HEAD（本节 evidence） | **`1f8d3053`** / tree `0b82d4d92374323809c1302bc2bd596d4436255c`；其后仅 docs 提交 |
| 本轮提交（按时间） | `b39a5bd1`（systemd 单元 + 真实 systemd lab）、`28b90b53`（installer + pin/static manifest + drill + CI job）、`9d907f5c`（候选可执行/回退锚点修复 + runbook）、`3c4e27df`（static manifest 改用已提交 LF blob 摘要）、`f5c17808`（quality-receiver Windows 证书夹具修复，独立事项）、`1f8d3053`（B3-H 复审全部发现修复） |
| 此前 §28 提交 | `b77a6cda`（构建身份/发布 workflow）/ `aa2e6f75`（共享 diagnostics 历史 + v1–v4 业务行）/ `651d12e8`（数据目录 0700 + Go 1.27.5） |

### 29.2 新增交付物

| 文件 | 内容 |
|---|---|
| `um/deploy/linux/singbox-monitor.service` | Go Monitor 的 systemd 单元：`User=sboxweb`/`Group=sboxweb`、`StateDirectory=singbox-monitor`(0700)、`ExecStart=/usr/local/libexec/um-monitor-service-run`、`TimeoutStopSec=30s`、hardening（NoNewPrivileges、PrivateTmp/Devices、ProtectSystem=strict + 仅数据根可写、ProtectHome、空 Capability 集、RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX、UMask=0077） |
| `um/deploy/linux/um-monitor-service-run` | 固定参数 launcher：loopback `127.0.0.1:9191` / service.api `127.0.0.1:9091`、固定 sbox-cm socket 与 static 目录；仅当 root-owned 0640 `service-api.secret` 可读时加 `--secret-file`（token 不入环境/argv）；恒传 `--probe-targets-file /etc/singbox-monitor/probe-targets.json`（文件缺失即 DARK `target_file_absent`）；不传 export/journal 参数（两功能保持 OFF） |
| `um/deploy/linux/install-monitor-service.sh` | `install`/`upgrade`/`rollback`/`status`/`uninstall`。pin 以 `sed` 读取（不 source）；摘要校验在**执行前**；随后 `--version` 身份逐字段比对（component/version/goos/arch/build_class 及 **source_commit/source_tree 对比 reviewed pin 的 PIN_COMMIT/PIN_TREE**，`--release-dir` 时并比 manifest commit/tree/toolchain）；static 清单校验；SemVer 2.0.0 版本序；**pending → previous** 两槽（binary+launcher+static+unit）；任何 staging 之后失败（文件/启动/健康）从 pending 恢复并重启旧版、不消耗 rollback 槽；promote 或 state 写入失败时回滚到旧版；`wait_healthy` 要求 unit 的 MainPID `/proc/<pid>/exe` == 已安装 Go 二进制；`--cutover-from-python` 显式接管未托管单元；从不写 auth/access、从不碰数据根/历史库；非 root 拒绝 |
| `lib/um-monitor-service-pin.sh` | 可信 pin（数据文件）：STATE/VERSION/COMMIT/TREE/BASE_URL/SHA256_AMD64/SHA256_ARM64；当前 **PIN_STATE=unpublished**（无 tag/release）→ installer fail-closed 拒绝 |
| `lib/um-monitor-service-static.sha256` | 4 个 static 文件的已审核 SHA-256，取自已提交 LF blob（`git cat-file blob`） |
| `um/deploy/lab/linux-monitor-systemd-lab.sh` + `monitor_systemd_checks.py` | 真实 systemd lab：规范路径安装、sboxweb 用户、真实 Python oracle 写 auth/access、`systemd-analyze verify`、systemctl enable/start、MainPID 必须为 sboxweb、DARK 全 HTTP/磁盘检查（含**全部 8 条 P6 路由**关闭、`probes.startup_error=target_file_absent`、0 cycles）、stop `ExecMainStatus=0` 无残留、restart 恢复、证据上传 |
| `um/deploy/lab/linux-monitor-install-lab.sh` | 真实 install/cutover/upgrade/rollback drill：从 checkout 构建 4 个 release-class 构件（rc.1/rc.2/rc.3/final 0.10.0）+ 1 个 dev-class，写含 commit/tree 的真实摘要测试 pin；覆盖见 §29.4 |
| `um/docs/um-b3-monitor-deploy-runbook.md` | DARK 默认、发布信任模型（pin 仍 unpublished）、install/upgrade/rollback 语义、Python cutover 与回转步骤、数据库回滚规则、显式 opt-in 默认切换清单（NOT RUN）、已验证/未验证与失败注入粒度边界 |
| `.github/workflows/um-g2b-service-qualification.yml` | 新增 `monitor-systemd` 与 `monitor-install-lab` 两个真实 job（push + PR；path filter 增 `monitor-v2/web/static/**`、`monitor-v2/VERSION`） |
| `um/scripts/build-release.sh` / `um/scripts/release-notes.sh` / `.github/workflows/um-monitor-service-release.yml` | B3-H 复审修复：按 component 选 version 查询（engine `version` / monitor `--version`）；notes 反引号不再过度转义；pin block 打印 COMMIT/TREE/BASE_URL |
| `tests/test-release-binding.sh` | 新增回归：native `um-config-txn` 必在 `version_executed`；渲染 notes 无 `\`` |

### 29.3 真实 systemd 单元证据（`1f8d3053`，push run `51291464103`，job `158443501008`）

- `systemd-lab-report.json`：**PASS 12/12**（exit 0）；`systemd-lab-http.json`：**41 checks / 0 failures**（原 34，新增 7 条 P6 路由 + probes token）。
- 关键断言：`systemd-analyze verify` 接受（静默 exit 0，输出为空，job 日志 PASS 行记录）；unit active；`User/Group=sboxweb`；MainPID 以 sboxweb 运行且 `/proc/<pid>/exe`=已安装 Go 二进制；匿名 session 200（authenticated:false、password_configured:true、monitor_running:true、history_enabled:true）；未认证 snapshot 401 `login required`；Python oracle 密码 login 200+`monitor_session`；认证 session 有 `csrf_token`、`version=0.10.0`；认证 snapshot 200 是 tracker 文档（非 pyval）；SSE `retry:` + `event: snapshot`；timeline `history.enabled:true`、probes DARK（`enabled:false`、`startup_error:"target_file_absent"`、0 cycles）；DARK ingest 404；**8 条 P6 路由全部关闭拒绝**（`E_P6_*` 或 `e3_unavailable`，无 200）；4 条 static 字节与发布树一致；history `<data-dir>/diagnostics/history.sqlite3`、无根目录第二库、`integrity_check=ok`、schema 5；数据根 `700 sboxweb:sboxweb`；auth/access 存在；stop1/stop2 `ExecMainStatus=0`、无残留进程、restart 恢复健康。
- 首轮暴露的**证据上传**缺陷（run `51268365412` job `158366913086`）：lab 在 sudo 下把 sboxweb 所有 0600 DB 副本放进 artifacts → upload-artifact zip `EACCES`（lab 当时已 12/12 PASS）。修复：`report()` 中 `chmod -R a+rX "$ARTIFACTS"`。

### 29.4 真实 installer / cutover / upgrade / rollback 演练证据（`1f8d3053`，push run `51291464103`，job `158443500711`）

> 注（§29.9 增补）：本节的 cutover 使用的是"模仿 Python 会话形状"的 fake unit 替身；随后 `405734f6`/`b3445619` 已把 cutover 演练改为**真实 monitor-v2 Python 运行时**（真实 Python 3.12 systemd 单元、真实共享 history），见 §29.9。其余内容不变。

- `install-lab-report.json`：**PASS 142/142**（exit 0）；四套 HTTP suite `http-cutover` / `http-install` / `http-upgrade` / `http-after-rollback` 各 **41 checks / 0 failures**。
- **安装前拒绝（全部在写入前）**：非 root（`must run as root`）；unpublished pin（`not published`）；digest 不匹配（`bytes NOT executed`）；dev-class manifest（`class is not release`）；篡改 static（`does not match the reviewed manifest`）；未安装时 upgrade（`not installed`）；`--cutover-from-python` 但无既有单元（`no existing`）；存在未托管单元而**未**给 flag（`unmanaged`；既有单元与进程原样未动，未安装任何文件）。
- **Python → Go cutover（活跃未托管单元）**：lab 建的 fake unit 在 9191 回答 `authenticated:false, monitor_running:true`（与 Python 运行时同形）。隐式 `install` 被拒且 fake MainPID 未变；`install --cutover-from-python`：旧单元被停、原 unit 保存到 `STATE_DIR/python-unit.backup`（内容含 fake 描述）、state `installed=0.10.0-rc.1` + `cutover_from:python`、**MainPID exe 证实为已安装 Go 二进制**、fake 进程消失、session 健康、HTTP suite 41/0 通过；`rollback` 被拒并提示 `manual restore`；`uninstall` 干净移除 unit/binary/state 且保留数据根与共享 history。
- **install rc.1**（release-class 构件，含 PIN_COMMIT/PIN_TREE）：state/digest；`--version` = rc.1、`build_class=release`、`source_commit/source_tree` = HEAD/tree；static 4 文件匹配审核清单；unit User=sboxweb、MainPID sboxweb 且 exe=Go 二进制；session 健康；HTTP suite 41/0；history at diagnostics、integrity ok、schema 5；auth.json/access.json SHA-256 未被改写；`status` 报 rc.1。
- **安装资产标记**：在 rc.1 安装后给**已安装的** launcher/static `style.css`/unit 追加注释 marker（仅注释、服务仍 active），使后续 rollback 能证明恢复的是**上一版本自己的文件**而非当前树同形副本。
- **upgrade rc.1 → rc.2**：state `installed=rc.2 / previous=rc.1`；新二进制 digest=pin 摘要、`--version`=rc.2；unit active、MainPID exe=Go；marker 消失（替换为 rc.2 的 launcher/static/unit）；数据根未动：auth/access 哈希不变、history **同 inode**、integrity ok、schema 5；HTTP suite 41/0；降级到 rc.1 被 `older version` 拒绝且 rc.2/服务保持。
- **失败升级 A（文件安装阶段）**：调用期间移走 launcher 源文件 → `upgrade to 0.10.0-rc.3 failed and was rolled back to 0.10.0-rc.2`；state（失败后快照）仍 `installed=rc.2 / previous=rc.1`；二进制/launcher/static/unit 恢复为 rc.2 且等于审核值；unit active、MainPID exe=Go、session 健康；history 同 inode；auth 不改；未消耗 rollback 槽。
- **失败升级 B（启动阶段）**：调用期间把 repo launcher 换为 `exit 1` 的坏脚本 → 安装坏 launcher 后 unit 无法以 Go 二进制健康运行；installer 恢复 pending（含**可用 rc.2 launcher**）并重启 → 仍报 `was rolled back`；state 仍 `rc.2 / previous rc.1`；二进制/launcher/static/unit 均为 rc.2（坏 launcher 不在）；unit active、MainPID exe=Go、session 健康；history 同 inode。
- **手动 rollback rc.2 → rc.1**：state `installed=rc.1 / previous=null`；二进制 digest=rc.1 摘要；**launcher/static/unit 均恢复为带 rc.1 marker 的上一槽文件**（哈希=rc.1 标记后哈希）；unit active、MainPID exe=Go、session 健康；HTTP suite 41/0；auth 不变；history 同 inode/integrity ok/schema 5；再次 rollback 被 `no previous release` 拒绝；同版本 upgrade 被 `already installed` 拒绝。
- **SemVer**：rc.1 → final `0.10.0` upgrade 被接受（state installed=final / previous=rc.1、二进制 final、服务 active/session 健康）；final → rc.2 upgrade 被 `older version` 拒绝且 final 仍在；rollback final → rc.1 成功且恢复带 marker 的 rc.1 launcher。
- **卸载**：`uninstall` 移除 unit/binary/launcher/static/state 并保留数据根；`uninstall --purge-state` 移除数据根与配置。
- 证据归档 `docs/um/um-127/conformance/g2b-b3-monitor/`（51 文件）：两份 report、四套 P6 HTTP JSON、systemd http JSON、全部 ok/refusal 文本、state 快照（rc1/rc2/两次失败后/rollback 后）、sha256 清单、binary identity、installed-state/journal/db-verify 等。

### 29.5 本轮发现并修复的缺陷（真实缺陷与 harness 缺陷区分）

| 提交 | 性质 | 内容 |
|---|---|---|
| `b39a5bd1` | harness/evidence | systemd lab artifacts 对 runner 上传用户不可读（DB 0600 sboxweb）→ `chmod -R a+rX` |
| `9d907f5c` | **installer 缺陷** | 候选二进制 0600 后被 `verify_identity` 执行 → Permission denied；改为摘要校验后 `chmod 0700` 再执行 |
| `9d907f5c` | lab harness | 非 root 测试从 `/home/runner` 直接跑（sboxweb 不可穿越，exit 126）→ `/tmp` 世界可读副本；cleanup 引用未定义 `UNIT_BACKUP`（`set -u`）→ 补定义 |
| `9d907f5c` | **installer 设计缺陷** | 初版每次 upgrade 开头覆盖 `.prev`：失败升级后再手动 rollback 会恢复到失败候选 → 改为 **pending → previous** 两槽（在演练首次实际运行前由设计复核发现） |
| `3c4e27df` | manifest 缺陷 | `lib/um-monitor-service-static.sha256` 初版取自 Windows CRLF 工作树 → Linux LF 文件哈希不同；改为从 `git cat-file blob` 计算 |
| `f5c17808` | 独立既有测试夹具 | `tests/test_quality_persistent.py` 过期叶子夹具依赖 `openssl x509 -req -days 0`，新 Windows runner 拒绝非正 days → 支持 `-not_before/-not_after` 时用显式过去日期，旧版回退；产品代码未动。`quality-receiver` 的 `contracts (windows-2022)` 转绿（run `51283190138` job `158415622183` success；ubuntu `158415622165` success） |
| `1f8d3053` | **installer 缺陷（B3-H MAJOR）** | `sort -V` 非 SemVer：`0.10.0-rc.2` 被排在 `0.10.0` 之上 → rc→final 被拒、final→rc 被接受。加入 SemVer 2.0.0 比较器并演练 rc→final/final→rc/rollback |
| `1f8d3053` | **release 脚本缺陷（B3-H MAJOR）** | `run_version_query` 恒用 `--version`；engine 只有 `version` 子命令 → native engine 目标被记为 embedding-only（发布 notes 称 executed:none）但 workflow 仍通过。按 component 选择查询；`test-release-binding.sh` 断言 native engine 在 `version_executed` |
| `1f8d3053` | **installer 缺陷（B3-H MAJOR）** | upgrade 先换 launcher 但不暂存/恢复 launcher → rollback 后旧二进制配新 launcher。launcher 纳入 pending/previous 槽并演练 marker 恢复 |
| `1f8d3053` | **installer 缺陷（B3-H MAJOR）** | Python→Go cutover 未实现：既有活跃 Python 单元在同一路径时 `systemctl start` 无操作且 session 探测会误判成功。未托管单元默认拒绝；`--cutover-from-python` 显式停旧单元/保存 unit/要求 MainPID exe=已安装 Go 二进制；rollback 提示手动恢复；runbook 写明回转步骤 |
| `1f8d3053` | **installer 缺陷（B3-H MINOR/稳定性）** | restore_pending 在 rc!=0 时仍删 pending、调用方忽略 rc、promote/state_write 失败只警告 → pending 只在完全恢复后删除；检查 rc；promote/state 失败回滚旧版；`start_unit` `reset-failed`（避免崩溃候选触发 start-limit 阻断恢复） |
| `1f8d3053` | release notes 缺陷（B3-H MINOR） | 反引号被三重转义，输出字面 `\`` → 规范化；渲染 notes 本地验证并由 test-release-binding 断言 |
| `1f8d3053` | 触发面（B3-H MINOR） | workflow path filter 未含 `monitor-v2/web/static/**`、`monitor-v2/VERSION` → 补齐 |
| `1f8d3053` | 证据/覆盖（B3-H MINOR） | 单元 lab 只测 1 条 P6 路由、未断言 `startup_error` → 8 条全测 + token 断言；drill 只注入首步失败 → 新增启动阶段失败注入、跨版本差异资产 marker、cutover 与 SemVer 场景、失败后 state 快照 |
| `1f8d3053` | 文档/信任（B3-H MINOR/NOTE） | runbook pin 读取命令改为 `grep`（pin 是数据）；ADR 日期改 2026-12-18；pin 增 PIN_COMMIT/PIN_TREE 并由 installer 校验，release workflow 打印；runbook 写明默认 URL 路径只比 pin、manifest 仅 `--release-dir` 交叉核对及失败注入粒度边界 |

### 29.6 独立复审（B3-H）

- 第一次 B3-H 复审（对象 `b77a6cda..3c4e27df`，评审者 `b3-review`）：**B3-H REVIEW FAIL** —— 5 MAJOR（SemVer 排序、build-release engine 版本查询回归、launcher 未回滚、Python cutover 未实现、§29/证据未提交）、6 MINOR（失败路径记账、release-notes 过度转义、workflow path filter、drill 失败注入与差异资产、P6 仅测一条、runbook pin 命令/ADR 日期）、1 NOTE（默认 URL 路径 manifest 来源绑定）。**无 BLOCKER**。发现全部在 `1f8d3053` 修复。
- 单次 B3-H 复审（对象 `3c4e27df..1f8d3053`，评审者 `b3-rereview`）：**B3-H RE-REVIEW PASS WITH CAVEATS（无新增 BLOCKER/MAJOR）** —— 独立复审判定 13 项发现全部已修复/已闭环（M5a/M5b 为 docs+证据提交前状态，本提交即完成）；评审者另行执行 bash -n（installer/launcher/labs/build-release/release-notes/release-binding/pin）、py_compile、两 workflow YAML 解析、semver_compare 15/15 边界用例（含 rc.2<rc.10、rc.1<rc.1.1、alpha<beta）、tests/test-release-binding.sh PASS=41 FAIL=0 SKIP=0，并核对 CI 日志 install 142/0、systemd 12/0、HTTP 41/0。

- 复审新增 3 项 MINOR（无新增 BLOCKER/MAJOR），处置如下：
  - **N1（错误路径状态/槽一致性，MINOR）**：升级已成功启动新版本后若 promote 槽轮换或 state 写入失败，installer 会恢复运行中的旧版，但 `state.previous` 可能仍指向其备份已被轮换的旧版本；之后 rollback 可能拒绝或重装同版本。仅在升级本身已失败时出现、无数据丢失、正常路径与注入演练不受影响。**本轮不改代码**，作为已知残留边界记入 runbook 末尾与本节；后续把旧 `.prev` 暂存到 state 写入提交后再交换。
  - **N2（操作文档，MINOR）**：失败的 `--cutover-from-python` 不会自动恢复（旧 Python 已停）；`uninstall` 会删除含 `python-unit.backup` 的 STATE_DIR，而 runbook 原先说“任一步失败就 uninstall”。**已在 runbook §3 加例外警告**：失败 cutover 后先保存/恢复 backup 再 uninstall。
  - **N3（文档，MINOR）**：发布步骤字段清单未含新必填 `PIN_COMMIT`/`PIN_TREE`；`all four values` 表述过时；lab 日志文案仍写 “34 checks”（实际 41，报告 JSON 为准）；§5 同 inode 表述未区分 cutover 阶段。**均已在 runbook 修正/注明**。

### 29.7 仍未闭合 / NOT RUN

1. **`quality-receiver` 的 `windows-exe` job 仍红**（与本分支改动无关的既有冻结 EXE UI lab）：run `51283190138` attempt 1 `quality_windows_lab.ProcessEnumerationError: cannot read process … identity: winerror=5`；attempt 2（重跑）`process tree exceeds the 64-process acceptance bound`（`tests/quality-windows-exe-lab.py` → `tests/quality_windows_lab.py` 的 `descendants()`/`_verified_table`）。`tests/quality_windows_lab.py`、`tests/quality-windows-exe-lab.py`、`tools/build-quality-windows.py` 均不在 `origin/main..HEAD` diff 中；新 Windows runner 镜像（20261213.394.1）下该 UI lab 自 12-13 起不稳定。**不把它计作 Monitor 门禁，也不当作绿**；需单独审计该 UI lab 的进程枚举/PID 复用与树上限假设。
2. **`um-monitor-service-release.yml` 未运行**：无 tag、无 release、无发布构件；`lib/um-monitor-service-pin.sh` 保持 `unpublished`；默认下载路径端到端未运行（drill 用 `--release-dir` + 相同摘要/身份/pin 校验）。
3. **默认切换 NOT RUN**：无真实主机 DARK→active；无 P6/quality 经单元的真实发布；无 traffic-export/journal opt-in（launcher 未提供参数，需另行评审的变更）。
4. **真实主机 cutover** 未接触；CI 中已用**真实 monitor-v2 Python 运行时**做 cutover 演练（§29.9：Python 写共享 history → Go 接管同 inode/schema 5/样本保留/凭据字节一致），但真实/生产主机的一次性切换与回转仍是 NOT RUN。PR #146 仍 Draft；全部既有 HOLD 不变。

### 29.8 本轮结束时状态

`UM-G2-B B3 IN PROGRESS`：代码 HEAD `1f8d3053`（tree `0b82d4d9…`）上 Service Qualification push run `51291464103` **4/4 job success**：install lab 142/142 + 四套 41/0；systemd lab 12/12 + 41/0；business-e2e 22/22；service pass。B3-H 首审 FAIL 的 5 MAJOR/6 MINOR 全部修复并有回归演练；复审结论见 §29.6。仍缺：tag release、真实主机与默认切换（NOT RUN）、质量接收 Windows 冻结 EXE UI lab 的既有不稳定性（与 Monitor 无关、未当作绿）。


### 29.9 2026-12-25 增补：真实 monitor-v2 Python → Go cutover 与 N1 回滚槽保护（HEAD `b3445619`）

代码 HEAD 推进到 **`b3445619`**（`1f8d3053` → `c30d3db9` docs-only → `405734f6` lab → `48aa0c3c` installer N1 修复 + lab → `b3445619` lab 断言修正）。产品二进制未变；本轮改动为 **installer 错误路径保护（N1）** 与 **真实 Python 运行时 cutover 演练**。

#### 29.9.1 真实 monitor-v2 Python → Go cutover（`405734f6`）

`linux-monitor-install-lab.sh` 的原 cutover 演练用一个小 fake HTTP server 只回答 `/api/v1/session`（形状相同）；它证明了 installer 的 MainPID 守卫，但没有涉及真实 Python monitor 的文件、共享 history 与 schema。现在改为**真实 monitor-v2 Python 运行时**：

- 从 checkout 复制 `monitor-v2` 到 `/tmp/um-monitor-py-runtime`（`0755`，`chmod -R a+rX`；单元以 `sboxweb` 运行，不能穿越 `/home/runner`），配 lab secret 与真实 Python-oracle 写出的 `auth.json`/`access.json`；清理函数删除 `/tmp` 运行时。
- 既有未托管单元为真实 systemd 单元：`User=sboxweb`、`ExecStart=/usr/bin/python3 …/webapp.py serve --listen 127.0.0.1 --port 9191 … --data-dir /var/lib/singbox-monitor`；lab 等到其 `/api/v1/session` 200 且写出 `<data-dir>/diagnostics/history.sqlite3`（**schema 5**）并含真实 timeline 样本（本次 1 条），记录该文件 inode 与样本数；确认其 MainPID exe 为 `/usr/bin/python3.12`，不是 Go 二进制。
- 普通 `install` 被拒（`unmanaged`）且 Python 单元/PID 未被动过、未安装任何文件。
- `install --cutover-from-python` 后新增断言（job log 逐条 PASS）：旧 Python 单元的 unit 已保存且含 `monitor-v2 Python monitor`；MainPID exe = `/usr/local/libexec/um-monitor-service`；Python 进程已消失；**同一 history 文件 inode 保持**（`inode 1601146`）；`schema 5`、`PRAGMA integrity_check=ok`；Python 的 timeline 样本保留且增长（`1 → 2`）；`auth.json`/`access.json` 字节不变；41-check DARK HTTP 套件 41/0；rollback 拒绝并提示 `manual restore`；uninstall 保留数据根与共享 history。
- 首轮在 `405734f6` 上成功：run `51776865546` 4/4 jobs；install lab 148/0（含真实 Python cutover 断言）。

#### 29.9.2 N1 回滚槽保护（`48aa0c3c` + `b3445619`）

B3-H 复审残留 N1（MINOR）：升级已启动新版本后才在 promote/state 写入阶段失败时，installer 会恢复运行中的旧版，但 `state.previous` 可能指向其备份已被轮换的版本。修复：

- `cmd_rollback` 在停止任何东西之前校验 `sha256(BIN_BACKUP) == state.previous.sha256`；不一致即拒绝：`"the rollback slot is inconsistent ... refusing to install the wrong version; data and running service are untouched"`（不再在旧名称下装错版本）。
- 升级启动成功但 `state_write` 失败：恢复运行中的旧版后，尝试把 state 调和为 `{installed: 运行中的旧版, previous: null}`（槽现在就是它自己的副本）；若该写入也失败，回退校验会拒绝失配槽。
- 演练：rc.2 安装后故意用 rc.2 二进制覆盖 rc.1 的 `BIN_BACKUP`（模拟"已失败的后启动阶段轮换"），`rollback` 必须以 `inconsistent` 拒绝、rc.2 仍在运行、state 仍 `rc.2/previous rc.1` 未变、被拒的 rollback 未改动被破坏的槽；再放回真正的 rc.1 槽继续演练（`the genuine rc.1 previous slot was restored`）。
- 首次 CI（`48aa0c3c`，run `51777855200`）唯一失败是 lab 断言写错（拿被故意破坏的槽去比"好槽"）；`b3445619` 改为与被破坏后的基线摘要比较。该失败与修复保留记录，不删。

#### 29.9.3 证据（HEAD `b3445619`，push run `51778500192`，UM-G2-B Service Qualification 4/4 jobs success）

| job | 结果 |
|---|---|
| monitor-install-lab `160072165355` | **PASS=152 / FAIL=0**；四套 HTTP 套件（cutover/install/upgrade/after-rollback）各 41/0；含真实 Python cutover 与 N1 槽保护断言 |
| monitor-systemd-lab `160072165681` | PASS=12/0；HTTP 41/0 |
| service `160072165739` | success |
| P6 business-e2e `160072165778` | success（22/22） |

- `docs/um/um-127/conformance/g2b-b3-monitor/` 已刷新为 `b3445619` run 的证据（54 文件：两份 report、四套 install HTTP JSON、systemd HTTP JSON、全部 ok/refusal 文本、state 快照、sha256 清单、installed-state/journal/db-verify、空 systemd-analyze 输出），新增：
  - `install-lab-job-log-cutover-n1.txt` —— job `160072165355` 日志中真实 Python cutover / N1 / 结果关键 PASS 行（16 行）；
  - `install-lab-run-metadata.json` —— 本次 run/job id、dashboard 数字、上一代码 HEAD、未运行项。
- 此前 `1f8d3053` run `51291464103` 的 51 文件已被同名新证据替换（相同产品代码 + 新 lab/installer N1 修复；如需旧 run 原始数据见 GitHub Actions artifact `g2b-monitor-install-evidence` of run `51291464103`）。

#### 29.9.4 状态口径（截至 `b3445619`）

- `UM-G2-B B3 READY FOR OWNER`：Monitor 组件实现门禁（systemd 单元 + 真实 systemd lab、installer、真实 Python→Go cutover 演练、upgrade/rollback/两阶段失败自动恢复、SemVer、N1 回滚槽保护）在 exact code HEAD `b3445619` 的 Service Qualification 全绿。
- **仍 NOT RUN（Owner 决策/真实环境）**：`um-monitor-service-v*` tag → `um-monitor-service-release.yml` 发布；真实/生产主机的一次性 cutover 与回转；DARK→active 默认切换；traffic-export/journal opt-in（需另行评审 launcher/unit）。全部既有 HOLD 不变。


### 29.10 2026-12-26 增补：发布流水线 dry-run（`workflow_call`，不发布任何东西）—— `ea92e106` / `e7967daf`

#### 问题

`um-monitor-service-release.yml` 只在 `um-monitor-service-v*` tag push 时运行；按 HOLD 不能打 tag / 发布，所以它的 preflight、双架构构建（amd64 本机执行 + arm64 经 qemu 执行）、`artifact.json`/`SHA256SUMS` 一致性校验、对**上传字节**的外部身份复证、release notes 生成和 pin block 打印，从落地起只经历过代码评审，**从未实际运行**。这是 B3 在 Owner 批准 tag 之前最后一个可以在 CI 中真实验证的未运行路径。

#### 实现（`51792592` → `c6d4ea6c` → `ea92e106` → `e7967daf`）

- `um-monitor-service-release.yml` 增加 `workflow_call` 触发器（`version`、`dry_run` 两个输入）；**不添加** `workflow_dispatch`，dry-run 的唯一入口是 UM-G2-B Service Qualification 的 `monitor-release-dryrun` job（手动即 dispatch Service Qualification）。`on:` 现为 `push.tags` + `workflow_call`。
- preflight：当 `DRY_RUN == true` 时——校验 `version` 形如 `x.y.z[-pre]`、构造候选 tag `um-monitor-service-v<version>`、本地/远端已存在该 tag 则拒绝（版本不可变，dry-run 不复用已有版本）、`COMMIT = HEAD`、输出 `dry_run=true`；`DRY_RUN` 非 true 时必须 `github.ref_type == 'tag'` 并按原 tag 路径检查（tag→commit、拒绝已存在 release）、输出 `dry_run=false`。任何非 tag 路径且未声明 `dry_run=true` 都 fail-closed。
- build job（仅 `dry_run == true` 时多一步）：在 ephemeral runner 内 `git tag "$TAG" "$COMMIT"` 创建**仅本地**候选 tag（从不 push），随后 `build-release.sh` 走与真实发布完全相同的 tag/commit 绑定、双架构构建、qemu 执行身份校验、manifest 与 `SHA256SUMS` 生成。
- publish job：`if: github.ref_type == 'tag' && needs.preflight.outputs.dry_run != 'true'` —— dry-run 时必须为 **skipped**（双重门：非 tag ref 永不运行；dry_run=true 永不运行）。
- 新增 `dryrun-report` job（仅 dry-run）：下载构建 artifact，输出候选表 + pin block，并明确写着 "DRY RUN — NOTHING PUBLISHED"；不做任何写 API 调用。
- `release-result` aggregator：dry-run 分支只有在 `preflight=success build=success dryrun-report=success` 且 `publish == skipped` 时才通过，输出 `DRY RUN PASSED — nothing was published (publish skipped as required)`；tag 路径仍要求 preflight/build/publish 全 success，skipped publish 仍不能读成绿。
- Service Qualification 末尾新增 `monitor-release-dryrun`：`uses: ./.github/workflows/um-monitor-service-release.yml`、`with: version: 0.0.0-dryrun, dry_run: true`、`if: github.ref_type == 'branch'`（`push.paths` 对 tag push 不生效，tag push 时该 caller 必须让位给真正的 release workflow）；路径过滤器新增 `.github/workflows/um-monitor-service-release.yml`。
- 因 GitHub 要求 callee 请求权限不得超过 caller 授权：caller job 授予 `contents: write` + `actions: read`（release workflow 顶层声明）。该 token 只有 publish job 运行才可能写入，而它被 `dry_run=true` 与 `github.ref_type == 'tag'` 双重门挡住，aggregator 再强制 `publish == skipped`；caller 永远传 `dry_run: true`。
- 接线失败记录（保留）：`c6d4ea6c` 首次 push run `51802760251` 为 **startup_failure**（无 job）：GitHub 报 `The workflow is requesting 'contents: write', but is only allowed 'contents: read'`。`ea92e106` 给 caller job 授予相同权限后 run `51803124069` **success**（dry-run 首次真实执行：preflight/build/dryrun-report/release-result success，publish skipped）。

#### 证据（`e7967daf`，push run `51879696322`，UM-G2-B Service Qualification success）

| 步骤 / job | 结果 |
|---|---|
| `preflight` `160395928941` | `DRY RUN (nothing is pushed or published): candidate tag um-monitor-service-v0.0.0-dryrun -> version 0.0.0-dryrun at e7967daf…` |
| `build` `160395998511`（85 s） | `[release] source-bound: commit=e7967daf… tree=1447726e… tag=um-monitor-service-v0.0.0-dryrun worktree=clean`；`linux/amd64 build identity verified by executing it` 与 `linux/arm64 build identity verified by executing it`（qemu）；`manifest matches the bytes for um-monitor-service-0.0.0-dryrun-linux-amd64 …-arm64`；**外部复证** `amd64 identity re-proven` / `arm64 identity re-proven` JSON（version 0.0.0-dryrun、source_commit e7967daf…、source_tree 1447726e…、go_toolchain go1.27.5、build_class release）；release notes 生成（`sha256:5c9ef8ff…` amd64、`sha256:ef9b1f12…` arm64） |
| `dryrun-report` `160396701609` | artifact `um-monitor-service-dist` 下载（11,034,894 bytes）；`DRY RUN ONLY: no tag pushed, no release created, pin unchanged` |
| `publish` `160396703756` | **skipped** |
| `release-result` `160396749490` | `preflight=success build=success publish=skipped dryrun_report=success dry_run=true` → `um-monitor-service-release: DRY RUN PASSED — nothing was published (publish skipped as required)` |
| 同 run 其它 job | service `160395929028`、monitor systemd `160395929035`、monitor install `160395933190`（152/0）、P6 business `160395928683` 均 success |

事后核验（2026-12-26）：远端 tags 仍只有 `ha-ui-v0.1.0`、`ha-ui-v0.2.0`、`um-config-txn-v1.0.0-rc.3`（**无 monitor tag**）；`gh release list` 无 monitor release（只有既有 3 个）；`lib/um-monitor-service-pin.sh` 仍 `PIN_STATE="unpublished"`、VERSION/COMMIT/TREE/SHA 全空；工作树 clean。证据新增 `docs/um/um-127/conformance/g2b-b3-monitor/release-dryrun-e7967daf/`（`preflight-excerpt.txt`、`build-excerpt.txt`、`report-excerpt.txt`、`result-excerpt.txt`、`metadata.json`）。

#### 仍然 NOT RUN（未做 PASS 声明）

- **真正的 tag push 发布**：`gh release create` 上传、已存在 release 的不可变拒绝、被 tag push 自动触发的 preflight/tag 路径本身；`dry_run=false` 的拒绝分支也没有在 CI 中实际触发（代码路径 fail-closed，仅代码评审 + 本地 YAML/bash 语法检查）。
- 真实/生产主机 cutover 与回转；DARK→active 默认切换；traffic-export/journal opt-in。
- 结果口径不变：**B3 READY FOR OWNER**（发布、真实主机切换、默认切换仍待 Owner 批准/执行）。


### 29.11 2026-12-26 增补（二）：opt-in 切换机制在已安装 unit 上的演练（lab-only）—— HEAD `d2aabb9e`

#### 问题

runbook §6 的 default-switch 清单此前只有文档；已安装 unit 只验证过 DARK 状态（无 secret、无 probe 文档、`target_file_absent`、0 cycles）。"显式 opt-in 切换"的两个文件开关（`service-api.secret`、`probe-targets.json`）的**机制**从未在真实 unit 上执行过。

#### 实现（`d2aabb9e`，lab-only；产品/launcher/unit/installer 未改）

`linux-monitor-systemd-lab.sh` 在 DARK 套件与 stop/restart 检查之后新增 **switch rehearsal**（仅在一次性 CI runner 上；不接触任何真实主机，不是 Owner 批准的默认切换）；并新增只读辅助脚本 `um/deploy/lab/monitor_switch_checks.py`（登录 + 认证 snapshot / timeline probes 的 JSON 视图，不打印密钥）。

- **S1 collector secret opt-in**（root:sboxweb 0640 `/etc/singbox-monitor/service-api.secret`）：放文件 → systemctl restart 后：launcher 让 MainPID argv 带上 `--secret-file /etc/singbox-monitor/service-api.secret`（仅文件路径）；**token 值从不出现在 argv 或进程 environment**；`BOX_API_SECRET` 仍不在 environment；unit 仍 active；认证 snapshot 仍 200 且 `web_status ∈ {HEALTHY, STALE}` —— **实测该时刻 snapshot 为 `api_status:"CONNECTED", stale:false, web_status:"HEALTHY", batch_count:0`**（broker 初始快照，早于第一次 collector poll）；S1 的这条断言只证 snapshot 仍 200 且 `web_status` 属闭集，**不是连接成功证明**（见下方操作注意点）；删文件 → restart → argv 不再含 `--secret-file`（回到 DARK）。10 条断言 PASS。
- **S2 probe-plane opt-in**（root:sboxweb 0640 `/etc/singbox-monitor/probe-targets.json` = 已审核的生产文档 `{"v":1,"source":"production"}`）：restart 后 timeline 报 `probes.enabled=true`、`running=true`、`target_source="production"`、`startup_error=""`、`cycles_completed=1`（由历史库接受）、`cycles_rejected=0`、`runtime_failures=0`、`cadence_seconds=60`（armed 条件包含 enabled/running/target_source/startup_error/cadence_seconds/cycles_completed；`cycles_rejected`、`runtime_failures` 另断言）；**再次 restart 仍保持 armed**（`enabled=true, running=true, startup_error=""`、cycles≥1 再现）；删文件 → restart → DARK：`enabled=false`、`running=false`、`target_source="dark"`、`startup_error="target_file_absent"`、`cycles_completed=0`。**S2 共 9 条断言 PASS**。两次 restart 各跑 1 个 cycle（共 2 个 cycle；`d2aabb9e` 演练时实测首批在 unit 启动后约 0.07–0.08s 就触发——见下方缺陷记录；本修复 commit 之后本次演练重新验证首批约 5s 后触发；生产端点集合的低频请求）；未断言各公开 probe slot 的成功状态（CI 出网可能波动），只断言 cycle 完成并被历史库接受。**S1 10 条 + S2 9 条 + 收尾 stop/残留进程 2 条 = 21 条新断言**。
- 演练末尾 `systemctl stop` 仍 `ExecMainStatus=0`、无残留进程（2 条断言）；`switch-journal.txt` 记录全程 journal。

#### 证据（HEAD `d2aabb9e`，push run `51906387306`，Service Qualification 9 jobs = 8 success + `publish` skipped as required）

- systemd lab job `160481327016`：report **PASS=33 / FAIL=0**（12 原断言 + 21 新 switch 断言）；DARK HTTP 套件仍 **41/0**；通过日志逐条 PASS。
- 新证据（`docs/um/um-127/conformance/g2b-b3-monitor/`，现 62 文件）：`systemd-lab-switch-secret-cmdline.txt`（含 `--secret-file …` 的完整 argv，无 token 值）、`systemd-lab-switch-secret-cmdline-after-removal.txt`（无 `--secret-file`）、`systemd-lab-switch-secret-snapshot.json`、`systemd-lab-switch-probes-armed.json`、`systemd-lab-switch-probes-armed-after-restart.json`、`systemd-lab-switch-probes-dark-after-removal.json`、`systemd-lab-switch-journal.txt`、`systemd-lab-switch-metadata.json`；`systemd-lab-report.json` 更新为 33/0。
- 同 run 其它 job：install lab `160481327413` success（152/0 不变）、service `160481327451`、P6 business `160481327469`、release dry-run preflight/build/dryrun-report/release-result success、publish skipped。

#### 演练中得到的一个操作注意点（已写入 runbook §6）

S1 中 secret 已配置、但本 lab 无 service.api 可达时，**重启后第一次 snapshot 会报 `api_status:"CONNECTED", stale:false, web_status:"HEALTHY"` 且 `batch_count:0`**（broker 初次发布的初始状态，早于第一次 collector poll）。因此 runbook 的验收条件里 `batch_count > 0`（及新鲜的 `last_success_at`）是必需的——**不能只看 `api_status`**。本 lab 没有把该瞬间当成连接成功；S1 只断言 200 + 闭集 `web_status`。

> 复审措辞订正（`b3-rereview` DELTA PASS WITH CAVEATS，无 blocker）：初版 §29.11 的 “无 service.api 可达时为 stale” 与 lab pass 行 “(stale, not fatal)” 不精确（实测初始 snapshot 如上，为 `CONNECTED/stale:false/batch_count:0`）；S2 断言数应为 9（加收尾 2 条共 21 新断言），且 “只跑 1 个 cycle” 应为“两次 restart 各 1 个 cycle（共 2 个）”；`running/startup_error/cadence_seconds` 原先只在归档 JSON 中出现，现已并入 armed/persist 条件；job 计数是 8 success + 1 skipped。以上均在本增补 commit 中订正，产品/launcher/unit/installer/CI 触发面未变。

> **probe 启动延迟缺陷（复审发现；latent scheduler bug 在 `origin/main`，由本 PR 分支的 `monitorservice` 接线暴露；本 PR 已修）**：`um/internal/monitorcore/probe/scheduler.go:81` 先设默认 `delay: StartupDelaySeconds`（5.0），随后 `if opts.StartupDelay >= 0 { scheduler.delay = opts.StartupDelay }`（:93-94）；`um/internal/monitorservice/service.go:342-346` 的 `probe.NewScheduler(probe.SchedulerOptions{TargetFile, Store, Clock})` 未传 `StartupDelay`，零值 0 覆盖默认 → 启用目标文档后首批 probe cycle 几乎立即触发。归属：`49298c26a`（scheduler 默认/覆盖）在 `origin/main`（latent，main 上没有非测试调用者）；接线 `5d6c5e1b` **只在本 PR 分支**（`origin/main` = `e1648f25` 不含 `um/internal/monitorservice`），不是 B3 的改动但随本 PR 交付，所以在本 PR 修复，而不是只记录。**修复**：`monitorservice.Start` 显式传 `StartupDelay: probe.StartupDelaySeconds`（并在 `SchedulerOptions.StartupDelay` 注释写明“任意非负值（含省略字段的零值）都覆盖默认；0 仅供测试直接驱动 loop”）；`probe`/`monitorservice` 包 Go 测试本地通过（`go test ./internal/monitorcore/probe ./internal/monitorservice`；Windows 上需真实 `python3` 可执行文件供 oracle 测试），`go build ./...` 通过。**实测对比**：修复前 `d2aabb9e` 演练里 `last_cycle_epoch=1798264909.1906183` 对 journal `Started` 06:01:49.113（≈0.08s），restart 后 `…909.8284032` 对 06:01:49.759（≈0.07s）；修复后本 HEAD（`c0138f75`）的演练重新运行：第一批 accepted cycle `last_cycle_epoch=1798267833.6868594` 对 `Started 06:50:28.539652` → **+5.147s**；restart 后 accepted cycle `…7839.6150506` 对 `Started 06:50:34.485695` → **+5.129s**（≈5s，修复前为 ≈0.08s/≈0.07s；见刷新后的 `systemd-lab-switch-armed*.json` 与 `switch-journal.txt`）。不影响演练结论（lab 以轮询等待 cycle，不依赖延迟）。

#### 仍未运行（NOT RUN；不做 PASS 声明）

- 真实/生产主机的默认切换（owner 批准窗口；含真实 sing-box service.api 连接后 `batch_count>0`、sbox-cm 管理面、P6 authority、60 分钟 soak bar）；S1 未证明 `CONNECTED` 的真实采集（本 lab 无 service.api）。
- management 平面 / P6 authority 发布 / traffic-export / journal 的 opt-in（本演练未涉及）。
- 真正的 tag push 发布；真实主机 Python→Go cutover。
- 结论口径不变：**B3 READY FOR OWNER**。
