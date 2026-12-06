# UM-G2-B — B2 Checkpoint：安全、数据库与运行时集成（进行中）

- 阶段：**UM-G2-B M2 = B2（安全、数据库、实际运行时集成验收）**
- Issue：**#127（OPEN）**
- PR：**#146（Draft）**
- 状态口径：`B2 IN PROGRESS / GO SERVICE SERVES AUTH + READ FAMILIES / MANAGEMENT-P6-INGEST NOT MOUNTED / DRAFT PR`
- 本文件只记录**实际发生过的事**。未执行的测量写 `NOT RUN`。

---

## 1. 基线

| 项 | 值 |
|---|---|
| 分支 | `codex/um-g2b-monitor-service` |
| 上游 main | `e1648f25859d41fd0f4643bf3bbf98e102507684`（#145 合并提交） |
| 本 checkpoint HEAD | `ff781a85`（管理面读/写/导出切片；提交见下） |
| 工作树 | `sinbox-g2b` |
| 提交身份 | `yikkrrtykj <152189277+yikkrrtykj@users.noreply.github.com>` |

### 1.1 本阶段提交

| 提交 | 内容 |
|---|---|
| `707b767d` | read family 挂载到已启动 runtime；session probe 修复；白名单单一读取者 |
| `a37eb731` | `monitorauth`（scrypt / auth.json / 会话 / step-up / 限速）；access.json 真实 schema 与可变白名单；cookie 与拒绝词汇对齐 |
| `3f136a97` | 真实监听器；auth 家族 8 条路由；静态 shell；真实 socket 验收 |
| `8f1eda0a` | CI 依赖 allow-list 纳入 `x/crypto/{scrypt,pbkdf2}` |
| `3f131ee2` | sbox-cm AF_UNIX RPC 客户端、TTL/单飞/熔断 broker、management 读投影 |
| `c09d0c62` | client.add/delete 与 management activate/deactivate |
| `3ff9090d` | gofmt 尾行修复（CI 实测） |
| `ff781a85` | client.export 以真实附件返回；pipeline 支持 raw 响应 |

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

G2-A 的 history / host evidence / probe 存储继续由既有测试覆盖；本阶段**未**执行隔离环境 8 步接管实验，未运行真实业务数据生成与 Python 回滚读取。**NOT RUN**。

`journal_mode=DELETE` / `synchronous=FULL` 未改动。

---

## 7. 明确 NOT RUN / NOT MOUNTED

| 项 | 状态 |
|---|---|
| management RPC / `um-config-txn` privileged worker | **读取与 add/delete/activate/deactivate/export 已挂载**（§9）；P6 与 remote ingest 仍未挂载 |
| P6 / quality / Windows bundle / artifact download | **NOT MOUNTED**（503） |
| `POST /api/v1/remote-probes/ingest` 机器认证 | **NOT MOUNTED**（503） |
| `/api/v1/stream`（SSE） | **NOT MOUNTED**（503）；前端实时视图不可用 |
| `/api/v1/diagnostics/timeline` 投影 | **已挂载**（§10） |
| incident 读族错误文本对齐 | **NOT DONE**（§2.1） |
| SQLite 隔离接管 8 步 | **PASS**（§12，真实 Python v5 业务数据 → Go 读写 → Python 回读） |
| CPython 3.12/3.14 地址判定差分 | **NOT RUN**（本机仅 3.13.15） |
| ≥60 分钟持续运行与性能 | **NOT RUN** |
| 真实浏览器验收 | **NOT RUN**（仅有 curl/真实 socket 测试） |
| 真实协议 Reality/Hysteria2 → 正式服务 | **NOT RUN** |
| Systemd / installer / 默认切换 / 升级回滚 | **NOT RUN**（B3） |
| 组件发布 | **NOT RUN**（B3） |
| 优雅关停（Linux SIGTERM） | **NOT RUN**（Windows 强制终止） |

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
