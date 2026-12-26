# UM-G2-B — B1 Checkpoint：完整 Go Monitor 服务及 API

- 阶段：**UM-G2-B M1 = B1（完整 Go 服务及 API）**
- Issue：**#127（OPEN）**
- 上游：**UM-G2-A COMPLETE / GO MONITOR CORE VERIFIED / PYTHON PARITY VERIFIED**
- 状态口径：`B1 CHECKPOINT / GO MONITOR SERVICE RUNTIME COMPLETE / HTTP SURFACE NOT MOUNTED / DARK-BY-DEFAULT / DRAFT PR`

本文件只记录**实际发生过的事**。未执行的测量写 `NOT RUN`，未覆盖的边界写 `NOT VERIFIED`。

---

## 1. 基线

| 项 | 值 |
|---|---|
| `main` | `4a84b797cfe869877fad02ad69d5ef608e37844c` |
| 分支 | `codex/um-g2b-monitor-service` |
| 工作树 | `sinbox-g2b`（独立 worktree，`.git` 为指针文件） |
| 提交数 | 9（Ahead 9 / Behind 0），截至 `8e139a38` |
| 变更规模 | 25 个文件，+9,094 / −17 |
| 其中实现 | 4,522 行 |
| 其中测试 | 4,572 行（10 个 `_test.go`） |
| 提交身份 | `yikkrrtykj <152189277+yikkrrtykj@users.noreply.github.com>` |

### 1.1 提交清单

| 提交 | 内容 | 规模 |
|---|---|---|
| `6bbe6218` | `Broker.Start` 幂等化、`Stop` 终止化 | 2 文件 / +131 / −2 |
| `b3cdbbae` | Go history store 持久化 publish 快照 | 4 文件 / +947 |
| `11a5d41b` | 实现 `probe.Store`，使 probe 周期可落盘 | 4 文件 / +732 |
| `b648ed06` | 按发布节奏排空 journal exchange | 4 文件 / +133 / −1 |
| `5d6c5e1b` | Go Monitor 服务运行时与可执行入口 | 7 文件 / +1,448 |
| `02aaa808` | journal / probe 健康平面解耦 | 4 文件 / +376 / −17 |
| `9a303be8` | 持久化 incident 窗口、运行时闸门与 markers | 5 文件 / +2,608 |
| `eaaeb312` | 有界 incident 扫描周期 | 6 文件 / +2,381 / −23 |
| `8e139a38` | 将 incident scanner 接入进程编排 | 2 文件 / +370 / −6 |

---

## 2. 已实现 / 已验证 / 尚未验证

三类必须分开看，否则"运行时跑起来了"会被误读为"服务已可交付"。

### 2.1 已实现且已验证（有通过的测试与真实注入）

| 项 | 证据 |
|---|---|
| `Broker.Start` 幂等、`Stop` 终止 | 注入 2 项，见 §4.1 |
| publish 快照落盘（samples / devices / probe rows） | `history` 包测试全绿 |
| `probe.Store` 实现，probe 周期持久化 | `probe` 包测试全绿 |
| journal exchange 按节奏排空 | `publish_test.go` 覆盖 absent-root / 未激活两路 |
| 9 步启动编排 / 逆序关停 / 失败回滚 | `monitorservice` 22 测试 |
| 远端启动闸门（TLS / whitelist / password / recovery 一次报全） | `TestRemoteGateReportsEveryProblemAtOnce` |
| 本地 access store 兼容既有 `access.json` | `TestAccessStoreReadsExistingDeploymentFiles` |
| incident 窗口 / 运行时闸门 / markers 持久化 | `history` incident_write 测试 |
| incident scanner 完整状态机 | `incidentruntime` 26 测试 + 22 项注入 |
| scanner 进程编排接线 + reader 心跳投影 | 5 测试 + 3 项接线注入 |

### 2.2 已实现但**未验证**

| 项 | 状态 | 原因 |
|---|---|---|
| HTTP 路由矩阵 | **NOT MOUNTED** | `um-monitor-service` 明确不绑端口；见 §3 |
| auth / web 安全 11 项负控 | **NOT RUN** | 依赖 HTTP 层 |
| 管理面 privileged worker 路径 | **NOT RUN** | 依赖 HTTP 层 + `um-config-txn-v1.0.0-rc.3` |
| remote probe / P6 / quality | **NOT RUN** | 依赖 HTTP 层 |
| SQLite 隔离环境 8 步连续性 | **NOT RUN** | 调度为 B2 |
| ≥60 分钟持续运行 / Python vs Go 性能 | **NOT RUN** | 调度为 B2 |
| Systemd / installer / 默认路径切换 | **NOT RUN** | 调度为 B3 |
| 组件发布（SHA256SUMS / 不标 Latest） | **NOT RUN** | 调度为 B3 |

### 2.3 刻意保持的边界

- `um-monitor-service` **不监听端口**。`main.go` 头部与 `Start()` 都写明：运行时是完整数据路径，listener 在后续里程碑挂载。当前进程启动后不服务任何请求，并如实说明，而不是绑一个对一切答 404 的端口（§5）。
- `um-monitor-core-lab` **未被冒充**为正式服务。正式入口是 `cmd/um-monitor-service`，与 lab 二进制完全分离（§5）。
- **未回退 Python**。Go 二进制不 re-exec 解释器（§5）。
- `internal/web` 是 **UM Center 的浏览器平面**（Cloudflare Access JWT、本地密码/TOTP、RBAC、`umc_*`），**不是 VPS Monitor 的 web 层**，也**未**在此轮被复用或改造（§7）。

---

## 3. 运行时骨架

### 3.1 启动顺序（`internal/monitorservice/service.go`）

| 步 | 组件 | 失败策略 |
|---|---|---|
| 1 | traffic export 校验 + `Prepare()` | **致命**（fail-closed） |
| 2 | history store | 非致命（降级，`Health.LastErrorCode` 承载） |
| 3 | collector | **致命**（无降级形态） |
| 4 | broker 构造（不启动） | — |
| 5 | export writer 启动 | **致命** |
| 6 | broker 启动（consumer + publisher） | **致命** |
| 7 | probe scheduler | 非致命（DARK 是正常态） |
| 8 | incident scanner | 非致命（DARK 是正常态） |
| 9 | host evidence sampler | 非致命（`disabled/recording/unavailable`） |

任一致命失败 → `closeStarted()` 逆序释放已启动组件后才返回错误。

### 3.2 关停顺序（严格逆序，两条非对称约束）

1. host evidence
2. probe scheduler（**在 store 关闭前**：关后写入是 fail-closed 错误，不是重试）
3. incident scanner（**在 store 关闭前**，且**在 broker 之前**：在飞周期不得等待一个已在关闭的发布）
4. broker
5. export writer（**在 publisher 之后**：不得被要求写一个没人会发送的投影）
6. history store

`closeOnce` 保证幂等；`main.go` 用 15 s 外层预算兜底。

### 3.3 健康与就绪

`Health` 是**粗粒度但分平面**的：`BrokerHealthy` / `ConsumerAlive` / `PublisherAlive` / `HistoryEnabled` / `HistoryCode` / `ProbeEnabled` / `ProbeRunning` / `IncidentsEnabled` / `IncidentsRunning` / `IncidentsPhase` / `HostStatus` / `ExportRunning`。

`IncidentsEnabled` / `IncidentsRunning` / `IncidentsPhase` 是**三个独立字段而非一个 bool**：DARK scanner 与"运行中但仍在 warmup"是两种不同的运维事实，只报 `false` 会让值班对两者一起出页。

`Ready()` 比 `Health` **更窄**：只要求 broker 在跑、store 可用、已至少发布过一次。collector 陈旧**不是**就绪失败——那正是仪表盘存在的意义。

---

## 4. 本轮发现并修复的真实缺陷

以下四处都是**移植过程中暴露的、Python 原版没有的**问题，不是"补测试"。

### 4.1 `Broker.Start` 重复启动（`6bbe6218`）

重复 `Start` 后仍返回健康，等于一个进程里跑两个 consumer。修法：`Start` 幂等、`Stop` 终止，注入 2 项验证。

### 4.2 journal 与 probe 健康平面被合并（`02aaa808`）

四个独立平面（`_degraded` / `_journal_degraded` / `_probe_degraded` / `_incident_degraded`）在 Go 侧一度被并在一个 `degraded` 上。修法：拆回独立平面，`health()` 在读取时组合；共享的只有 `_failure_count`；`_last_success_ts` 只属于普通样本路径。优先级 `write > journal > probe`；`_incident_degraded` **不进**组合健康。

### 4.3 scanner 的三处生命周期缺口（`eaaeb312`）

| # | 缺陷 | 后果 |
|---|---|---|
| 1 | `runCycle` 解引用 nil `snapshot.State` | 缺行是"未知形状"而非"惰性"，两者需要不同运维响应 |
| 2 | `Status.Running` 用 `started` | 被拒绝的激活消耗了生命周期却从未 spawn，正是 `Start()` 存在要防止的"看起来活着但从未评估" |
| 3 | `Stop` 在 `started` 时 join `done` | 激活被拒时无人 close，会阻塞一整个 interval 后假装循环已排空 |

修法：`started` / `running` / `stopped` 三态分离；`Stop` 只 `join := s.running`。

### 4.4 scanner 从未接线（`8e139a38`）

`service.go` 文档注释把 scanner 列为第 8 步，**代码里从未创建它**。这正是接线缺口的典型形态：所有状态字段都健康，仪表盘正常渲染，incident 永远不被检测，因为没人调用 classifier。

---

## 5. incident scanner：22 项注入验证

注入方式为逐项破坏被测决策点，确认**至少一个**测试变红。全部 22 项均红。

| # | 注入 | 红 |
|---|---|---|
| 1 | `unchanged` 恒 false | 1 |
| 2 | `unchanged` 恒 true | 1 |
| 3 | `closeWindowLimit` 直接去分类 | 1 |
| 4 | 关窗用行的 category | 1 |
| 5 | rearm gate 被忽略 | 1 |
| 6 | `Stop` 不标记 terminal | 1 |
| 7 | `Status` 用 `started` | 4 |
| 8 | nil state 当作惰性 | 1 |
| 9 | floor 不在网格上 | 1 |
| 10 | rearm gate 不阻止发现 | 1 |
| 11 | 接受无 floor 的状态 | 2 |
| 12 | 接受无 discovery gate 的激活态 | 2 |
| 13 | `RunOnce` 忽略 enabled | 2 |
| 14 | success 不清 failure latch | 1 |
| 15 | rearm 降级为 idle | 2 |
| 16 | 投影忽略窗口起点 | 2 |
| 17 | 连续性 stamped 为 0 | 1 |
| 18 | signal end 可回退 | 2 |
| 19 | `lastCompleteEnd` 去掉首桶守门 | 1 |
| 20 | clean-tail 边界差一 | 2 |
| 21 | `unchanged` 忽略桶数 | 4 |
| 22 | 窗口上限关窗发明 category | 1 |

另加接线层 3 项注入（`8e139a38`）：

| # | 注入 | 红 | 说明 |
|---|---|---|---|
| A | 心跳函数忽略空 exchange dir | helper 测试 | scanner 层的 `disabled` 与"无函数"**不可区分**（两者都清连续性） |
| B | `Start` 无条件传 fresh 心跳 | 状态行测试 | 无 exchange dir 仍写连续性 |
| C | 完全移除心跳接线 | 状态行测试 | fresh reader 的连续性留 NULL |

A 的结果是**有价值的负面发现**：它证明"nil 传参"这一层不能靠 scanner 层断言，必须靠 helper 层固定。

---

## 6. §6 HTTP 路由矩阵：inventory 已建立，实现未开始

按 `monitor-v2/web/server.py`（2,831 行）的**实际** route inventory，不按历史文档数字。

### 6.1 前置门（`_route`，先于一切）

1. `normalize_path`（`urlsplit().path`，去掉尾部 `/`）
2. **POST body framing**——`Transfer-Encoding` → 400；`Content-Length` 缺失 → 放行（按 0）；非整数/负数 → 400；`> MAX_BODY_BYTES`（64 KiB）→ 413。**失败即 `close_connection = True`**：framing 不可信，不复用连接。
3. recovery 例外（`_recovery_route`，唯一 whitelist 例外）
4. 源地址白名单（`access.is_allowed`）→ 403
5. 方法分派：GET / POST；PUT / DELETE → 404（仪表盘没有变更端点）

### 6.2 GET 家族（21 条）

| 路径 | 门 | 备注 |
|---|---|---|
| `/` | 静态 | `index.html` |
| `/static/style.css` | 静态 | |
| `/static/app.js` | 静态 | |
| `/favicon.svg` | 静态 | |
| `/recovery` | **whitelist 例外** | 静态 `index.html` |
| `/api/v1/session` | 无 session | 会话信息 |
| `/api/v1/snapshot` | session | |
| `/api/v1/stream` | session | |
| `/api/v1/whitelist` | session | |
| `/api/v1/management/status` | session | E3 读面 |
| `/api/v1/clients` | session | E3 读面 |
| `/api/v1/clients/convergence` | session | POST → 405 `GET` |
| `/api/v1/diagnostics/timeline` | session | POST → 405 `GET` |
| `/api/v1/incidents` | session | POST → 405 `GET` |
| `/api/v1/incidents/{id}` | session + `parse_positive_id` | 非法与缺失同 404 |
| `/api/v1/incidents/{id}/host-evidence` | session | |
| `/api/v1/incidents/{id}/remote-probes` | session | |
| `/api/v1/incidents/rearm` | — | GET → 405 `POST` |
| `/api/v1/evidence` | session | POST → 405 `GET` |
| `/api/v1/markers` | session | |
| `/api/v1/clients/export` | — | GET → 405 `POST` |
| `/api/v1/session/activity` | — | GET → 405 `POST` |
| `P6_ROUTES`（8 条） | — | GET → 405 `POST` |

其余 → 404 `{"error": "not found"}`。

### 6.3 POST 家族

| 路径 | 门 |
|---|---|
| `REMOTE_INGEST_PATH` | **机器认证**：在全局 framing + 白名单之后、`_cross_origin`/session/CSRF **之前**；唯一有机器认证例外的 POST |
| `/api/v1/login` | `_cross_origin` 之后，不需 session |
| `/api/v1/logout` | session + CSRF |
| `/api/v1/password` | session + CSRF + remote |
| `/api/v1/whitelist` | session + CSRF + remote |
| `/api/v1/whitelist/remove` | session + CSRF + remote |
| `/api/v1/recovery/rotate` | session + CSRF |
| `/api/v1/session/activity` | session + CSRF |
| `/api/v1/step-up` | session + CSRF |
| `management.activate` / `deactivate` | **session + CSRF + step-up** |
| `client.add` | **session + CSRF**（产品契约：非 step-up） |
| `client.delete` | **session + CSRF + step-up** |
| `/api/v1/clients/export` | session + CSRF + step-up + broker FRESH 门 |
| `P6_ROUTES`：`probe.list` | **session + CSRF** |
| `P6_ROUTES`：其余 7 条 | **session + CSRF + step-up** |
| `/api/v1/markers` | session + CSRF + step-up |
| `/api/v1/incidents/rearm` | session + CSRF + step-up |
| `/api/v1/clients/convergence` | POST → 405 `GET` |
| `/api/v1/diagnostics/timeline` | POST → 405 `GET` |
| `/api/v1/incidents` 及 `/api/v1/incidents/*` | POST → 405 `GET` |
| `/api/v1/evidence` | POST → 405 `GET` |

`MUTATION_ROUTES` 4 条；`P6_ROUTES` 8 条；`STATIC_ROUTES` 4 条；`REMOTE_INGEST_PATH` 1 条。

### 6.4 尚未实现

`um-monitor-service` 当前**不绑端口**，上述矩阵**全部 NOT MOUNTED**。这是 B1 的既定边界，不是遗漏。

---

## 7. 未触碰的约束（逐条确认）

| 约束 | 状态 |
|---|---|
| 不接触真实生产服务器 | 遵守 |
| 不申请付费资源 | 遵守 |
| G2-B PR 保持 Draft | 遵守（PR 尚未创建） |
| PRODUCTION HOLD | 保持 |
| R1 HOLD | 保持 |
| `singbox_api` DISABLED | 保持 |
| P1-10 FAIL-NOT PROVEN | 保持 |
| UM-F DEFERRED | 保持 |
| UM-E G1A-C1..C3 | 保持 |
| Issue #127 OPEN | 保持 |
| 不删旧 Python 运行时代码 | 遵守（`monitor-v2/` 只读） |
| 不重构前端 | 遵守 |
| 不用 mock 冒充真实服务实验 | 遵守（全部为真实 store + 真实文件系统拒绝路径） |
| 不把未执行/跳过的测试判为 PASS | 遵守（§2.2 全部标 NOT RUN / NOT MOUNTED） |
| 不改 rev-5/6/7 wire contract | 遵守 |
| 不扩大 sboxweb/ACL | 遵守 |
| 不静默回退 Python | 遵守 |

---

## 8. 全量测试

```
go build ./...   OK
go vet ./...     OK
go test ./... -count=1   30/30 包全绿
```

新增三包：`monitorcore/incidentruntime`（7.1 s）、`monitorservice`（1.7 s）、`monitorcore/history` 扩展（20.1 s）。

`gofmt`：`monitorservice/{service,service_test}.go` 均干净（经 `tr -d '\r'` 处理后检查，因为 `core.autocrlf=true` 会让工作树 CRLF 与 blob LF 产生纯换行差异）。

---

## 9. B1 结论

**B1 有界完成。** 完整 Go 服务运行时（9 步编排、逆序关停、失败回滚、DARK-by-default、四平面健康）与完整 incident 生命周期（分类、窗口、闸门、markers、evidence）已实现并经真实测试与 25 项注入验证。

**未完成且明确记录**：HTTP 层（§6 矩阵已建立，未挂载）、auth/安全负控、管理面、remote probe/P6/quality、SQLite 隔离连续性、性能、组件发布、systemd/installer/默认切换。

下一步：**B2（安全、数据库、运行时集成验收）**，起点为 §6 HTTP 路由矩阵挂载。