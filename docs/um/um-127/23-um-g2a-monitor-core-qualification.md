# UM-G2-A — Go Monitor Core 资格验收

- 阶段：**UM-G2-A FINAL QUALIFICATION & INDEPENDENT REVIEW**
- Issue：**#127（OPEN）**
- Draft PR：**#145**
- 状态口径：`UM-G2-A COMPLETE / GO MONITOR CORE VERIFIED / PYTHON PARITY VERIFIED / DRAFT PR / SERVICE CUTOVER NOT STARTED`

本文件只记录**实际发生过的事**。未执行的测量写 `NOT RUN`，未覆盖的边界写 `NOT VERIFIED`，不写"应该没问题"。

---

## 1. 基线

| 项 | 值 |
|---|---|
| `main` | `4a84b797cfe869877fad02ad69d5ef608e37844c` |
| 分支 | `codex/um-g2a-monitor-core` |
| 提交数 | 18（Ahead 18 / Behind 0），截至 `7f2ad8f4`；其后只有本文档自身的修订 |
| 变更规模 | 91 个文件，+130,828 行（含 2.66 MB 差分语料），口径同上 |
| Go 实现 | 15,461 行（`internal/monitorcore/*`、`cmd/um-monitor-core-lab`、`cmd/um-monitor-bench`） |
| Go 测试 | 7,563 行 |
| 提交身份 | `yikkrrtykj <152189277+yikkrrtykj@users.noreply.github.com>` |

> 本轮的 HEAD 会随后续修复前进；**exact-head CI 的结论只对 §9 记录的 SHA 成立**。

---

## 2. 已实现 / 已验证 / 尚未验证

三类必须分开看，否则"迁移完成"会被误读为"服务已切换"。

**已实现（代码存在且在本轮范围内自洽）**

| 平面 | 包 | 对应 Python |
|---|---|---|
| wire 编解码 | `wire` | `api_bridge/proto_wire.py` |
| collector + lifecycle tracker | `collector`, `tracker` | `collector.py` |
| snapshot broker | `broker` | `web/broker.py` |
| SQLite 历史 | `history` | `web/history*.py`（v5，schema 未改） |
| journal 读取 | `journal` | `journal_reader/*` |
| 网络探针 | `probe` | `diagnostics/network_probes.py`, `probe_scheduler.py` |
| 资源采样 | `resource` | `web/host_evidence.py`（独立 v1 库） |
| incident 引擎 | `incident` | `web/incident_classifier.py` |
| 受限流量导出 | `export` | `export/{contract,writer}.py` |
| Python 值语义 | `pyval` | CPython `repr` / `json.dumps` |
| lab 命令 | `cmd/um-monitor-core-lab` | 仅产导出文件，无 HTTP/历史/管理面 |

**已验证（有可复现的执行记录，见 §5–§9）**

- 六个平面的 Python↔Go 差分字节一致，oracle 由**真实** `monitor-v2` 模块执行；
- 语料可由提交内容重新生成并字节相等（provenance + live oracle 双重门禁）；
- SQLite 双向跨运行时（Go 读 Python 写的库、Python 读 Go 写的库）；
- 真实 sing-box 1.14.5 下的六阶段协议实验，含**已发布的 `um-agent`** 消费；
- Ubuntu 22.04 / 24.04 / 26.04 三基线全绿，`-race` 全绿，依赖审计全绿。

**尚未验证（明确不在本轮结论内）**

- `/api/v1` HTTP 面、管理面、UI（G2-B）；
- 默认运行时切换、History v5 迁移、`singbox_api`（保持 DISABLED）；
- 长时间运行（soak）、资源增长趋势、历史数据库在真实数据量下的性能；
- 生产主机上的任何行为——本轮**没有**接触真实服务器；
- CPython 3.13 以外的解释器下的 parity（见 §4）。

---

## 3. 迁移范围与责任矩阵

`monitor-v2` 规模：70 文件 / 26,675 行。逐文件行数、职责、A/B/C/D 责任矩阵、运行时依赖图、5 种存储格式与版本标记、21 个 `/api/v1` 路径 + ingest + 8 artifact 路由、外部消费者清单、7 条安全边界、8 条已记录偏差，见 `22-um-g2a-monitor-core-inventory.md`。

外部消费者中，本轮**拥有**契约的只有 **Go Agent**；`um-agent` 是唯一被用来做消费兼容性断言的程序。

---

## 4. Python ↔ Go parity

### 方法

不是"写期望值表"，而是让 Python 当 oracle：

1. `testdata/gen_*cases.py` 驱动**真实的** `monitor-v2` 模块产出语料，语料内记录 oracle 源文件摘要与解释器 minor；
2. Go 侧读同一语料，比 canonical 字节；
3. `TestLive*OracleMatchesGolden` 重跑生成器，要求与 golden 字节相等——手改 golden 无法存活；
4. `oracle` job 在 CI 里独立重跑六份语料并 `diff -u`。

### 语料

| 平面 | 文件 | 字节 |
|---|---|---|
| probe | `probecases.json` | 309,563 |
| incident | `incidentcases.json` | 1,255,478 |
| resource | `resourcecases.json` | 523,055 |
| journal | `journalcases.json` | 462,568 |
| export | `exportcases.json` | 28,835 |
| wire | `wirecases.json` | 12,495 |
| tracker | `snapshots.golden.json` | 40,003 |

### 本轮修掉的三类"看起来绿、实际不可复现"问题

这三条是本轮的真实缺陷，不是 CI 噪声：

1. **provenance 摘要描述的是工作树，不是提交。** 开发机 `core.autocrlf=true`，提交里的 LF blob 在本地变成 CRLF，摘要因此记录的是 CRLF 副本；CI 检出 LF，五个 provenance 测试对**没人改过的文件**报"已变更"。现在摘要覆盖**逻辑文件**（CRLF 折叠为 LF），Go 与 Python 共用同一条规则（`internal/monitorcore/internal/corpusdigest`）。
2. **语料不可字节复现。** 生成器原先经 `sys.stdout` 文本模式输出（Windows 得 CRLF、Linux 得 LF），且记录完整解释器版本（每个 patch 都churn）。现在显式输出 LF 字节、`.gitattributes` 把语料钉成 `eol=lf`、只记录 `major.minor`。
3. **resource 语料混入了宿主实时测量。** `disk_percent` 是生成主机上的 `os.statvfs`，Windows 为 null、Linux 为百分比，CI 上表现为 681 字节差异。该列已排除并在 `provenance.excluded` 中**显式命名**，改由 `TestDiskPercentMatchesStatfs` 现场对拍。

### 解释器版本是 oracle 的一部分

`ipaddress` 的私有/保留/global 表随 CPython minor 变化，probe 语料在 3.10 与 3.13 之间相差约 78 KB。因此：

- 语料记录 `provenance.python` 的 **major.minor**；
- 每个跑语料的 job 都安装同一 minor，并在运行前**从语料里读回来比对**，不一致即失败。

**边界（未解决）**：parity 结论的适用范围是 **CPython 3.13**。若生产 `monitor-v2` 运行在别的 minor 上，`is_global` 的判定可能与 Go 侧不同。这条不是"已处理"，而是"已界定"，列入 §11。

---

## 5. SQLite 兼容性

- `resource` 使用**独立 v1 库**（`host-evidence/host.sqlite3`），与 History v5 完全分离；`verifySchema` 逐字比对 `sqlite_master` 的 table SQL、对象集、`page_size`、`page_count`；未知 schema 一律拒绝，且测试对每个外来 schema 都断言**文件字节未变**。
- 双向跨运行时：`TestStoreReadsPythonDatabase` 由**oracle 自己**写库、Go 读；`TestStoreWritesPythonReadableDatabase` 反向。Go 侧重写一遍只能证明 Go 与自己一致，所以用子进程驱动 Python 的 `HostStore`。
- 未采用 WAL（与 oracle 一致）：`journal_mode=DELETE` + `synchronous=FULL`。
- History v5 schema 未改动，回滚路径保留。

---

## 6. 真实协议实验

链路（两端都不模拟）：

```
真实 sing-box 1.14.5（Reality VLESS + Hysteria2 + 官方 api service）
  -> um-monitor-core-lab（Go：wire -> collector -> tracker -> export writer）
  -> 受限流量导出文件（/run/singbox-monitor-export/traffic.json 形状）
  -> 已发布的 um-agent（rev-7 消费者，未修改）
```

六阶段，各自 PASS/FAIL/SKIP（SKIP 不记 PASS）：

| 阶段 | 结果 | 实测要点 |
|---|---|---|
| `core-export-fresh` | PASS 3.8s | 导出 867 字节；2 个 inbound；文件 0640、目录 02750、单链接；无密钥/无路径；无 `--traffic-export-file` 时不改写既有文件 |
| `core-traffic-attribution` | PASS 0.9s | 两协议并发：实测下行 262,144 → 观测 262,474（+330）；上行 131,072 → 131,320（+248）；两个 inbound 独立归属 |
| `core-lifecycle` | PASS 11.4s | 保持连接期间 `active_connections ≥ 1`；关闭后字节入账 131,526（两次 65,536 取整后含协议开销） |
| `core-restart-epoch` | PASS 0.9s | `source_epoch` `df077f94…` → `c9c9cbe7…`；旧文件被新进程 Prepare 删除；`sequence` 重启 |
| `core-stale` | PASS 2.8s | 停 sing-box：`monitor_stale=true`，已观测行降为 `partial` 且**不归零**（131,229 保留），从未观测的 tag 按契约省略；重启后恢复 131,229 |
| `core-agent-smoke` | PASS 0.9s | `um-agent diagnose-export` 走真实的 fail-closed 读路径：`code=ok`、`inbounds=2`、`source_epoch` 与 core 发布值一致 |

约束遵守：`rev-5/6/7` wire contract 未改；`singbox_api` 保持 **DISABLED**；唯一外部网络操作是下载 pinned sing-box 发行包（SHA-256 校验）；未触碰生产主机、未使用付费资源。

**lab 自身的三个缺陷（本轮修复，均先红后绿）**：

1. 用 `doc["document"]` 取 normalized 视图（真实键是 `raw`），且把 raw 文档传给 `export_observed` → `KeyError('document')` / `KeyError('downlink')`；
2. 阶段之间只停 core 与客户端，不停 fixture/sing-box → 下一阶段 `Address already in use`，把上一阶段的失败报成下一阶段的失败；
3. `core-lifecycle` 用**已完成的** fetch 断言"连接仍活跃"，并用一个不存在的 `um-agent status --json` 接口。

---

## 7. 性能与资源

### 延迟（同机同负载，三轮中位数；200 连接 × 25 UPDATE = 5,200 事件）

| 指标 | Go | Python |
|---|---|---|
| 事件处理 | 0.1125 ms | 5.37 ms |
| 快照构建 | 790.6 µs | 977 µs |
| 导出文档构建 | 13.77 µs | 55.96 µs |

快照两侧均 74,560 字节，导出文档两侧均 887 字节。

**两点必须读准：**

1. 约 48× 只属于**事件处理这一条路径**，不是整个 Monitor 服务的性能提升。快照与导出是同一量级。
2. 字节长度相同**不等于**内容等价。兼容性结论来自 §4 的差分结果，不是来自这里的长度。

### CPU / RSS（ubuntu-24.04，单次有界测量）

同一负载（200 连接 × 25 UPDATE = 5,200 事件），`/usr/bin/time -v` 从进程外部测量：

| 项 | Go | Python |
|---|---|---|
| user CPU | 0.38 s | 0.32 s |
| sys CPU | 0.02 s | 0.00 s |
| 墙钟 | 0.34 s | 0.33 s |
| peak RSS | 12,672 kB (12.4 MiB) | 23,960 kB (23.4 MiB) |
| 事件路径（整批 5,200 事件） | 0.133 ms | 5.508 ms |
| 快照构建 | 886 µs | 945 µs |
| 导出文档构建 | 15.0 µs | 55.3 µs |
| 快照字节 / 导出字节 | 74,560 / 887 | 74,560 / 887 |

**读数约束（重要）**：

1. **总 CPU 不是 40× 的差距。** 两侧总 CPU 基本相当（0.40 s vs 0.32 s），因为进程启动与校准重复占了主导；40× 只出现在事件路径这一条上。把总 CPU 说成"快 40 倍"是错的。
2. RSS 是**单次峰值**，不是趋势：Go 12.4 MiB vs Python 23.4 MiB。没有做长时间运行，因此**不能**据此推断内存不会增长。
3. 两侧快照/导出字节相同（74,560 / 887）只说明规模一致；内容等价性由 §4 的差分结果证明。
4. 本节数字与 §7 上表的 Windows 中位数形状一致（0.133 ms vs 0.1125 ms；5.508 ms vs 5.37 ms），但**不是同一台机器**，不要互相换算。

### 未测量的项（不声称）

- 持续运行（soak）与数小时尺度的资源增长；
- 连接 churn 在长时间下的表现（单次 5,200 事件只覆盖有界 churn）；
- 历史数据库在真实数据量下的读写性能。

---

## 8. 隐私与权限

- 导出文档不含凭据、路径、异常文本；`TestDocumentCarriesNoSecretMaterial` 禁止字面量，只允许一个 32-hex 串（`source_epoch`）。
- POSIX：目录 0700、文件 0600、`Nlink==1`、owner 必须为当前 euid，symlink 一律拒绝；导出文件 0640、目录 02750（setgid）。
- Windows：只检查"不是链接、类型正确"，**不做** mode/owner 近似——这是已记录偏差，不是等价实现。
- 探针只对合法目标配置发请求；无合法目标时不发网络请求。
- 本轮修复了 `resource` 测试夹具：`t.TempDir()` 在 Linux 上是 0755，而 store 要求恰好 0700（世界可读的证据库是隐私缺陷）。夹具改为显式构造 0700，**没有**放宽产品约束；并补了一条 POSIX 测试钉住"世界可读的数据目录必须被拒"。

---

## 9. 门禁与执行记录

工作流：`.github/workflows/um-go-monitor-core.yml`（5 个 job 定义，其中 `core` 是三基线矩阵，因此每次运行为 7 个 job）。

| job | 内容 | 结果 |
|---|---|---|
| `core` (ubuntu-22.04 / 24.04 / 26.04) | gofmt / vet / 全量差分与行为测试（**禁止任何 SKIP**）/ build / 有界 CPU-RSS 基线 | 三基线均 PASS |
| `race` | `-race` 跑全部核心包 | PASS |
| `oracle` | 重跑七份语料要求字节相等 + provenance + live oracle + export 契约自检 | PASS |
| `deps` | `go mod verify` + 非标准依赖白名单 + `go mod tidy` 幂等 | PASS |
| `real-protocol` | 真实 sing-box + 真实流量 + 已发布 agent | 六阶段全 PASS |

### 运行历史（本轮的诊断链，全部保留）

| run | 结果 | 暴露的问题 |
|---|---|---|
| `47564347595` | FAIL | 依赖白名单漏 `modernc.org/mathutil`/`memory`；`export.Writer.recordError` 真实数据竞争；provenance 摘要按 CRLF 计算；`resource` 夹具 0755 |
| `47571838525` | FAIL | 语料不可复现（LF/版本串/`disk_percent`）；依赖白名单漏 `github.com/google/uuid`（仅 Linux 路径）；lab 取错键名；阶段间端口冲突 |
| `47572560645` | FAIL | lab 三处多行 `export_observed` 仍传 raw 文档；`core-lifecycle` 用已完成 fetch 断言活跃连接 |
| `47573415811` | FAIL | `um-agent status --json` 不存在（真实接口是 `diagnose-export`） |
| `47574204294` | **PASS** | 七个 job 全绿，六阶段全 PASS（`sing-box 1.14.5`） |
| `47574938497` | FAIL | 我引入的 `NameError` 让 lab 崩溃（阶段循环未兜住）；bench 两侧跑的是**不同负载**（Go 400×50 / Python 200×25） |
| `47576267204` | **PASS（exact head `55583028`）** | 七 job 全绿；六阶段全 PASS；bench 已对齐为 200×25 |
| `47576984080` | FAIL（exact head `388b9582`，文档 commit） | 仅 `race` 失败，其余六 job 全绿：`TestWriterFailureDoesNotStopTheWriter` 报 "no rate-limited failure line was emitted" |
| `47577519984` | **PASS（`7ae77c2f`）** | 七 job 全绿，测试竞态已修 |
| `47578330430` / `47578326350` | **PASS（exact head `7f2ad8f4`）** | 七 job 全绿；六阶段全 PASS（`sing-box 1.14.5`）；PR 全部 59 项检查绿，含被本分支跑红的 `Unified Monitor Go` 恢复 |
| `47580238914` | **PASS（exact head `08e8bce3`，文档 commit，`workflow_dispatch`）** | 七 job 全绿；PR 该 head 上 40 项检查绿 |

**第 8 次运行的定性**：这不是生产缺陷，而是**我自己写的测试有竞态**。`recordError` 先给 `Stats().Errors` 加一、再调用 sink；`stderrRecorder.write` 又刻意在追加行之前 sleep 1 ms（为了给并发用例加宽重叠窗口）。测试把"计数器动了"当成"行已经写了"，直接读快照——`-race` 的二进制更慢，测试线程正好落进这 1 ms 窗口。同一份代码在 `55583028` 上是绿的，正说明它依赖调度。

修法是让等待条件与断言条件一致：在**同一个** 2 s deadline 内同时等到"计数 > 0"与"快照非空"，任一不满足即失败。牙口验证：把 sink 调用注掉后，用例在 2.01 s 处必红（`no rate-limited failure line was emitted`），而不是变成静默通过。

**关于本文件自身的 head**：本次提交只改文档，它的 CI 结果无法写进自己——该运行号记录在 PR #145 正文与 Issue #127 的集中报告里，不在此处冒充。

### 既有工作流被本分支跑红（已修）

`Unified Monitor Go` 在 `main` 上连续 8 次全绿，在本分支上从 G2-A 引入语料起就一直是红的。原因不是新的：这条工作流跑 `go test -count=1 ./...`，用 **PATH 上的默认解释器**（ubuntu-24.04 上是 3.12），而四个 `TestLive*OracleMatchesGolden` 拿它去和 3.13 生成的语料比字节。

症状很有欺骗性：`incident` / `journal` / `resource` 报**长度相同、内容不同**（1,255,478 vs 1,255,478、462,568 vs 462,568、523,055 vs 523,055），因为唯一的差异是 provenance 里那三个字符 `3.12` vs `3.13`；`probe` 报 231,977 vs 309,563，因为 `ipaddress` 的表随 minor 变了。四种报错其实是同一个原因。

修法是让测试**声明自己的前提**：`corpusdigest.InterpreterMinor` 问解释器要 `major.minor`，与语料记录不一致时 `t.Skipf` 并写明两侧版本。这不降低验收强度——`core` job 装的是钉住的 3.13，而且它把任何 `--- SKIP` 直接判失败（`um-go-monitor-core.yml:122`），所以验收运行里这四个测试**必须真的跑**；被跳过的只可能是"拿错误解释器去比字节"这种本来就没有意义的情形。

artifact：`um-g2a-real-protocol-artifacts`（阶段报告 + 进程日志）、`core-tests-<os>`（测试日志 + CPU/RSS 基线）。

---

## 10. 独立审查

对完整 diff 做了一次独立审查，覆盖 13 个重点。**有效发现**：

| # | 位置 | 问题 | 处理 |
|---|---|---|---|
| 1 | `export/writer.go` `recordError` | 在锁外调用 stderr seam；writer goroutine 与直接 `Publish` 调用者都可能进入 → 真实数据竞争 | 已修：新增 `logMu` 串行化 seam，且**不**在持 `mu` 时回调（否则慢 sink 会阻塞 `Stats()`/`Submit()`）。新增 `TestWriterSerialisesTheFailureSink`，注入移除锁后必红 |
| 2 | `resource/store_test.go` | 夹具用 `t.TempDir()`（Linux 0755）绕过产品约束 | 已修：`secureTempRoot` 显式 0700；外来 schema 夹具补 chmod 0600，避免"因权限被拒"冒充"因 schema 被拒" |
| 3 | `resource/store_test.go` | 外来 schema 用例在 POSIX 上可能先因 mode 被拒，测试变成无牙 | 已修：同上，并新增 `TestStoreRefusesPublicDataDir` 钉住 mode 拒绝本身 |
| 4 | 六个 `gen_*cases.py` + Go 校验点 | 摘要与语料受检出策略与平台影响 | 已修：统一 `corpusdigest` 规则 + LF 输出 + `.gitattributes` |
| 5 | `resource` 语料 | `disk_percent` 是宿主实时值 | 已修：排除并在 provenance 显式命名，Go 侧断言排除集合恰为该一项 |
| 6 | `go_monitor_core_lab.py` | normalized/raw 视图混用 | 已修（三类调用点） |
| 7 | `go_monitor_core_lab.py` | 阶段间不停 fixture/sing-box | 已修：`stop_runtime()` |
| 8 | `go_monitor_core_lab.py` `core-lifecycle` | 用已完成 fetch 断言活跃连接 | 已修：新增 `hold_connection()`（`/hold` 端点，headers 后空闲） |
| 9 | `go_monitor_core_lab.py` `core-agent-smoke` | 调用不存在的 `--json` | 已修：改走 `diagnose-export` |
| 10 | `go_monitor_core_lab.py` `core-stale` | 断言弱于 oracle 规则（只要求"有行不 fresh"） | 已修：分别断言"已观测行 = partial"与"未观测 tag 被省略" |
| 11 | `go_monitor_core_lab.py` `core-restart-epoch` | `carried` 断言声称"未跨界搬运"，但 sing-box 计数本就不重启 | 已修：改为上界断言并注明"反拼接由 epoch 变更 + sequence 重启 + 文件删除证明" |
| 12 | `go_monitor_core_lab.py` 阶段循环 | 只捕获 lab 自有的异常类型，一个 `NameError`（我上一轮改名遗留）直接终止整轮，后续阶段没有裁决 | 已修：改名残留改正；循环兜住任意 `Exception`，以 FAIL + 类型 + traceback 记录，退出码仍为 1 |
| 13 | `cmd/um-monitor-bench` | 默认 400×50，而 `monitor_core_bench.py` 默认 200×25；两侧"同负载"的声明不成立，首次 bench 步骤比较了 20,400 与 5,200 事件 | 已修：Go 默认对齐 200×25 并注明不得漂移；CI 步骤对两侧显式传同一组尺寸 |

**审查确认无问题（要点）**

- `Store.Append`：单事务内先按龄裁剪、再按计数裁剪（留一格）、再 INSERT，提交后才 `incremental_vacuum`；`SetMaxOpenConns(1)` + `mu` 保证无并发写。
- `export.atomicWrite`：先 chmod 0640 再写、fsync、close、rename、目录 fsync——读者不可能看到更宽权限或半截文档。
- `broker`：两个 goroutine 均 panic-contained；`Stop()` 在锁内关闭订阅 channel，`publish` 在锁内非阻塞发送，不存在 send-on-closed。
- `journal` cursor：不解析格式，只做长度/UTF-8/控制字符校验；`journalctl --show-cursor` 两种框架都要过同一校验器。
- `tracker.ExportTraffic` 的 stale 行省略规则与 `collector.py` docstring **逐字一致**（已对照 oracle 源码确认）。
- CI 的 `--- SKIP` 门禁不是空跑：`core` job 用 `-count=1` 且不带 `-short`，跳过即失败。

**保留的 P3（不影响本轮结论）**

- `broker.Start` 非幂等：调用两次会起两对 goroutine，`stopOnce` 只关一次。当前所有调用点都只调一次，未修。
- `Writer.run` 每轮 `time.After` 新建定时器（每 500 ms 一次分配），量级可忽略。
- `core-restart-epoch` 的 `carried` 上界宽 1024 字节，只能抓"凭空放大"，不能抓"同值复制"。

---

## 11. FAIL / SKIP / NOT RUN 汇总

- **FAIL**：**一次**，`47576984080` 的 `race` job，原因是我自己测试的竞态（§9 已定性并修复）；修复后的 exact-head 运行结论记录在 PR #145 与 Issue #127。除这一次外，`55583028` 上的七个 job 全绿。
- **既有工作流的回归**：`Unified Monitor Go`（`go test ./...`，默认解释器）在本分支上被四个 live-oracle 测试跑红，`main` 上是绿的。已修（§9「既有工作流被本分支跑红」），修法是让测试声明解释器前提，验收门禁不变。
- **与本轮无关的一次抖动**：`contracts (windows-2022)` 在 `08e8bce3`（只改本文档）上失败一次，`tests/test_quality_failover.py::test_runner_switch_recovery_and_exit_touch_only_owned_group` 断言 `'' != 'Hysteria2'`。该文件不在本分支的改动范围内，同一份代码在 `7f2ad8f4` 上通过，重跑该 job 亦通过。记录在此，不据它判断任何 parity 结论。
- **SKIP**：无。CI 对任何 `--- SKIP` 直接失败。
- **NOT RUN**：
  - soak / 长时间资源增长；
  - 历史数据库在真实数据量下的性能；
  - 生产主机上的任何验证；
  - CPython 3.13 以外解释器的 parity。

---

## 12. 结论与 G2-B 接入清单

**结论**：`UM-G2-A COMPLETE / GO MONITOR CORE VERIFIED / PYTHON PARITY VERIFIED / DRAFT PR / SERVICE CUTOVER NOT STARTED`。

Go 核心**尚未**接入正式服务：HTTP 面、管理面、默认运行时切换、History 迁移、UI 均未开始。PR 为 **Draft**，本轮不请求合并。

**G2-B 接入前必须完成**

1. `/api/v1` 读路径 + 管理面在 Go 侧的等价实现，以及 21 个路径 + ingest + 8 artifact 路由的逐条对拍；
2. 默认运行时切换方案（双跑、影子比对、回滚点），`singbox_api` 仍保持 DISABLED 直至单独评审；
3. CPython minor 与生产运行时的一致性结论（§4 边界）；
4. CPU / RSS / soak / 资源增长的实测，取代当前 `NOT RUN`；
5. History v5 迁移或继续双写的决策；
6. P1-10 与 NOT PROVEN 的复评。

**保持不变**：PRODUCTION HOLD / R1 HOLD / `singbox_api` DISABLED / P1-10 FAIL / NOT PROVEN / UM-F DEFERRED / UM-E G1A-C1..C3 容量残余门禁 / Issue #127 OPEN。
