# UM-H 清理清单（迁移期临时产物识别）

本文件**只做识别与量化，不执行清理**。UM-H 必须同时完成旧运行时退役与迁移基础设施收敛；本轮（UM-G2-B B2）不单独开启清理阶段。

约束：

- 不删除必要的长期回归测试，不降低验收强度，不重写 Git 历史。
- 大型运行日志、完整性能采样、重复 JSON 验收报告与浏览器截图优先使用 GitHub Actions Artifacts，不继续大量提交至 Git。
- 仓库保留必要的测试源码、固定语料、可复现证据及精简验收摘要。

## 1. 当前代码规模（PR #146 相对 `origin/main`，head `0dbaa6c0`）

| 类别 | 文件数 | +add | -del | 合计 |
|---|---:|---:|---:|---:|
| 1. 生产源码（Go，`um/internal` + `um/cmd`） | 88 | 22,526 | 24 | 22,550 |
| 2. 测试源码（Go `*_test.go`） | 59 | 20,961 | 3 | 20,964 |
| 3. 实验驱动 / lab（`um/deploy/lab`） | 10 | 13,001 | 0 | 13,001 |
| 4. 生成语料 / 证据 JSON | 0 | 0 | 0 | 0 |
| 5. 文档 / checkpoint | 35 | 16,526 | 0 | 16,526 |
| 6. CI workflow | 5 | 1,587 | 4 | 1,591 |
| **合计** | **197** | **74,601** | **31** | **74,632** |

要点：新增变更中**没有**提交任何 JSON/JSONL 语料或证据文件（类别 4 为 0），全部运行证据走 Actions Artifacts；生产源码与测试源码比例约 1:0.93，测试未成为负债。

## 2. 清理候选（按优先级）

### 2.1 旧 Python 运行时 `monitor-v2/` — 待退役（最高优先）

- 规模：70 个 `.py` 文件，**26,675 行**。
- 现状：仍作为 Python oracle 被 comparison lane 与 UM-LT lab 引用，是 D 阶段 ratio 的对照基线。
- UM-H 动作：B3 完成、旧运行时正式退役后移除。**在此之前不得删除**——它是 `ratio_go_over_python` 与 oracle 行为对照（如 15 分钟 idle TTL、history 路径差异）的唯一事实来源。

### 2.2 迁移期 Python lab 驱动（13,001 行，本 PR 新增）

- 位置：`um/deploy/lab/`（10 个文件）。
- 性质：实验驱动与独立 oracle，非产品代码。
- UM-H 动作：识别其中已被 Go 原生测试覆盖的断言，评估是否可收敛。**本轮已确认 D 阶段的三个失败全部是 harness 缺陷而非产品缺陷**（`88910682` / `8111c5e3` / `0dbaa6c0`），说明这些驱动的断言密度高、但需要持续维护——这是收敛的主要收益点。
- 约束：新增测试优先使用 Go 原生测试；Python 仅用于必要的独立 oracle、既有工具复用及跨运行时兼容验证。

### 2.3 重复验收 JSON

- 现状：tracked JSON 共 132 个文件 / 3.7 MiB，**本 PR 未新增任何 JSON**。
- 已核实非简单重复：`report-parity.json` 与 `report-parity-exact-code-head.json`、`report-persistence.json` 与 `report-persistence-exact-code-head.json` 内容不同（不同 code head 的证据），不是重复文件。
- UM-H 动作：评估是否可改为「只保留最新 head 的证据 + 指向 Actions Artifact 的引用」，不删除必要可复现证据。

### 2.4 CI workflow 冗余评估

当前 `um-*` workflow 共 11 个：

| workflow | 行数 | 判定 |
|---|---:|---|
| `um-go.yml` | 911 | 保留（主 Go 门禁） |
| `um-g2b-api-browser.yml` | 507 | 保留（Checkpoint B） |
| `um-g2b-active-soak.yml` | 413 | 保留（Checkpoint D） |
| `um-go-monitor-core.yml` | 414 | 保留（G2-A） |
| `um-g2b-service-protocol.yml` | 398 | 保留（Checkpoint C） |
| `um-lt-traffic-lab.yml` | 318 | 保留（真实协议 lab） |
| `um-config-txn-release.yml` | 275 | 保留 |
| `um-g2b-service-qualification.yml` | 242 | 保留 |
| `um-b3-lab.yml` | 151 | 保留（B3） |
| `um-c-web.yml` | 141 | 保留 |
| `um-lt-install-matrix.yml` | 72 | 保留 |

已核实 `um-g2b-service-qualification` 与 `um-g2b-service-protocol` 职责区分清晰、driver 不重叠，**无冗余**。UM-H 阶段需复核的是 B3 完成后 `um-b3-lab.yml` 的去留。

### 2.5 过时 fixture 与被替代实现

- `pg_grants_test.go` 注释引用了 `TestPartitionLeavesInheritParentPrivileges`，但该测试**实际不存在**（全库搜索仅命中注释本身）。属注释失真，UM-H 修正；不影响本次权限改动的正确性。
- 迁移期临时工具、已替代的 Python/Shell 实现：需在 B3 完成后统一盘点，本轮不处理。

## 3. 本轮明确不做

- 不删除任何长期回归测试，不降低任何门禁阈值。
- 不重写 Git 历史（`main` 上大量 merge commit 由 GitHub 签名）。
- 不合并 #146，不发布组件，不启动 B3 / UM-H / Final Release。
- 保持全部既有 HOLD 边界：`PRODUCTION HOLD` / `R1 HOLD` / `singbox_api DISABLED` / `P1-10 FAIL-NOT PROVEN` / `UM-F DEFERRED` / `UM-E G1A-C1..C3` / Issue #127 OPEN / PR #146 Draft。
