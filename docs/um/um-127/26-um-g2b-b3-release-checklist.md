# UM-G2-B — B3 发布 / 安装 / 升级 / 回滚 / 默认切换清单

- 状态：**B3 IN PROGRESS**（本文件是执行清单，不是执行记录；执行记录见 `25-um-g2b-b2-checkpoint.md` §27–§28）
- 前置：B2 全部门禁 PASS（见 `25-um-g2b-b2-checkpoint.md`）
- 保持：`PRODUCTION HOLD` / `R1 HOLD` / `singbox_api DISABLED` / `P1-10 FAIL / NOT PROVEN` / `UM-F DEFERRED` / `UM-E G1A-C1..C3` / Issue #127 OPEN / PR #146 Draft
- 本文不授权部署；每一步都需要 Owner 在真实主机窗口内逐项确认。

> **2026-12-18 进度快照（详见 checkpoint §28）**：B3-A PASS；B3-B 组件身份 + `um-monitor-service-release.yml` 已落地（**tag release 尚未运行**）；B3-E 共享 `<data-dir>/diagnostics` 历史库 + v1–v4 业务行/保留期证据已落地；`651d12e8` 修复了 aa2e6f75 的 CI 回归（数据目录 0700 对齐 + Go 1.27.5）。§1–§4 的 systemd/installer、升级回滚演练、默认切换仍为 **NOT RUN**；本清单的顺序与门禁不变。

## 0. 发布物（组件与身份）

| 组件 | 产物 | 现成工具 | 验收点 |
|---|---|---|---|
| `um-config-txn` | `um-config-txn-<version>-linux-{amd64,arm64}` + `SHA256SUMS` + `artifact.json` | `um/scripts/build-release.sh`；`.github/workflows/um-config-txn-release.yml`（tag `um-config-txn-v*`，artifact 实际执行 qemu arm64） | tag→commit 绑定、worktree clean、manifest tree/commit/toolchain 一致、SHA-256 逐项 |
| `um-monitor-service` | `um-monitor-service-<version>-linux-{amd64,arm64}` | 新增（B3 需扩展 `build-release.sh` 的 target 集合并把 manifest 一起签入 release） | 二进制 `--version`；SIGTERM exit 0；`ldd`/静态性按目标主机决定 |
| `um-agent` | 现有 rev-7 agent 产物 | 现有发布流程 | rev-5/6/7 合同不变；`singbox_api DISABLED` 不变 |
| `sbox-cm` / `sbox-cm-ops` / P6 helpers | 现有树内 Python/bash 文件 | `sbox-cm/deploy/install-sbox-cm.sh` | 安装后 capability 文件清单齐全、digest 固定、状态目录 `root:root 0700` |
| 监控前端 | 既有 `monitor-v2/web/static` 静态文件（不重构 UI） | 现有文件 | 文件清单与 SHA-256 固定；不引入构建产物差异 |
| 文档/契约 | `docs/um/contracts/v1/**`（rev-5/6/7） | 现有 | 递归 SHA-256 与 B2 基线一致 |

发布门禁（全部满足才允许产生 release candidate）：
1. 最终 exact-HEAD CI 全绿（9 条相关 workflow，见 B2 checkpoint §5/§25）。
2. 独立复审无未关闭 BLOCKER；所有修复都有回归测试。
3. artifact 由固定 commit + 固定 Go toolchain 构建；`artifact.json` 记录 commit/tree/toolchain/digests。
4. `SHA256SUMS` 与每个产物逐项核对；releaser 不覆盖已存在版本。
5. 预发布标记 `--prerelease`，绝不自动设 Latest。

## 1. 安装（新主机，DARK 默认）

前置：Ubuntu 22.04/24.04，root；无生产 sing-box 变更；备份 `/root/sbox`、`/etc/singbox-monitor`、`/var/lib/sbox-cm`、`/var/lib/singbox-monitor` 现状（若存在）。

1. 校验发布物：`sha256sum -c SHA256SUMS`；核对 `artifact.json` 的 commit/tree 与发布说明。
2. 安装 Go config engine：按 `um-config-txn-release` 的 pinned 流程放到 `/usr/local/lib/sbox-cm/um-config-txn`（0755 root，digest 校验）。
3. 安装 sbox-cm：`sudo sbox-cm/deploy/install-sbox-cm.sh install`（默认 disabled + inactive）；确认 `/var/lib/sbox-cm` 为 `root:root 0700`、`/usr/local/lib/sbox-cm` capability 文件齐全、artifact 树 `0:0 0755/0644`。
4. 部署 monitor 单元：`/etc/systemd/system/singbox-monitor.service`（`User=sboxweb`、`Environment=SINGBOX_MONITOR_DATA_DIR=/var/lib/singbox-monitor`、`--management-socket /run/sbox-cm/sbox-cm.sock`、`--static-dir <发布静态目录>`）；`systemd-analyze verify`。
5. 写 auth/access：用真实的 Python `AuthStore`/`AccessPolicy`（或既有 CLI），确认 `auth.json 0600`、`access.json 0600`、目录 0700 且属主 sboxweb。
6. 首次启动到 DARK：`systemctl start singbox-monitor`；验收：
   - `GET /api/v1/session` = 200 `authenticated:false`；
   - 登录 200 + `monitor_session`；带会话 `GET /api/v1/snapshot` 为 200 文档或 503（collector 尚未发布，但必须是合法 JSON 文档，不是 pyval 结构）；
   - `POST /api/v1/remote-probes/ingest` = 404 `not found`（DARK）；
   - P6 八路由在未发布 artifact/release/quality 时返回闭集 `E_P6_*`，不得 200；
   - `systemctl stop` → exit 0、无残留子进程、history SQLite 可被 Python oracle 重新打开。
7. 保持 `singbox_api DISABLED`、管理面 inactive；不得以 DARK 状态声称“已启用监控”。

## 2. 升级（同主机，组件级）

1. 冻结窗口：停止 `singbox-monitor`；记录当前二进制/静态文件/manifest 的 SHA-256 与 `schema_version`。
2. 备份：`/var/lib/singbox-monitor`（含 history）、`/etc/singbox-monitor`、`/var/lib/sbox-cm`、`/root/sbox`（root-only 0700 tar）。
3. 按顺序升级（顺序是安全论据）：
   - `um-config-txn`（先引擎，后共享库；安装器在缺引擎时拒绝降级到 shell backend）；
   - `sbox-cm` helpers + 静态文件 + `um-monitor-service`；
   - 单元文件（如 flags 变化）。
4. 打开管理面：`systemctl enable --now sbox-cm.socket` → `POST /api/v1/management/activate`（step-up）；`GET /api/v1/management/status` 需 fresh + `management_active:true` + `helper.reconcile:"clean"`。
5. 发布 P6 权威（root）：artifact 树、immutable Windows release（`current.json` → `<archive_sha256>/`）、quality recipient（root receiver + per-device pair），每一步按 `p6_distribution.publish` / `publish-quality-windows.py` 的拒绝条件验证。
6. 验收（B2 Checkpoint A lane 的人工等价物，逐项留存命令输出）：
   - 8 条 P6 路由真实成功：附件 ZIP 成员/大小/SHA-256、scope header、quality recipient token 绑定；
   - DARK→enroll→active→ingest→duplicate→revoke→refused→resume；receipt/continuity 重启持久；
   - 8 条负控（未授权、错误 recipient、篡改 artifact、CSRF、跨源、bundle_busy、result_unknown、TLS pin）；
   - history schema 只升不降（v5），Go 打开后 Python oracle 仍可读写；SQLite 权限/属主/size 符合预算；
   - SSE 真实帧；浏览器真实登录/渲染/下载/console 无意外错误。
7. 若任一项失败：立即按 §3 回滚，不得带病“继续观察”。

## 3. 回滚

1. 停止 `singbox-monitor`（必须 exit 0；若 SIGTERM 超预算，记录 `shutdown exceeded its budget` 并抓取 goroutine 证据）。
2. 先回滚二进制与静态文件到上一版本 digest；再按需回滚单元文件；`systemctl daemon-reload`。
3. **数据库回滚规则**：history 只允许“旧二进制打开新 schema 被拒绝”时按备份恢复整库；禁止原地降级 schema。恢复后以 Python oracle `inspect` 验证 v5、`PRAGMA integrity_check=ok`、无 `-journal/-wal` 残留。
4. 撤销 P6 发布时先 `current.json` 指回保留的旧 release（`p6_distribution.retire` 只在明确窗口使用），再删除新 release 目录；quality 同理用 publisher 的回滚指针，不得手改 `current.json`。
5. 管理面恢复安全默认：`management.deactivate` → 确认 marker 移除、helper 不再 accept 变更；必要时 root CLI `sbox-cm mgmt-deactivate` 恢复 `active_stale`。
6. 回滚后复跑 DARK smoke + 一次登录/快照/exit 0；记录回滚前后 SHA-256 与 DB byte size。

## 4. 默认切换（DARK → 正式监控）

只有在 §1/§2 验收与 §3 回滚演练都完成后，才允许切换“默认真实服务”：

1. 发布物与发布说明绑定 exact commit/tag；PR #146 从 Draft 转 Ready 需要 Owner 明确批准（本轮不合并）。
2. 安装脚本默认仍保持监控 DARK；默认切换是**显式 opt-in**，不是安装即启用。
3. 切换清单：
   - [ ] 真实 sing-box `service.api` 已存在且仅 loopback；`singbox_api DISABLED` 不变；
   - [ ] `--secret-file` 0600、`--url` loopback；
   - [ ] collector ACTIVE（`api_status:CONNECTED`、`batch_count>0`、非 stale）；
   - [ ] 真实协议 Lab（Checkpoint C）与 active soak（Checkpoint D）在本发布 exact HEAD 通过；
   - [ ] 容量：history 接近合法上限时查询/写入延迟达标，未触发 pruning 误判；
   - [ ] 告警：`history_code`/`web_status`/`probe`/`incident_runtime` 的 null/unavailable 语义与前端一致；
   - [ ] 回滚演练记录在案。
4. 切换后首 24h：保留旧 Python 运行时与数据（不删除旧代码），双读/单写；发现问题按 §3 回滚。
5. 默认切换完成后才可讨论 B3 完成；**本轮不执行上述任何一步**。

## 5. B3 交付时需要补齐的工件

- `um-monitor-service` 的 target/manifest/SHA256SUMS 扩展与 release workflow（现有 `um-config-txn-release.yml` 模式）。
- monitor systemd unit（`.service` + 需要的 `ExecStart`/`Environment`）与 `systemd-analyze verify` CI。
- 安装器：校验 digest、版本、静态文件清单、DAC；拒绝在缺引擎/缺 artifact 时“降级成功”。
- 升级/回滚脚本与演练（含 history 备份/恢复、SQLite 拒绝降级）。
- 默认切换开关与文档（保持 opt-in，默认 DARK）。
- 发布说明模板：exact commit、CI run id、artifact digest、B2 证据链接、已知限制（`P1-10 FAIL / NOT PROVEN`、`UM-F DEFERRED`、`UM-E G1A-C1..C3`）。
