# RuleGuard — Arkime + Suricata 7 规则集中管控平台

RuleGuard 是面向内网多节点 **Arkime + Suricata 7.x** 探针集群（典型规模 10–50 台）的轻量级规则集中管控平台。平台以 **`suricata-update` 配置编排思想 + 单文件规则下发 + `suricatasc` 热重载**为核心，提供从规则源同步、屏蔽/覆写/结构化修改、语法与 SID 冲突校验、分组灰度发布到一键版本回滚与节点运行态观测的全流程闭环管理。

---

## 核心特性

1. **开源规则源与离线导入管理**
   - 内置常用开源规则源（ET Open、Suricata TrafficID、PT Attack 等），支持自定义新增规则源、启停控制、同步周期配置与本地离线 `.rules` 文本批量导入。
2. **多维度规则覆写与通用结构化修改（`modify_structured`）**
   - 支持按 **SID / Classtype / 正则** 匹配规则，执行 **屏蔽（`disable.conf`）**、**强制启用（`enable.conf`）**、**动作修改（`alert -> drop`）**、**高级正则替换（`modify.conf`）**。
   - 提供 **通用结构化修改器**：自动解析任意 Suricata 7 规则的 7 段头部（动作、协议、源 IP/网段、源端口、方向、目的 IP/网段、目的端口）及全部 Option 字段（支持重复关键字按出现序锚定），支持任意现有字段的修改、删除、调序以及新增任意关键字（如 `threshold`、`detection_filter`、`metadata`、`http.uri` 等粘性缓冲区），并自动编译为标准 `modify.conf`。
3. **自定义规则编辑器与静态/沙箱双重校验**
   - 编辑期自动检测 7 段头部结构、端口表达式、引号/分号闭合、`sid`/`msg`/`rev`/`pcre` 格式、Suricata 7 粘性缓冲区提示、与开源库/已有自定义规则的 SID 碰撞校验，以及 `disable` vs `enable` 覆写策略冲突。
   - 若控制面宿主机安装了 `suricata`，同步调用 `suricata -T` 沙箱预检；探针节点下发前也会在本地执行 `suricata -T -S <staging.rules>` 预检。
4. **节点分组差异化编排与灰度 / 回滚**
   - 按业务域/环境（如 `prod-core`、`dmz-edge`、`staging-lab`）绑定不同规则源与组级/全局策略，实时预览自动生成的 `update.yaml`、`disable.conf`、`enable.conf`、`modify.conf` 与 `local.rules`。
   - 支持 **灰度发布（Canary）→ 人工确认推进全量（Promote）** 与 **全量发布**；每次发布自动保留完整规则快照，支持 **一键秒级回滚（Rollback）** 至任意历史稳定版本。
5. **零外部依赖 Python 3 探针 Agent（单文件模式）**
   - 探针端仅依赖 Python 3.8+ 标准库（`agent/ruleguard-agent.py`），采用 **SSE 长连接实时下发 + 心跳兜底追赶（Catch-up）** 双通道同步。
   - 执行 **SHA-256 校验 → 暂存 `suricata -T` 预检 → 本地备份（默认保留 10 份）→ 同目录原子替换 `suricata.rules` → `suricatasc -c ruleset-reload-nonblocking` → 轮询 `ruleset-stats` 确认**；若重载异常或出现失败规则，Agent 自动还原本地备份并二次重载。

---

## 系统架构

```text
+-------------------------------------------------------------------+
|                   RuleGuard Control Plane (:3000)                 |
|  React 19 + Tailwind CSS (Web UI)   |   Express + SQLite (WAL)    |
|  - 规则编译引擎 & AST/冲突校验器      |   - /api/releases 发布状态机  |
|  - SSE 实时广播 (/api/events)        |   - /api/agent/* (Token鉴权) |
+------------------------+-----------------------+------------------+
                         | HTTPS / HTTP (内网互通)
                         | X-Agent-Token (恒定时间校验)
          +--------------+--------------+--------------+
          v                             v              v
  [Agent: local-sensor-01]     [Agent: sensor-02]   [...]
   - SSE 长连接 + 心跳追赶
   - suricata -T -S <staging> 预检
   - 原子写入 /var/lib/suricata/rules/suricata.rules
   - suricatasc -c ruleset-reload-nonblocking & ruleset-stats 回查
```

> 注：当前版本聚焦 **Suricata 7.x 规则闭环**（不修改 Arkime 自身配置与存储）；引擎适配器已预留多引擎扩展抽象（二期 WAF 规则扩展入口暂隐藏）。

---

## 目录结构

```text
.
├── agent/
│   └── ruleguard-agent.py         # 生产级零依赖 Python 3 探针 Agent（v1.2.0）
├── docs/
│   └── DEPLOYMENT.md              # 生产环境与本地测试完整部署指南
├── scripts/
│   ├── suricata-local             # 无真实 Suricata 时的本地 7.0.8 语法校验测试桩
│   └── suricatasc-local           # 无真实 Suricata 时的本地 suricatasc 热加载状态桩
├── server/
│   ├── agentScript.ts             # 一键安装脚本、agent.env 与 systemd unit 生成器
│   ├── db.ts                      # SQLite Schema、基础规则源/分组初始化与密钥管理
│   ├── localAgents.ts             # 本地 3 节点真实 Python 3 Agent 子进程生命周期管理
│   └── engine/
│       ├── adapter.ts             # 规则引擎抽象接口与二期扩展能力定义
│       └── suricata.ts            # Suricata 7 AST 校验器、覆写编译器与规则集打包器
├── src/
│   ├── components/                # Web 管理台各视图组件（总览/规则源/策略/自定义/节点/发布/审计）
│   ├── lib/
│   │   ├── api.ts                 # 前端 API 客户端与状态标签格式化
│   │   └── suricataParser.ts      # Suricata 7 规则结构化解析与增量补丁编译器
│   └── types/ruleguard.ts         # 前后端共享 TypeScript 类型定义
├── verification/                  # 基于 poteto pstack 理念构建的多层验证工程
│   ├── formal/                    # 规则解析代数与灰度发布状态机形式化校验
│   ├── unit/                      # Agent 故障注入与自动回滚沙箱验证
│   ├── e2e/                       # 3 节点真机端到端全链路实证脚本
│   ├── evidence/                  # 最新验证报告（latest-report.json / .md）
│   └── run_all.ts                 # 统一验证入口（npm run verify）
├── .pstack/skills/                # 项目本地 pstack 验证技能规范
├── data/                          # 运行期 SQLite 数据库、版本快照与本地节点目录
└── server.ts                      # Express 控制面入口 + Vite 开发中间件
```

---

## 快速体验与本地 3 节点实测

本仓库默认未内置任何模拟假探针或历史发布测试数据，服务启动时会自动拉起 **3 个真实的本地 Python 3 Agent 进程** 连接到本地控制面（无真实 `suricata` 二进制时自动挂载 `scripts/suricata-local` 与 `scripts/suricatasc-local` 完成真实规则落盘与语法预检）：

| 节点主机名 | 所属分组 | 默认灰度 | 本地运行目录 |
| --- | --- | --- | --- |
| `local-sensor-01` | `prod-core` | 是 | `data/local-nodes/local-sensor-01/` |
| `local-sensor-02` | `prod-core` | 否 | `data/local-nodes/local-sensor-02/` |
| `local-sensor-03` | `dmz-edge` | 是 | `data/local-nodes/local-sensor-03/` |

1. 安装依赖并启动：
   ```bash
   npm install
   npm run dev
   ```
2. 访问 `http://127.0.0.1:3000`：
   - 在 **节点分组** 页面可看到 3 个以 `SSE 直连` 上线的真实探针节点，点击右侧 **日志** 可查看各进程实时 OS PID、`suricata.rules` 字节数及 `agent.log`。
   - 在 **发布与回滚** 页面可直接对 `prod-core` 发起灰度发布、观测 `local-sensor-01` 率先落盘生效、再点击推进全量同步 `local-sensor-02` 或执行一键回滚。

---

## 自动化验证工程（pstack）

项目内置 5 道验证门禁（编译与类型检查 → Suricata 规则结构化解析形式化校验 → 灰度/推进/回滚状态机模型检查 → Agent 预检阻断与重载失败自动回滚沙箱 → 3 节点真机 E2E 实证）：

```bash
# 运行全部 5 道验证门禁，并在 verification/evidence/ 生成实证报告
npm run verify

# 单独运行各专项验证
npm run verify:formal   # 形式化不变量校验
npm run verify:agent    # Python 3 Agent 故障注入沙箱
npm run verify:e2e      # 3 节点真机 HTTP/SSE + 磁盘 SHA-256 闭环验证
```

更多生产安装、systemd 托管、Nginx 代理与故障排查细节，请查阅 [部署文档 (docs/DEPLOYMENT.md)](./docs/DEPLOYMENT.md)。
