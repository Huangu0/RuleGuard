# RuleGuard 部署与运维指南

本文档涵盖 **RuleGuard 控制面** 与 **Arkime + Suricata 7.x 探针 Agent** 在生产内网环境与本地测试环境中的完整部署、配置、密钥轮换与故障排查流程。

---

## 一、环境与版本要求

| 组件 | 最低要求 | 建议配置 |
| --- | --- | --- |
| **控制面服务器** | Linux x86_64 / ARM64，Node.js 20+，2C2G | 内网固定 IP 或域名，挂载持久化磁盘保存 `./data` |
| **探针节点（Sensor）** | Linux，Python 3.8+（零第三方包），Suricata 7.x，`suricatasc` | 与控制面内网互通（Agent 主动出向连接控制面 HTTP/HTTPS） |
| **规则同步模式** | 单文件规则模式（`suricata.rules`） | 开启 Suricata `unix-command` 控制套接字 |

---

## 二、控制面部署（Control Plane）

### 1. 获取代码并安装构建

```bash
npm install
npm run build
```

### 2. 配置环境变量

参考 `.env.example` 配置运行环境变量（生产建议通过 systemd `EnvironmentFile` 或容器 Secrets 注入）：

| 环境变量 | 说明 | 示例 / 默认值 |
| --- | --- | --- |
| `NODE_ENV` | 生产模式设为 `production`（直接托管 `dist/` 静态资源） | `production` |
| `APP_URL` | 控制面外部访问基准地址，用于自动生成探针一键安装命令 | `https://ruleguard.internal:3000` |
| `RULEGUARD_AGENT_TOKEN` | 可选静态 Agent 接入密钥；留空时控制面自动生成并持久化到 SQLite（支持页面轮换） | 留空或自定义高强度随机串 |
| `RULEGUARD_DISABLE_LOCAL_AGENTS` | **生产环境务必设为 `true`**，禁止控制面额外拉起本地 3 个测试 Agent 子进程 | 生产环境：`true`；本地测试：不设置 |

> 安全提示：接入密钥仅允许包含安全字符 `[a-zA-Z0-9_.:=+/@-]`（禁止空格、引号、换行与 `$`/`;` 等 Shell 元字符）。

### 3. 启动控制面服务

- **开发/本地调试（含 Vite 热中间件与本地 3 节点测试 Agent）：**
  ```bash
  npm run dev
  ```
- **生产运行：**
  ```bash
  NODE_ENV=production RULEGUARD_DISABLE_LOCAL_AGENTS=true npm start
  ```
  服务固定监听 `0.0.0.0:3000`。

### 4. 使用 systemd 托管控制面（推荐）

创建 `/etc/systemd/system/ruleguard-server.service`：

```ini
[Unit]
Description=RuleGuard Suricata 7 Rules Control Plane
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=/opt/ruleguard
Environment=NODE_ENV=production
Environment=RULEGUARD_DISABLE_LOCAL_AGENTS=true
Environment=APP_URL=https://ruleguard.internal
ExecStart=/usr/bin/node /opt/ruleguard/node_modules/.bin/tsx /opt/ruleguard/server.ts
Restart=always
RestartSec=5
StandardOutput=journal
StandardError=journal

[Install]
WantedBy=multi-user.target
```

启用并启动：

```bash
systemctl daemon-reload
systemctl enable --now ruleguard-server
```

### 5. 内网 Nginx HTTPS 反向代理注意事项（重要）

控制面使用 **SSE 长连接**（`/api/events` 与 `/api/agent/stream`）推送实时发布指令与任务进度。若前置 Nginx，必须关闭代理缓冲并放宽超时时间：

```nginx
server {
    listen 443 ssl;
    server_name ruleguard.internal;

    # ssl_certificate / ssl_certificate_key ...

    location / {
        proxy_pass http://127.0.0.1:3000;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-Host $http_host;
        proxy_set_header X-Real-IP $remote_addr;

        # SSE 长连接关键配置：禁止缓冲并保持连接
        proxy_buffering off;
        proxy_cache off;
        proxy_read_timeout 3600s;
        proxy_send_timeout 3600s;
        chunked_transfer_encoding on;
    }
}
```

### 6. 数据备份与目录说明

控制面所有持久化数据集中在运行目录下的 `data/`：
- `data/ruleguard.sqlite`（含 WAL 文件）：规则源、策略覆写、自定义规则、节点注册表、发布记录与审计日志。
- `data/snapshots/*.rules`：每次发布的不可变规则快照文件，**一键回滚依赖此目录完整留存**，备份时请与 SQLite 一并备份。

---

## 三、探针节点部署（Arkime + Suricata 7.x）

### 1. 确认 Suricata 7.x 单文件模式与 Socket

在目标探针服务器的 `/etc/suricata/suricata.yaml` 中确认以下两项配置：

```yaml
# 1) 单文件规则加载
default-rule-path: /var/lib/suricata/rules
rule-files:
  - suricata.rules

# 2) 开启 suricatasc Unix Socket 控制接口
unix-command:
  enabled: yes
  filename: /var/run/suricata/suricata-command.socket
```

验证本机 Suricata 与 Socket 正常工作：

```bash
suricata -V
suricatasc -c ruleset-stats /var/run/suricata/suricata-command.socket
```

### 2. 方式 A：通过控制面一键部署（推荐）

1. 打开 RuleGuard Web 管理台 → 进入 **节点分组** → 选择目标分组（例如 `prod-core` 或 `dmz-edge`）。
2. 点击右上角 **部署 Python3 Agent**。
3. 若该节点作为灰度测试机，勾选 **部署为该组灰度节点**。
4. 复制向导生成的一键安装命令并在目标服务器以 `root` 执行：
   ```bash
   curl -fsSL -H "X-Agent-Token: <你的Token>" \
     "https://<控制面地址>/api/agent/install.sh?group=prod-core" | sudo bash
   ```
   一键脚本会自动完成以下 5 个步骤：
   1. 创建 `/etc/ruleguard`（权限 `700`）及 `/var/lib/ruleguard/{staging,backups}`；
   2. 从控制面下载 `agent/ruleguard-agent.py` 至 `/usr/local/bin/ruleguard-agent.py`；
   3. 写入 `/etc/ruleguard/agent.env`（权限 `600`）；
   4. 安装并启动 `ruleguard-agent.service`；
   5. 自动执行一次 `--check` 环境自检。

### 3. 方式 B：离线 / 批量标准化部署

若内网服务器无法直接访问下载脚本，可在 Web 弹窗中下载或从仓库直接拷贝 `agent/ruleguard-agent.py`：

```bash
install -d -m 700 /etc/ruleguard
install -d -m 755 /var/lib/ruleguard/staging /var/lib/ruleguard/backups
install -m 755 agent/ruleguard-agent.py /usr/local/bin/ruleguard-agent.py
```

写入 `/etc/ruleguard/agent.env`（`chmod 600 /etc/ruleguard/agent.env`）：

```ini
RULEGUARD_URL=https://ruleguard.internal
RULEGUARD_TOKEN=<你的接入密钥>
RULEGUARD_GROUP=prod-core
RULEGUARD_CANARY=false

SURICATA_YAML=/etc/suricata/suricata.yaml
SURICATA_RULES_PATH=/var/lib/suricata/rules/suricata.rules
SURICATA_SOCKET=/var/run/suricata/suricata-command.socket

RULEGUARD_HEARTBEAT_SEC=30
RULEGUARD_RELOAD_TIMEOUT=45
RULEGUARD_BACKUP_KEEP=10
```

写入 `/etc/systemd/system/ruleguard-agent.service` 并启动：

```bash
systemctl daemon-reload
systemctl enable --now ruleguard-agent.service
```

### 4. Agent 环境变量完整参考

| 变量 | 默认值 | 说明 |
| --- | --- | --- |
| `RULEGUARD_URL` | `http://127.0.0.1:3000` | 控制面访问地址 |
| `RULEGUARD_TOKEN` | 空（必填） | 与控制面一致的 `X-Agent-Token` 密钥 |
| `RULEGUARD_GROUP` | `prod-core` | 所属节点分组标识（`slug`） |
| `RULEGUARD_CANARY` | `false` | 首次注册时是否自动标记为分组默认灰度节点 |
| `RULEGUARD_HOSTNAME` | 系统主机名 | 显式覆盖节点展示主机名（集群内唯一） |
| `RULEGUARD_IP` | 自动探测内网出向 IP | 显式覆盖上报给控制面的节点内网 IP |
| `ARKIME_NODE` | `arkime-<hostname>` | 关联展示的 Arkime 节点名称 |
| `SURICATA_BIN` | `suricata` | `suricata` 可执行文件路径 |
| `SURICATASC_BIN` | `suricatasc` | `suricatasc` 可执行文件路径 |
| `SURICATA_YAML` | `/etc/suricata/suricata.yaml` | Suricata 主配置文件路径（供 `-T` 预检使用） |
| `SURICATA_RULES_PATH` | `/var/lib/suricata/rules/suricata.rules` | 单文件规则写入路径（同目录原子替换） |
| `SURICATA_SOCKET` | `/var/run/suricata/suricata-command.socket` | `suricatasc` Unix Socket 路径 |
| `RULEGUARD_STATE_DIR` | `/var/lib/ruleguard` | 本地 `state.json`、`staging/`、`backups/` 存储目录 |
| `RULEGUARD_BACKUP_KEEP` | `10` | 每次更新前自动保留的规则文件历史备份份数 |
| `RULEGUARD_HEARTBEAT_SEC` | `30` | 心跳与规则版本追赶检查周期（秒，最低 `5`） |
| `RULEGUARD_RELOAD_TIMEOUT` | `45` | `ruleset-reload-nonblocking` 轮询完成超时上限（秒） |
| `RULEGUARD_INSECURE_TLS` | `false` | 控制面使用内网自签名 HTTPS 证书时可设为 `true` |

---

## 四、日常运维与安全管理

### 1. 节点部署自检与日志观察

```bash
# 运行完整环境与连通性自检（Python、Token、Suricata 版本、Socket、Control Plane /api/agent/ping）
bash -c 'set -a && source /etc/ruleguard/agent.env && /usr/bin/python3 /usr/local/bin/ruleguard-agent.py --check'

# 实时查看 Agent 日志
journalctl -u ruleguard-agent -f

# 单次手动注册并执行一轮心跳追赶后退出
bash -c 'set -a && source /etc/ruleguard/agent.env && /usr/bin/python3 /usr/local/bin/ruleguard-agent.py --once'
```

### 2. 接入密钥（`X-Agent-Token`）轮换

- **数据库托管模式（未配置 `RULEGUARD_AGENT_TOKEN` 环境变量）：**
  在 Web UI「部署 Python3 Agent」弹窗顶部点击 **轮换密钥** 并确认；旧密钥立即失效，控制面内置本地测试节点会自动重启并用新密钥重连，远端生产节点需同步更新 `/etc/ruleguard/agent.env` 后执行 `systemctl restart ruleguard-agent`。
- **环境变量托管模式（配置了 `RULEGUARD_AGENT_TOKEN`）：**
  直接修改控制面与节点 `agent.env` 中的密钥并依次重启服务即可。

### 3. 本地测试桩控制与数据重置

本地 3 节点演示测试完全运行真实的 `agent/ruleguard-agent.py` 进程，数据隔离在 `data/local-nodes/<hostname>/`：
- 如需恢复空白初始状态（仅保留规则源和默认分组定义）：
  ```bash
  rm -rf data/ruleguard.sqlite* data/snapshots/* data/local-nodes
  ```
- 如需在生产环境中彻底禁用本地 3 节点测试进程，设置环境变量 `RULEGUARD_DISABLE_LOCAL_AGENTS=true`。

---

## 五、常见故障排查

| 现象 | 排查要点与处理方式 |
| --- | --- |
| Agent 日志报 `HTTP 401` | 检查 `/etc/ruleguard/agent.env` 的 `RULEGUARD_TOKEN` 是否与控制面当前有效密钥一致；注意环境变量 `RULEGUARD_AGENT_TOKEN` 优先级高于 SQLite。 |
| 节点状态显示 `离线（心跳超时）` | 控制面每 20 秒检查一次心跳，超过 90 秒无上报即标为离线。检查探针网络连通性、`systemctl status ruleguard-agent` 与 `journalctl -u ruleguard-agent`。 |
| 节点状态为 `心跳在线` 但未 `SSE 直连` | 若经由 Nginx/LB 反代，确认已开启 `proxy_buffering off` 与较长的 `proxy_read_timeout`。即使 SSE 断开，Agent 仍会在下次心跳时自动追赶（Catch-up）同步缺失版本。 |
| 灰度阶段报 `suricata -T 预检失败` | 检查错误明细中的变量（如 `$HOME_NET` / `$HTTP_PORTS`）是否在目标节点 `/etc/suricata/suricata.yaml` 中定义；预检拦截不会覆盖线上正在运行的 `suricata.rules`。 |
| 节点重载异常触发自动回滚 | Agent 在 `suricatasc` 返回失败、超时或 `rules_failed > 0` 时，会自动从 `/var/lib/ruleguard/backups/` 恢复上一份有效规则并重新热加载，可在 UI 节点“日志”及发布任务明细中查看失败规则内容。 |
