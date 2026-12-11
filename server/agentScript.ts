import fs from 'node:fs';
import path from 'node:path';

export const AGENT_VERSION = '1.2.0';
const AGENT_SOURCE_PATH = path.resolve(process.cwd(), 'agent', 'ruleguard-agent.py');

export function sanitizeGroupSlug(slug: string): string {
  const cleaned = slug.trim();
  if (!/^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$/.test(cleaned)) {
    throw new Error('Invalid group_slug format');
  }
  return cleaned;
}

export function sanitizeControlPlaneUrl(rawUrl: string): string {
  const parsed = new URL(rawUrl);
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error('Invalid control plane URL scheme');
  }
  return parsed.origin;
}

export function sanitizeToken(token: string): string {
  const cleaned = token.trim();
  if (!/^[a-zA-Z0-9_.:=+/@-]{1,256}$/.test(cleaned)) {
    throw new Error('Invalid agent token format');
  }
  return cleaned;
}

export function readPythonAgentSource(): string {
  return fs.readFileSync(AGENT_SOURCE_PATH, 'utf-8');
}

export function generateAgentEnvFile(
  controlPlaneUrl: string,
  groupSlug: string,
  agentToken: string,
  options?: {
    isCanary?: boolean;
    suricataYaml?: string;
    rulesPath?: string;
    socketPath?: string;
  }
): string {
  const safeUrl = sanitizeControlPlaneUrl(controlPlaneUrl);
  const safeGroup = sanitizeGroupSlug(groupSlug);
  const safeToken = sanitizeToken(agentToken);
  const isCanary = options?.isCanary ? 'true' : 'false';
  const suriYaml = options?.suricataYaml || '/etc/suricata/suricata.yaml';
  const rulesPath = options?.rulesPath || '/var/lib/suricata/rules/suricata.rules';
  const socketPath = options?.socketPath || '/var/run/suricata/suricata-command.socket';

  return `# RuleGuard Agent Configuration (chmod 600 /etc/ruleguard/agent.env)
RULEGUARD_URL=${safeUrl}
RULEGUARD_TOKEN=${safeToken}
RULEGUARD_GROUP=${safeGroup}
RULEGUARD_CANARY=${isCanary}

# Suricata 7.x Single-File Rules & Unix Socket
SURICATA_YAML=${suriYaml}
SURICATA_RULES_PATH=${rulesPath}
SURICATA_SOCKET=${socketPath}

# Reliability & Retention
RULEGUARD_HEARTBEAT_SEC=30
RULEGUARD_RELOAD_TIMEOUT=45
RULEGUARD_BACKUP_KEEP=10
# RULEGUARD_INSECURE_TLS=false
# ARKIME_NODE=arkime-custom-name
`;
}

export function generateSystemdUnit(): string {
  return `[Unit]
Description=RuleGuard Suricata 7 Single-File Rule Sync Agent (v${AGENT_VERSION})
After=network-online.target suricata.service
Wants=network-online.target

[Service]
Type=simple
User=root
EnvironmentFile=/etc/ruleguard/agent.env
ExecStart=/usr/bin/python3 /usr/local/bin/ruleguard-agent.py
Restart=always
RestartSec=5
StandardOutput=journal
StandardError=journal
NoNewPrivileges=false

[Install]
WantedBy=multi-user.target
`;
}

export function generateInstallShellScript(
  controlPlaneUrl: string,
  groupSlug: string,
  agentToken: string,
  isCanary = false
): string {
  const safeUrl = sanitizeControlPlaneUrl(controlPlaneUrl);
  const safeGroup = sanitizeGroupSlug(groupSlug);
  const safeToken = sanitizeToken(agentToken);
  const envContent = generateAgentEnvFile(safeUrl, safeGroup, safeToken, { isCanary });
  const unitContent = generateSystemdUnit();

  return `#!/usr/bin/env bash
set -euo pipefail

# RuleGuard Suricata 7 Agent One-Click Installer (v${AGENT_VERSION})
# Target group: ${safeGroup}

if [[ "\${EUID}" -ne 0 ]]; then
  echo "[RuleGuard] 请使用 root 或 sudo 权限运行此安装脚本" >&2
  exit 1
fi

if ! command -v python3 >/dev/null 2>&1; then
  echo "[RuleGuard] 未找到 python3，请先安装 Python 3.8+" >&2
  exit 1
fi

echo "[1/5] 创建运行目录 (/etc/ruleguard, /var/lib/ruleguard)..."
mkdir -p /etc/ruleguard /var/lib/ruleguard/staging /var/lib/ruleguard/backups
chmod 700 /etc/ruleguard

echo "[2/5] 从控制面下载 ruleguard-agent.py (v${AGENT_VERSION})..."
curl -fsSL -H "X-Agent-Token: ${safeToken}" \\
  "${safeUrl}/api/agent/download/agent.py" \\
  -o /usr/local/bin/ruleguard-agent.py
chmod 755 /usr/local/bin/ruleguard-agent.py

echo "[3/5] 写入配置文件 /etc/ruleguard/agent.env (权限 600)..."
cat <<'EOF_ENV' >/etc/ruleguard/agent.env
${envContent.trimEnd()}
EOF_ENV
chmod 600 /etc/ruleguard/agent.env

echo "[4/5] 注册并启动 systemd 服务 ruleguard-agent.service..."
cat <<'EOF_UNIT' >/etc/systemd/system/ruleguard-agent.service
${unitContent.trimEnd()}
EOF_UNIT
chmod 644 /etc/systemd/system/ruleguard-agent.service

systemctl daemon-reload
systemctl enable --now ruleguard-agent.service

echo "[5/5] 执行环境与连通性自检..."
set -a
source /etc/ruleguard/agent.env
set +a
/usr/bin/python3 /usr/local/bin/ruleguard-agent.py --check || true

echo ""
echo "[RuleGuard] 部署完成！常用运维命令："
echo "  查看服务状态: systemctl status ruleguard-agent"
echo "  实时查看日志: journalctl -u ruleguard-agent -f"
echo "  重新运行自检: bash -c 'set -a && source /etc/ruleguard/agent.env && /usr/bin/python3 /usr/local/bin/ruleguard-agent.py --check'"
`;
}

export function generateOneClickCommand(
  controlPlaneUrl: string,
  groupSlug: string,
  agentToken: string,
  isCanary = false
): string {
  const safeUrl = sanitizeControlPlaneUrl(controlPlaneUrl);
  const safeGroup = sanitizeGroupSlug(groupSlug);
  const safeToken = sanitizeToken(agentToken);
  const qs = isCanary ? `group=${safeGroup}&canary=true` : `group=${safeGroup}`;
  return `curl -fsSL -H "X-Agent-Token: ${safeToken}" "${safeUrl}/api/agent/install.sh?${qs}" | sudo bash`;
}
