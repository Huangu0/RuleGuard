import { spawn, type ChildProcess } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { getAgentAuthTokenInfo } from './db.ts';

export interface LocalAgentProfile {
  hostname: string;
  ip: string;
  groupSlug: string;
  isCanary: boolean;
  arkimeNode: string;
}

export const LOCAL_TEST_NODES: LocalAgentProfile[] = [
  {
    hostname: 'local-sensor-01',
    ip: '127.0.1.11',
    groupSlug: 'prod-core',
    isCanary: true,
    arkimeNode: 'arkime-local-01',
  },
  {
    hostname: 'local-sensor-02',
    ip: '127.0.1.12',
    groupSlug: 'prod-core',
    isCanary: false,
    arkimeNode: 'arkime-local-02',
  },
  {
    hostname: 'local-sensor-03',
    ip: '127.0.1.21',
    groupSlug: 'dmz-edge',
    isCanary: true,
    arkimeNode: 'arkime-local-03',
  },
];

const LOCAL_NODES_ROOT = path.resolve(process.cwd(), 'data', 'local-nodes');
const AGENT_SCRIPT = path.resolve(process.cwd(), 'agent', 'ruleguard-agent.py');
const SURICATA_SHIM = path.resolve(process.cwd(), 'scripts', 'suricata-local');
const SURICATASC_SHIM = path.resolve(process.cwd(), 'scripts', 'suricatasc-local');

const runningProcesses = new Map<string, ChildProcess>();

function ensureExecutable(filePath: string): void {
  try {
    fs.chmodSync(filePath, 0o755);
  } catch {
    // ignore chmod errors on read-only FS
  }
}

function getNodeDir(hostname: string): string {
  const safeName = hostname.replace(/[^a-zA-Z0-9._-]/g, '');
  const resolved = path.resolve(LOCAL_NODES_ROOT, safeName);
  if (!resolved.startsWith(LOCAL_NODES_ROOT + path.sep)) {
    throw new Error('Invalid local node hostname');
  }
  return resolved;
}

export function getLocalNodeRuntimeInfo(hostname: string): {
  is_local_managed: boolean;
  pid: number | null;
  rules_path: string;
  log_tail: string[];
  rules_file_bytes: number;
} | null {
  const profile = LOCAL_TEST_NODES.find((p) => p.hostname === hostname);
  if (!profile) return null;

  const nodeDir = getNodeDir(hostname);
  const rulesPath = path.join(nodeDir, 'rules', 'suricata.rules');
  const logPath = path.join(nodeDir, 'logs', 'agent.log');
  const proc = runningProcesses.get(hostname);

  let logTail: string[] = [];
  if (fs.existsSync(logPath)) {
    const raw = fs.readFileSync(logPath, 'utf-8');
    logTail = raw.trim().split('\n').slice(-40);
  }

  const rulesBytes = fs.existsSync(rulesPath) ? fs.statSync(rulesPath).size : 0;

  return {
    is_local_managed: true,
    pid: proc && proc.exitCode === null ? proc.pid ?? null : null,
    rules_path: rulesPath,
    log_tail: logTail,
    rules_file_bytes: rulesBytes,
  };
}

function spawnOneLocalAgent(profile: LocalAgentProfile, controlPlaneUrl: string): void {
  const nodeDir = getNodeDir(profile.hostname);
  const etcDir = path.join(nodeDir, 'etc');
  const rulesDir = path.join(nodeDir, 'rules');
  const runDir = path.join(nodeDir, 'run');
  const stateDir = path.join(nodeDir, 'state');
  const logsDir = path.join(nodeDir, 'logs');

  for (const dir of [etcDir, rulesDir, runDir, stateDir, logsDir]) {
    fs.mkdirSync(dir, { recursive: true });
  }

  const yamlPath = path.join(etcDir, 'suricata.yaml');
  if (!fs.existsSync(yamlPath)) {
    fs.writeFileSync(
      yamlPath,
      `%YAML 1.1\n---\n# Local Suricata 7 test config for ${profile.hostname}\ndefault-rule-path: ${rulesDir}\nrule-files:\n  - suricata.rules\n`,
      'utf-8'
    );
  }

  const rulesPath = path.join(rulesDir, 'suricata.rules');
  if (!fs.existsSync(rulesPath)) {
    fs.writeFileSync(rulesPath, `# Initial empty rules file for ${profile.hostname}\n`, 'utf-8');
  }

  const socketPath = path.join(runDir, 'suricata-command.socket');
  const logPath = path.join(logsDir, 'agent.log');
  const logStream = fs.createWriteStream(logPath, { flags: 'a' });

  const { token } = getAgentAuthTokenInfo();

  const child = spawn('python3', ['-u', AGENT_SCRIPT], {
    stdio: ['ignore', 'pipe', 'pipe'],
    env: {
      ...process.env,
      RULEGUARD_URL: controlPlaneUrl,
      RULEGUARD_TOKEN: token,
      RULEGUARD_GROUP: profile.groupSlug,
      RULEGUARD_HOSTNAME: profile.hostname,
      RULEGUARD_IP: profile.ip,
      RULEGUARD_CANARY: profile.isCanary ? 'true' : 'false',
      ARKIME_NODE: profile.arkimeNode,
      SURICATA_BIN: SURICATA_SHIM,
      SURICATASC_BIN: SURICATASC_SHIM,
      SURICATA_YAML: yamlPath,
      SURICATA_RULES_PATH: rulesPath,
      SURICATA_SOCKET: socketPath,
      RULEGUARD_STATE_DIR: stateDir,
      RULEGUARD_HEARTBEAT_SEC: '15',
    },
  });

  child.stdout?.pipe(logStream);
  child.stderr?.pipe(logStream);

  child.on('exit', (code, sig) => {
    logStream.end();
    if (runningProcesses.get(profile.hostname) === child) {
      runningProcesses.delete(profile.hostname);
    }
    if (code !== 0 && sig !== 'SIGTERM' && sig !== 'SIGINT') {
      console.warn(`[LocalAgents] ${profile.hostname} exited (code=${code}, sig=${sig})`);
    }
  });

  runningProcesses.set(profile.hostname, child);
}

export function startLocalTestAgents(port = 3000): void {
  if (process.env.RULEGUARD_DISABLE_LOCAL_AGENTS === 'true') {
    return;
  }

  ensureExecutable(AGENT_SCRIPT);
  ensureExecutable(SURICATA_SHIM);
  ensureExecutable(SURICATASC_SHIM);

  const controlPlaneUrl = `http://127.0.0.1:${port}`;
  for (const profile of LOCAL_TEST_NODES) {
    const existing = runningProcesses.get(profile.hostname);
    if (existing && existing.exitCode === null) continue;
    spawnOneLocalAgent(profile, controlPlaneUrl);
  }
  console.log(
    `[LocalAgents] Spawned ${LOCAL_TEST_NODES.length} real Python 3 Agent processes (${LOCAL_TEST_NODES.map((n) => n.hostname).join(', ')})`
  );
}

export function stopLocalTestAgents(): void {
  for (const [hostname, child] of runningProcesses.entries()) {
    try {
      child.kill('SIGTERM');
    } catch {
      // ignore
    }
    runningProcesses.delete(hostname);
  }
}

export function restartLocalTestAgents(port = 3000): void {
  stopLocalTestAgents();
  setTimeout(() => startLocalTestAgents(port), 300);
}
