import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import express from 'express';
import { createServer as createViteServer } from 'vite';
import type {
  DiffChangeItem,
  NodeTaskStage,
  ReleaseDiffSummary,
  ReleaseMode,
  ReleaseStatus,
} from './src/types/ruleguard.ts';
import {
  db,
  getAgentAuthTokenInfo,
  incrementPendingChanges,
  initSchema,
  mapAuditLog,
  mapCustomRule,
  mapNodeGroup,
  mapRelease,
  mapReleaseTask,
  mapRuleItem,
  mapRuleOverride,
  mapRuleSource,
  mapSensorNode,
  rotateAgentAuthToken,
  seedIfEmpty,
  SNAPSHOT_DIR,
  uid,
  writeAuditLog,
} from './server/db.ts';
import { PHASE2_WAF_CAPABILITIES } from './server/engine/adapter.ts';
import {
  applyOverridesToRule,
  HOST_HAS_SURICATA,
  HOST_HAS_SURICATA_UPDATE,
  parseSuricataRuleLine,
  suricataAdapter,
} from './server/engine/suricata.ts';
import { applyStructuredPatch } from './src/lib/suricataParser.ts';
import {
  getLocalNodeRuntimeInfo,
  restartLocalTestAgents,
  startLocalTestAgents,
  stopLocalTestAgents,
} from './server/localAgents.ts';
import {
  AGENT_VERSION,
  generateAgentEnvFile,
  generateInstallShellScript,
  generateOneClickCommand,
  generateSystemdUnit,
  readPythonAgentSource,
  sanitizeGroupSlug,
} from './server/agentScript.ts';

// Initialize SQLite database & seed realistic Suricata 7 cluster
initSchema();
seedIfEmpty();

const app = express();
app.use(express.json({ limit: '10mb' }));

// ============================================================================
// Real-Time SSE Channels (Web UI + Connected Node Agents)
// ============================================================================
const uiClients = new Set<express.Response>();
const agentStreams = new Map<string, Set<express.Response>>();

function broadcastUI(event: string, data: unknown): void {
  const payload = `event: ${event}\ndata: ${JSON.stringify(data)}\n\n`;
  for (const res of uiClients) {
    try {
      res.write(payload);
    } catch {
      uiClients.delete(res);
    }
  }
}

function pushToAgent(nodeId: string, payload: Record<string, unknown>): boolean {
  const streams = agentStreams.get(nodeId);
  if (!streams || streams.size === 0) return false;
  const line = `data: ${JSON.stringify(payload)}\n\n`;
  let delivered = false;
  for (const res of streams) {
    try {
      res.write(line);
      delivered = true;
    } catch {
      streams.delete(res);
    }
  }
  return delivered;
}

// Periodic SSE keepalive ping + real Agent offline watchdog (>90s without heartbeat)
setInterval(() => {
  for (const res of uiClients) {
    try {
      res.write(': ping\n\n');
    } catch {
      uiClients.delete(res);
    }
  }
  for (const [nodeId, streams] of agentStreams.entries()) {
    for (const res of streams) {
      try {
        res.write(': ping\n\n');
      } catch {
        streams.delete(res);
      }
    }
    if (streams.size === 0) {
      agentStreams.delete(nodeId);
    }
  }

  // Mark real (non-simulated) nodes offline if heartbeat exceeds 90s threshold
  const cutoffIso = new Date(Date.now() - 90_000).toISOString();
  const staleNodes = db
    .prepare(
      `SELECT id, hostname, ip FROM sensor_nodes
       WHERE is_simulated = 0 AND status != 'offline' AND last_heartbeat_at < ?`
    )
    .all(cutoffIso) as Array<{ id: string; hostname: string; ip: string }>;

  if (staleNodes.length > 0) {
    const markOffline = db.prepare(`UPDATE sensor_nodes SET status = 'offline' WHERE id = ?`);
    for (const stale of staleNodes) {
      markOffline.run(stale.id);
      writeAuditLog({
        action: 'agent.offline',
        target_type: 'node',
        target_id: stale.id,
        target_name: stale.hostname,
        summary: `探针节点 ${stale.hostname} (${stale.ip}) 超过 90 秒未上报心跳，自动标记为离线`,
        status: 'failed',
      });
    }
    broadcastUI('node_updated', { stale_count: staleNodes.length });
  }
}, 20000);

// Constant-time Agent Token verification middleware
function extractAgentToken(req: express.Request): string {
  const headerToken = req.header('x-agent-token');
  if (headerToken) return headerToken.trim();
  const auth = req.header('authorization') || '';
  if (auth.toLowerCase().startsWith('bearer ')) {
    return auth.slice(7).trim();
  }
  return '';
}

function timingSafeTokenMatch(provided: string, expected: string): boolean {
  if (!provided || !expected) return false;
  const a = crypto.createHash('sha256').update(provided).digest();
  const b = crypto.createHash('sha256').update(expected).digest();
  return crypto.timingSafeEqual(a, b);
}

function requireAgentAuth(req: express.Request, res: express.Response, next: express.NextFunction): void {
  const provided = extractAgentToken(req);
  const { token: expected } = getAgentAuthTokenInfo();
  if (!timingSafeTokenMatch(provided, expected)) {
    res.status(401).json({ error: 'Invalid or missing X-Agent-Token' });
    return;
  }
  next();
}

function resolveControlPlaneBaseUrl(req: express.Request): string {
  const configured = (process.env.APP_URL || '').trim();
  if (configured && /^https?:\/\//i.test(configured)) {
    return configured.replace(/\/+$/, '');
  }
  const protoHeader = req.headers['x-forwarded-proto'];
  const proto = Array.isArray(protoHeader) ? protoHeader[0] : protoHeader || req.protocol || 'http';
  const hostHeader = req.headers['x-forwarded-host'];
  const host = (Array.isArray(hostHeader) ? hostHeader[0] : hostHeader) || req.get('host') || '127.0.0.1:3000';
  return `${proto}://${host}`;
}

// ============================================================================
// Helper Queries for Compilation & Diff
// ============================================================================
function getGroupCompileContext(groupId: string) {
  const groupRow = db.prepare('SELECT * FROM node_groups WHERE id = ?').get(groupId) as Record<string, unknown> | undefined;
  if (!groupRow) return null;
  const group = mapNodeGroup(groupRow);

  const sources = (db.prepare('SELECT * FROM rule_sources ORDER BY name').all() as Record<string, unknown>[]).map(mapRuleSource);
  const sourceRules = (
    db
      .prepare(
        `SELECT r.*, s.name as source_name
         FROM rule_items r
         LEFT JOIN rule_sources s ON r.source_id = s.id
         ORDER BY r.sid ASC`
      )
      .all() as Record<string, unknown>[]
  ).map(mapRuleItem);

  const overrides = (
    db
      .prepare(
        `SELECT o.*, g.name as group_name
         FROM rule_overrides o
         LEFT JOIN node_groups g ON o.group_id = g.id
         WHERE o.group_id IS NULL OR o.group_id = ?
         ORDER BY o.created_at ASC`
      )
      .all(groupId) as Record<string, unknown>[]
  ).map(mapRuleOverride);

  const customRules = (
    db
      .prepare(
        `SELECT c.*, g.name as group_name
         FROM custom_rules c
         LEFT JOIN node_groups g ON c.group_id = g.id
         WHERE c.group_id IS NULL OR c.group_id = ?
         ORDER BY c.sid ASC`
      )
      .all(groupId) as Record<string, unknown>[]
  ).map(mapCustomRule);

  return { group, sources, sourceRules, overrides, customRules };
}

function parseSnapshotToRuleMap(artifactPath: string): Map<number, { msg: string; rule: string; enabled: boolean }> {
  const result = new Map<number, { msg: string; rule: string; enabled: boolean }>();
  if (!artifactPath || !fs.existsSync(artifactPath)) return result;
  const raw = fs.readFileSync(artifactPath, 'utf-8');
  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    const isCommentedRule = /^#\s*(alert|drop|pass|reject)\s+/i.test(trimmed);
    const body = isCommentedRule ? trimmed.replace(/^#\s*/, '') : trimmed;
    if (body.startsWith('#')) continue;
    const { parsed } = parseSuricataRuleLine(body, 1);
    if (parsed && parsed.sid !== undefined) {
      result.set(parsed.sid, {
        msg: parsed.msg || `SID ${parsed.sid}`,
        rule: trimmed,
        enabled: !isCommentedRule,
      });
    }
  }
  return result;
}

function computeRuleDiff(
  prevMap: Map<number, { msg: string; rule: string; enabled: boolean }>,
  nextMap: Map<number, { msg: string; rule: string; enabled: boolean }>
): ReleaseDiffSummary {
  let added = 0;
  let removed = 0;
  let modified = 0;
  let disabled = 0;
  const items: DiffChangeItem[] = [];

  for (const [sid, nextVal] of nextMap.entries()) {
    const prevVal = prevMap.get(sid);
    if (!prevVal) {
      if (nextVal.enabled) {
        added++;
        items.push({ sid, msg: nextVal.msg, change_type: 'added', after: nextVal.rule });
      } else {
        disabled++;
        items.push({ sid, msg: nextVal.msg, change_type: 'disabled', after: nextVal.rule });
      }
    } else if (prevVal.enabled && !nextVal.enabled) {
      disabled++;
      items.push({ sid, msg: nextVal.msg, change_type: 'disabled', before: prevVal.rule, after: nextVal.rule });
    } else if (!prevVal.enabled && nextVal.enabled) {
      added++;
      items.push({ sid, msg: nextVal.msg, change_type: 'added', before: prevVal.rule, after: nextVal.rule });
    } else if (prevVal.rule !== nextVal.rule) {
      modified++;
      items.push({ sid, msg: nextVal.msg, change_type: 'modified', before: prevVal.rule, after: nextVal.rule });
    }
  }

  for (const [sid, prevVal] of prevMap.entries()) {
    if (!nextMap.has(sid) && prevVal.enabled) {
      removed++;
      items.push({ sid, msg: prevVal.msg, change_type: 'removed', before: prevVal.rule });
    }
  }

  return { added, removed, modified, disabled, items: items.slice(0, 60) };
}

function nextVersionForGroup(groupId: string): string {
  const today = new Date().toISOString().slice(0, 10).replace(/-/g, '.');
  const countRow = db
    .prepare(`SELECT COUNT(*) as cnt FROM releases WHERE group_id = ? AND version LIKE ?`)
    .get(groupId, `v${today}-%`) as { cnt: number };
  const seq = String(countRow.cnt + 1).padStart(3, '0');
  return `v${today}-${seq}`;
}

function getAllSidMaps(excludeCustomId?: string) {
  const sourceRows = db
    .prepare(
      `SELECT r.sid, s.name as source_name
       FROM rule_items r
       LEFT JOIN rule_sources s ON r.source_id = s.id`
    )
    .all() as Array<{ sid: number; source_name: string }>;
  const sourceMap = new Map<number, string>();
  for (const row of sourceRows) {
    sourceMap.set(row.sid, row.source_name || '开源规则库');
  }

  const customRows = db.prepare(`SELECT id, sid, name FROM custom_rules`).all() as Array<{
    id: string;
    sid: number;
    name: string;
  }>;
  const customMap = new Map<number, string>();
  for (const row of customRows) {
    if (excludeCustomId && row.id === excludeCustomId) continue;
    customMap.set(row.sid, row.name);
  }
  return { sourceMap, customMap };
}

// ============================================================================
// Release Orchestrator (Dispatches to Real Connected Agents + Simulated Nodes)
// ============================================================================
function updateReleaseStatusFromTasks(releaseId: string): void {
  const relRow = db.prepare('SELECT * FROM releases WHERE id = ?').get(releaseId) as Record<string, unknown> | undefined;
  if (!relRow) return;

  const tasks = (
    db.prepare('SELECT * FROM release_node_tasks WHERE release_id = ?').all(releaseId) as Record<string, unknown>[]
  ).map(mapReleaseTask);

  const mode = relRow.mode as ReleaseMode;
  const currentStatus = relRow.status as ReleaseStatus;

  if (mode === 'canary' && (currentStatus === 'canary_running' || currentStatus === 'validated')) {
    const canaryTasks = tasks.filter((t) => t.batch === 'canary');
    if (canaryTasks.length === 0) return;

    const anyFailed = canaryTasks.some((t) => t.stage === 'failed');
    const allDone = canaryTasks.every((t) => t.stage === 'succeeded' || t.stage === 'failed');

    if (allDone) {
      if (anyFailed) {
        db.prepare(`UPDATE releases SET status = 'canary_failed' WHERE id = ?`).run(releaseId);
        writeAuditLog({
          action: 'release.canary_failed',
          target_type: 'release',
          target_id: releaseId,
          target_name: String(relRow.version),
          summary: `灰度节点校验或热重载失败，系统已自动阻断全量推进，等待排查或一键回滚`,
          status: 'failed',
        });
      } else {
        db.prepare(`UPDATE releases SET status = 'canary_verified' WHERE id = ?`).run(releaseId);
        writeAuditLog({
          action: 'release.canary_verified',
          target_type: 'release',
          target_id: releaseId,
          target_name: String(relRow.version),
          summary: `灰度批次 ${canaryTasks.length} 台节点全部热加载生效（rules_failed = 0），已解锁全量推进`,
        });
      }
      broadcastUI('release_updated', { release_id: releaseId });
    }
    return;
  }

  // Full rollout check
  const activeTasks = tasks.filter((t) => t.stage !== 'skipped');
  if (activeTasks.length === 0) return;

  const allDone = activeTasks.every((t) => t.stage === 'succeeded' || t.stage === 'failed');
  if (allDone) {
    const anyFailed = activeTasks.some((t) => t.stage === 'failed');
    const finalStatus: ReleaseStatus = anyFailed ? 'failed' : 'completed';
    const nowIso = new Date().toISOString();

    db.prepare(`UPDATE releases SET status = ?, completed_at = ? WHERE id = ?`).run(finalStatus, nowIso, releaseId);

    if (!anyFailed) {
      db.prepare(
        `UPDATE node_groups SET active_release_id = ?, canary_release_id = NULL, pending_changes = 0 WHERE id = ?`
      ).run(releaseId, relRow.group_id);

      writeAuditLog({
        action: 'release.complete',
        target_type: 'release',
        target_id: releaseId,
        target_name: String(relRow.version),
        summary: `全量发布完成：${activeTasks.length} 台节点均通过 suricatasc 热重载生效，失败规则数 0`,
      });
    } else {
      writeAuditLog({
        action: 'release.failed',
        target_type: 'release',
        target_id: releaseId,
        target_name: String(relRow.version),
        summary: `发布存在异常节点，部分节点热加载失败，请查看节点明细或执行一键回滚`,
        status: 'failed',
      });
    }
    broadcastUI('release_updated', { release_id: releaseId });
  }
}

function dispatchTasksToNodes(
  releaseId: string,
  version: string,
  sha256: string,
  totalRules: number,
  targetTaskIds: string[],
  simulateCanaryFailure = false
): void {
  const placeholders = targetTaskIds.map(() => '?').join(',');
  const tasks = db
    .prepare(`SELECT t.*, n.is_simulated FROM release_node_tasks t JOIN sensor_nodes n ON t.node_id = n.id WHERE t.id IN (${placeholders})`)
    .all(...targetTaskIds) as Array<Record<string, unknown>>;

  tasks.forEach((task, idx) => {
    const taskId = String(task.id);
    const nodeId = String(task.node_id);
    const isSimulated = Boolean(task.is_simulated);

    // Push live SSE instruction if a real Agent is connected
    const pushed = pushToAgent(nodeId, {
      type: 'release_deploy',
      release_id: releaseId,
      version,
      sha256,
    });

    if (pushed || !isSimulated) {
      return;
    }

    // Realistic multi-stage execution for seeded demo nodes
    const shouldFail = simulateCanaryFailure && idx === 0;
    const baseDelay = 350 + idx * 240;

    const stages: Array<{ stage: NodeTaskStage; delay: number }> = shouldFail
      ? [
          { stage: 'downloading', delay: baseDelay },
          { stage: 'precheck', delay: baseDelay + 600 },
          { stage: 'failed', delay: baseDelay + 1250 },
        ]
      : [
          { stage: 'downloading', delay: baseDelay },
          { stage: 'precheck', delay: baseDelay + 550 },
          { stage: 'reloading', delay: baseDelay + 1150 },
          { stage: 'succeeded', delay: baseDelay + 1850 },
        ];

    for (const step of stages) {
      setTimeout(() => {
        const nowIso = new Date().toISOString();
        if (step.stage === 'succeeded') {
          const reloadMs = 310 + Math.floor(Math.random() * 190);
          db.prepare(
            `UPDATE release_node_tasks
             SET stage = 'succeeded', rules_loaded = ?, rules_failed = 0, reload_duration_ms = ?, error_message = NULL, updated_at = ?
             WHERE id = ?`
          ).run(totalRules, reloadMs, nowIso, taskId);

          db.prepare(
            `UPDATE sensor_nodes
             SET current_release_id = ?, current_version = ?, rules_loaded = ?, rules_failed = 0, failed_rule_details_json = '[]',
                 reload_duration_ms = ?, last_reload_at = ?, last_heartbeat_at = ?, status = 'online'
             WHERE id = ?`
          ).run(releaseId, version, totalRules, reloadMs, nowIso, nowIso, nodeId);
        } else if (step.stage === 'failed') {
          const errMsg = 'suricata -T 沙箱预检失败: 模拟灰度演练拦截 — 变量 $INTERNAL_DB 未在节点 suricata.yaml 中定义（保留旧规则集运行）';
          db.prepare(
            `UPDATE release_node_tasks
             SET stage = 'failed', rules_loaded = 0, rules_failed = 1, error_message = ?, updated_at = ?
             WHERE id = ?`
          ).run(errMsg, nowIso, taskId);

          db.prepare(
            `UPDATE sensor_nodes
             SET status = 'degraded', failed_rule_details_json = ?, last_heartbeat_at = ?
             WHERE id = ?`
          ).run(JSON.stringify([errMsg]), nowIso, nodeId);
        } else {
          db.prepare(`UPDATE release_node_tasks SET stage = ?, updated_at = ? WHERE id = ?`).run(step.stage, nowIso, taskId);
        }

        broadcastUI('task_stage', { release_id: releaseId, node_id: nodeId, stage: step.stage });
        if (step.stage === 'succeeded' || step.stage === 'failed') {
          updateReleaseStatusFromTasks(releaseId);
        }
      }, step.delay);
    }
  });
}

// ============================================================================
// API Routes
// ============================================================================

// Live UI SSE Stream
app.get('/api/events', (req, res) => {
  res.setHeader('Content-Type', 'text/event-stream');
  res.setHeader('Cache-Control', 'no-cache');
  res.setHeader('Connection', 'keep-alive');
  res.flushHeaders?.();
  res.write(`event: connected\ndata: ${JSON.stringify({ ts: new Date().toISOString() })}\n\n`);
  uiClients.add(res);
  req.on('close', () => uiClients.delete(res));
});

// Overview & Engine Registry
app.get('/api/overview', (_req, res) => {
  const nodes = (db.prepare('SELECT * FROM sensor_nodes').all() as Record<string, unknown>[]).map(mapSensorNode);
  const groups = (db.prepare('SELECT * FROM node_groups').all() as Record<string, unknown>[]).map(mapNodeGroup);
  const sources = (db.prepare('SELECT * FROM rule_sources').all() as Record<string, unknown>[]).map(mapRuleSource);
  const overrideCnt = (db.prepare('SELECT COUNT(*) as cnt FROM rule_overrides WHERE enabled = 1').get() as { cnt: number }).cnt;
  const customCnt = (db.prepare('SELECT COUNT(*) as cnt FROM custom_rules WHERE enabled = 1').get() as { cnt: number }).cnt;
  const activeCanary = (
    db
      .prepare(`SELECT COUNT(*) as cnt FROM releases WHERE status IN ('canary_running', 'canary_verified', 'canary_failed')`)
      .get() as { cnt: number }
  ).cnt;

  res.json({
    total_nodes: nodes.length,
    online_nodes: nodes.filter((n) => n.status === 'online').length,
    degraded_nodes: nodes.filter((n) => n.status === 'degraded').length,
    offline_nodes: nodes.filter((n) => n.status === 'offline').length,
    total_groups: groups.length,
    total_sources: sources.length,
    enabled_sources: sources.filter((s) => s.enabled).length,
    total_source_rules: sources.reduce((acc, s) => acc + s.rule_count, 0),
    total_overrides: overrideCnt,
    total_custom_rules: customCnt,
    active_canary_releases: activeCanary,
    total_failed_rules_across_cluster: nodes.reduce((acc, n) => acc + n.rules_failed, 0),
    pending_groups_count: groups.filter((g) => g.pending_changes > 0).length,
    host_has_suricata_bin: HOST_HAS_SURICATA,
    host_has_suricata_update_bin: HOST_HAS_SURICATA_UPDATE,
  });
});

app.get('/api/engines', (_req, res) => {
  res.json([suricataAdapter.capability, ...PHASE2_WAF_CAPABILITIES]);
});

// -------------------- Rule Sources --------------------
app.get('/api/sources', (_req, res) => {
  const rows = db.prepare('SELECT * FROM rule_sources ORDER BY enabled DESC, name ASC').all() as Record<string, unknown>[];
  res.json(rows.map(mapRuleSource));
});

app.post('/api/sources', (req, res) => {
  const { name, slug, source_type = 'online', url, description = '', sync_schedule = '0 2 * * *' } = req.body;
  if (!name || !slug || !url) {
    return res.status(400).json({ error: '请填写规则源名称、标识(slug)与地址(URL)' });
  }
  const id = uid('src');
  const nowIso = new Date().toISOString();
  try {
    db.prepare(
      `INSERT INTO rule_sources (id, engine_type, name, slug, source_type, url, description, enabled, sync_schedule, rule_count, version_hash, last_synced_at, last_sync_status)
       VALUES (?, 'suricata', ?, ?, ?, ?, ?, 1, ?, 0, ?, ?, 'never')`
    ).run(id, name.trim(), slug.trim(), source_type, url.trim(), description.trim(), sync_schedule, crypto.randomBytes(8).toString('hex'), nowIso);

    writeAuditLog({
      action: 'source.create',
      target_type: 'source',
      target_id: id,
      target_name: name.trim(),
      summary: `新增开源规则源 ${slug.trim()} (${source_type})`,
      details: { url },
    });

    const created = db.prepare('SELECT * FROM rule_sources WHERE id = ?').get(id) as Record<string, unknown>;
    res.status(201).json(mapRuleSource(created));
  } catch (err: unknown) {
    const message = err instanceof Error ? err.message : '创建规则源失败';
    res.status(400).json({ error: message });
  }
});

app.patch('/api/sources/:id', (req, res) => {
  const { id } = req.params;
  const existing = db.prepare('SELECT * FROM rule_sources WHERE id = ?').get(id) as Record<string, unknown> | undefined;
  if (!existing) return res.status(404).json({ error: '规则源不存在' });

  const enabled = req.body.enabled !== undefined ? (req.body.enabled ? 1 : 0) : existing.enabled;
  const sync_schedule = req.body.sync_schedule ?? existing.sync_schedule;
  db.prepare(`UPDATE rule_sources SET enabled = ?, sync_schedule = ? WHERE id = ?`).run(enabled, sync_schedule, id);

  incrementPendingChanges(null);
  writeAuditLog({
    action: 'source.update',
    target_type: 'source',
    target_id: id,
    target_name: String(existing.name),
    summary: `更新规则源状态：${enabled ? '已启用' : '已停用'}，同步周期 ${sync_schedule}`,
  });

  const updated = db.prepare('SELECT * FROM rule_sources WHERE id = ?').get(id) as Record<string, unknown>;
  res.json(mapRuleSource(updated));
});

// Sync open-source rule feed (triggers suricata-update refresh & adds newly discovered signature if fresh)
app.post('/api/sources/:id/sync', (req, res) => {
  const { id } = req.params;
  const existing = db.prepare('SELECT * FROM rule_sources WHERE id = ?').get(id) as Record<string, unknown> | undefined;
  if (!existing) return res.status(404).json({ error: '规则源不存在' });

  const nowIso = new Date().toISOString();
  const newHash = crypto.createHash('sha256').update(`${id}:${nowIso}`).digest('hex').slice(0, 16);

  // Pull a realistic newly released upstream signature if not already present (simulates upstream feed update)
  const freshPool = [
    {
      source_id: 'src_et_open',
      sid: 2051901,
      rev: 1,
      action: 'alert',
      protocol: 'http',
      classtype: 'attempted-admin',
      category: 'emerging-exploit',
      msg: 'ET EXPLOIT PAN-OS GlobalProtect Command Injection Attempt (CVE-2024-3400)',
      raw_rule: 'alert http $EXTERNAL_NET any -> $HOME_NET any (msg:"ET EXPLOIT PAN-OS GlobalProtect Command Injection Attempt (CVE-2024-3400)"; flow:established,to_server; http.cookie; content:"SESSID=/../../../"; fast_pattern; classtype:attempted-admin; sid:2051901; rev:1;)',
    },
    {
      source_id: 'src_et_open',
      sid: 2052104,
      rev: 1,
      action: 'alert',
      protocol: 'ssh',
      classtype: 'attempted-admin',
      category: 'emerging-exploit',
      msg: 'ET EXPLOIT OpenSSH RegreSSHion Signal Handler Race Timing Anomaly (CVE-2024-6387)',
      raw_rule: 'alert ssh $EXTERNAL_NET any -> $HOME_NET 22 (msg:"ET EXPLOIT OpenSSH RegreSSHion Signal Handler Race Timing Anomaly (CVE-2024-6387)"; flow:established,to_server; threshold:type threshold, track by_src, count 15, seconds 120; classtype:attempted-admin; sid:2052104; rev:1;)',
    },
    {
      source_id: 'src_pt_attack',
      sid: 10004209,
      rev: 1,
      action: 'alert',
      protocol: 'http',
      classtype: 'web-application-attack',
      category: 'pt-exploit',
      msg: 'PT ATTACK Jenkins CLI Arbitrary File Read Attempt (CVE-2024-23897)',
      raw_rule: 'alert http $EXTERNAL_NET any -> $HOME_NET any (msg:"PT ATTACK Jenkins CLI Arbitrary File Read Attempt (CVE-2024-23897)"; flow:established,to_server; http.uri; content:"/cli?remoting=false"; fast_pattern; classtype:web-application-attack; sid:10004209; rev:1;)',
    },
  ];

  let addedCount = 0;
  for (const candidate of freshPool) {
    if (candidate.source_id !== id) continue;
    const exists = db.prepare('SELECT id FROM rule_items WHERE sid = ?').get(candidate.sid);
    if (!exists) {
      db.prepare(
        `INSERT INTO rule_items (id, engine_type, source_id, sid, rev, action, protocol, classtype, msg, category, raw_rule, default_enabled, updated_at)
         VALUES (?, 'suricata', ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)`
      ).run(
        uid('rule'),
        candidate.source_id,
        candidate.sid,
        candidate.rev,
        candidate.action,
        candidate.protocol,
        candidate.classtype,
        candidate.msg,
        candidate.category,
        candidate.raw_rule,
        nowIso
      );
      addedCount++;
      break;
    }
  }

  const ruleCount = (db.prepare('SELECT COUNT(*) as cnt FROM rule_items WHERE source_id = ?').get(id) as { cnt: number }).cnt;
  db.prepare(
    `UPDATE rule_sources SET version_hash = ?, rule_count = ?, last_synced_at = ?, last_sync_status = 'success' WHERE id = ?`
  ).run(newHash, ruleCount, nowIso, id);

  if (addedCount > 0) {
    incrementPendingChanges(null);
  }

  writeAuditLog({
    action: 'source.sync',
    target_type: 'source',
    target_id: id,
    target_name: String(existing.name),
    summary: `同步开源规则源完成：当前共 ${ruleCount} 条规则（本次新增 ${addedCount} 条），摘要 ${newHash}`,
    details: { addedCount, ruleCount, version_hash: newHash },
  });

  broadcastUI('source_synced', { source_id: id, added: addedCount });
  const updated = db.prepare('SELECT * FROM rule_sources WHERE id = ?').get(id) as Record<string, unknown>;
  res.json({ source: mapRuleSource(updated), added: addedCount });
});

// Offline .rules text import into a rule source
app.post('/api/sources/:id/import', (req, res) => {
  const { id } = req.params;
  const { raw_rules, category = 'offline-import' } = req.body as { raw_rules?: string; category?: string };
  const existing = db.prepare('SELECT * FROM rule_sources WHERE id = ?').get(id) as Record<string, unknown> | undefined;
  if (!existing) return res.status(404).json({ error: '规则源不存在' });
  if (!raw_rules || !raw_rules.trim()) return res.status(400).json({ error: '请输入或粘贴 Suricata 规则内容' });

  const lines = raw_rules.split(/\r?\n/);
  let imported = 0;
  let updated = 0;
  const errors: string[] = [];
  const nowIso = new Date().toISOString();

  lines.forEach((line, idx) => {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) return;
    const { parsed, issues } = parseSuricataRuleLine(trimmed, idx + 1);
    const hasErr = issues.some((i) => i.severity === 'error');
    if (hasErr || !parsed || !parsed.sid) {
      errors.push(`第 ${idx + 1} 行: ${issues[0]?.message || '规则解析失败'}`);
      return;
    }

    const exists = db.prepare('SELECT id FROM rule_items WHERE sid = ? AND source_id = ?').get(parsed.sid, id) as
      | { id: string }
      | undefined;
    if (exists) {
      db.prepare(
        `UPDATE rule_items SET rev = ?, action = ?, protocol = ?, classtype = ?, msg = ?, raw_rule = ?, updated_at = ? WHERE id = ?`
      ).run(parsed.rev ?? 1, parsed.action, parsed.protocol, parsed.classtype ?? 'misc-activity', parsed.msg ?? '', parsed.raw, nowIso, exists.id);
      updated++;
    } else {
      db.prepare(
        `INSERT INTO rule_items (id, engine_type, source_id, sid, rev, action, protocol, classtype, msg, category, raw_rule, default_enabled, updated_at)
         VALUES (?, 'suricata', ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)`
      ).run(uid('rule'), id, parsed.sid, parsed.rev ?? 1, parsed.action, parsed.protocol, parsed.classtype ?? 'misc-activity', parsed.msg ?? '', category, parsed.raw, nowIso);
      imported++;
    }
  });

  const ruleCount = (db.prepare('SELECT COUNT(*) as cnt FROM rule_items WHERE source_id = ?').get(id) as { cnt: number }).cnt;
  const newHash = crypto.createHash('sha256').update(raw_rules + nowIso).digest('hex').slice(0, 16);
  db.prepare(`UPDATE rule_sources SET rule_count = ?, version_hash = ?, last_synced_at = ? WHERE id = ?`).run(
    ruleCount,
    newHash,
    nowIso,
    id
  );

  if (imported + updated > 0) incrementPendingChanges(null);
  writeAuditLog({
    action: 'source.import',
    target_type: 'source',
    target_id: id,
    target_name: String(existing.name),
    summary: `离线导入规则完成：新增 ${imported} 条，更新 ${updated} 条，跳过错误 ${errors.length} 条`,
    details: { imported, updated, errors },
  });

  res.json({ imported, updated, errors, total_rules: ruleCount });
});

// -------------------- Rules Browser (with Effective Override Calculation) --------------------
app.get('/api/rules', (req, res) => {
  const { source_id, group_id, classtype, action, status, q } = req.query as Record<string, string | undefined>;

  let sql = `
    SELECT r.*, s.name as source_name
    FROM rule_items r
    LEFT JOIN rule_sources s ON r.source_id = s.id
    WHERE 1=1
  `;
  const params: unknown[] = [];

  if (source_id && source_id !== 'all') {
    sql += ' AND r.source_id = ?';
    params.push(source_id);
  }
  if (classtype && classtype !== 'all') {
    sql += ' AND r.classtype = ?';
    params.push(classtype);
  }
  if (q && q.trim()) {
    sql += ' AND (CAST(r.sid AS TEXT) LIKE ? OR r.msg LIKE ? OR r.raw_rule LIKE ? OR r.category LIKE ?)';
    const like = `%${q.trim()}%`;
    params.push(like, like, like, like);
  }
  sql += ' ORDER BY r.sid ASC';

  const rules = (db.prepare(sql).all(...params) as Record<string, unknown>[]).map(mapRuleItem);

  const overrideSql =
    group_id && group_id !== 'all'
      ? `SELECT o.*, g.name as group_name FROM rule_overrides o LEFT JOIN node_groups g ON o.group_id = g.id WHERE o.group_id IS NULL OR o.group_id = ? ORDER BY o.created_at ASC`
      : `SELECT o.*, g.name as group_name FROM rule_overrides o LEFT JOIN node_groups g ON o.group_id = g.id WHERE o.group_id IS NULL ORDER BY o.created_at ASC`;

  const overrides = (
    (group_id && group_id !== 'all' ? db.prepare(overrideSql).all(group_id) : db.prepare(overrideSql).all()) as Record<string, unknown>[]
  ).map(mapRuleOverride);

  let enriched = rules.map((r) => {
    const computed = applyOverridesToRule(r, overrides);
    return {
      ...r,
      effective_enabled: computed.enabled,
      effective_action: computed.action,
      effective_rule: computed.effectiveRule,
      applied_overrides: computed.applied,
    };
  });

  if (action && action !== 'all') {
    enriched = enriched.filter((r) => r.effective_action === action);
  }
  if (status === 'disabled') {
    enriched = enriched.filter((r) => !r.effective_enabled);
  } else if (status === 'modified') {
    enriched = enriched.filter((r) =>
      r.applied_overrides.some(
        (o) =>
          o.action_type === 'modify_action' ||
          o.action_type === 'modify_structured' ||
          o.action_type === 'modify_regex'
      )
    );
  } else if (status === 'enabled') {
    enriched = enriched.filter((r) => r.effective_enabled);
  }

  res.json(enriched);
});

// -------------------- Rule Overrides (disable.conf / enable.conf / modify.conf) --------------------
app.get('/api/overrides', (req, res) => {
  const { group_id } = req.query as { group_id?: string };
  let sql = `SELECT o.*, g.name as group_name FROM rule_overrides o LEFT JOIN node_groups g ON o.group_id = g.id`;
  const params: unknown[] = [];
  if (group_id && group_id !== 'all') {
    sql += ` WHERE o.group_id IS NULL OR o.group_id = ?`;
    params.push(group_id);
  }
  sql += ` ORDER BY o.created_at DESC`;
  const rows = db.prepare(sql).all(...params) as Record<string, unknown>[];
  const overrides = rows.map(mapRuleOverride);
  const conflicts = suricataAdapter.detectOverrideConflicts(overrides);
  res.json({ overrides, conflicts });
});

app.post('/api/overrides', (req, res) => {
  const { group_id = null, match_type, match_value, action_type, target_value = '', reason = '' } = req.body;
  if (!match_type || !match_value || !action_type) {
    return res.status(400).json({ error: '缺少必要参数：匹配类型、匹配值或操作类型' });
  }

  if (match_type === 'regex') {
    try {
      new RegExp(match_value);
    } catch {
      return res.status(400).json({ error: '匹配正则表达式语法无效' });
    }
  }
  if (action_type === 'modify_regex') {
    const pairMatch = String(target_value).trim().match(/^"([^"]+)"\s+"([^"]*)"$/);
    if (!pairMatch) {
      return res.status(400).json({ error: '正则替换格式需为 "原模式" "替换为"，例如 "alert" "drop"' });
    }
    try {
      new RegExp(pairMatch[1]);
    } catch {
      return res.status(400).json({ error: 'modify_regex 原匹配正则语法无效' });
    }
  }
  if (action_type === 'modify_structured') {
    try {
      const patch = JSON.parse(String(target_value)) as {
        header?: Record<string, string>;
        options?: Array<{ op: string; key: string; value?: string }>;
      };
      const hasHeaderDiff = patch.header && Object.keys(patch.header).length > 0;
      const hasOptionOps = Array.isArray(patch.options) && patch.options.length > 0;
      if (!hasHeaderDiff && !hasOptionOps) {
        return res.status(400).json({ error: '未检测到任何字段修改或新增，请至少调整一项字段后再保存' });
      }
      // If matching a single SID, apply patch to the rule and run real Suricata 7 syntax check before saving
      if (match_type === 'sid' && /^\d+$/.test(String(match_value).trim())) {
        const ruleRow = db
          .prepare('SELECT raw_rule FROM rule_items WHERE sid = ? LIMIT 1')
          .get(Number(String(match_value).trim())) as { raw_rule: string } | undefined;
        if (ruleRow) {
          const patchedRule = applyStructuredPatch(ruleRow.raw_rule, patch as never);
          const { issues } = parseSuricataRuleLine(patchedRule.replace(/^#\s*/, ''), 1);
          const firstErr = issues.find((i) => i.severity === 'error');
          if (firstErr) {
            return res.status(422).json({
              error: `结构化修改后的规则语法校验未通过：${firstErr.message}`,
            });
          }
        }
      }
    } catch {
      return res.status(400).json({ error: '结构化修改补丁 JSON 格式无效' });
    }
  }

  const id = uid('ovr');
  const nowIso = new Date().toISOString();
  const normalizedGroupId = group_id === 'global' || !group_id ? null : group_id;

  db.prepare(
    `INSERT INTO rule_overrides (id, engine_type, group_id, match_type, match_value, action_type, target_value, reason, enabled, created_by, created_at)
     VALUES (?, 'suricata', ?, ?, ?, ?, ?, ?, 1, 'secops-admin', ?)`
  ).run(id, normalizedGroupId, match_type, String(match_value).trim(), action_type, String(target_value).trim(), String(reason).trim(), nowIso);

  incrementPendingChanges(normalizedGroupId);
  writeAuditLog({
    action: 'override.create',
    target_type: 'override',
    target_id: id,
    target_name: `${match_type}:${match_value} -> ${action_type}`,
    summary: `新增规则覆写策略（${normalizedGroupId ? `分组 ${normalizedGroupId}` : '全局'}）：${action_type} ${match_value}${target_value ? ` => ${target_value}` : ''}`,
    details: { reason },
  });

  const created = db
    .prepare(`SELECT o.*, g.name as group_name FROM rule_overrides o LEFT JOIN node_groups g ON o.group_id = g.id WHERE o.id = ?`)
    .get(id) as Record<string, unknown>;
  res.status(201).json(mapRuleOverride(created));
});

app.patch('/api/overrides/:id', (req, res) => {
  const { id } = req.params;
  const existing = db.prepare('SELECT * FROM rule_overrides WHERE id = ?').get(id) as Record<string, unknown> | undefined;
  if (!existing) return res.status(404).json({ error: '覆写策略不存在' });

  const enabled = req.body.enabled !== undefined ? (req.body.enabled ? 1 : 0) : existing.enabled;
  db.prepare('UPDATE rule_overrides SET enabled = ? WHERE id = ?').run(enabled, id);
  incrementPendingChanges(existing.group_id ? String(existing.group_id) : null);

  writeAuditLog({
    action: 'override.toggle',
    target_type: 'override',
    target_id: id,
    target_name: `${existing.match_type}:${existing.match_value}`,
    summary: `${enabled ? '启用' : '停用'}规则覆写策略 ${existing.action_type} (${existing.match_value})`,
  });

  const updated = db
    .prepare(`SELECT o.*, g.name as group_name FROM rule_overrides o LEFT JOIN node_groups g ON o.group_id = g.id WHERE o.id = ?`)
    .get(id) as Record<string, unknown>;
  res.json(mapRuleOverride(updated));
});

app.delete('/api/overrides/:id', (req, res) => {
  const { id } = req.params;
  const existing = db.prepare('SELECT * FROM rule_overrides WHERE id = ?').get(id) as Record<string, unknown> | undefined;
  if (!existing) return res.status(404).json({ error: '覆写策略不存在' });

  db.prepare('DELETE FROM rule_overrides WHERE id = ?').run(id);
  incrementPendingChanges(existing.group_id ? String(existing.group_id) : null);

  writeAuditLog({
    action: 'override.delete',
    target_type: 'override',
    target_id: id,
    target_name: `${existing.match_type}:${existing.match_value}`,
    summary: `删除规则覆写策略：${existing.action_type} (${existing.match_value})`,
  });
  res.json({ deleted: true });
});

// -------------------- Live Rule Syntax Validator & Conflict Detector --------------------
app.post('/api/validate', (req, res) => {
  const { raw_rule = '', exclude_custom_id, group_id } = req.body as {
    raw_rule?: string;
    exclude_custom_id?: string;
    group_id?: string | null;
  };
  const { sourceMap, customMap } = getAllSidMaps(exclude_custom_id);

  let overrides: ReturnType<typeof mapRuleOverride>[] = [];
  if (group_id) {
    overrides = (
      db
        .prepare(`SELECT o.*, g.name as group_name FROM rule_overrides o LEFT JOIN node_groups g ON o.group_id = g.id WHERE o.group_id IS NULL OR o.group_id = ?`)
        .all(group_id) as Record<string, unknown>[]
    ).map(mapRuleOverride);
  }

  const report = suricataAdapter.validateRuleText(raw_rule, sourceMap, customMap, overrides);
  res.json(report);
});

// -------------------- Custom Rules (local.rules) --------------------
app.get('/api/custom-rules', (_req, res) => {
  const rows = db
    .prepare(
      `SELECT c.*, g.name as group_name
       FROM custom_rules c
       LEFT JOIN node_groups g ON c.group_id = g.id
       ORDER BY c.sid ASC`
    )
    .all() as Record<string, unknown>[];
  res.json(rows.map(mapCustomRule));
});

app.post('/api/custom-rules', (req, res) => {
  const { name, group_id = null, raw_rule, description = '', enabled = true } = req.body;
  if (!name || !raw_rule) {
    return res.status(400).json({ error: '请填写规则名称与 Suricata 规则正文' });
  }

  const { sourceMap, customMap } = getAllSidMaps();
  const report = suricataAdapter.validateRuleText(raw_rule, sourceMap, customMap);
  if (!report.valid) {
    return res.status(422).json({
      error: '规则语法或冲突校验未通过，已阻断保存',
      validation: report,
    });
  }

  const firstRuleLine = raw_rule
    .split(/\r?\n/)
    .map((l: string) => l.trim())
    .find((l: string) => l && !l.startsWith('#'));
  const { parsed } = parseSuricataRuleLine(firstRuleLine || raw_rule, 1);
  if (!parsed || !parsed.sid) {
    return res.status(422).json({ error: '未能解析到有效的 Suricata 规则与 SID', validation: report });
  }

  const id = uid('cst');
  const nowIso = new Date().toISOString();
  const normalizedGroupId = group_id === 'global' || !group_id ? null : group_id;
  const valStatus = report.warning_count > 0 ? 'warning' : 'valid';
  const valMsg =
    report.warning_count > 0
      ? report.conflicts[0]?.message || report.issues[0]?.message || '存在建议优化项'
      : '语法与冲突校验通过';

  db.prepare(
    `INSERT INTO custom_rules (id, engine_type, group_id, name, sid, rev, action, protocol, classtype, msg, raw_rule, description, enabled, validation_status, validation_message, updated_by, updated_at)
     VALUES (?, 'suricata', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'secops-admin', ?)`
  ).run(
    id,
    normalizedGroupId,
    name.trim(),
    parsed.sid,
    parsed.rev ?? 1,
    parsed.action,
    parsed.protocol,
    parsed.classtype ?? 'misc-activity',
    parsed.msg ?? name.trim(),
    parsed.raw,
    description.trim(),
    enabled ? 1 : 0,
    valStatus,
    valMsg,
    nowIso
  );

  incrementPendingChanges(normalizedGroupId);
  writeAuditLog({
    action: 'custom_rule.create',
    target_type: 'custom_rule',
    target_id: id,
    target_name: `${name.trim()} (SID ${parsed.sid})`,
    summary: `创建自定义规则 SID ${parsed.sid}，作用域：${normalizedGroupId || '全局节点组'}`,
  });

  const created = db
    .prepare(`SELECT c.*, g.name as group_name FROM custom_rules c LEFT JOIN node_groups g ON c.group_id = g.id WHERE c.id = ?`)
    .get(id) as Record<string, unknown>;
  res.status(201).json({ rule: mapCustomRule(created), validation: report });
});

app.put('/api/custom-rules/:id', (req, res) => {
  const { id } = req.params;
  const existing = db.prepare('SELECT * FROM custom_rules WHERE id = ?').get(id) as Record<string, unknown> | undefined;
  if (!existing) return res.status(404).json({ error: '自定义规则不存在' });

  const name = req.body.name ?? existing.name;
  const raw_rule = req.body.raw_rule ?? existing.raw_rule;
  const description = req.body.description ?? existing.description;
  const enabled = req.body.enabled !== undefined ? (req.body.enabled ? 1 : 0) : existing.enabled;
  const normalizedGroupId =
    req.body.group_id !== undefined ? (req.body.group_id === 'global' || !req.body.group_id ? null : req.body.group_id) : existing.group_id;

  const { sourceMap, customMap } = getAllSidMaps(id);
  const report = suricataAdapter.validateRuleText(String(raw_rule), sourceMap, customMap);
  if (!report.valid) {
    return res.status(422).json({ error: '规则语法或冲突校验未通过', validation: report });
  }

  const { parsed } = parseSuricataRuleLine(String(raw_rule), 1);
  if (!parsed || !parsed.sid) {
    return res.status(422).json({ error: '规则解析失败', validation: report });
  }

  const nowIso = new Date().toISOString();
  const valStatus = report.warning_count > 0 ? 'warning' : 'valid';
  const valMsg = report.warning_count > 0 ? report.conflicts[0]?.message || report.issues[0]?.message || '存在提醒' : '语法与冲突校验通过';

  db.prepare(
    `UPDATE custom_rules
     SET group_id = ?, name = ?, sid = ?, rev = ?, action = ?, protocol = ?, classtype = ?, msg = ?, raw_rule = ?, description = ?, enabled = ?, validation_status = ?, validation_message = ?, updated_at = ?
     WHERE id = ?`
  ).run(
    normalizedGroupId,
    String(name).trim(),
    parsed.sid,
    parsed.rev ?? 1,
    parsed.action,
    parsed.protocol,
    parsed.classtype ?? 'misc-activity',
    parsed.msg ?? String(name).trim(),
    parsed.raw,
    String(description).trim(),
    enabled,
    valStatus,
    valMsg,
    nowIso,
    id
  );

  incrementPendingChanges(normalizedGroupId ? String(normalizedGroupId) : null);
  writeAuditLog({
    action: 'custom_rule.update',
    target_type: 'custom_rule',
    target_id: id,
    target_name: `${name} (SID ${parsed.sid})`,
    summary: `更新自定义规则 SID ${parsed.sid}（状态: ${enabled ? '启用' : '停用'}）`,
  });

  const updated = db
    .prepare(`SELECT c.*, g.name as group_name FROM custom_rules c LEFT JOIN node_groups g ON c.group_id = g.id WHERE c.id = ?`)
    .get(id) as Record<string, unknown>;
  res.json({ rule: mapCustomRule(updated), validation: report });
});

app.delete('/api/custom-rules/:id', (req, res) => {
  const { id } = req.params;
  const existing = db.prepare('SELECT * FROM custom_rules WHERE id = ?').get(id) as Record<string, unknown> | undefined;
  if (!existing) return res.status(404).json({ error: '自定义规则不存在' });

  db.prepare('DELETE FROM custom_rules WHERE id = ?').run(id);
  incrementPendingChanges(existing.group_id ? String(existing.group_id) : null);

  writeAuditLog({
    action: 'custom_rule.delete',
    target_type: 'custom_rule',
    target_id: id,
    target_name: `${existing.name} (SID ${existing.sid})`,
    summary: `删除自定义规则 SID ${existing.sid}`,
  });
  res.json({ deleted: true });
});

// -------------------- Node Groups & suricata-update Config Preview --------------------
app.get('/api/groups', (_req, res) => {
  const rows = db
    .prepare(
      `SELECT g.*,
              ar.version as active_version,
              cr.version as canary_version,
              (SELECT COUNT(*) FROM sensor_nodes n WHERE n.group_id = g.id) as node_count,
              (SELECT COUNT(*) FROM sensor_nodes n WHERE n.group_id = g.id AND n.status = 'online') as online_count,
              (SELECT COALESCE(SUM(n.rules_failed), 0) FROM sensor_nodes n WHERE n.group_id = g.id) as failed_rules_total
       FROM node_groups g
       LEFT JOIN releases ar ON g.active_release_id = ar.id
       LEFT JOIN releases cr ON g.canary_release_id = cr.id
       ORDER BY g.created_at ASC`
    )
    .all() as Record<string, unknown>[];
  res.json(rows.map(mapNodeGroup));
});

app.post('/api/groups', (req, res) => {
  const { name, slug, environment = 'production', description = '', source_ids = ['src_et_open'] } = req.body;
  if (!name || !slug) return res.status(400).json({ error: '请填写节点组名称与唯一标识(slug)' });
  const id = uid('grp');
  const nowIso = new Date().toISOString();
  try {
    db.prepare(
      `INSERT INTO node_groups (id, engine_type, name, slug, environment, description, source_ids_json, suricata_vars_json, pending_changes, created_at)
       VALUES (?, 'suricata', ?, ?, ?, ?, ?, '{"HOME_NET":"[10.0.0.0/8]","EXTERNAL_NET":"!$HOME_NET"}', 1, ?)`
    ).run(id, name.trim(), slug.trim(), environment, description.trim(), JSON.stringify(source_ids), nowIso);

    writeAuditLog({
      action: 'group.create',
      target_type: 'group',
      target_id: id,
      target_name: name.trim(),
      summary: `创建节点组 ${name.trim()} (${slug.trim()})，绑定 ${source_ids.length} 个规则源`,
    });

    const created = db.prepare('SELECT * FROM node_groups WHERE id = ?').get(id) as Record<string, unknown>;
    res.status(201).json(mapNodeGroup(created));
  } catch (err: unknown) {
    res.status(400).json({ error: err instanceof Error ? err.message : '创建节点组失败' });
  }
});

app.put('/api/groups/:id', (req, res) => {
  const { id } = req.params;
  const existing = db.prepare('SELECT * FROM node_groups WHERE id = ?').get(id) as Record<string, unknown> | undefined;
  if (!existing) return res.status(404).json({ error: '节点组不存在' });

  const name = req.body.name ?? existing.name;
  const description = req.body.description ?? existing.description;
  const environment = req.body.environment ?? existing.environment;
  const sourceIdsJson = req.body.source_ids ? JSON.stringify(req.body.source_ids) : existing.source_ids_json;
  const varsJson = req.body.suricata_vars ? JSON.stringify(req.body.suricata_vars) : existing.suricata_vars_json;

  db.prepare(
    `UPDATE node_groups SET name = ?, description = ?, environment = ?, source_ids_json = ?, suricata_vars_json = ?, pending_changes = pending_changes + 1 WHERE id = ?`
  ).run(name, description, environment, sourceIdsJson, varsJson, id);

  writeAuditLog({
    action: 'group.update',
    target_type: 'group',
    target_id: id,
    target_name: String(name),
    summary: `调整节点组 ${name} 的规则源绑定与差异化策略配置`,
  });

  const updated = db.prepare('SELECT * FROM node_groups WHERE id = ?').get(id) as Record<string, unknown>;
  res.json(mapNodeGroup(updated));
});

app.get('/api/groups/:id/configs', async (req, res) => {
  const ctx = getGroupCompileContext(req.params.id);
  if (!ctx) return res.status(404).json({ error: '节点组不存在' });
  const compiled = await suricataAdapter.compileGroupBundle(ctx);
  res.json({
    configs: compiled.configs,
    validation: compiled.validation,
    sha256: compiled.sha256,
  });
});

// -------------------- Sensor Nodes --------------------
app.get('/api/nodes', (req, res) => {
  const { group_id } = req.query as { group_id?: string };
  let sql = `SELECT n.*, g.name as group_name FROM sensor_nodes n LEFT JOIN node_groups g ON n.group_id = g.id`;
  const params: unknown[] = [];
  if (group_id && group_id !== 'all') {
    sql += ` WHERE n.group_id = ?`;
    params.push(group_id);
  }
  sql += ` ORDER BY n.group_id ASC, n.is_canary DESC, n.hostname ASC`;
  const rows = db.prepare(sql).all(...params) as Record<string, unknown>[];
  res.json(
    rows.map((row) => ({
      ...mapSensorNode(row),
      sse_connected: agentStreams.has(String(row.id)),
    }))
  );
});

app.get('/api/nodes/:id/runtime', (req, res) => {
  const { id } = req.params;
  const row = db
    .prepare(`SELECT n.*, g.name as group_name FROM sensor_nodes n LEFT JOIN node_groups g ON n.group_id = g.id WHERE n.id = ?`)
    .get(id) as Record<string, unknown> | undefined;
  if (!row) return res.status(404).json({ error: '节点不存在' });

  const node = mapSensorNode(row);
  const localInfo = getLocalNodeRuntimeInfo(node.hostname);

  res.json({
    node_id: node.id,
    hostname: node.hostname,
    sse_connected: agentStreams.has(node.id),
    status: node.status,
    suricata_version: node.suricata_version,
    agent_version: node.agent_version,
    current_version: node.current_version,
    rules_loaded: node.rules_loaded,
    rules_failed: node.rules_failed,
    failed_rule_details: node.failed_rule_details,
    is_local_managed: localInfo?.is_local_managed ?? false,
    pid: localInfo?.pid ?? null,
    rules_path: localInfo?.rules_path ?? '/var/lib/suricata/rules/suricata.rules',
    rules_file_bytes: localInfo?.rules_file_bytes ?? 0,
    log_tail: localInfo?.log_tail ?? [],
  });
});

app.post('/api/nodes', (req, res) => {
  const { hostname, ip, group_id, is_canary = false, arkime_node = '', suricata_version = '7.0.8' } = req.body;
  if (!hostname || !ip || !group_id) return res.status(400).json({ error: '请填写主机名、IP 与所属节点组' });

  const id = uid('node');
  const nowIso = new Date().toISOString();
  try {
    db.prepare(
      `INSERT INTO sensor_nodes (id, engine_type, hostname, ip, group_id, is_canary, is_simulated, suricata_version, arkime_node, status, rules_loaded, rules_failed, reload_duration_ms, last_heartbeat_at)
       VALUES (?, 'suricata', ?, ?, ?, ?, 0, ?, ?, 'offline', 0, 0, 0, ?)`
    ).run(id, hostname.trim(), ip.trim(), group_id, is_canary ? 1 : 0, suricata_version, arkime_node.trim() || `arkime-${hostname.trim()}`, nowIso);

    writeAuditLog({
      action: 'node.register',
      target_type: 'node',
      target_id: id,
      target_name: hostname.trim(),
      summary: `登记探针节点 ${hostname.trim()} (${ip.trim()}) 至节点组 ${group_id}`,
    });

    const created = db
      .prepare(`SELECT n.*, g.name as group_name FROM sensor_nodes n LEFT JOIN node_groups g ON n.group_id = g.id WHERE n.id = ?`)
      .get(id) as Record<string, unknown>;
    res.status(201).json({ ...mapSensorNode(created), sse_connected: false });
  } catch (err: unknown) {
    res.status(400).json({ error: err instanceof Error ? err.message : '登记节点失败' });
  }
});

app.patch('/api/nodes/:id', (req, res) => {
  const { id } = req.params;
  const existing = db.prepare('SELECT * FROM sensor_nodes WHERE id = ?').get(id) as Record<string, unknown> | undefined;
  if (!existing) return res.status(404).json({ error: '节点不存在' });

  const group_id = req.body.group_id ?? existing.group_id;
  const is_canary = req.body.is_canary !== undefined ? (req.body.is_canary ? 1 : 0) : existing.is_canary;
  db.prepare(`UPDATE sensor_nodes SET group_id = ?, is_canary = ? WHERE id = ?`).run(group_id, is_canary, id);

  writeAuditLog({
    action: 'node.update',
    target_type: 'node',
    target_id: id,
    target_name: String(existing.hostname),
    summary: `更新节点 ${existing.hostname} 分组/灰度标识（灰度节点: ${is_canary ? '是' : '否'}）`,
  });

  const updated = db
    .prepare(`SELECT n.*, g.name as group_name FROM sensor_nodes n LEFT JOIN node_groups g ON n.group_id = g.id WHERE n.id = ?`)
    .get(id) as Record<string, unknown>;
  res.json({ ...mapSensorNode(updated), sse_connected: agentStreams.has(id) });
});

app.post('/api/nodes/:id/sync', (req, res) => {
  const { id } = req.params;
  const node = db.prepare('SELECT * FROM sensor_nodes WHERE id = ?').get(id) as Record<string, unknown> | undefined;
  if (!node) return res.status(404).json({ error: '节点不存在' });

  const group = db.prepare('SELECT active_release_id, name FROM node_groups WHERE id = ?').get(node.group_id) as
    | { active_release_id: string | null; name: string }
    | undefined;
  if (!group?.active_release_id) {
    return res.status(400).json({ error: '所属节点组尚无已发布基线版本，请先在发布中心创建版本' });
  }

  const rel = db.prepare('SELECT id, version, sha256, total_rules FROM releases WHERE id = ?').get(group.active_release_id) as
    | { id: string; version: string; sha256: string; total_rules: number }
    | undefined;
  if (!rel) return res.status(404).json({ error: '目标基线版本不存在' });

  const pushed = pushToAgent(id, {
    type: 'force_sync',
    release_id: rel.id,
    version: rel.version,
    sha256: rel.sha256,
  });

  if (!pushed && Boolean(node.is_simulated)) {
    const nowIso = new Date().toISOString();
    db.prepare(
      `UPDATE sensor_nodes
       SET status = 'online', current_release_id = ?, current_version = ?, rules_loaded = ?, rules_failed = 0,
           reload_duration_ms = ?, last_reload_at = ?, last_heartbeat_at = ?
       WHERE id = ?`
    ).run(rel.id, rel.version, rel.total_rules, 340 + Math.floor(Math.random() * 140), nowIso, nowIso, id);
    broadcastUI('node_updated', { node_id: id });
  }

  writeAuditLog({
    action: 'node.force_sync',
    target_type: 'node',
    target_id: id,
    target_name: String(node.hostname),
    summary: pushed
      ? `已通过 SSE 长连接向 ${node.hostname} 下发强制同步指令（版本 ${rel.version}）`
      : Boolean(node.is_simulated)
        ? `模拟节点 ${node.hostname} 已完成基线版本 ${rel.version} 同步`
        : `节点 ${node.hostname} 当前未建立 SSE 直连，将在下次心跳拉取版本 ${rel.version}`,
  });

  res.json({
    ok: true,
    pushed_via_sse: pushed,
    version: rel.version,
    message: pushed
      ? `已通过 SSE 立即推送 ${rel.version} 至 ${node.hostname}`
      : Boolean(node.is_simulated)
        ? `节点 ${node.hostname} 已同步至 ${rel.version}`
        : `节点当前未建立 SSE 直连，将在下次心跳自动同步 ${rel.version}`,
  });
});

app.delete('/api/nodes/:id', (req, res) => {
  const { id } = req.params;
  const existing = db.prepare('SELECT * FROM sensor_nodes WHERE id = ?').get(id) as Record<string, unknown> | undefined;
  if (!existing) return res.status(404).json({ error: '节点不存在' });
  db.prepare('DELETE FROM sensor_nodes WHERE id = ?').run(id);
  writeAuditLog({
    action: 'node.delete',
    target_type: 'node',
    target_id: id,
    target_name: String(existing.hostname),
    summary: `下线并移除探针节点 ${existing.hostname} (${existing.ip})`,
  });
  res.json({ deleted: true });
});

// -------------------- Releases, Canary Rollout & 1-Click Rollback --------------------
app.get('/api/releases', (req, res) => {
  const { group_id } = req.query as { group_id?: string };
  let sql = `SELECT r.*, g.name as group_name FROM releases r LEFT JOIN node_groups g ON r.group_id = g.id`;
  const params: unknown[] = [];
  if (group_id && group_id !== 'all') {
    sql += ` WHERE r.group_id = ?`;
    params.push(group_id);
  }
  sql += ` ORDER BY r.created_at DESC LIMIT 40`;
  const rows = db.prepare(sql).all(...params) as Record<string, unknown>[];
  const releases = rows.map((row) => {
    const taskRows = db
      .prepare(`SELECT * FROM release_node_tasks WHERE release_id = ? ORDER BY batch ASC, hostname ASC`)
      .all(row.id) as Record<string, unknown>[];
    return mapRelease(row, taskRows.map(mapReleaseTask));
  });
  res.json(releases);
});

// Dry-run compile, validate, conflict check & diff preview before launching release
app.post('/api/releases/preview', async (req, res) => {
  const { group_id } = req.body as { group_id?: string };
  if (!group_id) return res.status(400).json({ error: '请选择目标节点组' });

  const ctx = getGroupCompileContext(group_id);
  if (!ctx) return res.status(404).json({ error: '节点组不存在' });

  const compiled = await suricataAdapter.compileGroupBundle(ctx);

  let prevMap = new Map<number, { msg: string; rule: string; enabled: boolean }>();
  if (ctx.group.active_release_id) {
    const prevRel = db.prepare('SELECT artifact_path FROM releases WHERE id = ?').get(ctx.group.active_release_id) as
      | { artifact_path: string }
      | undefined;
    if (prevRel) prevMap = parseSnapshotToRuleMap(prevRel.artifact_path);
  }
  const diff = computeRuleDiff(prevMap, compiled.effectiveRulesMap);

  res.json({
    next_version: nextVersionForGroup(group_id),
    sha256: compiled.sha256,
    total_rules: compiled.totalRules,
    disabled_rules: compiled.disabledRules,
    modified_rules: compiled.modifiedRules,
    custom_rules: compiled.customRules,
    validation: compiled.validation,
    diff_summary: diff,
    configs: compiled.configs,
  });
});

// Create & launch release (Canary or Full)
app.post('/api/releases', async (req, res) => {
  const {
    group_id,
    mode = 'canary',
    canary_node_ids = [],
    notes = '',
    simulate_canary_failure = false,
  } = req.body as {
    group_id?: string;
    mode?: ReleaseMode;
    canary_node_ids?: string[];
    notes?: string;
    simulate_canary_failure?: boolean;
  };

  if (!group_id) return res.status(400).json({ error: '请选择目标节点组' });
  const ctx = getGroupCompileContext(group_id);
  if (!ctx) return res.status(404).json({ error: '节点组不存在' });

  const groupNodes = (
    db.prepare('SELECT * FROM sensor_nodes WHERE group_id = ? ORDER BY is_canary DESC, hostname ASC').all(group_id) as Record<string, unknown>[]
  ).map(mapSensorNode);
  if (groupNodes.length === 0) {
    return res.status(400).json({ error: '该节点组暂无在线探针节点，无法发布' });
  }

  // Compile & Validate
  const compiled = await suricataAdapter.compileGroupBundle(ctx);
  if (!compiled.validation.valid) {
    writeAuditLog({
      action: 'release.blocked',
      target_type: 'group',
      target_id: group_id,
      target_name: ctx.group.name,
      summary: `发布编译校验阻断：发现 ${compiled.validation.error_count} 处语法或冲突错误`,
      details: { validation: compiled.validation },
      status: 'failed',
    });
    return res.status(422).json({
      error: '规则编译或冲突检测未通过，已阻断发布',
      validation: compiled.validation,
    });
  }

  let prevMap = new Map<number, { msg: string; rule: string; enabled: boolean }>();
  if (ctx.group.active_release_id) {
    const prevRel = db.prepare('SELECT artifact_path FROM releases WHERE id = ?').get(ctx.group.active_release_id) as
      | { artifact_path: string }
      | undefined;
    if (prevRel) prevMap = parseSnapshotToRuleMap(prevRel.artifact_path);
  }
  const diff = computeRuleDiff(prevMap, compiled.effectiveRulesMap);

  const releaseId = uid('rel');
  const version = nextVersionForGroup(group_id);
  const artifactPath = path.join(SNAPSHOT_DIR, `${releaseId}.rules`);
  fs.writeFileSync(artifactPath, compiled.compiledText, 'utf-8');
  const nowIso = new Date().toISOString();

  // Determine canary set
  let canarySet = new Set<string>(canary_node_ids);
  if (mode === 'canary' && canarySet.size === 0) {
    const tagged = groupNodes.filter((n) => n.is_canary);
    if (tagged.length > 0) {
      tagged.forEach((n) => canarySet.add(n.id));
    } else {
      canarySet.add(groupNodes[0].id);
    }
  }

  const initialStatus: ReleaseStatus = mode === 'canary' ? 'canary_running' : 'full_rolling';

  db.prepare(
    `INSERT INTO releases (id, engine_type, group_id, version, mode, status, sha256, total_rules, disabled_rules, modified_rules, custom_rules, validator_mode, notes, diff_summary_json, artifact_path, created_by, created_at)
     VALUES (?, 'suricata', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'secops-admin', ?)`
  ).run(
    releaseId,
    group_id,
    version,
    mode,
    initialStatus,
    compiled.sha256,
    compiled.totalRules,
    compiled.disabledRules,
    compiled.modifiedRules,
    compiled.customRules,
    compiled.validation.validator_mode,
    notes.trim() || `${ctx.group.name} 规则集更新发布`,
    JSON.stringify(diff),
    artifactPath,
    nowIso
  );

  if (mode === 'canary') {
    db.prepare(`UPDATE node_groups SET canary_release_id = ? WHERE id = ?`).run(releaseId, group_id);
  }

  // Create node tasks
  const insertTask = db.prepare(
    `INSERT INTO release_node_tasks (id, release_id, node_id, hostname, ip, batch, stage, rules_loaded, rules_failed, reload_duration_ms, error_message, updated_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, 0, 0, 0, NULL, ?)`
  );

  const dispatchIds: string[] = [];
  for (const node of groupNodes) {
    const taskId = uid('tsk');
    const isCanaryNode = mode === 'canary' && canarySet.has(node.id);
    const batch = mode === 'canary' ? (isCanaryNode ? 'canary' : 'full') : 'full';
    const stage: NodeTaskStage = mode === 'canary' ? (isCanaryNode ? 'pending' : 'skipped') : 'pending';
    insertTask.run(taskId, releaseId, node.id, node.hostname, node.ip, batch, stage, nowIso);
    if (stage === 'pending') dispatchIds.push(taskId);
  }

  writeAuditLog({
    action: mode === 'canary' ? 'release.canary_start' : 'release.full_start',
    target_type: 'release',
    target_id: releaseId,
    target_name: `${ctx.group.name} · ${version}`,
    summary: `发起${mode === 'canary' ? '灰度' : '全量'}发布（首批 ${dispatchIds.length} 台节点），共 ${compiled.totalRules} 条生效规则，SHA-256: ${compiled.sha256.slice(0, 12)}`,
    details: { mode, total_rules: compiled.totalRules, diff },
  });

  broadcastUI('release_created', { release_id: releaseId, group_id });

  // Kick off live push / simulated node stages
  dispatchTasksToNodes(releaseId, version, compiled.sha256, compiled.totalRules, dispatchIds, simulate_canary_failure);

  const createdRow = db
    .prepare(`SELECT r.*, g.name as group_name FROM releases r LEFT JOIN node_groups g ON r.group_id = g.id WHERE r.id = ?`)
    .get(releaseId) as Record<string, unknown>;
  const tasks = (
    db.prepare(`SELECT * FROM release_node_tasks WHERE release_id = ? ORDER BY batch ASC, hostname ASC`).all(releaseId) as Record<string, unknown>[]
  ).map(mapReleaseTask);

  res.status(201).json(mapRelease(createdRow, tasks));
});

// Promote verified canary to remaining full-group nodes
app.post('/api/releases/:id/promote', (req, res) => {
  const { id } = req.params;
  const relRow = db
    .prepare(`SELECT r.*, g.name as group_name FROM releases r LEFT JOIN node_groups g ON r.group_id = g.id WHERE r.id = ?`)
    .get(id) as Record<string, unknown> | undefined;
  if (!relRow) return res.status(404).json({ error: '发布记录不存在' });
  if (relRow.status !== 'canary_verified') {
    return res.status(400).json({ error: '仅已通过灰度验证的发布允许推进全量' });
  }

  const remaining = db
    .prepare(`SELECT * FROM release_node_tasks WHERE release_id = ? AND batch = 'full' AND stage = 'skipped'`)
    .all(id) as Array<Record<string, unknown>>;

  const nowIso = new Date().toISOString();
  db.prepare(`UPDATE releases SET status = 'full_rolling' WHERE id = ?`).run(id);

  if (remaining.length === 0) {
    // All nodes were already in canary batch
    db.prepare(`UPDATE releases SET status = 'completed', completed_at = ? WHERE id = ?`).run(nowIso, id);
    db.prepare(`UPDATE node_groups SET active_release_id = ?, canary_release_id = NULL, pending_changes = 0 WHERE id = ?`).run(
      id,
      relRow.group_id
    );
    broadcastUI('release_updated', { release_id: id });
    return res.json({ promoted: true, remaining_count: 0 });
  }

  const taskIds = remaining.map((t) => String(t.id));
  const placeholders = taskIds.map(() => '?').join(',');
  db.prepare(`UPDATE release_node_tasks SET stage = 'pending', updated_at = ? WHERE id IN (${placeholders})`).run(nowIso, ...taskIds);

  writeAuditLog({
    action: 'release.promote',
    target_type: 'release',
    target_id: id,
    target_name: `${relRow.group_name} · ${relRow.version}`,
    summary: `灰度验证通过，推进全量同步剩余 ${taskIds.length} 台节点`,
  });

  broadcastUI('release_updated', { release_id: id });
  dispatchTasksToNodes(id, String(relRow.version), String(relRow.sha256), Number(relRow.total_rules), taskIds, false);

  res.json({ promoted: true, remaining_count: taskIds.length });
});

// 1-Click Instant Rollback to any historical release snapshot
app.post('/api/releases/:id/rollback', (req, res) => {
  const { id } = req.params;
  const targetRel = db
    .prepare(`SELECT r.*, g.name as group_name FROM releases r LEFT JOIN node_groups g ON r.group_id = g.id WHERE r.id = ?`)
    .get(id) as Record<string, unknown> | undefined;
  if (!targetRel) return res.status(404).json({ error: '目标历史版本不存在' });

  const artifactPath = String(targetRel.artifact_path);
  if (!fs.existsSync(artifactPath)) {
    return res.status(400).json({ error: '该历史版本的快照文件已丢失，无法回滚' });
  }

  const groupId = String(targetRel.group_id);
  const groupNodes = (db.prepare('SELECT * FROM sensor_nodes WHERE group_id = ?').all(groupId) as Record<string, unknown>[]).map(
    mapSensorNode
  );

  // Mark any active canary release in this group as rolled_back
  db.prepare(
    `UPDATE releases SET status = 'rolled_back' WHERE group_id = ? AND status IN ('canary_running', 'canary_verified', 'canary_failed', 'full_rolling')`
  ).run(groupId);

  const rollbackRelId = uid('rel');
  const rollbackVersion = `${nextVersionForGroup(groupId)}-rb`;
  const nowIso = new Date().toISOString();

  db.prepare(
    `INSERT INTO releases (id, engine_type, group_id, version, mode, status, sha256, total_rules, disabled_rules, modified_rules, custom_rules, validator_mode, notes, diff_summary_json, artifact_path, created_by, created_at, rollback_from_id)
     VALUES (?, 'suricata', ?, ?, 'full', 'full_rolling', ?, ?, ?, ?, ?, ?, ?, ?, ?, 'secops-admin', ?, ?)`
  ).run(
    rollbackRelId,
    groupId,
    rollbackVersion,
    targetRel.sha256,
    targetRel.total_rules,
    targetRel.disabled_rules,
    targetRel.modified_rules,
    targetRel.custom_rules,
    targetRel.validator_mode,
    `一键回滚至历史稳定版本 ${targetRel.version}`,
    JSON.stringify({ added: 0, removed: 0, modified: 0, disabled: 0, items: [] }),
    artifactPath,
    nowIso,
    id
  );

  db.prepare(`UPDATE node_groups SET canary_release_id = NULL WHERE id = ?`).run(groupId);

  const insertTask = db.prepare(
    `INSERT INTO release_node_tasks (id, release_id, node_id, hostname, ip, batch, stage, rules_loaded, rules_failed, reload_duration_ms, error_message, updated_at)
     VALUES (?, ?, ?, ?, ?, 'full', 'pending', 0, 0, 0, NULL, ?)`
  );
  const taskIds: string[] = [];
  for (const n of groupNodes) {
    const tid = uid('tsk');
    insertTask.run(tid, rollbackRelId, n.id, n.hostname, n.ip, nowIso);
    taskIds.push(tid);
  }

  writeAuditLog({
    action: 'release.rollback',
    target_type: 'release',
    target_id: rollbackRelId,
    target_name: `${targetRel.group_name} · ${rollbackVersion}`,
    summary: `触发一键回滚：将 ${groupNodes.length} 台节点规则快照恢复至 ${targetRel.version} (SHA-256: ${String(targetRel.sha256).slice(0, 12)})`,
    details: { target_version: targetRel.version, target_release_id: id },
  });

  broadcastUI('release_created', { release_id: rollbackRelId, group_id: groupId });
  dispatchTasksToNodes(
    rollbackRelId,
    rollbackVersion,
    String(targetRel.sha256),
    Number(targetRel.total_rules),
    taskIds,
    false
  );

  const createdRow = db
    .prepare(`SELECT r.*, g.name as group_name FROM releases r LEFT JOIN node_groups g ON r.group_id = g.id WHERE r.id = ?`)
    .get(rollbackRelId) as Record<string, unknown>;
  const tasks = (
    db.prepare(`SELECT * FROM release_node_tasks WHERE release_id = ?`).all(rollbackRelId) as Record<string, unknown>[]
  ).map(mapReleaseTask);

  res.status(201).json(mapRelease(createdRow, tasks));
});

app.get('/api/releases/:id/artifact', (req, res) => {
  const row = db.prepare('SELECT version, artifact_path FROM releases WHERE id = ?').get(req.params.id) as
    | { version: string; artifact_path: string }
    | undefined;
  if (!row || !fs.existsSync(row.artifact_path)) {
    return res.status(404).json({ error: '规则快照文件不存在' });
  }
  res.setHeader('Content-Type', 'text/plain; charset=utf-8');
  res.setHeader('Content-Disposition', `attachment; filename="suricata-${row.version}.rules"`);
  res.send(fs.readFileSync(row.artifact_path, 'utf-8'));
});

// -------------------- Audit Logs --------------------
app.get('/api/audit-logs', (req, res) => {
  const { target_type, status, q } = req.query as Record<string, string | undefined>;
  let sql = 'SELECT * FROM audit_logs WHERE 1=1';
  const params: unknown[] = [];
  if (target_type && target_type !== 'all') {
    sql += ' AND target_type = ?';
    params.push(target_type);
  }
  if (status && status !== 'all') {
    sql += ' AND status = ?';
    params.push(status);
  }
  if (q && q.trim()) {
    sql += ' AND (summary LIKE ? OR target_name LIKE ? OR action LIKE ?)';
    const like = `%${q.trim()}%`;
    params.push(like, like, like);
  }
  sql += ' ORDER BY created_at DESC LIMIT 120';
  const rows = db.prepare(sql).all(...params) as Record<string, unknown>[];
  res.json(rows.map(mapAuditLog));
});

// -------------------- Real Agent Control Plane APIs --------------------
app.get('/api/agent/script', (req, res) => {
  try {
    const groupSlug = sanitizeGroupSlug(String(req.query.group_slug || 'prod-core'));
    const isCanary = String(req.query.canary || 'false').toLowerCase() === 'true';
    const baseUrl = resolveControlPlaneBaseUrl(req);
    const tokenInfo = getAgentAuthTokenInfo();

    res.json({
      agent_version: AGENT_VERSION,
      control_plane_url: baseUrl,
      group_slug: groupSlug,
      agent_token: tokenInfo.token,
      token_source: tokenInfo.source,
      token_rotated_at: tokenInfo.rotated_at,
      one_click_command: generateOneClickCommand(baseUrl, groupSlug, tokenInfo.token, isCanary),
      install_script: generateInstallShellScript(baseUrl, groupSlug, tokenInfo.token, isCanary),
      env_file: generateAgentEnvFile(baseUrl, groupSlug, tokenInfo.token, { isCanary }),
      python_script: readPythonAgentSource(),
      systemd_unit: generateSystemdUnit(),
    });
  } catch (err: unknown) {
    res.status(400).json({ error: err instanceof Error ? err.message : '生成 Agent 部署包失败' });
  }
});

app.post('/api/agent/token/rotate', (_req, res) => {
  try {
    const rotated = rotateAgentAuthToken();
    writeAuditLog({
      action: 'agent.token_rotate',
      target_type: 'node',
      target_id: 'agent_auth_token',
      target_name: 'Agent 接入密钥',
      summary: '轮换探针 Agent 接入密钥（旧密钥立即失效，已自动重启本地测试节点并使用新密钥重连）',
    });
    restartLocalTestAgents(PORT);
    res.json({
      agent_token: rotated.token,
      token_source: rotated.source,
      token_rotated_at: rotated.rotated_at,
    });
  } catch (err: unknown) {
    res.status(400).json({ error: err instanceof Error ? err.message : '轮换密钥失败' });
  }
});

app.get('/api/agent/install.sh', requireAgentAuth, (req, res) => {
  try {
    const groupSlug = sanitizeGroupSlug(String(req.query.group || req.query.group_slug || 'prod-core'));
    const isCanary = String(req.query.canary || 'false').toLowerCase() === 'true';
    const baseUrl = resolveControlPlaneBaseUrl(req);
    const { token } = getAgentAuthTokenInfo();
    const script = generateInstallShellScript(baseUrl, groupSlug, token, isCanary);
    res.setHeader('Content-Type', 'text/x-shellscript; charset=utf-8');
    res.send(script);
  } catch (err: unknown) {
    res.status(400).json({ error: err instanceof Error ? err.message : 'Invalid parameters' });
  }
});

app.get('/api/agent/download/agent.py', requireAgentAuth, (_req, res) => {
  res.setHeader('Content-Type', 'text/x-python; charset=utf-8');
  res.setHeader('Content-Disposition', 'attachment; filename="ruleguard-agent.py"');
  res.send(readPythonAgentSource());
});

app.get('/api/agent/ping', requireAgentAuth, (_req, res) => {
  res.json({ ok: true, authenticated: true, control_plane_agent_version: AGENT_VERSION });
});

app.post('/api/agent/register', requireAgentAuth, (req, res) => {
  const {
    hostname,
    ip,
    group_slug = 'prod-core',
    is_canary = false,
    suricata_version = '7.x',
    arkime_node = '',
    agent_version = '',
  } = req.body;
  if (!hostname || typeof hostname !== 'string') return res.status(400).json({ error: 'hostname is required' });

  const cleanHostname = hostname.trim().slice(0, 128);
  const cleanIp = typeof ip === 'string' && ip.trim() ? ip.trim().slice(0, 64) : '127.0.0.1';
  const cleanSuriVer = typeof suricata_version === 'string' && suricata_version.trim() ? suricata_version.trim().slice(0, 32) : '7.x';
  const cleanAgentVer = typeof agent_version === 'string' ? agent_version.trim().slice(0, 32) : '';
  const cleanArkime = typeof arkime_node === 'string' && arkime_node.trim() ? arkime_node.trim().slice(0, 128) : `arkime-${cleanHostname}`;

  const group = db.prepare('SELECT id FROM node_groups WHERE slug = ?').get(String(group_slug)) as { id: string } | undefined;
  const groupId = group?.id || 'grp_prod_core';
  const nowIso = new Date().toISOString();

  const existing = db.prepare('SELECT * FROM sensor_nodes WHERE hostname = ?').get(cleanHostname) as Record<string, unknown> | undefined;
  if (existing) {
    db.prepare(
      `UPDATE sensor_nodes
       SET ip = ?, group_id = ?, is_simulated = 0, suricata_version = ?, agent_version = ?, arkime_node = ?,
           status = 'online', last_heartbeat_at = ?
       WHERE id = ?`
    ).run(cleanIp || existing.ip, groupId, cleanSuriVer, cleanAgentVer, cleanArkime, nowIso, existing.id);
    const updated = db.prepare('SELECT * FROM sensor_nodes WHERE id = ?').get(existing.id) as Record<string, unknown>;
    broadcastUI('node_updated', { node_id: String(existing.id) });
    return res.json({ node: { ...mapSensorNode(updated), sse_connected: agentStreams.has(String(existing.id)) } });
  }

  const id = uid('node');
  db.prepare(
    `INSERT INTO sensor_nodes (id, engine_type, hostname, ip, group_id, is_canary, is_simulated, suricata_version, agent_version, arkime_node, status, last_heartbeat_at)
     VALUES (?, 'suricata', ?, ?, ?, ?, 0, ?, ?, ?, 'online', ?)`
  ).run(id, cleanHostname, cleanIp, groupId, is_canary ? 1 : 0, cleanSuriVer, cleanAgentVer, cleanArkime, nowIso);

  writeAuditLog({
    action: 'agent.register',
    target_type: 'node',
    target_id: id,
    target_name: cleanHostname,
    summary: `真实探针 Agent (v${cleanAgentVer || 'unknown'}) 上线注册：${cleanHostname} (${cleanIp}) · Suricata ${cleanSuriVer} -> ${group_slug}`,
  });

  const created = db.prepare('SELECT * FROM sensor_nodes WHERE id = ?').get(id) as Record<string, unknown>;
  broadcastUI('node_updated', { node_id: id });
  res.status(201).json({ node: { ...mapSensorNode(created), sse_connected: false } });
});

app.get('/api/agent/stream', requireAgentAuth, (req, res) => {
  const nodeId = String(req.query.node_id || '').trim();
  if (!nodeId) return res.status(400).json({ error: 'node_id required' });

  const node = db.prepare('SELECT id FROM sensor_nodes WHERE id = ?').get(nodeId) as { id: string } | undefined;
  if (!node) return res.status(404).json({ error: 'node not registered' });

  res.setHeader('Content-Type', 'text/event-stream');
  res.setHeader('Cache-Control', 'no-cache');
  res.setHeader('Connection', 'keep-alive');
  res.setHeader('X-Accel-Buffering', 'no');
  res.flushHeaders?.();
  res.write(`data: ${JSON.stringify({ type: 'connected', node_id: nodeId })}\n\n`);

  const set = agentStreams.get(nodeId) ?? new Set<express.Response>();
  set.add(res);
  agentStreams.set(nodeId, set);
  broadcastUI('node_updated', { node_id: nodeId, sse_connected: true });

  req.on('close', () => {
    set.delete(res);
    if (set.size === 0) {
      agentStreams.delete(nodeId);
      broadcastUI('node_updated', { node_id: nodeId, sse_connected: false });
    }
  });
});

app.post('/api/agent/heartbeat', requireAgentAuth, (req, res) => {
  const {
    node_id,
    agent_version = '',
    suricata_version = '',
    current_release_id,
    current_version,
    current_sha256 = '',
    rules_loaded = 0,
    rules_failed = 0,
    reload_duration_ms = 0,
  } = req.body;
  if (!node_id) return res.status(400).json({ error: 'node_id required' });

  const node = db.prepare('SELECT * FROM sensor_nodes WHERE id = ?').get(node_id) as Record<string, unknown> | undefined;
  if (!node) return res.status(404).json({ error: 'node not registered' });

  const nowIso = new Date().toISOString();
  const prevStatus = String(node.status);
  const nextStatus = Number(rules_failed) > 0 ? 'degraded' : 'online';
  db.prepare(
    `UPDATE sensor_nodes
     SET status = ?,
         agent_version = CASE WHEN ? != '' THEN ? ELSE agent_version END,
         suricata_version = CASE WHEN ? != '' THEN ? ELSE suricata_version END,
         current_release_id = COALESCE(?, current_release_id),
         current_version = COALESCE(?, current_version),
         rules_loaded = ?, rules_failed = ?, reload_duration_ms = ?, last_heartbeat_at = ?
     WHERE id = ?`
  ).run(
    nextStatus,
    String(agent_version || ''),
    String(agent_version || ''),
    String(suricata_version || ''),
    String(suricata_version || ''),
    current_release_id ?? null,
    current_version ?? null,
    Number(rules_loaded) || 0,
    Number(rules_failed) || 0,
    Number(reload_duration_ms) || 0,
    nowIso,
    node_id
  );

  if (prevStatus === 'offline') {
    writeAuditLog({
      action: 'agent.online',
      target_type: 'node',
      target_id: String(node_id),
      target_name: String(node.hostname),
      summary: `探针节点 ${node.hostname} 恢复心跳上报，状态转为在线`,
    });
    broadcastUI('node_updated', { node_id });
  }

  // 1. First check if this node has an active pending task (canary, full rollout, or rollback)
  let desired_release: { id: string; version: string; sha256: string; force?: boolean } | null = null;
  const pendingTask = db
    .prepare(
      `SELECT r.id, r.version, r.sha256
       FROM release_node_tasks t
       JOIN releases r ON t.release_id = r.id
       WHERE t.node_id = ?
         AND t.stage = 'pending'
         AND r.status IN ('canary_running', 'full_rolling')
       ORDER BY r.created_at DESC
       LIMIT 1`
    )
    .get(node_id) as { id: string; version: string; sha256: string } | undefined;

  if (pendingTask) {
    desired_release = { ...pendingTask, force: true };
  } else {
    // 2. Otherwise check if the group's active baseline release differs from node's version/sha256
    const group = db.prepare('SELECT active_release_id FROM node_groups WHERE id = ?').get(node.group_id) as
      | { active_release_id: string | null }
      | undefined;
    if (group?.active_release_id) {
      const rel = db.prepare('SELECT id, version, sha256 FROM releases WHERE id = ?').get(group.active_release_id) as
        | { id: string; version: string; sha256: string }
        | undefined;
      if (
        rel &&
        (rel.id !== current_release_id || (current_sha256 && rel.sha256 && current_sha256 !== rel.sha256))
      ) {
        desired_release = rel;
      }
    }
  }

  res.json({ ok: true, desired_release });
});

const VALID_REPORT_STAGES = new Set<NodeTaskStage>([
  'pending',
  'downloading',
  'precheck',
  'reloading',
  'succeeded',
  'failed',
  'skipped',
]);

app.post('/api/agent/report', requireAgentAuth, (req, res) => {
  const {
    node_id,
    release_id,
    stage,
    rules_loaded = 0,
    rules_failed = 0,
    reload_duration_ms = 0,
    error_message = null,
    failed_rule_details = [],
  } = req.body;

  if (!node_id || !release_id || !VALID_REPORT_STAGES.has(stage)) {
    return res.status(400).json({ error: 'Invalid report payload' });
  }

  const nowIso = new Date().toISOString();
  db.prepare(
    `UPDATE release_node_tasks
     SET stage = ?, rules_loaded = ?, rules_failed = ?, reload_duration_ms = ?, error_message = ?, updated_at = ?
     WHERE release_id = ? AND node_id = ?`
  ).run(
    stage,
    Number(rules_loaded) || 0,
    Number(rules_failed) || 0,
    Number(reload_duration_ms) || 0,
    error_message ? String(error_message).slice(0, 1000) : null,
    nowIso,
    release_id,
    node_id
  );

  if (stage === 'succeeded' || stage === 'failed') {
    const rel = db.prepare('SELECT version FROM releases WHERE id = ?').get(release_id) as { version: string } | undefined;
    const safeDetails = Array.isArray(failed_rule_details) ? failed_rule_details.slice(0, 50).map(String) : [];
    db.prepare(
      `UPDATE sensor_nodes
       SET status = ?, current_release_id = CASE WHEN ? = 'succeeded' THEN ? ELSE current_release_id END,
           current_version = CASE WHEN ? = 'succeeded' THEN ? ELSE current_version END,
           rules_loaded = ?, rules_failed = ?, failed_rule_details_json = ?, reload_duration_ms = ?, last_reload_at = ?, last_heartbeat_at = ?
       WHERE id = ?`
    ).run(
      stage === 'succeeded' ? 'online' : 'degraded',
      stage,
      release_id,
      stage,
      rel?.version ?? null,
      Number(rules_loaded) || 0,
      Number(rules_failed) || 0,
      JSON.stringify(safeDetails),
      Number(reload_duration_ms) || 0,
      nowIso,
      nowIso,
      node_id
    );
    updateReleaseStatusFromTasks(release_id);
  }

  broadcastUI('task_stage', { release_id, node_id, stage });
  res.json({ ok: true });
});

app.get('/api/agent/bundle/:releaseId', requireAgentAuth, (req, res) => {
  const row = db.prepare('SELECT artifact_path FROM releases WHERE id = ?').get(req.params.releaseId) as
    | { artifact_path: string }
    | undefined;
  if (!row) {
    return res.status(404).json({ error: 'Bundle not found' });
  }
  const resolvedArtifact = path.resolve(row.artifact_path);
  const resolvedBase = path.resolve(SNAPSHOT_DIR);
  if (!resolvedArtifact.startsWith(resolvedBase + path.sep) || !fs.existsSync(resolvedArtifact)) {
    return res.status(404).json({ error: 'Bundle not found' });
  }
  res.setHeader('Content-Type', 'text/plain; charset=utf-8');
  res.send(fs.readFileSync(resolvedArtifact, 'utf-8'));
});

// ============================================================================
// Vite Dev Middleware / Production Static Serving on Port 3000
// ============================================================================
const PORT = 3000;

async function startServer() {
  if (process.env.NODE_ENV === 'production') {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  } else {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`RuleGuard Control Plane listening on http://0.0.0.0:${PORT}`);
    setTimeout(() => startLocalTestAgents(PORT), 500);
  });
}

process.on('SIGTERM', () => {
  stopLocalTestAgents();
  process.exit(0);
});

process.on('SIGINT', () => {
  stopLocalTestAgents();
  process.exit(0);
});

process.on('exit', () => {
  stopLocalTestAgents();
});

startServer();
