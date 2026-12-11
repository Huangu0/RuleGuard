import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

export interface E2EReport {
  suite: 'live_3node_e2e_prove_it_works';
  control_plane_url: string;
  passed: boolean;
  nodes_verified: Array<{
    hostname: string;
    group_id: string;
    sse_connected: boolean;
    suricata_version: string;
    agent_version: string;
    pid: number | null;
    rules_file_bytes: number;
  }>;
  releases_verified: {
    canary_release_id: string;
    canary_version: string;
    canary_sha256: string;
    override_release_id: string;
    override_version: string;
    override_sha256: string;
    rollback_release_id: string;
    rollback_version: string;
    rollback_restored_sha256: string;
  };
  assertions_passed: number;
}

const BASE = (process.env.RULEGUARD_TEST_URL || 'http://127.0.0.1:3000').replace(/\/$/, '');
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const sha256 = (s: string) => crypto.createHash('sha256').update(s).digest('hex');

async function reqJson<T>(urlPath: string, init?: RequestInit): Promise<{ status: number; data: T }> {
  const res = await fetch(`${BASE}${urlPath}`, {
    headers: { 'Content-Type': 'application/json', ...(init?.headers || {}) },
    ...init,
  });
  const data = (await res.json().catch(() => ({}))) as T;
  return { status: res.status, data };
}

async function mustJson<T>(urlPath: string, init?: RequestInit): Promise<T> {
  const { status, data } = await reqJson<T>(urlPath, init);
  if (status < 200 || status >= 300) {
    throw new Error(`HTTP ${status} on ${urlPath}: ${JSON.stringify(data)}`);
  }
  return data;
}

export async function runLiveE2EVerification(): Promise<E2EReport> {
  let assertions = 0;

  // 1. Wait for 3 real local Python 3 Agent nodes (zero simulated data)
  let nodes: Array<Record<string, any>> = [];
  for (let i = 0; i < 20; i++) {
    nodes = await mustJson<Array<Record<string, any>>>('/api/nodes');
    if (
      nodes.length >= 3 &&
      ['local-sensor-01', 'local-sensor-02', 'local-sensor-03'].every((host) =>
        nodes.some((n) => n.hostname === host && n.sse_connected && n.status === 'online' && !n.is_simulated)
      )
    ) {
      break;
    }
    await sleep(500);
  }

  const s1 = nodes.find((n) => n.hostname === 'local-sensor-01');
  const s2 = nodes.find((n) => n.hostname === 'local-sensor-02');
  const s3 = nodes.find((n) => n.hostname === 'local-sensor-03');
  assert.ok(s1 && s2 && s3, 'All 3 local real Agent nodes must be registered');
  for (const n of [s1, s2, s3]) {
    assert.equal(n.is_simulated, false, `${n.hostname} must NOT be simulated`);
    assert.equal(n.sse_connected, true, `${n.hostname} must have active SSE stream`);
    assert.equal(n.status, 'online');
    assert.equal(n.suricata_version, '7.0.8');
    assert.equal(n.agent_version, '1.2.0');
    assertions += 5;
  }

  // 2. Security Gate: Verify X-Agent-Token constant-time rejection & acceptance
  const unauthPing = await reqJson('/api/agent/ping');
  assert.equal(unauthPing.status, 401, 'Missing X-Agent-Token must return 401');
  const badPing = await reqJson('/api/agent/ping', { headers: { 'X-Agent-Token': 'forged-bad-token' } });
  assert.equal(badPing.status, 401, 'Forged X-Agent-Token must return 401');
  const scriptMeta = await mustJson<{ agent_token: string }>('/api/agent/script?group_slug=prod-core');
  const goodPing = await mustJson<{ ok: boolean; authenticated: boolean }>('/api/agent/ping', {
    headers: { 'X-Agent-Token': scriptMeta.agent_token },
  });
  assert.equal(goodPing.ok, true);
  assert.equal(goodPing.authenticated, true);
  assertions += 4;

  // 3. Static AST Validator Gate (/api/validate): invalid rejected, valid accepted
  const badVal = await mustJson<{ valid: boolean; error_count: number }>('/api/validate', {
    method: 'POST',
    body: JSON.stringify({ raw_rule: 'allow bogus any -> any 99999 (msg:"invalid";)' }),
  });
  assert.equal(badVal.valid, false);
  assert.ok(badVal.error_count >= 1);

  const goodVal = await mustJson<{ valid: boolean; error_count: number }>('/api/validate', {
    method: 'POST',
    body: JSON.stringify({
      raw_rule: 'alert http $EXTERNAL_NET any -> $HOME_NET any (msg:"pstack AST check"; flow:established,to_server; http.uri; content:"/health"; sid:9888001; rev:1;)',
    }),
  });
  assert.equal(goodVal.valid, true);
  assert.equal(goodVal.error_count, 0);
  assertions += 4;

  // 4. Canary Release (rel1) on prod-core targeting local-sensor-01 ONLY
  const rel1 = await mustJson<Record<string, any>>('/api/releases', {
    method: 'POST',
    body: JSON.stringify({
      group_id: 'grp_prod_core',
      mode: 'canary',
      canary_node_ids: [s1.id],
      notes: 'pstack 自动化验证 — Release 1 灰度阶段',
    }),
  });

  let rel1State = rel1;
  for (let i = 0; i < 25; i++) {
    const all = await mustJson<Array<Record<string, any>>>('/api/releases?group_id=grp_prod_core');
    rel1State = all.find((r) => r.id === rel1.id)!;
    if (rel1State.status === 'canary_verified' || rel1State.status === 'canary_failed') break;
    await sleep(400);
  }
  assert.equal(rel1State.status, 'canary_verified', `Expected rel1 canary_verified, got ${rel1State.status}`);

  const s1DiskPath = path.resolve(process.cwd(), 'data/local-nodes/local-sensor-01/rules/suricata.rules');
  const s2DiskPath = path.resolve(process.cwd(), 'data/local-nodes/local-sensor-02/rules/suricata.rules');
  const s3DiskPath = path.resolve(process.cwd(), 'data/local-nodes/local-sensor-03/rules/suricata.rules');

  const s1CanaryHash = sha256(fs.readFileSync(s1DiskPath, 'utf-8'));
  const s2BeforePromoteHash = sha256(fs.readFileSync(s2DiskPath, 'utf-8'));
  assert.equal(s1CanaryHash, rel1State.sha256, 'Canary node disk rules must match rel1 sha256');
  assert.notEqual(s2BeforePromoteHash, rel1State.sha256, 'Non-canary node MUST NOT receive rules before promote');
  assertions += 3;

  // 5. Promote rel1 -> local-sensor-02 converges to rel1.sha256
  await mustJson(`/api/releases/${rel1.id}/promote`, { method: 'POST' });
  for (let i = 0; i < 25; i++) {
    const all = await mustJson<Array<Record<string, any>>>('/api/releases?group_id=grp_prod_core');
    rel1State = all.find((r) => r.id === rel1.id)!;
    if (rel1State.status === 'completed' || rel1State.status === 'failed') break;
    await sleep(400);
  }
  assert.equal(rel1State.status, 'completed');
  assert.equal(sha256(fs.readFileSync(s2DiskPath, 'utf-8')), rel1State.sha256, 'Non-canary disk rules must converge on promote');
  assertions += 2;

  // 6. Structured Rule Modification Override + Release 2 (Full) -> Verify New SHA-256 on Both Nodes
  const createdOv = await mustJson<Record<string, any>>('/api/overrides', {
    method: 'POST',
    body: JSON.stringify({
      group_id: 'grp_prod_core',
      match_type: 'sid',
      match_value: '2019401',
      action_type: 'modify_structured',
      target_value: JSON.stringify({
        header: { action: 'drop' },
        options: [{ op: 'add', key: 'threshold', value: 'type limit, track by_src, count 3, seconds 60' }],
      }),
      reason: 'pstack E2E 结构化修改验证',
    }),
  });

  let rel2State: Record<string, any>;
  try {
    const preview2 = await mustJson<{ configs: { modify_conf: string }; sha256: string }>('/api/releases/preview', {
      method: 'POST',
      body: JSON.stringify({ group_id: 'grp_prod_core' }),
    });
    assert.ok(preview2.configs.modify_conf.includes('2019401'), 'modify.conf must include SID 2019401 override');
    assert.notEqual(preview2.sha256, rel1State.sha256, 'Structured override must produce a distinct compiled sha256');
    assertions += 2;

    const rel2 = await mustJson<Record<string, any>>('/api/releases', {
      method: 'POST',
      body: JSON.stringify({
        group_id: 'grp_prod_core',
        mode: 'full',
        notes: 'pstack 自动化验证 — Release 2（含结构化修改）',
      }),
    });
    rel2State = rel2;
    for (let i = 0; i < 25; i++) {
      const all = await mustJson<Array<Record<string, any>>>('/api/releases?group_id=grp_prod_core');
      rel2State = all.find((r) => r.id === rel2.id)!;
      if (rel2State.status === 'completed' || rel2State.status === 'failed') break;
      await sleep(400);
    }
    assert.equal(rel2State.status, 'completed');
    const s1Rel2Content = fs.readFileSync(s1DiskPath, 'utf-8');
    assert.equal(sha256(s1Rel2Content), rel2State.sha256);
    assert.equal(sha256(fs.readFileSync(s2DiskPath, 'utf-8')), rel2State.sha256);
    const modifiedLine = s1Rel2Content.split('\n').find((l) => l.includes('sid:2019401;')) || '';
    assert.ok(modifiedLine.startsWith('drop http '), `Expected action mutated to drop, got: ${modifiedLine}`);
    assert.ok(modifiedLine.includes('threshold:type limit, track by_src, count 3, seconds 60;'));
    assertions += 5;
  } finally {
    // Clean up temporary test override so production rule policy stays pristine
    await mustJson(`/api/overrides/${createdOv.id}`, { method: 'DELETE' });
  }

  // 7. 1-Click Rollback back to Release 1 -> Prove byte-for-byte disk restoration on BOTH nodes
  const rb = await mustJson<Record<string, any>>(`/api/releases/${rel1.id}/rollback`, { method: 'POST' });
  let rbState = rb;
  for (let i = 0; i < 25; i++) {
    const all = await mustJson<Array<Record<string, any>>>('/api/releases?group_id=grp_prod_core');
    rbState = all.find((r) => r.id === rb.id)!;
    if (rbState.status === 'completed' || rbState.status === 'failed') break;
    await sleep(400);
  }
  assert.equal(rbState.status, 'completed');
  assert.equal(rbState.sha256, rel1State.sha256);
  assert.equal(sha256(fs.readFileSync(s1DiskPath, 'utf-8')), rel1State.sha256, 'Rollback must restore rel1 byte-for-byte on node 01');
  assert.equal(sha256(fs.readFileSync(s2DiskPath, 'utf-8')), rel1State.sha256, 'Rollback must restore rel1 byte-for-byte on node 02');
  const revertedLine = fs.readFileSync(s1DiskPath, 'utf-8').split('\n').find((l) => l.includes('sid:2019401;')) || '';
  assert.ok(revertedLine.startsWith('alert http '), 'Rollback must revert SID 2019401 back to alert action');
  assertions += 5;

  // 8. Also deploy & verify dmz-edge (local-sensor-03)
  const relDmz = await mustJson<Record<string, any>>('/api/releases', {
    method: 'POST',
    body: JSON.stringify({
      group_id: 'grp_dmz_edge',
      mode: 'full',
      notes: 'pstack 自动化验证 — DMZ 边缘节点基线发布',
    }),
  });
  let relDmzState = relDmz;
  for (let i = 0; i < 25; i++) {
    const all = await mustJson<Array<Record<string, any>>>('/api/releases?group_id=grp_dmz_edge');
    relDmzState = all.find((r) => r.id === relDmz.id)!;
    if (relDmzState.status === 'completed' || relDmzState.status === 'failed') break;
    await sleep(400);
  }
  assert.equal(relDmzState.status, 'completed');
  assert.equal(sha256(fs.readFileSync(s3DiskPath, 'utf-8')), relDmzState.sha256);
  assertions += 2;

  // 9. Verify Runtime PID + Log Tail + Audit Trail
  const nodesVerified: E2EReport['nodes_verified'] = [];
  for (const n of [s1, s2, s3]) {
    const rt = await mustJson<Record<string, any>>(`/api/nodes/${n.id}/runtime`);
    assert.equal(rt.is_local_managed, true);
    assert.ok(typeof rt.pid === 'number' && rt.pid > 0, `Expected live PID for ${n.hostname}`);
    assert.ok(rt.rules_file_bytes > 0, `Expected non-empty suricata.rules on ${n.hostname}`);
    assert.ok(Array.isArray(rt.log_tail) && rt.log_tail.length > 0, `Expected non-empty agent.log on ${n.hostname}`);
    assertions += 4;
    nodesVerified.push({
      hostname: n.hostname,
      group_id: n.group_id,
      sse_connected: rt.sse_connected,
      suricata_version: rt.suricata_version,
      agent_version: rt.agent_version,
      pid: rt.pid,
      rules_file_bytes: rt.rules_file_bytes,
    });
  }

  const audits = await mustJson<Array<Record<string, any>>>('/api/audit-logs');
  assert.ok(audits.some((a) => a.action === 'release.rollback'), 'Audit trail must include release.rollback');
  assert.ok(audits.some((a) => a.action === 'release.promote'), 'Audit trail must include release.promote');
  assertions += 2;

  return {
    suite: 'live_3node_e2e_prove_it_works',
    control_plane_url: BASE,
    passed: true,
    nodes_verified: nodesVerified,
    releases_verified: {
      canary_release_id: rel1State.id,
      canary_version: rel1State.version,
      canary_sha256: rel1State.sha256,
      override_release_id: rel2State.id,
      override_version: rel2State.version,
      override_sha256: rel2State.sha256,
      rollback_release_id: rbState.id,
      rollback_version: rbState.version,
      rollback_restored_sha256: rbState.sha256,
    },
    assertions_passed: assertions,
  };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  runLiveE2EVerification()
    .then((res) => {
      console.log(JSON.stringify(res, null, 2));
    })
    .catch((err) => {
      console.error(err);
      process.exit(1);
    });
}
