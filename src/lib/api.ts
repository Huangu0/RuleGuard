import type {
  AuditLog,
  ConflictItem,
  CustomRule,
  EngineCapability,
  NodeGroup,
  OverviewStats,
  ReleaseDiffSummary,
  ReleaseMode,
  ReleaseRecord,
  RuleItem,
  RuleOverride,
  RuleSource,
  SensorNode,
  SuricataUpdateConfigPreview,
  ValidationReport,
} from '../types/ruleguard';

async function request<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(url, {
    headers: { 'Content-Type': 'application/json', ...(init?.headers || {}) },
    ...init,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const err = new Error(data.error || `请求失败 (${res.status})`) as Error & {
      validation?: ValidationReport;
      status?: number;
    };
    err.validation = data.validation;
    err.status = res.status;
    throw err;
  }
  return data as T;
}

export const api = {
  getOverview: () => request<OverviewStats>('/api/overview'),
  getEngines: () => request<EngineCapability[]>('/api/engines'),

  // Sources
  getSources: () => request<RuleSource[]>('/api/sources'),
  createSource: (body: Partial<RuleSource>) =>
    request<RuleSource>('/api/sources', { method: 'POST', body: JSON.stringify(body) }),
  updateSource: (id: string, body: Partial<RuleSource>) =>
    request<RuleSource>(`/api/sources/${id}`, { method: 'PATCH', body: JSON.stringify(body) }),
  syncSource: (id: string) =>
    request<{ source: RuleSource; added: number }>(`/api/sources/${id}/sync`, { method: 'POST' }),
  importOfflineRules: (id: string, raw_rules: string, category?: string) =>
    request<{ imported: number; updated: number; errors: string[]; total_rules: number }>(`/api/sources/${id}/import`, {
      method: 'POST',
      body: JSON.stringify({ raw_rules, category }),
    }),

  // Rules & Overrides
  getRules: (params: Record<string, string | undefined>) => {
    const sp = new URLSearchParams();
    Object.entries(params).forEach(([k, v]) => {
      if (v !== undefined && v !== '') sp.set(k, v);
    });
    return request<RuleItem[]>(`/api/rules?${sp.toString()}`);
  },
  getOverrides: (groupId?: string) =>
    request<{ overrides: RuleOverride[]; conflicts: ConflictItem[] }>(
      `/api/overrides${groupId ? `?group_id=${encodeURIComponent(groupId)}` : ''}`
    ),
  createOverride: (body: {
    group_id: string | null;
    match_type: RuleOverride['match_type'];
    match_value: string;
    action_type: RuleOverride['action_type'];
    target_value?: string;
    reason?: string;
  }) => request<RuleOverride>('/api/overrides', { method: 'POST', body: JSON.stringify(body) }),
  toggleOverride: (id: string, enabled: boolean) =>
    request<RuleOverride>(`/api/overrides/${id}`, { method: 'PATCH', body: JSON.stringify({ enabled }) }),
  deleteOverride: (id: string) => request<{ deleted: boolean }>(`/api/overrides/${id}`, { method: 'DELETE' }),

  // Validation
  validateRule: (raw_rule: string, exclude_custom_id?: string, group_id?: string | null) =>
    request<ValidationReport>('/api/validate', {
      method: 'POST',
      body: JSON.stringify({ raw_rule, exclude_custom_id, group_id }),
    }),

  // Custom Rules
  getCustomRules: () => request<CustomRule[]>('/api/custom-rules'),
  createCustomRule: (body: {
    name: string;
    group_id: string | null;
    raw_rule: string;
    description: string;
    enabled: boolean;
  }) => request<{ rule: CustomRule; validation: ValidationReport }>('/api/custom-rules', { method: 'POST', body: JSON.stringify(body) }),
  updateCustomRule: (
    id: string,
    body: Partial<{ name: string; group_id: string | null; raw_rule: string; description: string; enabled: boolean }>
  ) =>
    request<{ rule: CustomRule; validation: ValidationReport }>(`/api/custom-rules/${id}`, {
      method: 'PUT',
      body: JSON.stringify(body),
    }),
  deleteCustomRule: (id: string) => request<{ deleted: boolean }>(`/api/custom-rules/${id}`, { method: 'DELETE' }),

  // Node Groups & Nodes
  getGroups: () => request<NodeGroup[]>('/api/groups'),
  createGroup: (body: {
    name: string;
    slug: string;
    environment: NodeGroup['environment'];
    description: string;
    source_ids: string[];
  }) => request<NodeGroup>('/api/groups', { method: 'POST', body: JSON.stringify(body) }),
  updateGroup: (id: string, body: Partial<NodeGroup>) =>
    request<NodeGroup>(`/api/groups/${id}`, { method: 'PUT', body: JSON.stringify(body) }),
  getGroupConfigs: (id: string) =>
    request<{ configs: SuricataUpdateConfigPreview; validation: ValidationReport; sha256: string }>(
      `/api/groups/${id}/configs`
    ),

  getNodes: (groupId?: string) =>
    request<SensorNode[]>(`/api/nodes${groupId ? `?group_id=${encodeURIComponent(groupId)}` : ''}`),
  createNode: (body: {
    hostname: string;
    ip: string;
    group_id: string;
    is_canary: boolean;
    arkime_node?: string;
    suricata_version?: string;
  }) => request<SensorNode>('/api/nodes', { method: 'POST', body: JSON.stringify(body) }),
  updateNode: (id: string, body: Partial<{ group_id: string; is_canary: boolean }>) =>
    request<SensorNode>(`/api/nodes/${id}`, { method: 'PATCH', body: JSON.stringify(body) }),
  syncNode: (id: string) =>
    request<{ ok: boolean; pushed_via_sse: boolean; version: string; message: string }>(`/api/nodes/${id}/sync`, {
      method: 'POST',
    }),
  getNodeRuntime: (id: string) =>
    request<{
      node_id: string;
      hostname: string;
      sse_connected: boolean;
      status: string;
      suricata_version: string;
      agent_version: string;
      current_version: string | null;
      rules_loaded: number;
      rules_failed: number;
      failed_rule_details: string[];
      is_local_managed: boolean;
      pid: number | null;
      rules_path: string;
      rules_file_bytes: number;
      log_tail: string[];
    }>(`/api/nodes/${id}/runtime`),
  deleteNode: (id: string) => request<{ deleted: boolean }>(`/api/nodes/${id}`, { method: 'DELETE' }),

  // Releases & Rollback
  getReleases: (groupId?: string) =>
    request<ReleaseRecord[]>(`/api/releases${groupId ? `?group_id=${encodeURIComponent(groupId)}` : ''}`),
  previewRelease: (group_id: string) =>
    request<{
      next_version: string;
      sha256: string;
      total_rules: number;
      disabled_rules: number;
      modified_rules: number;
      custom_rules: number;
      validation: ValidationReport;
      diff_summary: ReleaseDiffSummary;
      configs: SuricataUpdateConfigPreview;
    }>('/api/releases/preview', { method: 'POST', body: JSON.stringify({ group_id }) }),
  createRelease: (body: {
    group_id: string;
    mode: ReleaseMode;
    canary_node_ids?: string[];
    notes?: string;
    simulate_canary_failure?: boolean;
  }) => request<ReleaseRecord>('/api/releases', { method: 'POST', body: JSON.stringify(body) }),
  promoteRelease: (id: string) =>
    request<{ promoted: boolean; remaining_count: number }>(`/api/releases/${id}/promote`, { method: 'POST' }),
  rollbackRelease: (id: string) => request<ReleaseRecord>(`/api/releases/${id}/rollback`, { method: 'POST' }),

  // Audit & Agent
  getAuditLogs: (params: Record<string, string | undefined>) => {
    const sp = new URLSearchParams();
    Object.entries(params).forEach(([k, v]) => {
      if (v && v !== 'all') sp.set(k, v);
    });
    return request<AuditLog[]>(`/api/audit-logs?${sp.toString()}`);
  },
  getAgentScript: (groupSlug: string, canary = false) =>
    request<{
      agent_version: string;
      control_plane_url: string;
      group_slug: string;
      agent_token: string;
      token_source: 'env' | 'database';
      token_rotated_at: string;
      one_click_command: string;
      install_script: string;
      env_file: string;
      python_script: string;
      systemd_unit: string;
    }>(`/api/agent/script?group_slug=${encodeURIComponent(groupSlug)}&canary=${canary ? 'true' : 'false'}`),
  rotateAgentToken: () =>
    request<{
      agent_token: string;
      token_source: 'env' | 'database';
      token_rotated_at: string;
    }>('/api/agent/token/rotate', { method: 'POST' }),
};

export function formatTime(iso: string | null | undefined): string {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString('zh-CN', {
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hour12: false,
  });
}

export function formatRelativeTime(iso: string | null | undefined): string {
  if (!iso) return '从未';
  const diffSec = Math.max(0, Math.floor((Date.now() - new Date(iso).getTime()) / 1000));
  if (diffSec < 60) return `${diffSec} 秒前`;
  if (diffSec < 3600) return `${Math.floor(diffSec / 60)} 分钟前`;
  if (diffSec < 86400) return `${Math.floor(diffSec / 3600)} 小时前`;
  return `${Math.floor(diffSec / 86400)} 天前`;
}

export function releaseStatusLabel(status: ReleaseRecord['status']): string {
  const map: Record<ReleaseRecord['status'], string> = {
    draft: '草稿',
    validated: '校验通过',
    canary_running: '灰度下发中',
    canary_verified: '灰度已验证',
    canary_failed: '灰度异常阻断',
    full_rolling: '全量同步中',
    completed: '已生效',
    rolled_back: '已回滚',
    failed: '发布失败',
  };
  return map[status] || status;
}

export function taskStageLabel(stage: string): string {
  const map: Record<string, string> = {
    pending: '等待同步',
    downloading: '下载与SHA256校验',
    precheck: 'suricata -T 预检',
    reloading: 'suricatasc 热加载',
    succeeded: '已生效',
    failed: '执行失败',
    skipped: '待灰度推进',
  };
  return map[stage] || stage;
}
