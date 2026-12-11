export type EngineType = 'suricata' | 'waf_modsecurity' | 'waf_coraza' | 'waf_openresty';

export type OverrideAction =
  | 'disable'
  | 'enable'
  | 'modify_action'
  | 'modify_structured'
  | 'modify_regex';
export type OverrideMatchType = 'sid' | 'classtype' | 'regex';

export interface StructuredRuleHeader {
  action: string;
  protocol: string;
  srcIp: string;
  srcPort: string;
  direction: '->' | '<>';
  dstIp: string;
  dstPort: string;
}

export interface StructuredRuleOption {
  key: string;
  value: string;
  isFlag: boolean;
}

export interface StructuredOptionOp {
  op: 'update' | 'delete' | 'add' | 'move';
  key: string;
  occurrence?: number;
  newKey?: string;
  value?: string;
  isFlag?: boolean;
  beforeKey?: string;
  beforeOcc?: number;
}

export interface StructuredRulePatch {
  header?: Partial<StructuredRuleHeader>;
  options?: StructuredOptionOp[];
}

export type ReleaseMode = 'canary' | 'full';
export type ReleaseStatus =
  | 'draft'
  | 'validated'
  | 'canary_running'
  | 'canary_verified'
  | 'canary_failed'
  | 'full_rolling'
  | 'completed'
  | 'rolled_back'
  | 'failed';

export type NodeTaskStage =
  | 'pending'
  | 'downloading'
  | 'precheck'
  | 'reloading'
  | 'succeeded'
  | 'failed'
  | 'skipped';

export interface RuleSource {
  id: string;
  engine_type: EngineType;
  name: string;
  slug: string;
  source_type: 'online' | 'offline';
  url: string;
  description: string;
  enabled: boolean;
  sync_schedule: string;
  rule_count: number;
  version_hash: string;
  last_synced_at: string;
  last_sync_status: 'success' | 'failed' | 'never';
}

export interface RuleItem {
  id: string;
  engine_type: EngineType;
  source_id: string;
  source_name?: string;
  sid: number;
  rev: number;
  action: string;
  protocol: string;
  classtype: string;
  msg: string;
  category: string;
  raw_rule: string;
  default_enabled: boolean;
  updated_at: string;
  // Enriched computed fields when queried with group scope
  effective_enabled?: boolean;
  effective_action?: string;
  effective_rule?: string;
  applied_overrides?: RuleOverride[];
}

export interface RuleOverride {
  id: string;
  engine_type: EngineType;
  group_id: string | null; // null means global override
  group_name?: string;
  match_type: OverrideMatchType;
  match_value: string;
  action_type: OverrideAction;
  target_value: string; // e.g. 'drop' for modify_action, or '"old" "new"' for modify_regex
  reason: string;
  enabled: boolean;
  created_by: string;
  created_at: string;
}

export interface CustomRule {
  id: string;
  engine_type: EngineType;
  group_id: string | null; // null means all groups
  group_name?: string;
  name: string;
  sid: number;
  rev: number;
  action: string;
  protocol: string;
  classtype: string;
  msg: string;
  raw_rule: string;
  description: string;
  enabled: boolean;
  validation_status: 'valid' | 'warning' | 'error';
  validation_message: string;
  updated_by: string;
  updated_at: string;
}

export interface NodeGroup {
  id: string;
  engine_type: EngineType;
  name: string;
  slug: string;
  environment: 'production' | 'dmz' | 'staging';
  description: string;
  source_ids: string[];
  active_release_id: string | null;
  active_version?: string | null;
  canary_release_id: string | null;
  canary_version?: string | null;
  suricata_vars: Record<string, string>;
  pending_changes: number;
  node_count?: number;
  online_count?: number;
  failed_rules_total?: number;
  created_at: string;
}

export interface SensorNode {
  id: string;
  engine_type: EngineType;
  hostname: string;
  ip: string;
  group_id: string;
  group_name?: string;
  is_canary: boolean;
  is_simulated: boolean;
  suricata_version: string;
  agent_version?: string;
  sse_connected?: boolean;
  arkime_node: string;
  status: 'online' | 'degraded' | 'offline';
  current_release_id: string | null;
  current_version: string | null;
  rules_loaded: number;
  rules_failed: number;
  failed_rule_details: string[];
  reload_duration_ms: number;
  last_reload_at: string | null;
  last_heartbeat_at: string;
}

export interface ValidationIssue {
  line: number;
  sid?: number;
  severity: 'error' | 'warning';
  code: string;
  message: string;
  suggestion?: string;
}

export interface ConflictItem {
  sid: number;
  severity: 'error' | 'warning';
  kind: 'duplicate_custom_sid' | 'source_sid_collision' | 'override_conflict' | 'sid_range_warning';
  message: string;
  sources: string[];
}

export interface ValidationReport {
  valid: boolean;
  validator_mode: 'suricata-sandbox' | 'ast-strict-validator';
  parsed_count: number;
  error_count: number;
  warning_count: number;
  issues: ValidationIssue[];
  conflicts: ConflictItem[];
}

export interface DiffChangeItem {
  sid: number;
  msg: string;
  change_type: 'added' | 'removed' | 'modified' | 'disabled';
  before?: string;
  after?: string;
}

export interface ReleaseDiffSummary {
  added: number;
  removed: number;
  modified: number;
  disabled: number;
  items: DiffChangeItem[];
}

export interface ReleaseNodeTask {
  id: string;
  release_id: string;
  node_id: string;
  hostname: string;
  ip: string;
  batch: 'canary' | 'full';
  stage: NodeTaskStage;
  rules_loaded: number;
  rules_failed: number;
  reload_duration_ms: number;
  error_message: string | null;
  updated_at: string;
}

export interface ReleaseRecord {
  id: string;
  engine_type: EngineType;
  group_id: string;
  group_name?: string;
  version: string;
  mode: ReleaseMode;
  status: ReleaseStatus;
  sha256: string;
  total_rules: number;
  disabled_rules: number;
  modified_rules: number;
  custom_rules: number;
  validator_mode: string;
  notes: string;
  diff_summary: ReleaseDiffSummary;
  created_by: string;
  created_at: string;
  completed_at: string | null;
  rollback_from_id: string | null;
  tasks?: ReleaseNodeTask[];
}

export interface AuditLog {
  id: string;
  engine_type: EngineType;
  actor: string;
  action: string;
  target_type: 'source' | 'rule' | 'override' | 'custom_rule' | 'group' | 'node' | 'release';
  target_id: string;
  target_name: string;
  summary: string;
  details: Record<string, unknown>;
  status: 'success' | 'failed';
  created_at: string;
}

export interface SuricataUpdateConfigPreview {
  update_yaml: string;
  disable_conf: string;
  enable_conf: string;
  modify_conf: string;
  local_rules: string;
  compiled_stats: {
    total_active: number;
    disabled_count: number;
    modified_count: number;
    custom_count: number;
  };
}

export interface EngineCapability {
  engine_type: EngineType;
  display_name: string;
  phase: 'Phase 1 (已启用)' | 'Phase 2 (预留扩展)';
  status: 'active' | 'planned';
  compiler_driver: string;
  reload_protocol: string;
  rule_syntax: string;
  description: string;
  capabilities: string[];
}

export interface OverviewStats {
  total_nodes: number;
  online_nodes: number;
  degraded_nodes: number;
  offline_nodes: number;
  total_groups: number;
  total_sources: number;
  enabled_sources: number;
  total_source_rules: number;
  total_overrides: number;
  total_custom_rules: number;
  active_canary_releases: number;
  total_failed_rules_across_cluster: number;
  pending_groups_count: number;
  host_has_suricata_bin: boolean;
  host_has_suricata_update_bin: boolean;
}
