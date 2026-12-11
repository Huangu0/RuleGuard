import type {
  ConflictItem,
  CustomRule,
  EngineCapability,
  EngineType,
  NodeGroup,
  RuleItem,
  RuleOverride,
  RuleSource,
  SuricataUpdateConfigPreview,
  ValidationReport,
} from '../../src/types/ruleguard.ts';

export interface CompileContext {
  group: NodeGroup;
  sources: RuleSource[];
  sourceRules: RuleItem[];
  overrides: RuleOverride[];
  customRules: CustomRule[];
}

export interface CompiledBundle {
  compiledText: string;
  sha256: string;
  totalRules: number;
  disabledRules: number;
  modifiedRules: number;
  customRules: number;
  validation: ValidationReport;
  configs: SuricataUpdateConfigPreview;
  effectiveRulesMap: Map<number, { msg: string; rule: string; enabled: boolean }>;
}

/**
 * EngineAdapter abstracts rule parsing, validation, compilation, and node reload packaging.
 * Phase 1 implements SuricataEngineAdapter; Phase 2 WAF engines plug into this exact contract
 * while reusing NodeGroup, Canary Release State Machine, Snapshot Storage, Agent Sync, and Audit Logs.
 */
export interface EngineAdapter {
  readonly capability: EngineCapability;
  validateRuleText(
    rawText: string,
    existingSourceSids: Map<number, string>,
    existingCustomSids: Map<number, string>,
    overrides?: RuleOverride[]
  ): ValidationReport;
  detectOverrideConflicts(overrides: RuleOverride[]): ConflictItem[];
  compileGroupBundle(ctx: CompileContext): Promise<CompiledBundle>;
}

export const PHASE2_WAF_CAPABILITIES: EngineCapability[] = [
  {
    engine_type: 'waf_modsecurity',
    display_name: 'ModSecurity / OWASP CRS',
    phase: 'Phase 2 (预留扩展)',
    status: 'planned',
    compiler_driver: 'SecRule Compiler + CRS Exclusion Generator',
    reload_protocol: 'nginx -t && nginx -s reload / Apache graceful',
    rule_syntax: 'SecRule / SecRuleRemoveById / SecRuleUpdateActionById',
    description: '复用规则源同步、排除(Exclusion)覆写、分组灰度发布与回滚底座，统一管理 OWASP CRS 与自定义 WAF 拦截规则。',
    capabilities: [
      'OWASP CRS 开源规则集自动同步与版本快照',
      '按域名/业务组生成 SecRuleRemoveById 误报屏蔽与异常评分调整',
      '发布前执行 nginx -t / modsec 语法沙箱预检',
      '灰度流量节点验证后全量平滑热加载',
    ],
  },
  {
    engine_type: 'waf_coraza',
    display_name: 'Coraza WAF (Go / Envoy)',
    phase: 'Phase 2 (预留扩展)',
    status: 'planned',
    compiler_driver: 'Coraza Seclang Parser & Bundle Packager',
    reload_protocol: 'Agent xDS / HTTP Hot-Swap API',
    rule_syntax: 'Seclang Directives + Custom Phase Rules',
    description: '面向云原生网关或 Envoy/Caddy 场景的现代 Go WAF 引擎，直接复用控制面 SSE 实时分发与不可变制品回滚。',
    capabilities: [
      '原生态 Seclang AST 语法校验与规则 ID 冲突检测',
      '零中断热切换规则集与指标回传',
      '与 Suricata 共享统一安全运营审计流水与节点分组模型',
    ],
  },
  {
    engine_type: 'waf_openresty',
    display_name: 'OpenResty / Lua WAF',
    phase: 'Phase 2 (预留扩展)',
    status: 'planned',
    compiler_driver: 'JSON/Lua Policy Packager',
    reload_protocol: 'Shared Dict Atomic Swap / openresty -s reload',
    rule_syntax: 'Structured JSON Matchers + Lua Hooks',
    description: '适用于自研或开源 OpenResty 网关，通过 JSON 策略快照实现毫秒级动态生效，无需重启 Worker。',
    capabilities: [
      '可视化 CC 频率限制与自定义 URI/Header 策略编排',
      '集群节点版本一致性巡检与一键秒级回滚',
    ],
  },
];
