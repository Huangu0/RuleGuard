import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type {
  ConflictItem,
  CustomRule,
  EngineCapability,
  RuleItem,
  RuleOverride,
  StructuredRulePatch,
  SuricataUpdateConfigPreview,
  ValidationIssue,
  ValidationReport,
} from '../../src/types/ruleguard.ts';
import {
  applyStructuredPatch,
  compileStructuredPatchToModifyConf,
} from '../../src/lib/suricataParser.ts';
import type { CompileContext, CompiledBundle, EngineAdapter } from './adapter.ts';

const VALID_ACTIONS = new Set([
  'alert',
  'pass',
  'drop',
  'reject',
  'rejectsrc',
  'rejectdst',
  'rejectboth',
  'config',
]);

const VALID_PROTOCOLS = new Set([
  'tcp',
  'udp',
  'icmp',
  'ip',
  'http',
  'http1',
  'http2',
  'ftp',
  'ftp-data',
  'tls',
  'smb',
  'dns',
  'dcerpc',
  'dhcp',
  'ssh',
  'smtp',
  'imap',
  'modbus',
  'dnp3',
  'enip',
  'nfs',
  'ike',
  'krb5',
  'ntp',
  'snmp',
  'tftp',
  'sip',
  'rfb',
  'mqtt',
  'rdp',
  'quic',
  'pgsql',
  'websocket',
  'bittorrent-dht',
  'pkthdr',
  'tcp-pkt',
  'tcp-stream',
]);

const VALID_DIRECTIONS = new Set(['->', '<>']);

export interface ParsedSuricataRule {
  line: number;
  action: string;
  protocol: string;
  srcIp: string;
  srcPort: string;
  direction: string;
  dstIp: string;
  dstPort: string;
  optionsRaw: string;
  sid?: number;
  rev?: number;
  msg?: string;
  classtype?: string;
  raw: string;
}

export function checkHostBinary(cmd: string): boolean {
  try {
    execFileSync('which', [cmd], { stdio: 'ignore' });
    return true;
  } catch {
    return false;
  }
}

export const HOST_HAS_SURICATA = checkHostBinary('suricata');
export const HOST_HAS_SURICATA_UPDATE = checkHostBinary('suricata-update');

/**
 * Split a Suricata rule header safely respecting bracket expressions like [80,443]
 */
function tokenizeHeader(header: string): string[] {
  const tokens: string[] = [];
  let current = '';
  let bracketDepth = 0;

  for (let i = 0; i < header.length; i++) {
    const ch = header[i];
    if (ch === '[') bracketDepth++;
    if (ch === ']') bracketDepth = Math.max(0, bracketDepth - 1);

    if (/\s/.test(ch) && bracketDepth === 0) {
      if (current.length > 0) {
        tokens.push(current);
        current = '';
      }
    } else {
      current += ch;
    }
  }
  if (current.length > 0) tokens.push(current);
  return tokens;
}

function validatePortExpr(port: string): boolean {
  if (port === 'any' || port.startsWith('$')) return true;
  const cleaned = port.replace(/^!/, '');
  if (cleaned.startsWith('[') && cleaned.endsWith(']')) {
    return cleaned.length > 2;
  }
  if (/^\d+$/.test(cleaned)) {
    const num = Number(cleaned);
    return num >= 0 && num <= 65535;
  }
  if (/^\d*:\d*$/.test(cleaned) && cleaned !== ':') {
    const [a, b] = cleaned.split(':');
    if (a && (Number(a) < 0 || Number(a) > 65535)) return false;
    if (b && (Number(b) < 0 || Number(b) > 65535)) return false;
    return true;
  }
  return false;
}

export function parseSuricataRuleLine(
  rawLine: string,
  lineNumber = 1
): { parsed?: ParsedSuricataRule; issues: ValidationIssue[] } {
  const issues: ValidationIssue[] = [];
  const trimmed = rawLine.trim();

  if (!trimmed || trimmed.startsWith('#')) {
    return { issues };
  }

  const firstParen = trimmed.indexOf('(');
  const lastParen = trimmed.lastIndexOf(')');

  if (firstParen === -1 || lastParen === -1 || lastParen < firstParen) {
    issues.push({
      line: lineNumber,
      severity: 'error',
      code: 'SYNTAX_OPTIONS_PARENS',
      message: '规则选项区必须由成对的英文圆括号 (...) 包裹',
      suggestion: '例如: alert http any any -> any any (msg:"Example"; sid:9000101; rev:1;)',
    });
    return { issues };
  }

  const trailing = trimmed.slice(lastParen + 1).trim();
  if (trailing.length > 0) {
    issues.push({
      line: lineNumber,
      severity: 'error',
      code: 'SYNTAX_TRAILING_CHARS',
      message: `选项区右括号后存在非法多余字符: "${trailing}"`,
    });
  }

  const headerStr = trimmed.slice(0, firstParen).trim();
  const optionsRaw = trimmed.slice(firstParen + 1, lastParen).trim();
  const tokens = tokenizeHeader(headerStr);

  if (tokens.length !== 7) {
    issues.push({
      line: lineNumber,
      severity: 'error',
      code: 'SYNTAX_HEADER_PARTS',
      message: `规则头部应包含 7 个字段（动作 协议 源IP 源端口 方向 目标IP 目标端口），当前解析到 ${tokens.length} 个`,
      suggestion: '标准格式: alert tcp $HOME_NET any -> $EXTERNAL_NET 443 (...)',
    });
    return { issues };
  }

  const [action, protocol, srcIp, srcPort, direction, dstIp, dstPort] = tokens;

  if (!VALID_ACTIONS.has(action.toLowerCase())) {
    issues.push({
      line: lineNumber,
      severity: 'error',
      code: 'INVALID_ACTION',
      message: `不支持的规则动作 "${action}"`,
      suggestion: '有效动作: alert, drop, pass, reject, rejectsrc, rejectdst',
    });
  }

  if (!VALID_PROTOCOLS.has(protocol.toLowerCase())) {
    issues.push({
      line: lineNumber,
      severity: 'error',
      code: 'INVALID_PROTOCOL',
      message: `不支持的协议关键字 "${protocol}"`,
      suggestion: 'Suricata 7 常用协议: tcp, udp, ip, icmp, http, dns, tls, ssh, smb, quic',
    });
  }

  if (!VALID_DIRECTIONS.has(direction)) {
    issues.push({
      line: lineNumber,
      severity: 'error',
      code: 'INVALID_DIRECTION',
      message: `非法方向操作符 "${direction}"，仅支持 "->" 或 "<>"`,
    });
  }

  if (!validatePortExpr(srcPort)) {
    issues.push({
      line: lineNumber,
      severity: 'error',
      code: 'INVALID_SRC_PORT',
      message: `源端口表达式非法: "${srcPort}"`,
    });
  }

  if (!validatePortExpr(dstPort)) {
    issues.push({
      line: lineNumber,
      severity: 'error',
      code: 'INVALID_DST_PORT',
      message: `目标端口表达式非法: "${dstPort}"`,
    });
  }

  // Check balanced quotes inside options
  let inQuote = false;
  let escaped = false;
  for (let i = 0; i < optionsRaw.length; i++) {
    const ch = optionsRaw[i];
    if (escaped) {
      escaped = false;
      continue;
    }
    if (ch === '\\') {
      escaped = true;
      continue;
    }
    if (ch === '"') {
      inQuote = !inQuote;
    }
  }
  if (inQuote) {
    issues.push({
      line: lineNumber,
      severity: 'error',
      code: 'UNCLOSED_QUOTE',
      message: '规则选项中存在未闭合的双引号',
    });
  }

  if (!optionsRaw.endsWith(';')) {
    issues.push({
      line: lineNumber,
      severity: 'error',
      code: 'MISSING_SEMICOLON',
      message: '规则选项区末尾必须以英文分号 ";" 结束',
    });
  }

  // Extract key metadata options
  const msgMatch = optionsRaw.match(/(?:^|;)\s*msg\s*:\s*"([^"\\]*(?:\\.[^"\\]*)*)"\s*;/);
  const sidMatch = optionsRaw.match(/(?:^|;)\s*sid\s*:\s*([^;\s]+)\s*;/);
  const revMatch = optionsRaw.match(/(?:^|;)\s*rev\s*:\s*([^;\s]+)\s*;/);
  const classtypeMatch = optionsRaw.match(/(?:^|;)\s*classtype\s*:\s*([^;\s]+)\s*;/);

  if (!msgMatch) {
    issues.push({
      line: lineNumber,
      severity: 'error',
      code: 'MISSING_MSG',
      message: '缺少必填字段 msg:"..."，无法在告警与 Arkime 中识别规则描述',
    });
  }

  let sid: number | undefined;
  if (!sidMatch) {
    issues.push({
      line: lineNumber,
      severity: 'error',
      code: 'MISSING_SID',
      message: '缺少必填字段 sid:<正整数>',
    });
  } else if (!/^\d+$/.test(sidMatch[1]) || Number(sidMatch[1]) <= 0) {
    issues.push({
      line: lineNumber,
      severity: 'error',
      code: 'INVALID_SID',
      message: `sid 必须为正整数，当前值 "${sidMatch[1]}" 无效`,
    });
  } else {
    sid = Number(sidMatch[1]);
  }

  let rev: number | undefined;
  if (!revMatch) {
    issues.push({
      line: lineNumber,
      sid,
      severity: 'warning',
      code: 'MISSING_REV',
      message: '建议显式声明 rev:1; 以便追踪规则修订版本',
    });
  } else if (!/^\d+$/.test(revMatch[1]) || Number(revMatch[1]) <= 0) {
    issues.push({
      line: lineNumber,
      sid,
      severity: 'error',
      code: 'INVALID_REV',
      message: `rev 必须为正整数，当前值 "${revMatch[1]}" 无效`,
    });
  } else {
    rev = Number(revMatch[1]);
  }

  // Validate pcre regex syntax if present
  const pcreMatches = optionsRaw.matchAll(/(?:^|;)\s*pcre\s*:\s*"([^"]+)"\s*;/g);
  for (const m of pcreMatches) {
    const rawPcre = m[1];
    if (!rawPcre.startsWith('/') || rawPcre.lastIndexOf('/') <= 0) {
      issues.push({
        line: lineNumber,
        sid,
        severity: 'error',
        code: 'INVALID_PCRE_FORMAT',
        message: `pcre 表达式格式无效: "${rawPcre}"，需采用 /pattern/flags 格式`,
      });
    }
  }

  // Warn if deprecated Suricata 4/5 http keywords used on Suricata 7
  if (/(?:^|;)\s*http_uri\s*;/.test(optionsRaw) && !/(?:^|;)\s*http\.uri\s*;/.test(optionsRaw)) {
    issues.push({
      line: lineNumber,
      sid,
      severity: 'warning',
      code: 'SURICATA7_STICKY_BUFFER',
      message: '检测到旧版修饰符 http_uri，Suricata 7 推荐使用高性能粘性缓冲区 http.uri; content:"...";',
    });
  }

  return {
    parsed: {
      line: lineNumber,
      action: action.toLowerCase(),
      protocol: protocol.toLowerCase(),
      srcIp,
      srcPort,
      direction,
      dstIp,
      dstPort,
      optionsRaw,
      sid,
      rev: rev ?? 1,
      msg: msgMatch ? msgMatch[1] : '',
      classtype: classtypeMatch ? classtypeMatch[1] : 'misc-activity',
      raw: trimmed,
    },
    issues,
  };
}

export function applyOverridesToRule(
  rule: RuleItem,
  overrides: RuleOverride[]
): {
  enabled: boolean;
  action: string;
  effectiveRule: string;
  applied: RuleOverride[];
} {
  let enabled = rule.default_enabled;
  let currentRule = rule.raw_rule;
  let action = rule.action;
  const applied: RuleOverride[] = [];

  const activeOverrides = overrides.filter((o) => o.enabled);

  for (const ov of activeOverrides) {
    let matched = false;
    if (ov.match_type === 'sid') {
      const sids = ov.match_value
        .split(/[,\s]+/)
        .map((s) => s.trim())
        .filter(Boolean);
      matched = sids.includes(String(rule.sid));
    } else if (ov.match_type === 'classtype') {
      matched = rule.classtype.toLowerCase() === ov.match_value.trim().toLowerCase();
    } else if (ov.match_type === 'regex') {
      try {
        const re = new RegExp(ov.match_value, 'i');
        matched = re.test(currentRule) || re.test(rule.msg);
      } catch {
        matched = false;
      }
    }

    if (!matched) continue;
    applied.push(ov);

    if (ov.action_type === 'disable') {
      enabled = false;
    } else if (ov.action_type === 'enable') {
      enabled = true;
    } else if (ov.action_type === 'modify_action') {
      const targetAct = ov.target_value.trim().toLowerCase();
      if (VALID_ACTIONS.has(targetAct)) {
        action = targetAct;
        currentRule = currentRule.replace(/^\s*(?:#\s*)?[a-z]+\b/i, targetAct);
      }
    } else if (ov.action_type === 'modify_structured') {
      try {
        const patch = JSON.parse(ov.target_value) as StructuredRulePatch;
        currentRule = applyStructuredPatch(currentRule, patch);
        const newActMatch = currentRule.match(/^\s*(?:#\s*)?([a-z]+)\b/i);
        if (newActMatch) action = newActMatch[1].toLowerCase();
      } catch {
        // ignore invalid patch JSON
      }
    } else if (ov.action_type === 'modify_regex') {
      // Format: "from" "to"  or  from => to
      const pairMatch = ov.target_value.match(/^"([^"]+)"\s+"([^"]*)"$/);
      if (pairMatch) {
        try {
          const re = new RegExp(pairMatch[1], 'g');
          currentRule = currentRule.replace(re, pairMatch[2]);
          const newActMatch = currentRule.match(/^\s*([a-z]+)\b/i);
          if (newActMatch) action = newActMatch[1].toLowerCase();
        } catch {
          // ignore invalid regex during runtime apply
        }
      }
    }
  }

  return {
    enabled,
    action,
    effectiveRule: enabled ? currentRule : `# ${currentRule.replace(/^#\s*/, '')}`,
    applied,
  };
}

export class SuricataEngineAdapter implements EngineAdapter {
  readonly capability: EngineCapability = {
    engine_type: 'suricata',
    display_name: 'Suricata 7.x IDS/IPS',
    phase: 'Phase 1 (已启用)',
    status: 'active',
    compiler_driver: 'suricata-update Orchestrator + AST Validator',
    reload_protocol: 'Unix Socket (suricatasc -c ruleset-reload-nonblocking)',
    rule_syntax: 'Suricata 7 Signature Language (disable/enable/modify.conf + local.rules)',
    description: '面向多节点 Arkime + Suricata 7.x 探针集群的核心引擎适配器，支持开源规则集更新、覆写编排、语法与冲突检测、灰度发布及热加载状态回查。',
    capabilities: [
      '封装 suricata-update 规则源与 disable/enable/modify.conf 差异化编译',
      '编辑期静态语法解析 + SID 撞号与覆写冲突检测',
      '节点端 suricata -T 沙箱预检 + 原子替换',
      '通过 suricatasc 实时获取 rules_loaded / rules_failed 与重载耗时',
    ],
  };

  validateRuleText(
    rawText: string,
    existingSourceSids: Map<number, string>,
    existingCustomSids: Map<number, string>,
    overrides: RuleOverride[] = []
  ): ValidationReport {
    const lines = rawText.split(/\r?\n/);
    const issues: ValidationIssue[] = [];
    const conflicts: ConflictItem[] = [];
    const seenInPayload = new Map<number, number>();
    let parsedCount = 0;

    for (let i = 0; i < lines.length; i++) {
      const lineNum = i + 1;
      const line = lines[i].trim();
      if (!line || line.startsWith('#')) continue;

      const { parsed, issues: lineIssues } = parseSuricataRuleLine(line, lineNum);
      issues.push(...lineIssues);

      if (parsed) {
        parsedCount++;
        if (parsed.sid !== undefined) {
          // Check duplicate inside current payload
          if (seenInPayload.has(parsed.sid)) {
            conflicts.push({
              sid: parsed.sid,
              severity: 'error',
              kind: 'duplicate_custom_sid',
              message: `SID ${parsed.sid} 在当前规则内容中重复出现（第 ${seenInPayload.get(parsed.sid)} 行与第 ${lineNum} 行）`,
              sources: [`Line ${seenInPayload.get(parsed.sid)}`, `Line ${lineNum}`],
            });
          } else {
            seenInPayload.set(parsed.sid, lineNum);
          }

          // Check collision with open-source rules
          if (existingSourceSids.has(parsed.sid)) {
            conflicts.push({
              sid: parsed.sid,
              severity: 'error',
              kind: 'source_sid_collision',
              message: `SID ${parsed.sid} 与开源规则库冲突（${existingSourceSids.get(parsed.sid)}），禁止重复占用`,
              sources: [existingSourceSids.get(parsed.sid)!, '自定义规则'],
            });
          }

          // Check collision with other custom rules
          if (existingCustomSids.has(parsed.sid)) {
            conflicts.push({
              sid: parsed.sid,
              severity: 'error',
              kind: 'duplicate_custom_sid',
              message: `SID ${parsed.sid} 已被已有自定义规则 "${existingCustomSids.get(parsed.sid)}" 占用`,
              sources: [existingCustomSids.get(parsed.sid)!, '当前编辑规则'],
            });
          }

          // Recommend custom SID range >= 9000000
          if (parsed.sid < 9000000 || parsed.sid > 9999999) {
            conflicts.push({
              sid: parsed.sid,
              severity: 'warning',
              kind: 'sid_range_warning',
              message: `自定义规则 SID ${parsed.sid} 不在建议私有区间 9000000–9999999 内，未来开源源更新时存在撞号风险`,
              sources: ['SID 规范策略'],
            });
          }
        }
      }
    }

    if (overrides.length > 0) {
      conflicts.push(...this.detectOverrideConflicts(overrides));
    }

    const errorCount =
      issues.filter((i) => i.severity === 'error').length +
      conflicts.filter((c) => c.severity === 'error').length;
    const warningCount =
      issues.filter((i) => i.severity === 'warning').length +
      conflicts.filter((c) => c.severity === 'warning').length;

    return {
      valid: errorCount === 0,
      validator_mode: HOST_HAS_SURICATA ? 'suricata-sandbox' : 'ast-strict-validator',
      parsed_count: parsedCount,
      error_count: errorCount,
      warning_count: warningCount,
      issues,
      conflicts,
    };
  }

  detectOverrideConflicts(overrides: RuleOverride[]): ConflictItem[] {
    const conflicts: ConflictItem[] = [];
    const active = overrides.filter((o) => o.enabled && o.match_type === 'sid');
    const bySid = new Map<string, RuleOverride[]>();

    for (const ov of active) {
      const sids = ov.match_value
        .split(/[,\s]+/)
        .map((s) => s.trim())
        .filter(Boolean);
      for (const sid of sids) {
        const list = bySid.get(sid) ?? [];
        list.push(ov);
        bySid.set(sid, list);
      }
    }

    for (const [sidStr, list] of bySid.entries()) {
      if (list.length < 2) continue;
      const sid = Number(sidStr);
      const actions = new Set(list.map((x) => x.action_type));

      if (actions.has('disable') && actions.has('enable')) {
        conflicts.push({
          sid,
          severity: 'error',
          kind: 'override_conflict',
          message: `SID ${sid} 同时存在“屏蔽(disable)”与“强制启用(enable)”覆写策略，存在策略冲突`,
          sources: list.map((x) => `${x.group_name ?? '全局'}:${x.action_type}`),
        });
      } else if (
        actions.has('disable') &&
        (actions.has('modify_action') || actions.has('modify_structured') || actions.has('modify_regex'))
      ) {
        conflicts.push({
          sid,
          severity: 'warning',
          kind: 'override_conflict',
          message: `SID ${sid} 已被屏蔽，同时又配置了修改策略（modify），修改策略不会生效`,
          sources: list.map((x) => `${x.group_name ?? '全局'}:${x.action_type}`),
        });
      }
    }

    return conflicts;
  }

  generateSuricataUpdateConfigs(ctx: CompileContext): SuricataUpdateConfigPreview {
    const enabledSources = ctx.sources.filter((s) => ctx.group.source_ids.includes(s.id) && s.enabled);
    const activeOverrides = ctx.overrides.filter((o) => o.enabled);
    const activeCustom = ctx.customRules.filter((c) => c.enabled);

    const disableLines: string[] = [
      `# Generated by RuleGuard for group: ${ctx.group.name} (${ctx.group.slug})`,
    ];
    const enableLines: string[] = [
      `# Generated by RuleGuard for group: ${ctx.group.name} (${ctx.group.slug})`,
    ];
    const modifyLines: string[] = [
      `# Generated by RuleGuard for group: ${ctx.group.name} (${ctx.group.slug})`,
    ];

    for (const ov of activeOverrides) {
      const matcher =
        ov.match_type === 'sid'
          ? ov.match_value.trim()
          : ov.match_type === 'classtype'
            ? `re:classtype:${ov.match_value.trim()}`
            : `re:${ov.match_value.trim()}`;

      if (ov.action_type === 'disable') {
        disableLines.push(`${matcher} # ${ov.reason || 'RuleGuard override'}`);
      } else if (ov.action_type === 'enable') {
        enableLines.push(`${matcher} # ${ov.reason || 'RuleGuard override'}`);
      } else if (ov.action_type === 'modify_action') {
        modifyLines.push(`${matcher} "^alert" "${ov.target_value.trim()}" # ${ov.reason || ''}`);
      } else if (ov.action_type === 'modify_structured') {
        try {
          const patch = JSON.parse(ov.target_value) as StructuredRulePatch;
          modifyLines.push(...compileStructuredPatchToModifyConf(matcher, patch, ov.reason));
        } catch {
          // ignore
        }
      } else if (ov.action_type === 'modify_regex') {
        modifyLines.push(`${matcher} ${ov.target_value.trim()} # ${ov.reason || ''}`);
      }
    }

    const localRulesLines: string[] = [
      `# Custom local.rules for group: ${ctx.group.name} (${ctx.group.slug})`,
      ...activeCustom.map((c) => `# [${c.name}] ${c.description}\n${c.raw_rule}`),
    ];

    const updateYaml = [
      `# suricata-update configuration generated by RuleGuard`,
      `# Group: ${ctx.group.name} (${ctx.group.slug})`,
      `suricata-version: "7.0.8"`,
      `output: /var/lib/suricata/rules/suricata.rules`,
      `disable-conf: /etc/suricata/disable.conf`,
      `enable-conf: /etc/suricata/enable.conf`,
      `modify-conf: /etc/suricata/modify.conf`,
      `local:`,
      `  - /etc/suricata/rules/local.rules`,
      `sources:`,
      ...enabledSources.map((s) => `  - ${s.slug} # ${s.url}`),
    ].join('\n');

    return {
      update_yaml: updateYaml,
      disable_conf: disableLines.join('\n'),
      enable_conf: enableLines.join('\n'),
      modify_conf: modifyLines.join('\n'),
      local_rules: localRulesLines.join('\n\n'),
      compiled_stats: {
        total_active: 0,
        disabled_count: 0,
        modified_count: 0,
        custom_count: activeCustom.length,
      },
    };
  }

  async compileGroupBundle(ctx: CompileContext): Promise<CompiledBundle> {
    const configs = this.generateSuricataUpdateConfigs(ctx);
    const groupSourceSet = new Set(ctx.group.source_ids);
    const scopedSourceRules = ctx.sourceRules.filter((r) => groupSourceSet.has(r.source_id));

    const lines: string[] = [
      `# ==============================================================================`,
      `# RuleGuard Compiled Suricata 7 Ruleset`,
      `# Group: ${ctx.group.name} (${ctx.group.slug})`,
      `# Generated At: ${new Date().toISOString()}`,
      `# ==============================================================================`,
      '',
    ];

    let totalActive = 0;
    let disabledCount = 0;
    let modifiedCount = 0;

    const effectiveRulesMap = new Map<number, { msg: string; rule: string; enabled: boolean }>();
    const sourceSidMap = new Map<number, string>();
    const issues: ValidationIssue[] = [];
    const conflicts: ConflictItem[] = [];

    // 1. Compile open-source rules with overrides applied
    for (const rule of scopedSourceRules) {
      sourceSidMap.set(rule.sid, `${rule.source_name ?? rule.source_id} (SID ${rule.sid})`);
      const res = applyOverridesToRule(rule, ctx.overrides);
      effectiveRulesMap.set(rule.sid, {
        msg: rule.msg,
        rule: res.effectiveRule,
        enabled: res.enabled,
      });

      if (!res.enabled) {
        disabledCount++;
        lines.push(res.effectiveRule);
      } else {
        totalActive++;
        if (
          res.applied.some(
            (o) =>
              o.action_type === 'modify_action' ||
              o.action_type === 'modify_structured' ||
              o.action_type === 'modify_regex'
          )
        ) {
          modifiedCount++;
        }
        lines.push(res.effectiveRule);
      }
    }

    // 2. Append enabled custom rules with validation + collision detection
    const enabledCustom = ctx.customRules.filter((c) => c.enabled);
    lines.push('', '# --- Custom Local Rules (local.rules) ---');
    const customSeen = new Map<number, string>();

    for (const cr of enabledCustom) {
      const check = this.validateRuleText(cr.raw_rule, sourceSidMap, customSeen);
      issues.push(...check.issues);
      conflicts.push(...check.conflicts);
      customSeen.set(cr.sid, cr.name);

      if (check.valid) {
        totalActive++;
        effectiveRulesMap.set(cr.sid, {
          msg: cr.msg,
          rule: cr.raw_rule.trim(),
          enabled: true,
        });
        lines.push(cr.raw_rule.trim());
      }
    }

    // 3. Check override conflicts
    conflicts.push(...this.detectOverrideConflicts(ctx.overrides));

    const compiledText = lines.join('\n') + '\n';
    const sha256 = crypto.createHash('sha256').update(compiledText).digest('hex');

    // 4. Optional real Suricata -T sandbox test if binary is installed on host
    let validatorMode: 'suricata-sandbox' | 'ast-strict-validator' = 'ast-strict-validator';
    if (HOST_HAS_SURICATA) {
      const tmpFile = path.join(os.tmpdir(), `ruleguard-check-${Date.now()}.rules`);
      try {
        fs.writeFileSync(tmpFile, compiledText, 'utf-8');
        execFileSync('suricata', ['-T', '-S', tmpFile], { stdio: 'pipe', timeout: 10000 });
        validatorMode = 'suricata-sandbox';
      } catch (err: unknown) {
        validatorMode = 'suricata-sandbox';
        const stderr = err instanceof Error ? err.message : String(err);
        issues.push({
          line: 0,
          severity: 'error',
          code: 'SURICATA_SANDBOX_FAILED',
          message: `宿主机 suricata -T 沙箱校验未通过: ${stderr.slice(0, 260)}`,
        });
      } finally {
        try {
          fs.unlinkSync(tmpFile);
        } catch {
          // ignore cleanup failure
        }
      }
    }

    const errorCount =
      issues.filter((i) => i.severity === 'error').length +
      conflicts.filter((c) => c.severity === 'error').length;
    const warningCount =
      issues.filter((i) => i.severity === 'warning').length +
      conflicts.filter((c) => c.severity === 'warning').length;

    configs.compiled_stats = {
      total_active: totalActive,
      disabled_count: disabledCount,
      modified_count: modifiedCount,
      custom_count: enabledCustom.length,
    };

    return {
      compiledText,
      sha256,
      totalRules: totalActive,
      disabledRules: disabledCount,
      modifiedRules: modifiedCount,
      customRules: enabledCustom.length,
      validation: {
        valid: errorCount === 0,
        validator_mode: validatorMode,
        parsed_count: totalActive + disabledCount,
        error_count: errorCount,
        warning_count: warningCount,
        issues,
        conflicts,
      },
      configs,
      effectiveRulesMap,
    };
  }
}

export const suricataAdapter = new SuricataEngineAdapter();
