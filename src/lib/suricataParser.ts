import type {
  StructuredOptionOp,
  StructuredRuleHeader,
  StructuredRuleOption,
  StructuredRulePatch,
} from '../types/ruleguard';

/**
 * Split a Suricata rule header into 7 tokens while keeping bracket groups like
 * [!10.0.0.0/8, $EXTERNAL_NET] intact.
 */
export function tokenizeRuleHeader(headerStr: string): string[] {
  const tokens: string[] = [];
  let current = '';
  let bracketDepth = 0;

  for (let i = 0; i < headerStr.length; i++) {
    const ch = headerStr[i];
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

/**
 * Parse Suricata rule options inside (...) into an ordered array of { key, value, isFlag }.
 * Safely ignores colons and semicolons inside double-quoted strings and escaped sequences.
 */
export function parseRuleOptions(optionsRaw: string): StructuredRuleOption[] {
  const segments: string[] = [];
  let current = '';
  let inQuote = false;
  let escaped = false;

  for (let i = 0; i < optionsRaw.length; i++) {
    const ch = optionsRaw[i];
    if (escaped) {
      current += ch;
      escaped = false;
      continue;
    }
    if (ch === '\\') {
      current += ch;
      escaped = true;
      continue;
    }
    if (ch === '"') {
      inQuote = !inQuote;
      current += ch;
      continue;
    }
    if (ch === ';' && !inQuote) {
      const trimmed = current.trim();
      if (trimmed) segments.push(trimmed);
      current = '';
      continue;
    }
    current += ch;
  }
  const trailing = current.trim();
  if (trailing) segments.push(trailing);

  return segments.map((seg) => {
    // Find first unquoted colon
    let colonIdx = -1;
    let q = false;
    let esc = false;
    for (let i = 0; i < seg.length; i++) {
      const ch = seg[i];
      if (esc) {
        esc = false;
        continue;
      }
      if (ch === '\\') {
        esc = true;
        continue;
      }
      if (ch === '"') {
        q = !q;
        continue;
      }
      if (ch === ':' && !q) {
        colonIdx = i;
        break;
      }
    }

    if (colonIdx === -1) {
      return { key: seg.trim(), value: '', isFlag: true };
    }
    return {
      key: seg.slice(0, colonIdx).trim(),
      value: seg.slice(colonIdx + 1).trim(),
      isFlag: false,
    };
  });
}

export function formatRuleOption(opt: StructuredRuleOption): string {
  const key = opt.key.trim();
  if (opt.isFlag || opt.value.trim() === '') {
    return `${key};`;
  }
  return `${key}:${opt.value.trim()};`;
}

export interface ParsedStructuredRule {
  commented: boolean;
  header: StructuredRuleHeader;
  options: StructuredRuleOption[];
}

export function parseStructuredRule(rawRule: string): ParsedStructuredRule | null {
  const trimmed = rawRule.trim();
  const commented = /^#\s*/.test(trimmed);
  const body = trimmed.replace(/^#\s*/, '').trim();

  const firstParen = body.indexOf('(');
  const lastParen = body.lastIndexOf(')');
  if (firstParen === -1 || lastParen === -1 || lastParen <= firstParen) {
    return null;
  }

  const headerTokens = tokenizeRuleHeader(body.slice(0, firstParen).trim());
  if (headerTokens.length !== 7) {
    return null;
  }

  const optionsRaw = body.slice(firstParen + 1, lastParen).trim();
  const options = parseRuleOptions(optionsRaw);

  return {
    commented,
    header: {
      action: headerTokens[0],
      protocol: headerTokens[1],
      srcIp: headerTokens[2],
      srcPort: headerTokens[3],
      direction: headerTokens[4] === '<>' ? '<>' : '->',
      dstIp: headerTokens[5],
      dstPort: headerTokens[6],
    },
    options,
  };
}

export function serializeStructuredRule(
  header: StructuredRuleHeader,
  options: StructuredRuleOption[],
  commented = false
): string {
  const hdr = [
    header.action.trim(),
    header.protocol.trim(),
    header.srcIp.trim(),
    header.srcPort.trim(),
    header.direction,
    header.dstIp.trim(),
    header.dstPort.trim(),
  ].join(' ');
  const opts = options
    .filter((o) => o.key.trim().length > 0)
    .map(formatRuleOption)
    .join(' ');
  const line = `${hdr} (${opts})`;
  return commented ? `# ${line}` : line;
}

/**
 * Find index of the N-th occurrence (0-based) of a key in options list.
 */
function findOptionIndex(
  options: Array<{ key: string; origKey?: string; origOcc?: number }>,
  key: string,
  occurrence = 0
): number {
  const lower = key.toLowerCase();
  // Prefer matching by original anchor metadata if present
  const byAnchor = options.findIndex(
    (o) => o.origKey && o.origKey.toLowerCase() === lower && o.origOcc === occurrence
  );
  if (byAnchor !== -1) return byAnchor;

  let seen = 0;
  for (let i = 0; i < options.length; i++) {
    if (options[i].key.toLowerCase() === lower) {
      if (seen === occurrence) return i;
      seen++;
    }
  }
  return -1;
}

/**
 * Apply an incremental StructuredRulePatch onto a Suricata rule string.
 */
export function applyStructuredPatch(rawRule: string, patch: StructuredRulePatch): string {
  const parsed = parseStructuredRule(rawRule);
  if (!parsed) return rawRule;

  const header: StructuredRuleHeader = {
    action: patch.header?.action?.trim() || parsed.header.action,
    protocol: patch.header?.protocol?.trim() || parsed.header.protocol,
    srcIp: patch.header?.srcIp?.trim() || parsed.header.srcIp,
    srcPort: patch.header?.srcPort?.trim() || parsed.header.srcPort,
    direction:
      patch.header?.direction === '->' || patch.header?.direction === '<>'
        ? patch.header.direction
        : parsed.header.direction,
    dstIp: patch.header?.dstIp?.trim() || parsed.header.dstIp,
    dstPort: patch.header?.dstPort?.trim() || parsed.header.dstPort,
  };

  // Annotate original options with (origKey, origOcc) so multiple ops stay anchored accurately
  const occCounter = new Map<string, number>();
  const working: Array<StructuredRuleOption & { origKey?: string; origOcc?: number }> = parsed.options.map((opt) => {
    const k = opt.key.toLowerCase();
    const occ = occCounter.get(k) ?? 0;
    occCounter.set(k, occ + 1);
    return { ...opt, origKey: opt.key, origOcc: occ };
  });

  for (const op of patch.options || []) {
    if (op.op === 'update') {
      const idx = findOptionIndex(working, op.key, op.occurrence ?? 0);
      if (idx !== -1) {
        const nextKey = op.newKey?.trim() || working[idx].key;
        const nextVal = op.value ?? '';
        const isFlag = op.isFlag ?? nextVal.trim() === '';
        working[idx] = {
          ...working[idx],
          key: nextKey,
          value: isFlag ? '' : nextVal.trim(),
          isFlag,
        };
      }
    } else if (op.op === 'delete') {
      const idx = findOptionIndex(working, op.key, op.occurrence ?? 0);
      if (idx !== -1) {
        working.splice(idx, 1);
      }
    } else if (op.op === 'move') {
      const fromIdx = findOptionIndex(working, op.key, op.occurrence ?? 0);
      if (fromIdx !== -1) {
        const [item] = working.splice(fromIdx, 1);
        let targetIdx = working.length;
        if (op.beforeKey) {
          const anchorIdx = findOptionIndex(working, op.beforeKey, op.beforeOcc ?? 0);
          if (anchorIdx !== -1) targetIdx = anchorIdx;
        }
        working.splice(targetIdx, 0, item);
      }
    } else if (op.op === 'add') {
      const newOpt: StructuredRuleOption = {
        key: op.key.trim(),
        value: op.isFlag ? '' : (op.value ?? '').trim(),
        isFlag: op.isFlag ?? (op.value ?? '').trim() === '',
      };
      if (!newOpt.key) continue;

      let insertIdx = -1;
      if (op.beforeKey === '$END') {
        insertIdx = working.length;
      } else if (op.beforeKey) {
        insertIdx = findOptionIndex(working, op.beforeKey, op.beforeOcc ?? 0);
      }
      if (insertIdx === -1) {
        // Default: insert right before `sid` if present
        insertIdx = working.findIndex((o) => o.key.toLowerCase() === 'sid');
      }
      if (insertIdx === -1) {
        working.push(newOpt);
      } else {
        working.splice(insertIdx, 0, newOpt);
      }
    }
  }

  return serializeStructuredRule(header, working, parsed.commented);
}

/**
 * Summarize a StructuredRulePatch into concise human-readable text for tables/logs.
 */
export function summarizeStructuredPatch(patch: StructuredRulePatch): string {
  const parts: string[] = [];
  if (patch.header) {
    const hMap: Array<[keyof StructuredRuleHeader, string]> = [
      ['action', '动作'],
      ['protocol', '协议'],
      ['srcIp', '源IP'],
      ['srcPort', '源端口'],
      ['direction', '方向'],
      ['dstIp', '目的IP'],
      ['dstPort', '目的端口'],
    ];
    for (const [k, label] of hMap) {
      if (patch.header[k]) parts.push(`${label}=${patch.header[k]}`);
    }
  }
  for (const op of patch.options || []) {
    if (op.op === 'update') {
      const k = op.newKey || op.key;
      parts.push(op.isFlag ? `改 ${k}` : `改 ${k}:${op.value}`);
    } else if (op.op === 'add') {
      parts.push(op.isFlag || !op.value ? `增 ${op.key}` : `增 ${op.key}:${op.value}`);
    } else if (op.op === 'delete') {
      parts.push(`删 ${op.key}`);
    } else if (op.op === 'move') {
      parts.push(`调序 ${op.key}`);
    }
  }
  return parts.join(' · ') || '无字段变更';
}

function escapeRegex(str: string): string {
  return str.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/**
 * Compile a StructuredRulePatch into standard suricata-update modify.conf lines.
 */
export function compileStructuredPatchToModifyConf(
  matcher: string,
  patch: StructuredRulePatch,
  reason: string
): string[] {
  const lines: string[] = [];
  const comment = reason ? ` # ${reason}` : ' # structured override';

  if (patch.header && Object.keys(patch.header).length > 0) {
    const h = patch.header;
    const act = h.action?.trim() || '\\1';
    const proto = h.protocol?.trim() || '\\2';
    const sIp = h.srcIp?.trim() || '\\3';
    const sPort = h.srcPort?.trim() || '\\4';
    const dir = h.direction?.trim() || '\\5';
    const dIp = h.dstIp?.trim() || '\\6';
    const dPort = h.dstPort?.trim() || '\\7';
    lines.push(
      `${matcher} "^(\\S+)\\s+(\\S+)\\s+(\\S+)\\s+(\\S+)\\s+(->|<>)\\s+(\\S+)\\s+(\\S+)" "${act} ${proto} ${sIp} ${sPort} ${dir} ${dIp} ${dPort}"${comment}`
    );
  }

  for (const op of patch.options || []) {
    const safeKey = escapeRegex(op.key);
    if (op.op === 'update') {
      const targetText =
        op.isFlag || !op.value?.trim()
          ? `${(op.newKey || op.key).trim()};`
          : `${(op.newKey || op.key).trim()}:${op.value.trim()};`;
      lines.push(`${matcher} "\\b${safeKey}(?:\\s*:[^;]+)?;" "${targetText.replace(/"/g, '\\"')}"${comment}`);
    } else if (op.op === 'delete') {
      lines.push(`${matcher} "\\s*\\b${safeKey}(?:\\s*:[^;]+)?;" ""${comment}`);
    } else if (op.op === 'add') {
      const targetText =
        op.isFlag || !op.value?.trim() ? `${op.key.trim()};` : `${op.key.trim()}:${op.value.trim()};`;
      if (op.beforeKey === '$END') {
        lines.push(`${matcher} "\\)\\s*$" " ${targetText.replace(/"/g, '\\"')})"${comment}`);
      } else {
        const anchor = op.beforeKey ? escapeRegex(op.beforeKey) : 'sid';
        lines.push(`${matcher} "(?=\\b${anchor}\\s*[:;])" "${targetText.replace(/"/g, '\\"')} "${comment}`);
      }
    }
  }

  return lines;
}

export const COMMON_SURICATA_KEYWORDS: Array<{ key: string; hint: string; isFlag?: boolean }> = [
  { key: 'threshold', hint: 'type limit, track by_src, count 5, seconds 60' },
  { key: 'detection_filter', hint: 'track by_src, count 10, seconds 60' },
  { key: 'priority', hint: '1' },
  { key: 'classtype', hint: 'attempted-admin' },
  { key: 'metadata', hint: 'created_at 2026_12_10, severity high' },
  { key: 'flow', hint: 'established,to_server' },
  { key: 'flowbits', hint: 'set,my_tag' },
  { key: 'content', hint: '"keyword"' },
  { key: 'pcre', hint: '"/pattern/i"' },
  { key: 'bsize', hint: '>64' },
  { key: 'http.uri', hint: '粘性缓冲区（无值标记）', isFlag: true },
  { key: 'http.header', hint: '粘性缓冲区（无值标记）', isFlag: true },
  { key: 'http.user_agent', hint: '粘性缓冲区（无值标记）', isFlag: true },
  { key: 'http.request_body', hint: '粘性缓冲区（无值标记）', isFlag: true },
  { key: 'dns.query', hint: '粘性缓冲区（无值标记）', isFlag: true },
  { key: 'tls.sni', hint: '粘性缓冲区（无值标记）', isFlag: true },
  { key: 'fast_pattern', hint: '修饰符（无值标记）', isFlag: true },
  { key: 'nocase', hint: '修饰符（无值标记）', isFlag: true },
  { key: 'startswith', hint: '修饰符（无值标记）', isFlag: true },
  { key: 'endswith', hint: '修饰符（无值标记）', isFlag: true },
  { key: 'reference', hint: 'cve,2024-0001' },
  { key: 'noalert', hint: '不生成告警（无值标记）', isFlag: true },
];
