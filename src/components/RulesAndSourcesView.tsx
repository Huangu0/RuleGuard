import { useEffect, useState } from 'react';
import {
  AlertTriangle,
  ArrowDown,
  ArrowUp,
  Ban,
  CheckCircle2,
  Download,
  Edit3,
  Plus,
  RefreshCw,
  RotateCcw,
  Search,
  SlidersHorizontal,
  Trash2,
  Upload,
  X,
} from 'lucide-react';
import type {
  ConflictItem,
  NodeGroup,
  RuleItem,
  RuleOverride,
  RuleSource,
  StructuredOptionOp,
  StructuredRuleHeader,
  StructuredRulePatch,
} from '../types/ruleguard';
import { api, formatRelativeTime } from '../lib/api';
import {
  COMMON_SURICATA_KEYWORDS,
  parseStructuredRule,
  serializeStructuredRule,
  summarizeStructuredPatch,
} from '../lib/suricataParser';

interface RulesAndSourcesViewProps {
  groups: NodeGroup[];
  onDataChanged: () => void;
  onToast: (msg: string, type?: 'success' | 'error') => void;
}

interface EditableOptionRow {
  rowId: string;
  key: string;
  value: string;
  isFlag: boolean;
  origKey?: string;
  origOcc?: number;
  origValue?: string;
  origIsFlag?: boolean;
}

const DEFAULT_HEADER: StructuredRuleHeader = {
  action: 'alert',
  protocol: 'tcp',
  srcIp: '$EXTERNAL_NET',
  srcPort: 'any',
  direction: '->',
  dstIp: '$HOME_NET',
  dstPort: 'any',
};

const HEADER_FIELDS: Array<{
  field: keyof StructuredRuleHeader;
  label: string;
  placeholder: string;
}> = [
  { field: 'action', label: '动作 (action)', placeholder: 'alert / drop' },
  { field: 'protocol', label: '协议 (proto)', placeholder: 'http / tcp / dns' },
  { field: 'srcIp', label: '源 IP / 网段', placeholder: '$EXTERNAL_NET' },
  { field: 'srcPort', label: '源端口', placeholder: 'any' },
  { field: 'direction', label: '方向', placeholder: '->' },
  { field: 'dstIp', label: '目的 IP / 网段', placeholder: '$HOME_NET' },
  { field: 'dstPort', label: '目的端口', placeholder: 'any' },
];

let nextRowSeq = 1;
function genRowId(prefix: string): string {
  nextRowSeq += 1;
  return `${prefix}_${nextRowSeq}`;
}

function buildEditableOptionsFromRule(ruleText: string): {
  header: StructuredRuleHeader;
  options: EditableOptionRow[];
  parsedOk: boolean;
} {
  const parsed = parseStructuredRule(ruleText);
  if (!parsed) {
    return { header: { ...DEFAULT_HEADER }, options: [], parsedOk: false };
  }
  const occCounter = new Map<string, number>();
  const rows: EditableOptionRow[] = parsed.options.map((opt) => {
    const k = opt.key.toLowerCase();
    const occ = occCounter.get(k) ?? 0;
    occCounter.set(k, occ + 1);
    return {
      rowId: genRowId('orig'),
      key: opt.key,
      value: opt.value,
      isFlag: opt.isFlag,
      origKey: opt.key,
      origOcc: occ,
      origValue: opt.value,
      origIsFlag: opt.isFlag,
    };
  });
  return { header: { ...parsed.header }, options: rows, parsedOk: true };
}

function computeStructuredPatch(
  origHeader: StructuredRuleHeader,
  editHeader: StructuredRuleHeader,
  origOptions: EditableOptionRow[],
  editOptions: EditableOptionRow[]
): StructuredRulePatch {
  const headerPatch: Partial<StructuredRuleHeader> = {};
  const headerKeys: Array<keyof StructuredRuleHeader> = [
    'action',
    'protocol',
    'srcIp',
    'srcPort',
    'direction',
    'dstIp',
    'dstPort',
  ];
  for (const k of headerKeys) {
    const nextVal = editHeader[k].trim();
    if (nextVal && nextVal !== origHeader[k].trim()) {
      if (k === 'direction') {
        headerPatch.direction = nextVal === '<>' ? '<>' : '->';
      } else {
        headerPatch[k] = nextVal;
      }
    }
  }

  const ops: StructuredOptionOp[] = [];
  const anchorId = (k: string, occ: number) => `${k.toLowerCase()}#${occ}`;

  // 1. Detect deleted original options
  const survivingIds = new Set<string>();
  for (const row of editOptions) {
    if (row.origKey !== undefined && row.origOcc !== undefined) {
      survivingIds.add(anchorId(row.origKey, row.origOcc));
    }
  }
  for (const orig of origOptions) {
    if (orig.origKey !== undefined && orig.origOcc !== undefined) {
      if (!survivingIds.has(anchorId(orig.origKey, orig.origOcc))) {
        ops.push({ op: 'delete', key: orig.origKey, occurrence: orig.origOcc });
      }
    }
  }

  // 2. Detect updated original options (key / value / flag changes)
  for (const row of editOptions) {
    if (row.origKey !== undefined && row.origOcc !== undefined) {
      const nextKey = row.key.trim();
      const nextVal = row.value.trim();
      const nextIsFlag = nextVal === '';
      const keyChanged = nextKey.length > 0 && nextKey !== row.origKey;
      const valChanged = nextVal !== (row.origValue ?? '').trim();
      const flagChanged = nextIsFlag !== Boolean(row.origIsFlag);
      if (keyChanged || valChanged || flagChanged) {
        ops.push({
          op: 'update',
          key: row.origKey,
          occurrence: row.origOcc,
          newKey: keyChanged ? nextKey : undefined,
          value: nextIsFlag ? '' : nextVal,
          isFlag: nextIsFlag,
        });
      }
    }
  }

  // 3. Detect reordered original options using minimal right-to-left suffix alignment
  const simOrder = origOptions
    .filter((o) => o.origKey !== undefined && o.origOcc !== undefined && survivingIds.has(anchorId(o.origKey, o.origOcc)))
    .map((o) => ({ key: o.origKey!, occ: o.origOcc!, id: anchorId(o.origKey!, o.origOcc!) }));

  const desiredSurviving = editOptions
    .filter((r) => r.origKey !== undefined && r.origOcc !== undefined)
    .map((r) => ({ key: r.origKey!, occ: r.origOcc!, id: anchorId(r.origKey!, r.origOcc!) }));

  for (let i = desiredSurviving.length - 1; i >= 0; i--) {
    const item = desiredSurviving[i];
    const nextItem = i < desiredSurviving.length - 1 ? desiredSurviving[i + 1] : null;
    const curIdx = simOrder.findIndex((x) => x.id === item.id);
    if (curIdx === -1) continue;

    if (!nextItem) {
      if (curIdx !== simOrder.length - 1) {
        ops.push({ op: 'move', key: item.key, occurrence: item.occ });
        const [moved] = simOrder.splice(curIdx, 1);
        simOrder.push(moved);
      }
    } else {
      const nextIdx = simOrder.findIndex((x) => x.id === nextItem.id);
      if (curIdx !== nextIdx - 1) {
        ops.push({
          op: 'move',
          key: item.key,
          occurrence: item.occ,
          beforeKey: nextItem.key,
          beforeOcc: nextItem.occ,
        });
        const [moved] = simOrder.splice(curIdx, 1);
        const updatedNextIdx = simOrder.findIndex((x) => x.id === nextItem.id);
        simOrder.splice(updatedNextIdx, 0, moved);
      }
    }
  }

  // 4. Detect newly added options anchored to the next surviving original option (or $END)
  for (let i = 0; i < editOptions.length; i++) {
    const row = editOptions[i];
    if (row.origKey !== undefined) continue;
    const nextKey = row.key.trim();
    if (!nextKey) continue;

    let nextOrig: EditableOptionRow | undefined;
    for (let j = i + 1; j < editOptions.length; j++) {
      if (editOptions[j].origKey !== undefined) {
        nextOrig = editOptions[j];
        break;
      }
    }
    const nextVal = row.value.trim();
    const isFlag = nextVal === '';
    ops.push({
      op: 'add',
      key: nextKey,
      value: isFlag ? '' : nextVal,
      isFlag,
      beforeKey: nextOrig ? nextOrig.origKey : '$END',
      beforeOcc: nextOrig ? nextOrig.origOcc : undefined,
    });
  }

  const patch: StructuredRulePatch = {};
  if (Object.keys(headerPatch).length > 0) {
    patch.header = headerPatch;
  }
  if (ops.length > 0) {
    patch.options = ops;
  }
  return patch;
}

function formatOverrideActionLabel(action: RuleOverride['action_type']): string {
  const map: Record<RuleOverride['action_type'], string> = {
    disable: '屏蔽 (disable)',
    enable: '启用 (enable)',
    modify_action: '修改动作',
    modify_structured: '结构化修改',
    modify_regex: '正则替换',
  };
  return map[action] || action;
}

function formatOverrideTarget(ov: RuleOverride): string {
  if (!ov.target_value) return '—';
  if (ov.action_type === 'modify_structured') {
    try {
      const patch = JSON.parse(ov.target_value) as StructuredRulePatch;
      return summarizeStructuredPatch(patch);
    } catch {
      return ov.target_value;
    }
  }
  return ov.target_value;
}

export function RulesAndSourcesView({ groups, onDataChanged, onToast }: RulesAndSourcesViewProps) {
  const [subTab, setSubTab] = useState<'library' | 'sources' | 'overrides'>('library');
  const [sources, setSources] = useState<RuleSource[]>([]);
  const [rules, setRules] = useState<RuleItem[]>([]);
  const [overrides, setOverrides] = useState<RuleOverride[]>([]);
  const [conflicts, setConflicts] = useState<ConflictItem[]>([]);
  const [loading, setLoading] = useState(true);

  // Filters
  const [selectedGroupId, setSelectedGroupId] = useState<string>('grp_prod_core');
  const [selectedSourceId, setSelectedSourceId] = useState<string>('all');
  const [selectedStatus, setSelectedStatus] = useState<string>('all');
  const [searchQuery, setSearchQuery] = useState<string>('');

  // Rule detail & override drawer
  const [activeRule, setActiveRule] = useState<RuleItem | null>(null);
  const [overrideScope, setOverrideScope] = useState<string>('global');
  const [overrideAction, setOverrideAction] = useState<RuleOverride['action_type']>('modify_structured');
  const [overrideTarget, setOverrideTarget] = useState<string>('drop');
  const [overrideReason, setOverrideReason] = useState<string>('');
  const [submittingOverride, setSubmittingOverride] = useState(false);

  // Generic structured rule editor state (full header + parsed options + new fields)
  const [origHeader, setOrigHeader] = useState<StructuredRuleHeader>({ ...DEFAULT_HEADER });
  const [editHeader, setEditHeader] = useState<StructuredRuleHeader>({ ...DEFAULT_HEADER });
  const [origOptions, setOrigOptions] = useState<EditableOptionRow[]>([]);
  const [editOptions, setEditOptions] = useState<EditableOptionRow[]>([]);
  const [structuredParseOk, setStructuredParseOk] = useState<boolean>(true);

  // Syncing state
  const [syncingSourceId, setSyncingSourceId] = useState<string | null>(null);

  // Offline import modal
  const [importSource, setImportSource] = useState<RuleSource | null>(null);
  const [importText, setImportText] = useState<string>(
    'alert http $EXTERNAL_NET any -> $HOME_NET any (msg:"OFFLINE Custom CVE-2025-0001 Probe"; flow:established,to_server; http.uri; content:"/api/debug/shell"; fast_pattern; classtype:attempted-admin; sid:2099001; rev:1;)'
  );
  const [importing, setImporting] = useState(false);

  // Add Source modal
  const [showAddSource, setShowAddSource] = useState(false);
  const [newSrcName, setNewSrcName] = useState('');
  const [newSrcSlug, setNewSrcSlug] = useState('');
  const [newSrcUrl, setNewSrcUrl] = useState('');
  const [newSrcDesc, setNewSrcDesc] = useState('');

  // Add Manual Override modal
  const [showAddOverride, setShowAddOverride] = useState(false);
  const [manualMatchType, setManualMatchType] = useState<RuleOverride['match_type']>('sid');
  const [manualMatchVal, setManualMatchVal] = useState('');
  const [manualActionType, setManualActionType] = useState<RuleOverride['action_type']>('disable');
  const [manualTargetVal, setManualTargetVal] = useState('');
  const [manualGroupId, setManualGroupId] = useState<string>('global');
  const [manualReason, setManualReason] = useState('');

  const fetchAll = async () => {
    setLoading(true);
    try {
      const [srcs, rls, ovr] = await Promise.all([
        api.getSources(),
        api.getRules({
          group_id: selectedGroupId,
          source_id: selectedSourceId,
          status: selectedStatus,
          q: searchQuery,
        }),
        api.getOverrides(selectedGroupId === 'all' ? undefined : selectedGroupId),
      ]);
      setSources(srcs);
      setRules(rls);
      setOverrides(ovr.overrides);
      setConflicts(ovr.conflicts);
    } catch (err) {
      onToast(err instanceof Error ? err.message : '加载规则库失败', 'error');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchAll();
  }, [selectedGroupId, selectedSourceId, selectedStatus, searchQuery]);

  const handleSyncSource = async (src: RuleSource) => {
    setSyncingSourceId(src.id);
    try {
      const res = await api.syncSource(src.id);
      onToast(`规则源 ${src.name} 同步完成（新增 ${res.added} 条签名）`, 'success');
      await fetchAll();
      onDataChanged();
    } catch (err) {
      onToast(err instanceof Error ? err.message : '同步失败', 'error');
    } finally {
      setSyncingSourceId(null);
    }
  };

  const handleToggleSource = async (src: RuleSource) => {
    try {
      await api.updateSource(src.id, { enabled: !src.enabled });
      onToast(`已${src.enabled ? '停用' : '启用'}规则源 ${src.name}`, 'success');
      await fetchAll();
      onDataChanged();
    } catch (err) {
      onToast(err instanceof Error ? err.message : '更新失败', 'error');
    }
  };

  const handleCreateSource = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await api.createSource({
        name: newSrcName,
        slug: newSrcSlug,
        url: newSrcUrl,
        description: newSrcDesc,
        source_type: 'online',
      });
      setShowAddSource(false);
      setNewSrcName('');
      setNewSrcSlug('');
      setNewSrcUrl('');
      setNewSrcDesc('');
      onToast('开源规则源添加成功', 'success');
      await fetchAll();
      onDataChanged();
    } catch (err) {
      onToast(err instanceof Error ? err.message : '添加失败', 'error');
    }
  };

  const handleOfflineImport = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!importSource) return;
    setImporting(true);
    try {
      const res = await api.importOfflineRules(importSource.id, importText);
      onToast(`离线导入完成：新增 ${res.imported} 条，更新 ${res.updated} 条`, 'success');
      setImportSource(null);
      await fetchAll();
      onDataChanged();
    } catch (err) {
      onToast(err instanceof Error ? err.message : '导入失败', 'error');
    } finally {
      setImporting(false);
    }
  };

  const handleQuickRuleAction = async (rule: RuleItem, actionType: RuleOverride['action_type'], targetVal = '') => {
    try {
      await api.createOverride({
        group_id: selectedGroupId === 'all' ? null : selectedGroupId,
        match_type: 'sid',
        match_value: String(rule.sid),
        action_type: actionType,
        target_value: targetVal,
        reason: `规则库快速${actionType === 'disable' ? '屏蔽' : actionType === 'enable' ? '启用' : '修改'} SID ${rule.sid}`,
      });
      onToast(`已为 SID ${rule.sid} 创建 ${actionType} 覆写策略`, 'success');
      await fetchAll();
      onDataChanged();
    } catch (err) {
      onToast(err instanceof Error ? err.message : '操作失败', 'error');
    }
  };

  const openRuleDrawer = (r: RuleItem, defaultAction: RuleOverride['action_type'] = 'modify_structured') => {
    setActiveRule(r);
    setOverrideScope(selectedGroupId === 'all' ? 'global' : selectedGroupId);
    setOverrideAction(defaultAction);
    setOverrideTarget(r.effective_action === 'drop' ? 'alert' : 'drop');
    const parsed = buildEditableOptionsFromRule(r.effective_rule || r.raw_rule);
    setOrigHeader({ ...parsed.header });
    setEditHeader({ ...parsed.header });
    setOrigOptions(parsed.options.map((o) => ({ ...o })));
    setEditOptions(parsed.options.map((o) => ({ ...o })));
    setStructuredParseOk(parsed.parsedOk);
  };

  const handleResetStructuredEdits = () => {
    setEditHeader({ ...origHeader });
    setEditOptions(origOptions.map((o) => ({ ...o })));
  };

  const handleAddOptionRow = () => {
    const newRow: EditableOptionRow = {
      rowId: genRowId('new'),
      key: '',
      value: '',
      isFlag: false,
    };
    setEditOptions((prev) => {
      const sidIdx = prev.findIndex((r) => r.key.trim().toLowerCase() === 'sid');
      if (sidIdx === -1) return [...prev, newRow];
      const next = [...prev];
      next.splice(sidIdx, 0, newRow);
      return next;
    });
  };

  const handleUpdateOptionRow = (rowId: string, patch: Partial<Pick<EditableOptionRow, 'key' | 'value'>>) => {
    setEditOptions((prev) =>
      prev.map((row) => {
        if (row.rowId !== rowId) return row;
        const nextKey = patch.key !== undefined ? patch.key : row.key;
        const nextVal = patch.value !== undefined ? patch.value : row.value;
        return {
          ...row,
          key: nextKey,
          value: nextVal,
          isFlag: nextVal.trim() === '',
        };
      })
    );
  };

  const handleDeleteOptionRow = (rowId: string) => {
    setEditOptions((prev) => prev.filter((row) => row.rowId !== rowId));
  };

  const handleMoveOptionRow = (index: number, delta: -1 | 1) => {
    setEditOptions((prev) => {
      const targetIdx = index + delta;
      if (targetIdx < 0 || targetIdx >= prev.length) return prev;
      const next = [...prev];
      const [item] = next.splice(index, 1);
      next.splice(targetIdx, 0, item);
      return next;
    });
  };

  const currentStructuredPatch = computeStructuredPatch(origHeader, editHeader, origOptions, editOptions);
  const structuredChangeCount =
    Object.keys(currentStructuredPatch.header || {}).length + (currentStructuredPatch.options?.length || 0);
  const hasEmptyOptionKey = editOptions.some((r) => r.key.trim() === '');

  const computeLivePreview = (): string => {
    if (!activeRule) return '';
    const base = (activeRule.effective_rule || activeRule.raw_rule).replace(/^\s*#\s*/, '').trim();
    if (overrideAction === 'disable') return `# ${base}`;
    if (overrideAction === 'enable') return base;
    if (overrideAction === 'modify_action') {
      return base.replace(/^[a-z]+\b/i, overrideTarget.trim() || 'drop');
    }
    if (overrideAction === 'modify_structured') {
      if (!structuredParseOk) return base;
      return serializeStructuredRule(
        editHeader,
        editOptions.map((o) => ({ key: o.key, value: o.value, isFlag: o.value.trim() === '' }))
      );
    }
    return base;
  };

  const handleDrawerOverrideSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!activeRule) return;
    if (overrideAction === 'modify_structured') {
      if (hasEmptyOptionKey) {
        onToast('请为新增字段填写关键字名称，或删除空白行', 'error');
        return;
      }
      if (structuredChangeCount === 0) {
        onToast('当前尚未修改或新增任何字段', 'error');
        return;
      }
    }
    setSubmittingOverride(true);
    try {
      let targetPayload = '';
      if (overrideAction === 'modify_action' || overrideAction === 'modify_regex') {
        targetPayload = overrideTarget;
      } else if (overrideAction === 'modify_structured') {
        targetPayload = JSON.stringify(currentStructuredPatch);
      }

      await api.createOverride({
        group_id: overrideScope === 'global' ? null : overrideScope,
        match_type: 'sid',
        match_value: String(activeRule.sid),
        action_type: overrideAction,
        target_value: targetPayload,
        reason: overrideReason || `${formatOverrideActionLabel(overrideAction)} SID ${activeRule.sid}`,
      });
      onToast(`SID ${activeRule.sid} 覆写策略已生效并计入待发布变更`, 'success');
      setOverrideReason('');
      await fetchAll();
      onDataChanged();
      const freshList = await api.getRules({
        group_id: selectedGroupId,
        source_id: selectedSourceId,
        status: selectedStatus,
        q: searchQuery,
      });
      const updated = freshList.find((r) => r.id === activeRule.id);
      if (updated) openRuleDrawer(updated, overrideAction);
    } catch (err) {
      onToast(err instanceof Error ? err.message : '创建覆写失败', 'error');
    } finally {
      setSubmittingOverride(false);
    }
  };

  const handleCreateManualOverride = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await api.createOverride({
        group_id: manualGroupId === 'global' ? null : manualGroupId,
        match_type: manualMatchType,
        match_value: manualMatchVal,
        action_type: manualActionType,
        target_value: manualTargetVal,
        reason: manualReason,
      });
      setShowAddOverride(false);
      setManualMatchVal('');
      setManualTargetVal('');
      setManualReason('');
      onToast('批量覆写策略已创建', 'success');
      await fetchAll();
      onDataChanged();
    } catch (err) {
      onToast(err instanceof Error ? err.message : '创建覆写策略失败', 'error');
    }
  };

  const handleDeleteOverride = async (id: string) => {
    try {
      await api.deleteOverride(id);
      onToast('已删除覆写策略', 'success');
      await fetchAll();
      onDataChanged();
      if (activeRule) {
        const freshList = await api.getRules({
          group_id: selectedGroupId,
          source_id: selectedSourceId,
          status: selectedStatus,
          q: searchQuery,
        });
        const updated = freshList.find((r) => r.id === activeRule.id);
        if (updated) openRuleDrawer(updated, overrideAction);
      }
    } catch (err) {
      onToast(err instanceof Error ? err.message : '删除失败', 'error');
    }
  };

  const handleToggleOverride = async (ov: RuleOverride) => {
    try {
      await api.toggleOverride(ov.id, !ov.enabled);
      await fetchAll();
      onDataChanged();
    } catch (err) {
      onToast(err instanceof Error ? err.message : '切换状态失败', 'error');
    }
  };

  return (
    <div className="space-y-5">
      {/* Segmented View Switcher + Group Perspective Selector */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="inline-flex items-center p-1 rounded-lg bg-slate-100 dark:bg-slate-800/80 border border-slate-200 dark:border-slate-700/80">
          <button
            onClick={() => setSubTab('library')}
            className={`px-3.5 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
              subTab === 'library'
                ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-xs'
                : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
            }`}
          >
            规则库与覆写 ({rules.length})
          </button>
          <button
            onClick={() => setSubTab('sources')}
            className={`px-3.5 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
              subTab === 'sources'
                ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-xs'
                : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
            }`}
          >
            开源规则源 ({sources.length})
          </button>
          <button
            onClick={() => setSubTab('overrides')}
            className={`px-3.5 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
              subTab === 'overrides'
                ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-xs'
                : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
            }`}
          >
            屏蔽与修改策略 ({overrides.length})
            {conflicts.length > 0 && <span className="ml-1.5 text-red-600 dark:text-red-400">· {conflicts.length} 冲突</span>}
          </button>
        </div>

        <div className="flex items-center gap-3">
          <label className="text-xs text-slate-500 dark:text-slate-400 whitespace-nowrap">生效视角：</label>
          <select
            value={selectedGroupId}
            onChange={(e) => setSelectedGroupId(e.target.value)}
            className="text-xs bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 rounded-md px-3 py-1.5 text-slate-800 dark:text-slate-200 focus:outline-none focus:ring-2 focus:ring-blue-500/30"
          >
            <option value="all">全局默认策略</option>
            {groups.map((g) => (
              <option key={g.id} value={g.id}>
                {g.name} ({g.slug})
              </option>
            ))}
          </select>
        </div>
      </div>

      {/* Override Conflicts Banner */}
      {conflicts.length > 0 && (
        <div className="rounded-lg border border-amber-200 dark:border-amber-900/70 bg-amber-50/70 dark:bg-amber-950/30 px-4 py-3 text-xs text-amber-900 dark:text-amber-300 space-y-1">
          <div className="font-semibold flex items-center gap-2">
            <AlertTriangle className="w-4 h-4 text-amber-600 dark:text-amber-400" />
            <span>检测到 {conflicts.length} 处覆写策略冲突（发布前将自动拦截错误级冲突）：</span>
          </div>
          {conflicts.map((c, idx) => (
            <div key={idx} className="pl-6 font-mono">
              [{c.severity.toUpperCase()}] {c.message} ({c.sources.join(' vs ')})
            </div>
          ))}
        </div>
      )}

      {/* SUBTAB 1: Rule Library */}
      {subTab === 'library' && (
        <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900">
          {/* Search & Filter Bar */}
          <div className="p-4 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-center gap-3">
            <div className="relative flex-1 min-w-[240px]">
              <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
              <input
                type="text"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="按 SID、规则描述 (msg)、原始特征关键字检索..."
                className="w-full pl-9 pr-3 py-1.5 text-xs bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-md text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-blue-500/30"
              />
            </div>

            <select
              value={selectedSourceId}
              onChange={(e) => setSelectedSourceId(e.target.value)}
              className="text-xs bg-white dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-md px-3 py-1.5 text-slate-700 dark:text-slate-200"
            >
              <option value="all">全部规则源</option>
              {sources.map((s) => (
                <option key={s.id} value={s.id}>
                  {s.slug}
                </option>
              ))}
            </select>

            <select
              value={selectedStatus}
              onChange={(e) => setSelectedStatus(e.target.value)}
              className="text-xs bg-white dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-md px-3 py-1.5 text-slate-700 dark:text-slate-200"
            >
              <option value="all">全部状态</option>
              <option value="enabled">生效中</option>
              <option value="disabled">已屏蔽 (disable.conf)</option>
              <option value="modified">已修改 (modify.conf)</option>
            </select>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400 font-medium">
                  <th className="py-2.5 px-4">SID / Rev</th>
                  <th className="py-2.5 px-3">生效动作</th>
                  <th className="py-2.5 px-3">协议</th>
                  <th className="py-2.5 px-3">规则描述 (msg) 与分类</th>
                  <th className="py-2.5 px-3">生效状态</th>
                  <th className="py-2.5 px-4 text-right">快捷管控</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
                {loading ? (
                  <tr>
                    <td colSpan={6} className="py-10 text-center text-slate-400">
                      正在加载规则索引...
                    </td>
                  </tr>
                ) : rules.length === 0 ? (
                  <tr>
                    <td colSpan={6} className="py-10 text-center text-slate-400">
                      未匹配到符合条件的规则，请调整检索条件或同步开源规则源
                    </td>
                  </tr>
                ) : (
                  rules.map((r) => {
                    const isDisabled = !r.effective_enabled;
                    const isModified = (r.applied_overrides || []).some(
                      (o) =>
                        o.action_type === 'modify_action' ||
                        o.action_type === 'modify_structured' ||
                        o.action_type === 'modify_regex'
                    );
                    return (
                      <tr
                        key={r.id}
                        className={`hover:bg-slate-50/80 dark:hover:bg-slate-800/40 transition-colors ${
                          isDisabled ? 'opacity-65' : ''
                        }`}
                      >
                        <td className="py-2.5 px-4 font-mono tabular-nums text-slate-900 dark:text-slate-100 whitespace-nowrap">
                          {r.sid}
                          <span className="text-slate-400 ml-1">r{r.rev}</span>
                        </td>
                        <td className="py-2.5 px-3 font-mono uppercase whitespace-nowrap">
                          <span
                            className={
                              r.effective_action === 'drop'
                                ? 'text-red-600 dark:text-red-400 font-semibold'
                                : 'text-slate-700 dark:text-slate-300'
                            }
                          >
                            {r.effective_action}
                          </span>
                          {r.effective_action !== r.action && (
                            <span className="text-slate-400 ml-1 line-through">{r.action}</span>
                          )}
                        </td>
                        <td className="py-2.5 px-3 font-mono text-slate-600 dark:text-slate-400 uppercase">{r.protocol}</td>
                        <td className="py-2.5 px-3 max-w-md">
                          <button
                            onClick={() => openRuleDrawer(r, 'modify_structured')}
                            className="text-left font-medium text-slate-900 dark:text-slate-100 hover:text-blue-600 dark:hover:text-blue-400 truncate block w-full"
                          >
                            {r.msg}
                          </button>
                          <div className="text-slate-500 dark:text-slate-400 mt-0.5 truncate">
                            {r.source_name} · {r.classtype} · {r.category}
                          </div>
                        </td>
                        <td className="py-2.5 px-3 whitespace-nowrap">
                          {isDisabled ? (
                            <span className="inline-flex items-center gap-1 text-slate-500 dark:text-slate-400">
                              <Ban className="w-3.5 h-3.5" />
                              <span>已屏蔽</span>
                            </span>
                          ) : isModified ? (
                            <span className="inline-flex items-center gap-1 text-amber-700 dark:text-amber-400 font-medium">
                              <SlidersHorizontal className="w-3.5 h-3.5" />
                              <span>已覆写生效</span>
                            </span>
                          ) : (
                            <span className="inline-flex items-center gap-1 text-emerald-700 dark:text-emerald-400">
                              <CheckCircle2 className="w-3.5 h-3.5" />
                              <span>默认生效</span>
                            </span>
                          )}
                        </td>
                        <td className="py-2.5 px-4 text-right whitespace-nowrap space-x-3">
                          {isDisabled ? (
                            <button
                              onClick={() => handleQuickRuleAction(r, 'enable')}
                              className="text-emerald-600 dark:text-emerald-400 hover:underline font-medium"
                            >
                              启用
                            </button>
                          ) : (
                            <button
                              onClick={() => handleQuickRuleAction(r, 'disable')}
                              className="text-slate-600 dark:text-slate-300 hover:text-red-600 dark:hover:text-red-400 font-medium"
                            >
                              屏蔽
                            </button>
                          )}
                          <button
                            onClick={() => openRuleDrawer(r, 'modify_structured')}
                            className="text-blue-600 dark:text-blue-400 hover:underline font-medium"
                          >
                            详情 / 覆写
                          </button>
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* SUBTAB 2: Open-Source Rule Sources */}
      {subTab === 'sources' && (
        <div className="space-y-4">
          <div className="flex items-center justify-between">
            <p className="text-xs text-slate-500 dark:text-slate-400">
              底层封装 <code className="font-mono">suricata-update</code> 源管理机制，支持在线开源源同步与离线内网 <code className="font-mono">.rules</code> 规则包导入
            </p>
            <button
              onClick={() => setShowAddSource(true)}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-medium bg-blue-600 text-white hover:bg-blue-700 transition-colors whitespace-nowrap"
            >
              <Plus className="w-3.5 h-3.5" />
              <span>新增开源规则源</span>
            </button>
          </div>

          <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 divide-y divide-slate-100 dark:divide-slate-800">
            {sources.map((src) => (
              <div key={src.id} className="p-5 flex flex-col md:flex-row md:items-center justify-between gap-4">
                <div className="min-w-0 space-y-1">
                  <div className="flex items-center gap-2.5 flex-wrap">
                    <span className="text-sm font-semibold text-slate-900 dark:text-slate-100">{src.name}</span>
                    <span className="text-xs font-mono text-slate-500 dark:text-slate-400">{src.slug}</span>
                    <span className="text-slate-300 dark:text-slate-700">·</span>
                    <span
                      className={`text-xs font-medium ${
                        src.enabled ? 'text-emerald-600 dark:text-emerald-400' : 'text-slate-400'
                      }`}
                    >
                      {src.enabled ? '已启用' : '已停用'}
                    </span>
                  </div>
                  <p className="text-xs text-slate-600 dark:text-slate-400">{src.description}</p>
                  <div className="text-xs font-mono text-slate-500 dark:text-slate-400 flex flex-wrap items-center gap-x-2 gap-y-1 tabular-nums">
                    <span className="truncate max-w-md">{src.url}</span>
                    <span>·</span>
                    <span>索引 {src.rule_count} 条</span>
                    <span>·</span>
                    <span>Cron {src.sync_schedule}</span>
                    <span>·</span>
                    <span>摘要 {src.version_hash}</span>
                    <span>·</span>
                    <span>上次同步 {formatRelativeTime(src.last_synced_at)}</span>
                  </div>
                </div>

                <div className="flex items-center gap-2 shrink-0">
                  <button
                    onClick={() => handleSyncSource(src)}
                    disabled={syncingSourceId === src.id}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md border border-slate-200 dark:border-slate-700 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors disabled:opacity-50 whitespace-nowrap"
                  >
                    <RefreshCw className={`w-3.5 h-3.5 ${syncingSourceId === src.id ? 'animate-spin' : ''}`} />
                    <span>{syncingSourceId === src.id ? '同步中...' : '立即更新'}</span>
                  </button>
                  <button
                    onClick={() => setImportSource(src)}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md border border-slate-200 dark:border-slate-700 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors whitespace-nowrap"
                  >
                    <Upload className="w-3.5 h-3.5" />
                    <span>离线导入</span>
                  </button>
                  <button
                    onClick={() => handleToggleSource(src)}
                    className="px-3 py-1.5 rounded-md text-xs font-medium text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 whitespace-nowrap"
                  >
                    {src.enabled ? '停用' : '启用'}
                  </button>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* SUBTAB 3: Rule Overrides (disable.conf / enable.conf / modify.conf) */}
      {subTab === 'overrides' && (
        <div className="space-y-4">
          <div className="flex items-center justify-between">
            <p className="text-xs text-slate-500 dark:text-slate-400">
              所有覆写策略在编译时自动转换为 <code className="font-mono">disable.conf</code>、<code className="font-mono">enable.conf</code> 与 <code className="font-mono">modify.conf</code>，不直接破坏原始开源规则集
            </p>
            <button
              onClick={() => setShowAddOverride(true)}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-medium bg-blue-600 text-white hover:bg-blue-700 transition-colors whitespace-nowrap"
            >
              <Plus className="w-3.5 h-3.5" />
              <span>新增覆写策略</span>
            </button>
          </div>

          <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400 font-medium">
                  <th className="py-2.5 px-4">生效范围</th>
                  <th className="py-2.5 px-3">匹配条件</th>
                  <th className="py-2.5 px-3">覆写动作</th>
                  <th className="py-2.5 px-3">目标参数</th>
                  <th className="py-2.5 px-3">变更说明</th>
                  <th className="py-2.5 px-3">状态</th>
                  <th className="py-2.5 px-4 text-right">操作</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
                {overrides.length === 0 ? (
                  <tr>
                    <td colSpan={7} className="py-8 text-center text-slate-400">
                      当前视角暂无覆写策略
                    </td>
                  </tr>
                ) : (
                  overrides.map((ov) => (
                    <tr key={ov.id} className="hover:bg-slate-50/70 dark:hover:bg-slate-800/40">
                      <td className="py-2.5 px-4 font-medium text-slate-800 dark:text-slate-200 whitespace-nowrap">
                        {ov.group_name || '全局所有组'}
                      </td>
                      <td className="py-2.5 px-3 font-mono text-slate-700 dark:text-slate-300">
                        {ov.match_type}:{ov.match_value}
                      </td>
                      <td className="py-2.5 px-3 text-slate-800 dark:text-slate-200 whitespace-nowrap">
                        {formatOverrideActionLabel(ov.action_type)}
                      </td>
                      <td className="py-2.5 px-3 font-mono text-slate-600 dark:text-slate-400 max-w-xs truncate" title={formatOverrideTarget(ov)}>
                        {formatOverrideTarget(ov)}
                      </td>
                      <td className="py-2.5 px-3 text-slate-600 dark:text-slate-400 max-w-xs truncate">{ov.reason || '—'}</td>
                      <td className="py-2.5 px-3">
                        <button
                          onClick={() => handleToggleOverride(ov)}
                          className={`font-medium ${
                            ov.enabled ? 'text-emerald-600 dark:text-emerald-400' : 'text-slate-400'
                          }`}
                        >
                          {ov.enabled ? '已启用' : '已停用'}
                        </button>
                      </td>
                      <td className="py-2.5 px-4 text-right">
                        <button
                          onClick={() => handleDeleteOverride(ov.id)}
                          className="text-slate-400 hover:text-red-600 dark:hover:text-red-400 p-1"
                          title="删除策略"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Slide-over Drawer: Rule Diff & Override Editor */}
      {activeRule && (
        <div className="fixed inset-0 z-50 flex justify-end bg-slate-950/40">
          <div className="w-full max-w-3xl bg-white dark:bg-slate-900 h-full border-l border-slate-200 dark:border-slate-800 flex flex-col overflow-hidden">
            <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
              <div>
                <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  规则详情与覆写配置 · SID {activeRule.sid}
                </h3>
                <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                  {activeRule.source_name} · {activeRule.classtype} · Rev {activeRule.rev}
                </p>
              </div>
              <button
                onClick={() => setActiveRule(null)}
                className="p-1.5 rounded-md text-slate-500 hover:bg-slate-100 dark:hover:bg-slate-800"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="p-6 overflow-y-auto space-y-6 flex-1">
              <div>
                <div className="text-xs font-medium text-slate-500 dark:text-slate-400 mb-2">
                  开源原始规则（Original Upstream Signature）
                </div>
                <pre className="p-3.5 rounded-md bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 text-xs font-mono text-slate-700 dark:text-slate-300 whitespace-pre-wrap break-all leading-relaxed">
                  {activeRule.raw_rule}
                </pre>
              </div>

              <div>
                <div className="text-xs font-medium text-slate-500 dark:text-slate-400 mb-2">
                  当前分组编译后生效结果（Effective Compiled Output）
                </div>
                <pre
                  className={`p-3.5 rounded-md border text-xs font-mono whitespace-pre-wrap break-all leading-relaxed ${
                    !activeRule.effective_enabled
                      ? 'bg-slate-100/70 dark:bg-slate-950 border-slate-200 dark:border-slate-800 text-slate-400'
                      : activeRule.effective_rule !== activeRule.raw_rule
                        ? 'bg-amber-50/50 dark:bg-amber-950/20 border-amber-200 dark:border-amber-900/60 text-amber-900 dark:text-amber-200'
                        : 'bg-emerald-50/40 dark:bg-emerald-950/20 border-emerald-200 dark:border-emerald-900/60 text-emerald-900 dark:text-emerald-200'
                  }`}
                >
                  {activeRule.effective_rule}
                </pre>
              </div>

              {(activeRule.applied_overrides?.length ?? 0) > 0 && (
                <div>
                  <div className="text-xs font-medium text-slate-500 dark:text-slate-400 mb-2">
                    已命中覆写策略 ({activeRule.applied_overrides?.length})
                  </div>
                  <div className="divide-y divide-slate-100 dark:divide-slate-800 rounded-md border border-slate-200 dark:border-slate-800">
                    {activeRule.applied_overrides?.map((ov) => (
                      <div key={ov.id} className="px-3.5 py-2.5 flex items-center justify-between text-xs">
                        <div className="min-w-0 pr-3">
                          <span className="font-medium text-slate-900 dark:text-slate-100">
                            {formatOverrideActionLabel(ov.action_type)}
                          </span>
                          <span className="text-slate-400 mx-1.5">·</span>
                          <span className="text-slate-600 dark:text-slate-400">{ov.group_name || '全局'}</span>
                          <div className="font-mono text-[11px] text-slate-600 dark:text-slate-300 mt-0.5 break-all">
                            {formatOverrideTarget(ov)}
                          </div>
                          {ov.reason && <div className="text-slate-500 mt-0.5">{ov.reason}</div>}
                        </div>
                        <button
                          onClick={() => handleDeleteOverride(ov.id)}
                          className="text-red-600 dark:text-red-400 hover:underline shrink-0"
                        >
                          移除
                        </button>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              <form onSubmit={handleDrawerOverrideSubmit} className="pt-4 border-t border-slate-200 dark:border-slate-800 space-y-4">
                <div className="text-xs font-semibold text-slate-900 dark:text-slate-100 flex items-center gap-1.5">
                  <Edit3 className="w-3.5 h-3.5 text-blue-600" />
                  <span>为此规则新增覆写指令（自动编译至 modify.conf / disable.conf）</span>
                </div>

                <div className="grid grid-cols-2 gap-3">
                  <div>
                    <label className="block text-xs text-slate-500 dark:text-slate-400 mb-1">作用范围</label>
                    <select
                      value={overrideScope}
                      onChange={(e) => setOverrideScope(e.target.value)}
                      className="w-full text-xs bg-white dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-md px-3 py-2 text-slate-900 dark:text-slate-100"
                    >
                      <option value="global">全局所有节点组</option>
                      {groups.map((g) => (
                        <option key={g.id} value={g.id}>
                          仅 {g.name} ({g.slug})
                        </option>
                      ))}
                    </select>
                  </div>
                  <div>
                    <label className="block text-xs text-slate-500 dark:text-slate-400 mb-1">修改方式</label>
                    <select
                      value={overrideAction}
                      onChange={(e) => setOverrideAction(e.target.value as RuleOverride['action_type'])}
                      className="w-full text-xs bg-white dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-md px-3 py-2 text-slate-900 dark:text-slate-100"
                    >
                      <option value="modify_structured">结构化修改（解析全部字段 / 新增字段）</option>
                      <option value="modify_action">修改动作 (alert / drop / reject / pass)</option>
                      <option value="disable">屏蔽规则 (disable.conf)</option>
                      <option value="enable">强制启用 (enable.conf)</option>
                      <option value="modify_regex">高级正则替换 (modify.conf)</option>
                    </select>
                  </div>
                </div>

                {overrideAction === 'modify_structured' && (
                  <div className="rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50/50 dark:bg-slate-950/50 p-4 space-y-4">
                    <datalist id="suricata-keywords">
                      {COMMON_SURICATA_KEYWORDS.map((kw) => (
                        <option key={kw.key} value={kw.key}>
                          {kw.hint}
                        </option>
                      ))}
                    </datalist>

                    {!structuredParseOk ? (
                      <div className="text-xs text-amber-700 dark:text-amber-400">
                        当前规则格式非常规单行 Suricata 规则，无法自动拆解结构，请切换至“高级正则替换”修改。
                      </div>
                    ) : (
                      <>
                        {/* Section 1: Rule Header (7 fields) */}
                        <div className="space-y-2.5">
                          <div className="flex items-center justify-between gap-2">
                            <span className="text-xs font-medium text-slate-800 dark:text-slate-200">
                              1. 规则头部字段（Header）
                            </span>
                            <div className="flex items-center gap-3 text-[11px]">
                              <span
                                className={
                                  structuredChangeCount > 0
                                    ? 'text-blue-600 dark:text-blue-400 font-medium tabular-nums'
                                    : 'text-slate-400'
                                }
                              >
                                {structuredChangeCount > 0 ? `已检测 ${structuredChangeCount} 处增量变更` : '尚未修改任何字段'}
                              </span>
                              {structuredChangeCount > 0 && (
                                <button
                                  type="button"
                                  onClick={handleResetStructuredEdits}
                                  className="inline-flex items-center gap-1 text-slate-500 hover:text-slate-800 dark:hover:text-slate-200"
                                >
                                  <RotateCcw className="w-3 h-3" />
                                  <span>重置</span>
                                </button>
                              )}
                            </div>
                          </div>

                          <div className="grid grid-cols-2 sm:grid-cols-4 gap-2.5">
                            {HEADER_FIELDS.map(({ field, label, placeholder }) => {
                              const changed = editHeader[field].trim() !== origHeader[field].trim();
                              if (field === 'direction') {
                                return (
                                  <div key={field}>
                                    <label className="block text-[11px] text-slate-500 dark:text-slate-400 mb-1">
                                      {label}
                                    </label>
                                    <select
                                      value={editHeader.direction}
                                      onChange={(e) =>
                                        setEditHeader((prev) => ({
                                          ...prev,
                                          direction: e.target.value === '<>' ? '<>' : '->',
                                        }))
                                      }
                                      className={`w-full text-xs font-mono bg-white dark:bg-slate-900 border rounded-md px-2.5 py-1.5 text-slate-900 dark:text-slate-100 ${
                                        changed
                                          ? 'border-blue-500 dark:border-blue-500'
                                          : 'border-slate-200 dark:border-slate-700'
                                      }`}
                                    >
                                      <option value="->">-&gt;</option>
                                      <option value="<>">&lt;&gt;</option>
                                    </select>
                                  </div>
                                );
                              }
                              return (
                                <div
                                  key={field}
                                  className={field === 'srcIp' || field === 'dstIp' ? 'sm:col-span-2' : ''}
                                >
                                  <label className="block text-[11px] text-slate-500 dark:text-slate-400 mb-1">
                                    {label}
                                  </label>
                                  <input
                                    type="text"
                                    value={editHeader[field]}
                                    onChange={(e) =>
                                      setEditHeader((prev) => ({ ...prev, [field]: e.target.value }))
                                    }
                                    placeholder={placeholder}
                                    className={`w-full text-xs font-mono bg-white dark:bg-slate-900 border rounded-md px-2.5 py-1.5 text-slate-900 dark:text-slate-100 ${
                                      changed
                                        ? 'border-blue-500 dark:border-blue-500'
                                        : 'border-slate-200 dark:border-slate-700'
                                    }`}
                                    required
                                  />
                                </div>
                              );
                            })}
                          </div>
                        </div>

                        {/* Section 2: Parsed Rule Options (all keywords inside parentheses) */}
                        <div className="space-y-2.5 pt-2 border-t border-slate-200/80 dark:border-slate-800">
                          <div className="flex items-center justify-between gap-2">
                            <div>
                              <span className="text-xs font-medium text-slate-800 dark:text-slate-200">
                                2. 规则选项字段（Options · 已解析 {editOptions.length} 项）
                              </span>
                              <p className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">
                                可直接修改任意字段值、增删字段或调整顺序；值留空时自动输出为无值标记（如 <code className="font-mono">nocase;</code>、<code className="font-mono">http.uri;</code>）
                              </p>
                            </div>
                            <button
                              type="button"
                              onClick={handleAddOptionRow}
                              className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-xs font-medium text-blue-600 dark:text-blue-400 hover:bg-blue-50/60 dark:hover:bg-blue-950/30 whitespace-nowrap shrink-0"
                            >
                              <Plus className="w-3.5 h-3.5" />
                              <span>新增字段</span>
                            </button>
                          </div>

                          <div className="space-y-1.5 max-h-72 overflow-y-auto pr-1">
                            {editOptions.map((row, idx) => {
                              const isSid = row.origKey?.toLowerCase() === 'sid';
                              const isNew = row.origKey === undefined;
                              const isModifiedRow =
                                !isNew &&
                                (row.key.trim() !== row.origKey ||
                                  row.value.trim() !== (row.origValue ?? '').trim() ||
                                  (row.value.trim() === '') !== Boolean(row.origIsFlag));

                              return (
                                <div
                                  key={row.rowId}
                                  className={`grid grid-cols-[minmax(130px,160px)_1fr_auto] items-center gap-2 p-1.5 rounded-md border ${
                                    isNew
                                      ? 'border-emerald-300/80 dark:border-emerald-800/80 bg-emerald-50/30 dark:bg-emerald-950/15'
                                      : isModifiedRow
                                        ? 'border-blue-300/80 dark:border-blue-800/80 bg-blue-50/30 dark:bg-blue-950/15'
                                        : 'border-slate-200/80 dark:border-slate-800 bg-white dark:bg-slate-900'
                                  }`}
                                >
                                  <input
                                    type="text"
                                    list="suricata-keywords"
                                    value={row.key}
                                    readOnly={isSid}
                                    onChange={(e) => handleUpdateOptionRow(row.rowId, { key: e.target.value })}
                                    placeholder="字段名 (如 threshold)"
                                    className={`w-full text-xs font-mono rounded px-2 py-1 border ${
                                      isSid
                                        ? 'bg-slate-100 dark:bg-slate-950 border-transparent text-slate-500 cursor-not-allowed'
                                        : 'bg-white dark:bg-slate-950 border-slate-200 dark:border-slate-700 text-slate-900 dark:text-slate-100'
                                    }`}
                                  />
                                  <input
                                    type="text"
                                    value={row.value}
                                    readOnly={isSid}
                                    onChange={(e) => handleUpdateOptionRow(row.rowId, { value: e.target.value })}
                                    placeholder={
                                      isSid ? '规则主键（受保护）' : '字段值（留空则为无值标记 flag）'
                                    }
                                    className={`w-full text-xs font-mono rounded px-2 py-1 border ${
                                      isSid
                                        ? 'bg-slate-100 dark:bg-slate-950 border-transparent text-slate-500 cursor-not-allowed'
                                        : 'bg-white dark:bg-slate-950 border-slate-200 dark:border-slate-700 text-slate-900 dark:text-slate-100'
                                    }`}
                                  />
                                  <div className="flex items-center gap-0.5 shrink-0">
                                    <button
                                      type="button"
                                      onClick={() => handleMoveOptionRow(idx, -1)}
                                      disabled={idx === 0}
                                      title="上移"
                                      className="p-1 text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 disabled:opacity-30"
                                    >
                                      <ArrowUp className="w-3.5 h-3.5" />
                                    </button>
                                    <button
                                      type="button"
                                      onClick={() => handleMoveOptionRow(idx, 1)}
                                      disabled={idx === editOptions.length - 1}
                                      title="下移"
                                      className="p-1 text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 disabled:opacity-30"
                                    >
                                      <ArrowDown className="w-3.5 h-3.5" />
                                    </button>
                                    {!isSid ? (
                                      <button
                                        type="button"
                                        onClick={() => handleDeleteOptionRow(row.rowId)}
                                        title="删除字段"
                                        className="p-1 text-slate-400 hover:text-red-600 dark:hover:text-red-400"
                                      >
                                        <Trash2 className="w-3.5 h-3.5" />
                                      </button>
                                    ) : (
                                      <span className="w-5 text-center text-[10px] font-mono text-slate-400" title="SID 不可删除">
                                        ID
                                      </span>
                                    )}
                                  </div>
                                </div>
                              );
                            })}
                          </div>
                        </div>
                      </>
                    )}
                  </div>
                )}

                {overrideAction === 'modify_action' && (
                  <div>
                    <label className="block text-xs text-slate-500 dark:text-slate-400 mb-1">目标动作</label>
                    <select
                      value={overrideTarget}
                      onChange={(e) => setOverrideTarget(e.target.value)}
                      className="w-full text-xs font-mono bg-white dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-md px-3 py-2 text-slate-900 dark:text-slate-100"
                    >
                      <option value="drop">drop (拦截丢弃)</option>
                      <option value="alert">alert (仅告警)</option>
                      <option value="reject">reject (发送 RST 阻断)</option>
                      <option value="pass">pass (放行)</option>
                    </select>
                  </div>
                )}

                {overrideAction === 'modify_regex' && (
                  <div>
                    <label className="block text-xs text-slate-500 dark:text-slate-400 mb-1">
                      替换表达式（格式：<code className="font-mono">"原文本或正则" "替换文本"</code>）
                    </label>
                    <input
                      type="text"
                      value={overrideTarget}
                      onChange={(e) => setOverrideTarget(e.target.value)}
                      placeholder='"$EXTERNAL_NET" "any"'
                      className="w-full text-xs font-mono bg-white dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-md px-3 py-2 text-slate-900 dark:text-slate-100"
                      required
                    />
                  </div>
                )}

                {/* Live Rule Result Preview */}
                {overrideAction !== 'modify_regex' && (
                  <div>
                    <div className="flex items-center justify-between text-[11px] mb-1">
                      <span className="font-medium text-blue-600 dark:text-blue-400">
                        本次修改后规则实时预览（保存时自动执行 Suricata 7 语法校验）
                      </span>
                      {overrideAction === 'modify_structured' && structuredChangeCount > 0 && (
                        <span className="font-mono text-slate-500 dark:text-slate-400 truncate max-w-xs" title={summarizeStructuredPatch(currentStructuredPatch)}>
                          {summarizeStructuredPatch(currentStructuredPatch)}
                        </span>
                      )}
                    </div>
                    <pre className="p-3 rounded-md bg-blue-50/40 dark:bg-blue-950/20 border border-blue-200/80 dark:border-blue-900/60 text-[11px] font-mono text-slate-800 dark:text-slate-200 whitespace-pre-wrap break-all leading-relaxed">
                      {computeLivePreview()}
                    </pre>
                  </div>
                )}

                <div>
                  <label className="block text-xs text-slate-500 dark:text-slate-400 mb-1">变更原因（记入审计日志）</label>
                  <input
                    type="text"
                    value={overrideReason}
                    onChange={(e) => setOverrideReason(e.target.value)}
                    placeholder="例如：排除内网扫描网段、新增 threshold 限频、调整 content 关键字或优先级"
                    className="w-full text-xs bg-white dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-md px-3 py-2 text-slate-900 dark:text-slate-100"
                  />
                </div>

                <div className="flex justify-end gap-2">
                  <button
                    type="button"
                    onClick={() => setActiveRule(null)}
                    className="px-3.5 py-2 rounded-md border border-slate-200 dark:border-slate-700 text-xs font-medium text-slate-700 dark:text-slate-300"
                  >
                    关闭
                  </button>
                  <button
                    type="submit"
                    disabled={
                      submittingOverride ||
                      (overrideAction === 'modify_structured' && (structuredChangeCount === 0 || hasEmptyOptionKey || !structuredParseOk))
                    }
                    className="px-4 py-2 rounded-md bg-blue-600 text-white text-xs font-medium hover:bg-blue-700 disabled:opacity-50"
                  >
                    {submittingOverride ? '校验并保存中...' : '保存覆写策略'}
                  </button>
                </div>
              </form>
            </div>
          </div>
        </div>
      )}

      {/* Modal: Offline .rules Import */}
      {importSource && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/45 p-4">
          <div className="w-full max-w-2xl rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-hidden">
            <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
              <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                离线导入 Suricata 规则至：{importSource.name}
              </h3>
              <button onClick={() => setImportSource(null)} className="text-slate-400 hover:text-slate-600">
                <X className="w-4 h-4" />
              </button>
            </div>
            <form onSubmit={handleOfflineImport} className="p-5 space-y-4">
              <p className="text-xs text-slate-500 dark:text-slate-400">
                粘贴从外部同步的 <code className="font-mono">.rules</code> 文本内容，系统将逐行执行 Suricata 7 语法校验并按 SID 合并入库。
              </p>
              <textarea
                rows={7}
                value={importText}
                onChange={(e) => setImportText(e.target.value)}
                className="w-full p-3 text-xs font-mono bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-md text-slate-900 dark:text-slate-100"
                required
              />
              <div className="flex justify-end gap-2">
                <button
                  type="button"
                  onClick={() => setImportSource(null)}
                  className="px-3.5 py-2 text-xs rounded-md border border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300"
                >
                  取消
                </button>
                <button
                  type="submit"
                  disabled={importing}
                  className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium rounded-md bg-blue-600 text-white hover:bg-blue-700 disabled:opacity-50"
                >
                  <Download className="w-3.5 h-3.5" />
                  <span>{importing ? '校验导入中...' : '校验并导入'}</span>
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Modal: Add Open-Source Rule Feed */}
      {showAddSource && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/45 p-4">
          <div className="w-full max-w-lg rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-hidden">
            <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
              <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">新增开源 Suricata 规则源</h3>
              <button onClick={() => setShowAddSource(false)} className="text-slate-400 hover:text-slate-600">
                <X className="w-4 h-4" />
              </button>
            </div>
            <form onSubmit={handleCreateSource} className="p-5 space-y-3.5 text-xs">
              <div>
                <label className="block text-slate-500 mb-1">规则源名称</label>
                <input
                  value={newSrcName}
                  onChange={(e) => setNewSrcName(e.target.value)}
                  placeholder="例如：Stamus Lateral Movement Rules"
                  className="w-full px-3 py-2 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
                  required
                />
              </div>
              <div>
                <label className="block text-slate-500 mb-1">suricata-update 标识 (slug)</label>
                <input
                  value={newSrcSlug}
                  onChange={(e) => setNewSrcSlug(e.target.value)}
                  placeholder="例如：stamus/lateral"
                  className="w-full px-3 py-2 font-mono rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
                  required
                />
              </div>
              <div>
                <label className="block text-slate-500 mb-1">规则包 URL</label>
                <input
                  value={newSrcUrl}
                  onChange={(e) => setNewSrcUrl(e.target.value)}
                  placeholder="https://..."
                  className="w-full px-3 py-2 font-mono rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
                  required
                />
              </div>
              <div>
                <label className="block text-slate-500 mb-1">说明</label>
                <input
                  value={newSrcDesc}
                  onChange={(e) => setNewSrcDesc(e.target.value)}
                  placeholder="规则源用途描述"
                  className="w-full px-3 py-2 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
                />
              </div>
              <div className="flex justify-end gap-2 pt-2">
                <button
                  type="button"
                  onClick={() => setShowAddSource(false)}
                  className="px-3.5 py-2 rounded-md border border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300"
                >
                  取消
                </button>
                <button type="submit" className="px-4 py-2 rounded-md bg-blue-600 text-white font-medium hover:bg-blue-700">
                  确认添加
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Modal: Add Manual Batch Override */}
      {showAddOverride && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/45 p-4">
          <div className="w-full max-w-lg rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-hidden">
            <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
              <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">新增规则覆写策略</h3>
              <button onClick={() => setShowAddOverride(false)} className="text-slate-400 hover:text-slate-600">
                <X className="w-4 h-4" />
              </button>
            </div>
            <form onSubmit={handleCreateManualOverride} className="p-5 space-y-3.5 text-xs">
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-slate-500 mb-1">作用范围</label>
                  <select
                    value={manualGroupId}
                    onChange={(e) => setManualGroupId(e.target.value)}
                    className="w-full px-3 py-2 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
                  >
                    <option value="global">全局所有节点组</option>
                    {groups.map((g) => (
                      <option key={g.id} value={g.id}>
                        {g.name}
                      </option>
                    ))}
                  </select>
                </div>
                <div>
                  <label className="block text-slate-500 mb-1">匹配维度</label>
                  <select
                    value={manualMatchType}
                    onChange={(e) => setManualMatchType(e.target.value as RuleOverride['match_type'])}
                    className="w-full px-3 py-2 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
                  >
                    <option value="sid">按 SID（支持逗号分隔）</option>
                    <option value="classtype">按 Classtype 分类</option>
                    <option value="regex">按正则表达式匹配</option>
                  </select>
                </div>
              </div>

              <div>
                <label className="block text-slate-500 mb-1">匹配值</label>
                <input
                  value={manualMatchVal}
                  onChange={(e) => setManualMatchVal(e.target.value)}
                  placeholder={manualMatchType === 'sid' ? '2013504, 2018959' : manualMatchType === 'classtype' ? 'policy-violation' : 'ET INFO.*'}
                  className="w-full px-3 py-2 font-mono rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
                  required
                />
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-slate-500 mb-1">覆写类型</label>
                  <select
                    value={manualActionType}
                    onChange={(e) => setManualActionType(e.target.value as RuleOverride['action_type'])}
                    className="w-full px-3 py-2 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
                  >
                    <option value="disable">屏蔽 (disable.conf)</option>
                    <option value="enable">强制启用 (enable.conf)</option>
                    <option value="modify_action">修改动作 (drop/alert/pass)</option>
                    <option value="modify_regex">正则替换 (modify.conf)</option>
                  </select>
                </div>
                {(manualActionType === 'modify_action' || manualActionType === 'modify_regex') && (
                  <div>
                    <label className="block text-slate-500 mb-1">目标参数</label>
                    <input
                      value={manualTargetVal}
                      onChange={(e) => setManualTargetVal(e.target.value)}
                      placeholder={manualActionType === 'modify_action' ? 'drop' : '"alert" "drop"'}
                      className="w-full px-3 py-2 font-mono rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
                      required
                    />
                  </div>
                )}
              </div>

              <div>
                <label className="block text-slate-500 mb-1">备注说明</label>
                <input
                  value={manualReason}
                  onChange={(e) => setManualReason(e.target.value)}
                  placeholder="说明为何屏蔽或修改此批规则"
                  className="w-full px-3 py-2 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
                />
              </div>

              <div className="flex justify-end gap-2 pt-2">
                <button
                  type="button"
                  onClick={() => setShowAddOverride(false)}
                  className="px-3.5 py-2 rounded-md border border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300"
                >
                  取消
                </button>
                <button type="submit" className="px-4 py-2 rounded-md bg-blue-600 text-white font-medium hover:bg-blue-700">
                  保存策略
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
