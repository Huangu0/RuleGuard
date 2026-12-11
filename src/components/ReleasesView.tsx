import { useEffect, useState } from 'react';
import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  Clock,
  Download,
  Loader2,
  Play,
  Rocket,
  RotateCcw,
  ShieldCheck,
  XCircle,
} from 'lucide-react';
import type {
  NodeGroup,
  ReleaseDiffSummary,
  ReleaseMode,
  ReleaseRecord,
  SensorNode,
  ValidationReport,
} from '../types/ruleguard';
import { api, formatTime, releaseStatusLabel, taskStageLabel } from '../lib/api';

interface ReleasesViewProps {
  groups: NodeGroup[];
  nodes: SensorNode[];
  releases: ReleaseRecord[];
  initialGroupId?: string;
  onDataChanged: () => void;
  onToast: (msg: string, type?: 'success' | 'error') => void;
}

export function ReleasesView({
  groups,
  nodes,
  releases,
  initialGroupId,
  onDataChanged,
  onToast,
}: ReleasesViewProps) {
  const [selectedGroupId, setSelectedGroupId] = useState<string>(initialGroupId || groups[0]?.id || 'grp_prod_core');
  const [mode, setMode] = useState<ReleaseMode>('canary');
  const [selectedCanaryIds, setSelectedCanaryIds] = useState<string[]>([]);
  const [notes, setNotes] = useState<string>('');

  const [previewing, setPreviewing] = useState(false);
  const [previewData, setPreviewData] = useState<{
    next_version: string;
    sha256: string;
    total_rules: number;
    disabled_rules: number;
    modified_rules: number;
    custom_rules: number;
    validation: ValidationReport;
    diff_summary: ReleaseDiffSummary;
  } | null>(null);

  const [launching, setLaunching] = useState(false);
  const [promotingId, setPromotingId] = useState<string | null>(null);
  const [rollingBackId, setRollingBackId] = useState<string | null>(null);
  const [expandedReleaseId, setExpandedReleaseId] = useState<string | null>(null);

  useEffect(() => {
    if (initialGroupId) setSelectedGroupId(initialGroupId);
  }, [initialGroupId]);

  const groupNodes = nodes.filter((n) => n.group_id === selectedGroupId);
  const groupReleases = releases.filter((r) => r.group_id === selectedGroupId);
  const selectedGroup = groups.find((g) => g.id === selectedGroupId);

  // Sync default canary nodes when group switches or real Agent nodes come online
  useEffect(() => {
    const tagged = groupNodes.filter((n) => n.is_canary).map((n) => n.id);
    setSelectedCanaryIds(tagged.length > 0 ? tagged : groupNodes[0] ? [groupNodes[0].id] : []);
    setPreviewData(null);
    if (groupReleases[0]) {
      setExpandedReleaseId(groupReleases[0].id);
    }
  }, [selectedGroupId, groupNodes.map((n) => n.id).join(',')]);

  const handleRunPreview = async () => {
    setPreviewing(true);
    try {
      const data = await api.previewRelease(selectedGroupId);
      setPreviewData(data);
      if (data.validation.valid) {
        onToast(`编译与校验通过，已生成版本预览 ${data.next_version}`, 'success');
      } else {
        onToast(`校验发现 ${data.validation.error_count} 处错误，已阻断发布`, 'error');
      }
    } catch (err) {
      onToast(err instanceof Error ? err.message : '编译预览失败', 'error');
    } finally {
      setPreviewing(false);
    }
  };

  const handleLaunchRelease = async () => {
    setLaunching(true);
    try {
      const created = await api.createRelease({
        group_id: selectedGroupId,
        mode,
        canary_node_ids: mode === 'canary' ? selectedCanaryIds : [],
        notes: notes || `${selectedGroup?.name || ''} 规则集同步发布`,
      });
      setExpandedReleaseId(created.id);
      setNotes('');
      setPreviewData(null);
      onToast(
        mode === 'canary'
          ? `已启动灰度发布 ${created.version}，正在实时推送至 ${selectedCanaryIds.length} 台灰度节点`
          : `已启动全量实时发布 ${created.version}`,
        'success'
      );
      onDataChanged();
    } catch (err) {
      onToast(err instanceof Error ? err.message : '发起发布失败', 'error');
    } finally {
      setLaunching(false);
    }
  };

  const handlePromote = async (rel: ReleaseRecord) => {
    setPromotingId(rel.id);
    try {
      const res = await api.promoteRelease(rel.id);
      onToast(`已推进全量发布，正在实时同步剩余 ${res.remaining_count} 台节点`, 'success');
      onDataChanged();
    } catch (err) {
      onToast(err instanceof Error ? err.message : '推进全量失败', 'error');
    } finally {
      setPromotingId(null);
    }
  };

  const handleRollback = async (rel: ReleaseRecord) => {
    setRollingBackId(rel.id);
    try {
      const rb = await api.rollbackRelease(rel.id);
      setExpandedReleaseId(rb.id);
      onToast(`已触发一键回滚：恢复快照 ${rel.version}（新任务 ${rb.version}）`, 'success');
      onDataChanged();
    } catch (err) {
      onToast(err instanceof Error ? err.message : '回滚失败', 'error');
    } finally {
      setRollingBackId(null);
    }
  };

  const toggleCanaryNode = (nodeId: string) => {
    setSelectedCanaryIds((prev) =>
      prev.includes(nodeId) ? prev.filter((id) => id !== nodeId) : [...prev, nodeId]
    );
  };

  return (
    <div className="space-y-6">
      {/* Top Group Selector & Release Launchpad */}
      <section className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-4">
          <div>
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">编译校验与灰度发布控制台</h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              按节点组独立编译不可变规则快照，支持“预检 Diff → 灰度验证 → 推进全量 / 一键回滚”完整安全闭环
            </p>
          </div>
          <div className="flex items-center gap-2">
            <span className="text-xs text-slate-500">目标节点组：</span>
            <select
              value={selectedGroupId}
              onChange={(e) => setSelectedGroupId(e.target.value)}
              className="text-xs font-medium bg-white dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-md px-3 py-1.5 text-slate-900 dark:text-slate-100"
            >
              {groups.map((g) => (
                <option key={g.id} value={g.id}>
                  {g.name} ({g.slug}) {g.pending_changes > 0 ? `· ${g.pending_changes} 变更待发` : ''}
                </option>
              ))}
            </select>
          </div>
        </div>

        <div className="p-5 space-y-5 text-xs">
          {/* Step 1: Strategy & Controls */}
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
            <div className="lg:col-span-5 space-y-3">
              <div className="font-medium text-slate-700 dark:text-slate-300">发布模式</div>
              <div className="grid grid-cols-2 gap-2">
                <button
                  type="button"
                  onClick={() => setMode('canary')}
                  className={`p-3 rounded-md border text-left transition-colors ${
                    mode === 'canary'
                      ? 'border-blue-600 bg-blue-50/60 dark:bg-blue-950/30 text-slate-900 dark:text-slate-100'
                      : 'border-slate-200 dark:border-slate-800 text-slate-600 dark:text-slate-400 hover:bg-slate-50 dark:hover:bg-slate-800/40'
                  }`}
                >
                  <div className="font-semibold">灰度发布（推荐）</div>
                  <div className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">
                    先下发灰度节点验证 0 失败，再推进全组
                  </div>
                </button>
                <button
                  type="button"
                  onClick={() => setMode('full')}
                  className={`p-3 rounded-md border text-left transition-colors ${
                    mode === 'full'
                      ? 'border-blue-600 bg-blue-50/60 dark:bg-blue-950/30 text-slate-900 dark:text-slate-100'
                      : 'border-slate-200 dark:border-slate-800 text-slate-600 dark:text-slate-400 hover:bg-slate-50 dark:hover:bg-slate-800/40'
                  }`}
                >
                  <div className="font-semibold">全量实时发布</div>
                  <div className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">
                    一次性 SSE 推送至组内全部 {groupNodes.length} 台节点
                  </div>
                </button>
              </div>

              <div>
                <label className="block text-slate-500 dark:text-slate-400 mb-1">发布变更说明（记入版本历史与审计）</label>
                <input
                  value={notes}
                  onChange={(e) => setNotes(e.target.value)}
                  placeholder="例如：同步 ET Open 最新 CVE 规则，调整 DMZ 阻断策略"
                  className="w-full px-3 py-2 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
                />
              </div>
            </div>

            <div className="lg:col-span-7 space-y-3">
              {mode === 'canary' ? (
                <>
                  <div className="flex items-center justify-between">
                    <span className="font-medium text-slate-700 dark:text-slate-300">
                      选择首批灰度探针节点（已选 {selectedCanaryIds.length} / {groupNodes.length} 台）
                    </span>
                    <span className="text-[11px] text-slate-500 dark:text-slate-400">
                      由真实 Agent 实时执行 <code className="font-mono">suricata -T</code> 与热重载
                    </span>
                  </div>
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 max-h-36 overflow-y-auto pr-1">
                    {groupNodes.map((n) => {
                      const checked = selectedCanaryIds.includes(n.id);
                      return (
                        <label
                          key={n.id}
                          className={`flex items-center justify-between gap-2 px-3 py-2 rounded-md border cursor-pointer ${
                            checked
                              ? 'border-blue-500 bg-blue-50/40 dark:bg-blue-950/20'
                              : 'border-slate-200 dark:border-slate-800 hover:bg-slate-50 dark:hover:bg-slate-800/40'
                          }`}
                        >
                          <div className="flex items-center gap-2 min-w-0">
                            <input
                              type="checkbox"
                              checked={checked}
                              onChange={() => toggleCanaryNode(n.id)}
                              className="rounded border-slate-300 text-blue-600"
                            />
                            <span className="font-mono text-slate-800 dark:text-slate-200 truncate">{n.hostname}</span>
                          </div>
                          <span className="font-mono text-[11px] text-slate-400 shrink-0">
                            {n.is_canary ? '默认灰度' : n.ip}
                          </span>
                        </label>
                      );
                    })}
                  </div>
                </>
              ) : (
                <div className="rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50/60 dark:bg-slate-950/60 p-4 text-slate-600 dark:text-slate-400">
                  全量模式将跳过灰度分批观察，在编译校验通过后立即通过 SSE 通知「{selectedGroup?.name}」组内全部{' '}
                  <span className="font-mono font-semibold text-slate-900 dark:text-slate-100">{groupNodes.length}</span>{' '}
                  台节点下载快照并执行 <code className="font-mono">suricata -T</code> 预检与热加载。
                </div>
              )}

              <div className="flex flex-wrap items-center justify-end gap-2.5 pt-1">
                <button
                  type="button"
                  onClick={handleRunPreview}
                  disabled={previewing}
                  className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-800 dark:text-slate-200 font-medium hover:bg-slate-50 dark:hover:bg-slate-800 disabled:opacity-50"
                >
                  {previewing ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <ShieldCheck className="w-3.5 h-3.5" />}
                  <span>编译校验与 Diff 预览</span>
                </button>
                <button
                  type="button"
                  onClick={handleLaunchRelease}
                  disabled={
                    launching ||
                    (mode === 'canary' && selectedCanaryIds.length === 0) ||
                    (previewData !== null && !previewData.validation.valid)
                  }
                  className="inline-flex items-center gap-1.5 px-4 py-2 rounded-md bg-blue-600 text-white font-medium hover:bg-blue-700 disabled:opacity-50"
                >
                  {launching ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Rocket className="w-3.5 h-3.5" />}
                  <span>{mode === 'canary' ? '发起灰度发布' : '发起全量发布'}</span>
                </button>
              </div>
            </div>
          </div>

          {/* Step 2: Dry-run Compile & Diff Preview Output */}
          {previewData && (
            <div className="pt-4 border-t border-slate-200 dark:border-slate-800 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2 font-semibold">
                  {previewData.validation.valid ? (
                    <>
                      <CheckCircle2 className="w-4 h-4 text-emerald-600 dark:text-emerald-400" />
                      <span className="text-emerald-800 dark:text-emerald-300">
                        预编译校验通过 · 目标版本 {previewData.next_version}
                      </span>
                    </>
                  ) : (
                    <>
                      <XCircle className="w-4 h-4 text-red-600 dark:text-red-400" />
                      <span className="text-red-700 dark:text-red-300">
                        编译阻断：发现 {previewData.validation.error_count} 处语法或冲突错误
                      </span>
                    </>
                  )}
                </div>
                <div className="font-mono text-slate-500 tabular-nums">
                  生效 {previewData.total_rules} 条 · 屏蔽 {previewData.disabled_rules} · 修改 {previewData.modified_rules} · 自定义{' '}
                  {previewData.custom_rules} · SHA {previewData.sha256.slice(0, 12)}
                </div>
              </div>

              {previewData.validation.issues.length > 0 || previewData.validation.conflicts.length > 0 ? (
                <div className="rounded-md border border-red-200 dark:border-red-900/60 bg-red-50/50 dark:bg-red-950/30 p-3 font-mono space-y-1 text-red-700 dark:text-red-300">
                  {previewData.validation.issues.map((i, idx) => (
                    <div key={`i-${idx}`}>
                      [Line {i.line} · {i.code}] {i.message}
                    </div>
                  ))}
                  {previewData.validation.conflicts.map((c, idx) => (
                    <div key={`c-${idx}`}>
                      [Conflict · SID {c.sid}] {c.message}
                    </div>
                  ))}
                </div>
              ) : null}

              <div className="rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50/50 dark:bg-slate-950/50 p-3.5">
                <div className="flex items-center justify-between mb-2">
                  <span className="font-medium text-slate-700 dark:text-slate-300">
                    相对线上版本的规则差异摘要（Diff Summary）
                  </span>
                  <span className="font-mono tabular-nums space-x-3">
                    <span className="text-emerald-600 dark:text-emerald-400">+{previewData.diff_summary.added} 新增/启用</span>
                    <span className="text-amber-600 dark:text-amber-400">~{previewData.diff_summary.modified} 修改</span>
                    <span className="text-slate-500">-{previewData.diff_summary.disabled} 屏蔽</span>
                    <span className="text-red-600 dark:text-red-400">×{previewData.diff_summary.removed} 移除</span>
                  </span>
                </div>
                {previewData.diff_summary.items.length === 0 ? (
                  <div className="text-slate-400">与当前线上快照逐字节一致，无规则条目变化（仍可重发同步）</div>
                ) : (
                  <div className="space-y-1 max-h-40 overflow-y-auto font-mono text-[11px]">
                    {previewData.diff_summary.items.map((item, idx) => (
                      <div key={idx} className="flex items-center gap-2">
                        <span
                          className={`uppercase w-16 shrink-0 font-semibold ${
                            item.change_type === 'added'
                              ? 'text-emerald-600 dark:text-emerald-400'
                              : item.change_type === 'modified'
                                ? 'text-amber-600 dark:text-amber-400'
                                : item.change_type === 'removed'
                                  ? 'text-red-600 dark:text-red-400'
                                  : 'text-slate-500'
                          }`}
                        >
                          [{item.change_type}]
                        </span>
                        <span className="text-slate-500 shrink-0">SID {item.sid}</span>
                        <span className="text-slate-800 dark:text-slate-200 truncate">{item.msg}</span>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          )}
        </div>
      </section>

      {/* Release History & Live Rollout Progress Timeline */}
      <section className="space-y-3">
        <div className="flex items-center justify-between">
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            「{selectedGroup?.name}」版本发布与快照回滚历史 ({groupReleases.length})
          </h3>
          <span className="text-xs text-slate-500 dark:text-slate-400">
            所有已发布版本均保留不可变 <code className="font-mono">.rules</code> 快照，随时支持一键秒级回滚
          </span>
        </div>

        <div className="space-y-3">
          {groupReleases.map((rel) => {
            const isExpanded = expandedReleaseId === rel.id;
            const isActive = selectedGroup?.active_release_id === rel.id;
            const tasks = rel.tasks || [];
            const succeededCnt = tasks.filter((t) => t.stage === 'succeeded').length;
            const failedCnt = tasks.filter((t) => t.stage === 'failed').length;

            return (
              <div
                key={rel.id}
                className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-hidden"
              >
                <div className="px-5 py-4 flex flex-wrap items-center justify-between gap-4">
                  <div
                    onClick={() => setExpandedReleaseId(isExpanded ? null : rel.id)}
                    className="cursor-pointer min-w-0 flex-1"
                  >
                    <div className="flex flex-wrap items-center gap-2 text-xs">
                      <span className="font-mono text-sm font-semibold text-slate-900 dark:text-slate-100 tabular-nums">
                        {rel.version}
                      </span>
                      {isActive && (
                        <span className="text-emerald-700 dark:text-emerald-400 font-semibold">· 当前线上版本</span>
                      )}
                      <span className="text-slate-300 dark:text-slate-700">·</span>
                      <span
                        className={`font-semibold ${
                          rel.status === 'completed'
                            ? 'text-emerald-600 dark:text-emerald-400'
                            : rel.status === 'canary_failed' || rel.status === 'failed'
                              ? 'text-red-600 dark:text-red-400'
                              : rel.status === 'canary_verified'
                                ? 'text-blue-600 dark:text-blue-400'
                                : 'text-amber-600 dark:text-amber-400'
                        }`}
                      >
                        {releaseStatusLabel(rel.status)}
                      </span>
                      <span className="text-slate-300 dark:text-slate-700">·</span>
                      <span className="text-slate-500">{rel.mode === 'canary' ? '灰度发布' : '全量发布'}</span>
                      <span className="text-slate-300 dark:text-slate-700">·</span>
                      <span className="font-mono text-slate-500 tabular-nums">SHA {rel.sha256.slice(0, 12)}</span>
                    </div>
                    <p className="text-xs text-slate-600 dark:text-slate-400 mt-1">{rel.notes}</p>
                    <div className="text-[11px] font-mono text-slate-400 mt-1 tabular-nums">
                      生效 {rel.total_rules} 条（屏蔽 {rel.disabled_rules} / 修改 {rel.modified_rules} / 自定义 {rel.custom_rules}） · 节点成功{' '}
                      {succeededCnt}/{tasks.length}
                      {failedCnt > 0 ? ` · 失败 ${failedCnt}` : ''} · {formatTime(rel.created_at)}
                    </div>
                  </div>

                  <div className="flex items-center gap-2 shrink-0">
                    {rel.status === 'canary_verified' && (
                      <button
                        onClick={() => handlePromote(rel)}
                        disabled={promotingId === rel.id}
                        className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-md bg-emerald-600 text-white text-xs font-medium hover:bg-emerald-700 disabled:opacity-50 whitespace-nowrap"
                      >
                        {promotingId === rel.id ? (
                          <Loader2 className="w-3.5 h-3.5 animate-spin" />
                        ) : (
                          <Play className="w-3.5 h-3.5" />
                        )}
                        <span>推进全量发布</span>
                      </button>
                    )}

                    <a
                      href={`/api/releases/${rel.id}/artifact`}
                      className="inline-flex items-center gap-1 px-3 py-1.5 rounded-md border border-slate-200 dark:border-slate-700 text-xs text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap"
                    >
                      <Download className="w-3.5 h-3.5" />
                      <span>下载快照</span>
                    </a>

                    {!isActive && rel.status !== 'canary_failed' && rel.status !== 'failed' && (
                      <button
                        onClick={() => handleRollback(rel)}
                        disabled={rollingBackId === rel.id}
                        className="inline-flex items-center gap-1 px-3 py-1.5 rounded-md border border-slate-200 dark:border-slate-700 text-xs font-medium text-slate-800 dark:text-slate-200 hover:border-amber-400 hover:text-amber-700 dark:hover:text-amber-400 disabled:opacity-50 whitespace-nowrap"
                      >
                        <RotateCcw className="w-3.5 h-3.5" />
                        <span>一键回滚至此版本</span>
                      </button>
                    )}
                  </div>
                </div>

                {/* Live Node Execution Details */}
                {isExpanded && (
                  <div className="border-t border-slate-200 dark:border-slate-800 bg-slate-50/40 dark:bg-slate-950/40 px-5 py-4 space-y-3">
                    {rel.status === 'canary_failed' && (
                      <div className="rounded-md border border-red-200 dark:border-red-900/70 bg-red-50/70 dark:bg-red-950/40 px-3.5 py-2.5 flex items-center justify-between gap-4 text-xs text-red-800 dark:text-red-300">
                        <div className="flex items-center gap-2">
                          <AlertTriangle className="w-4 h-4 shrink-0 text-red-600 dark:text-red-400" />
                          <span>
                            灰度节点预检或热加载异常，系统已自动暂停向剩余生产节点扩散！请修复规则或点击下方历史稳定版本的“一键回滚”。
                          </span>
                        </div>
                      </div>
                    )}

                    <div className="text-xs font-medium text-slate-600 dark:text-slate-400">
                      逐节点执行状态追踪（SSE 实时回传 suricatasc 结果）
                    </div>

                    <div className="overflow-x-auto rounded-md border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900">
                      <table className="w-full text-left border-collapse text-xs">
                        <thead>
                          <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 font-medium">
                            <th className="py-2 px-3.5">探针节点</th>
                            <th className="py-2 px-3">发布批次</th>
                            <th className="py-2 px-3">当前阶段</th>
                            <th className="py-2 px-3 text-right">加载成功 / 失败</th>
                            <th className="py-2 px-3 text-right">重载耗时</th>
                            <th className="py-2 px-3.5">详情 / 错误定位</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
                          {tasks.map((t) => (
                            <tr key={t.id}>
                              <td className="py-2.5 px-3.5 font-mono text-slate-900 dark:text-slate-100 whitespace-nowrap">
                                {t.hostname} <span className="text-slate-400">({t.ip})</span>
                              </td>
                              <td className="py-2.5 px-3 text-slate-600 dark:text-slate-400 whitespace-nowrap">
                                {t.batch === 'canary' ? '灰度首批' : '全量批次'}
                              </td>
                              <td className="py-2.5 px-3 whitespace-nowrap">
                                {t.stage === 'succeeded' ? (
                                  <span className="inline-flex items-center gap-1 text-emerald-700 dark:text-emerald-400 font-medium">
                                    <CheckCircle2 className="w-3.5 h-3.5" />
                                    <span>{taskStageLabel(t.stage)}</span>
                                  </span>
                                ) : t.stage === 'failed' ? (
                                  <span className="inline-flex items-center gap-1 text-red-600 dark:text-red-400 font-medium">
                                    <XCircle className="w-3.5 h-3.5" />
                                    <span>{taskStageLabel(t.stage)}</span>
                                  </span>
                                ) : t.stage === 'skipped' ? (
                                  <span className="inline-flex items-center gap-1 text-slate-400">
                                    <Clock className="w-3.5 h-3.5" />
                                    <span>{taskStageLabel(t.stage)}</span>
                                  </span>
                                ) : (
                                  <span className="inline-flex items-center gap-1 text-blue-600 dark:text-blue-400 font-medium">
                                    <Loader2 className="w-3.5 h-3.5 animate-spin" />
                                    <span>{taskStageLabel(t.stage)}</span>
                                  </span>
                                )}
                              </td>
                              <td className="py-2.5 px-3 text-right font-mono tabular-nums">
                                <span>{t.rules_loaded}</span>
                                <span className="text-slate-400 mx-1">/</span>
                                <span className={t.rules_failed > 0 ? 'text-red-600 font-semibold' : 'text-emerald-600'}>
                                  {t.rules_failed}
                                </span>
                              </td>
                              <td className="py-2.5 px-3 text-right font-mono text-slate-500 tabular-nums">
                                {t.reload_duration_ms > 0 ? `${t.reload_duration_ms} ms` : '—'}
                              </td>
                              <td className="py-2.5 px-3.5 text-slate-500 dark:text-slate-400 max-w-md">
                                {t.error_message ? (
                                  <span className="text-red-600 dark:text-red-400 font-mono">{t.error_message}</span>
                                ) : t.stage === 'succeeded' ? (
                                  <span className="font-mono text-slate-400">suricatasc ruleset-stats 校验通过</span>
                                ) : (
                                  '—'
                                )}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </div>
                )}
              </div>
            );
          })}
        </div>
      </section>
    </div>
  );
}
