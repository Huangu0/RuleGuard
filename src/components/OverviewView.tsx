import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  Clock,
  Rocket,
  Server,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import type { AuditLog, NodeGroup, OverviewStats, ReleaseRecord, SensorNode } from '../types/ruleguard';
import { formatRelativeTime, formatTime, releaseStatusLabel } from '../lib/api';

interface OverviewViewProps {
  stats: OverviewStats | null;
  groups: NodeGroup[];
  nodes: SensorNode[];
  releases: ReleaseRecord[];
  auditLogs: AuditLog[];
  onNavigate: (tab: string, contextGroupId?: string) => void;
}

export function OverviewView({
  stats,
  groups,
  nodes,
  releases,
  auditLogs,
  onNavigate,
}: OverviewViewProps) {
  if (!stats) {
    return (
      <div className="space-y-6">
        <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
          {[1, 2, 3, 4].map((i) => (
            <div key={i} className="h-28 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 animate-pulse" />
          ))}
        </div>
        <div className="h-64 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 animate-pulse" />
      </div>
    );
  }

  const degradedNodes = nodes.filter((n) => n.status !== 'online' || n.rules_failed > 0);

  return (
    <div className="space-y-6">
      {/* Top 4 KPI Strip — Flat single-elevation hairline surfaces */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5">
          <div className="flex items-center justify-between text-xs font-medium text-slate-500 dark:text-slate-400">
            <span>探针在线健康度</span>
            <Server className="w-4 h-4 text-slate-400" />
          </div>
          <div className="mt-3 flex items-baseline gap-2">
            <span className="text-2xl font-semibold font-mono tabular-nums text-slate-900 dark:text-slate-100">
              {stats.online_nodes} / {stats.total_nodes}
            </span>
            <span className="text-xs text-emerald-600 dark:text-emerald-400 font-medium">
              {stats.degraded_nodes > 0 ? `${stats.degraded_nodes} 异常` : '全部正常'}
            </span>
          </div>
          <div className="mt-2 text-xs text-slate-500 dark:text-slate-400">
            覆盖 {stats.total_groups} 个节点组 · Suricata 7.x
          </div>
        </div>

        <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5">
          <div className="flex items-center justify-between text-xs font-medium text-slate-500 dark:text-slate-400">
            <span>规则资产规模</span>
            <ShieldCheck className="w-4 h-4 text-slate-400" />
          </div>
          <div className="mt-3 flex items-baseline gap-2">
            <span className="text-2xl font-semibold font-mono tabular-nums text-slate-900 dark:text-slate-100">
              {stats.total_source_rules + stats.total_custom_rules}
            </span>
            <span className="text-xs text-slate-500 dark:text-slate-400">条有效索引</span>
          </div>
          <div className="mt-2 text-xs text-slate-500 dark:text-slate-400 tabular-nums">
            {stats.enabled_sources}/{stats.total_sources} 开源源 · {stats.total_overrides} 覆写 · {stats.total_custom_rules} 自定义
          </div>
        </div>

        <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5">
          <div className="flex items-center justify-between text-xs font-medium text-slate-500 dark:text-slate-400">
            <span>热加载失败规则计数</span>
            <ShieldAlert className="w-4 h-4 text-slate-400" />
          </div>
          <div className="mt-3 flex items-baseline gap-2">
            <span
              className={`text-2xl font-semibold font-mono tabular-nums ${
                stats.total_failed_rules_across_cluster > 0
                  ? 'text-red-600 dark:text-red-400'
                  : 'text-emerald-600 dark:text-emerald-400'
              }`}
            >
              {stats.total_failed_rules_across_cluster}
            </span>
            <span className="text-xs text-slate-500 dark:text-slate-400">
              {stats.total_failed_rules_across_cluster === 0 ? 'suricatasc 校验零错误' : '存在规则加载失败'}
            </span>
          </div>
          <div className="mt-2 text-xs text-slate-500 dark:text-slate-400">
            校验模式：{stats.host_has_suricata_bin ? '宿主机 suricata -T 沙箱' : '内置 Suricata 7 AST 严格校验'}
          </div>
        </div>

        <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5">
          <div className="flex items-center justify-between text-xs font-medium text-slate-500 dark:text-slate-400">
            <span>待发布变更与灰度</span>
            <Rocket className="w-4 h-4 text-slate-400" />
          </div>
          <div className="mt-3 flex items-baseline gap-2">
            <span className="text-2xl font-semibold font-mono tabular-nums text-slate-900 dark:text-slate-100">
              {stats.pending_groups_count}
            </span>
            <span className="text-xs text-slate-500 dark:text-slate-400">个分组有待同步变更</span>
          </div>
          <div className="mt-2 text-xs text-slate-500 dark:text-slate-400 tabular-nums">
            进行中灰度任务：{stats.active_canary_releases} 个
          </div>
        </div>
      </div>

      {/* Alert banner if any degraded sensor node */}
      {degradedNodes.length > 0 && (
        <div className="rounded-lg border border-red-200 dark:border-red-900/60 bg-red-50/70 dark:bg-red-950/30 px-4 py-3 flex items-center justify-between gap-4">
          <div className="flex items-center gap-3 text-sm text-red-800 dark:text-red-300">
            <AlertTriangle className="w-4 h-4 shrink-0 text-red-600 dark:text-red-400" />
            <span>
              检测到 {degradedNodes.length} 台探针节点状态异常或存在规则加载失败：
              <span className="font-mono ml-1">{degradedNodes.map((n) => n.hostname).join(', ')}</span>
            </span>
          </div>
          <button
            onClick={() => onNavigate('releases')}
            className="text-xs font-medium text-red-700 dark:text-red-300 hover:underline whitespace-nowrap shrink-0"
          >
            前往排查或回滚
          </button>
        </div>
      )}

      {/* Node Groups Matrix — Primary Focal Table */}
      <section className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900">
        <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between gap-4">
          <div>
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">节点分组规则态势</h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              每个节点组独立维护规则源组合、覆写策略与不可变版本快照，支持按组灰度下发与秒级回滚
            </p>
          </div>
          <button
            onClick={() => onNavigate('groups')}
            className="text-xs font-medium text-blue-600 dark:text-blue-400 hover:text-blue-700 flex items-center gap-1 whitespace-nowrap shrink-0"
          >
            <span>管理分组与节点</span>
            <ArrowRight className="w-3.5 h-3.5" />
          </button>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-sm">
            <thead>
              <tr className="border-b border-slate-200 dark:border-slate-800 text-xs font-medium text-slate-500 dark:text-slate-400">
                <th className="py-2.5 px-5">节点组</th>
                <th className="py-2.5 px-4">当前线上版本</th>
                <th className="py-2.5 px-4 text-right">在线节点</th>
                <th className="py-2.5 px-4 text-right">绑定开源源</th>
                <th className="py-2.5 px-4 text-right">加载失败</th>
                <th className="py-2.5 px-4">同步状态</th>
                <th className="py-2.5 px-5 text-right">操作</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
              {groups.map((g) => (
                <tr key={g.id} className="hover:bg-slate-50/70 dark:hover:bg-slate-800/40 transition-colors">
                  <td className="py-3 px-5">
                    <div className="font-medium text-slate-900 dark:text-slate-100">{g.name}</div>
                    <div className="text-xs text-slate-500 dark:text-slate-400 font-mono">
                      {g.slug} · {g.environment}
                    </div>
                  </td>
                  <td className="py-3 px-4 font-mono text-xs text-slate-700 dark:text-slate-300 tabular-nums">
                    <div>{g.active_version || '尚未发布'}</div>
                    {g.canary_version && (
                      <div className="text-amber-600 dark:text-amber-400 mt-0.5">灰度: {g.canary_version}</div>
                    )}
                  </td>
                  <td className="py-3 px-4 text-right font-mono text-xs tabular-nums text-slate-700 dark:text-slate-300">
                    {g.online_count ?? 0} / {g.node_count ?? 0}
                  </td>
                  <td className="py-3 px-4 text-right font-mono text-xs tabular-nums text-slate-700 dark:text-slate-300">
                    {g.source_ids.length}
                  </td>
                  <td className="py-3 px-4 text-right font-mono text-xs tabular-nums">
                    <span
                      className={
                        (g.failed_rules_total ?? 0) > 0
                          ? 'text-red-600 dark:text-red-400 font-semibold'
                          : 'text-emerald-600 dark:text-emerald-400'
                      }
                    >
                      {g.failed_rules_total ?? 0}
                    </span>
                  </td>
                  <td className="py-3 px-4 text-xs">
                    {g.pending_changes > 0 ? (
                      <span className="inline-flex items-center gap-1.5 text-amber-700 dark:text-amber-400 font-medium">
                        <Clock className="w-3.5 h-3.5" />
                        <span>{g.pending_changes} 项变更待发布</span>
                      </span>
                    ) : (
                      <span className="inline-flex items-center gap-1.5 text-emerald-700 dark:text-emerald-400">
                        <CheckCircle2 className="w-3.5 h-3.5" />
                        <span>配置与线上一致</span>
                      </span>
                    )}
                  </td>
                  <td className="py-3 px-5 text-right">
                    <button
                      onClick={() => onNavigate('releases', g.id)}
                      className="text-xs font-medium text-blue-600 dark:text-blue-400 hover:text-blue-700 whitespace-nowrap"
                    >
                      {g.pending_changes > 0 ? '预览并发布' : '发布与回滚'}
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      {/* Bottom 2-Column Split: Recent Releases + Recent Audit Trail */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 items-stretch">
        <section className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 flex flex-col">
          <div className="px-5 py-3.5 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">最近规则发布记录</h3>
            <button
              onClick={() => onNavigate('releases')}
              className="text-xs text-slate-500 hover:text-slate-900 dark:hover:text-slate-200"
            >
              全部发布
            </button>
          </div>
          <div className="divide-y divide-slate-100 dark:divide-slate-800/80 flex-1">
            {releases.slice(0, 5).map((rel) => (
              <div key={rel.id} className="px-5 py-3 flex items-start justify-between gap-4">
                <div className="min-w-0">
                  <div className="flex items-center gap-2 text-xs">
                    <span className="font-mono font-semibold text-slate-900 dark:text-slate-100">{rel.version}</span>
                    <span className="text-slate-400">·</span>
                    <span className="text-slate-600 dark:text-slate-300">{rel.group_name}</span>
                    <span className="text-slate-400">·</span>
                    <span className="text-slate-500">{rel.mode === 'canary' ? '灰度发布' : '全量发布'}</span>
                  </div>
                  <p className="text-xs text-slate-500 dark:text-slate-400 mt-1 truncate">{rel.notes}</p>
                  <div className="text-xs text-slate-400 dark:text-slate-500 mt-1 font-mono tabular-nums">
                    生效 {rel.total_rules} 条 · SHA {rel.sha256.slice(0, 10)} · {formatTime(rel.created_at)}
                  </div>
                </div>
                <span
                  className={`text-xs font-medium whitespace-nowrap shrink-0 ${
                    rel.status === 'completed'
                      ? 'text-emerald-600 dark:text-emerald-400'
                      : rel.status === 'canary_failed' || rel.status === 'failed'
                        ? 'text-red-600 dark:text-red-400'
                        : 'text-amber-600 dark:text-amber-400'
                  }`}
                >
                  {releaseStatusLabel(rel.status)}
                </span>
              </div>
            ))}
          </div>
        </section>

        <section className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 flex flex-col">
          <div className="px-5 py-3.5 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">实时操作审计流</h3>
            <button
              onClick={() => onNavigate('audit')}
              className="text-xs text-slate-500 hover:text-slate-900 dark:hover:text-slate-200"
            >
              完整审计
            </button>
          </div>
          <div className="divide-y divide-slate-100 dark:divide-slate-800/80 flex-1">
            {auditLogs.slice(0, 6).map((log) => (
              <div key={log.id} className="px-5 py-3 flex items-start justify-between gap-4">
                <div className="min-w-0">
                  <div className="text-xs font-medium text-slate-800 dark:text-slate-200 truncate">{log.summary}</div>
                  <div className="text-xs text-slate-500 dark:text-slate-400 mt-1 font-mono">
                    {log.actor} · {log.action} · {log.target_name}
                  </div>
                </div>
                <span className="text-xs text-slate-400 whitespace-nowrap shrink-0 tabular-nums">
                  {formatRelativeTime(log.created_at)}
                </span>
              </div>
            ))}
          </div>
        </section>
      </div>
    </div>
  );
}
