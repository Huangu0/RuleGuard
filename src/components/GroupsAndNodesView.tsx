import { useEffect, useState } from 'react';
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  Copy,
  Download,
  Eye,
  EyeOff,
  FileCode2,
  FileText,
  KeyRound,
  Plus,
  Radio,
  RefreshCw,
  Server,
  Terminal,
  Trash2,
  X,
} from 'lucide-react';
import type {
  NodeGroup,
  RuleSource,
  SensorNode,
  SuricataUpdateConfigPreview,
  ValidationReport,
} from '../types/ruleguard';
import { api, formatRelativeTime } from '../lib/api';

interface GroupsAndNodesViewProps {
  groups: NodeGroup[];
  nodes: SensorNode[];
  sources: RuleSource[];
  onDataChanged: () => void;
  onToast: (msg: string, type?: 'success' | 'error') => void;
}

export function GroupsAndNodesView({
  groups,
  nodes,
  sources,
  onDataChanged,
  onToast,
}: GroupsAndNodesViewProps) {
  const [selectedGroupId, setSelectedGroupId] = useState<string>(groups[0]?.id || 'grp_prod_core');
  const [configPreview, setConfigPreview] = useState<{
    configs: SuricataUpdateConfigPreview;
    validation: ValidationReport;
    sha256: string;
  } | null>(null);
  const [configTab, setConfigTab] = useState<'update_yaml' | 'disable_conf' | 'modify_conf' | 'local_rules'>('update_yaml');

  // Create Group modal
  const [showAddGroup, setShowAddGroup] = useState(false);
  const [gName, setGName] = useState('');
  const [gSlug, setGSlug] = useState('');
  const [gEnv, setGEnv] = useState<NodeGroup['environment']>('production');
  const [gDesc, setGDesc] = useState('');

  // Create Node modal
  const [showAddNode, setShowAddNode] = useState(false);
  const [nHost, setNHost] = useState('');
  const [nIp, setNIp] = useState('');
  const [nArkime, setNArkime] = useState('');
  const [nCanary, setNCanary] = useState(false);

  // Agent Deployment Wizard Modal
  const [agentModal, setAgentModal] = useState<{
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
  } | null>(null);
  const [agentTab, setAgentTab] = useState<'quickstart' | 'env' | 'python' | 'systemd'>('quickstart');
  const [agentDeployCanary, setAgentDeployCanary] = useState(false);
  const [showToken, setShowToken] = useState(false);
  const [confirmRotateToken, setConfirmRotateToken] = useState(false);
  const [rotatingToken, setRotatingToken] = useState(false);
  const [syncingNodeId, setSyncingNodeId] = useState<string | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  // Live Agent Runtime / Log Viewer Modal
  const [runtimeModal, setRuntimeModal] = useState<{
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
  } | null>(null);
  const [loadingRuntime, setLoadingRuntime] = useState(false);

  const selectedGroup = groups.find((g) => g.id === selectedGroupId) || groups[0];
  const groupNodes = nodes.filter((n) => n.group_id === selectedGroup?.id);

  useEffect(() => {
    if (!selectedGroup) return;
    api
      .getGroupConfigs(selectedGroup.id)
      .then(setConfigPreview)
      .catch(() => setConfigPreview(null));
  }, [selectedGroup?.id, selectedGroup?.pending_changes, selectedGroup?.source_ids.join(',')]);

  const handleToggleGroupSource = async (sourceId: string) => {
    if (!selectedGroup) return;
    const exists = selectedGroup.source_ids.includes(sourceId);
    const nextSources = exists
      ? selectedGroup.source_ids.filter((id) => id !== sourceId)
      : [...selectedGroup.source_ids, sourceId];
    try {
      await api.updateGroup(selectedGroup.id, { source_ids: nextSources });
      onToast(`已更新节点组「${selectedGroup.name}」的绑定规则源`, 'success');
      onDataChanged();
    } catch (err) {
      onToast(err instanceof Error ? err.message : '更新规则源失败', 'error');
    }
  };

  const handleCreateGroup = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      const created = await api.createGroup({
        name: gName,
        slug: gSlug,
        environment: gEnv,
        description: gDesc,
        source_ids: ['src_et_open'],
      });
      setShowAddGroup(false);
      setGName('');
      setGSlug('');
      setGDesc('');
      setSelectedGroupId(created.id);
      onToast(`节点组「${created.name}」创建成功`, 'success');
      onDataChanged();
    } catch (err) {
      onToast(err instanceof Error ? err.message : '创建节点组失败', 'error');
    }
  };

  const handleCreateNode = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedGroup) return;
    try {
      await api.createNode({
        hostname: nHost,
        ip: nIp,
        group_id: selectedGroup.id,
        is_canary: nCanary,
        arkime_node: nArkime,
      });
      setShowAddNode(false);
      setNHost('');
      setNIp('');
      setNArkime('');
      setNCanary(false);
      onToast(`探针节点 ${nHost} 已登记至「${selectedGroup.name}」`, 'success');
      onDataChanged();
    } catch (err) {
      onToast(err instanceof Error ? err.message : '登记节点失败', 'error');
    }
  };

  const handleToggleCanary = async (node: SensorNode) => {
    try {
      await api.updateNode(node.id, { is_canary: !node.is_canary });
      onToast(`已将 ${node.hostname} ${node.is_canary ? '移出' : '设为'}默认灰度节点`, 'success');
      onDataChanged();
    } catch (err) {
      onToast(err instanceof Error ? err.message : '更新节点失败', 'error');
    }
  };

  const handleDeleteNode = async (node: SensorNode) => {
    try {
      await api.deleteNode(node.id);
      onToast(`已移除节点 ${node.hostname}`, 'success');
      onDataChanged();
    } catch (err) {
      onToast(err instanceof Error ? err.message : '移除节点失败', 'error');
    }
  };

  const handleSyncNode = async (node: SensorNode) => {
    setSyncingNodeId(node.id);
    try {
      const res = await api.syncNode(node.id);
      onToast(res.message, 'success');
      onDataChanged();
    } catch (err) {
      onToast(err instanceof Error ? err.message : '触发同步失败', 'error');
    } finally {
      setSyncingNodeId(null);
    }
  };

  const openNodeRuntime = async (nodeId: string) => {
    setLoadingRuntime(true);
    try {
      const info = await api.getNodeRuntime(nodeId);
      setRuntimeModal(info);
    } catch (err) {
      onToast(err instanceof Error ? err.message : '读取节点运行日志失败', 'error');
    } finally {
      setLoadingRuntime(false);
    }
  };

  const openAgentGuide = async (canaryFlag = false) => {
    if (!selectedGroup) return;
    try {
      setAgentDeployCanary(canaryFlag);
      const data = await api.getAgentScript(selectedGroup.slug, canaryFlag);
      setAgentModal(data);
      setConfirmRotateToken(false);
    } catch (err) {
      onToast(err instanceof Error ? err.message : '生成 Agent 部署包失败', 'error');
    }
  };

  const handleToggleAgentCanary = async (nextCanary: boolean) => {
    setAgentDeployCanary(nextCanary);
    if (!agentModal) return;
    try {
      const data = await api.getAgentScript(agentModal.group_slug, nextCanary);
      setAgentModal(data);
    } catch (err) {
      onToast(err instanceof Error ? err.message : '刷新部署脚本失败', 'error');
    }
  };

  const handleRotateToken = async () => {
    if (!agentModal) return;
    setRotatingToken(true);
    try {
      await api.rotateAgentToken();
      const refreshed = await api.getAgentScript(agentModal.group_slug, agentDeployCanary);
      setAgentModal(refreshed);
      setConfirmRotateToken(false);
      setShowToken(true);
      onToast('Agent 接入密钥已轮换，旧密钥立即失效，请同步更新节点 agent.env', 'success');
      onDataChanged();
    } catch (err) {
      onToast(err instanceof Error ? err.message : '轮换密钥失败', 'error');
    } finally {
      setRotatingToken(false);
    }
  };

  const copyText = (text: string, key: string) => {
    navigator.clipboard.writeText(text);
    setCopiedKey(key);
    onToast('已复制到剪贴板', 'success');
    setTimeout(() => setCopiedKey(null), 1800);
  };

  const downloadFile = (filename: string, content: string) => {
    const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-6">
      {/* Group Selector Bar */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2">
          {groups.map((g) => (
            <button
              key={g.id}
              onClick={() => setSelectedGroupId(g.id)}
              className={`px-3.5 py-2 rounded-md border text-xs font-medium transition-colors whitespace-nowrap ${
                selectedGroup?.id === g.id
                  ? 'border-blue-600 bg-blue-600 text-white'
                  : 'border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 text-slate-700 dark:text-slate-300 hover:border-slate-300 dark:hover:border-slate-700'
              }`}
            >
              <span>{g.name}</span>
              <span className={`ml-2 font-mono tabular-nums ${selectedGroup?.id === g.id ? 'text-blue-100' : 'text-slate-400'}`}>
                {g.node_count ?? 0}台
              </span>
            </button>
          ))}
        </div>

        <div className="flex items-center gap-2">
          <button
            onClick={() => openAgentGuide(false)}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap"
          >
            <Terminal className="w-3.5 h-3.5" />
            <span>部署 Python3 Agent</span>
          </button>
          <button
            onClick={() => setShowAddGroup(true)}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-md bg-blue-600 text-white text-xs font-medium hover:bg-blue-700 whitespace-nowrap"
          >
            <Plus className="w-3.5 h-3.5" />
            <span>新建节点组</span>
          </button>
        </div>
      </div>

      {selectedGroup && (
        <>
          {/* Group Policy & Source Binding + suricata-update Config Preview */}
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-stretch">
            {/* Left: Group Binding Settings */}
            <div className="lg:col-span-5 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 flex flex-col justify-between space-y-5">
              <div className="space-y-4">
                <div>
                  <div className="flex items-center justify-between">
                    <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">{selectedGroup.name}</h2>
                    <span className="text-xs font-mono text-slate-500">{selectedGroup.slug}</span>
                  </div>
                  <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">{selectedGroup.description}</p>
                  <div className="mt-2 text-xs font-mono text-slate-500 dark:text-slate-400 tabular-nums">
                    线上版本 {selectedGroup.active_version || '未发布'} · 待发布变更 {selectedGroup.pending_changes} 项
                  </div>
                </div>

                <div className="pt-3 border-t border-slate-100 dark:border-slate-800">
                  <div className="text-xs font-semibold text-slate-800 dark:text-slate-200 mb-2.5">
                    分组差异化规则源绑定（勾选即时计入编译配置）
                  </div>
                  <div className="space-y-2">
                    {sources.map((src) => {
                      const checked = selectedGroup.source_ids.includes(src.id);
                      return (
                        <label
                          key={src.id}
                          className="flex items-start gap-2.5 p-2.5 rounded-md border border-slate-200/80 dark:border-slate-800 hover:bg-slate-50 dark:hover:bg-slate-800/40 cursor-pointer"
                        >
                          <input
                            type="checkbox"
                            checked={checked}
                            onChange={() => handleToggleGroupSource(src.id)}
                            className="mt-0.5 rounded border-slate-300 text-blue-600 focus:ring-blue-500"
                          />
                          <div className="min-w-0 flex-1 text-xs">
                            <div className="font-medium text-slate-900 dark:text-slate-100 flex items-center justify-between gap-2">
                              <span className="truncate">{src.name}</span>
                              <span className="font-mono text-slate-400 shrink-0 tabular-nums">{src.rule_count}条</span>
                            </div>
                            <div className="text-slate-500 dark:text-slate-400 font-mono text-[11px]">{src.slug}</div>
                          </div>
                        </label>
                      );
                    })}
                  </div>
                </div>
              </div>

              <div className="pt-3 border-t border-slate-100 dark:border-slate-800 text-xs">
                <div className="text-slate-500 dark:text-slate-400 mb-1.5 font-medium">Suricata 环境变量基线</div>
                <div className="font-mono text-[11px] text-slate-700 dark:text-slate-300 space-y-1 bg-slate-50 dark:bg-slate-950 p-3 rounded-md border border-slate-200 dark:border-slate-800">
                  {Object.entries(selectedGroup.suricata_vars).map(([k, v]) => (
                    <div key={k}>
                      <span className="text-blue-600 dark:text-blue-400">{k}</span>: {v}
                    </div>
                  ))}
                </div>
              </div>
            </div>

            {/* Right: Live suricata-update Config Preview */}
            <div className="lg:col-span-7 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 flex flex-col overflow-hidden">
              <div className="px-4 py-3 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2 text-xs font-semibold text-slate-900 dark:text-slate-100">
                  <FileCode2 className="w-4 h-4 text-blue-600 dark:text-blue-400" />
                  <span>自动生成的 suricata-update 编排配置预览</span>
                </div>
                {configPreview && (
                  <span className="text-[11px] font-mono text-slate-500 tabular-nums">
                    生效 {configPreview.configs.compiled_stats.total_active} · 屏蔽{' '}
                    {configPreview.configs.compiled_stats.disabled_count} · 修改{' '}
                    {configPreview.configs.compiled_stats.modified_count} · 自定义{' '}
                    {configPreview.configs.compiled_stats.custom_count}
                  </span>
                )}
              </div>

              <div className="px-4 pt-2 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between gap-2 bg-slate-50/50 dark:bg-slate-950/40">
                <div className="flex items-center gap-1">
                  {(
                    [
                      ['update_yaml', 'update.yaml'],
                      ['disable_conf', 'disable.conf'],
                      ['modify_conf', 'modify.conf'],
                      ['local_rules', 'local.rules'],
                    ] as const
                  ).map(([key, label]) => (
                    <button
                      key={key}
                      onClick={() => setConfigTab(key)}
                      className={`px-3 py-2 text-xs font-mono border-b-2 transition-colors whitespace-nowrap ${
                        configTab === key
                          ? 'border-blue-600 text-blue-600 dark:text-blue-400 font-medium'
                          : 'border-transparent text-slate-500 hover:text-slate-800 dark:hover:text-slate-200'
                      }`}
                    >
                      {label}
                    </button>
                  ))}
                </div>
                {configPreview && (
                  <button
                    onClick={() => copyText(configPreview.configs[configTab], configTab)}
                    className="inline-flex items-center gap-1 text-xs text-slate-500 hover:text-slate-900 dark:hover:text-slate-200 py-1"
                  >
                    {copiedKey === configTab ? <Check className="w-3.5 h-3.5 text-emerald-600" /> : <Copy className="w-3.5 h-3.5" />}
                    <span>复制</span>
                  </button>
                )}
              </div>

              <pre className="p-4 text-xs font-mono text-slate-700 dark:text-slate-300 bg-slate-50/30 dark:bg-slate-950/50 flex-1 overflow-auto max-h-[340px] leading-relaxed whitespace-pre-wrap break-all">
                {configPreview ? configPreview.configs[configTab] : '正在生成配置文件...'}
              </pre>
            </div>
          </div>

          {/* Sensor Nodes Inventory Table */}
          <section className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900">
            <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between gap-4">
              <div>
                <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  组内 Arkime + Suricata 7 探针节点 ({groupNodes.length})
                </h3>
                <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                  通过 Agent 实时上报 <code className="font-mono">suricatasc -c ruleset-stats</code> 加载条数、失败数与热重载耗时
                </p>
              </div>
              <button
                onClick={() => setShowAddNode(true)}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md border border-slate-200 dark:border-slate-700 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap"
              >
                <Plus className="w-3.5 h-3.5" />
                <span>登记节点</span>
              </button>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400 font-medium">
                    <th className="py-2.5 px-5">主机名 / IP</th>
                    <th className="py-2.5 px-3">Arkime / Suricata</th>
                    <th className="py-2.5 px-3">运行版本</th>
                    <th className="py-2.5 px-3 text-right">已加载 / 失败</th>
                    <th className="py-2.5 px-3 text-right">重载耗时</th>
                    <th className="py-2.5 px-3">节点状态</th>
                    <th className="py-2.5 px-3">灰度角色</th>
                    <th className="py-2.5 px-5 text-right">操作</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
                  {groupNodes.length === 0 ? (
                    <tr>
                      <td colSpan={8} className="py-8 text-center text-slate-400">
                        该节点组暂无探针节点，点击右上角“登记节点”或部署轻量 Agent 自动注册
                      </td>
                    </tr>
                  ) : (
                    groupNodes.map((n) => (
                      <tr key={n.id} className="hover:bg-slate-50/70 dark:hover:bg-slate-800/40">
                        <td className="py-3 px-5">
                          <div className="font-mono font-medium text-slate-900 dark:text-slate-100 flex items-center gap-1.5">
                            <Server className="w-3.5 h-3.5 text-slate-400" />
                            <span>{n.hostname}</span>
                          </div>
                          <div className="font-mono text-slate-500 dark:text-slate-400 mt-0.5 tabular-nums">{n.ip}</div>
                        </td>
                        <td className="py-3 px-3 font-mono text-slate-600 dark:text-slate-400">
                          <div>{n.arkime_node}</div>
                          <div className="text-slate-400">
                            Suricata {n.suricata_version}
                            {n.agent_version ? ` · Agent v${n.agent_version}` : ''}
                          </div>
                        </td>
                        <td className="py-3 px-3 font-mono text-slate-800 dark:text-slate-200 tabular-nums">
                          {n.current_version || '待同步'}
                        </td>
                        <td className="py-3 px-3 text-right font-mono tabular-nums">
                          <span className="text-slate-900 dark:text-slate-100">{n.rules_loaded}</span>
                          <span className="text-slate-400 mx-1">/</span>
                          <span
                            className={
                              n.rules_failed > 0
                                ? 'text-red-600 dark:text-red-400 font-semibold'
                                : 'text-emerald-600 dark:text-emerald-400'
                            }
                          >
                            {n.rules_failed}
                          </span>
                        </td>
                        <td className="py-3 px-3 text-right font-mono text-slate-600 dark:text-slate-400 tabular-nums">
                          {n.reload_duration_ms > 0 ? `${n.reload_duration_ms} ms` : '—'}
                        </td>
                        <td className="py-3 px-3 whitespace-nowrap">
                          {n.status === 'online' ? (
                            n.sse_connected ? (
                              <span className="inline-flex items-center gap-1 text-emerald-700 dark:text-emerald-400 font-medium">
                                <Radio className="w-3.5 h-3.5" />
                                <span>SSE 直连 · {formatRelativeTime(n.last_heartbeat_at)}</span>
                              </span>
                            ) : (
                              <span className="inline-flex items-center gap-1 text-emerald-700 dark:text-emerald-400">
                                <CheckCircle2 className="w-3.5 h-3.5" />
                                <span>心跳在线 · {formatRelativeTime(n.last_heartbeat_at)}</span>
                              </span>
                            )
                          ) : (
                            <span className="inline-flex items-center gap-1 text-red-600 dark:text-red-400 font-medium">
                              <AlertTriangle className="w-3.5 h-3.5" />
                              <span>{n.status === 'degraded' ? '重载异常' : '离线（心跳超时）'}</span>
                            </span>
                          )}
                        </td>
                        <td className="py-3 px-3 whitespace-nowrap">
                          <button
                            onClick={() => handleToggleCanary(n)}
                            className={`text-xs font-medium ${
                              n.is_canary
                                ? 'text-amber-700 dark:text-amber-400 hover:underline'
                                : 'text-slate-500 hover:text-slate-900 dark:hover:text-slate-200'
                            }`}
                          >
                            {n.is_canary ? '默认灰度节点' : '设为灰度'}
                          </button>
                        </td>
                        <td className="py-3 px-5 text-right whitespace-nowrap">
                          <div className="inline-flex items-center gap-2.5">
                            <button
                              onClick={() => openNodeRuntime(n.id)}
                              className="inline-flex items-center gap-1 text-xs font-medium text-slate-600 dark:text-slate-300 hover:text-blue-600 dark:hover:text-blue-400"
                              title="查看该节点 Agent 进程状态、规则文件路径与实时日志"
                            >
                              <FileText className="w-3.5 h-3.5" />
                              <span>日志</span>
                            </button>
                            <button
                              onClick={() => handleSyncNode(n)}
                              disabled={syncingNodeId === n.id}
                              className="inline-flex items-center gap-1 text-xs font-medium text-blue-600 dark:text-blue-400 hover:underline disabled:opacity-50"
                              title="向该节点推送所属分组当前基线版本"
                            >
                              <RefreshCw className={`w-3.5 h-3.5 ${syncingNodeId === n.id ? 'animate-spin' : ''}`} />
                              <span>重同步</span>
                            </button>
                            <button
                              onClick={() => handleDeleteNode(n)}
                              className="text-slate-400 hover:text-red-600 dark:hover:text-red-400 p-1"
                              title="移除节点"
                            >
                              <Trash2 className="w-3.5 h-3.5" />
                            </button>
                          </div>
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </section>
        </>
      )}

      {/* Modal: Production Python 3 Agent Deployment Wizard */}
      {agentModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/50 p-4">
          <div className="w-full max-w-4xl max-h-[90vh] rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 flex flex-col overflow-hidden">
            <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between gap-4">
              <div>
                <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  Python 3 探针 Agent 部署向导 · v{agentModal.agent_version}（分组：{agentModal.group_slug}）
                </h3>
                <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                  零外部依赖（Python 3.8+ 标准库），单文件规则模式（<code className="font-mono">suricata.rules</code>），内置 Token 鉴权、本地状态持久化、<code className="font-mono">suricata -T</code> 预检、重载轮询确认与失败自动回滚
                </p>
              </div>
              <button onClick={() => setAgentModal(null)} className="text-slate-400 hover:text-slate-600 shrink-0">
                <X className="w-4 h-4" />
              </button>
            </div>

            {/* Token & Canary Bar */}
            <div className="px-5 py-3 border-b border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/50 flex flex-wrap items-center justify-between gap-3 text-xs">
              <div className="flex flex-wrap items-center gap-2 min-w-0">
                <KeyRound className="w-3.5 h-3.5 text-blue-600 dark:text-blue-400 shrink-0" />
                <span className="text-slate-500 dark:text-slate-400 whitespace-nowrap">接入密钥 (X-Agent-Token)：</span>
                <code className="font-mono text-slate-900 dark:text-slate-100 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 rounded px-2 py-0.5">
                  {showToken
                    ? agentModal.agent_token
                    : `${agentModal.agent_token.slice(0, 6)}••••••••••••${agentModal.agent_token.slice(-4)}`}
                </code>
                <button
                  type="button"
                  onClick={() => setShowToken((v) => !v)}
                  className="p-1 text-slate-500 hover:text-slate-800 dark:hover:text-slate-200"
                  title={showToken ? '隐藏密钥' : '显示明文'}
                >
                  {showToken ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                </button>
                <button
                  type="button"
                  onClick={() => copyText(agentModal.agent_token, 'agent_token')}
                  className="text-blue-600 dark:text-blue-400 hover:underline whitespace-nowrap"
                >
                  复制密钥
                </button>
                {agentModal.token_source === 'database' &&
                  (!confirmRotateToken ? (
                    <button
                      type="button"
                      onClick={() => setConfirmRotateToken(true)}
                      className="text-slate-500 hover:text-amber-600 dark:hover:text-amber-400 whitespace-nowrap ml-1"
                    >
                      轮换密钥
                    </button>
                  ) : (
                    <span className="inline-flex items-center gap-2 ml-1 text-amber-700 dark:text-amber-400">
                      <span>确认轮换？旧密钥将立即失效</span>
                      <button
                        type="button"
                        disabled={rotatingToken}
                        onClick={handleRotateToken}
                        className="font-semibold underline disabled:opacity-50"
                      >
                        {rotatingToken ? '轮换中...' : '确认'}
                      </button>
                      <button
                        type="button"
                        onClick={() => setConfirmRotateToken(false)}
                        className="text-slate-500 hover:underline"
                      >
                        取消
                      </button>
                    </span>
                  ))}
              </div>

              <label className="inline-flex items-center gap-2 cursor-pointer text-slate-700 dark:text-slate-300 whitespace-nowrap">
                <input
                  type="checkbox"
                  checked={agentDeployCanary}
                  onChange={(e) => handleToggleAgentCanary(e.target.checked)}
                  className="rounded border-slate-300 text-blue-600"
                />
                <span>部署为该组灰度节点</span>
              </label>
            </div>

            {/* Tabs */}
            <div className="px-5 pt-2 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-1 overflow-x-auto">
                {(
                  [
                    ['quickstart', '一键安装（推荐）'],
                    ['env', '/etc/ruleguard/agent.env'],
                    ['python', '/usr/local/bin/ruleguard-agent.py'],
                    ['systemd', 'ruleguard-agent.service'],
                  ] as const
                ).map(([key, label]) => (
                  <button
                    key={key}
                    onClick={() => setAgentTab(key)}
                    className={`px-3 py-2 text-xs font-mono border-b-2 whitespace-nowrap ${
                      agentTab === key
                        ? 'border-blue-600 text-blue-600 dark:text-blue-400 font-medium'
                        : 'border-transparent text-slate-500 hover:text-slate-800 dark:hover:text-slate-200'
                    }`}
                  >
                    {label}
                  </button>
                ))}
              </div>

              <div className="flex items-center gap-2 pb-1">
                <button
                  onClick={() => {
                    const contentMap = {
                      quickstart: agentModal.install_script,
                      env: agentModal.env_file,
                      python: agentModal.python_script,
                      systemd: agentModal.systemd_unit,
                    };
                    copyText(contentMap[agentTab], agentTab);
                  }}
                  className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-slate-200 dark:border-slate-700 text-xs text-slate-700 dark:text-slate-200 whitespace-nowrap"
                >
                  <Copy className="w-3.5 h-3.5" />
                  <span>{agentTab === 'quickstart' ? '复制安装脚本' : '复制内容'}</span>
                </button>
                <button
                  onClick={() => {
                    const fileMap = {
                      quickstart: { name: `install-ruleguard-${agentModal.group_slug}.sh`, body: agentModal.install_script },
                      env: { name: 'agent.env', body: agentModal.env_file },
                      python: { name: 'ruleguard-agent.py', body: agentModal.python_script },
                      systemd: { name: 'ruleguard-agent.service', body: agentModal.systemd_unit },
                    };
                    downloadFile(fileMap[agentTab].name, fileMap[agentTab].body);
                  }}
                  className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-blue-600 text-white text-xs font-medium hover:bg-blue-700 whitespace-nowrap"
                >
                  <Download className="w-3.5 h-3.5" />
                  <span>下载文件</span>
                </button>
              </div>
            </div>

            {/* Tab Content */}
            <div className="p-5 overflow-y-auto flex-1 space-y-4">
              {agentTab === 'quickstart' && (
                <>
                  <div className="space-y-2">
                    <div className="flex items-center justify-between text-xs">
                      <span className="font-medium text-slate-800 dark:text-slate-200">
                        步骤 1：在目标 Arkime + Suricata 7 服务器执行一键安装（自动下载、配置 600 权限密钥、启动 systemd 并自检）
                      </span>
                      <button
                        type="button"
                        onClick={() => copyText(agentModal.one_click_command, 'one_click')}
                        className="inline-flex items-center gap-1 text-blue-600 dark:text-blue-400 hover:underline whitespace-nowrap"
                      >
                        <Copy className="w-3.5 h-3.5" />
                        <span>复制命令</span>
                      </button>
                    </div>
                    <pre className="p-3.5 rounded-md bg-slate-950 text-emerald-300 text-xs font-mono overflow-x-auto leading-relaxed whitespace-pre-wrap break-all">
                      {agentModal.one_click_command}
                    </pre>
                  </div>

                  <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs">
                    <div className="p-3 rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/60">
                      <div className="font-medium text-slate-800 dark:text-slate-200 mb-1">环境与链路自检</div>
                      <code className="font-mono text-[11px] text-slate-600 dark:text-slate-400 break-all">
                        ruleguard-agent.py --check
                      </code>
                    </div>
                    <div className="p-3 rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/60">
                      <div className="font-medium text-slate-800 dark:text-slate-200 mb-1">查看实时运行日志</div>
                      <code className="font-mono text-[11px] text-slate-600 dark:text-slate-400 break-all">
                        journalctl -u ruleguard-agent -f
                      </code>
                    </div>
                    <div className="p-3 rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/60">
                      <div className="font-medium text-slate-800 dark:text-slate-200 mb-1">修改路径后重启生效</div>
                      <code className="font-mono text-[11px] text-slate-600 dark:text-slate-400 break-all">
                        vi /etc/ruleguard/agent.env &amp;&amp; systemctl restart ruleguard-agent
                      </code>
                    </div>
                  </div>

                  <div className="space-y-1.5">
                    <div className="text-xs font-medium text-slate-600 dark:text-slate-400">
                      install.sh 完整脚本预览（可供安全审计或离线分发）：
                    </div>
                    <pre className="p-4 rounded-md bg-slate-950 text-slate-100 text-xs font-mono overflow-x-auto leading-relaxed">
                      {agentModal.install_script}
                    </pre>
                  </div>
                </>
              )}

              {agentTab === 'env' && (
                <div className="space-y-3">
                  <div className="text-xs text-slate-600 dark:text-slate-300 bg-slate-50 dark:bg-slate-950 p-3 rounded-md border border-slate-200 dark:border-slate-800">
                    若节点 Suricata 配置文件、单文件规则路径或 <code className="font-mono">suricatasc</code> Socket 路径与默认值不同，可按需修改 <code className="font-mono">/etc/ruleguard/agent.env</code>（保持 <code className="font-mono">chmod 600</code>）。
                  </div>
                  <pre className="p-4 rounded-md bg-slate-950 text-slate-100 text-xs font-mono overflow-x-auto leading-relaxed">
                    {agentModal.env_file}
                  </pre>
                </div>
              )}

              {agentTab === 'python' && (
                <div className="space-y-3">
                  <div className="text-xs text-slate-600 dark:text-slate-300 bg-slate-50 dark:bg-slate-950 p-3 rounded-md border border-slate-200 dark:border-slate-800">
                    独立版本化文件位于仓库 <code className="font-mono">agent/ruleguard-agent.py</code>，支持 <code className="font-mono">--check</code>、<code className="font-mono">--once</code> 与 <code className="font-mono">--version</code> 参数。
                  </div>
                  <pre className="p-4 rounded-md bg-slate-950 text-slate-100 text-xs font-mono overflow-x-auto leading-relaxed">
                    {agentModal.python_script}
                  </pre>
                </div>
              )}

              {agentTab === 'systemd' && (
                <div className="space-y-3">
                  <div className="text-xs text-slate-600 dark:text-slate-300 bg-slate-50 dark:bg-slate-950 p-3 rounded-md border border-slate-200 dark:border-slate-800 font-mono">
                    # 离线手动部署时，放入以下文件后执行：
                    <br />
                    chmod 755 /usr/local/bin/ruleguard-agent.py &amp;&amp; chmod 600 /etc/ruleguard/agent.env &amp;&amp; systemctl daemon-reload &amp;&amp; systemctl enable --now ruleguard-agent
                  </div>
                  <pre className="p-4 rounded-md bg-slate-950 text-slate-100 text-xs font-mono overflow-x-auto leading-relaxed">
                    {agentModal.systemd_unit}
                  </pre>
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      {/* Modal: Create Group */}
      {showAddGroup && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/45 p-4">
          <div className="w-full max-w-md rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-hidden">
            <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
              <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">新建节点分组</h3>
              <button onClick={() => setShowAddGroup(false)} className="text-slate-400">
                <X className="w-4 h-4" />
              </button>
            </div>
            <form onSubmit={handleCreateGroup} className="p-5 space-y-3.5 text-xs">
              <div>
                <label className="block text-slate-500 mb-1">分组名称</label>
                <input
                  value={gName}
                  onChange={(e) => setGName(e.target.value)}
                  placeholder="例如：华东灾备中心"
                  className="w-full px-3 py-2 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
                  required
                />
              </div>
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-slate-500 mb-1">分组标识 (slug)</label>
                  <input
                    value={gSlug}
                    onChange={(e) => setGSlug(e.target.value)}
                    placeholder="dr-east"
                    className="w-full px-3 py-2 font-mono rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
                    required
                  />
                </div>
                <div>
                  <label className="block text-slate-500 mb-1">环境级别</label>
                  <select
                    value={gEnv}
                    onChange={(e) => setGEnv(e.target.value as NodeGroup['environment'])}
                    className="w-full px-3 py-2 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
                  >
                    <option value="production">production</option>
                    <option value="dmz">dmz</option>
                    <option value="staging">staging</option>
                  </select>
                </div>
              </div>
              <div>
                <label className="block text-slate-500 mb-1">分组描述</label>
                <input
                  value={gDesc}
                  onChange={(e) => setGDesc(e.target.value)}
                  placeholder="说明该环境流量特征与规则策略要求"
                  className="w-full px-3 py-2 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
                />
              </div>
              <div className="flex justify-end gap-2 pt-2">
                <button
                  type="button"
                  onClick={() => setShowAddGroup(false)}
                  className="px-3.5 py-2 rounded-md border border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300"
                >
                  取消
                </button>
                <button type="submit" className="px-4 py-2 rounded-md bg-blue-600 text-white font-medium hover:bg-blue-700">
                  创建分组
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Modal: Register Node */}
      {showAddNode && selectedGroup && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/45 p-4">
          <div className="w-full max-w-md rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-hidden">
            <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
              <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                登记探针节点至「{selectedGroup.name}」
              </h3>
              <button onClick={() => setShowAddNode(false)} className="text-slate-400">
                <X className="w-4 h-4" />
              </button>
            </div>
            <form onSubmit={handleCreateNode} className="p-5 space-y-3.5 text-xs">
              <div>
                <label className="block text-slate-500 mb-1">节点主机名 (Hostname)</label>
                <input
                  value={nHost}
                  onChange={(e) => setNHost(e.target.value)}
                  placeholder="ids-prod-bj-07"
                  className="w-full px-3 py-2 font-mono rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
                  required
                />
              </div>
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-slate-500 mb-1">内网 IP</label>
                  <input
                    value={nIp}
                    onChange={(e) => setNIp(e.target.value)}
                    placeholder="10.10.4.17"
                    className="w-full px-3 py-2 font-mono rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
                    required
                  />
                </div>
                <div>
                  <label className="block text-slate-500 mb-1">关联 Arkime 节点名</label>
                  <input
                    value={nArkime}
                    onChange={(e) => setNArkime(e.target.value)}
                    placeholder="arkime-bj-07"
                    className="w-full px-3 py-2 font-mono rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
                  />
                </div>
              </div>
              <label className="inline-flex items-center gap-2 cursor-pointer">
                <input
                  type="checkbox"
                  checked={nCanary}
                  onChange={(e) => setNCanary(e.target.checked)}
                  className="rounded border-slate-300 text-blue-600"
                />
                <span className="text-slate-700 dark:text-slate-300">标记为该分组默认灰度节点</span>
              </label>
              <div className="flex justify-end gap-2 pt-2">
                <button
                  type="button"
                  onClick={() => setShowAddNode(false)}
                  className="px-3.5 py-2 rounded-md border border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300"
                >
                  取消
                </button>
                <button type="submit" className="px-4 py-2 rounded-md bg-blue-600 text-white font-medium hover:bg-blue-700">
                  确认登记
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Modal: Live Agent Runtime & Logs */}
      {runtimeModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/50 p-4">
          <div className="w-full max-w-3xl max-h-[88vh] rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 flex flex-col overflow-hidden">
            <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between gap-4">
              <div>
                <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100 font-mono">
                  {runtimeModal.hostname} · 探针运行态与实时日志
                </h3>
                <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5 font-mono tabular-nums">
                  {runtimeModal.is_local_managed
                    ? `本地真实 Python3 进程 PID ${runtimeModal.pid ?? '已停止'}`
                    : '远端独立部署节点'}
                  {' · '}
                  Suricata {runtimeModal.suricata_version}
                  {runtimeModal.agent_version ? ` · Agent v${runtimeModal.agent_version}` : ''}
                  {' · '}
                  {runtimeModal.sse_connected ? 'SSE 长连接已建立' : 'SSE 未连接'}
                </p>
              </div>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => openNodeRuntime(runtimeModal.node_id)}
                  disabled={loadingRuntime}
                  className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded border border-slate-200 dark:border-slate-700 text-xs text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 disabled:opacity-50"
                >
                  <RefreshCw className={`w-3.5 h-3.5 ${loadingRuntime ? 'animate-spin' : ''}`} />
                  <span>刷新日志</span>
                </button>
                <button
                  type="button"
                  onClick={() => setRuntimeModal(null)}
                  className="text-slate-400 hover:text-slate-600 p-1"
                >
                  <X className="w-4 h-4" />
                </button>
              </div>
            </div>

            <div className="p-5 overflow-y-auto flex-1 space-y-4 text-xs">
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                <div className="p-3 rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/60">
                  <div className="text-slate-500 dark:text-slate-400">当前生效版本</div>
                  <div className="font-mono font-medium text-slate-900 dark:text-slate-100 mt-1 tabular-nums">
                    {runtimeModal.current_version || '待同步'}
                  </div>
                </div>
                <div className="p-3 rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/60">
                  <div className="text-slate-500 dark:text-slate-400">已加载 / 失败规则</div>
                  <div className="font-mono font-medium text-slate-900 dark:text-slate-100 mt-1 tabular-nums">
                    {runtimeModal.rules_loaded} /{' '}
                    <span className={runtimeModal.rules_failed > 0 ? 'text-red-600 dark:text-red-400' : 'text-emerald-600 dark:text-emerald-400'}>
                      {runtimeModal.rules_failed}
                    </span>
                  </div>
                </div>
                <div className="p-3 rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/60">
                  <div className="text-slate-500 dark:text-slate-400">单文件规则大小</div>
                  <div className="font-mono font-medium text-slate-900 dark:text-slate-100 mt-1 tabular-nums">
                    {runtimeModal.rules_file_bytes > 0 ? `${runtimeModal.rules_file_bytes.toLocaleString()} B` : '—'}
                  </div>
                </div>
              </div>

              <div className="p-3 rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50/50 dark:bg-slate-950/50 font-mono text-[11px] text-slate-600 dark:text-slate-300 break-all">
                规则落盘路径：{runtimeModal.rules_path}
              </div>

              {runtimeModal.failed_rule_details.length > 0 && (
                <div className="p-3 rounded-md border border-red-200 dark:border-red-900/60 bg-red-50/60 dark:bg-red-950/30 space-y-1">
                  <div className="font-medium text-red-700 dark:text-red-400">最近规则加载错误明细</div>
                  <pre className="font-mono text-[11px] text-red-700 dark:text-red-300 whitespace-pre-wrap break-all">
                    {runtimeModal.failed_rule_details.join('\n')}
                  </pre>
                </div>
              )}

              <div className="space-y-1.5">
                <div className="text-slate-600 dark:text-slate-400 font-medium">
                  Agent 实时日志（最近 40 行）
                </div>
                {runtimeModal.log_tail.length > 0 ? (
                  <pre className="p-4 rounded-md bg-slate-950 text-slate-100 font-mono text-[11px] leading-relaxed overflow-auto max-h-[320px] whitespace-pre-wrap break-all">
                    {runtimeModal.log_tail.join('\n')}
                  </pre>
                ) : (
                  <div className="p-4 rounded-md border border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400 font-mono text-[11px]">
                    {runtimeModal.is_local_managed
                      ? '暂无日志输出，请稍后点击右上角“刷新日志”。'
                      : '该节点为远端服务器部署，请在目标主机执行 journalctl -u ruleguard-agent -f 查看实时日志。'}
                  </div>
                )}
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
