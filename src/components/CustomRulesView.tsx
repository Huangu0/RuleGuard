import { useEffect, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Code2,
  Plus,
  Save,
  ShieldCheck,
  Trash2,
  XCircle,
} from 'lucide-react';
import type { CustomRule, NodeGroup, ValidationReport } from '../types/ruleguard';
import { api, formatTime } from '../lib/api';

interface CustomRulesViewProps {
  groups: NodeGroup[];
  onDataChanged: () => void;
  onToast: (msg: string, type?: 'success' | 'error') => void;
}

const RULE_TEMPLATES = [
  {
    label: 'HTTP 敏感路径探测',
    name: '自定义内部敏感管理接口探测',
    description: '监控外部或非授权 IP 访问内部调试接口',
    raw: 'alert http $EXTERNAL_NET any -> $HOME_NET any (msg:"CUSTOM Internal Debug Endpoint Access Attempt"; flow:established,to_server; http.uri; content:"/internal/debug"; fast_pattern; classtype:web-application-attack; sid:9000201; rev:1;)',
  },
  {
    label: 'DNS 隧道外传检测',
    name: '高频超长异常域名 DNS 查询',
    description: '利用 Suricata 7 dns.query 粘性缓冲区检测可疑外传隧道',
    raw: 'alert dns $HOME_NET any -> any 53 (msg:"CUSTOM Suspicious Long Subdomain DNS Exfiltration"; dns.query; bsize:>90; classtype:trojan-activity; sid:9000202; rev:1;)',
  },
  {
    label: 'TLS 异常 SNI 通道',
    name: '高危可疑域名 TLS SNI 连接',
    description: '针对 C2 域名特征执行 TLS SNI 匹配告警',
    raw: 'alert tls $HOME_NET any -> $EXTERNAL_NET 443 (msg:"CUSTOM Suspicious C2 Domain TLS SNI Match"; flow:established,to_server; tls.sni; content:".c2-beacon.example"; endswith; classtype:trojan-activity; sid:9000203; rev:1;)',
  },
  {
    label: '测试冲突/语法错误样本',
    name: '冲突演示样本（与 ET Open SID 2034647 撞号）',
    description: '演示控制面如何拦截开源规则 SID 冲突与语法缺失',
    raw: 'alert http $EXTERNAL_NET any -> $HOME_NET any (msg:"DEMO SID Collision with ET Open"; flow:established,to_server; http.uri; content:"/test"; sid:2034647; rev:1;)',
  },
];

export function CustomRulesView({ groups, onDataChanged, onToast }: CustomRulesViewProps) {
  const [rules, setRules] = useState<CustomRule[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  // Editor state
  const [name, setName] = useState('');
  const [groupId, setGroupId] = useState<string>('global');
  const [description, setDescription] = useState('');
  const [rawRule, setRawRule] = useState('');
  const [enabled, setEnabled] = useState(true);
  const [saving, setSaving] = useState(false);

  // Live validation state
  const [validation, setValidation] = useState<ValidationReport | null>(null);
  const [validating, setValidating] = useState(false);

  const fetchRules = async () => {
    setLoading(true);
    try {
      const list = await api.getCustomRules();
      setRules(list);
      if (!selectedId && list.length > 0) {
        selectRule(list[0]);
      }
    } catch (err) {
      onToast(err instanceof Error ? err.message : '加载自定义规则失败', 'error');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchRules();
  }, []);

  const selectRule = (r: CustomRule) => {
    setSelectedId(r.id);
    setName(r.name);
    setGroupId(r.group_id || 'global');
    setDescription(r.description);
    setRawRule(r.raw_rule);
    setEnabled(r.enabled);
    runValidation(r.raw_rule, r.id, r.group_id);
  };

  const startNewRule = () => {
    const maxSid = rules.reduce((m, r) => Math.max(m, r.sid), 9000104);
    const nextSid = maxSid >= 9000000 ? maxSid + 1 : 9000105;
    const starter = `alert http $EXTERNAL_NET any -> $HOME_NET any (msg:"CUSTOM New Detection Signature"; flow:established,to_server; http.uri; content:"/admin/config"; fast_pattern; classtype:attempted-admin; sid:${nextSid}; rev:1;)`;
    setSelectedId('__new__');
    setName('新建自定义规则');
    setGroupId('global');
    setDescription('');
    setRawRule(starter);
    setEnabled(true);
    runValidation(starter, undefined, null);
  };

  const runValidation = async (text: string, excludeId?: string, grp?: string | null) => {
    if (!text.trim()) {
      setValidation(null);
      return;
    }
    setValidating(true);
    try {
      const rep = await api.validateRule(text, excludeId === '__new__' ? undefined : excludeId, grp === 'global' ? null : grp);
      setValidation(rep);
    } catch {
      // ignore transient
    } finally {
      setValidating(false);
    }
  };

  // Debounced live syntax & conflict validation while typing
  useEffect(() => {
    if (!rawRule.trim()) {
      setValidation(null);
      return;
    }
    const timer = setTimeout(() => {
      runValidation(rawRule, selectedId || undefined, groupId);
    }, 280);
    return () => clearTimeout(timer);
  }, [rawRule, groupId, selectedId]);

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    setSaving(true);
    try {
      const payload = {
        name,
        group_id: groupId === 'global' ? null : groupId,
        raw_rule: rawRule,
        description,
        enabled,
      };
      if (selectedId && selectedId !== '__new__') {
        const res = await api.updateCustomRule(selectedId, payload);
        setValidation(res.validation);
        onToast(`自定义规则 SID ${res.rule.sid} 已更新并记入待发布队列`, 'success');
        await fetchRules();
        selectRule(res.rule);
      } else {
        const res = await api.createCustomRule(payload);
        setValidation(res.validation);
        onToast(`自定义规则 SID ${res.rule.sid} 已保存，前往“灰度发布”即可实时同步全网`, 'success');
        await fetchRules();
        selectRule(res.rule);
      }
      onDataChanged();
    } catch (err: unknown) {
      const e2 = err as Error & { validation?: ValidationReport };
      if (e2.validation) setValidation(e2.validation);
      onToast(e2.message || '保存失败', 'error');
    } finally {
      setSaving(false);
    }
  };

  const handleDelete = async (rule: CustomRule) => {
    try {
      await api.deleteCustomRule(rule.id);
      onToast(`已删除自定义规则 SID ${rule.sid}`, 'success');
      setSelectedId(null);
      await fetchRules();
      onDataChanged();
    } catch (err) {
      onToast(err instanceof Error ? err.message : '删除失败', 'error');
    }
  };

  return (
    <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
      {/* Left List: Custom Rules Inventory */}
      <div className="lg:col-span-5 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-hidden">
        <div className="px-4 py-3.5 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
          <div>
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              自定义规则列表 ({rules.length})
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              编译时写入 <code className="font-mono">local.rules</code>，建议 SID 区间 9000000+
            </p>
          </div>
          <button
            onClick={startNewRule}
            className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-md bg-blue-600 text-white text-xs font-medium hover:bg-blue-700 whitespace-nowrap"
          >
            <Plus className="w-3.5 h-3.5" />
            <span>新建</span>
          </button>
        </div>

        <div className="divide-y divide-slate-100 dark:divide-slate-800/80 max-h-[620px] overflow-y-auto">
          {loading ? (
            <div className="p-6 text-center text-xs text-slate-400">加载中...</div>
          ) : rules.length === 0 ? (
            <div className="p-8 text-center text-xs text-slate-400 space-y-2">
              <div>暂无自定义规则</div>
              <button onClick={startNewRule} className="text-blue-600 font-medium hover:underline">
                编写第一条自定义规则
              </button>
            </div>
          ) : (
            rules.map((r) => (
              <div
                key={r.id}
                onClick={() => selectRule(r)}
                className={`px-4 py-3 cursor-pointer transition-colors ${
                  selectedId === r.id
                    ? 'bg-blue-50/70 dark:bg-blue-950/30'
                    : 'hover:bg-slate-50 dark:hover:bg-slate-800/40'
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <div className="font-medium text-xs text-slate-900 dark:text-slate-100 truncate">{r.name}</div>
                  <span
                    className={`text-xs font-mono shrink-0 ${
                      r.enabled ? 'text-emerald-600 dark:text-emerald-400' : 'text-slate-400'
                    }`}
                  >
                    {r.enabled ? '启用' : '停用'}
                  </span>
                </div>
                <div className="mt-1 flex items-center gap-1.5 text-xs font-mono text-slate-500 dark:text-slate-400 tabular-nums">
                  <span>SID {r.sid}</span>
                  <span>·</span>
                  <span className="uppercase">{r.action}</span>
                  <span>·</span>
                  <span className="uppercase">{r.protocol}</span>
                  <span>·</span>
                  <span className="truncate">{r.group_name || '全局所有组'}</span>
                </div>
                <div className="mt-1 text-xs text-slate-400 dark:text-slate-500 font-mono truncate">{r.raw_rule}</div>
              </div>
            ))
          )}
        </div>
      </div>

      {/* Right Workspace: Editor + Real-Time Syntax & Conflict Validator */}
      <div className="lg:col-span-7 space-y-4">
        <form
          onSubmit={handleSave}
          className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-hidden"
        >
          <div className="px-5 py-3.5 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between gap-3">
            <div className="flex items-center gap-2">
              <Code2 className="w-4 h-4 text-blue-600 dark:text-blue-400" />
              <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                {selectedId === '__new__' ? '编写新自定义规则' : '编辑自定义规则'}
              </h3>
            </div>
            {selectedId && selectedId !== '__new__' && (
              <button
                type="button"
                onClick={() => {
                  const found = rules.find((r) => r.id === selectedId);
                  if (found) handleDelete(found);
                }}
                className="inline-flex items-center gap-1 text-xs text-red-600 dark:text-red-400 hover:underline"
              >
                <Trash2 className="w-3.5 h-3.5" />
                <span>删除此规则</span>
              </button>
            )}
          </div>

          <div className="p-5 space-y-4 text-xs">
            {/* Quick Templates Bar */}
            <div>
              <span className="text-slate-500 dark:text-slate-400 block mb-1.5">快速填充 Suricata 7 规则模板：</span>
              <div className="flex flex-wrap gap-2">
                {RULE_TEMPLATES.map((tpl) => (
                  <button
                    key={tpl.label}
                    type="button"
                    onClick={() => {
                      setSelectedId('__new__');
                      setName(tpl.name);
                      setDescription(tpl.description);
                      setRawRule(tpl.raw);
                    }}
                    className="px-2.5 py-1 rounded-md border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-700 dark:text-slate-300 hover:border-blue-400 hover:text-blue-600 dark:hover:text-blue-400 transition-colors"
                  >
                    {tpl.label}
                  </button>
                ))}
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div>
                <label className="block text-slate-500 dark:text-slate-400 mb-1">规则业务名称</label>
                <input
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  placeholder="例如：Spring Actuator 敏感端点探测"
                  className="w-full px-3 py-2 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
                  required
                />
              </div>
              <div>
                <label className="block text-slate-500 dark:text-slate-400 mb-1">下发作用域（节点组）</label>
                <select
                  value={groupId}
                  onChange={(e) => setGroupId(e.target.value)}
                  className="w-full px-3 py-2 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
                >
                  <option value="global">全局所有节点组</option>
                  {groups.map((g) => (
                    <option key={g.id} value={g.id}>
                      仅 {g.name} ({g.slug})
                    </option>
                  ))}
                </select>
              </div>
            </div>

            <div>
              <div className="flex items-center justify-between mb-1">
                <label className="text-slate-500 dark:text-slate-400">Suricata 7 规则正文（实时语法与 SID 冲突校验）</label>
                <span className="text-slate-400 font-mono">
                  {validating ? '校验中...' : validation ? `${validation.validator_mode}` : ''}
                </span>
              </div>
              <textarea
                rows={5}
                value={rawRule}
                onChange={(e) => setRawRule(e.target.value)}
                spellCheck={false}
                placeholder='alert http $EXTERNAL_NET any -> $HOME_NET any (msg:"..."; flow:established,to_server; http.uri; content:"..."; sid:9000105; rev:1;)'
                className="w-full p-3 font-mono text-xs leading-relaxed rounded-md border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-blue-500/30"
                required
              />
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 items-center">
              <div className="sm:col-span-2">
                <label className="block text-slate-500 dark:text-slate-400 mb-1">规则用途与处置说明</label>
                <input
                  value={description}
                  onChange={(e) => setDescription(e.target.value)}
                  placeholder="说明告警排查建议或业务背景"
                  className="w-full px-3 py-2 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
                />
              </div>
              <div className="pt-4">
                <label className="inline-flex items-center gap-2 cursor-pointer select-none">
                  <input
                    type="checkbox"
                    checked={enabled}
                    onChange={(e) => setEnabled(e.target.checked)}
                    className="rounded border-slate-300 text-blue-600 focus:ring-blue-500"
                  />
                  <span className="text-slate-700 dark:text-slate-300 font-medium">启用并参与编译</span>
                </label>
              </div>
            </div>

            {/* Real-time Validation & Conflict Report Panel */}
            {validation && (
              <div
                className={`rounded-md border p-4 space-y-2.5 ${
                  !validation.valid
                    ? 'border-red-200 dark:border-red-900/70 bg-red-50/60 dark:bg-red-950/30'
                    : validation.warning_count > 0
                      ? 'border-amber-200 dark:border-amber-900/70 bg-amber-50/60 dark:bg-amber-950/30'
                      : 'border-emerald-200 dark:border-emerald-900/70 bg-emerald-50/50 dark:bg-emerald-950/20'
                }`}
              >
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-2 font-semibold">
                    {!validation.valid ? (
                      <>
                        <XCircle className="w-4 h-4 text-red-600 dark:text-red-400" />
                        <span className="text-red-800 dark:text-red-300">
                          校验阻断：{validation.error_count} 项错误，{validation.warning_count} 项提醒
                        </span>
                      </>
                    ) : validation.warning_count > 0 ? (
                      <>
                        <AlertTriangle className="w-4 h-4 text-amber-600 dark:text-amber-400" />
                        <span className="text-amber-800 dark:text-amber-300">
                          语法通过，但存在 {validation.warning_count} 项优化提醒
                        </span>
                      </>
                    ) : (
                      <>
                        <CheckCircle2 className="w-4 h-4 text-emerald-600 dark:text-emerald-400" />
                        <span className="text-emerald-800 dark:text-emerald-300">
                          Suricata 7 语法校验与全库 SID 冲突检测全部通过
                        </span>
                      </>
                    )}
                  </div>
                  <span className="font-mono text-[11px] text-slate-500">解析规则 {validation.parsed_count} 条</span>
                </div>

                {validation.issues.length > 0 && (
                  <div className="space-y-1.5 pt-1">
                    {validation.issues.map((iss, idx) => (
                      <div
                        key={idx}
                        className={`text-xs font-mono ${
                          iss.severity === 'error'
                            ? 'text-red-700 dark:text-red-300'
                            : 'text-amber-800 dark:text-amber-300'
                        }`}
                      >
                        [Line {iss.line} · {iss.code}] {iss.message}
                        {iss.suggestion && <div className="text-slate-500 dark:text-slate-400 pl-4">建议：{iss.suggestion}</div>}
                      </div>
                    ))}
                  </div>
                )}

                {validation.conflicts.length > 0 && (
                  <div className="space-y-1.5 pt-1 border-t border-slate-200/60 dark:border-slate-800">
                    {validation.conflicts.map((cf, idx) => (
                      <div
                        key={idx}
                        className={`text-xs font-mono ${
                          cf.severity === 'error'
                            ? 'text-red-700 dark:text-red-300'
                            : 'text-amber-800 dark:text-amber-300'
                        }`}
                      >
                        [冲突检测 · SID {cf.sid}] {cf.message}
                      </div>
                    ))}
                  </div>
                )}
              </div>
            )}

            <div className="flex items-center justify-between pt-2 border-t border-slate-100 dark:border-slate-800">
              <div className="text-slate-400 text-[11px]">
                {selectedId && selectedId !== '__new__' && (
                  <span>最近更新：{formatTime(rules.find((r) => r.id === selectedId)?.updated_at)}</span>
                )}
              </div>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => runValidation(rawRule, selectedId || undefined, groupId)}
                  className="inline-flex items-center gap-1.5 px-3 py-2 rounded-md border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 font-medium hover:bg-slate-50 dark:hover:bg-slate-800"
                >
                  <ShieldCheck className="w-3.5 h-3.5" />
                  <span>重新校验</span>
                </button>
                <button
                  type="submit"
                  disabled={saving || (validation !== null && !validation.valid)}
                  className="inline-flex items-center gap-1.5 px-4 py-2 rounded-md bg-blue-600 text-white font-medium hover:bg-blue-700 disabled:opacity-50"
                >
                  <Save className="w-3.5 h-3.5" />
                  <span>{saving ? '保存中...' : '保存规则'}</span>
                </button>
              </div>
            </div>
          </div>
        </form>
      </div>
    </div>
  );
}
