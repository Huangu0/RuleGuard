import { useEffect, useState } from 'react';
import { CheckCircle2, Layers, Search, Shield, XCircle } from 'lucide-react';
import type { AuditLog, EngineCapability } from '../types/ruleguard';
import { api, formatTime } from '../lib/api';

export function AuditLogsView() {
  const [logs, setLogs] = useState<AuditLog[]>([]);
  const [targetType, setTargetType] = useState<string>('all');
  const [status, setStatus] = useState<string>('all');
  const [query, setQuery] = useState<string>('');
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    setLoading(true);
    api
      .getAuditLogs({ target_type: targetType, status, q: query })
      .then(setLogs)
      .finally(() => setLoading(false));
  }, [targetType, status, query]);

  return (
    <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-hidden">
      <div className="p-4 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-center gap-3">
        <div className="relative flex-1 min-w-[220px]">
          <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="检索审计摘要、目标对象或动作标识..."
            className="w-full pl-9 pr-3 py-1.5 text-xs bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-md text-slate-900 dark:text-slate-100"
          />
        </div>
        <select
          value={targetType}
          onChange={(e) => setTargetType(e.target.value)}
          className="text-xs bg-white dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-md px-3 py-1.5 text-slate-700 dark:text-slate-200"
        >
          <option value="all">全部对象类型</option>
          <option value="release">发布与回滚</option>
          <option value="source">开源规则源</option>
          <option value="override">规则屏蔽/修改</option>
          <option value="custom_rule">自定义规则</option>
          <option value="group">节点分组</option>
          <option value="node">探针节点</option>
        </select>
        <select
          value={status}
          onChange={(e) => setStatus(e.target.value)}
          className="text-xs bg-white dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-md px-3 py-1.5 text-slate-700 dark:text-slate-200"
        >
          <option value="all">全部执行结果</option>
          <option value="success">成功</option>
          <option value="failed">失败 / 阻断</option>
        </select>
      </div>

      <div className="overflow-x-auto">
        <table className="w-full text-left border-collapse text-xs">
          <thead>
            <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400 font-medium">
              <th className="py-2.5 px-4">时间</th>
              <th className="py-2.5 px-3">操作人</th>
              <th className="py-2.5 px-3">动作标识</th>
              <th className="py-2.5 px-3">目标对象</th>
              <th className="py-2.5 px-3">审计摘要</th>
              <th className="py-2.5 px-4 text-right">结果</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
            {loading ? (
              <tr>
                <td colSpan={6} className="py-10 text-center text-slate-400">
                  正在加载审计日志...
                </td>
              </tr>
            ) : logs.length === 0 ? (
              <tr>
                <td colSpan={6} className="py-10 text-center text-slate-400">
                  暂无匹配的审计日志记录
                </td>
              </tr>
            ) : (
              logs.map((log) => (
                <tr key={log.id} className="hover:bg-slate-50/70 dark:hover:bg-slate-800/40">
                  <td className="py-2.5 px-4 font-mono text-slate-500 whitespace-nowrap tabular-nums">
                    {formatTime(log.created_at)}
                  </td>
                  <td className="py-2.5 px-3 font-mono text-slate-700 dark:text-slate-300 whitespace-nowrap">
                    {log.actor}
                  </td>
                  <td className="py-2.5 px-3 font-mono text-slate-700 dark:text-slate-300 whitespace-nowrap">
                    {log.action}
                  </td>
                  <td className="py-2.5 px-3 text-slate-800 dark:text-slate-200 whitespace-nowrap">
                    {log.target_name}
                  </td>
                  <td className="py-2.5 px-3 text-slate-600 dark:text-slate-400 max-w-xl">{log.summary}</td>
                  <td className="py-2.5 px-4 text-right whitespace-nowrap">
                    {log.status === 'success' ? (
                      <span className="inline-flex items-center gap-1 text-emerald-700 dark:text-emerald-400">
                        <CheckCircle2 className="w-3.5 h-3.5" />
                        <span>成功</span>
                      </span>
                    ) : (
                      <span className="inline-flex items-center gap-1 text-red-600 dark:text-red-400 font-medium">
                        <XCircle className="w-3.5 h-3.5" />
                        <span>失败/阻断</span>
                      </span>
                    )}
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}

export function EnginesView({ engines }: { engines: EngineCapability[] }) {
  return (
    <div className="space-y-6">
      <section className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-6 space-y-3">
        <div className="flex items-center gap-2 text-sm font-semibold text-slate-900 dark:text-slate-100">
          <Layers className="w-4 h-4 text-blue-600 dark:text-blue-400" />
          <span>多安全引擎统一抽象架构（一期 Suricata · 二期 WAF 预留）</span>
        </div>
        <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed max-w-4xl">
          RuleGuard 在底层数据模型与发布引擎中已将“通用策略管控底座”与“具体安全引擎”彻底解耦。所有核心表（规则源、覆写策略、自定义规则、节点组、探针节点、版本快照、审计日志）均自带{' '}
          <code className="font-mono text-slate-800 dark:text-slate-200">engine_type</code> 隔离维度。二期接入 WAF 规则管理时，只需新增实现{' '}
          <code className="font-mono text-slate-800 dark:text-slate-200">EngineAdapter</code> 接口的语法校验、打包编译与重载驱动，即可零改动复用全部节点分组、灰度发布状态机、一键回滚与审计日志能力。
        </p>

        <pre className="p-4 rounded-md bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 text-xs font-mono text-slate-700 dark:text-slate-300 overflow-x-auto leading-relaxed">
{`┌─────────────────────────────────────────────────────────────────────────────┐
│ 引擎无关通用管控核心 (Shared Core)                                            │
│ · RuleSource 规则源同步   · RuleOverride 误报屏蔽/修改   · NodeGroup 环境分组   │
│ · Canary 灰度发布状态机   · Snapshot 不可变快照回滚      · AuditLog 全量审计    │
└───────────────────────────────────┬─────────────────────────────────────────┘
                                    │ EngineAdapter 统一契约
          ┌─────────────────────────┴──────────────────────────┐
          ▼                                                    ▼
┌──────────────────────────────┐             ┌─────────────────────────────────┐
│ [一期已启用] Suricata 7.x     │             │ [二期预留] WAF 引擎适配器家族     │
│ · suricata-update 配置编译    │             │ · ModSecurity / OWASP CRS       │
│ · Suricata AST + -T 沙箱校验  │             │ · Coraza WAF (Seclang / Envoy)  │
│ · suricatasc 非阻塞热加载     │             │ · OpenResty / Lua WAF           │
└──────────────────────────────┘             └─────────────────────────────────┘`}
        </pre>
      </section>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        {engines.map((eng) => (
          <div
            key={eng.engine_type}
            className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 flex flex-col justify-between space-y-4"
          >
            <div className="space-y-2">
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <Shield
                    className={`w-4 h-4 ${
                      eng.status === 'active' ? 'text-blue-600 dark:text-blue-400' : 'text-slate-400'
                    }`}
                  />
                  <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">{eng.display_name}</h3>
                </div>
                <span
                  className={`text-xs font-medium ${
                    eng.status === 'active'
                      ? 'text-emerald-600 dark:text-emerald-400'
                      : 'text-slate-500 dark:text-slate-400'
                  }`}
                >
                  {eng.phase}
                </span>
              </div>
              <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed">{eng.description}</p>

              <div className="pt-2 space-y-1 text-[11px] font-mono text-slate-500 dark:text-slate-400">
                <div>编译驱动：{eng.compiler_driver}</div>
                <div>热载协议：{eng.reload_protocol}</div>
                <div>规则语法：{eng.rule_syntax}</div>
              </div>
            </div>

            <div className="pt-3 border-t border-slate-100 dark:border-slate-800 space-y-1.5">
              {eng.capabilities.map((cap, idx) => (
                <div key={idx} className="text-xs text-slate-700 dark:text-slate-300 flex items-start gap-2">
                  <span className="text-slate-400 font-mono">·</span>
                  <span>{cap}</span>
                </div>
              ))}
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}
