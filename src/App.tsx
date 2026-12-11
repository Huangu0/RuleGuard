import { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  BookOpen,
  Code2,
  FileClock,
  Menu,
  Moon,
  Plus,
  Rocket,
  Server,
  Shield,
  Sun,
  X,
} from 'lucide-react';
import type {
  AuditLog,
  NodeGroup,
  OverviewStats,
  ReleaseRecord,
  RuleSource,
  SensorNode,
} from './types/ruleguard';
import { api } from './lib/api';
import { OverviewView } from './components/OverviewView';
import { RulesAndSourcesView } from './components/RulesAndSourcesView';
import { CustomRulesView } from './components/CustomRulesView';
import { GroupsAndNodesView } from './components/GroupsAndNodesView';
import { ReleasesView } from './components/ReleasesView';
import { AuditLogsView } from './components/AuditAndEnginesView';

type NavKey = 'overview' | 'rules' | 'custom' | 'groups' | 'releases' | 'audit';

const NAV_ITEMS: Array<{ key: NavKey; label: string; icon: typeof Activity }> = [
  { key: 'overview', label: '态势总览', icon: Activity },
  { key: 'rules', label: '开源源与规则库', icon: BookOpen },
  { key: 'custom', label: '自定义规则', icon: Code2 },
  { key: 'groups', label: '节点与分组', icon: Server },
  { key: 'releases', label: '灰度发布与回滚', icon: Rocket },
  { key: 'audit', label: '审计日志', icon: FileClock },
];

export default function App() {
  const [activeTab, setActiveTab] = useState<NavKey>('overview');
  const [releaseContextGroupId, setReleaseContextGroupId] = useState<string | undefined>(undefined);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  // Light / Dark Mode
  const [darkMode, setDarkMode] = useState<boolean>(() => {
    if (typeof window === 'undefined') return false;
    return localStorage.getItem('ruleguard_theme') === 'dark';
  });

  useEffect(() => {
    const root = document.documentElement;
    if (darkMode) {
      root.classList.add('dark');
      localStorage.setItem('ruleguard_theme', 'dark');
    } else {
      root.classList.remove('dark');
      localStorage.setItem('ruleguard_theme', 'light');
    }
  }, [darkMode]);

  // Shared core state
  const [overview, setOverview] = useState<OverviewStats | null>(null);
  const [groups, setGroups] = useState<NodeGroup[]>([]);
  const [nodes, setNodes] = useState<SensorNode[]>([]);
  const [sources, setSources] = useState<RuleSource[]>([]);
  const [releases, setReleases] = useState<ReleaseRecord[]>([]);
  const [auditLogs, setAuditLogs] = useState<AuditLog[]>([]);
  const [sseConnected, setSseConnected] = useState(false);

  // Toast feedback
  const [toast, setToast] = useState<{ msg: string; type: 'success' | 'error' } | null>(null);

  const showToast = useCallback((msg: string, type: 'success' | 'error' = 'success') => {
    setToast({ msg, type });
    setTimeout(() => {
      setToast((prev) => (prev?.msg === msg ? null : prev));
    }, 3800);
  }, []);

  const refreshCore = useCallback(async () => {
    try {
      const [ov, grps, nds, srcs, rels, logs] = await Promise.all([
        api.getOverview(),
        api.getGroups(),
        api.getNodes(),
        api.getSources(),
        api.getReleases(),
        api.getAuditLogs({}),
      ]);
      setOverview(ov);
      setGroups(grps);
      setNodes(nds);
      setSources(srcs);
      setReleases(rels);
      setAuditLogs(logs);
    } catch {
      // ignore initial transient
    }
  }, []);

  useEffect(() => {
    refreshCore();
  }, [refreshCore]);

  // Real-time SSE live event listener from Control Plane
  useEffect(() => {
    const es = new EventSource('/api/events');
    es.addEventListener('connected', () => setSseConnected(true));
    es.addEventListener('task_stage', () => refreshCore());
    es.addEventListener('release_updated', () => refreshCore());
    es.addEventListener('release_created', () => refreshCore());
    es.addEventListener('source_synced', () => refreshCore());
    es.addEventListener('node_updated', () => refreshCore());
    es.onerror = () => setSseConnected(false);
    return () => es.close();
  }, [refreshCore]);

  const handleNavigate = (tab: string, contextGroupId?: string) => {
    setActiveTab(tab as NavKey);
    if (contextGroupId) setReleaseContextGroupId(contextGroupId);
    setMobileMenuOpen(false);
  };

  const currentNav = NAV_ITEMS.find((i) => i.key === activeTab) || NAV_ITEMS[0];

  return (
    <div className="min-h-screen flex bg-[#F8FAFC] dark:bg-[#0F172A] text-slate-900 dark:text-slate-100">
      {/* Desktop Sidebar (248px fixed) */}
      <aside className="hidden lg:flex w-[248px] shrink-0 flex-col border-r border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900">
        <div className="h-14 px-5 flex items-center gap-2.5 border-b border-slate-200 dark:border-slate-800">
          <Shield className="w-5 h-5 text-blue-600 dark:text-blue-400 shrink-0" />
          <span className="font-display text-base font-bold tracking-tight text-slate-900 dark:text-slate-100 whitespace-nowrap">
            RuleGuard
          </span>
        </div>

        <nav className="flex-1 p-3 space-y-1">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = activeTab === item.key;
            const pendingTotal =
              item.key === 'releases'
                ? groups.reduce((acc, g) => acc + (g.pending_changes > 0 ? 1 : 0), 0)
                : 0;
            return (
              <button
                key={item.key}
                onClick={() => handleNavigate(item.key)}
                className={`w-full flex items-center justify-between px-3 py-2 rounded-md text-xs font-medium transition-colors whitespace-nowrap ${
                  active
                    ? 'bg-blue-50 dark:bg-blue-950/50 text-blue-700 dark:text-blue-300'
                    : 'text-slate-600 dark:text-slate-400 hover:bg-slate-100/80 dark:hover:bg-slate-800/60 hover:text-slate-900 dark:hover:text-slate-100'
                }`}
              >
                <span className="flex items-center gap-2.5">
                  <Icon className="w-4 h-4 shrink-0" />
                  <span>{item.label}</span>
                </span>
                {pendingTotal > 0 && (
                  <span className="font-mono text-[11px] text-amber-600 dark:text-amber-400 tabular-nums">
                    {pendingTotal}待发
                  </span>
                )}
              </button>
            );
          })}
        </nav>

        <div className="p-4 border-t border-slate-200 dark:border-slate-800 text-[11px] text-slate-500 dark:text-slate-400 space-y-1">
          <div className="flex items-center justify-between">
            <span>控制面实时通道</span>
            <span className={sseConnected ? 'text-emerald-600 dark:text-emerald-400 font-medium' : 'text-slate-400'}>
              {sseConnected ? 'SSE 已连接' : '重连中'}
            </span>
          </div>
          <div className="font-mono text-slate-400 dark:text-slate-500">Suricata 7.x · Arkime Fleet</div>
        </div>
      </aside>

      {/* Mobile Drawer Navigation */}
      {mobileMenuOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex bg-slate-950/45">
          <div className="w-64 bg-white dark:bg-slate-900 h-full border-r border-slate-200 dark:border-slate-800 flex flex-col">
            <div className="h-14 px-4 flex items-center justify-between border-b border-slate-200 dark:border-slate-800">
              <div className="flex items-center gap-2">
                <Shield className="w-5 h-5 text-blue-600" />
                <span className="font-display font-bold text-base">RuleGuard</span>
              </div>
              <button onClick={() => setMobileMenuOpen(false)} className="p-1 text-slate-500">
                <X className="w-4 h-4" />
              </button>
            </div>
            <nav className="p-3 space-y-1 flex-1">
              {NAV_ITEMS.map((item) => {
                const Icon = item.icon;
                const active = activeTab === item.key;
                return (
                  <button
                    key={item.key}
                    onClick={() => handleNavigate(item.key)}
                    className={`w-full flex items-center gap-2.5 px-3 py-2.5 rounded-md text-xs font-medium ${
                      active
                        ? 'bg-blue-50 dark:bg-blue-950/50 text-blue-700 dark:text-blue-300'
                        : 'text-slate-600 dark:text-slate-400'
                    }`}
                  >
                    <Icon className="w-4 h-4" />
                    <span>{item.label}</span>
                  </button>
                );
              })}
            </nav>
          </div>
          <div className="flex-1" onClick={() => setMobileMenuOpen(false)} />
        </div>
      )}

      {/* Main Content Area */}
      <div className="flex-1 min-w-0 flex flex-col">
        {/* Top Bar Contract: Breadcrumb Left + 1-2 Primary Actions Right */}
        <header className="h-14 px-5 lg:px-7 border-b border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 flex items-center justify-between gap-4 shrink-0">
          <div className="flex items-center gap-3 min-w-0">
            <button
              onClick={() => setMobileMenuOpen(true)}
              className="lg:hidden p-1.5 rounded-md text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800"
              aria-label="打开导航菜单"
            >
              <Menu className="w-4 h-4" />
            </button>
            <div className="flex items-center gap-2 text-xs text-slate-500 dark:text-slate-400 truncate">
              <span className="hidden sm:inline">Suricata 规则管控</span>
              <span className="hidden sm:inline text-slate-300 dark:text-slate-700">/</span>
              <h1 className="text-sm font-semibold text-slate-900 dark:text-slate-100 truncate">
                {currentNav.label}
              </h1>
            </div>
          </div>

          <div className="flex items-center gap-2.5 shrink-0">
            <button
              onClick={() => setDarkMode((d) => !d)}
              className="p-2 rounded-md border border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors"
              title={darkMode ? '切换浅色模式' : '切换深色模式'}
            >
              {darkMode ? <Sun className="w-4 h-4" /> : <Moon className="w-4 h-4" />}
            </button>
            <button
              onClick={() => handleNavigate('custom')}
              className="hidden sm:inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md border border-slate-200 dark:border-slate-700 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0"
            >
              <Plus className="w-3.5 h-3.5" />
              <span>自定义规则</span>
            </button>
            <button
              onClick={() => handleNavigate('releases')}
              className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-md bg-blue-600 text-white text-xs font-medium hover:bg-blue-700 transition-colors whitespace-nowrap shrink-0"
            >
              <Rocket className="w-3.5 h-3.5" />
              <span>发起发布</span>
            </button>
          </div>
        </header>

        {/* Scrollable Workspace Viewport */}
        <main className="flex-1 p-5 lg:p-7 max-w-[1440px] w-full mx-auto">
          {activeTab === 'overview' && (
            <OverviewView
              stats={overview}
              groups={groups}
              nodes={nodes}
              releases={releases}
              auditLogs={auditLogs}
              onNavigate={handleNavigate}
            />
          )}

          {activeTab === 'rules' && (
            <RulesAndSourcesView
              groups={groups}
              onDataChanged={refreshCore}
              onToast={showToast}
            />
          )}

          {activeTab === 'custom' && (
            <CustomRulesView
              groups={groups}
              onDataChanged={refreshCore}
              onToast={showToast}
            />
          )}

          {activeTab === 'groups' && (
            <GroupsAndNodesView
              groups={groups}
              nodes={nodes}
              sources={sources}
              onDataChanged={refreshCore}
              onToast={showToast}
            />
          )}

          {activeTab === 'releases' && (
            <ReleasesView
              groups={groups}
              nodes={nodes}
              releases={releases}
              initialGroupId={releaseContextGroupId}
              onDataChanged={refreshCore}
              onToast={showToast}
            />
          )}

          {activeTab === 'audit' && <AuditLogsView />}
        </main>
      </div>

      {/* Clean Non-Intrusive Toast Notification */}
      {toast && (
        <div className="fixed bottom-5 right-5 z-50 max-w-md rounded-md border px-4 py-3 text-xs font-medium shadow-md bg-white dark:bg-slate-900 border-slate-200 dark:border-slate-700 flex items-center gap-2.5">
          <span
            className={`w-2 h-2 rounded-full shrink-0 ${
              toast.type === 'error' ? 'bg-red-600' : 'bg-emerald-600'
            }`}
          />
          <span className="text-slate-800 dark:text-slate-100">{toast.msg}</span>
        </div>
      )}
    </div>
  );
}
