import React, { useState } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { UserPlus } from 'lucide-react';
import { authApi } from '../api/auth';
import { monitoringApi } from '../api/monitoring';
import { systemApi } from '../api/system';
import { SecondaryNavigation } from '../components/layout/SecondaryNavigation';
import { ColumnDef, SecurityTable } from '../components/siem/SecurityTable';
import { SiemPanel } from '../components/siem/SiemPanel';
import { useAuth } from '../hooks/useAuth';
import type { Role } from '../types/siem';
import { formatTimestamp } from '../utils/formatters';

export function SettingsPage() {
  const qc = useQueryClient();
  const { user, status: authStatus } = useAuth();
  const isAdmin = Boolean(user?.role === 'Administrator');
  const canOperate = Boolean(user ? user.role === 'Administrator' || user.role === 'Security Analyst' : !authStatus?.users_initialized);

  const [tab, setTab] = useState<'general' | 'llm' | 'monitoring' | 'users' | 'audit' | 'health'>('general');
  const [newUsername, setNewUsername] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [newRole, setNewRole] = useState<Role>('Security Analyst');
  const [auditOutcomeFilter, setAuditOutcomeFilter] = useState('');
  const [msg, setMsg] = useState<string | null>(null);

  const llmQ = useQuery({ queryKey: ['settings-llm'], queryFn: monitoringApi.llmStatus });
  const monQ = useQuery({ queryKey: ['settings-mon'], queryFn: monitoringApi.status });
  const healthQ = useQuery({ queryKey: ['settings-system-health'], queryFn: systemApi.health, enabled: tab === 'health' });
  const readinessQ = useQuery({ queryKey: ['settings-system-ready'], queryFn: systemApi.readiness, enabled: tab === 'health' });
  const perfQ = useQuery({ queryKey: ['settings-system-perf'], queryFn: systemApi.performance, enabled: tab === 'health' });
  const dbQ = useQuery({ queryKey: ['settings-system-db'], queryFn: systemApi.databaseStatus, enabled: tab === 'health' });
  const jobsQ = useQuery({ queryKey: ['settings-jobs'], queryFn: () => systemApi.listJobs(30), enabled: tab === 'health', refetchInterval: tab === 'health' ? 5000 : false });
  const sourcesQ = useQuery({ queryKey: ['settings-sources'], queryFn: monitoringApi.sources });
  const logsQ = useQuery({ queryKey: ['settings-agent-logs'], queryFn: () => monitoringApi.agentLogs(60) });
  const secAuditQ = useQuery({
    queryKey: ['settings-sec-audit', auditOutcomeFilter],
    queryFn: () => systemApi.securityAudit({ limit: 40, outcome: auditOutcomeFilter || undefined }),
    enabled: tab === 'audit' && isAdmin,
  });
  const usersQ = useQuery({
    queryKey: ['settings-users'],
    queryFn: authApi.listUsers,
    enabled: isAdmin,
  });

  const handleCancelJob = async (jobId: string) => {
    setMsg(null);
    try {
      await systemApi.cancelJob(jobId);
      setMsg(`Cancelled background job ${jobId}.`);
      qc.invalidateQueries({ queryKey: ['settings-jobs'] });
    } catch (err: any) {
      setMsg(err.message || 'Unable to cancel job.');
    }
  };

  const handleCreateUser = async (e: React.FormEvent) => {
    e.preventDefault();
    setMsg(null);
    try {
      await authApi.createUser(newUsername.trim(), newPassword, newRole);
      setMsg(`Created user '${newUsername.trim()}' (${newRole}).`);
      setNewUsername('');
      setNewPassword('');
      qc.invalidateQueries({ queryKey: ['settings-users'] });
    } catch (err: any) {
      setMsg(err.message || 'Unable to create user.');
    }
  };

  const logCols: ColumnDef<any>[] = [
    { key: 'ts', header: 'Time', render: (r) => <span className="tabular-nums text-[12px] text-[#858994]">{formatTimestamp(r.ts || r.timestamp)}</span> },
    { key: 'agent', header: 'Agent', render: (r) => <span className="font-medium text-[#F4F4F5]">{r.agent || r.component || '—'}</span> },
    { key: 'tool', header: 'Tool / Action', render: (r) => <span className="font-mono text-[12px] text-[#BFC2CA]">{r.tool || r.action || r.event || '—'}</span> },
    { key: 'status', header: 'Outcome', render: (r) => <span className="text-[12px] text-[#7BA655]">{r.status || 'logged'}</span> },
  ];

  return (
    <div className="space-y-3">
      <div>
        <h1 className="text-[22px] font-semibold text-[#F4F4F5] m-0">Platform Settings &amp; Administration</h1>
        <p className="text-[12px] text-[#858994] m-0">
          Environment configuration, LLM provider verification status, collector defaults, RBAC user directory, and audit trail
        </p>
      </div>

      {msg && (
        <div className="px-3 py-1.5 bg-[#26364B] border border-[#55779B] text-[12.5px] text-[#F4F4F5]">
          {msg}
        </div>
      )}

      <SecondaryNavigation
        activeKey={tab}
        onSelect={(k) => setTab(k as any)}
        tabs={[
          { key: 'general', label: 'General' },
          { key: 'llm', label: 'LLM Configuration' },
          { key: 'monitoring', label: 'Monitoring' },
          { key: 'users', label: 'User Management' },
          { key: 'audit', label: 'Audit Logs' },
          { key: 'health', label: 'System Health' },
        ]}
      />

      {tab === 'general' && (
        <SiemPanel title="Application Environment & Security Posture" bodyClassName="p-3 space-y-2 text-[13px]">
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
            <div className="p-2.5 bg-[#1B1E26] border border-[#383C45] space-y-1">
              <div className="text-[11px] text-[#858994] uppercase">Current Session</div>
              <div>User: <strong className="text-[#F4F4F5]">{user?.username || 'Unauthenticated / Bootstrap'}</strong></div>
              <div>Role: <strong className="text-[#7BA655]">{user?.role || (authStatus?.users_initialized ? 'Sign in required' : 'Not initialized')}</strong></div>
              <div>RBAC Initialized: <span className="font-mono">{String(Boolean(authStatus?.users_initialized))}</span></div>
            </div>
            <div className="p-2.5 bg-[#1B1E26] border border-[#383C45] space-y-1">
              <div className="text-[11px] text-[#858994] uppercase">Execution &amp; Safety Guardrails</div>
              <div className="text-[#BFC2CA]">Active defensive execution: <strong className="text-[#ED8C32]">Simulated / Approval-Gated</strong></div>
              <div className="text-[#BFC2CA]">Network binding: <span className="font-mono">127.0.0.1</span> (localhost MVP)</div>
              <div className="text-[#858994] text-[12px]">Secrets and API keys are never exposed to the frontend.</div>
            </div>
          </div>
        </SiemPanel>
      )}

      {tab === 'llm' && (
        <SiemPanel title="LLM Provider & Fallback Configuration" subtitle="Read-only environment status (API key value hidden)" bodyClassName="p-3 space-y-2 text-[13px]">
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2.5">
            <div className="p-2.5 bg-[#1B1E26] border border-[#383C45]">
              <div className="text-[11px] text-[#858994]">Provider</div>
              <div className="text-[15px] font-semibold text-[#F4F4F5]">{llmQ.data?.provider || '—'}</div>
            </div>
            <div className="p-2.5 bg-[#1B1E26] border border-[#383C45]">
              <div className="text-[11px] text-[#858994]">Model</div>
              <div className="text-[14px] font-mono text-[#F4F4F5] truncate">{llmQ.data?.model || '—'}</div>
            </div>
            <div className="p-2.5 bg-[#1B1E26] border border-[#383C45]">
              <div className="text-[11px] text-[#858994]">API Key Configured</div>
              <div className="text-[15px] font-semibold" style={{ color: llmQ.data?.api_key_configured ? '#7BA655' : '#D6B34B' }}>
                {llmQ.data?.api_key_configured ? 'Configured (Hidden)' : 'Not Configured'}
              </div>
            </div>
            <div className="p-2.5 bg-[#1B1E26] border border-[#383C45]">
              <div className="text-[11px] text-[#858994]">Mode Status</div>
              <div className="text-[13px] text-[#BFC2CA]">{llmQ.data?.status_note || '—'}</div>
            </div>
          </div>
        </SiemPanel>
      )}

      {tab === 'monitoring' && (
        <SiemPanel title="Collector & Queue Configuration" bodyClassName="p-3 space-y-2 text-[12.5px]">
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
            <div className="p-2.5 bg-[#1B1E26] border border-[#383C45]">
              <div className="text-[11px] text-[#858994] uppercase mb-1">Scheduler State</div>
              <pre className="font-mono text-[#BFC2CA] m-0 overflow-auto">{JSON.stringify(monQ.data?.scheduler || {}, null, 2)}</pre>
            </div>
            <div className="p-2.5 bg-[#1B1E26] border border-[#383C45]">
              <div className="text-[11px] text-[#858994] uppercase mb-1">Authorized Sources</div>
              <pre className="font-mono text-[#BFC2CA] m-0 overflow-auto">{JSON.stringify(sourcesQ.data || {}, null, 2)}</pre>
            </div>
          </div>
        </SiemPanel>
      )}

      {tab === 'users' && (
        <div className="space-y-3">
          {!isAdmin ? (
            <SiemPanel title="User Management" bodyClassName="p-4 text-[13px] text-[#BFC2CA]">
              Administrator role required to view and provision SIEM accounts.
            </SiemPanel>
          ) : (
            <>
              <SiemPanel title="Provision New User" bodyClassName="p-3">
                <form onSubmit={handleCreateUser} className="flex flex-wrap gap-2 items-center">
                  <input
                    required
                    value={newUsername}
                    onChange={(e) => setNewUsername(e.target.value)}
                    placeholder="Username"
                    className="siem-input w-44"
                  />
                  <input
                    required
                    type="password"
                    minLength={8}
                    value={newPassword}
                    onChange={(e) => setNewPassword(e.target.value)}
                    placeholder="Password (min 8 chars)"
                    className="siem-input w-52"
                  />
                  <select value={newRole} onChange={(e) => setNewRole(e.target.value as Role)} className="siem-select">
                    <option value="Security Analyst">Security Analyst</option>
                    <option value="Viewer">Viewer</option>
                    <option value="Administrator">Administrator</option>
                  </select>
                  <button type="submit" className="siem-btn siem-btn-primary">
                    <UserPlus className="w-3.5 h-3.5" /> Create User
                  </button>
                </form>
              </SiemPanel>

              <SiemPanel title="Registered Accounts">
                <SecurityTable
                  columns={[
                    { key: 'u', header: 'Username', render: (r) => <span className="font-medium text-[#F4F4F5]">{r.username}</span> },
                    { key: 'r', header: 'Role', render: (r) => <span className="text-[#7BA655]">{r.role}</span> },
                    { key: 'a', header: 'Active', render: (r) => <span>{r.is_active ? 'Yes' : 'Disabled'}</span> },
                    { key: 'c', header: 'Created', render: (r) => <span className="tabular-nums text-[12px] text-[#858994]">{formatTimestamp(r.created_at)}</span> },
                  ]}
                  rows={usersQ.data?.users || []}
                  rowKey={(r) => r.username}
                />
              </SiemPanel>
            </>
          )}
        </div>
      )}

      {tab === 'audit' && (
        <div className="space-y-3">
          {isAdmin ? (
            <SiemPanel
              title="Security Audit Logs"
              subtitle={`Persistent RBAC, auth, CSRF & model lifecycle audit (${secAuditQ.data?.total ?? 0} total)`}
              headerRight={
                <select
                  aria-label="Audit Outcome Filter"
                  value={auditOutcomeFilter}
                  onChange={(e) => setAuditOutcomeFilter(e.target.value)}
                  className="siem-select text-[12px]"
                >
                  <option value="">All Outcomes</option>
                  <option value="success">Success</option>
                  <option value="denied">Denied</option>
                  <option value="blocked">Blocked</option>
                </select>
              }
            >
              <SecurityTable<any>
                columns={[
                  { key: 'ts', header: 'Time', render: (r) => <span className="tabular-nums text-[12px] text-[#858994]">{formatTimestamp(r.ts)}</span> },
                  { key: 'ev', header: 'Event Type', render: (r) => <span className="font-mono text-[12px] text-[#F4F4F5]">{r.event_type}</span> },
                  { key: 'act', header: 'Actor (Role)', render: (r) => <span className="text-[12px] text-[#BFC2CA]">{r.actor} ({r.role})</span> },
                  { key: 'ep', header: 'Endpoint', render: (r) => <span className="font-mono text-[11.5px] text-[#858994]">{r.method} {r.endpoint}</span> },
                  {
                    key: 'out',
                    header: 'Outcome',
                    render: (r) => (
                      <span
                        className="text-[12px] font-medium"
                        style={{ color: r.outcome === 'success' ? '#7BA655' : r.outcome === 'blocked' ? '#E65A50' : '#D6B34B' }}
                      >
                        {r.outcome} ({r.status_code})
                      </span>
                    ),
                  },
                ]}
                rows={secAuditQ.data?.items || []}
                rowKey={(r, i) => String(r.id || i)}
                emptyMessage={secAuditQ.isLoading ? 'Loading security audit logs...' : 'No security audit records found.'}
              />
            </SiemPanel>
          ) : (
            <SiemPanel title="Security Audit Logs" bodyClassName="p-3 text-[12.5px] text-[#858994]">
              Administrator role required to inspect persistent security audit records.
            </SiemPanel>
          )}

          <SiemPanel title="Agent & Tool Execution Logs" subtitle="Recent backend runtime log records">
            <SecurityTable
              columns={logCols}
              rows={logsQ.data?.logs || logsQ.data?.entries || []}
              rowKey={(r, i) => String(r.id || i)}
              emptyMessage="No execution log entries returned."
            />
          </SiemPanel>
        </div>
      )}

      {tab === 'health' && (() => {
        const h = healthQ.data;
        const subs = h?.subsystems || {};
        const perf = perfQ.data;
        const db = dbQ.data;
        const statusColor = (st?: string) => (st === 'healthy' || st === 'ready' ? '#7BA655' : st === 'degraded' ? '#D6B34B' : '#E65A50');
        const activeJobs = (jobsQ.data?.jobs || []).filter((j: any) => j.status === 'running' || j.status === 'queued').length;

        return (
          <div className="space-y-3">
            {healthQ.isError && (
              <div className="px-3 py-2 bg-[#A32620]/20 border border-[#A32620] text-[12.5px] text-[#F4F4F5]">
                System health endpoint unavailable: {(healthQ.error as Error)?.message || 'Request failed'}
              </div>
            )}

            <div className="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-6 gap-2.5">
              <div className="siem-panel p-2.5">
                <div className="text-[11px] text-[#858994] uppercase">FastAPI Readiness</div>
                <div className="text-[16px] font-semibold mt-0.5" style={{ color: statusColor(readinessQ.data?.status || h?.status) }}>
                  {readinessQ.data ? (readinessQ.data.ready ? 'ready' : 'not_ready') : 'N/A'}
                </div>
                <div className="text-[11px] text-[#858994] tabular-nums">
                  Uptime: {perf?.uptime_seconds !== undefined ? `${perf.uptime_seconds}s` : 'N/A'}
                </div>
              </div>
              <div className="siem-panel p-2.5">
                <div className="text-[11px] text-[#858994] uppercase">SQLite Database</div>
                <div className="text-[16px] font-semibold mt-0.5" style={{ color: statusColor(subs.database?.status) }}>
                  {subs.database?.status || 'unavailable'}
                </div>
                <div className="text-[11px] text-[#858994] tabular-nums">
                  {subs.database?.journal_mode ? `${subs.database.journal_mode.toUpperCase()} • ${subs.database.size_mb} MB` : 'N/A'}
                </div>
              </div>
              <div className="siem-panel p-2.5">
                <div className="text-[11px] text-[#858994] uppercase">ChromaDB Vector Store</div>
                <div className="text-[16px] font-semibold mt-0.5" style={{ color: statusColor(subs.vector_db?.status) }}>
                  {subs.vector_db?.status || 'unavailable'}
                </div>
                <div className="text-[11px] text-[#858994] tabular-nums">
                  {subs.vector_db?.total_documents !== undefined ? `${subs.vector_db.total_documents} docs` : 'N/A'}
                </div>
              </div>
              <div className="siem-panel p-2.5">
                <div className="text-[11px] text-[#858994] uppercase">Active ML Model</div>
                <div className="text-[14px] font-mono text-[#F4F4F5] truncate mt-0.5" title={subs.ml_models?.active_version || 'N/A'}>
                  {subs.ml_models?.active_version || 'N/A'}
                </div>
                <div className="text-[11px]" style={{ color: statusColor(subs.ml_models?.status) }}>
                  {subs.ml_models?.status || 'unavailable'}
                </div>
              </div>
              <div className="siem-panel p-2.5">
                <div className="text-[11px] text-[#858994] uppercase">LLM / Breaker</div>
                <div className="text-[15px] font-semibold mt-0.5" style={{ color: statusColor(subs.llm_provider?.status) }}>
                  {subs.llm_provider?.provider || 'N/A'} ({subs.llm_provider?.circuit_breaker?.state || 'N/A'})
                </div>
                <div className="text-[11px] text-[#858994] truncate">{subs.llm_provider?.model || 'N/A'}</div>
              </div>
              <div className="siem-panel p-2.5">
                <div className="text-[11px] text-[#858994] uppercase">Process / Queue</div>
                <div className="text-[15px] font-semibold text-[#F4F4F5] tabular-nums mt-0.5">
                  {perf?.process?.rss_mb !== undefined ? `${perf.process.rss_mb} MB` : 'N/A'}
                </div>
                <div className="text-[11px] text-[#858994] tabular-nums">
                  CPU: {perf?.process?.cpu_pct ?? 'N/A'}% • Queue: {subs.monitoring_queue?.queue_depth ?? 0} • Jobs: {activeJobs}
                </div>
              </div>
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-2 gap-2.5">
              <SiemPanel title="Runtime Caches & HTTP Performance" bodyClassName="p-3 text-[12.5px] space-y-2">
                <div className="grid grid-cols-2 gap-2">
                  <div className="p-2 bg-[#1B1E26] border border-[#383C45]">
                    <div className="text-[11px] text-[#858994]">RAG Cache Hit Rate</div>
                    <div className="font-mono text-[#F4F4F5] tabular-nums">
                      {perf?.caches?.rag_multi_level_cache?.overall_hit_rate !== undefined
                        ? `${(perf.caches.rag_multi_level_cache.overall_hit_rate * 100).toFixed(1)}% (v${perf.caches.rag_multi_level_cache.kb_version})`
                        : 'N/A'}
                    </div>
                  </div>
                  <div className="p-2 bg-[#1B1E26] border border-[#383C45]">
                    <div className="text-[11px] text-[#858994]">LLM Execution Cache</div>
                    <div className="font-mono text-[#F4F4F5] tabular-nums">
                      {perf?.caches?.llm_execution_cache
                        ? `${perf.caches.llm_execution_cache.entries} entries • ${perf.caches.llm_execution_cache.hits} hits`
                        : 'N/A'}
                    </div>
                  </div>
                  <div className="p-2 bg-[#1B1E26] border border-[#383C45]">
                    <div className="text-[11px] text-[#858994]">HTTP Latency (P50 / P95)</div>
                    <div className="font-mono text-[#F4F4F5] tabular-nums">
                      {perf?.http ? `${perf.http.p50_ms} ms / ${perf.http.p95_ms} ms` : 'N/A'}
                    </div>
                  </div>
                  <div className="p-2 bg-[#1B1E26] border border-[#383C45]">
                    <div className="text-[11px] text-[#858994]">Disk Space Free</div>
                    <div className="font-mono text-[#F4F4F5] tabular-nums">
                      {subs.disk_space?.free_gb !== undefined ? `${subs.disk_space.free_gb} GB (${subs.disk_space.used_percent}% used)` : 'N/A'}
                    </div>
                  </div>
                </div>
              </SiemPanel>

              <SiemPanel title="Database Diagnostics" subtitle="SQLite WAL, migrations & index telemetry" bodyClassName="p-3 text-[12px] space-y-1.5">
                {db ? (
                  <div className="grid grid-cols-2 sm:grid-cols-4 gap-2">
                    <div className="p-2 bg-[#1B1E26] border border-[#383C45]">
                      <div className="text-[11px] text-[#858994]">Journal Mode</div>
                      <div className="font-mono text-[#7BA655] uppercase">{db.pragmas?.journal_mode || 'N/A'}</div>
                    </div>
                    <div className="p-2 bg-[#1B1E26] border border-[#383C45]">
                      <div className="text-[11px] text-[#858994]">Tables / Indexes</div>
                      <div className="font-mono text-[#F4F4F5] tabular-nums">{db.table_count ?? 'N/A'} / {db.index_count ?? 'N/A'}</div>
                    </div>
                    <div className="p-2 bg-[#1B1E26] border border-[#383C45]">
                      <div className="text-[11px] text-[#858994]">Quick Check</div>
                      <div className="font-mono text-[#7BA655]">{db.quick_check || 'N/A'}</div>
                    </div>
                    <div className="p-2 bg-[#1B1E26] border border-[#383C45]">
                      <div className="text-[11px] text-[#858994]">Migrations</div>
                      <div className="font-mono text-[#F4F4F5] tabular-nums">{(db.migrations || []).length} applied</div>
                    </div>
                  </div>
                ) : (
                  <div className="text-[#858994]">Database diagnostics unavailable.</div>
                )}
              </SiemPanel>
            </div>

            <SiemPanel title="Background Jobs" subtitle="Persistent durable job queue & cooperative cancellation">
              <SecurityTable<any>
                columns={[
                  { key: 'id', header: 'Job ID', render: (r) => <span className="font-mono text-[12px] text-[#F4F4F5]">{r.job_id}</span> },
                  { key: 'type', header: 'Type', render: (r) => <span className="text-[#BFC2CA]">{r.job_type}</span> },
                  {
                    key: 'st',
                    header: 'Status',
                    render: (r) => (
                      <span className="font-medium" style={{ color: r.status === 'completed' ? '#7BA655' : r.status === 'running' || r.status === 'queued' ? '#ED8C32' : '#E65A50' }}>
                        {r.status}
                      </span>
                    ),
                  },
                  { key: 'pct', header: 'Progress', render: (r) => <span className="tabular-nums">{r.progress_percent ?? 0}%</span> },
                  { key: 'upd', header: 'Updated', render: (r) => <span className="tabular-nums text-[12px] text-[#858994]">{formatTimestamp(r.updated_at)}</span> },
                  {
                    key: 'act',
                    header: 'Action',
                    render: (r) =>
                      canOperate && (r.status === 'running' || r.status === 'queued') ? (
                        <button type="button" onClick={() => handleCancelJob(r.job_id)} className="siem-btn text-[11.5px]">
                          Cancel
                        </button>
                      ) : (
                        <span className="text-[11.5px] text-[#858994]">{r.error || '—'}</span>
                      ),
                  },
                ]}
                rows={jobsQ.data?.jobs || []}
                rowKey={(r) => r.job_id}
                emptyMessage="No background jobs recorded."
              />
            </SiemPanel>
          </div>
        );
      })()}
    </div>
  );
}
