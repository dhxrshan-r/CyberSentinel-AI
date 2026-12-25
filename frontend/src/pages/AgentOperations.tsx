import React, { Suspense, lazy, useEffect, useState } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { Play, Square } from 'lucide-react';
import { useSearchParams } from 'react-router-dom';
import { agentsApi } from '../api/agents';
import { SecondaryNavigation } from '../components/layout/SecondaryNavigation';
import { ColumnDef, SecurityTable } from '../components/siem/SecurityTable';
import { SiemPanel } from '../components/siem/SiemPanel';
import { useAuth } from '../hooks/useAuth';
import type { InvestigationSummary } from '../types/siem';
import { formatTimestamp } from '../utils/formatters';

const AgentWorkflowGraph = lazy(() =>
  import('../components/workflow/AgentWorkflowGraph').then((m) => ({ default: m.AgentWorkflowGraph })),
);

export function AgentOperationsPage() {
  const [searchParams] = useSearchParams();
  const qc = useQueryClient();
  const { user, status: authStatus } = useAuth();
  const canLaunch = Boolean(user ? user.role === 'Administrator' || user.role === 'Security Analyst' : !authStatus?.users_initialized);

  const paramInv = searchParams.get('investigationId') || '';
  const [tab, setTab] = useState<'overview' | 'active' | 'workflow' | 'tools' | 'history'>(paramInv ? 'workflow' : 'overview');
  const [selectedInvId, setSelectedInvId] = useState(paramInv);
  const [objective, setObjective] = useState('Investigate repeated SSH failed logins and brute-force activity');
  const [logLines, setLogLines] = useState('Failed password for invalid user admin from 185.220.101.4 port 51234 ssh2');
  const [assetTier, setAssetTier] = useState('high');
  const [enableInterrupt, setEnableInterrupt] = useState(true);
  const [msg, setMsg] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);

  const statusQ = useQuery({ queryKey: ['agents-status'], queryFn: agentsApi.status, refetchInterval: 10000 });
  const toolsQ = useQuery({ queryKey: ['tools-registry'], queryFn: agentsApi.toolsRegistry });
  const invsQ = useQuery({ queryKey: ['investigations-list'], queryFn: () => agentsApi.listInvestigations(50), refetchInterval: 6000 });

  useEffect(() => {
    if (!selectedInvId && invsQ.data?.investigations?.length) {
      setSelectedInvId(invsQ.data.investigations[0].investigation_id);
    }
  }, [selectedInvId, invsQ.data]);

  const invDetailQ = useQuery({
    queryKey: ['inv-detail', selectedInvId],
    queryFn: () => agentsApi.getInvestigation(selectedInvId),
    enabled: Boolean(selectedInvId),
    refetchInterval: 4000,
  });

  const invPlanQ = useQuery({
    queryKey: ['inv-plan', selectedInvId],
    queryFn: () => agentsApi.getPlan(selectedInvId),
    enabled: Boolean(selectedInvId),
  });

  const invTraceQ = useQuery({
    queryKey: ['inv-trace', selectedInvId],
    queryFn: () => agentsApi.getTrace(selectedInvId),
    enabled: Boolean(selectedInvId),
  });

  const handleLaunch = async () => {
    setErr(null);
    setMsg(null);
    try {
      const r = await agentsApi.startInvestigation({
        objective,
        raw_log_lines: logLines.split('\n').map((s) => s.trim()).filter(Boolean),
        events: [
          { ts: '2026-01-01T10:01:00Z', ip: '185.220.101.4', account: 'admin', event: 'login_failed', bytes: 0 },
          { ts: '2026-01-01T10:02:00Z', ip: '185.220.101.4', account: 'admin', event: 'login_failed', bytes: 0 },
          { ts: '2026-01-01T10:03:00Z', ip: '185.220.101.4', account: 'admin', event: 'login_failed', bytes: 0 },
          { ts: '2026-01-01T10:04:00Z', ip: '185.220.101.4', account: 'admin', event: 'login_success', bytes: 0 },
        ],
        asset_importance: assetTier,
        is_demo: true,
        enable_interrupt: enableInterrupt,
      });
      setSelectedInvId(r.investigation_id);
      setTab('workflow');
      setMsg(`Launched investigation ${r.investigation_id} (${r.status})`);
      qc.invalidateQueries({ queryKey: ['investigations-list'] });
    } catch (e: any) {
      setErr(e?.message || 'Failed to launch investigation');
    }
  };

  const handleResume = async (decision: 'Approved' | 'Rejected') => {
    if (!selectedInvId) return;
    setErr(null);
    try {
      const r = await agentsApi.resumeInvestigation(selectedInvId, { decision, comments: `SIEM Agent Ops: ${decision}` });
      setMsg(`Resumed ${selectedInvId}: status=${r.status}, executed=${String(r.executed)}`);
      qc.invalidateQueries({ queryKey: ['inv-detail', selectedInvId] });
      qc.invalidateQueries({ queryKey: ['investigations-list'] });
    } catch (e: any) {
      setErr(e?.message || 'Resume failed');
    }
  };

  const invCols: ColumnDef<InvestigationSummary>[] = [
    { key: 'id', header: 'Investigation ID', render: (r) => <span className="font-mono text-[12px]">{r.investigation_id}</span> },
    { key: 'obj', header: 'Objective', render: (r) => <span className="truncate max-w-[260px] inline-block">{r.objective}</span> },
    { key: 'type', header: 'Dynamic Type', render: (r) => <span>{r.incident_type || '—'}</span> },
    { key: 'st', header: 'Status', render: (r) => <span>{r.status}</span> },
    { key: 'mode', header: 'Execution Mode', render: (r) => <span className="font-mono text-[12px]">{r.execution_mode}</span> },
    { key: 'dur', header: 'Duration', render: (r) => <span className="tabular-nums">{Math.round(r.duration_ms || 0)} ms</span> },
    {
      key: 'act',
      header: 'Actions',
      render: (r) => (
        <div className="flex gap-1">
          <button
            type="button"
            onClick={() => {
              setSelectedInvId(r.investigation_id);
              setTab('workflow');
            }}
            className="siem-btn siem-btn-secondary py-0.5 px-2 text-[11px]"
          >
            Visualize
          </button>
          {['queued', 'running', 'waiting_for_approval'].includes(r.status) && canLaunch && (
            <button
              type="button"
              onClick={async () => {
                await agentsApi.cancelInvestigation(r.investigation_id);
                qc.invalidateQueries({ queryKey: ['investigations-list'] });
              }}
              className="siem-btn siem-btn-danger py-0.5 px-2 text-[11px]"
            >
              <Square className="w-3 h-3" /> Cancel
            </button>
          )}
        </div>
      ),
    },
  ];

  const llm = statusQ.data?.llm || {};
  const det = invDetailQ.data;
  const plan = invPlanQ.data;
  const tr = invTraceQ.data;

  return (
    <div className="space-y-[10px]">
      <div className="siem-panel">
        <div className="siem-panel-header">
          <div>
            <h1 className="text-[18px] font-semibold text-[#F4F4F5] m-0">Agent Operations Centre</h1>
            <span className="text-[12px] text-[#858994]">
              LangGraph Supervisor | Provider: {llm.provider || '—'} ({llm.model || '—'}) | Active Mode: {statusQ.data?.execution_mode || 'deterministic_fallback'}
            </span>
          </div>
          <span className="text-[12px] px-2 py-0.5 bg-[#171A21] border border-[#383C45] tabular-nums">
            Registered Tools: {toolsQ.data?.tool_count ?? 15} | Pending Approvals: {statusQ.data?.pending_approvals_count ?? 0}
          </span>
        </div>

        <SecondaryNavigation
          tabs={[
            { key: 'overview', label: 'Agent Overview' },
            { key: 'active', label: 'Active Investigations', badge: invsQ.data?.investigations?.length ?? 0 },
            { key: 'workflow', label: 'Workflow Visualization' },
            { key: 'tools', label: 'Tool Registry', badge: toolsQ.data?.tool_count ?? 15 },
            { key: 'history', label: 'Execution History' },
          ]}
          activeKey={tab}
          onSelect={(k) => setTab(k as any)}
        />

        {(msg || err) && (
          <div className="px-3 py-2 border-b border-[#383C45] text-[12.5px]">
            {msg && <div className="text-[#7BA655]">{msg}</div>}
            {err && <div className="text-[#E65A50]">{err}</div>}
          </div>
        )}

        <div className="p-3 space-y-3">
          {tab === 'overview' && (
            <>
              <SiemPanel title="Launch New Multi-Agent Investigation (DEMO)">
                <div className="p-3 space-y-2">
                  <div className="flex flex-wrap gap-2 items-center">
                    <input type="text" value={objective} onChange={(e) => setObjective(e.target.value)} className="siem-input flex-1 min-w-[260px]" />
                    <select value={assetTier} onChange={(e) => setAssetTier(e.target.value)} className="siem-select">
                      <option value="low">Asset: Low</option>
                      <option value="standard">Asset: Standard</option>
                      <option value="high">Asset: High</option>
                      <option value="critical">Asset: Critical</option>
                    </select>
                    <label className="flex items-center gap-1.5 text-[12px] text-[#BFC2CA]">
                      <input type="checkbox" checked={enableInterrupt} onChange={(e) => setEnableInterrupt(e.target.checked)} /> Pause on Approval
                    </label>
                    <button type="button" disabled={!canLaunch} onClick={handleLaunch} className="siem-btn">
                      <Play className="w-3.5 h-3.5" /> Start Investigation
                    </button>
                  </div>
                  <textarea rows={2} value={logLines} onChange={(e) => setLogLines(e.target.value)} className="siem-textarea w-full font-mono text-[12px]" />
                </div>
              </SiemPanel>

              <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-[10px]">
                {(statusQ.data?.agents || []).map((ag: any) => (
                  <SiemPanel key={ag.name} title={ag.name} headerRight={<span className="text-[11px] text-[#7BA655] uppercase">{ag.status}</span>}>
                    <div className="p-2.5 space-y-1.5 text-[12px]">
                      <div className="text-[#BFC2CA]">{ag.role}</div>
                      <div className="text-[11px] text-[#858994]">
                        Sources: <span className="text-[#F4F4F5]">{(ag.sources || []).join(', ')}</span>
                      </div>
                    </div>
                  </SiemPanel>
                ))}
              </div>
            </>
          )}

          {tab === 'active' && (
            <SiemPanel title="Investigations Queue &amp; State">
              <SecurityTable columns={invCols} rows={invsQ.data?.investigations || []} rowKey={(r) => r.investigation_id} />
            </SiemPanel>
          )}

          {tab === 'workflow' && (
            <SiemPanel
              title={`Dynamic Workflow Visualization ${selectedInvId ? `— ${selectedInvId}` : ''}`}
              headerRight={
                <div className="flex items-center gap-2">
                  <select value={selectedInvId} onChange={(e) => setSelectedInvId(e.target.value)} className="siem-select py-0.5 text-[12px]">
                    {(invsQ.data?.investigations || []).map((iv) => (
                      <option key={iv.investigation_id} value={iv.investigation_id}>
                        {iv.investigation_id} ({iv.status})
                      </option>
                    ))}
                  </select>
                  {det?.status === 'waiting_for_approval' && canLaunch && (
                    <>
                      <button type="button" onClick={() => handleResume('Approved')} className="siem-btn siem-btn-success py-0.5 px-2 text-[12px]">Approve &amp; Resume</button>
                      <button type="button" onClick={() => handleResume('Rejected')} className="siem-btn siem-btn-danger py-0.5 px-2 text-[12px]">Reject</button>
                    </>
                  )}
                </div>
              }
            >
              <div className="p-3 space-y-3">
                {det ? (
                  <>
                    <div className="grid grid-cols-2 md:grid-cols-4 gap-2 bg-[#1B1E26] border border-[#383C45] p-2.5 text-[12px]">
                      <div><span className="text-[#858994] block text-[11px]">Incident Type</span><strong>{det.incident_type}</strong></div>
                      <div><span className="text-[#858994] block text-[11px]">Status</span><strong>{det.status}</strong></div>
                      <div><span className="text-[#858994] block text-[11px]">Execution Mode</span><strong className="font-mono">{det.execution_mode}</strong></div>
                      <div><span className="text-[#858994] block text-[11px]">Plan Revisions</span><strong className="tabular-nums">{plan?.plan_revisions ?? 0}</strong></div>
                    </div>
                    <Suspense fallback={<div className="p-4 text-[12px] text-[#858994]">Loading workflow graph...</div>}>
                      <AgentWorkflowGraph
                        investigationPlan={plan?.investigation_plan || []}
                        executionPath={plan?.execution_path || []}
                        status={det.status}
                        agentTraces={tr?.agent_execution_trace || []}
                        routingReason={plan?.routing_reason}
                      />
                    </Suspense>
                  </>
                ) : (
                  <div className="p-6 text-center text-[#858994] text-[12.5px]">Launch or select an investigation to visualize dynamic routing.</div>
                )}
              </div>
            </SiemPanel>
          )}

          {tab === 'tools' && (
            <SiemPanel title="Authorized Defensive Tool Registry">
              <SecurityTable
                columns={[
                  { key: 'name', header: 'Tool Name', render: (r) => <span className="font-mono text-[#F4F4F5]">{r.name}</span> },
                  { key: 'desc', header: 'Description', render: (r) => <span className="text-[#BFC2CA]">{r.description}</span> },
                  { key: 'perms', header: 'Permissions', render: (r) => <span className="font-mono text-[11.5px]">{(r.required_permissions || []).join(', ')}</span> },
                  { key: 'to', header: 'Timeout / Retries', render: (r) => <span className="tabular-nums text-[12px]">{r.timeout_seconds}s / {r.max_retries}</span> },
                ]}
                rows={toolsQ.data?.tools || []}
                rowKey={(r) => r.name}
              />
            </SiemPanel>
          )}

          {tab === 'history' && (() => {
            const perfRows: any[] = statusQ.data?.recent_performance || [];
            const breaker = statusQ.data?.provider_circuit_breaker;
            const cache = statusQ.data?.llm_cache;
            const totalCalls = perfRows.reduce((s, r) => s + Number(r.llm_call_count || 0), 0);
            const totalFallbacks = perfRows.reduce((s, r) => s + Number(r.fallback_count || 0), 0);
            const totalRetries = perfRows.reduce((s, r) => s + Number(r.retry_count || 0), 0);
            const cacheHits = Number(cache?.hits ?? 0);
            const cacheMisses = Number(cache?.misses ?? 0);
            const hitRate = cacheHits + cacheMisses > 0 ? `${((cacheHits / (cacheHits + cacheMisses)) * 100).toFixed(1)}%` : 'N/A';

            return (
              <div className="space-y-3">
                <div className="grid grid-cols-2 sm:grid-cols-5 gap-2.5">
                  <div className="siem-panel p-2.5">
                    <div className="text-[11px] text-[#858994] uppercase">Default Execution Mode</div>
                    <div className="text-[14px] font-mono text-[#F4F4F5] mt-0.5">{statusQ.data?.execution_mode || 'N/A'}</div>
                  </div>
                  <div className="siem-panel p-2.5">
                    <div className="text-[11px] text-[#858994] uppercase">Circuit Breaker</div>
                    <div className="text-[14px] font-semibold mt-0.5" style={{ color: breaker?.state === 'CLOSED' ? '#7BA655' : '#ED8C32' }}>
                      {breaker?.state || 'N/A'} ({breaker?.consecutive_failures ?? 0} fails)
                    </div>
                  </div>
                  <div className="siem-panel p-2.5">
                    <div className="text-[11px] text-[#858994] uppercase">LLM Cache Hit Rate</div>
                    <div className="text-[14px] font-semibold text-[#F4F4F5] tabular-nums mt-0.5">
                      {hitRate} ({cache?.entries ?? 0} cached)
                    </div>
                  </div>
                  <div className="siem-panel p-2.5">
                    <div className="text-[11px] text-[#858994] uppercase">LLM Calls / Retries</div>
                    <div className="text-[14px] font-semibold text-[#F4F4F5] tabular-nums mt-0.5">
                      {totalCalls} calls / {totalRetries} retries
                    </div>
                  </div>
                  <div className="siem-panel p-2.5">
                    <div className="text-[11px] text-[#858994] uppercase">Provider Fallbacks</div>
                    <div className="text-[14px] font-semibold text-[#ED8C32] tabular-nums mt-0.5">{totalFallbacks}</div>
                  </div>
                </div>

                {perfRows.length > 0 && (
                  <SiemPanel title="Investigation Latency & LLM Execution Telemetry" subtitle="Distinguishes llm_agentic, hybrid_execution, and deterministic_fallback">
                    <SecurityTable<any>
                      columns={[
                        { key: 'id', header: 'Investigation', render: (r) => <span className="font-mono text-[12px]">{r.investigation_id}</span> },
                        { key: 'mode', header: 'Execution Mode', render: (r) => <span className="font-mono text-[12px] text-[#7BA655]">{r.execution_mode}</span> },
                        { key: 'dur', header: 'Total (ms)', render: (r) => <span className="tabular-nums">{r.total_duration_ms ?? 'N/A'}</span> },
                        { key: 'llm_lat', header: 'LLM (ms)', render: (r) => <span className="tabular-nums">{r.execution_mode === 'deterministic_fallback' ? 'N/A (fallback)' : (r.llm_latency_ms ?? 'N/A')}</span> },
                        { key: 'calls', header: 'LLM Calls / Hits', render: (r) => <span className="tabular-nums">{r.llm_call_count ?? 0} / {r.llm_cache_hits ?? 0}</span> },
                        { key: 'fb', header: 'Fallbacks / Retries', render: (r) => <span className="tabular-nums">{r.fallback_count ?? 0} / {r.retry_count ?? 0}</span> },
                      ]}
                      rows={perfRows}
                      rowKey={(r, i) => `${r.investigation_id}_perf_${i}`}
                    />
                  </SiemPanel>
                )}

                <SiemPanel title="Recent Agent &amp; Investigation Execution Trace">
                  <SecurityTable<any>
                    columns={[
                      { key: 'ts', header: 'Timestamp', render: (r) => <span className="tabular-nums text-[12px]">{formatTimestamp(r.timestamp)}</span> },
                      { key: 'id', header: 'Investigation', render: (r) => <span className="font-mono text-[12px]">{r.investigation_id}</span> },
                      { key: 'kind', header: 'Kind', render: (r) => <span>{r.incident_kind || r.incident_type}</span> },
                      { key: 'sev', header: 'Severity', render: (r) => <span>{r.severity} ({r.score ?? 0})</span> },
                      { key: 'mode', header: 'Mode', render: (r) => <span className="font-mono text-[12px]">{r.execution_mode}</span> },
                      { key: 'path', header: 'Path', render: (r) => <span className="font-mono text-[11px]">{(r.execution_path || []).join(' -> ')}</span> },
                    ]}
                    rows={statusQ.data?.recent_executions || []}
                    rowKey={(r, i) => `${r.investigation_id}_${i}`}
                  />
                </SiemPanel>
              </div>
            );
          })()}
        </div>
      </div>
    </div>
  );
}
