import React, { useState } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { Check, Play, XCircle } from 'lucide-react';
import { useNavigate, useSearchParams } from 'react-router-dom';
import { agentsApi } from '../api/agents';
import { incidentsApi } from '../api/incidents';
import { modelsApi } from '../api/models';
import { monitoringApi } from '../api/monitoring';
import { SecondaryNavigation } from '../components/layout/SecondaryNavigation';
import { ColumnDef, SecurityTable } from '../components/siem/SecurityTable';
import { SeverityLabel } from '../components/siem/SeverityLabel';
import { SiemPanel } from '../components/siem/SiemPanel';
import { useAuth } from '../hooks/useAuth';
import type { ApprovalItem } from '../types/siem';
import { formatTimestamp } from '../utils/formatters';

export function ThreatsPage() {
  const [searchParams] = useSearchParams();
  const navigate = useNavigate();
  const qc = useQueryClient();
  const { user, status: authStatus } = useAuth();
  const canAct = Boolean(user ? user.role === 'Administrator' || user.role === 'Security Analyst' : !authStatus?.users_initialized);
  const canApprove = Boolean(user?.role === 'Administrator' || user?.role === 'Security Analyst');

  const initialCat = searchParams.get('category') || '';
  const [tab, setTab] = useState<'detection' | 'incidents' | 'alerts' | 'approvals'>(initialCat ? 'alerts' : 'detection');
  const [flowJson, setFlowJson] = useState(
    JSON.stringify([{ dst_port: 22, protocol: '6', flow_duration: 150000, tot_fwd_pkts: 22, tot_bwd_pkts: 18 }], null, 2),
  );
  const [predRes, setPredRes] = useState<any>(null);
  const [msg, setMsg] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);

  const alertsQ = useQuery({ queryKey: ['threats-alerts'], queryFn: () => incidentsApi.alerts({ limit: 150 }), refetchInterval: 10000 });
  const approvalsQ = useQuery({ queryKey: ['threats-approvals'], queryFn: () => incidentsApi.approvals(), refetchInterval: 10000 });
  const statsQ = useQuery({ queryKey: ['threats-stats'], queryFn: monitoringApi.statistics, refetchInterval: 10000 });
  const genQ = useQuery({ queryKey: ['threats-gen'], queryFn: modelsApi.generalization });

  const handlePredict = async () => {
    setErr(null);
    try {
      const parsed = JSON.parse(flowJson);
      const recs = Array.isArray(parsed) ? parsed : [parsed];
      const out = await modelsApi.predict(recs);
      setPredRes(out);
    } catch (e: any) {
      setErr(e?.message || 'Prediction failed');
    }
  };

  const handleApproval = async (id: string, decision: 'Approved' | 'Rejected' | 'Cancelled') => {
    setErr(null);
    setMsg(null);
    try {
      const r = await incidentsApi.decideApproval(id, { decision, comments: `SIEM Threat Console: ${decision}` });
      setMsg(`Approval ${id} -> ${r.status} (executed=${String(r.executed)}, resumed=${r.resumed_investigation_status || 'n/a'})`);
      qc.invalidateQueries({ queryKey: ['threats-approvals'] });
      qc.invalidateQueries({ queryKey: ['dashboard-summary'] });
    } catch (e: any) {
      setErr(e?.message || 'Approval decision failed (requires Security Analyst or Administrator login)');
    }
  };

  const alertCols: ColumnDef<any>[] = [
    { key: 'ts', header: 'Detected', render: (r) => <span className="tabular-nums text-[12px]">{formatTimestamp(r.detection_timestamp)}</span> },
    { key: 'sev', header: 'Severity', render: (r) => <SeverityLabel severity={r.severity} /> },
    { key: 'src', header: 'Detection Source', render: (r) => <span className="font-medium">{r.detection_source}</span> },
    { key: 'inc', header: 'Incident ID', render: (r) => <span className="font-mono text-[12px]">{r.incident_id}</span> },
    { key: 'ack', header: 'Ack Status', render: (r) => <span>{r.acknowledgement_status}</span> },
    {
      key: 'act',
      header: 'Actions',
      render: (r) =>
        r.acknowledgement_status === 'Unacknowledged' ? (
          <button
            type="button"
            disabled={!canApprove}
            onClick={async () => {
              try {
                await incidentsApi.acknowledgeAlert(r.alert_id, 'Acknowledged in Threats view');
                qc.invalidateQueries({ queryKey: ['threats-alerts'] });
              } catch (e: any) {
                setErr(e?.message || 'Acknowledge failed');
              }
            }}
            className="siem-btn siem-btn-secondary py-0.5 px-2 text-[11.5px]"
          >
            Acknowledge
          </button>
        ) : (
          <span className="text-[11.5px] text-[#858994]">Done</span>
        ),
    },
  ];

  const approvalCols: ColumnDef<ApprovalItem>[] = [
    { key: 'id', header: 'Approval ID', render: (r) => <span className="font-mono text-[12px]">{r.approval_id}</span> },
    { key: 'act', header: 'Requested Defensive Action', render: (r) => <span className="font-medium">{r.requested_action}</span> },
    { key: 'inv', header: 'Investigation', render: (r) => <span className="font-mono text-[12px]">{r.investigation_id}</span> },
    { key: 'st', header: 'Status', render: (r) => <span>{r.status}</span> },
    { key: 'sim', header: 'Execution Mode', render: (r) => <span className="font-mono text-[11.5px] text-[#BFC2CA]">executed={String(r.executed)} (Simulation)</span> },
    {
      key: 'ops',
      header: 'Decision',
      render: (r) =>
        r.status === 'Pending' ? (
          <div className="flex gap-1">
            <button type="button" disabled={!canApprove} onClick={() => handleApproval(r.approval_id, 'Approved')} className="siem-btn siem-btn-success py-0.5 px-2 text-[11.5px]">
              <Check className="w-3 h-3" /> Approve
            </button>
            <button type="button" disabled={!canApprove} onClick={() => handleApproval(r.approval_id, 'Rejected')} className="siem-btn siem-btn-danger py-0.5 px-2 text-[11.5px]">
              <XCircle className="w-3 h-3" /> Reject
            </button>
          </div>
        ) : (
          <span className="text-[11.5px] text-[#858994]">{r.analyst_id || 'System'}</span>
        ),
    },
  ];

  const corrIncidents = statsQ.data?.correlated_incidents || [];
  const filteredAlerts = (alertsQ.data?.alerts || []).filter(
    (a: any) => !initialCat || String(a.detection_source).toLowerCase().includes(initialCat.toLowerCase()),
  );

  return (
    <div className="space-y-[10px]">
      <div className="siem-panel">
        <div className="siem-panel-header">
          <div>
            <h1 className="text-[18px] font-semibold text-[#F4F4F5] m-0">Threats, Correlations &amp; Human Approval Gateway</h1>
            <span className="text-[12px] text-[#858994]">Supervised XGBoost + Benign-Reference OOD Layers + Rule-Based Findings (Simulation-Only Actions)</span>
          </div>
          <button
            type="button"
            disabled={!canAct}
            onClick={async () => {
              const r = await agentsApi.startInvestigation({
                objective: 'Investigate suspicious network & authentication alerts',
                raw_log_lines: ['Failed password for invalid user admin from 203.0.113.25 ssh2'],
                events: [
                  { ts: '2026-01-01T10:01:00Z', ip: '203.0.113.25', account: 'admin', event: 'login_failed', bytes: 0 },
                  { ts: '2026-01-01T10:02:00Z', ip: '203.0.113.25', account: 'admin', event: 'login_failed', bytes: 0 },
                  { ts: '2026-01-01T10:03:00Z', ip: '203.0.113.25', account: 'admin', event: 'login_failed', bytes: 0 },
                  { ts: '2026-01-01T10:04:00Z', ip: '203.0.113.25', account: 'admin', event: 'login_success', bytes: 0 },
                ],
                is_demo: true,
                enable_interrupt: true,
              });
              navigate(`/agents?investigationId=${encodeURIComponent(r.investigation_id)}`);
            }}
            className="siem-btn"
          >
            <Play className="w-3.5 h-3.5" /> Launch Demo Investigation
          </button>
        </div>

        <SecondaryNavigation
          tabs={[
            { key: 'detection', label: 'Threat Detection' },
            { key: 'incidents', label: 'Incidents', badge: corrIncidents.length },
            { key: 'alerts', label: 'Alerts', badge: filteredAlerts.length },
            { key: 'approvals', label: 'Human Approvals', badge: (approvalsQ.data?.approvals || []).filter((x) => x.status === 'Pending').length },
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
          {tab === 'detection' && (
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-[10px]">
              <SiemPanel title="Live Flow Schema Check &amp; ML Inference">
                <div className="p-3 space-y-2">
                  <textarea rows={6} value={flowJson} onChange={(e) => setFlowJson(e.target.value)} className="siem-textarea w-full font-mono text-[12px]" />
                  <button type="button" onClick={handlePredict} className="siem-btn">Run Validated ML Inference</button>
                  {predRes && <pre className="m-0 p-2 bg-[#171A21] border border-[#383C45] font-mono text-[11.5px] overflow-x-auto">{JSON.stringify(predRes, null, 2)}</pre>}
                </div>
              </SiemPanel>

              <SiemPanel title="Layered Detection Outcome Distribution &amp; Unseen Limitations">
                <div className="p-3 space-y-2 text-[12.5px]">
                  <div className="p-2.5 bg-[#D48B08]/15 border border-[#D48B08] text-[#E5A318] rounded-[2px]">
                    <strong>Unseen Attack-Family Limitation:</strong> Supervised XGBoost cannot reliably detect capture-day-exclusive zero-shot attack families absent from training; Benign-reference Isolation Forest/MAD/OCSVM OOD flags anomalous unknowns without inventing family labels.
                  </div>
                  <div className="font-semibold text-[#BFC2CA]">Backend Detection Outcome Counts:</div>
                  <pre className="m-0 p-2 bg-[#171A21] border border-[#383C45] font-mono text-[11.5px]">
                    {JSON.stringify(statsQ.data?.detection_outcome_distribution || {}, null, 2)}
                  </pre>
                  {genQ.data?.unknown_threat_evaluation && (
                    <div className="text-[12px] text-[#858994]">
                      Within-Day Combined Recall: <strong className="text-[#F4F4F5]">{genQ.data.unknown_threat_evaluation.within_day_temporal_holdout?.combined_layered_pipeline?.unknown_and_attack_recall}</strong>
                    </div>
                  )}
                </div>
              </SiemPanel>
            </div>
          )}

          {tab === 'incidents' && (
            <SiemPanel title="Correlated Security Incidents">
              <SecurityTable<any>
                columns={[
                  { key: 'id', header: 'Incident ID', render: (r) => <span className="font-mono text-[12px]">{r.incident_id}</span> },
                  { key: 'cat', header: 'Category / Source', render: (r) => <span>{r.event_category} ({r.source_key})</span> },
                  { key: 'sev', header: 'Severity', render: (r) => <SeverityLabel severity={r.severity} /> },
                  { key: 'cnt', header: 'Events', render: (r) => <span className="tabular-nums">{r.event_count}</span> },
                  { key: 'st', header: 'Lifecycle Status', render: (r) => <span>{r.lifecycle_status}</span> },
                  {
                    key: 'act',
                    header: 'Lifecycle Controls',
                    render: (r) => (
                      <div className="flex gap-1">
                        {r.investigation_id && (
                          <button type="button" onClick={() => navigate(`/agents?investigationId=${encodeURIComponent(r.investigation_id)}`)} className="siem-btn siem-btn-secondary py-0.5 px-2 text-[11px]">
                            Inspect AI
                          </button>
                        )}
                        {canApprove && r.lifecycle_status !== 'Resolved' && (
                          <button
                            type="button"
                            onClick={async () => {
                              await incidentsApi.updateCorrelatedLifecycle(r.incident_id, 'Resolved');
                              qc.invalidateQueries({ queryKey: ['threats-stats'] });
                            }}
                            className="siem-btn py-0.5 px-2 text-[11px]"
                          >
                            Resolve
                          </button>
                        )}
                      </div>
                    ),
                  },
                ]}
                rows={corrIncidents}
                rowKey={(r) => r.incident_id}
                emptyMessage="No correlated incidents recorded."
              />
            </SiemPanel>
          )}

          {tab === 'alerts' && (
            <SiemPanel title="Persistent Alert Queue" subtitle={initialCat ? `Filtered by: ${initialCat}` : undefined}>
              <SecurityTable columns={alertCols} rows={filteredAlerts} rowKey={(r) => r.alert_id} emptyMessage="No alerts recorded." />
            </SiemPanel>
          )}

          {tab === 'approvals' && (
            <SiemPanel title="Human-in-the-Loop Approval Gateway" subtitle="All actions remain simulation-only (executed=false)">
              <SecurityTable columns={approvalCols} rows={approvalsQ.data?.approvals || []} rowKey={(r) => r.approval_id} emptyMessage="No approval requests recorded." />
            </SiemPanel>
          )}
        </div>
      </div>
    </div>
  );
}
