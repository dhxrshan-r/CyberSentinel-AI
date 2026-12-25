import React, { useCallback, useMemo, useState } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { ChevronDown, ChevronRight, Folder, Search } from 'lucide-react';
import { useNavigate } from 'react-router-dom';
import { incidentsApi } from '../api/incidents';
import { monitoringApi } from '../api/monitoring';
import { AlertsOverTimeChart, SeverityBreakdownChart, SeverityDonutChart } from '../components/charts/SiemCharts';
import { AlertDetailDrawer } from '../components/dialogs/AlertDetailDrawer';
import { ColumnDef, SecurityTable } from '../components/siem/SecurityTable';
import { SeverityCard } from '../components/siem/SeverityCard';
import { SeverityLabel } from '../components/siem/SeverityLabel';
import { SiemPanel } from '../components/siem/SiemPanel';
import { useAuth } from '../hooks/useAuth';
import { useEventStream } from '../hooks/useEventStream';
import type { ActiveAlertItem, SecurityEventItem, Severity } from '../types/siem';
import {
  formatChartTimeLabel,
  formatCompactTimestamp,
  formatFullTimestampTooltip,
  formatRelativeTime,
  severityColor,
  statusDotColor,
} from '../utils/formatters';

export function DashboardPage() {
  const navigate = useNavigate();
  const qc = useQueryClient();
  const { user, status: authStatus } = useAuth();
  const canAck = Boolean(
    user ? user.role === 'Administrator' || user.role === 'Security Analyst' : !authStatus?.users_initialized,
  );

  const [timeRange, setTimeRange] = useState<'1h' | '24h' | '7d' | '30d'>('24h');
  const [selectedSeverity, setSelectedSeverity] = useState<Severity | null>(null);
  const [alertSearch, setAlertSearch] = useState('');
  const [alertSortDesc, setAlertSortDesc] = useState(true);
  const [alertPage, setAlertPage] = useState(1);
  const [expandedAlertId, setExpandedAlertId] = useState<string | null>(null);
  const [drawerAlert, setDrawerAlert] = useState<ActiveAlertItem | null>(null);

  const [logSearch, setLogSearch] = useState('');
  const [logCatFilter, setLogCatFilter] = useState('ALL');
  const [logSourceFilter, setLogSourceFilter] = useState('ALL');
  const [logPage, setLogPage] = useState(1);
  const [liveSseEvents, setLiveSseEvents] = useState<SecurityEventItem[]>([]);

  const onSseEvent = useCallback(
    (payload: any) => {
      if (payload?.event_id) {
        setLiveSseEvents((prev) => [payload as SecurityEventItem, ...prev.filter((x) => x.event_id !== payload.event_id)].slice(0, 40));
        qc.invalidateQueries({ queryKey: ['dashboard-summary'] });
      }
    },
    [qc],
  );
  const { streamMode } = useEventStream(true, onSseEvent);
  const pollInterval = streamMode === 'streaming' ? false : 15000;

  const summaryQ = useQuery({
    queryKey: ['dashboard-summary', timeRange],
    queryFn: () => monitoringApi.dashboardSummary(timeRange),
    refetchInterval: pollInterval,
  });

  const eventsQ = useQuery({
    queryKey: ['dashboard-events'],
    queryFn: () => monitoringApi.events({ limit: 120 }),
    refetchInterval: pollInterval,
  });

  const summary = summaryQ.data;
  const sevCounts: Record<Severity, number> = summary?.severity_counts || { Critical: 0, High: 0, Medium: 0, Low: 0 };

  const localChartData = useMemo(
    () =>
      (summary?.alerts_over_time || []).map((b) => ({
        ...b,
        label: formatChartTimeLabel(b.bucket_iso, b.label, timeRange),
      })),
    [summary?.alerts_over_time, timeRange],
  );

  const filteredAlerts = useMemo(() => {
    const raw = summary?.active_alerts || [];
    const q = alertSearch.trim().toLowerCase();
    const list = raw.filter((a) => {
      if (selectedSeverity && a.severity !== selectedSeverity) return false;
      if (q && !`${a.alert_type} ${a.source} ${a.status} ${a.evidence_summary}`.toLowerCase().includes(q)) return false;
      return true;
    });
    return [...list].sort((a, b) =>
      alertSortDesc
        ? String(b.timestamp).localeCompare(String(a.timestamp))
        : String(a.timestamp).localeCompare(String(b.timestamp)),
    );
  }, [summary?.active_alerts, selectedSeverity, alertSearch, alertSortDesc]);

  const pagedAlerts = useMemo(() => {
    const size = 7;
    return filteredAlerts.slice((alertPage - 1) * size, alertPage * size);
  }, [filteredAlerts, alertPage]);

  const mergedLogs = useMemo(() => {
    const map = new Map<string, SecurityEventItem>();
    for (const ev of [...liveSseEvents, ...(eventsQ.data?.events || [])]) {
      if (!map.has(ev.event_id)) map.set(ev.event_id, ev);
    }
    return Array.from(map.values());
  }, [liveSseEvents, eventsQ.data?.events]);

  const uniqueSources = useMemo(
    () => Array.from(new Set(mergedLogs.map((l) => l.source_type))).sort(),
    [mergedLogs],
  );

  const filteredLogs = useMemo(() => {
    const q = logSearch.trim().toLowerCase();
    return mergedLogs.filter((ev) => {
      if (logCatFilter !== 'ALL' && ev.event_category !== logCatFilter) return false;
      if (logSourceFilter !== 'ALL' && ev.source_type !== logSourceFilter) return false;
      if (q && !`${ev.event_type} ${ev.username || ''} ${ev.source_ip || ''} ${ev.event_message}`.toLowerCase().includes(q)) {
        return false;
      }
      return true;
    });
  }, [mergedLogs, logCatFilter, logSourceFilter, logSearch]);

  const pagedLogs = useMemo(() => {
    const size = 8;
    return filteredLogs.slice((logPage - 1) * size, logPage * size);
  }, [filteredLogs, logPage]);

  const alertCols: ColumnDef<ActiveAlertItem>[] = [
    {
      key: 'expand',
      header: '',
      width: '28px',
      render: (r) =>
        expandedAlertId === r.id ? (
          <ChevronDown className="w-3.5 h-3.5 text-[#BFC2CA]" />
        ) : (
          <ChevronRight className="w-3.5 h-3.5 text-[#858994]" />
        ),
    },
    {
      key: 'time',
      header: 'Time',
      render: (r) => (
        <span
          className="tabular-nums text-[12.5px] text-[#BFC2CA] whitespace-nowrap"
          title={formatFullTimestampTooltip(r.timestamp)}
        >
          {formatCompactTimestamp(r.timestamp)}
        </span>
      ),
    },
    {
      key: 'indicator',
      header: 'Alert',
      width: '36px',
      render: (r) => (
        <span
          className="inline-block w-2.5 h-2.5 rounded-full"
          style={{ backgroundColor: severityColor(r.severity) }}
          title={r.severity}
        />
      ),
    },
    {
      key: 'type',
      header: 'Alert Type',
      render: (r) => <span className="font-medium text-[#F4F4F5]">{r.alert_type}</span>,
    },
    {
      key: 'severity',
      header: 'Severity',
      render: (r) => <SeverityLabel severity={r.severity} />,
    },
    {
      key: 'source',
      header: 'Source',
      render: (r) => {
        const modeTag = r.mode || (r.is_demo ? 'DEMO' : 'LIVE');
        return (
          <div className="flex items-center gap-1.5 whitespace-nowrap">
            <span
              className="px-1 py-0.2 text-[10px] font-semibold rounded-[1px] border"
              style={{
                backgroundColor: modeTag === 'LIVE' ? '#2B4423' : '#2D303A',
                borderColor: modeTag === 'LIVE' ? '#52863B' : '#484D58',
                color: modeTag === 'LIVE' ? '#7BA655' : '#E5A318',
              }}
            >
              {modeTag}
            </span>
            <span className="font-mono text-[12.5px] text-[#BFC2CA]">{r.source}</span>
          </div>
        );
      },
    },
    {
      key: 'status',
      header: 'Status',
      render: (r) => (
        <span className="inline-flex items-center gap-1.5 text-[12.5px] whitespace-nowrap">
          <span className="w-2 h-2 rounded-full" style={{ backgroundColor: statusDotColor(r.status) }} />
          <span>{r.status}</span>
        </span>
      ),
    },
  ];

  const logCols: ColumnDef<SecurityEventItem>[] = [
    {
      key: 'ts',
      header: 'Event Time',
      render: (r) => {
        const modeTag = r.mode || (r.is_demo ? 'DEMO' : 'LIVE');
        return (
          <div className="flex items-center gap-1.5 whitespace-nowrap">
            <span
              className="px-1 py-0.2 text-[10px] font-semibold rounded-[1px] border"
              style={{
                backgroundColor: modeTag === 'LIVE' ? '#2B4423' : '#2D303A',
                borderColor: modeTag === 'LIVE' ? '#52863B' : '#484D58',
                color: modeTag === 'LIVE' ? '#7BA655' : '#E5A318',
              }}
            >
              {modeTag}
            </span>
            <span
              className="tabular-nums text-[12.5px] text-[#BFC2CA]"
              title={formatFullTimestampTooltip(r.event_timestamp)}
            >
              {formatCompactTimestamp(r.event_timestamp)}
            </span>
          </div>
        );
      },
    },
    {
      key: 'type',
      header: 'Event Type',
      render: (r) => <span className="text-[#F4F4F5]">{r.event_type}</span>,
    },
    {
      key: 'user',
      header: 'Username',
      render: (r) => <span className="font-mono text-[12px] text-[#BFC2CA]">{r.username || '—'}</span>,
    },
    {
      key: 'ip',
      header: 'Source IP',
      render: (r) => <span className="font-mono text-[12px] text-[#BFC2CA]">{r.source_ip || '—'}</span>,
    },
    {
      key: 'outcome',
      header: 'Event Outcome',
      render: (r) => {
        const t = `${r.event_type} ${r.detection_outcome || ''}`.toLowerCase();
        const color =
          t.includes('fail') || t.includes('known_suspicious') || t.includes('malware')
            ? '#E65A50'
            : t.includes('success') || t.includes('known_benign')
              ? '#7BA655'
              : t.includes('unknown') || t.includes('uncertain') || t.includes('sensitive')
                ? '#E5A318'
                : '#BFC2CA';
        return (
          <span className="font-medium text-[12px]" style={{ color }}>
            {r.detection_outcome || r.processing_status}
          </span>
        );
      },
    },
  ];

  const handleAck = async (alertId: string, comment: string) => {
    await incidentsApi.acknowledgeAlert(alertId, comment);
    await qc.invalidateQueries({ queryKey: ['dashboard-summary'] });
  };

  return (
    <div className="space-y-[10px]">
      {/* UPPER SECTION: 73% Left (KPI Cards + Active Alerts) | 27% Right (Alerts Over Time + Severity Donut) */}
      <div className="dashboard-upper">
        <div className="flex flex-col gap-[10px] min-w-0">
          {/* 4 Severity KPI Cards */}
          <div className="dashboard-severity-cards">
            {(['Critical', 'High', 'Medium', 'Low'] as Severity[]).map((sev) => (
              <SeverityCard
                key={sev}
                severity={sev}
                count={sevCounts[sev] || 0}
                selected={selectedSeverity === sev}
                onClick={() => {
                  setSelectedSeverity((cur) => (cur === sev ? null : sev));
                  setAlertPage(1);
                }}
              />
            ))}
          </div>

          {/* Active Alerts Table */}
          <SiemPanel
            title="Active Alerts"
            subtitle={selectedSeverity ? `Filtered: ${selectedSeverity}` : `${filteredAlerts.length} in window`}
            headerRight={
              <div className="flex items-center gap-1.5">
                {selectedSeverity && (
                  <button
                    type="button"
                    onClick={() => setSelectedSeverity(null)}
                    className="siem-btn siem-btn-secondary py-0.5 px-2 text-[11.5px]"
                  >
                    Clear Filter
                  </button>
                )}
                <div className="relative">
                  <Search className="w-3.5 h-3.5 text-[#858994] absolute left-2 top-1/2 -translate-y-1/2" />
                  <input
                    type="text"
                    value={alertSearch}
                    onChange={(e) => {
                      setAlertSearch(e.target.value);
                      setAlertPage(1);
                    }}
                    placeholder="Filter alerts..."
                    className="siem-input pl-7 py-0.5 text-[12px] w-[150px]"
                  />
                </div>
              </div>
            }
            menuActions={[
              { label: alertSortDesc ? 'Sort Oldest First' : 'Sort Newest First', onClick: () => setAlertSortDesc((s) => !s) },
              { label: 'Refresh Alerts', onClick: () => summaryQ.refetch() },
              { label: 'Open Threats Page', onClick: () => navigate('/threats') },
            ]}
          >
            <SecurityTable
              columns={alertCols}
              rows={pagedAlerts}
              rowKey={(r) => r.id}
              onRowClick={(r) => {
                setExpandedAlertId((prev) => (prev === r.id ? null : r.id));
                setDrawerAlert(r);
              }}
              emptyMessage={summaryQ.isLoading ? 'Loading active alerts...' : 'No alerts recorded in the selected window.'}
              page={alertPage}
              pageSize={7}
              totalCount={filteredAlerts.length}
              onPageChange={setAlertPage}
              scrollClassName="max-h-[246px] overflow-y-auto"
            />
          </SiemPanel>
        </div>

        {/* Right Analytics Column (27%) */}
        <div className="flex flex-col gap-[10px] min-w-0">
          <SiemPanel
            title="Alerts Over Time"
            headerRight={
              <select
                aria-label="Alert time range"
                value={timeRange}
                onChange={(e) => setTimeRange(e.target.value as any)}
                className="siem-select py-0.5 px-1.5 text-[11.5px]"
              >
                <option value="1h">Last hour</option>
                <option value="24h">Last 24h</option>
                <option value="7d">Last 7 days</option>
                <option value="30d">Last 30 days</option>
              </select>
            }
          >
            <AlertsOverTimeChart data={localChartData} loading={summaryQ.isLoading} />
          </SiemPanel>

          <SiemPanel title="Alert Severity Distribution">
            <SeverityDonutChart counts={sevCounts} />
          </SiemPanel>
        </div>
      </div>

      {/* LOWER SECTION: 49% Left (Top Offenses + Recent Incidents + Alert Severity Breakdown) | 51% Right (Log Timeline) */}
      <div className="dashboard-lower">
        <div className="flex flex-col gap-[10px] min-w-0">
          <div className="dashboard-lower-subgrid">
            {/* Top Offenses */}
            <SiemPanel
              title="Top Offenses"
              menuActions={[{ label: 'Inspect All Threats', onClick: () => navigate('/threats') }]}
            >
              <div className="divide-y divide-[#383C45] max-h-[164px] overflow-y-auto">
                {!summary?.top_offenses?.length ? (
                  <div className="p-3 text-[12px] text-[#858994]">No offense categories recorded yet.</div>
                ) : (
                  summary.top_offenses.map((off) => (
                    <button
                      key={off.category}
                      type="button"
                      onClick={() => navigate(`/threats?category=${encodeURIComponent(off.category)}`)}
                      className="w-full px-3 py-1.5 flex items-center justify-between text-left hover:bg-[#343944] transition-colors"
                    >
                      <span className="flex items-center gap-2 min-w-0">
                        <span
                          className="w-2.5 h-2.5 shrink-0 rounded-[1px]"
                          style={{ backgroundColor: severityColor(off.severity) }}
                        />
                        <span className="text-[13px] text-[#F4F4F5] truncate">{off.category}</span>
                      </span>
                      <span className="text-[13px] font-semibold text-[#BFC2CA] tabular-nums ml-2">{off.count}</span>
                    </button>
                  ))
                )}
              </div>
            </SiemPanel>

            {/* Recent Incidents */}
            <SiemPanel
              title="Recent Incidents"
              menuActions={[{ label: 'Open Agent Operations', onClick: () => navigate('/agents') }]}
            >
              <div className="divide-y divide-[#383C45] max-h-[164px] overflow-y-auto">
                {!summary?.recent_incidents?.length ? (
                  <div className="p-3 text-[12px] text-[#858994]">No incidents correlated yet.</div>
                ) : (
                  summary.recent_incidents.map((inc) => (
                    <button
                      key={inc.incident_id}
                      type="button"
                      onClick={() =>
                        navigate(
                          inc.investigation_id
                            ? `/agents?investigationId=${encodeURIComponent(inc.investigation_id)}`
                            : '/threats',
                        )
                      }
                      className="w-full px-3 py-1.5 flex items-center justify-between gap-2 text-left hover:bg-[#343944] transition-colors"
                    >
                      <div className="flex items-center gap-2 min-w-0">
                        <Folder className="w-4 h-4 shrink-0 text-[#E5A318]" />
                        <div className="min-w-0">
                          <div className="text-[13px] text-[#F4F4F5] truncate">{inc.title}</div>
                          <div className="text-[11px] text-[#858994] flex items-center gap-1.5">
                            <span
                              className="w-1.5 h-1.5 rounded-full"
                              style={{ backgroundColor: severityColor(inc.severity) }}
                            />
                            <span>{inc.status}</span>
                            {inc.mode && <span className="font-mono text-[10px] text-[#BFC2CA]">[{inc.mode}]</span>}
                          </div>
                        </div>
                      </div>
                      <span className="text-[11px] text-[#858994] tabular-nums shrink-0" title={formatFullTimestampTooltip(inc.timestamp)}>
                        {formatRelativeTime(inc.timestamp)}
                      </span>
                    </button>
                  ))
                )}
              </div>
            </SiemPanel>
          </div>

          {/* Wide Alert Severity Breakdown */}
          <SiemPanel title="Alert Severity Breakdown" subtitle="Severity trends across selected interval">
            <SeverityBreakdownChart data={localChartData} />
          </SiemPanel>
        </div>

        {/* Lower-Right: Log Timeline (full lower height) */}
        <SiemPanel
          title="Log Timeline"
          subtitle="Historical Authentication Activity"
          headerRight={
            <span
              className="px-1.5 py-0.5 text-[10.5px] font-medium border rounded-[2px] whitespace-nowrap"
              style={{
                borderColor: streamMode === 'streaming' ? '#52863B' : streamMode === 'reconnecting' ? '#D48B08' : '#383C45',
                color: streamMode === 'streaming' ? '#7BA655' : streamMode === 'reconnecting' ? '#E5A318' : '#858994',
              }}
              title="Real-time Server-Sent Events connection state"
            >
              {streamMode === 'streaming'
                ? 'SSE: STREAMING'
                : streamMode === 'reconnecting'
                  ? 'SSE: RECONNECTING'
                  : 'POLLING (15s)'}
            </span>
          }
          menuActions={[
            { label: 'Refresh Log Timeline', onClick: () => eventsQ.refetch() },
            { label: 'Open Logs & Events', onClick: () => navigate('/logs') },
          ]}
        >
          <div className="flex flex-wrap items-center justify-between gap-1.5 px-2.5 py-1.5 bg-[#1E2129] border-b border-[#383C45]">
            <div className="flex flex-wrap items-center gap-1.5">
              <select
                aria-label="Filter log category"
                value={logCatFilter}
                onChange={(e) => {
                  setLogCatFilter(e.target.value);
                  setLogPage(1);
                }}
                className="siem-select py-0.5 px-1.5 text-[11.5px]"
              >
                <option value="ALL">All Categories</option>
                <option value="authentication">Authentication</option>
                <option value="network_flow">Network Flow</option>
                <option value="system_log">System Log</option>
                <option value="malware">Malware</option>
                <option value="windows_event">Windows Event</option>
              </select>
              <select
                aria-label="Filter log source"
                value={logSourceFilter}
                onChange={(e) => {
                  setLogSourceFilter(e.target.value);
                  setLogPage(1);
                }}
                className="siem-select py-0.5 px-1.5 text-[11.5px]"
              >
                <option value="ALL">All Sources</option>
                {uniqueSources.map((s) => (
                  <option key={s} value={s}>
                    {s}
                  </option>
                ))}
              </select>
            </div>
            <input
              type="text"
              value={logSearch}
              onChange={(e) => {
                setLogSearch(e.target.value);
                setLogPage(1);
              }}
              placeholder="Search logs..."
              className="siem-input py-0.5 px-2 text-[11.5px] w-[145px]"
            />
          </div>
          <SecurityTable
            columns={logCols}
            rows={pagedLogs}
            rowKey={(r) => r.event_id}
            onRowClick={() => navigate('/logs')}
            emptyMessage={eventsQ.isLoading ? 'Loading security logs...' : 'No security events ingested yet.'}
            page={logPage}
            pageSize={8}
            totalCount={filteredLogs.length}
            onPageChange={setLogPage}
            scrollClassName="max-h-[296px] overflow-y-auto"
          />
        </SiemPanel>
      </div>

      <AlertDetailDrawer
        alert={drawerAlert}
        onClose={() => setDrawerAlert(null)}
        onAcknowledge={handleAck}
        canAcknowledge={canAck}
      />
    </div>
  );
}
