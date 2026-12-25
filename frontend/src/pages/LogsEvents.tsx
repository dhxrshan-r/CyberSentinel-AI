import React, { useCallback, useState } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { Pause, Play, Square, Upload } from 'lucide-react';
import { monitoringApi } from '../api/monitoring';
import { SecondaryNavigation } from '../components/layout/SecondaryNavigation';
import { ColumnDef, SecurityTable } from '../components/siem/SecurityTable';
import { SiemPanel } from '../components/siem/SiemPanel';
import { useAuth } from '../hooks/useAuth';
import { useEventStream } from '../hooks/useEventStream';
import type { SecurityEventItem } from '../types/siem';
import { formatTimestamp } from '../utils/formatters';

export function LogsEventsPage() {
  const qc = useQueryClient();
  const { user, status: authStatus } = useAuth();
  const isAdmin = Boolean(user?.role === 'Administrator');
  const canIngest = Boolean(user ? user.role === 'Administrator' || user.role === 'Security Analyst' : !authStatus?.users_initialized);

  const [tab, setTab] = useState('monitoring');
  const [ingestText, setIngestText] = useState(
    'Failed password for admin from 198.51.100.77 port 5001 ssh2\nFailed password for admin from 198.51.100.77 port 5002 ssh2\nFailed password for admin from 198.51.100.77 port 5003 ssh2\nAccepted password for admin from 198.51.100.77 port 5004 ssh2',
  );
  const [ingestFormat, setIngestFormat] = useState('text');
  const [sevFilter, setSevFilter] = useState('');
  const [selectedEvent, setSelectedEvent] = useState<SecurityEventItem | null>(null);
  const [actionMsg, setActionMsg] = useState<string | null>(null);
  const [actionErr, setActionErr] = useState<string | null>(null);

  const [intervalSec, setIntervalSec] = useState(30);
  const [winChannels, setWinChannels] = useState<string[]>(['Application', 'System']);
  const [logFilesText, setLogFilesText] = useState('');

  const [replayDs, setReplayDs] = useState('demo_csv');
  const [replaySpeed, setReplaySpeed] = useState(5);
  const [replayLimit, setReplayLimit] = useState(12);

  const statusQ = useQuery({ queryKey: ['mon-status'], queryFn: monitoringApi.status, refetchInterval: 8000 });
  const sourcesQ = useQuery({ queryKey: ['mon-sources'], queryFn: monitoringApi.sources });
  const healthQ = useQuery({ queryKey: ['mon-health'], queryFn: monitoringApi.health, refetchInterval: 10000 });
  const eventsQ = useQuery({
    queryKey: ['mon-events', sevFilter],
    queryFn: () => monitoringApi.events({ severity: sevFilter || undefined, limit: 150 }),
    refetchInterval: 8000,
  });

  const onSse = useCallback(() => {
    qc.invalidateQueries({ queryKey: ['mon-events'] });
    qc.invalidateQueries({ queryKey: ['mon-status'] });
  }, [qc]);
  const { connected: sseConnected } = useEventStream(true, onSse);

  const runAction = async (fn: () => Promise<any>, okText: string) => {
    setActionErr(null);
    setActionMsg(null);
    try {
      const r = await fn();
      setActionMsg(`${okText} (${JSON.stringify(r).slice(0, 140)})`);
      qc.invalidateQueries({ queryKey: ['mon-status'] });
      qc.invalidateQueries({ queryKey: ['mon-events'] });
      qc.invalidateQueries({ queryKey: ['mon-health'] });
    } catch (e: any) {
      setActionErr(e?.message || 'Operation failed');
    }
  };

  const sched = statusQ.data?.scheduler || {};
  const queue = statusQ.data?.queue || {};
  const replay = statusQ.data?.replay || {};

  const eventCols: ColumnDef<SecurityEventItem>[] = [
    {
      key: 'mode',
      header: 'Mode',
      width: '72px',
      render: (r) => (
        <span
          className="px-1.5 py-0.5 text-[10.5px] font-semibold text-white rounded-[2px]"
          style={{ backgroundColor: r.mode === 'LIVE' ? '#427B2E' : '#D48B08' }}
        >
          {r.mode || (r.is_demo ? 'DEMO' : 'LIVE')}
        </span>
      ),
    },
    { key: 'time', header: 'Timestamp', render: (r) => <span className="tabular-nums text-[12px]">{formatTimestamp(r.event_timestamp)}</span> },
    { key: 'src', header: 'Source', render: (r) => <span className="text-[#BFC2CA]">{r.source_name}</span> },
    { key: 'cat', header: 'Category / Type', render: (r) => <span>{r.event_category} / {r.event_type}</span> },
    { key: 'ip', header: 'Source IP', render: (r) => <span className="font-mono text-[12px]">{r.source_ip || '—'}</span> },
    { key: 'user', header: 'Username', render: (r) => <span className="font-mono text-[12px]">{r.username || '—'}</span> },
    { key: 'det', header: 'Outcome', render: (r) => <span className="font-medium">{r.detection_outcome || r.processing_status}</span> },
  ];

  return (
    <div className="space-y-[10px]">
      <div className="siem-panel">
        <div className="siem-panel-header">
          <div>
            <h1 className="text-[18px] font-semibold text-[#F4F4F5] m-0">Logs &amp; Real-Time Security Events</h1>
            <span className="text-[12px] text-[#858994]">Authorized Windows Event Logs, incremental log tailing, bounded queue &amp; dataset replay</span>
          </div>
          <span className="text-[12px] px-2 py-0.5 bg-[#171A21] border border-[#383C45] tabular-nums">
            SSE: {sseConnected ? 'Connected' : 'Reconnecting'} | Queue: {queue.queue_depth ?? 0}/{queue.max_queue_size ?? 1000}
          </span>
        </div>

        <SecondaryNavigation
          tabs={[
            { key: 'monitoring', label: 'Live Monitoring' },
            { key: 'explorer', label: 'Event Explorer', badge: eventsQ.data?.count ?? 0 },
            { key: 'collectors', label: 'Log Collectors' },
            { key: 'replay', label: 'Dataset Replay' },
          ]}
          activeKey={tab}
          onSelect={setTab}
        />

        {(actionMsg || actionErr) && (
          <div className="px-3 py-2 border-b border-[#383C45] text-[12.5px]">
            {actionMsg && <div className="text-[#7BA655]">{actionMsg}</div>}
            {actionErr && <div className="text-[#E65A50]">{actionErr}</div>}
          </div>
        )}

        <div className="p-3 space-y-3">
          {tab === 'monitoring' && (
            <div className="grid grid-cols-1 lg:grid-cols-3 gap-[10px]">
              <SiemPanel title="Monitoring Scheduler Control" className="lg:col-span-1">
                <div className="p-3 space-y-3 text-[12.5px]">
                  <div className="grid grid-cols-2 gap-2 bg-[#1B1E26] border border-[#383C45] p-2.5">
                    <div><span className="text-[#858994] block text-[11px]">Status</span><strong>{String(sched.status || 'stopped').toUpperCase()}</strong></div>
                    <div><span className="text-[#858994] block text-[11px]">Interval</span><span className="tabular-nums">{sched.interval_seconds ?? 30}s</span></div>
                    <div><span className="text-[#858994] block text-[11px]">Succeeded / Failed</span><span className="tabular-nums">{queue.succeeded_total ?? 0} / {queue.failed_total ?? 0}</span></div>
                    <div><span className="text-[#858994] block text-[11px]">Mean Latency</span><span className="tabular-nums">{queue.mean_processing_latency_ms ?? 0} ms</span></div>
                  </div>
                  <div className="flex flex-wrap gap-1.5">
                    <button
                      type="button"
                      disabled={!isAdmin}
                      onClick={() =>
                        runAction(
                          () =>
                            monitoringApi.start({
                              interval_seconds: intervalSec,
                              windows_channels: winChannels,
                              log_files: logFilesText.split(',').map((s) => s.trim()).filter(Boolean),
                            }),
                          'Monitoring started',
                        )
                      }
                      className="siem-btn siem-btn-success"
                    >
                      <Play className="w-3.5 h-3.5" /> Start
                    </button>
                    <button type="button" disabled={!isAdmin} onClick={() => runAction(monitoringApi.pause, 'Paused')} className="siem-btn siem-btn-secondary">
                      <Pause className="w-3.5 h-3.5" /> Pause
                    </button>
                    <button type="button" disabled={!isAdmin} onClick={() => runAction(monitoringApi.resume, 'Resumed')} className="siem-btn siem-btn-secondary">
                      <Play className="w-3.5 h-3.5" /> Resume
                    </button>
                    <button type="button" disabled={!isAdmin} onClick={() => runAction(monitoringApi.stop, 'Stopped')} className="siem-btn siem-btn-danger">
                      <Square className="w-3.5 h-3.5" /> Stop
                    </button>
                  </div>
                  {!isAdmin && <div className="text-[11px] text-[#858994]">Administrator role required to start/stop live monitoring.</div>}
                </div>
              </SiemPanel>

              <SiemPanel title="Manual CSV / JSON / Security Log Ingestion" className="lg:col-span-2">
                <div className="p-3 space-y-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <select value={ingestFormat} onChange={(e) => setIngestFormat(e.target.value)} className="siem-select">
                      <option value="text">Plain Text / OpenSSH / Apache</option>
                      <option value="csv">CSV Telemetry</option>
                      <option value="json">JSON / JSONL</option>
                      <option value="auto">Auto Detect</option>
                    </select>
                    <button
                      type="button"
                      disabled={!canIngest}
                      onClick={() =>
                        runAction(
                          () =>
                            monitoringApi.ingest({
                              raw_text: ingestText,
                              payload_format: ingestFormat,
                              source_type: 'api_submission',
                              source_name: 'siem_console_upload',
                            }),
                          'Events ingested',
                        )
                      }
                      className="siem-btn"
                    >
                      <Upload className="w-3.5 h-3.5" /> Submit to Queue
                    </button>
                  </div>
                  <textarea
                    rows={5}
                    value={ingestText}
                    onChange={(e) => setIngestText(e.target.value)}
                    className="siem-textarea w-full font-mono text-[12px]"
                  />
                </div>
              </SiemPanel>
            </div>
          )}

          {tab === 'explorer' && (
            <SiemPanel
              title="Security Event Explorer"
              headerRight={
                <select value={sevFilter} onChange={(e) => setSevFilter(e.target.value)} className="siem-select py-0.5 text-[12px]">
                  <option value="">All Severities</option>
                  <option value="Critical">Critical</option>
                  <option value="High">High</option>
                  <option value="Medium">Medium</option>
                  <option value="Low">Low</option>
                  <option value="Info">Info</option>
                </select>
              }
            >
              <SecurityTable
                columns={eventCols}
                rows={eventsQ.data?.events || []}
                rowKey={(r) => r.event_id}
                onRowClick={setSelectedEvent}
                emptyMessage="No security events found."
              />
              {selectedEvent && (
                <div className="p-3 bg-[#1B1E26] border-t border-[#383C45]">
                  <div className="flex justify-between items-center mb-1">
                    <strong className="text-[13px]">Event Inspection: {selectedEvent.event_id}</strong>
                    <button type="button" onClick={() => setSelectedEvent(null)} className="siem-btn siem-btn-secondary py-0.5 px-2 text-[11px]">Close</button>
                  </div>
                  <pre className="m-0 font-mono text-[11.5px] text-[#BFC2CA] overflow-x-auto">{JSON.stringify(selectedEvent, null, 2)}</pre>
                </div>
              )}
            </SiemPanel>
          )}

          {tab === 'collectors' && (
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-[10px]">
              <SiemPanel title="Authorized Windows Event Log Channels">
                <div className="p-3 space-y-2 text-[12.5px]">
                  {['Application', 'System', 'Security'].map((ch) => (
                    <label key={ch} className="flex items-center gap-2 text-[#BFC2CA]">
                      <input
                        type="checkbox"
                        checked={winChannels.includes(ch)}
                        onChange={(e) =>
                          setWinChannels((cur) => (e.target.checked ? [...cur, ch] : cur.filter((x) => x !== ch)))
                        }
                      />
                      <span>{ch} {ch === 'Security' ? '(Requires explicit Security ACLs)' : '(Standard Read-Only)'}</span>
                    </label>
                  ))}
                  <div className="pt-2">
                    <label className="block text-[#858994] mb-1">Polling Interval (seconds)</label>
                    <input type="number" value={intervalSec} min={5} max={3600} onChange={(e) => setIntervalSec(Number(e.target.value))} className="siem-input w-28" />
                  </div>
                  <div>
                    <label className="block text-[#858994] mb-1">Authorized Log Files (comma-separated inside allowed roots)</label>
                    <input type="text" value={logFilesText} onChange={(e) => setLogFilesText(e.target.value)} placeholder="logs/app.log" className="siem-input w-full font-mono text-[12px]" />
                  </div>
                </div>
              </SiemPanel>

              <SiemPanel title="Collector Health & Allowed Directories">
                <div className="p-3 space-y-2 text-[12px]">
                  <div className="text-[#BFC2CA]">Overall Health: <strong>{healthQ.data?.status || '—'}</strong></div>
                  <div className="text-[#858994]">Allowed Directories:</div>
                  <ul className="m-0 pl-4 font-mono text-[#BFC2CA] space-y-1">
                    {(sourcesQ.data?.allowed_log_directories || []).map((d: string) => (
                      <li key={d}>{d}</li>
                    ))}
                  </ul>
                  <pre className="m-0 mt-2 p-2 bg-[#171A21] border border-[#383C45] font-mono text-[11px] overflow-x-auto">
                    {JSON.stringify(healthQ.data?.collectors || {}, null, 2)}
                  </pre>
                </div>
              </SiemPanel>
            </div>
          )}

          {tab === 'replay' && (
            <SiemPanel title="Controlled Dataset Replay (Strictly Labeled REPLAY / DEMO)">
              <div className="p-3 space-y-3 text-[12.5px]">
                <div className="flex flex-wrap items-center gap-2">
                  <select value={replayDs} onChange={(e) => setReplayDs(e.target.value)} className="siem-select">
                    <option value="demo_csv">demo.csv (Authentication &amp; Malware Demo)</option>
                    <option value="loghub">LogHub Normalized System Logs</option>
                    <option value="cicids2018">CSE-CIC-IDS2018 Cleaned Traffic Flows</option>
                  </select>
                  <label className="text-[#858994]">Speed (ev/s)</label>
                  <input type="number" step="0.5" min={0.5} max={50} value={replaySpeed} onChange={(e) => setReplaySpeed(Number(e.target.value))} className="siem-input w-20" />
                  <label className="text-[#858994]">Limit</label>
                  <input type="number" min={1} max={500} value={replayLimit} onChange={(e) => setReplayLimit(Number(e.target.value))} className="siem-input w-20" />
                  <button
                    type="button"
                    disabled={!canIngest}
                    onClick={() =>
                      runAction(
                        () => monitoringApi.replayStart({ dataset: replayDs, speed_events_per_sec: replaySpeed, event_limit: replayLimit }),
                        'Replay started',
                      )
                    }
                    className="siem-btn siem-btn-success"
                  >
                    Start Replay
                  </button>
                  <button type="button" disabled={!canIngest} onClick={() => runAction(monitoringApi.replayPause, 'Replay paused')} className="siem-btn siem-btn-secondary">Pause</button>
                  <button type="button" disabled={!canIngest} onClick={() => runAction(monitoringApi.replayResume, 'Replay resumed')} className="siem-btn siem-btn-secondary">Resume</button>
                  <button type="button" disabled={!canIngest} onClick={() => runAction(monitoringApi.replayStop, 'Replay stopped')} className="siem-btn siem-btn-danger">Stop</button>
                </div>
                <div className="p-2.5 bg-[#1B1E26] border border-[#383C45] font-mono text-[12px]">
                  Replay State: {replay.status || 'stopped'} | Dataset: {replay.dataset || 'none'} | Progress: {replay.replayed_count ?? 0}/{replay.total_loaded ?? 0} (mode={replay.mode_label || 'REPLAY'})
                </div>
              </div>
            </SiemPanel>
          )}
        </div>
      </div>
    </div>
  );
}
