import { apiRequest } from './client';
import type { DashboardSummary, SecurityEventItem } from '../types/siem';

export const monitoringApi = {
  dashboardSummary: (range: string = '24h') =>
    apiRequest<DashboardSummary>(`/api/dashboard/summary?range=${encodeURIComponent(range)}`),
  status: () => apiRequest<any>('/api/monitoring/status'),
  sources: () => apiRequest<any>('/api/monitoring/sources'),
  health: () => apiRequest<any>('/api/monitoring/health'),
  start: (payload: { interval_seconds?: number; windows_channels?: string[]; log_files?: string[] }) =>
    apiRequest<any>('/api/monitoring/start', { method: 'POST', body: JSON.stringify(payload) }),
  stop: () => apiRequest<any>('/api/monitoring/stop', { method: 'POST' }),
  pause: () => apiRequest<any>('/api/monitoring/pause', { method: 'POST' }),
  resume: () => apiRequest<any>('/api/monitoring/resume', { method: 'POST' }),
  events: (params: { severity?: string; limit?: number; offset?: number } = {}) => {
    const qs = new URLSearchParams();
    if (params.severity) qs.set('severity', params.severity);
    if (params.limit) qs.set('limit', String(params.limit));
    if (params.offset) qs.set('offset', String(params.offset));
    return apiRequest<{ count: number; events: SecurityEventItem[] }>(`/api/events?${qs.toString()}`);
  },
  statistics: () => apiRequest<any>('/api/events/statistics'),
  ingest: (payload: {
    raw_text?: string;
    records?: Array<Record<string, any>>;
    payload_format?: string;
    source_type?: string;
    source_name?: string;
    is_demo?: boolean;
  }) => apiRequest<any>('/api/events/ingest', { method: 'POST', body: JSON.stringify(payload) }),
  replayStatus: () => apiRequest<any>('/api/replay/status'),
  replayStart: (payload: { dataset: string; speed_events_per_sec: number; event_limit: number }) =>
    apiRequest<any>('/api/replay/start', { method: 'POST', body: JSON.stringify(payload) }),
  replayPause: () => apiRequest<any>('/api/replay/pause', { method: 'POST' }),
  replayResume: () => apiRequest<any>('/api/replay/resume', { method: 'POST' }),
  replayStop: () => apiRequest<any>('/api/replay/stop', { method: 'POST' }),
  llmStatus: () => apiRequest<any>('/api/llm/status'),
  agentLogs: (limit: number = 50) => apiRequest<any>(`/api/logs/agents?limit=${limit}`),
};
