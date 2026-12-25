import { apiRequest } from './client';

export const systemApi = {
  health: () => apiRequest<any>('/api/system/health'),
  readiness: () => apiRequest<any>('/api/system/readiness'),
  performance: () => apiRequest<any>('/api/system/performance'),
  cacheStatus: () => apiRequest<any>('/api/system/cache/status'),
  databaseStatus: () => apiRequest<any>('/api/system/database/status'),
  listJobs: (limit = 25, status?: string) => {
    const p = new URLSearchParams({ limit: String(limit) });
    if (status) p.set('status', status);
    return apiRequest<any>(`/api/jobs?${p.toString()}`);
  },
  cancelJob: (jobId: string) => apiRequest<any>(`/api/jobs/${encodeURIComponent(jobId)}/cancel`, { method: 'POST' }),
  securityAudit: (params?: { limit?: number; offset?: number; event_type?: string; outcome?: string }) => {
    const p = new URLSearchParams();
    if (params?.limit) p.set('limit', String(params.limit));
    if (params?.offset) p.set('offset', String(params.offset));
    if (params?.event_type) p.set('event_type', params.event_type);
    if (params?.outcome) p.set('outcome', params.outcome);
    return apiRequest<any>(`/api/security/audit?${p.toString()}`);
  },
  securityStatus: () => apiRequest<any>('/api/security/status'),
};
