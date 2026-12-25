import { apiRequest } from './client';
import type { InvestigationSummary } from '../types/siem';

export const agentsApi = {
  status: () => apiRequest<any>('/api/agents/status'),
  toolsRegistry: () => apiRequest<{ tool_count: number; tools: any[] }>('/api/tools/registry'),
  listInvestigations: (limit: number = 50) =>
    apiRequest<{ investigations: InvestigationSummary[]; auth_note: string }>(`/api/investigations?limit=${limit}`),
  getInvestigation: (id: string) => apiRequest<any>(`/api/investigations/${encodeURIComponent(id)}`),
  getPlan: (id: string) => apiRequest<any>(`/api/investigations/${encodeURIComponent(id)}/plan`),
  getTrace: (id: string) => apiRequest<any>(`/api/investigations/${encodeURIComponent(id)}/trace`),
  getEvidence: (id: string) => apiRequest<any>(`/api/investigations/${encodeURIComponent(id)}/evidence`),
  startInvestigation: (payload: {
    objective: string;
    events?: any[];
    raw_log_lines?: string[];
    flow_records?: any[];
    asset_importance?: string;
    is_demo?: boolean;
    enable_interrupt?: boolean;
  }) => apiRequest<any>('/api/investigations/start', { method: 'POST', body: JSON.stringify(payload) }),
  resumeInvestigation: (id: string, payload: { decision: 'Approved' | 'Rejected' | 'Cancelled'; comments?: string }) =>
    apiRequest<any>(`/api/investigations/${encodeURIComponent(id)}/resume`, {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  cancelInvestigation: (id: string) =>
    apiRequest<any>(`/api/investigations/${encodeURIComponent(id)}/cancel`, { method: 'POST' }),
};
