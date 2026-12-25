import { apiRequest } from './client';
import type { ApprovalItem } from '../types/siem';

export const incidentsApi = {
  alerts: (params: { severity?: string; acknowledgement_status?: string; limit?: number } = {}) => {
    const qs = new URLSearchParams();
    if (params.severity) qs.set('severity', params.severity);
    if (params.acknowledgement_status) qs.set('acknowledgement_status', params.acknowledgement_status);
    if (params.limit) qs.set('limit', String(params.limit));
    return apiRequest<{ count: number; alerts: any[] }>(`/api/alerts?${qs.toString()}`);
  },
  acknowledgeAlert: (alertId: string, comment: string = '') =>
    apiRequest<any>(`/api/alerts/${encodeURIComponent(alertId)}/acknowledge`, {
      method: 'POST',
      body: JSON.stringify({ comment }),
    }),
  legacyIncidents: () => apiRequest<{ events: number; incidents: any[] }>('/api/incidents'),
  legacyEvidence: (incidentId: string) => apiRequest<any>(`/api/incidents/${encodeURIComponent(incidentId)}/evidence`),
  legacyDecision: (incidentId: string, action: 'Approved' | 'Rejected') =>
    apiRequest<any>(`/api/incidents/${encodeURIComponent(incidentId)}/decision`, {
      method: 'POST',
      body: JSON.stringify({ action }),
    }),
  updateCorrelatedLifecycle: (incidentId: string, lifecycle_status: string) =>
    apiRequest<any>(`/api/correlated-incidents/${encodeURIComponent(incidentId)}/lifecycle`, {
      method: 'POST',
      body: JSON.stringify({ lifecycle_status }),
    }),
  approvals: (status?: string) =>
    apiRequest<{ count: number; approvals: ApprovalItem[]; auth_note: string }>(
      status ? `/api/approvals?status=${encodeURIComponent(status)}` : '/api/approvals',
    ),
  decideApproval: (approvalId: string, payload: { decision: 'Approved' | 'Rejected' | 'Cancelled'; comments?: string }) =>
    apiRequest<any>(`/api/approvals/${encodeURIComponent(approvalId)}/decision`, {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  loadDemo: () => apiRequest<any>('/api/demo', { method: 'POST' }),
  scanLegacy: () => apiRequest<any>('/api/scan', { method: 'POST' }),
};
