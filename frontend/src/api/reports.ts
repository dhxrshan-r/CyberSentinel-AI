import { apiDownloadBlob, apiRequest, getStoredToken } from './client';

export const reportsApi = {
  catalog: () => apiRequest<{ artifact_reports: any[]; investigations: any[]; legacy_incidents: any[] }>('/api/reports/catalog'),
  getArtifactText: async (filename: string) => {
    const token = getStoredToken();
    const headers = new Headers();
    if (token) headers.set('Authorization', `Bearer ${token}`);
    const res = await fetch(`/api/reports/artifact/${encodeURIComponent(filename)}`, {
      headers,
      credentials: 'include',
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    return await res.text();
  },
  downloadLegacyIncidentPdf: (incidentId: string) => apiDownloadBlob(`/api/incidents/${encodeURIComponent(incidentId)}/report`),
  downloadInvestigationPdf: (investigationId: string) =>
    apiDownloadBlob(`/api/investigations/${encodeURIComponent(investigationId)}/report`),
};
