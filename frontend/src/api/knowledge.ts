import { apiRequest } from './client';

export const knowledgeApi = {
  status: () => apiRequest<any>('/api/knowledge/status'),
  collections: () => apiRequest<any>('/api/knowledge/collections'),
  sources: () => apiRequest<any>('/api/knowledge/sources'),
  search: (payload: { query: string; collections?: string[]; top_k?: number; mode?: string; similarity_threshold?: number }) =>
    apiRequest<any>('/api/knowledge/search', { method: 'POST', body: JSON.stringify(payload) }),
  sync: (profile: string = 'sample', reindex: boolean = true) =>
    apiRequest<any>('/api/knowledge/sync', { method: 'POST', body: JSON.stringify({ profile, reindex }) }),
  reindex: (rebuild: boolean = false) =>
    apiRequest<any>('/api/knowledge/reindex', { method: 'POST', body: JSON.stringify({ rebuild }) }),
  syncProgress: () => apiRequest<any>('/api/knowledge/sync/progress'),
};
