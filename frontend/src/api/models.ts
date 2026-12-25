import { apiRequest } from './client';

export const modelsApi = {
  datasetsStatus: () => apiRequest<any>('/api/datasets/status'),
  status: () => apiRequest<any>('/api/models/status'),
  metrics: () => apiRequest<any>('/api/models/metrics'),
  generalization: () => apiRequest<any>('/api/models/generalization'),
  registry: () => apiRequest<any>('/api/models/registry'),
  calibration: () => apiRequest<any>('/api/models/calibration'),
  promote: (modelVersion: string, force = false) =>
    apiRequest<any>(`/api/models/${encodeURIComponent(modelVersion)}/promote`, {
      method: 'POST',
      body: JSON.stringify({ force }),
    }),
  rollback: () => apiRequest<any>('/api/models/rollback', { method: 'POST' }),
  edaPlots: () => apiRequest<{ plots_count: number; plots: Array<{ name: string; url: string }> }>('/api/eda/plots'),
  predict: (records: Array<Record<string, any>>) =>
    apiRequest<any>('/api/models/predict', { method: 'POST', body: JSON.stringify({ records }) }),
  train: (profile: string = 'sample') =>
    apiRequest<any>('/api/models/train', { method: 'POST', body: JSON.stringify({ profile }) }),
  trainingProgress: () => apiRequest<any>('/api/training/progress'),
};
