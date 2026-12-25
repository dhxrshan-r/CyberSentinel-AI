import { apiRequest, setStoredToken } from './client';
import type { AuthStatus, Role } from '../types/siem';

export const authApi = {
  status: () => apiRequest<AuthStatus>('/api/auth/status'),
  bootstrap: (username: string, password: string) =>
    apiRequest<{ ok: boolean; username: string; role: Role }>('/api/auth/bootstrap', {
      method: 'POST',
      body: JSON.stringify({ username, password }),
    }),
  login: async (username: string, password: string) => {
    const res = await apiRequest<{
      access_token: string;
      username: string;
      role: Role;
      expires_at: string;
    }>('/api/auth/login', {
      method: 'POST',
      body: JSON.stringify({ username, password }),
    });
    setStoredToken(res.access_token);
    return res;
  },
  logout: async () => {
    try {
      await apiRequest('/api/auth/logout', { method: 'POST' });
    } finally {
      setStoredToken(null);
    }
  },
  listUsers: () =>
    apiRequest<{ users: Array<{ username: string; role: Role; is_active: number; created_at: string }> }>('/api/auth/users'),
  createUser: (username: string, password: string, role: Role) =>
    apiRequest<{ username: string; role: Role; created_at: string }>('/api/auth/users', {
      method: 'POST',
      body: JSON.stringify({ username, password, role }),
    }),
};
