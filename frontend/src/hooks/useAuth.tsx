import React, { createContext, useCallback, useContext, useEffect, useState } from 'react';
import { useQueryClient } from '@tanstack/react-query';
import { authApi } from '../api/auth';
import { setStoredToken } from '../api/client';
import type { AuthStatus, AuthUser } from '../types/siem';

interface AuthContextValue {
  status: AuthStatus | null;
  user: AuthUser | null;
  loading: boolean;
  refreshAuth: () => Promise<void>;
  login: (username: string, password: string) => Promise<void>;
  bootstrap: (username: string, password: string) => Promise<void>;
  logout: () => Promise<void>;
  sessionExpired: boolean;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const qc = useQueryClient();
  const [status, setStatus] = useState<AuthStatus | null>(null);
  const [loading, setLoading] = useState(true);
  const [sessionExpired, setSessionExpired] = useState(false);

  const refreshAuth = useCallback(async () => {
    try {
      const s = await authApi.status();
      setStatus(s);
    } catch {
      setStatus({ users_initialized: false, authenticated: false, user: null, roles_supported: ['Administrator', 'Security Analyst', 'Viewer'] });
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    refreshAuth();
    const onUnauth = () => {
      setSessionExpired(true);
      qc.clear();
      refreshAuth();
    };
    window.addEventListener('cybersentinel:unauthorized', onUnauth);
    return () => window.removeEventListener('cybersentinel:unauthorized', onUnauth);
  }, [qc, refreshAuth]);

  const login = useCallback(async (username: string, password: string) => {
    await authApi.login(username, password);
    setSessionExpired(false);
    qc.clear();
    await refreshAuth();
  }, [qc, refreshAuth]);

  const bootstrap = useCallback(async (username: string, password: string) => {
    await authApi.bootstrap(username, password);
    await authApi.login(username, password);
    setSessionExpired(false);
    qc.clear();
    await refreshAuth();
  }, [qc, refreshAuth]);

  const logout = useCallback(async () => {
    await authApi.logout();
    setStoredToken(null);
    qc.clear();
    await refreshAuth();
  }, [qc, refreshAuth]);

  return (
    <AuthContext.Provider value={{ status, user: status?.user || null, loading, refreshAuth, login, bootstrap, logout, sessionExpired }}>
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error('useAuth must be used inside AuthProvider');
  return ctx;
}
