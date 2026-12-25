import React, { Suspense, lazy } from 'react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import { AppShell } from './components/layout/AppShell';
import { AuthProvider, useAuth } from './hooks/useAuth';
import { DashboardPage } from './pages/Dashboard';

const LogsEventsPage = lazy(() => import('./pages/LogsEvents').then((m) => ({ default: m.LogsEventsPage })));
const ThreatsPage = lazy(() => import('./pages/Threats').then((m) => ({ default: m.ThreatsPage })));
const AgentOperationsPage = lazy(() => import('./pages/AgentOperations').then((m) => ({ default: m.AgentOperationsPage })));
const IntelligencePage = lazy(() => import('./pages/Intelligence').then((m) => ({ default: m.IntelligencePage })));
const ReportsPage = lazy(() => import('./pages/Reports').then((m) => ({ default: m.ReportsPage })));
const SettingsPage = lazy(() => import('./pages/Settings').then((m) => ({ default: m.SettingsPage })));
const LoginPage = lazy(() => import('./pages/Login').then((m) => ({ default: m.LoginPage })));

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      staleTime: 10000,
      retry: 1,
      refetchOnWindowFocus: false,
    },
  },
});

function RouteFallback() {
  return (
    <div className="min-h-[320px] bg-[#20232B] flex items-center justify-center text-[13px] text-[#BFC2CA]">
      Loading CyberSentinel SIEM view...
    </div>
  );
}

function ProtectedRoute({ children }: { children: React.ReactElement }) {
  const { status, loading } = useAuth();
  if (loading) {
    return (
      <div className="min-h-screen bg-[#20232B] flex items-center justify-center text-[13px] text-[#BFC2CA]">
        Loading CyberSentinel AI Security Console...
      </div>
    );
  }
  if (status && status.users_initialized && !status.authenticated) {
    return <Navigate to="/login" replace />;
  }
  if (status && !status.users_initialized) {
    return <Navigate to="/login" replace />;
  }
  return children;
}

export function AppRoutes() {
  return (
    <Suspense fallback={<RouteFallback />}>
      <Routes>
        <Route path="/login" element={<LoginPage />} />
        <Route
          path="/"
          element={
            <ProtectedRoute>
              <AppShell />
            </ProtectedRoute>
          }
        >
          <Route index element={<DashboardPage />} />
          <Route path="logs" element={<LogsEventsPage />} />
          <Route path="threats" element={<ThreatsPage />} />
          <Route path="agents" element={<AgentOperationsPage />} />
          <Route path="intelligence" element={<IntelligencePage />} />
          <Route path="reports" element={<ReportsPage />} />
          <Route path="settings" element={<SettingsPage />} />
        </Route>
        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </Suspense>
  );
}

export default function App() {
  return (
    <QueryClientProvider client={queryClient}>
      <AuthProvider>
        <BrowserRouter>
          <AppRoutes />
        </BrowserRouter>
      </AuthProvider>
    </QueryClientProvider>
  );
}
