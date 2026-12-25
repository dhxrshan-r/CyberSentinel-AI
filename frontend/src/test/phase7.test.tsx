import React from 'react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { AppRoutes } from '../App';
import { SeverityCard } from '../components/siem/SeverityCard';
import { AuthProvider } from '../hooks/useAuth';
import { useEventStream } from '../hooks/useEventStream';

function makeQueryClient() {
  return new QueryClient({
    defaultOptions: { queries: { retry: false, staleTime: 0 } },
  });
}

function jsonRes(data: any, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

function installPhase7MockFetch(opts: {
  role?: 'Administrator' | 'Security Analyst' | 'Viewer' | null;
  healthFails?: boolean;
  onPromote?: (ver: string) => void;
  onRollback?: () => void;
  onCancelJob?: (id: string) => void;
  onAuditQuery?: (url: string) => void;
  onLogout?: () => void;
} = {}) {
  const {
    role = 'Administrator',
    healthFails = false,
    onPromote,
    onRollback,
    onCancelJob,
    onAuditQuery,
    onLogout,
  } = opts;

  let isAuthed = Boolean(role);

  const mockFetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = typeof input === 'string' ? input : input.toString();
    const method = (init?.method || 'GET').toUpperCase();

    if (url.startsWith('/api/auth/status')) {
      if (!isAuthed) {
        return jsonRes({ users_initialized: true, authenticated: false, user: null, roles_supported: ['Administrator', 'Security Analyst', 'Viewer'] });
      }
      return jsonRes({ users_initialized: true, authenticated: true, user: { username: 'test_admin_user_fixture', role: role || 'Administrator' }, roles_supported: ['Administrator', 'Security Analyst', 'Viewer'] });
    }
    if (url.startsWith('/api/auth/login') && method === 'POST') {
      isAuthed = true;
      return jsonRes({ access_token: 'test-only-access-token-not-real', csrf_token: 'test-only-csrf-token-not-real', username: 'test_admin_user_fixture', role: 'Administrator' });
    }
    if (url.startsWith('/api/auth/logout') && method === 'POST') {
      isAuthed = false;
      onLogout?.();
      return jsonRes({ ok: true });
    }
    if (url.startsWith('/api/auth/users')) {
      return jsonRes({ users: [{ username: 'test_admin_user_fixture', role: 'Administrator', is_active: 1, created_at: '2026-12-18T00:00:00Z' }] });
    }
    if (url.startsWith('/api/dashboard/summary')) {
      return jsonRes({
        range: '24h',
        severity_counts: { Critical: 1, High: 0, Medium: 0, Low: 0 },
        total_alerts: 1,
        alerts_over_time: [],
        top_offenses: [],
        recent_incidents: [],
        active_alerts: [],
        monitoring_status: 'stopped',
        llm_status: { provider: 'gemini', model: 'gemini-3.5-flash-lite', api_key_configured: true },
        provenance: { active_mode: 'DEMO', modes_present: ['DEMO'] },
      });
    }
    if (url.startsWith('/api/events')) return jsonRes({ events: [], total: 0 });
    if (url.startsWith('/api/alerts')) return jsonRes({ count: 0, alerts: [] });
    if (url.startsWith('/api/monitoring/status')) return jsonRes({ monitoring: { enabled: false, status: 'stopped' }, queue: { queue_depth: 0 }, scheduler: {} });
    if (url.startsWith('/api/monitoring/sources')) return jsonRes({ authorized_channels: ['Application', 'System'] });
    if (url.startsWith('/api/llm/status')) return jsonRes({ provider: 'gemini', model: 'gemini-3.5-flash-lite', api_key_configured: true, status_note: 'Configured' });
    if (url.startsWith('/api/logs/agents')) return jsonRes({ logs: [] });
    if (url.startsWith('/api/system/health')) {
      if (healthFails) return jsonRes({ detail: 'Health probe timeout' }, 503);
      return jsonRes({
        status: 'healthy',
        subsystems: {
          database: { status: 'healthy', journal_mode: 'wal', size_mb: 50.1 },
          vector_db: { status: 'healthy', total_documents: 3199 },
          ml_models: { status: 'healthy', active_version: 'cicids2018-xgboost-v2.0-202612171641' },
          llm_provider: { status: 'healthy', provider: 'gemini', model: 'gemini-3.5-flash-lite', circuit_breaker: { state: 'CLOSED' } },
          monitoring_queue: { status: 'healthy', queue_depth: 0 },
          disk_space: { status: 'healthy', free_gb: 24.5, used_percent: 62.0 },
        },
      });
    }
    if (url.startsWith('/api/system/readiness')) return jsonRes({ ready: !healthFails, status: healthFails ? 'not_ready' : 'ready' });
    if (url.startsWith('/api/system/performance')) {
      return jsonRes({
        uptime_seconds: 120.5,
        http: { p50_ms: 4.2, p95_ms: 15.8 },
        caches: {
          rag_multi_level_cache: { overall_hit_rate: 0.75, kb_version: 5 },
          llm_execution_cache: { entries: 4, hits: 3, misses: 1 },
        },
        process: { rss_mb: 240.5, cpu_pct: 4.2 },
      });
    }
    if (url.startsWith('/api/system/database/status')) {
      return jsonRes({ pragmas: { journal_mode: 'wal' }, table_count: 20, index_count: 25, quick_check: 'ok', migrations: [{ version: '001' }] });
    }
    if (url.match(/\/api\/jobs\/[^/]+\/cancel/) && method === 'POST') {
      const id = url.split('/')[3];
      onCancelJob?.(id);
      return jsonRes({ job_id: id, status: 'cancelled' });
    }
    if (url.startsWith('/api/jobs')) {
      return jsonRes({
        count: 1,
        jobs: [
          { job_id: 'job_sync_101', job_type: 'knowledge_sync', status: 'running', progress_percent: 45, updated_at: '2026-12-22T01:00:00Z' },
        ],
      });
    }
    if (url.startsWith('/api/security/audit')) {
      onAuditQuery?.(url);
      return jsonRes({
        total: 2,
        items: [
          { id: 1, ts: '2026-12-22T01:00:00Z', event_type: 'rbac_denied', actor: 'viewer1', role: 'Viewer', method: 'POST', endpoint: '/api/models/rollback', status_code: 403, outcome: 'denied' },
          { id: 2, ts: '2026-12-22T01:01:00Z', event_type: 'auth_login_success', actor: 'test_admin_user_fixture', role: 'Administrator', method: 'POST', endpoint: '/api/auth/login', status_code: 200, outcome: 'success' },
        ],
      });
    }
    if (url.startsWith('/api/models/registry')) {
      return jsonRes({
        active_version: 'cicids2018-xgboost-v2.0-202612171641',
        rollback_version: 'cand-histgb-v2.1',
        rollback_available: true,
        total_registered_versions: 2,
        versions: [
          {
            model_version: 'cicids2018-xgboost-v2.0-202612171641',
            algorithm: 'xgboost',
            dataset: 'cicids2018',
            calibrated: false,
            calibration_method: 'none',
            promotion_status: 'active',
            integrity: { ok: true, mismatches: [] },
            promotion_eligibility: { passed: true, reasons: [] },
          },
          {
            model_version: 'cand-histgb-v2.1',
            algorithm: 'hist_gradient_boosting',
            dataset: 'cicids2018',
            calibrated: true,
            calibration_method: 'isotonic',
            promotion_status: 'rollback_candidate',
            integrity: { ok: true, mismatches: [] },
            promotion_eligibility: { passed: true, reasons: [] },
          },
        ],
      });
    }
    if (url.startsWith('/api/models/calibration')) {
      return jsonRes({
        available: true,
        stratified_holdout: {
          uncalibrated_raw_xgb: { brier_score: 0.0, ece: 0.00018, log_loss: 0.00018 },
          isotonic_calibrated_engineered_xgb: { brier_score: 0.00041, ece: 0.0009, log_loss: 0.0031 },
        },
      });
    }
    if (url.match(/\/api\/models\/[^/]+\/promote/) && method === 'POST') {
      if (role !== 'Administrator') return jsonRes({ detail: 'Forbidden' }, 403);
      const ver = url.split('/')[3];
      onPromote?.(ver);
      return jsonRes({ ok: true, active_version: ver, rollback_version: 'cicids2018-xgboost-v2.0-202612171641' });
    }
    if (url.startsWith('/api/models/rollback') && method === 'POST') {
      if (role !== 'Administrator') return jsonRes({ detail: 'Forbidden' }, 403);
      onRollback?.();
      return jsonRes({ ok: true, active_version: 'cand-histgb-v2.1' });
    }
    if (url.startsWith('/api/models/status')) return jsonRes({ best_model: 'xgboost', active_dataset: 'cicids2018', model_version: 'cicids2018-xgboost-v2.0-202612171641' });
    if (url.startsWith('/api/models/metrics')) return jsonRes({ evaluation: { best_model: 'xgboost', models: { xgboost: { test_metrics: { accuracy: 0.999 } } } } });
    if (url.startsWith('/api/models/generalization')) {
      return jsonRes({
        dataset_limitations: ['CICIDS2017 unavailable automatically.', 'UNSW-NB15 returned HTTP 503.'],
        phase7_ml_generalization: {
          deduplicated_rows: 33844,
          feature_shortcut_audit: { shortcut_risk_columns: ['dst_port'] },
          splits_summary: {
            chronological_holdout: {
              engineered_no_port: { binary_metrics: { accuracy: 0.998, benign_fpr: 0.001 }, multiclass_shared_metrics: { f1_macro: 0.81 } },
            },
          },
        },
        phase7_unknown_threat: {
          leave_one_capture_day_out: {
            'Friday-02-03-2018': { excluded_attacks: ['Botnet'], engineered_fixed_fpr: { fpr_5pct: { unknown_threat_recall: 0.8531, measured_benign_fpr: 0.1869, fnr: 0.1469 } } },
          },
        },
        phase7_rag_performance: {
          frozen_phase7_set_cold_uncached: { mean_latency_ms: 108.87, recall_at_k: 1.0, mrr: 0.9, citation_correctness: 1.0, insufficient_evidence_handling: 1.0 },
          frozen_phase7_set_warm_cached: { mean_latency_ms: 15.99 },
          index_status: { kb_version: 5 },
        },
      });
    }
    if (url.startsWith('/api/eda/plots')) return jsonRes({ plots_count: 0, plots: [] });
    if (url.startsWith('/api/knowledge/collections')) return jsonRes({ total_documents: 3199, collections: { mitre_attack: 750 } });
    if (url.startsWith('/api/knowledge/sources')) return jsonRes({ sources: [] });
    if (url.startsWith('/api/knowledge/sync/progress')) return jsonRes({ status: 'idle', progress_percent: 0 });
    if (url.startsWith('/api/agents/status')) {
      return jsonRes({
        execution_mode: 'llm_agentic',
        agents: [{ name: 'Supervisor Agent', status: 'available', role: 'Planner', sources: ['All'] }],
        provider_circuit_breaker: { state: 'CLOSED', consecutive_failures: 0 },
        llm_cache: { entries: 2, hits: 3, misses: 1 },
        recent_performance: [
          { investigation_id: 'inv_llm_1', execution_mode: 'llm_agentic', total_duration_ms: 9095.3, llm_latency_ms: 4120.0, llm_call_count: 2, llm_cache_hits: 0, fallback_count: 0, retry_count: 0 },
          { investigation_id: 'inv_fb_2', execution_mode: 'deterministic_fallback', total_duration_ms: 5133.9, llm_latency_ms: 0.0, llm_call_count: 0, llm_cache_hits: 0, fallback_count: 1, retry_count: 0 },
        ],
        recent_executions: [],
      });
    }
    if (url.startsWith('/api/tools/registry')) return jsonRes({ tool_count: 15, tools: [] });
    if (url.startsWith('/api/investigations')) return jsonRes({ investigations: [] });
    if (url.startsWith('/api/reports/catalog')) return jsonRes({ artifact_reports: [], investigations: [], legacy_incidents: [] });
    return jsonRes({});
  });

  vi.stubGlobal('fetch', mockFetch);
  return mockFetch;
}

function renderWithQc(route: string, qc?: QueryClient) {
  const client = qc || makeQueryClient();
  const res = render(
    <QueryClientProvider client={client}>
      <AuthProvider>
        <MemoryRouter initialEntries={[route]}>
          <AppRoutes />
        </MemoryRouter>
      </AuthProvider>
    </QueryClientProvider>,
  );
  return { ...res, qc: client };
}

describe('CyberSentinel AI Phase 7 Final Integration Frontend Tests', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
    localStorage.clear();
  });

  it('09. signs in via Login form and reaches authenticated Dashboard', async () => {
    installPhase7MockFetch({ role: null });
    renderWithQc('/login');
    fireEvent.change(await screen.findByLabelText(/^Username$/i, {}, { timeout: 4000 }), { target: { value: 'test_admin_user_fixture' } });
    fireEvent.change(screen.getByLabelText(/^Password$/i), { target: { value: 'TEST_ONLY_PASSWORD_NOT_REAL' } });
    fireEvent.click(screen.getByRole('button', { name: /^Sign In$/i }));
    expect(await screen.findByText(/Active Alerts/i, {}, { timeout: 4000 })).toBeInTheDocument();
  }, 15000);

  it('10. logs out cleanly, invokes backend logout, and clears React Query cache', async () => {
    const onLogout = vi.fn();
    installPhase7MockFetch({ role: 'Administrator', onLogout });
    const qc = makeQueryClient();
    const clearSpy = vi.spyOn(qc, 'clear');
    renderWithQc('/settings', qc);

    const logoutBtn = await screen.findByLabelText(/Sign out/i, {}, { timeout: 5000 });
    fireEvent.click(logoutBtn);
    await waitFor(() => expect(onLogout).toHaveBeenCalled());
    expect(clearSpy).toHaveBeenCalled();
  });

  it('11. renders System Health metrics and Background Jobs with Admin cancellation', async () => {
    const onCancelJob = vi.fn();
    installPhase7MockFetch({ role: 'Administrator', onCancelJob });
    renderWithQc('/settings');

    fireEvent.click(await screen.findByRole('button', { name: /System Health/i }));
    expect(await screen.findByText(/3199 docs/i)).toBeInTheDocument();
    expect(screen.getByText(/job_sync_101/i)).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: /^Cancel$/i }));
    await waitFor(() => expect(onCancelJob).toHaveBeenCalledWith('job_sync_101'));
  });

  it('12. displays explicit error and N/A fallbacks when System Health fails instead of fake green state', async () => {
    installPhase7MockFetch({ role: 'Administrator', healthFails: true });
    renderWithQc('/settings');

    fireEvent.click(await screen.findByRole('button', { name: /System Health/i }));
    expect(await screen.findByText(/System health endpoint unavailable/i)).toBeInTheDocument();
    expect(screen.getAllByText('N/A').length).toBeGreaterThanOrEqual(2);
  });

  it('13. filters persistent Security Audit Logs for Administrator and restricts Viewer', async () => {
    const onAuditQuery = vi.fn();
    installPhase7MockFetch({ role: 'Administrator', onAuditQuery });
    renderWithQc('/settings');

    fireEvent.click(await screen.findByRole('button', { name: /Audit Logs/i }));
    expect(await screen.findByText(/rbac_denied/i)).toBeInTheDocument();
    const sel = screen.getByLabelText(/Audit Outcome Filter/i);
    fireEvent.change(sel, { target: { value: 'denied' } });
    await waitFor(() => expect(onAuditQuery.mock.calls.some(([u]) => String(u).includes('outcome=denied'))).toBe(true));

    // Verify Viewer cannot view persistent security audit table
    cleanup();
    installPhase7MockFetch({ role: 'Viewer' });
    renderWithQc('/settings');
    fireEvent.click(await screen.findByRole('button', { name: /Audit Logs/i }, { timeout: 5000 }));
    expect(await screen.findByText(/Administrator role required to inspect persistent security audit records/i)).toBeInTheDocument();
  });

  it('14. displays Model Registry, Calibration metrics, and Admin Promote/Rollback actions', async () => {
    const onPromote = vi.fn();
    const onRollback = vi.fn();
    installPhase7MockFetch({ role: 'Administrator', onPromote, onRollback });
    renderWithQc('/intelligence');

    fireEvent.click(await screen.findByRole('button', { name: /Model Analytics/i }, { timeout: 5000 }));
    expect(await screen.findByText(/Model Registry & Promotion Governance/i)).toBeInTheDocument();
    expect(screen.getAllByText(/cand-histgb-v2\.1/i).length).toBeGreaterThanOrEqual(1);
    expect(screen.getByText(/Probability Calibration Evaluation/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /^Promote$/i }));
    await waitFor(() => expect(onPromote).toHaveBeenCalledWith('cand-histgb-v2.1'));

    fireEvent.click(screen.getByRole('button', { name: /Rollback Model/i }));
    await waitFor(() => expect(onRollback).toHaveBeenCalled());
  });

  it('15. hides Model Registry promote/rollback controls for non-Administrator roles', async () => {
    installPhase7MockFetch({ role: 'Security Analyst' });
    renderWithQc('/intelligence');

    fireEvent.click(await screen.findByRole('button', { name: /Model Analytics/i }, { timeout: 5000 }));
    expect(await screen.findByText(/Administrator role required for promotion/i)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /^Promote$/i })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Rollback Model/i })).not.toBeInTheDocument();
  });

  it('16. renders Phase 7 ML Generalization splits, LODO metrics, dataset limitations, and RAG performance', async () => {
    installPhase7MockFetch({ role: 'Viewer' });
    renderWithQc('/intelligence');

    fireEvent.click(await screen.findByRole('button', { name: /Model Generalization/i }));
    expect(await screen.findByText(/Phase 7 Generalization Splits & Shortcut Audit/i)).toBeInTheDocument();
    expect(screen.getByText(/CICIDS2017 unavailable automatically/i)).toBeInTheDocument();
    expect(screen.getByText(/Unknown Recall @5% val FPR: 0\.8531/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /RAG Evaluation/i }));
    expect(await screen.findByText(/108\.87 ms/i)).toBeInTheDocument();
    expect(screen.getByText(/15\.99 ms/i)).toBeInTheDocument();
    expect(screen.getByText(/kb_v5/i)).toBeInTheDocument();
  });

  it('17. displays AI Agents telemetry distinguishing llm_agentic vs deterministic_fallback', async () => {
    installPhase7MockFetch({ role: 'Security Analyst' });
    renderWithQc('/agents');

    fireEvent.click(await screen.findByRole('button', { name: /Execution History/i }));
    expect(await screen.findByText(/Investigation Latency & LLM Execution Telemetry/i)).toBeInTheDocument();
    expect(screen.getByText(/75\.0% \(2 cached\)/i)).toBeInTheDocument();
    expect(screen.getByText(/N\/A \(fallback\)/i)).toBeInTheDocument();
  });

  it('18. resolves lazy-loaded Reports route cleanly via Suspense', async () => {
    installPhase7MockFetch({ role: 'Viewer' });
    renderWithQc('/reports');
    expect(await screen.findByText(/Security & Compliance Reports/i, {}, { timeout: 5000 })).toBeInTheDocument();
  });

  it('19. renders SeverityCard KPI counts and supports accessible toggle interaction', () => {
    const onClick = vi.fn();
    render(<SeverityCard severity="Critical" count={7} selected={true} onClick={onClick} />);
    const btn = screen.getByRole('button', { name: /Critical Alerts/i });
    expect(btn).toHaveAttribute('aria-pressed', 'true');
    expect(screen.getByText('7')).toBeInTheDocument();
    fireEvent.click(btn);
    expect(onClick).toHaveBeenCalledTimes(1);
  });

  it('20. deduplicates duplicate SSE event IDs and handles exponential backoff reconnects', () => {
    vi.useFakeTimers();
    const instances: any[] = [];
    class FakeES {
      onopen: any = null;
      onmessage: any = null;
      onerror: any = null;
      close = vi.fn();
      constructor(public url: string) {
        instances.push(this);
      }
    }
    vi.stubGlobal('EventSource', FakeES);

    const received: string[] = [];
    function StreamHarness() {
      const { streamMode } = useEventStream(true, (p) => received.push(p.event_id));
      return <div data-testid="mode">{streamMode}</div>;
    }

    render(<StreamHarness />);
    expect(instances.length).toBe(1);
    act(() => {
      instances[0].onopen?.();
    });
    expect(screen.getByTestId('mode')).toHaveTextContent('streaming');

    act(() => {
      instances[0].onmessage?.({ data: JSON.stringify({ event_id: 'dup-1' }) });
      instances[0].onmessage?.({ data: JSON.stringify({ event_id: 'dup-1' }) });
      instances[0].onmessage?.({ data: JSON.stringify({ event_id: 'uniq-2' }) });
    });
    expect(received).toEqual(['dup-1', 'uniq-2']);

    act(() => {
      instances[0].onerror?.();
    });
    expect(screen.getByTestId('mode')).toHaveTextContent('reconnecting');
    act(() => {
      vi.advanceTimersByTime(1600);
    });
    expect(instances.length).toBe(2);
    vi.useRealTimers();
  });

  it('21. surfaces 403 error message when unauthorized promote call fails', async () => {
    installPhase7MockFetch({ role: 'Administrator' });
    // Override fetch cleanly for a failing 403 promote response to test error display
    const origFetch = globalThis.fetch;
    vi.stubGlobal('fetch', async (input: RequestInfo | URL, init?: RequestInit) => {
      const u = typeof input === 'string' ? input : input.toString();
      if (u.includes('/promote')) return jsonRes({ detail: 'Forbidden: Administrator only' }, 403);
      return origFetch(input, init);
    });
    renderWithQc('/intelligence');
    fireEvent.click(await screen.findByRole('button', { name: /Model Analytics/i }, { timeout: 5000 }));
    fireEvent.click(await screen.findByRole('button', { name: /^Promote$/i }));
    expect(await screen.findByText(/Forbidden: Administrator only/i)).toBeInTheDocument();
  });

  it('22. triggers knowledge search and incremental sync from Intelligence tab', async () => {
    const syncHit = vi.fn();
    installPhase7MockFetch({ role: 'Administrator' });
    const origFetch = globalThis.fetch;
    vi.stubGlobal('fetch', async (input: RequestInfo | URL, init?: RequestInit) => {
      const u = typeof input === 'string' ? input : input.toString();
      if (u.startsWith('/api/knowledge/search')) {
        return jsonRes({ total_hits: 1, latency_ms: 14.2, insufficient_evidence: false, results: [{ doc_id: 'CVE-2021-44228', title: 'Log4j2 RCE', collection: 'vulnerability_intelligence', snippet: 'Upgrade to 2.17.1', rrf_score: 0.91 }] });
      }
      if (u.startsWith('/api/knowledge/sync') && init?.method === 'POST') {
        syncHit();
        return jsonRes({ job_id: 'job_kb_1', status: 'running', message: 'Sync queued' });
      }
      return origFetch(input, init);
    });
    renderWithQc('/intelligence');
    fireEvent.click(await screen.findByRole('button', { name: /Retrieve Evidence/i }, { timeout: 5000 }));
    expect(await screen.findByText(/Log4j2 RCE/i)).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: /Sync Sources/i }));
    await waitFor(() => expect(syncHit).toHaveBeenCalled());
  });

  it('23. toggles responsive mobile navigation drawer cleanly', async () => {
    installPhase7MockFetch({ role: 'Administrator' });
    renderWithQc('/');
    const menuBtn = await screen.findByRole('button', { name: /Toggle Menu/i });
    fireEvent.click(menuBtn);
    expect(screen.getAllByText(/Intelligence/i).length).toBeGreaterThanOrEqual(2);
  });

  it('24. handles 401 unauthorized event by marking sessionExpired and redirecting to Login', async () => {
    installPhase7MockFetch({ role: 'Administrator' });
    renderWithQc('/');
    await screen.findByText(/Active Alerts/i);
    // Simulate expired session fetch returning 401 -> api/client emits cybersentinel:unauthorized
    installPhase7MockFetch({ role: null });
    act(() => {
      window.dispatchEvent(new CustomEvent('cybersentinel:unauthorized'));
    });
    expect(await screen.findByText(/Your session expired or requires authentication/i, {}, { timeout: 5000 })).toBeInTheDocument();
  });

  it('25. renders Threats page with empty states safely when no active incidents exist', async () => {
    installPhase7MockFetch({ role: 'Security Analyst' });
    renderWithQc('/threats');
    expect(await screen.findByText(/Threats, Correlations & Human Approval Gateway/i, {}, { timeout: 5000 })).toBeInTheDocument();
  });

  it('26. renders Agent Operations Overview with LLM status and approval toggle', async () => {
    installPhase7MockFetch({ role: 'Security Analyst' });
    renderWithQc('/agents');
    expect(await screen.findByText(/Agent Operations Centre/i, {}, { timeout: 5000 })).toBeInTheDocument();
    expect(await screen.findByText(/Supervisor Agent/i, {}, { timeout: 5000 })).toBeInTheDocument();
  });
});
