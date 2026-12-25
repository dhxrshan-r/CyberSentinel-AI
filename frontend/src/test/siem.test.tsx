import React from 'react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { AppRoutes } from '../App';
import { AuthProvider } from '../hooks/useAuth';

function makeQueryClient() {
  return new QueryClient({
    defaultOptions: {
      queries: { retry: false, staleTime: 0 },
    },
  });
}

const SAMPLE_SUMMARY = {
  range: '24h',
  severity_counts: { Critical: 1, High: 1, Medium: 1, Low: 0 },
  total_alerts: 3,
  alerts_over_time: [
    { label: '10:00', total: 2, open: 1, Critical: 1, High: 1, Medium: 0, Low: 0 },
  ],
  top_offenses: [
    { category: 'ssh_bruteforce', count: 5, severity: 'Critical' },
    { category: 'unknown_anomaly', count: 2, severity: 'High' },
  ],
  recent_incidents: [
    {
      incident_id: 'CORR-001',
      title: 'SSH Brute Force Campaign',
      severity: 'Critical',
      status: 'Open',
      timestamp: '2026-12-18T10:15:00Z',
      is_demo: true,
    },
  ],
  active_alerts: [
    {
      id: 'ALT-100',
      timestamp: '2026-12-18T10:15:00Z',
      alert_type: 'Repeated SSH Failed Logins',
      severity: 'Critical',
      source: 'OpenSSH',
      status: 'Open',
      acknowledgement_status: 'Unacknowledged',
      incident_id: 'CORR-001',
      approval_required: true,
      kind: 'monitoring_alert',
      evidence_summary: '5 failed SSH logins from 198.51.100.77',
      recommended_action: 'Block offending IP via firewall policy (approval required)',
      is_demo: true,
    },
    {
      id: 'ALT-101',
      timestamp: '2026-12-18T10:10:00Z',
      alert_type: 'Suspicious Port Scan Flow',
      severity: 'High',
      source: 'CSE-CIC-IDS2018',
      status: 'Investigating',
      acknowledgement_status: 'Acknowledged',
      incident_id: 'CORR-002',
      approval_required: false,
      kind: 'monitoring_alert',
      evidence_summary: 'High SYN burst ratio',
      recommended_action: 'Monitor host flows',
      is_demo: true,
    },
  ],
  monitoring_status: 'running',
  queue_depth: 0,
  pending_approvals_count: 1,
  llm_status: {
    provider: 'gemini',
    model: 'gemini-3.5-flash-lite',
    api_key_configured: true,
    status_note: 'Gemini API key configured',
  },
};

function installMockFetch(options: {
  role?: 'Administrator' | 'Security Analyst' | 'Viewer' | null;
  usersInitialized?: boolean;
  onAck?: (id: string) => void;
  onMonStart?: () => void;
  onReplayStart?: () => void;
  onInvStart?: () => void;
  onApprove?: () => void;
  onKnowledgeSearch?: (body: any) => void;
  failSummaryWith401?: boolean;
} = {}) {
  const {
    role = 'Administrator',
    usersInitialized = true,
    onAck,
    onMonStart,
    onReplayStart,
    onInvStart,
    onApprove,
    onKnowledgeSearch,
    failSummaryWith401 = false,
  } = options;

  let currentRole = role;

  const mockFetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = typeof input === 'string' ? input : input.toString();
    const method = (init?.method || 'GET').toUpperCase();

    const jsonRes = (data: any, status = 200) =>
      new Response(JSON.stringify(data), {
        status,
        headers: { 'Content-Type': 'application/json' },
      });

    if (url.startsWith('/api/auth/status')) {
      return jsonRes({
        users_initialized: usersInitialized,
        authenticated: Boolean(currentRole),
        user: currentRole ? { username: 'test_secops_user_fixture', role: currentRole } : null,
        roles_supported: ['Administrator', 'Security Analyst', 'Viewer'],
      });
    }
    if (url.startsWith('/api/auth/login')) {
      currentRole = 'Administrator';
      return jsonRes({ access_token: 'test-only-access-token-not-real', username: 'test_admin_user_fixture', role: 'Administrator', expires_at: '2026-12-19T00:00:00Z' });
    }
    if (url.startsWith('/api/dashboard/summary')) {
      if (failSummaryWith401) {
        currentRole = null;
        return jsonRes({ detail: 'Session expired' }, 401);
      }
      return jsonRes(SAMPLE_SUMMARY);
    }
    if (url.startsWith('/api/events/statistics')) {
      return jsonRes({ total_events: 12, suspicious_events: 4, unknown_anomalies: 1, correlated_incidents: [] });
    }
    if (url.startsWith('/api/events')) {
      return jsonRes({
        count: 2,
        events: [
          {
            event_id: 'EV-1',
            event_timestamp: '2026-12-18T10:15:00Z',
            ingestion_timestamp: '2026-12-18T10:15:01Z',
            event_type: 'auth_failure',
            event_category: 'authentication',
            severity: 'Critical',
            source_name: 'OpenSSH',
            source_type: 'application_log',
            username: 'test_admin_user_fixture',
            source_ip: '198.51.100.77',
            event_message: 'Failed password for test_admin_user_fixture',
            processing_status: 'processed',
            detection_outcome: 'known_suspicious',
            is_demo: false,
            mode: 'LIVE',
          },
          {
            event_id: 'EV-2',
            event_timestamp: '2026-12-18T10:12:00Z',
            ingestion_timestamp: '2026-12-18T10:12:01Z',
            event_type: 'netflow_benign',
            event_category: 'network_flow',
            severity: 'Low',
            source_name: 'CICIDS2018-Replay',
            source_type: 'dataset_replay',
            username: null,
            source_ip: null,
            event_message: 'Benign TLS handshake',
            processing_status: 'processed',
            detection_outcome: 'known_benign',
            is_demo: true,
            mode: 'REPLAY',
          },
        ],
      });
    }
    if (url.match(/\/api\/alerts\/.*\/acknowledge/) && method === 'POST') {
      const id = url.split('/')[3];
      onAck?.(id);
      return jsonRes({ ok: true, alert_id: id, acknowledgement_status: 'Acknowledged' });
    }
    if (url.startsWith('/api/alerts')) {
      return jsonRes({
        count: 1,
        alerts: [
          {
            alert_id: 'ALT-100',
            incident_id: 'CORR-001',
            detection_source: 'Rule Engine',
            severity: 'Critical',
            evidence_summary: '5 failed SSH logins',
            detection_timestamp: '2026-12-18T10:15:00Z',
            investigation_status: 'Open',
            acknowledgement_status: 'Unacknowledged',
            recommended_action: 'Block IP',
            approval_required: true,
          },
        ],
      });
    }
    if (url.startsWith('/api/monitoring/status')) {
      return jsonRes({
        scheduler: { status: 'stopped', interval_seconds: 30, events_collected: 0 },
        queue: { queue_depth: 0, max_queue_size: 1000, succeeded_total: 12, failed_total: 0, mean_processing_latency_ms: 4.2 },
        replay: { status: 'stopped', replayed_count: 0 },
        llm: SAMPLE_SUMMARY.llm_status,
      });
    }
    if (url.startsWith('/api/monitoring/health')) {
      return jsonRes({ healthy: true, collectors: { windows_event_log: 'available', file_collector: 'ready' } });
    }
    if (url.startsWith('/api/monitoring/sources')) {
      return jsonRes({ windows_channels: ['Application', 'System'], replay_datasets: ['demo_csv', 'cicids2018_sample'] });
    }
    if (url.startsWith('/api/monitoring/start') && method === 'POST') {
      onMonStart?.();
      return jsonRes({ status: 'running' });
    }
    if (url.startsWith('/api/replay/start') && method === 'POST') {
      onReplayStart?.();
      return jsonRes({ status: 'running', dataset: 'demo_csv' });
    }
    if (url.startsWith('/api/replay/status')) {
      return jsonRes({ status: 'stopped', available_datasets: ['demo_csv', 'cicids2018_sample'] });
    }
    if (url.startsWith('/api/agents/status')) {
      return jsonRes({
        agents: [
          { name: 'Supervisor Agent', status: 'ready', role: 'Orchestration & planning', sources: ['LangGraph'] },
          { name: 'Log Analysis Agent', status: 'ready', role: 'Log normalization', sources: ['LogHub'] },
        ],
        tool_count: 15,
        execution_mode: 'llm_agentic',
        pending_approvals_count: 1,
        llm: SAMPLE_SUMMARY.llm_status,
      });
    }
    if (url.startsWith('/api/tools/registry')) {
      return jsonRes({
        tool_count: 2,
        tools: [
          { name: 'analyze_security_logs', description: 'Parse security logs', required_permissions: ['read_only'], timeout_seconds: 15, max_retries: 2 },
          { name: 'lookup_cve', description: 'Exact CVE lookup', required_permissions: ['read_only'], timeout_seconds: 10, max_retries: 1 },
        ],
      });
    }
    if (url.startsWith('/api/investigations/start') && method === 'POST') {
      onInvStart?.();
      return jsonRes({ investigation_id: 'INV-900', status: 'queued' });
    }
    if (url.match(/\/api\/investigations\/[^/]+\/plan/)) {
      return jsonRes({
        investigation_id: 'INV-900',
        incident_type: 'authentication',
        execution_path: ['log_analysis_agent', 'threat_detection_agent', 'reporting_agent'],
        investigation_plan: [
          { step: 1, agent: 'log_analysis_agent', status: 'completed' },
          { step: 2, agent: 'threat_detection_agent', status: 'completed' },
          { step: 3, agent: 'reporting_agent', status: 'completed' },
        ],
        plan_revisions: 0,
        routing_reason: 'Authentication failures detected',
      });
    }
    if (url.match(/\/api\/investigations\/[^/]+\/trace/)) {
      return jsonRes({
        investigation_id: 'INV-900',
        execution_mode: 'llm_agentic',
        execution_path: ['log_analysis_agent', 'threat_detection_agent', 'reporting_agent'],
        agent_execution_trace: [
          { agent: 'log_analysis_agent', status: 'completed', duration_ms: 85 },
        ],
        tool_execution_trace: [{ tool: 'analyze_security_logs', status: 'ok', duration_ms: 14 }],
      });
    }
    if (url.match(/\/api\/investigations\/[^/]+\/evidence/)) {
      return jsonRes({
        investigation_id: 'INV-900',
        confirmed_findings: ['SSH brute force confirmed'],
        suspected_findings: [],
        unknown_findings: [],
        evidence_citations: [],
        risk_score: 78,
        risk_severity: 'High',
      });
    }
    if (url.match(/\/api\/investigations\/[^/]+\/report/)) {
      return new Response('%PDF-1.4 mock', { status: 200, headers: { 'Content-Type': 'application/pdf' } });
    }
    if (url.match(/\/api\/investigations\/INV-900$/)) {
      return jsonRes({
        investigation_id: 'INV-900',
        incident_type: 'authentication',
        status: 'completed',
        execution_mode: 'llm_agentic',
      });
    }
    if (url.startsWith('/api/investigations')) {
      return jsonRes({
        investigations: [
          {
            investigation_id: 'INV-900',
            incident_type: 'authentication',
            status: 'completed',
            execution_mode: 'llm_agentic',
            execution_path: ['log_analysis_agent', 'reporting_agent'],
            updated_at: '2026-12-18T10:15:00Z',
          },
        ],
      });
    }
    if (url.match(/\/api\/approvals\/.*\/decision/) && method === 'POST') {
      onApprove?.();
      return jsonRes({ approval_id: 'APR-1', status: 'Approved', executed: false });
    }
    if (url.startsWith('/api/approvals')) {
      return jsonRes({
        approvals: [
          {
            approval_id: 'APR-1',
            investigation_id: 'INV-900',
            incident_id: 'CORR-001',
            recommendation_id: 'REC-1',
            requested_action: 'Block IP 198.51.100.77 on edge firewall',
            evidence: [],
            reason: 'Repeated brute force attempts',
            potential_operational_impact: 'Low impact external IP block',
            status: 'Pending',
            executed: false,
            created_at: '2026-12-18T10:16:00Z',
            expires_at: '2026-12-19T10:16:00Z',
          },
        ],
      });
    }
    if (url.startsWith('/api/knowledge/collections')) {
      return jsonRes({
        embedding_model: 'sentence-transformers/all-MiniLM-L6-v2',
        total_documents: 3199,
        collections: { mitre_attack: 691, vulnerability_intelligence: 1200, cisa_kev: 500, security_policies: 200, detection_rules: 600, historical_incidents: 8 },
      });
    }
    if (url.startsWith('/api/knowledge/sources')) {
      return jsonRes({ sources: [{ id: 'nvd', name: 'NVD CVE Feed', collection: 'vulnerability_intelligence', indexed_documents: 1200, version: '2.0', status: 'ready' }] });
    }
    if (url.startsWith('/api/knowledge/sync/progress')) {
      return jsonRes({ status: 'idle', progress_percent: 0 });
    }
    if (url.startsWith('/api/knowledge/search') && method === 'POST') {
      const parsed = init?.body ? JSON.parse(String(init.body)) : {};
      onKnowledgeSearch?.(parsed);
      return jsonRes({
        ok: true,
        query: parsed.query,
        retrieval_latency_ms: 14.2,
        total_hits: 1,
        insufficient_knowledge: false,
        results: [
          {
            title: 'CVE-2021-44228 Log4Shell',
            collection: 'vulnerability_intelligence',
            cve_id: 'CVE-2021-44228',
            rrf_score: 0.94,
            excerpt: 'Apache Log4j2 JNDI remote code execution vulnerability.',
            source_url: 'https://nvd.nist.gov/vuln/detail/CVE-2021-44228',
          },
        ],
      });
    }
    if (url.startsWith('/api/models/status')) {
      return jsonRes({
        best_model: 'xgboost',
        active_dataset: 'cicids2018',
        model_version: 'v2.1',
        trained_at: '2026-12-17T08:00:00Z',
        selection_rationale: 'Lowest false-positive rate with highest Macro F1',
      });
    }
    if (url.startsWith('/api/models/metrics')) {
      return jsonRes({
        evaluation: {
          best_test_metrics: {
            accuracy: 0.999,
            f1_weighted: 0.9987,
            false_positive_rate: 0.001,
            false_negative_rate: 0.002,
            class_names: ['Benign', 'Attack'],
            confusion_matrix: [[900, 1], [2, 300]],
            feature_importance: { dst_port: 0.42 },
          },
          models: { xgboost: { test_metrics: { accuracy: 0.999, f1_weighted: 0.9987, f1_macro: 0.995, false_positive_rate: 0.001, inference_latency_ms: 0.12 } } },
        },
      });
    }
    if (url.startsWith('/api/models/generalization')) {
      return jsonRes({ ml_generalization_audit: { unseen_capture_day_fnr_min: 0.9837 }, unknown_threat_evaluation: { unknown_recall: 0.72 } });
    }
    if (url.startsWith('/api/eda/plots')) {
      return jsonRes({ plots_count: 1, plots: [{ name: 'class_dist.png', url: '/reports/eda/class_dist.png' }] });
    }
    if (url.startsWith('/api/reports/catalog')) {
      return jsonRes({
        artifact_reports: [{ name: 'phase5_completion_report.md', format: 'md', size_bytes: 4096, modified_at: '2026-12-18T00:00:00Z' }],
        investigations: [{ investigation_id: 'INV-900', incident_type: 'authentication', status: 'completed', execution_mode: 'llm_agentic', updated_at: '2026-12-18T10:15:00Z' }],
        legacy_incidents: [],
      });
    }
    if (url.startsWith('/api/llm/status')) {
      return jsonRes(SAMPLE_SUMMARY.llm_status);
    }
    if (url.startsWith('/api/logs/agents')) {
      return jsonRes({ logs: [] });
    }
    return jsonRes({});
  });

  vi.stubGlobal('fetch', mockFetch);
  return mockFetch;
}

function renderApp(route: string) {
  const qc = makeQueryClient();
  return render(
    <QueryClientProvider client={qc}>
      <AuthProvider>
        <MemoryRouter initialEntries={[route]}>
          <AppRoutes />
        </MemoryRouter>
      </AuthProvider>
    </QueryClientProvider>,
  );
}

describe('CyberSentinel AI Phase 6 SIEM Frontend (Mocked API)', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
    localStorage.clear();
  });

  it('redirects unauthenticated users to login screen with accessible inputs', async () => {
    installMockFetch({ role: null, usersInitialized: true });
    renderApp('/');
    expect(await screen.findByText(/CyberSentinel AI SIEM/i)).toBeInTheDocument();
    expect(screen.getByLabelText(/^Username$/i)).toBeInTheDocument();
    expect(screen.getByLabelText(/^Password$/i)).toBeInTheDocument();
  });

  it('renders SIEM Dashboard KPI cards, filters Active Alerts on click, opens drawer and acknowledges', async () => {
    const onAck = vi.fn();
    installMockFetch({ role: 'Security Analyst', onAck });
    renderApp('/');

    expect(await screen.findByText('Repeated SSH Failed Logins')).toBeInTheDocument();
    expect(screen.getByText('Suspicious Port Scan Flow')).toBeInTheDocument();

    // Click Critical Alerts KPI card to filter
    fireEvent.click(screen.getByRole('button', { name: /Critical Alerts/i }));
    await waitFor(() => {
      expect(screen.getByText('Repeated SSH Failed Logins')).toBeInTheDocument();
      expect(screen.queryByText('Suspicious Port Scan Flow')).not.toBeInTheDocument();
    });

    // Click row to open Alert Detail Drawer and Acknowledge
    fireEvent.click(screen.getByText('Repeated SSH Failed Logins'));
    expect(await screen.findByRole('dialog', { name: 'Alert Details' })).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: /^Acknowledge$/i }));
    await waitFor(() => expect(onAck).toHaveBeenCalledWith('ALT-100'));
  });

  it('renders Log Timeline with missing fields shown honestly as dashes and filters by search', async () => {
    installMockFetch({ role: 'Viewer' });
    renderApp('/');

    expect(await screen.findByText('auth_failure')).toBeInTheDocument();
    expect(screen.getByText('netflow_benign')).toBeInTheDocument();
    expect(screen.getAllByText('—').length).toBeGreaterThan(0);

    const searchInput = screen.getByPlaceholderText(/Search logs/i);
    fireEvent.change(searchInput, { target: { value: '198.51.100.77' } });
    expect(screen.getByText('auth_failure')).toBeInTheDocument();
    expect(screen.queryByText('netflow_benign')).not.toBeInTheDocument();
  });

  it('enforces Viewer role restrictions on Logs & Events and executes Admin monitoring start + replay', async () => {
    const onMonStart = vi.fn();
    installMockFetch({ role: 'Viewer', onMonStart });
    const { unmount } = renderApp('/logs');

    expect(await screen.findByText(/Administrator role required/i)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /^Start$/i })).toBeDisabled();
    unmount();

    const onReplayStart = vi.fn();
    installMockFetch({ role: 'Administrator', onMonStart, onReplayStart });
    renderApp('/logs');
    const startBtn = await screen.findByRole('button', { name: /^Start$/i });
    expect(startBtn).toBeEnabled();
    fireEvent.click(startBtn);
    await waitFor(() => expect(onMonStart).toHaveBeenCalled());

    fireEvent.click(screen.getByRole('button', { name: /Dataset Replay/i }));
    fireEvent.click(await screen.findByRole('button', { name: /Start Replay/i }));
    await waitFor(() => expect(onReplayStart).toHaveBeenCalled());
  });

  it('renders Agent Operations React Flow graph and launches investigations', async () => {
    const onInvStart = vi.fn();
    installMockFetch({ role: 'Security Analyst', onInvStart });
    renderApp('/agents');

    expect(await screen.findByText('Agent Operations Centre')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: /Start Investigation/i }));
    await waitFor(() => expect(onInvStart).toHaveBeenCalled());

    fireEvent.click(screen.getByRole('button', { name: /Workflow Visualization/i }));
    expect(await screen.findByText(/Dynamic Workflow Visualization/i, {}, { timeout: 5000 })).toBeInTheDocument();
    expect(await screen.findByText(/Authentication failures detected/i, {}, { timeout: 5000 })).toBeInTheDocument();
  });

  it('renders Human Approvals showing simulation-only notice (executed=false) and handles approval', async () => {
    const onApprove = vi.fn();
    installMockFetch({ role: 'Security Analyst', onApprove });
    renderApp('/threats?category=ssh_bruteforce');

    fireEvent.click(await screen.findByRole('button', { name: /Human Approvals/i }));
    expect(await screen.findByText(/All actions remain simulation-only \(executed=false\)/i)).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: /^Approve$/i }));
    await waitFor(() => expect(onApprove).toHaveBeenCalled());
  });

  it('executes Hybrid RAG CVE search and displays Model Analytics & Generalization limits', async () => {
    const onKnowledgeSearch = vi.fn();
    installMockFetch({ role: 'Security Analyst', onKnowledgeSearch });
    renderApp('/intelligence');

    expect(await screen.findByText('3199')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: /Retrieve Evidence/i }));
    await waitFor(() => expect(onKnowledgeSearch).toHaveBeenCalled());
    expect(await screen.findByText('CVE-2021-44228 Log4Shell')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /Model Analytics/i }));
    expect((await screen.findAllByText('99.90%')).length).toBeGreaterThan(0);

    fireEvent.click(screen.getByRole('button', { name: /Model Generalization/i }));
    expect(await screen.findByText(/Honest Generalization Notice/i)).toBeInTheDocument();
  });

  it('downloads incident PDF reports and notifies user on 401 session expiration', async () => {
    installMockFetch({ role: 'Administrator' });
    const { unmount } = renderApp('/reports');

    const pdfBtn = await screen.findByRole('button', { name: /PDF/i });
    fireEvent.click(pdfBtn);
    await waitFor(() => expect(globalThis.fetch).toHaveBeenCalledWith('/api/investigations/INV-900/report', expect.anything()));
    unmount();

    installMockFetch({ role: 'Administrator', failSummaryWith401: true });
    renderApp('/');
    expect(await screen.findByText(/Your session expired/i)).toBeInTheDocument();
  });
});
