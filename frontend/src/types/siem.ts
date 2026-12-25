export type Role = 'Administrator' | 'Security Analyst' | 'Viewer';

export type Severity = 'Critical' | 'High' | 'Medium' | 'Low';

export interface AuthUser {
  username: string;
  role: Role;
  expires_at?: string;
}

export interface AuthStatus {
  users_initialized: boolean;
  authenticated: boolean;
  user: AuthUser | null;
  roles_supported: Role[];
}

export interface ActiveAlertItem {
  id: string;
  timestamp: string;
  alert_type: string;
  severity: Severity;
  source: string;
  status: 'Open' | 'Under Review' | 'Investigating' | 'Awaiting Approval' | 'Resolved' | 'Dismissed';
  incident_id: string;
  evidence_summary: string;
  recommended_action: string;
  approval_required: boolean;
  acknowledgement_status: string;
  kind: 'monitoring_alert' | 'legacy_incident';
  mode?: 'LIVE' | 'REPLAY' | 'DEMO';
  ml_findings?: Array<Record<string, any>>;
  rule_based_findings?: Array<Record<string, any>>;
  source_citations?: Array<Record<string, any>>;
  is_demo: boolean;
}

export interface DashboardSummary {
  range: string;
  severity_counts: Record<Severity, number>;
  total_alerts: number;
  active_alerts: ActiveAlertItem[];
  alerts_over_time: Array<{
    label: string;
    bucket_iso?: string;
    total: number;
    open: number;
    Critical: number;
    High: number;
    Medium: number;
    Low: number;
  }>;
  top_offenses: Array<{
    category: string;
    count: number;
    severity: Severity;
  }>;
  recent_incidents: Array<{
    incident_id: string;
    title: string;
    severity: Severity;
    status: string;
    timestamp: string;
    investigation_id?: string | null;
    mode?: 'LIVE' | 'REPLAY' | 'DEMO';
    is_demo: boolean;
  }>;
  monitoring_status: string;
  queue_depth: number;
  pending_approvals_count: number;
  llm_status: {
    provider: string;
    model: string;
    api_key_configured: boolean;
    status_note: string;
  };
}

export interface SecurityEventItem {
  event_id: string;
  source_type: string;
  source_name: string;
  event_timestamp: string;
  ingestion_timestamp: string;
  event_category: string;
  event_type: string;
  severity: string;
  host_identifier?: string | null;
  source_ip?: string | null;
  username?: string | null;
  event_message: string;
  processing_status: string;
  detection_outcome?: string | null;
  detection?: Record<string, any> | null;
  latency_ms?: number;
  is_demo: boolean;
  mode: string;
}

export interface InvestigationSummary {
  investigation_id: string;
  incident_id?: string;
  objective: string;
  incident_type?: string;
  status: string;
  execution_mode: string;
  selected_agents: string[];
  execution_path: string[];
  routing_reason: string;
  duration_ms: number;
  error?: string | null;
  created_at: string;
  updated_at: string;
  is_demo?: boolean;
}

export interface ApprovalItem {
  approval_id: string;
  investigation_id: string;
  incident_id: string;
  recommendation_id: string;
  requested_action: string;
  evidence: any[];
  reason: string;
  potential_operational_impact: string;
  status: 'Pending' | 'Approved' | 'Rejected' | 'Expired' | 'Cancelled';
  analyst_id?: string | null;
  decision_timestamp?: string | null;
  analyst_comments?: string | null;
  executed: boolean;
  created_at: string;
  expires_at: string;
}

export interface CitationItem {
  document_id?: string;
  title?: string;
  collection?: string;
  cve_id?: string;
  mitre_technique_id?: string;
  score?: number;
  rrf_score?: number;
  excerpt?: string;
  content?: string;
  source_url?: string;
}
