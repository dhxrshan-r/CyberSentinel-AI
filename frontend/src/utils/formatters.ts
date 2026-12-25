import type { Severity } from '../types/siem';

export function formatTimestamp(ts?: string | null): string {
  if (!ts) return '—';
  const d = new Date(ts);
  if (Number.isNaN(d.getTime())) return String(ts).slice(0, 19);
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

export function formatCompactTimestamp(ts?: string | null): string {
  if (!ts) return '—';
  const d = new Date(ts);
  if (Number.isNaN(d.getTime())) return String(ts).slice(5, 19);
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

export function formatFullTimestampTooltip(ts?: string | null): string {
  if (!ts) return '';
  const d = new Date(ts);
  if (Number.isNaN(d.getTime())) return String(ts);
  return `${formatTimestamp(ts)} Local | ${d.toISOString()}`;
}

export function formatChartTimeLabel(bucketIso?: string | null, fallbackLabel?: string, range: string = '24h'): string {
  if (!bucketIso) return fallbackLabel || '';
  const d = new Date(bucketIso);
  if (Number.isNaN(d.getTime())) return fallbackLabel || '';
  const pad = (n: number) => String(n).padStart(2, '0');
  if (range === '7d' || range === '30d') {
    return `${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:00`;
  }
  return `${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

export function formatRelativeTime(ts?: string | null): string {
  if (!ts) return '—';
  const d = new Date(ts);
  if (Number.isNaN(d.getTime())) return '—';
  const diffSec = Math.max(0, Math.floor((Date.now() - d.getTime()) / 1000));
  if (diffSec < 60) return `${diffSec}s ago`;
  if (diffSec < 3600) return `${Math.floor(diffSec / 60)}m ago`;
  if (diffSec < 86400) return `${Math.floor(diffSec / 3600)}h ago`;
  return `${Math.floor(diffSec / 86400)}d ago`;
}

export function severityColor(sev: string): string {
  const s = sev.toLowerCase();
  if (s === 'critical') return 'var(--critical)';
  if (s === 'high') return 'var(--high)';
  if (s === 'medium') return 'var(--medium)';
  return 'var(--low)';
}

export function severityLabelText(sev: Severity | string): Severity {
  const s = sev.toLowerCase();
  if (s === 'critical') return 'Critical';
  if (s === 'high') return 'High';
  if (s === 'medium') return 'Medium';
  return 'Low';
}

export function statusDotColor(status: string): string {
  const s = status.toLowerCase();
  if (s === 'open' || s === 'failed') return '#E65A50';
  if (s === 'awaiting approval' || s === 'waiting_for_approval') return '#E5A318';
  if (s === 'investigating' || s === 'running' || s === 'under review') return '#55779B';
  if (s === 'resolved' || s === 'completed' || s === 'approved') return '#52863B';
  return '#858994';
}
