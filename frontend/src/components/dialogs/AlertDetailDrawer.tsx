import React, { useState } from 'react';
import { Check, X } from 'lucide-react';
import type { ActiveAlertItem } from '../../types/siem';
import { formatTimestamp } from '../../utils/formatters';
import { SeverityLabel } from '../siem/SeverityLabel';

interface AlertDetailDrawerProps {
  alert: ActiveAlertItem | null;
  onClose: () => void;
  onAcknowledge?: (alertId: string, comment: string) => Promise<void>;
  canAcknowledge?: boolean;
}

export function AlertDetailDrawer({ alert, onClose, onAcknowledge, canAcknowledge = false }: AlertDetailDrawerProps) {
  const [comment, setComment] = useState('');
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  if (!alert) return null;

  const handleAck = async () => {
    if (!onAcknowledge) return;
    setBusy(true);
    setErr(null);
    try {
      await onAcknowledge(alert.id, comment || 'Acknowledged by analyst');
      setComment('');
      onClose();
    } catch (e: any) {
      setErr(e?.message || 'Acknowledgement failed');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex justify-end bg-black/55" role="dialog" aria-label="Alert Details">
      <div className="w-full max-w-[540px] h-full bg-[#22252E] border-l border-[#383C45] flex flex-col shadow-2xl">
        <header className="px-4 py-3 bg-[#1B1E26] border-b border-[#383C45] flex items-center justify-between">
          <div className="flex items-center gap-2.5 min-w-0">
            <SeverityLabel severity={alert.severity} />
            <h3 className="text-[15px] font-semibold text-[#F4F4F5] truncate m-0">{alert.alert_type}</h3>
          </div>
          <button type="button" onClick={onClose} aria-label="Close drawer" className="p-1 text-[#858994] hover:text-[#F4F4F5]">
            <X className="w-4 h-4" />
          </button>
        </header>

        <div className="flex-1 overflow-y-auto p-4 space-y-3 text-[13px]">
          <div className="grid grid-cols-2 gap-2 bg-[#1B1E26] border border-[#383C45] p-3 rounded-[2px]">
            <div><span className="text-[#858994] block text-[11px]">Alert ID</span><span className="font-mono text-[12px]">{alert.id}</span></div>
            <div><span className="text-[#858994] block text-[11px]">Timestamp</span><span className="tabular-nums">{formatTimestamp(alert.timestamp)}</span></div>
            <div><span className="text-[#858994] block text-[11px]">Detection Source</span><span>{alert.source}</span></div>
            <div><span className="text-[#858994] block text-[11px]">Related Incident</span><span className="font-mono text-[12px]">{alert.incident_id}</span></div>
            <div><span className="text-[#858994] block text-[11px]">Investigation Status</span><span>{alert.status}</span></div>
            <div><span className="text-[#858994] block text-[11px]">Approval Required</span><span>{alert.approval_required ? 'Yes (Simulation Gate)' : 'No'}</span></div>
          </div>

          <div className="bg-[#1B1E26] border border-[#383C45] p-3 rounded-[2px]">
            <div className="text-[11.5px] font-semibold text-[#BFC2CA] mb-1">Supporting Evidence Summary</div>
            <div className="text-[#F4F4F5] whitespace-pre-wrap break-words">{alert.evidence_summary || 'No evidence summary recorded.'}</div>
          </div>

          <div className="bg-[#1B1E26] border border-[#383C45] p-3 rounded-[2px]">
            <div className="text-[11.5px] font-semibold text-[#BFC2CA] mb-1">Recommended Defensive Action</div>
            <div className="text-[#F4F4F5]">{alert.recommended_action || 'Review telemetry before action.'}</div>
          </div>

          {alert.ml_findings && alert.ml_findings.length > 0 && (
            <div className="bg-[#1B1E26] border border-[#383C45] p-3 rounded-[2px]">
              <div className="text-[11.5px] font-semibold text-[#BFC2CA] mb-1">ML Findings</div>
              <pre className="m-0 text-[11.5px] font-mono text-[#BFC2CA] overflow-x-auto">
                {JSON.stringify(alert.ml_findings, null, 2)}
              </pre>
            </div>
          )}

          {alert.rule_based_findings && alert.rule_based_findings.length > 0 && (
            <div className="bg-[#1B1E26] border border-[#383C45] p-3 rounded-[2px]">
              <div className="text-[11.5px] font-semibold text-[#BFC2CA] mb-1">Rule-Based Findings</div>
              <pre className="m-0 text-[11.5px] font-mono text-[#BFC2CA] overflow-x-auto">
                {JSON.stringify(alert.rule_based_findings, null, 2)}
              </pre>
            </div>
          )}

          {alert.source_citations && alert.source_citations.length > 0 && (
            <div className="bg-[#1B1E26] border border-[#383C45] p-3 rounded-[2px]">
              <div className="text-[11.5px] font-semibold text-[#BFC2CA] mb-1">Knowledge Citations</div>
              <ul className="m-0 pl-4 space-y-1 text-[12px]">
                {alert.source_citations.map((c, idx) => (
                  <li key={idx}>
                    <span className="text-[#F4F4F5]">{c.document_title || c.document_id || 'Citation'}</span>
                    {c.source_url && <div className="text-[#858994] font-mono text-[11px] break-all">{c.source_url}</div>}
                  </li>
                ))}
              </ul>
            </div>
          )}
        </div>

        {alert.kind === 'monitoring_alert' && alert.acknowledgement_status === 'Unacknowledged' && (
          <footer className="p-3 bg-[#1B1E26] border-t border-[#383C45] space-y-2">
            {err && <div className="text-[12px] text-[#E65A50]">{err}</div>}
            <div className="flex gap-2">
              <input
                type="text"
                value={comment}
                onChange={(e) => setComment(e.target.value)}
                placeholder="Analyst acknowledgement note..."
                className="siem-input flex-1"
              />
              <button
                type="button"
                disabled={busy || !canAcknowledge}
                onClick={handleAck}
                className="siem-btn siem-btn-success"
                title={canAcknowledge ? 'Acknowledge alert' : 'Analyst or Administrator login required'}
              >
                <Check className="w-3.5 h-3.5" />
                <span>{busy ? 'Saving...' : 'Acknowledge'}</span>
              </button>
            </div>
          </footer>
        )}
      </div>
    </div>
  );
}
