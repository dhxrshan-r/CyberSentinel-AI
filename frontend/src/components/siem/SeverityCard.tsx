import React from 'react';
import { AlertTriangle, CheckCircle2, Flag } from 'lucide-react';
import type { Severity } from '../../types/siem';

interface SeverityCardProps {
  severity: Severity;
  count: number;
  selected?: boolean;
  onClick?: () => void;
}

const CARD_STYLE: Record<Severity, { bg: string; hi: string; label: string }> = {
  Critical: { bg: '#A32620', hi: '#C43B31', label: 'Critical Alerts' },
  High: { bg: '#C65306', hi: '#E47716', label: 'High Alerts' },
  Medium: { bg: '#D48B08', hi: '#E5A318', label: 'Medium Alerts' },
  Low: { bg: '#427B2E', hi: '#52863B', label: 'Low Alerts' },
};

export const SeverityCard = React.memo(function SeverityCard({ severity, count, selected = false, onClick }: SeverityCardProps) {
  const cfg = CARD_STYLE[severity];
  const Icon = severity === 'Medium' ? Flag : severity === 'Low' ? CheckCircle2 : AlertTriangle;

  return (
    <button
      type="button"
      onClick={onClick}
      aria-pressed={selected}
      className="w-full text-left flex items-center justify-between gap-3 px-4 transition-colors focus:outline-none"
      style={{
        height: '82px',
        borderRadius: '2px',
        background: `linear-gradient(135deg, ${cfg.hi} 0%, ${cfg.bg} 100%)`,
        border: selected ? '2px solid #F4F4F5' : '1px solid #11141B',
        boxShadow: '0 2px 5px rgba(0, 0, 0, 0.30), inset 0 1px 0 rgba(255, 255, 255, 0.14)',
      }}
    >
      <div className="shrink-0 text-white opacity-95 flex items-center justify-center">
        <Icon className="w-9 h-9" strokeWidth={2} />
      </div>
      <div className="min-w-0 flex-1 flex flex-col justify-center items-end text-right">
        <div className="text-[15.5px] font-medium text-white/95 leading-tight truncate max-w-full">{cfg.label}</div>
        <div className="text-[30px] font-semibold leading-none text-white tabular-nums mt-1">{count}</div>
      </div>
    </button>
  );
});
