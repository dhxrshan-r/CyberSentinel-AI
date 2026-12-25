import React from 'react';
import type { Severity } from '../../types/siem';

const BG: Record<Severity, string> = {
  Critical: '#A32620',
  High: '#C65306',
  Medium: '#D48B08',
  Low: '#427B2E',
};

export function SeverityLabel({ severity }: { severity: string }) {
  const norm: Severity =
    severity === 'Critical' || severity === 'High' || severity === 'Medium' || severity === 'Low'
      ? severity
      : 'Medium';
  return (
    <span
      className="inline-block px-2 py-0.5 text-[11.5px] font-semibold text-white leading-tight tracking-wide"
      style={{ backgroundColor: BG[norm], borderRadius: '2px' }}
    >
      {norm}
    </span>
  );
}
