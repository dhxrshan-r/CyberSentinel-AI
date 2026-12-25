import React from 'react';
import { PanelMenu } from './PanelMenu';

interface SiemPanelProps {
  title: string;
  subtitle?: string;
  headerRight?: React.ReactNode;
  menuActions?: Array<{ label: string; onClick: () => void }>;
  children: React.ReactNode;
  className?: string;
  bodyClassName?: string;
}

export function SiemPanel({
  title,
  subtitle,
  headerRight,
  menuActions,
  children,
  className = '',
  bodyClassName = '',
}: SiemPanelProps) {
  return (
    <section className={`siem-panel ${className}`}>
      <header className="siem-panel-header">
        <div className="flex items-baseline gap-2 min-w-0">
          <h2 className="siem-panel-title truncate m-0">{title}</h2>
          {subtitle && <span className="siem-panel-subtitle truncate">{subtitle}</span>}
        </div>
        <div className="flex items-center gap-2 shrink-0">
          {headerRight}
          {menuActions && <PanelMenu actions={menuActions} />}
        </div>
      </header>
      <div className={`flex-1 min-h-0 ${bodyClassName}`}>{children}</div>
    </section>
  );
}
