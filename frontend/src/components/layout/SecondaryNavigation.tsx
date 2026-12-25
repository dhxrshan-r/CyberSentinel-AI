import React from 'react';

export interface SubTab {
  key: string;
  label: string;
  badge?: string | number;
}

export function SecondaryNavigation({
  tabs,
  activeKey,
  onSelect,
}: {
  tabs: SubTab[];
  activeKey: string;
  onSelect: (key: string) => void;
}) {
  return (
    <div className="flex flex-wrap items-center gap-1 border-b border-[#383C45] bg-[#1B1E26] px-3 pt-2">
      {tabs.map((t) => {
        const active = t.key === activeKey;
        return (
          <button
            key={t.key}
            type="button"
            onClick={() => onSelect(t.key)}
            className={`px-3 py-1.5 text-[13px] font-medium border border-b-0 rounded-t-[2px] transition-colors ${
              active
                ? 'bg-[#22252E] text-[#F4F4F5] border-[#383C45]'
                : 'bg-transparent text-[#858994] border-transparent hover:text-[#BFC2CA] hover:bg-[#22252E]/50'
            }`}
          >
            <span>{t.label}</span>
            {t.badge !== undefined && (
              <span className="ml-1.5 px-1.5 py-0.5 text-[11px] bg-[#2D303A] text-[#BFC2CA] tabular-nums rounded-[2px]">
                {t.badge}
              </span>
            )}
          </button>
        );
      })}
    </div>
  );
}
