import React, { useState } from 'react';
import { MoreVertical } from 'lucide-react';

interface MenuAction {
  label: string;
  onClick: () => void;
}

export function PanelMenu({ actions }: { actions: MenuAction[] }) {
  const [open, setOpen] = useState(false);
  if (!actions.length) return null;

  return (
    <div className="relative">
      <button
        type="button"
        aria-label="Panel actions"
        onClick={() => setOpen((o) => !o)}
        className="p-1 text-[#858994] hover:text-[#F4F4F5] hover:bg-[#343944] rounded-[2px]"
      >
        <MoreVertical className="w-4 h-4" />
      </button>
      {open && (
        <div
          onMouseLeave={() => setOpen(false)}
          className="absolute right-0 mt-1 w-44 bg-[#171A21] border border-[#383C45] rounded-[2px] shadow-lg z-30 py-1"
        >
          {actions.map((a, i) => (
            <button
              key={i}
              type="button"
              onClick={() => {
                setOpen(false);
                a.onClick();
              }}
              className="w-full text-left px-3 py-1.5 text-[12.5px] text-[#BFC2CA] hover:bg-[#343944] hover:text-[#F4F4F5]"
            >
              {a.label}
            </button>
          ))}
        </div>
      )}
    </div>
  );
}
