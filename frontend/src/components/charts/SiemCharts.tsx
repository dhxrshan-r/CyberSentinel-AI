import React from 'react';
import {
  CartesianGrid,
  Cell,
  Legend,
  Line,
  LineChart,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import type { Severity } from '../../types/siem';

const SEV_COLORS: Record<Severity, string> = {
  Critical: '#A32620',
  High: '#C65306',
  Medium: '#E5A318',
  Low: '#52863B',
};

const TOOLTIP_STYLE = {
  backgroundColor: '#171A21',
  border: '1px solid #383C45',
  borderRadius: '2px',
  fontSize: '12px',
  color: '#F4F4F5',
};

export function AlertsOverTimeChart({
  data,
  loading,
}: {
  data: Array<{ label: string; total: number; open: number }>;
  loading?: boolean;
}) {
  if (loading) {
    return <div className="h-[146px] flex items-center justify-center text-[12px] text-[#858994]">Loading alert timeline...</div>;
  }
  if (!data.length) {
    return <div className="h-[146px] flex items-center justify-center text-[12px] text-[#858994]">No alert intervals available.</div>;
  }

  return (
    <div className="h-[146px] w-full px-1.5 pt-1.5 pb-0.5">
      <ResponsiveContainer width="100%" height="100%">
        <LineChart data={data} margin={{ top: 6, right: 8, left: -24, bottom: 0 }}>
          <CartesianGrid stroke="#454A55" strokeDasharray="2 2" />
          <XAxis
            dataKey="label"
            tick={{ fill: '#BFC2CA', fontSize: 11 }}
            axisLine={{ stroke: '#484D58' }}
            tickLine={false}
          />
          <YAxis
            allowDecimals={false}
            tick={{ fill: '#BFC2CA', fontSize: 11 }}
            axisLine={false}
            tickLine={false}
          />
          <Tooltip contentStyle={TOOLTIP_STYLE} />
          <Legend wrapperStyle={{ fontSize: '11.5px', color: '#BFC2CA', paddingTop: '2px' }} iconSize={10} />
          <Line
            type="linear"
            dataKey="total"
            name="Total Alerts"
            stroke="#ED8C32"
            strokeWidth={2}
            dot={{ r: 3.5, fill: '#ED8C32', stroke: '#ED8C32', strokeWidth: 1 }}
            activeDot={{ r: 5 }}
            isAnimationActive={false}
          />
          <Line
            type="linear"
            dataKey="open"
            name="Unresolved"
            stroke="#7BA655"
            strokeWidth={1.8}
            strokeDasharray="4 3"
            dot={{ r: 3, fill: '#22252E', stroke: '#7BA655', strokeWidth: 1.8 }}
            activeDot={{ r: 4.5 }}
            isAnimationActive={false}
          />
        </LineChart>
      </ResponsiveContainer>
    </div>
  );
}

export function SeverityDonutChart({ counts }: { counts: Record<Severity, number> }) {
  const entries = (['Critical', 'High', 'Medium', 'Low'] as Severity[]).map((sev) => ({
    name: sev,
    value: counts[sev] || 0,
    color: SEV_COLORS[sev],
  }));
  const total = entries.reduce((acc, e) => acc + e.value, 0);
  const nonZero = entries.filter((e) => e.value > 0);

  return (
    <div className="h-[144px] w-full flex items-center px-3 py-1.5 gap-3">
      {total === 0 ? (
        <div className="flex-1 flex items-center gap-4">
          <div className="w-[116px] h-[116px] rounded-full border-[18px] border-[#383C45] flex items-center justify-center text-[11.5px] text-[#858994]">
            No alerts
          </div>
          <div className="text-[12px] text-[#858994]">
            <div className="font-medium text-[#BFC2CA] mb-1">No alerts recorded</div>
            <div>0 alerts inside selected interval.</div>
          </div>
        </div>
      ) : (
        <>
          <div className="w-[136px] h-[134px] shrink-0">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie
                  data={nonZero}
                  dataKey="value"
                  nameKey="name"
                  cx="50%"
                  cy="50%"
                  innerRadius={36}
                  outerRadius={60}
                  stroke="#1B1E26"
                  strokeWidth={1.5}
                  isAnimationActive={false}
                >
                  {nonZero.map((entry) => (
                    <Cell key={entry.name} fill={entry.color} />
                  ))}
                </Pie>
                <Tooltip contentStyle={TOOLTIP_STYLE} />
              </PieChart>
            </ResponsiveContainer>
          </div>
          <div className="flex-1 flex flex-col gap-2 text-[12.5px]">
            {entries.map((e) => {
              const pct = total > 0 ? Math.round((e.value / total) * 100) : 0;
              return (
                <div key={e.name} className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <span className="w-2.5 h-2.5 inline-block rounded-[1px]" style={{ backgroundColor: e.color }} />
                    <span className="text-[#BFC2CA]">{e.name}</span>
                  </div>
                  <span className="text-[#F4F4F5] font-medium tabular-nums">
                    {pct}% <span className="text-[#858994]">({e.value})</span>
                  </span>
                </div>
              );
            })}
          </div>
        </>
      )}
    </div>
  );
}

export function SeverityBreakdownChart({
  data,
}: {
  data: Array<{ label: string; Critical: number; High: number; Medium: number; Low: number }>;
}) {
  if (!data.length) {
    return <div className="h-[156px] flex items-center justify-center text-[12px] text-[#858994]">No historical breakdown data.</div>;
  }

  return (
    <div className="h-[156px] w-full px-1.5 pt-1.5 pb-0.5">
      <ResponsiveContainer width="100%" height="100%">
        <LineChart data={data} margin={{ top: 6, right: 10, left: -24, bottom: 0 }}>
          <CartesianGrid stroke="#454A55" strokeDasharray="2 2" />
          <XAxis
            dataKey="label"
            tick={{ fill: '#BFC2CA', fontSize: 11 }}
            axisLine={{ stroke: '#484D58' }}
            tickLine={false}
          />
          <YAxis
            allowDecimals={false}
            tick={{ fill: '#BFC2CA', fontSize: 11 }}
            axisLine={false}
            tickLine={false}
          />
          <Tooltip contentStyle={TOOLTIP_STYLE} />
          <Legend wrapperStyle={{ fontSize: '11.5px', color: '#BFC2CA', paddingTop: '2px' }} iconSize={10} />
          <Line type="linear" dataKey="Critical" stroke="#C95B51" strokeWidth={1.8} dot={{ r: 3, fill: '#C95B51' }} isAnimationActive={false} />
          <Line type="linear" dataKey="High" stroke="#ED8C32" strokeWidth={1.8} dot={{ r: 3, fill: '#ED8C32' }} isAnimationActive={false} />
          <Line type="linear" dataKey="Medium" stroke="#D6B34B" strokeWidth={1.8} strokeDasharray="4 2" dot={{ r: 2.5, fill: '#D6B34B' }} isAnimationActive={false} />
          <Line type="linear" dataKey="Low" stroke="#7BA655" strokeWidth={1.8} strokeDasharray="2 2" dot={{ r: 2.5, fill: '#7BA655' }} isAnimationActive={false} />
        </LineChart>
      </ResponsiveContainer>
    </div>
  );
}
