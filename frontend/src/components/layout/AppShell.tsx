import React from 'react';
import { useQuery } from '@tanstack/react-query';
import { Outlet } from 'react-router-dom';
import { monitoringApi } from '../../api/monitoring';
import { TopNavigation } from './TopNavigation';

export function AppShell() {
  const summaryQ = useQuery({
    queryKey: ['shell-summary'],
    queryFn: () => monitoringApi.dashboardSummary('24h'),
    refetchInterval: 20000,
  });

  const data = summaryQ.data;
  const openCount = data
    ? data.active_alerts.filter((a) => a.acknowledgement_status === 'Unacknowledged').length
    : 0;

  return (
    <div className="min-h-screen flex flex-col bg-[#20232B] text-[#F4F4F5]">
      <TopNavigation
        pendingAlertCount={openCount}
        monitoringStatus={data?.monitoring_status || 'stopped'}
        llmModeNote={data?.llm_status?.status_note || 'Checking provider'}
      />
      <main className="flex-1 w-full max-w-[1680px] mx-auto p-[10px]">
        <Outlet />
      </main>
    </div>
  );
}
