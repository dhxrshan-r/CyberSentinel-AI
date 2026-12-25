import React, { useState } from 'react';
import { Bell, LogOut, Menu, Settings as SettingsIcon, Shield, User, X } from 'lucide-react';
import { NavLink, useNavigate } from 'react-router-dom';
import { useAuth } from '../../hooks/useAuth';

interface TopNavigationProps {
  pendingAlertCount: number;
  monitoringStatus: string;
  llmModeNote: string;
}

const NAV_ITEMS = [
  { to: '/', label: 'Dashboard' },
  { to: '/logs', label: 'Logs & Events' },
  { to: '/threats', label: 'Threats' },
  { to: '/agents', label: 'AI Agents' },
  { to: '/intelligence', label: 'Intelligence' },
  { to: '/reports', label: 'Reports' },
  { to: '/settings', label: 'Settings' },
];

export function TopNavigation({ pendingAlertCount, monitoringStatus, llmModeNote }: TopNavigationProps) {
  const { user, status, logout } = useAuth();
  const navigate = useNavigate();
  const [mobileOpen, setMobileOpen] = useState(false);

  const handleLogout = async () => {
    await logout();
    navigate('/login');
  };

  return (
    <header
      className="sticky top-0 z-40 w-full select-none"
      style={{
        backgroundColor: 'var(--background-navigation)',
        borderBottom: '1px solid var(--border-dark)',
        boxShadow: '0 2px 6px rgba(0,0,0,0.35)',
      }}
    >
      <div className="max-w-[1680px] mx-auto px-3 h-[54px] flex items-center justify-between gap-3">
        {/* Left: Shield Logo + Brand */}
        <div className="flex items-center gap-6 min-w-0">
          <NavLink to="/" className="flex items-center gap-2 text-[#F4F4F5] no-underline shrink-0">
            <Shield className="w-6 h-6 text-[#E47716]" strokeWidth={2.2} />
            <span className="text-[20px] sm:text-[22px] font-semibold tracking-tight">CyberSentinel AI</span>
          </NavLink>

          {/* Desktop Horizontal Nav Tabs */}
          <nav aria-label="Main SIEM Navigation" className="hidden lg:flex items-center h-[54px] gap-0.5">
            {NAV_ITEMS.map((item) => (
              <NavLink
                key={item.to}
                to={item.to}
                end={item.to === '/'}
                className={({ isActive }) =>
                  `h-[54px] px-3.5 flex items-center text-[15px] font-medium whitespace-nowrap border-b-2 transition-colors ${
                    isActive
                      ? 'bg-[#26364B] text-[#F4F4F5] border-[#E47716]'
                      : 'text-[#BFC2CA] border-transparent hover:bg-[#22252E] hover:text-[#F4F4F5]'
                  }`
                }
              >
                {item.label}
              </NavLink>
            ))}
          </nav>
        </div>

        {/* Right Controls */}
        <div className="flex items-center gap-2.5 shrink-0">
          <div
            className="hidden sm:flex items-center gap-1.5 px-2 py-1 bg-[#22252E] border border-[#383C45] rounded-[2px] text-[11.5px] text-[#BFC2CA]"
            title={`Monitoring: ${monitoringStatus} | ${llmModeNote}`}
          >
            <span
              className="w-2 h-2 rounded-full"
              style={{ backgroundColor: monitoringStatus === 'running' ? '#52863B' : '#D48B08' }}
            />
            <span className="tabular-nums">MON: {monitoringStatus.toUpperCase()}</span>
          </div>

          <button
            type="button"
            onClick={() => navigate('/threats')}
            aria-label="Active Alert Notifications"
            className="relative p-1.5 text-[#BFC2CA] hover:text-[#F4F4F5] hover:bg-[#22252E] rounded-[2px]"
          >
            <Bell className="w-4 h-4" />
            {pendingAlertCount > 0 && (
              <span
                className="absolute -top-0.5 -right-0.5 px-1 min-w-[16px] h-[16px] flex items-center justify-center text-[10px] font-semibold text-white tabular-nums rounded-[2px]"
                style={{ backgroundColor: '#C43B31' }}
              >
                {pendingAlertCount > 99 ? '99+' : pendingAlertCount}
              </span>
            )}
          </button>

          <button
            type="button"
            onClick={() => navigate('/settings')}
            aria-label="System Settings"
            className="hidden sm:inline-flex p-1.5 text-[#BFC2CA] hover:text-[#F4F4F5] hover:bg-[#22252E] rounded-[2px]"
          >
            <SettingsIcon className="w-4 h-4" />
          </button>

          {user ? (
            <div className="flex items-center gap-2 pl-2 border-l border-[#383C45]">
              <div className="hidden md:flex flex-col text-right leading-tight">
                <span className="text-[12.5px] font-medium text-[#F4F4F5]">{user.username}</span>
                <span className="text-[11px] text-[#858994]">{user.role}</span>
              </div>
              <button
                type="button"
                onClick={handleLogout}
                aria-label="Sign out"
                title="Sign out"
                className="p-1.5 text-[#BFC2CA] hover:text-[#E65A50] hover:bg-[#22252E] rounded-[2px]"
              >
                <LogOut className="w-4 h-4" />
              </button>
            </div>
          ) : (
            <button
              type="button"
              onClick={() => navigate('/login')}
              className="siem-btn py-1 px-2.5 text-[12px]"
            >
              <User className="w-3.5 h-3.5" />
              <span>{status?.users_initialized ? 'Sign In' : 'Init Admin'}</span>
            </button>
          )}

          <button
            type="button"
            onClick={() => setMobileOpen((v) => !v)}
            aria-label="Toggle Menu"
            className="lg:hidden p-1.5 text-[#BFC2CA] hover:text-[#F4F4F5] border border-[#383C45] rounded-[2px]"
          >
            {mobileOpen ? <X className="w-4 h-4" /> : <Menu className="w-4 h-4" />}
          </button>
        </div>
      </div>

      {/* Responsive Mobile Navigation Drawer */}
      {mobileOpen && (
        <nav className="lg:hidden bg-[#1B1E26] border-t border-[#383C45] px-2 py-2 flex flex-col gap-1">
          {NAV_ITEMS.map((item) => (
            <NavLink
              key={item.to}
              to={item.to}
              end={item.to === '/'}
              onClick={() => setMobileOpen(false)}
              className={({ isActive }) =>
                `px-3 py-2 text-[14px] font-medium rounded-[2px] ${
                  isActive ? 'bg-[#26364B] text-[#F4F4F5]' : 'text-[#BFC2CA] hover:bg-[#22252E]'
                }`
              }
            >
              {item.label}
            </NavLink>
          ))}
        </nav>
      )}
    </header>
  );
}
