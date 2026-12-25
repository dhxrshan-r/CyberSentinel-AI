import React, { useState } from 'react';
import { Eye, EyeOff, Lock, Shield } from 'lucide-react';
import { useNavigate } from 'react-router-dom';
import { useAuth } from '../hooks/useAuth';

export function LoginPage() {
  const { status, login, bootstrap, sessionExpired } = useAuth();
  const navigate = useNavigate();

  const isBootstrapMode = status ? !status.users_initialized : false;
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [showPass, setShowPass] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      if (isBootstrapMode) {
        await bootstrap(username.trim(), password);
      } else {
        await login(username.trim(), password);
      }
      navigate('/');
    } catch (err: any) {
      setError(err?.message || 'Authentication failed');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="min-h-screen flex items-center justify-center bg-[#20232B] px-4">
      <div className="w-full max-w-[400px] siem-panel">
        <header className="siem-panel-header py-3 px-4">
          <div className="flex items-center gap-2.5">
            <Shield className="w-5 h-5 text-[#E47716]" strokeWidth={2.2} />
            <span className="text-[18px] font-semibold text-[#F4F4F5]">CyberSentinel AI SIEM</span>
          </div>
          <Lock className="w-4 h-4 text-[#858994]" />
        </header>

        <form onSubmit={handleSubmit} className="p-5 space-y-4">
          <div>
            <h1 className="text-[17px] font-semibold text-[#F4F4F5] m-0">
              {isBootstrapMode ? 'Initialize Administrator Account' : 'Security Console Sign In'}
            </h1>
            <p className="text-[12px] text-[#858994] mt-1 mb-0">
              {isBootstrapMode
                ? 'First-time setup: create a local Administrator credential (minimum 8 characters).'
                : 'Authenticate with your Administrator, Security Analyst, or Viewer credentials.'}
            </p>
          </div>

          {sessionExpired && (
            <div className="px-3 py-2 bg-[#A32620]/20 border border-[#C43B31] text-[12px] text-[#E65A50] rounded-[2px]">
              Your session expired or requires authentication. Please sign in again.
            </div>
          )}

          {error && (
            <div role="alert" className="px-3 py-2 bg-[#A32620]/20 border border-[#C43B31] text-[12px] text-[#E65A50] rounded-[2px]">
              {error}
            </div>
          )}

          <div className="space-y-1">
            <label htmlFor="siem-username" className="block text-[12.5px] font-medium text-[#BFC2CA]">
              Username
            </label>
            <input
              id="siem-username"
              type="text"
              required
              minLength={3}
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              placeholder="Enter username"
              className="siem-input w-full"
              autoComplete="username"
            />
          </div>

          <div className="space-y-1">
            <label htmlFor="siem-password" className="block text-[12.5px] font-medium text-[#BFC2CA]">
              Password
            </label>
            <div className="relative flex items-center">
              <input
                id="siem-password"
                type={showPass ? 'text' : 'password'}
                required
                minLength={isBootstrapMode ? 8 : 1}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder={isBootstrapMode ? 'Minimum 8 characters' : 'Enter password'}
                className="siem-input w-full pr-9"
                autoComplete={isBootstrapMode ? 'new-password' : 'current-password'}
              />
              <button
                type="button"
                aria-label={showPass ? 'Hide password' : 'Show password'}
                onClick={() => setShowPass((v) => !v)}
                className="absolute right-2 text-[#858994] hover:text-[#F4F4F5]"
              >
                {showPass ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
              </button>
            </div>
          </div>

          <button type="submit" disabled={busy} className="siem-btn w-full justify-center py-2 text-[13.5px]">
            {busy ? 'Authenticating...' : isBootstrapMode ? 'Create Admin & Sign In' : 'Sign In'}
          </button>

          <div className="pt-2 border-t border-[#383C45] text-[11px] text-[#858994] flex justify-between">
            <span>Localhost Defensive MVP</span>
            <span>PBKDF2-SHA256 Session</span>
          </div>
        </form>
      </div>
    </div>
  );
}
