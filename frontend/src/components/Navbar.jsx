import React from 'react';
import { Shield, Radio, User, LogOut, Terminal, Activity } from 'lucide-react';
import { useAuth } from '../context/AuthContext';

export default function Navbar() {
  const { user, logout } = useAuth();

  return (
    <header className="h-16 bg-soc-surface/90 border-b border-soc-border backdrop-blur-md sticky top-0 z-40 px-6 flex items-center justify-between">
      {/* Left: Branding & Status */}
      <div className="flex items-center space-x-4">
        <div className="flex items-center space-x-3">
          <div className="w-10 h-10 rounded-lg bg-soc-accent/10 border border-soc-accent/30 flex items-center justify-center text-soc-accent shadow-glow-accent">
            <Shield className="w-6 h-6" />
          </div>
          <div>
            <div className="flex items-center space-x-2">
              <span className="text-lg font-bold tracking-wider text-slate-100 font-mono">AI-SOC</span>
              <span className="px-1.5 py-0.5 text-[10px] font-mono tracking-widest uppercase bg-soc-accent/20 text-soc-accent rounded border border-soc-accent/40">
                v1.0-SIM
              </span>
            </div>
            <p className="text-xs text-slate-400">Autonomous Threat Detection & HITL Response Platform</p>
          </div>
        </div>

        <div className="hidden lg:flex items-center pl-6 border-l border-soc-border space-x-4 text-xs font-mono">
          <div className="flex items-center space-x-2 text-emerald-400">
            <span className="relative flex h-2 w-2">
              <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-emerald-400 opacity-75"></span>
              <span className="relative inline-flex rounded-full h-2 w-2 bg-emerald-500"></span>
            </span>
            <span>SYSTEM OPERATIONAL</span>
          </div>

          <div className="flex items-center space-x-1.5 px-2.5 py-1 rounded bg-amber-500/10 text-amber-300 border border-amber-500/30">
            <Terminal className="w-3.5 h-3.5" />
            <span>SANDBOX: SIMULATED EXECUTION ONLY</span>
          </div>
        </div>
      </div>

      {/* Right: Analyst Profile & Logout */}
      <div className="flex items-center space-x-4">
        {user ? (
          <div className="flex items-center space-x-3">
            <div className="flex items-center space-x-2.5 bg-soc-panel px-3 py-1.5 rounded-lg border border-soc-border text-sm">
              <div className="w-7 h-7 rounded-full bg-soc-accent/20 border border-soc-accent/40 flex items-center justify-center text-soc-accent font-semibold text-xs">
                {user.name ? user.name.charAt(0).toUpperCase() : 'A'}
              </div>
              <div className="text-left">
                <div className="text-xs font-medium text-slate-200">{user.name || 'SOC Analyst'}</div>
                <div className="text-[10px] text-slate-400 font-mono flex items-center space-x-1">
                  <span>{user.analyst_id}</span>
                  <span>•</span>
                  <span className="text-soc-accent">{user.role || 'Tier-2'}</span>
                </div>
              </div>
            </div>

            <button
              onClick={logout}
              title="Sign Out"
              className="p-2 rounded-lg bg-soc-panel hover:bg-rose-500/10 hover:text-rose-400 text-slate-400 border border-soc-border hover:border-rose-500/30 transition-colors"
            >
              <LogOut className="w-4 h-4" />
            </button>
          </div>
        ) : (
          <div className="text-xs text-slate-400 font-mono">Guest Mode</div>
        )}
      </div>
    </header>
  );
}
