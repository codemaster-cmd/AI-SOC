import React, { useEffect, useState } from 'react';
import { NavLink } from 'react-router-dom';
import {
  LayoutDashboard,
  AlertOctagon,
  ShieldCheck,
  Cpu,
  Layers,
  Building2,
  FileText,
  HelpCircle,
  Radio
} from 'lucide-react';
import { api } from '../api/client';

export default function Sidebar() {
  const [pendingCount, setPendingCount] = useState(0);

  useEffect(() => {
    let isMounted = true;
    const fetchPending = async () => {
      try {
        const stats = await api.getDashboardStats();
        if (isMounted && stats && typeof stats.pending_approval === 'number') {
          setPendingCount(stats.pending_approval);
        }
      } catch (err) {
        // Non-critical background fetch
      }
    };

    fetchPending();
    const interval = setInterval(fetchPending, 15000);
    return () => {
      isMounted = false;
      clearInterval(interval);
    };
  }, []);

  const navItems = [
    {
      to: '/',
      label: 'Overview',
      icon: LayoutDashboard,
      description: 'Metrics, charts & threat telemetry'
    },
    {
      to: '/incidents',
      label: 'Incidents',
      icon: AlertOctagon,
      description: 'Live alerts & flow detections'
    },
    {
      to: '/approvals',
      label: 'Analyst Approval',
      icon: ShieldCheck,
      badge: pendingCount > 0 ? pendingCount : null,
      description: 'HITL Critical & High review'
    },
    {
      to: '/simulation',
      label: 'Response Sandbox',
      icon: Cpu,
      description: 'Decision Score & strategies'
    },
    {
      to: '/mitre',
      label: 'MITRE ATT&CK',
      icon: Layers,
      description: 'Technique & tactic taxonomy'
    },
    {
      to: '/bia',
      label: 'Business Impact',
      icon: Building2,
      description: 'Asset criticality & formula'
    },
    {
      to: '/audit',
      label: 'Audit Logs',
      icon: FileText,
      description: 'Immutable decision history'
    }
  ];

  return (
    <aside className="w-64 bg-soc-surface border-r border-soc-border flex flex-col justify-between shrink-0 min-h-[calc(100vh-4rem)]">
      {/* Navigation Links */}
      <div className="p-4 space-y-6">
        <div>
          <div className="px-3 mb-2 text-[11px] font-mono font-semibold uppercase tracking-wider text-slate-500">
            Operations & Triage
          </div>
          <nav className="space-y-1">
            {navItems.slice(0, 3).map((item) => {
              const Icon = item.icon;
              return (
                <NavLink
                  key={item.to}
                  to={item.to}
                  end={item.to === '/'}
                  className={({ isActive }) =>
                    `flex items-center justify-between px-3 py-2.5 rounded-lg text-sm font-medium transition-all ${
                      isActive
                        ? 'bg-soc-accent/15 text-soc-accent border border-soc-accent/30 shadow-glow-accent'
                        : 'text-slate-400 hover:text-slate-200 hover:bg-soc-panel/60 border border-transparent'
                    }`
                  }
                >
                  <div className="flex items-center space-x-3">
                    <Icon className="w-4 h-4 shrink-0" />
                    <span>{item.label}</span>
                  </div>
                  {item.badge !== undefined && item.badge !== null && (
                    <span className="px-2 py-0.5 text-xs font-mono font-semibold bg-rose-500/20 text-rose-300 border border-rose-500/40 rounded-full animate-pulse">
                      {item.badge}
                    </span>
                  )}
                </NavLink>
              );
            })}
          </nav>
        </div>

        <div>
          <div className="px-3 mb-2 text-[11px] font-mono font-semibold uppercase tracking-wider text-slate-500">
            Analytics & Governance
          </div>
          <nav className="space-y-1">
            {navItems.slice(3).map((item) => {
              const Icon = item.icon;
              return (
                <NavLink
                  key={item.to}
                  to={item.to}
                  className={({ isActive }) =>
                    `flex items-center justify-between px-3 py-2.5 rounded-lg text-sm font-medium transition-all ${
                      isActive
                        ? 'bg-soc-accent/15 text-soc-accent border border-soc-accent/30 shadow-glow-accent'
                        : 'text-slate-400 hover:text-slate-200 hover:bg-soc-panel/60 border border-transparent'
                    }`
                  }
                >
                  <div className="flex items-center space-x-3">
                    <Icon className="w-4 h-4 shrink-0" />
                    <span>{item.label}</span>
                  </div>
                </NavLink>
              );
            })}
          </nav>
        </div>
      </div>

      {/* Footer Info Box */}
      <div className="p-4 border-t border-soc-border bg-soc-panel/30">
        <div className="bg-soc-panel/60 p-3 rounded-lg border border-soc-border text-xs">
          <div className="flex items-center space-x-2 text-slate-300 font-semibold mb-1">
            <Radio className="w-3.5 h-3.5 text-emerald-400 animate-pulse" />
            <span>XGBoost + MongoDB</span>
          </div>
          <p className="text-[11px] text-slate-400 leading-relaxed">
            Multi-class telemetry classifier with human-in-the-loop decision gating.
          </p>
          <div className="mt-2 pt-2 border-t border-soc-border/60 flex items-center justify-between text-[10px] font-mono text-slate-500">
            <span>Engine: v1.0</span>
            <span className="text-emerald-400">ONLINE</span>
          </div>
        </div>
      </div>
    </aside>
  );
}
