import React from 'react';
import { ShieldCheck, Info } from 'lucide-react';

export default function SimulatedBanner() {
  return (
    <div className="bg-slate-900/90 border-b border-sky-900/40 px-4 py-2 text-xs text-sky-200/90 flex flex-wrap items-center justify-between gap-2 shadow-inner">
      <div className="flex items-center gap-2">
        <span className="flex items-center gap-1 font-semibold text-sky-400 bg-sky-950/80 px-2 py-0.5 rounded border border-sky-800/60">
          <ShieldCheck className="w-3.5 h-3.5 text-sky-400" />
          SIMULATED ENVIRONMENT ONLY
        </span>
        <span className="hidden sm:inline text-slate-400">
          All containment actions (BLOCK_IP, ISOLATE_HOST, RATE_LIMIT) are simulated. Zero live firewall or OS commands are executed.
        </span>
      </div>
      <div className="flex items-center gap-1.5 text-slate-400">
        <Info className="w-3.5 h-3.5 text-slate-400" />
        <span>Academic Prototype Decision Support Mode</span>
      </div>
    </div>
  );
}
