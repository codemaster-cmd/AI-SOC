import React from 'react';

export default function SeverityBadge({ severity }) {
  const sev = (severity || 'UNKNOWN').toUpperCase();

  let styles = 'bg-slate-800 text-slate-300 border-slate-700';
  let dotColor = 'bg-slate-400';

  if (sev === 'CRITICAL') {
    styles = 'bg-red-950/70 text-red-300 border-red-800/80 shadow-sm shadow-red-900/30';
    dotColor = 'bg-red-500 animate-pulse';
  } else if (sev === 'HIGH') {
    styles = 'bg-orange-950/70 text-orange-300 border-orange-800/80';
    dotColor = 'bg-orange-500';
  } else if (sev === 'MEDIUM') {
    styles = 'bg-yellow-950/60 text-yellow-300 border-yellow-800/70';
    dotColor = 'bg-yellow-400';
  } else if (sev === 'LOW') {
    styles = 'bg-blue-950/60 text-blue-300 border-blue-800/70';
    dotColor = 'bg-blue-400';
  } else if (sev === 'INFORMATIONAL' || sev === 'INFO') {
    styles = 'bg-slate-800/80 text-slate-300 border-slate-700';
    dotColor = 'bg-slate-400';
  }

  return (
    <span className={`inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-xs font-semibold border ${styles}`}>
      <span className={`w-1.5 h-1.5 rounded-full ${dotColor}`} />
      {sev}
    </span>
  );
}
