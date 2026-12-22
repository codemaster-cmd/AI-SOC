import React from 'react';

export default function RiskTierBadge({ tier, score }) {
  const t = (tier || 'P3 Medium').toUpperCase();

  let styles = 'bg-slate-800 text-slate-300 border-slate-700';

  if (t.includes('P1') || t.includes('CRITICAL')) {
    styles = 'bg-red-950/80 text-red-200 border-red-700 font-bold';
  } else if (t.includes('P2') || t.includes('HIGH')) {
    styles = 'bg-orange-950/80 text-orange-200 border-orange-700 font-semibold';
  } else if (t.includes('P3') || t.includes('MEDIUM')) {
    styles = 'bg-amber-950/70 text-amber-200 border-amber-700';
  } else if (t.includes('P4') || t.includes('LOW')) {
    styles = 'bg-emerald-950/70 text-emerald-200 border-emerald-700';
  }

  return (
    <span className={`inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded text-xs border ${styles}`}>
      <span className="tracking-wide">{tier || 'P3 Medium'}</span>
      {score !== undefined && score !== null && (
        <span className="opacity-80 font-mono text-[11px]">({Number(score).toFixed(1)})</span>
      )}
    </span>
  );
}
