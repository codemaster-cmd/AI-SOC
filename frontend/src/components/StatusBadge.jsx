import React from 'react';

export default function StatusBadge({ status, isExecuted }) {
  const st = (status || 'PENDING_REVIEW').toUpperCase();

  let label = st;
  let styles = 'bg-slate-800 text-slate-300 border-slate-700';

  if (st === 'APPROVED') {
    label = isExecuted ? 'APPROVED (EXECUTED)' : 'APPROVED';
    styles = 'bg-emerald-950/70 text-emerald-300 border-emerald-800/80';
  } else if (st === 'MODIFIED_AND_APPROVED') {
    label = 'MODIFIED & APPROVED';
    styles = 'bg-teal-950/70 text-teal-300 border-teal-800/80';
  } else if (st === 'REJECTED') {
    label = 'REJECTED';
    styles = 'bg-rose-950/70 text-rose-300 border-rose-800/80';
  } else if (st === 'AUTO_RESOLVED') {
    label = 'AUTO-EXECUTED';
    styles = 'bg-blue-950/70 text-blue-300 border-blue-800/80';
  } else if (st === 'PENDING_REVIEW') {
    label = 'PENDING REVIEW';
    styles = 'bg-amber-950/70 text-amber-300 border-amber-800/80';
  }

  return (
    <span className={`inline-flex items-center px-2 py-0.5 rounded text-xs font-medium border ${styles}`}>
      {label}
    </span>
  );
}
