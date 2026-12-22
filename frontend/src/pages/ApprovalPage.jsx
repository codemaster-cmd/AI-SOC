import React, { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  ShieldCheck,
  CheckCircle,
  XCircle,
  Edit3,
  AlertTriangle,
  Flame,
  Clock,
  RefreshCw,
  Terminal,
  ExternalLink,
  ShieldAlert
} from 'lucide-react';
import { api } from '../api/client';
import SeverityBadge from '../components/SeverityBadge';
import StatusBadge from '../components/StatusBadge';
import RiskTierBadge from '../components/RiskTierBadge';
import SimulatedBanner from '../components/SimulatedBanner';
import ApprovalModal from '../components/ApprovalModal';

export default function ApprovalPage() {
  const [incidents, setIncidents] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [severityFilter, setSeverityFilter] = useState(''); // '' | 'CRITICAL' | 'HIGH'

  // Modal State
  const [selectedIncident, setSelectedIncident] = useState(null);
  const [modalMode, setModalMode] = useState('approve');

  const fetchPendingIncidents = async () => {
    try {
      setLoading(true);
      setError(null);
      // Fetch incidents awaiting review
      const data = await api.getIncidents({
        status: 'PENDING_REVIEW',
        severity: severityFilter || undefined,
        limit: 100
      });
      // Sort so CRITICAL appears first, then HIGH
      const sorted = [...data].sort((a, b) => {
        const order = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 };
        return (order[a.severity] ?? 9) - (order[b.severity] ?? 9);
      });
      setIncidents(sorted);
    } catch (err) {
      console.error('Failed to load pending incidents:', err);
      setError(err.message || 'Failed to fetch pending approval queue.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchPendingIncidents();
  }, [severityFilter]);

  const handleOpenAction = (inc, mode) => {
    setSelectedIncident(inc);
    setModalMode(mode);
  };

  const handleSuccess = () => {
    setSelectedIncident(null);
    fetchPendingIncidents();
  };

  return (
    <div className="space-y-6">
      {/* Top Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-2 border-b border-soc-border">
        <div>
          <h1 className="text-2xl font-bold font-mono tracking-tight text-slate-100 flex items-center space-x-3">
            <span>HUMAN-IN-THE-LOOP (HITL) APPROVAL QUEUE</span>
          </h1>
          <p className="text-xs text-slate-400 mt-1">
            Mandatory governance triage for Critical & High severity incidents prior to simulated response execution.
          </p>
        </div>

        <button
          onClick={fetchPendingIncidents}
          disabled={loading}
          className="px-3 py-1.5 rounded-lg bg-soc-panel hover:bg-soc-border text-xs font-mono text-slate-300 border border-soc-border flex items-center space-x-1.5 transition-colors self-start sm:self-auto disabled:opacity-50"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin text-soc-accent' : ''}`} />
          <span>Refresh Queue</span>
        </button>
      </div>

      <SimulatedBanner />

      {/* Governance Policy Box */}
      <div className="bg-soc-panel/50 border border-amber-500/30 rounded-xl p-4 text-xs font-mono text-slate-300 grid grid-cols-1 md:grid-cols-4 gap-4">
        <div className="flex items-start space-x-2">
          <Flame className="w-4 h-4 text-red-500 shrink-0 mt-0.5" />
          <div>
            <strong className="text-red-400 block">Critical (P1)</strong>
            <span className="text-slate-400">Analyst approval required</span>
          </div>
        </div>

        <div className="flex items-start space-x-2">
          <AlertTriangle className="w-4 h-4 text-orange-400 shrink-0 mt-0.5" />
          <div>
            <strong className="text-orange-300 block">High (P2)</strong>
            <span className="text-slate-400">Analyst approval required</span>
          </div>
        </div>

        <div className="flex items-start space-x-2">
          <Clock className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
          <div>
            <strong className="text-amber-300 block">Medium (P3)</strong>
            <span className="text-slate-400">Optional analyst review</span>
          </div>
        </div>

        <div className="flex items-start space-x-2">
          <CheckCircle className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
          <div>
            <strong className="text-emerald-300 block">Low (P4)</strong>
            <span className="text-slate-400">Automatic simulated execution</span>
          </div>
        </div>
      </div>

      {/* Filter Tabs */}
      <div className="flex items-center space-x-2 text-xs font-mono">
        <button
          onClick={() => setSeverityFilter('')}
          className={`px-3 py-1.5 rounded-lg border transition-colors ${
            severityFilter === ''
              ? 'bg-soc-accent/20 border-soc-accent text-soc-accent font-bold'
              : 'bg-soc-panel border-soc-border text-slate-400 hover:text-slate-200'
          }`}
        >
          All Pending ({incidents.length})
        </button>
        <button
          onClick={() => setSeverityFilter('CRITICAL')}
          className={`px-3 py-1.5 rounded-lg border transition-colors ${
            severityFilter === 'CRITICAL'
              ? 'bg-red-500/20 border-red-500 text-red-300 font-bold'
              : 'bg-soc-panel border-soc-border text-slate-400 hover:text-slate-200'
          }`}
        >
          Critical Only
        </button>
        <button
          onClick={() => setSeverityFilter('HIGH')}
          className={`px-3 py-1.5 rounded-lg border transition-colors ${
            severityFilter === 'HIGH'
              ? 'bg-orange-500/20 border-orange-500 text-orange-300 font-bold'
              : 'bg-soc-panel border-soc-border text-slate-400 hover:text-slate-200'
          }`}
        >
          High Only
        </button>
      </div>

      {error && (
        <div className="p-4 bg-rose-500/15 border border-rose-500/30 rounded-lg text-rose-300 text-sm">
          {error}
        </div>
      )}

      {/* Pending Incidents Cards / Queue List */}
      <div className="space-y-4">
        {loading && incidents.length === 0 ? (
          <div className="bg-soc-surface border border-soc-border rounded-xl p-12 text-center text-slate-400 font-mono text-xs">
            <RefreshCw className="w-6 h-6 text-soc-accent animate-spin mx-auto mb-2" />
            Loading triage queue...
          </div>
        ) : incidents.length === 0 ? (
          <div className="bg-soc-surface border border-soc-border rounded-xl p-12 text-center text-slate-400 font-mono space-y-2">
            <ShieldCheck className="w-10 h-10 text-emerald-400 mx-auto" />
            <h3 className="text-sm font-bold text-slate-200">Triage Queue Clear</h3>
            <p className="text-xs text-slate-500">
              No Critical or High incidents currently awaiting analyst approval.
            </p>
          </div>
        ) : (
          incidents.map((inc) => {
            const rec = inc.recommended_response || {};
            const mitre = inc.mitre_info || {};

            return (
              <div
                key={inc.incident_id}
                className="bg-soc-surface border border-soc-border rounded-xl p-5 shadow-sm space-y-4 hover:border-slate-600 transition-all"
              >
                {/* Header row */}
                <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3 pb-3 border-b border-soc-border">
                  <div className="flex flex-wrap items-center gap-2 font-mono">
                    <Link
                      to={`/incidents/${inc.incident_id}`}
                      className="text-base font-bold text-slate-100 hover:text-soc-accent hover:underline"
                    >
                      {inc.incident_id}
                    </Link>
                    <span className="text-slate-500">•</span>
                    <span className="text-sm font-semibold text-rose-400">
                      {inc.attack_type || inc.prediction}
                    </span>
                    <SeverityBadge severity={inc.severity} />
                    <RiskTierBadge priorityTier={inc.priority_tier} score={inc.risk_score} />
                    <StatusBadge status={inc.approval_status} />
                  </div>

                  {/* HITL Action Buttons: [Approve] [Reject] [Modify] */}
                  <div className="flex items-center space-x-2">
                    <button
                      onClick={() => handleOpenAction(inc, 'approve')}
                      className="px-3.5 py-1.5 rounded-lg bg-emerald-500/20 hover:bg-emerald-500/30 text-emerald-300 border border-emerald-500/40 text-xs font-mono font-semibold flex items-center space-x-1.5 transition-colors shadow-sm"
                    >
                      <CheckCircle className="w-3.5 h-3.5" />
                      <span>Approve</span>
                    </button>

                    <button
                      onClick={() => handleOpenAction(inc, 'modify')}
                      className="px-3.5 py-1.5 rounded-lg bg-amber-500/20 hover:bg-amber-500/30 text-amber-300 border border-amber-500/40 text-xs font-mono font-semibold flex items-center space-x-1.5 transition-colors shadow-sm"
                    >
                      <Edit3 className="w-3.5 h-3.5" />
                      <span>Modify</span>
                    </button>

                    <button
                      onClick={() => handleOpenAction(inc, 'reject')}
                      className="px-3.5 py-1.5 rounded-lg bg-rose-500/20 hover:bg-rose-500/30 text-rose-300 border border-rose-500/40 text-xs font-mono font-semibold flex items-center space-x-1.5 transition-colors shadow-sm"
                    >
                      <XCircle className="w-3.5 h-3.5" />
                      <span>Reject</span>
                    </button>

                    <Link
                      to={`/incidents/${inc.incident_id}`}
                      className="p-1.5 rounded-lg bg-soc-panel hover:bg-soc-border text-slate-400 hover:text-white border border-soc-border transition-colors"
                      title="Inspect Full Incident Dossier"
                    >
                      <ExternalLink className="w-3.5 h-3.5" />
                    </Link>
                  </div>
                </div>

                {/* Details grid */}
                <div className="grid grid-cols-1 md:grid-cols-4 gap-4 text-xs font-mono">
                  <div className="bg-soc-panel/50 p-3 rounded-lg border border-soc-border">
                    <span className="text-slate-400 block mb-1">Telemetry Vector</span>
                    <span className="text-slate-200 font-bold">{inc.source_ip}</span>
                    <span className="text-[10px] text-slate-500 block">
                      &rarr; {inc.destination_ip}:{inc.destination_port}
                    </span>
                  </div>

                  <div className="bg-soc-panel/50 p-3 rounded-lg border border-soc-border">
                    <span className="text-slate-400 block mb-1">MITRE ATT&CK</span>
                    <span className="text-slate-200 font-bold">{mitre.technique_name || 'N/A'}</span>
                    <span className="text-[10px] text-soc-accent block">
                      {mitre.technique_id} • {mitre.tactic}
                    </span>
                  </div>

                  <div className="bg-soc-panel/50 p-3 rounded-lg border border-soc-border">
                    <span className="text-slate-400 block mb-1">AI Recommendation</span>
                    <span className="text-slate-200 font-bold">{rec.strategy_name || 'Pending Simulation'}</span>
                    <span className="text-[10px] text-slate-500 block">
                      Action: {rec.action_type || 'CONTAINMENT'}
                    </span>
                  </div>

                  <div className="bg-soc-panel/50 p-3 rounded-lg border border-soc-border">
                    <span className="text-slate-400 block mb-1">Decision Score</span>
                    <span className="text-soc-accent font-bold text-base">
                      {rec.decision_score !== undefined ? rec.decision_score.toFixed(2) : 'N/A'}
                    </span>
                    <span className="text-[10px] text-slate-500 block">
                      SE: {rec.security_effectiveness?.toFixed(1) || 'N/A'} | BI: {rec.business_impact?.toFixed(1) || 'N/A'}
                    </span>
                  </div>
                </div>

                {/* Simulated command syntax preview */}
                {rec.simulated_command && (
                  <div className="bg-slate-950 p-3 rounded-lg border border-soc-border text-xs font-mono flex items-center justify-between">
                    <div className="flex items-center space-x-2 truncate">
                      <Terminal className="w-3.5 h-3.5 text-soc-accent shrink-0" />
                      <span className="text-slate-400 shrink-0">Command:</span>
                      <code className="text-slate-200 truncate select-all">{rec.simulated_command}</code>
                    </div>
                    <span className="text-[10px] text-amber-400 shrink-0 ml-4 font-mono">SIMULATED ONLY</span>
                  </div>
                )}
              </div>
            );
          })
        )}
      </div>

      {/* Approval Modal */}
      {selectedIncident && (
        <ApprovalModal
          incident={selectedIncident}
          initialMode={modalMode}
          onClose={() => setSelectedIncident(null)}
          onSuccess={handleSuccess}
        />
      )}
    </div>
  );
}
