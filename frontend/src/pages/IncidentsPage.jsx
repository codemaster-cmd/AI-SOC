import React, { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  AlertOctagon,
  Search,
  Filter,
  RefreshCw,
  ExternalLink,
  ChevronLeft,
  ChevronRight,
  ShieldCheck,
  Cpu
} from 'lucide-react';
import { api } from '../api/client';
import SeverityBadge from '../components/SeverityBadge';
import StatusBadge from '../components/StatusBadge';
import RiskTierBadge from '../components/RiskTierBadge';
import SimulatedBanner from '../components/SimulatedBanner';
import ApprovalModal from '../components/ApprovalModal';

export default function IncidentsPage() {
  const [incidents, setIncidents] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  // Filters
  const [statusFilter, setStatusFilter] = useState('');
  const [severityFilter, setSeverityFilter] = useState('');
  const [searchQuery, setSearchQuery] = useState('');
  const [limit, setLimit] = useState(50);
  const [skip, setSkip] = useState(0);

  // Modal State
  const [activeModalIncident, setActiveModalIncident] = useState(null);
  const [modalMode, setModalMode] = useState('approve');

  const fetchIncidents = async () => {
    try {
      setLoading(true);
      setError(null);
      const data = await api.getIncidents({
        status: statusFilter || undefined,
        severity: severityFilter || undefined,
        limit,
        skip
      });
      setIncidents(data);
    } catch (err) {
      console.error('Failed to fetch incidents:', err);
      setError(err.message || 'Failed to load incidents from backend.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchIncidents();
  }, [statusFilter, severityFilter, limit, skip]);

  const filteredIncidents = incidents.filter((inc) => {
    if (!searchQuery.trim()) return true;
    const q = searchQuery.toLowerCase();
    return (
      inc.incident_id?.toLowerCase().includes(q) ||
      inc.source_ip?.toLowerCase().includes(q) ||
      inc.destination_ip?.toLowerCase().includes(q) ||
      inc.attack_type?.toLowerCase().includes(q) ||
      inc.prediction?.toLowerCase().includes(q) ||
      inc.recommended_response?.strategy_name?.toLowerCase().includes(q)
    );
  });

  const handleOpenModal = (inc, mode) => {
    setActiveModalIncident(inc);
    setModalMode(mode);
  };

  const handleModalSuccess = () => {
    setActiveModalIncident(null);
    fetchIncidents();
  };

  return (
    <div className="space-y-6">
      {/* Top Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-2 border-b border-soc-border">
        <div>
          <h1 className="text-2xl font-bold font-mono tracking-tight text-slate-100 flex items-center space-x-3">
            <span>SECURITY INCIDENTS CATALOG</span>
          </h1>
          <p className="text-xs text-slate-400 mt-1">
            Live classified network flows, MITRE mappings, Intelligent Risk Scores, and triage status.
          </p>
        </div>

        <button
          onClick={fetchIncidents}
          disabled={loading}
          className="px-3 py-1.5 rounded-lg bg-soc-panel hover:bg-soc-border text-xs font-mono text-slate-300 border border-soc-border flex items-center space-x-1.5 transition-colors self-start sm:self-auto disabled:opacity-50"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin text-soc-accent' : ''}`} />
          <span>Refresh</span>
        </button>
      </div>

      <SimulatedBanner />

      {/* Filter and Search Toolbar */}
      <div className="bg-soc-surface border border-soc-border rounded-xl p-4 shadow-sm space-y-4">
        <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
          {/* Search box */}
          <div className="relative md:col-span-2">
            <Search className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              placeholder="Search by ID, IP, attack type..."
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              className="w-full bg-soc-panel border border-soc-border rounded-lg pl-9 pr-4 py-2 text-xs text-slate-200 placeholder-slate-500 font-mono focus:outline-none focus:border-soc-accent"
            />
          </div>

          {/* Status filter */}
          <div>
            <select
              value={statusFilter}
              onChange={(e) => {
                setStatusFilter(e.target.value);
                setSkip(0);
              }}
              className="w-full bg-soc-panel border border-soc-border rounded-lg px-3 py-2 text-xs text-slate-300 font-mono focus:outline-none focus:border-soc-accent"
            >
              <option value="">All Approval Statuses</option>
              <option value="PENDING_REVIEW">Pending Review</option>
              <option value="APPROVED">Approved</option>
              <option value="MODIFIED_AND_APPROVED">Modified & Approved</option>
              <option value="REJECTED">Rejected</option>
              <option value="AUTO_RESOLVED">Auto Resolved</option>
            </select>
          </div>

          {/* Severity filter */}
          <div>
            <select
              value={severityFilter}
              onChange={(e) => {
                setSeverityFilter(e.target.value);
                setSkip(0);
              }}
              className="w-full bg-soc-panel border border-soc-border rounded-lg px-3 py-2 text-xs text-slate-300 font-mono focus:outline-none focus:border-soc-accent"
            >
              <option value="">All Severities</option>
              <option value="CRITICAL">Critical (P1)</option>
              <option value="HIGH">High (P2)</option>
              <option value="MEDIUM">Medium (P3)</option>
              <option value="LOW">Low (P4)</option>
              <option value="INFORMATIONAL">Informational</option>
            </select>
          </div>
        </div>

        <div className="flex items-center justify-between text-xs font-mono text-slate-400 pt-1 border-t border-soc-border/60">
          <div>
            Showing <span className="text-slate-200 font-bold">{filteredIncidents.length}</span> records
            {searchQuery && ' (filtered)'}
          </div>
          <div className="flex items-center space-x-2">
            <span>Items per page:</span>
            <select
              value={limit}
              onChange={(e) => {
                setLimit(Number(e.target.value));
                setSkip(0);
              }}
              className="bg-soc-panel border border-soc-border rounded px-2 py-0.5 text-xs text-slate-300 font-mono"
            >
              <option value="25">25</option>
              <option value="50">50</option>
              <option value="100">100</option>
            </select>
          </div>
        </div>
      </div>

      {error && (
        <div className="p-4 bg-rose-500/15 border border-rose-500/30 rounded-lg text-rose-300 text-sm flex items-center justify-between">
          <span>{error}</span>
          <button onClick={fetchIncidents} className="underline text-xs font-mono">Retry</button>
        </div>
      )}

      {/* Incidents Table */}
      <div className="bg-soc-surface border border-soc-border rounded-xl shadow-sm overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-soc-panel/80 text-slate-400 font-mono uppercase tracking-wider border-b border-soc-border">
              <tr>
                <th className="py-3 px-4">Incident ID</th>
                <th className="py-3 px-4">Timestamp</th>
                <th className="py-3 px-4">Telemetry Path</th>
                <th className="py-3 px-4">Attack Type</th>
                <th className="py-3 px-4">Severity</th>
                <th className="py-3 px-4">Risk Tier</th>
                <th className="py-3 px-4">Approval Status</th>
                <th className="py-3 px-4">Recommended Response</th>
                <th className="py-3 px-4 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-soc-border font-mono">
              {loading && incidents.length === 0 ? (
                <tr>
                  <td colSpan="9" className="py-12 text-center text-slate-400">
                    <RefreshCw className="w-6 h-6 text-soc-accent animate-spin mx-auto mb-2" />
                    Fetching incident records...
                  </td>
                </tr>
              ) : filteredIncidents.length === 0 ? (
                <tr>
                  <td colSpan="9" className="py-12 text-center text-slate-500">
                    No incidents matching current criteria found.
                  </td>
                </tr>
              ) : (
                filteredIncidents.map((inc) => {
                  const isHighOrCritical = inc.severity === 'CRITICAL' || inc.severity === 'HIGH';
                  const isPending = inc.approval_status === 'PENDING_REVIEW';
                  const rec = inc.recommended_response || {};

                  return (
                    <tr key={inc.incident_id} className="hover:bg-soc-panel/40 transition-colors">
                      <td className="py-3 px-4 font-semibold text-slate-200">
                        <Link
                          to={`/incidents/${inc.incident_id}`}
                          className="hover:text-soc-accent hover:underline flex items-center space-x-1"
                        >
                          <span>{inc.incident_id}</span>
                        </Link>
                      </td>
                      <td className="py-3 px-4 text-slate-400 whitespace-nowrap">
                        {inc.timestamp ? inc.timestamp.replace('T', ' ').slice(0, 19) : 'N/A'}
                      </td>
                      <td className="py-3 px-4 text-slate-300">
                        <div>{inc.source_ip}</div>
                        <div className="text-[11px] text-slate-500">
                          &rarr; {inc.destination_ip}:{inc.destination_port}
                        </div>
                      </td>
                      <td className="py-3 px-4">
                        <span className="font-semibold text-slate-200">
                          {inc.attack_type || inc.prediction}
                        </span>
                        <div className="text-[10px] text-slate-500">
                          Prob: {(inc.attack_probability * 100).toFixed(1)}%
                        </div>
                      </td>
                      <td className="py-3 px-4">
                        <SeverityBadge severity={inc.severity} />
                      </td>
                      <td className="py-3 px-4">
                        <RiskTierBadge priorityTier={inc.priority_tier} score={inc.risk_score} />
                      </td>
                      <td className="py-3 px-4">
                        <StatusBadge status={inc.approval_status} />
                      </td>
                      <td className="py-3 px-4 max-w-[200px] truncate" title={rec.strategy_name || 'None'}>
                        {rec.strategy_name ? (
                          <div>
                            <span className="font-semibold text-slate-300">{rec.action_type || rec.strategy_name}</span>
                            <div className="text-[10px] text-slate-500 truncate">{rec.strategy_name}</div>
                          </div>
                        ) : (
                          <span className="text-slate-500">None</span>
                        )}
                      </td>
                      <td className="py-3 px-4 text-right">
                        <div className="flex items-center justify-end space-x-1.5">
                          {isHighOrCritical && isPending && (
                            <button
                              onClick={() => handleOpenModal(inc, 'approve')}
                              className="px-2 py-1 rounded bg-emerald-500/20 hover:bg-emerald-500/30 text-emerald-300 border border-emerald-500/40 text-[11px] transition-colors"
                              title="Triage & Approve"
                            >
                              Triage
                            </button>
                          )}
                          <Link
                            to={`/incidents/${inc.incident_id}`}
                            className="p-1.5 rounded bg-soc-panel hover:bg-soc-border text-slate-300 hover:text-white border border-soc-border transition-colors"
                            title="View Incident Dossier"
                          >
                            <ExternalLink className="w-3.5 h-3.5" />
                          </Link>
                        </div>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>

        {/* Pagination controls */}
        <div className="p-4 border-t border-soc-border flex items-center justify-between text-xs font-mono text-slate-400">
          <div>
            Offset: <span className="text-slate-200">{skip}</span> to{' '}
            <span className="text-slate-200">{skip + filteredIncidents.length}</span>
          </div>
          <div className="flex items-center space-x-2">
            <button
              onClick={() => setSkip(Math.max(0, skip - limit))}
              disabled={skip === 0 || loading}
              className="p-1.5 rounded bg-soc-panel hover:bg-soc-border disabled:opacity-30 border border-soc-border text-slate-300"
            >
              <ChevronLeft className="w-4 h-4" />
            </button>
            <button
              onClick={() => setSkip(skip + limit)}
              disabled={filteredIncidents.length < limit || loading}
              className="p-1.5 rounded bg-soc-panel hover:bg-soc-border disabled:opacity-30 border border-soc-border text-slate-300"
            >
              <ChevronRight className="w-4 h-4" />
            </button>
          </div>
        </div>
      </div>

      {/* HITL Action Modal */}
      {activeModalIncident && (
        <ApprovalModal
          incident={activeModalIncident}
          initialMode={modalMode}
          onClose={() => setActiveModalIncident(null)}
          onSuccess={handleModalSuccess}
        />
      )}
    </div>
  );
}
