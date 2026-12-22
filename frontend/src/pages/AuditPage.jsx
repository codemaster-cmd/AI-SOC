import React, { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  FileText,
  Search,
  RefreshCw,
  CheckCircle,
  XCircle,
  Edit3,
  Cpu,
  Clock,
  ChevronDown,
  ChevronUp,
  Activity,
  GitBranch,
  X,
  ShieldAlert,
  Sparkles,
  PlayCircle
} from 'lucide-react';
import { api } from '../api/client';
import SimulatedBanner from '../components/SimulatedBanner';

const EVENT_TYPE_OPTIONS = [
  { value: '', label: 'All Lifecycle Event Types' },
  { value: 'INCIDENT_CREATED', label: 'INCIDENT_CREATED' },
  { value: 'PREDICTION_GENERATED', label: 'PREDICTION_GENERATED' },
  { value: 'RESPONSE_CANDIDATES_GENERATED', label: 'RESPONSE_CANDIDATES_GENERATED' },
  { value: 'SIMULATION_COMPLETED', label: 'SIMULATION_COMPLETED' },
  { value: 'RECOMMENDATION_GENERATED', label: 'RECOMMENDATION_GENERATED' },
  { value: 'ANALYST_APPROVAL', label: 'ANALYST_APPROVAL' },
  { value: 'ANALYST_REJECTION', label: 'ANALYST_REJECTION' },
  { value: 'ANALYST_MODIFICATION', label: 'ANALYST_MODIFICATION' },
  { value: 'SIMULATED_RESPONSE_COMPLETED', label: 'SIMULATED_RESPONSE_COMPLETED' },
  { value: 'UNAUTHORIZED_EXECUTION_ATTEMPT', label: 'UNAUTHORIZED_EXECUTION_ATTEMPT' }
];

export default function AuditPage() {
  const [logs, setLogs] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  // Filters
  const [eventTypeFilter, setEventTypeFilter] = useState('');
  const [search, setSearch] = useState('');
  const [expandedLogId, setExpandedLogId] = useState(null);

  // Incident Lifecycle Inspector state
  const [selectedIncidentId, setSelectedIncidentId] = useState(null);
  const [lifecycleEvents, setLifecycleEvents] = useState([]);
  const [lifecycleLoading, setLifecycleLoading] = useState(false);

  const fetchLogs = async () => {
    try {
      setLoading(true);
      setError(null);
      const data = await api.getAuditLogs({
        limit: 200,
        skip: 0,
        event_type: eventTypeFilter || undefined
      });
      setLogs(Array.isArray(data) ? data : []);
    } catch (err) {
      console.error('Failed to load audit logs:', err);
      setError(err.message || 'Failed to fetch audit log records from backend.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchLogs();
  }, [eventTypeFilter]);

  const inspectLifecycle = async (incidentId) => {
    if (!incidentId) return;
    setSelectedIncidentId(incidentId);
    setLifecycleLoading(true);
    try {
      const data = await api.getIncidentLifecycle(incidentId);
      setLifecycleEvents(data.lifecycle_events || []);
    } catch (err) {
      console.error('Failed to load incident lifecycle:', err);
      setLifecycleEvents([]);
    } finally {
      setLifecycleLoading(false);
    }
  };

  const getEventBadge = (eventType) => {
    const et = (eventType || '').toUpperCase();
    if (et.includes('APPROVAL')) {
      return (
        <span className="px-2 py-0.5 rounded-full bg-emerald-500/20 text-emerald-300 border border-emerald-500/40 text-[10px] font-bold inline-flex items-center space-x-1">
          <CheckCircle className="w-3 h-3" />
          <span>{et}</span>
        </span>
      );
    }
    if (et.includes('MODIFICATION') || et.includes('MODIFY')) {
      return (
        <span className="px-2 py-0.5 rounded-full bg-amber-500/20 text-amber-300 border border-amber-500/40 text-[10px] font-bold inline-flex items-center space-x-1">
          <Edit3 className="w-3 h-3" />
          <span>{et}</span>
        </span>
      );
    }
    if (et.includes('REJECTION') || et.includes('REJECT') || et.includes('UNAUTHORIZED')) {
      return (
        <span className="px-2 py-0.5 rounded-full bg-rose-500/20 text-rose-300 border border-rose-500/40 text-[10px] font-bold inline-flex items-center space-x-1">
          <XCircle className="w-3 h-3" />
          <span>{et}</span>
        </span>
      );
    }
    if (et.includes('SIMULATED_RESPONSE_COMPLETED')) {
      return (
        <span className="px-2 py-0.5 rounded-full bg-cyan-500/20 text-cyan-300 border border-cyan-500/40 text-[10px] font-bold inline-flex items-center space-x-1">
          <PlayCircle className="w-3 h-3" />
          <span>{et}</span>
        </span>
      );
    }
    if (et.includes('RECOMMENDATION') || et.includes('SIMULATION')) {
      return (
        <span className="px-2 py-0.5 rounded-full bg-violet-500/20 text-violet-300 border border-violet-500/40 text-[10px] font-bold inline-flex items-center space-x-1">
          <Sparkles className="w-3 h-3" />
          <span>{et}</span>
        </span>
      );
    }
    return (
      <span className="px-2 py-0.5 rounded-full bg-blue-500/20 text-blue-300 border border-blue-500/40 text-[10px] font-bold inline-flex items-center space-x-1">
        <Cpu className="w-3 h-3" />
        <span>{et}</span>
      </span>
    );
  };

  const filteredLogs = logs.filter((log) => {
    const q = search.toLowerCase();
    const incId = log.incident_id || log.details?.incident_id || '';
    const eventType = log.event_type || log.action || '';
    const decisionInfo = log.decision_info || log.details || {};
    const matchesSearch =
      !q ||
      incId.toLowerCase().includes(q) ||
      (log.actor || '').toLowerCase().includes(q) ||
      eventType.toLowerCase().includes(q) ||
      (log.action || '').toLowerCase().includes(q) ||
      (log.model_version || '').toLowerCase().includes(q) ||
      JSON.stringify(decisionInfo).toLowerCase().includes(q);

    return matchesSearch;
  });

  const toggleExpand = (id) => {
    setExpandedLogId(expandedLogId === id ? null : id);
  };

  return (
    <div className="space-y-6">
      {/* Top Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-2 border-b border-soc-border">
        <div>
          <h1 className="text-2xl font-bold font-mono tracking-tight text-slate-100 flex items-center space-x-3">
            <FileText className="w-6 h-6 text-soc-accent" />
            <span>IMMUTABLE AUDIT & LIFECYCLE LOGS</span>
          </h1>
          <p className="text-xs text-slate-400 mt-1">
            End-to-end tamper-evident trail covering detection, simulation, recommendation, analyst governance, and simulated response completion.
          </p>
        </div>

        <button
          onClick={fetchLogs}
          disabled={loading}
          className="px-3 py-1.5 rounded-lg bg-soc-panel hover:bg-soc-border text-xs font-mono text-slate-300 border border-soc-border flex items-center space-x-1.5 transition-colors self-start sm:self-auto disabled:opacity-50"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin text-soc-accent' : ''}`} />
          <span>Refresh Audit Trail</span>
        </button>
      </div>

      <SimulatedBanner />

      {/* Incident Lifecycle Inspector Panel */}
      {selectedIncidentId && (
        <div className="bg-soc-surface border border-soc-accent/40 rounded-xl p-5 shadow-lg space-y-4">
          <div className="flex items-center justify-between border-b border-soc-border pb-3">
            <div className="flex items-center space-x-2.5">
              <GitBranch className="w-5 h-5 text-soc-accent" />
              <div>
                <h2 className="text-sm font-mono font-bold text-slate-100">
                  INCIDENT LIFECYCLE TIMELINE: <span className="text-soc-accent">{selectedIncidentId}</span>
                </h2>
                <p className="text-[11px] text-slate-400">
                  Chronological audit progression from detection to simulated mitigation
                </p>
              </div>
            </div>
            <div className="flex items-center space-x-3">
              <Link
                to={`/incidents/${selectedIncidentId}`}
                className="text-xs font-mono text-soc-accent hover:underline"
              >
                Open Incident Details →
              </Link>
              <button
                onClick={() => setSelectedIncidentId(null)}
                className="p-1.5 rounded-lg bg-soc-panel hover:bg-soc-border text-slate-400 hover:text-white"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
          </div>

          {lifecycleLoading ? (
            <div className="py-8 text-center text-xs font-mono text-slate-400">
              <RefreshCw className="w-5 h-5 text-soc-accent animate-spin mx-auto mb-2" />
              Loading incident lifecycle events...
            </div>
          ) : lifecycleEvents.length === 0 ? (
            <div className="py-6 text-center text-xs font-mono text-slate-500">
              No lifecycle audit records found for {selectedIncidentId}.
            </div>
          ) : (
            <div className="relative pl-6 border-l-2 border-soc-border space-y-4">
              {lifecycleEvents.map((ev, i) => {
                const evType = ev.event_type || ev.action;
                const info = ev.decision_info || ev.details || {};
                return (
                  <div key={ev.log_id || i} className="relative bg-soc-panel/60 border border-soc-border rounded-lg p-3.5">
                    <span className="absolute -left-[31px] top-4 w-3 h-3 rounded-full bg-soc-accent border-2 border-soc-surface" />
                    <div className="flex flex-wrap items-center justify-between gap-2 mb-2">
                      <div className="flex items-center space-x-2">
                        {getEventBadge(evType)}
                        <span className="text-[11px] font-mono text-slate-400">
                          Actor: <strong className="text-slate-200">{ev.actor || 'system'}</strong>
                        </span>
                      </div>
                      <div className="flex items-center space-x-3 text-[11px] font-mono text-slate-400">
                        <span>Model: <strong className="text-slate-300">{ev.model_version || 'xgboost_v1.0'}</strong></span>
                        <span className="flex items-center space-x-1">
                          <Clock className="w-3 h-3" />
                          <span>{ev.timestamp ? ev.timestamp.replace('T', ' ').slice(0, 19) : 'N/A'}</span>
                        </span>
                      </div>
                    </div>
                    <pre className="text-[11px] font-mono text-slate-300 bg-slate-950/70 p-2.5 rounded border border-soc-border/60 overflow-x-auto">
                      {JSON.stringify(info, null, 2)}
                    </pre>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      )}

      {/* Filter and Search Bar */}
      <div className="bg-soc-surface border border-soc-border rounded-xl p-4 shadow-sm flex flex-col md:flex-row gap-4 font-mono text-xs">
        <div className="relative flex-1">
          <Search className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            placeholder="Search audit trail by incident ID, event type, actor, model version, decision info..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            className="w-full bg-soc-panel border border-soc-border rounded-lg pl-9 pr-4 py-2 text-slate-200 placeholder-slate-500 focus:outline-none focus:border-soc-accent"
          />
        </div>

        <div className="w-full md:w-72">
          <select
            value={eventTypeFilter}
            onChange={(e) => setEventTypeFilter(e.target.value)}
            className="w-full bg-soc-panel border border-soc-border rounded-lg px-3 py-2 text-slate-300 focus:outline-none focus:border-soc-accent"
          >
            {EVENT_TYPE_OPTIONS.map((opt) => (
              <option key={opt.value} value={opt.value}>
                {opt.label}
              </option>
            ))}
          </select>
        </div>
      </div>

      {error && (
        <div className="p-4 bg-rose-500/15 border border-rose-500/30 rounded-lg text-rose-300 text-sm">
          {error}
        </div>
      )}

      {/* Audit Log Table */}
      <div className="bg-soc-surface border border-soc-border rounded-xl shadow-sm overflow-hidden font-mono">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-soc-panel/80 text-slate-400 uppercase tracking-wider border-b border-soc-border">
              <tr>
                <th className="py-3 px-4">Timestamp</th>
                <th className="py-3 px-4">Incident ID</th>
                <th className="py-3 px-4">Event Type / Action</th>
                <th className="py-3 px-4">Actor</th>
                <th className="py-3 px-4">Model Version</th>
                <th className="py-3 px-4">Lifecycle</th>
                <th className="py-3 px-4 text-right">Details</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-soc-border">
              {loading && logs.length === 0 ? (
                <tr>
                  <td colSpan="7" className="py-12 text-center text-slate-400">
                    <RefreshCw className="w-6 h-6 text-soc-accent animate-spin mx-auto mb-2" />
                    Fetching immutable audit logs...
                  </td>
                </tr>
              ) : filteredLogs.length === 0 ? (
                <tr>
                  <td colSpan="7" className="py-12 text-center text-slate-500">
                    No audit records matching query found.
                  </td>
                </tr>
              ) : (
                filteredLogs.map((log, idx) => {
                  const incId = log.incident_id || log.details?.incident_id || null;
                  const eventType = log.event_type || log.action;
                  const logKey = log.log_id || log._id || `${incId}-${idx}`;
                  const isExpanded = expandedLogId === logKey;
                  const decisionInfo = log.decision_info || log.details || {};
                  const actor = log.actor || log.analyst_id || decisionInfo.analyst_identifier || 'system';
                  const modelVersion = log.model_version || decisionInfo.model_version || 'xgboost_v1.0';

                  return (
                    <React.Fragment key={logKey}>
                      <tr
                        onClick={() => toggleExpand(logKey)}
                        className="hover:bg-soc-panel/40 cursor-pointer transition-colors"
                      >
                        <td className="py-3 px-4 text-slate-400 whitespace-nowrap">
                          {log.timestamp ? log.timestamp.replace('T', ' ').slice(0, 19) : 'N/A'}
                        </td>
                        <td className="py-3 px-4 font-semibold text-slate-200">
                          {incId ? (
                            <Link
                              to={`/incidents/${incId}`}
                              onClick={(e) => e.stopPropagation()}
                              className="hover:text-soc-accent hover:underline"
                            >
                              {incId}
                            </Link>
                          ) : (
                            <span className="text-slate-500">N/A</span>
                          )}
                        </td>
                        <td className="py-3 px-4">{getEventBadge(eventType)}</td>
                        <td className="py-3 px-4 text-slate-300">
                          <span className="font-semibold text-slate-200">{actor}</span>
                        </td>
                        <td className="py-3 px-4 text-slate-300">{modelVersion}</td>
                        <td className="py-3 px-4">
                          {incId ? (
                            <button
                              type="button"
                              onClick={(e) => {
                                e.stopPropagation();
                                inspectLifecycle(incId);
                              }}
                              className="px-2 py-1 rounded bg-soc-accent/15 hover:bg-soc-accent/25 text-soc-accent border border-soc-accent/30 text-[10px] inline-flex items-center space-x-1 transition-colors"
                            >
                              <Activity className="w-3 h-3" />
                              <span>Inspect Lifecycle</span>
                            </button>
                          ) : (
                            <span className="text-slate-500 text-[10px]">—</span>
                          )}
                        </td>
                        <td className="py-3 px-4 text-right text-slate-400">
                          <button
                            type="button"
                            className="p-1 rounded hover:bg-soc-panel text-slate-400 hover:text-white"
                          >
                            {isExpanded ? <ChevronUp className="w-4 h-4" /> : <ChevronDown className="w-4 h-4" />}
                          </button>
                        </td>
                      </tr>

                      {/* Expanded Detail Row */}
                      {isExpanded && (
                        <tr className="bg-soc-panel/60 border-t border-b border-soc-accent/20">
                          <td colSpan="7" className="p-4 space-y-3">
                            <div className="grid grid-cols-1 md:grid-cols-4 gap-4 text-xs">
                              <div>
                                <span className="text-slate-500 block">Event Type:</span>
                                <span className="text-slate-200 font-bold">{eventType}</span>
                              </div>
                              <div>
                                <span className="text-slate-500 block">Action:</span>
                                <span className="text-slate-200 font-bold">{log.action}</span>
                              </div>
                              <div>
                                <span className="text-slate-500 block">Model Version:</span>
                                <span className="text-slate-200 font-bold">{modelVersion}</span>
                              </div>
                              <div>
                                <span className="text-slate-500 block">Execution Mode:</span>
                                <span className="text-amber-400 font-bold">{log.execution_mode || 'SIMULATED_ONLY'}</span>
                              </div>
                            </div>

                            <div className="bg-slate-950/70 p-3 rounded border border-soc-border text-xs">
                              <span className="text-slate-400 block mb-1.5 font-semibold">Decision Information:</span>
                              <pre className="text-slate-200 overflow-x-auto text-[11px]">
                                {JSON.stringify(decisionInfo, null, 2)}
                              </pre>
                            </div>

                            <div className="pt-1 text-[10px] text-slate-500 flex items-center justify-between">
                              <span>Log ID: {log.log_id || 'N/A'}</span>
                              <span className="text-amber-400">IMMUTABLE RECORD • SIMULATED ACTIONS ONLY</span>
                            </div>
                          </td>
                        </tr>
                      )}
                    </React.Fragment>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
