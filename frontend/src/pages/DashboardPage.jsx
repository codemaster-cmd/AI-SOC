import React, { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  ShieldAlert,
  AlertTriangle,
  Flame,
  Activity,
  CheckCircle,
  Clock,
  ArrowUpRight,
  RefreshCw,
  TrendingUp,
  Cpu,
  Layers,
  Search,
  ExternalLink,
  Play,
  Square,
  Zap,
  Radio
} from 'lucide-react';
import { api } from '../api/client';
import SeverityBadge from '../components/SeverityBadge';
import StatusBadge from '../components/StatusBadge';
import RiskTierBadge from '../components/RiskTierBadge';
import SimulatedBanner from '../components/SimulatedBanner';

export default function DashboardPage() {
  const [stats, setStats] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [lastRefreshed, setLastRefreshed] = useState(null);

  // Simulated Log Ingestion Stream State
  const [ingestionStatus, setIngestionStatus] = useState(null);
  const [intervalSec, setIntervalSec] = useState(5);
  const [streamBusy, setStreamBusy] = useState(false);

  const fetchIngestionStatus = async () => {
    try {
      const data = await api.getIngestionStatus();
      setIngestionStatus(data);
    } catch (err) {
      console.error('Failed to load ingestion status:', err);
    }
  };

  const fetchStats = async () => {
    try {
      setLoading(true);
      setError(null);
      const data = await api.getDashboardStats();
      setStats(data);
      setLastRefreshed(new Date().toLocaleTimeString());
    } catch (err) {
      console.error('Failed to load dashboard statistics:', err);
      setError(err.message || 'Failed to connect to AI-SOC backend API.');
    } finally {
      setLoading(false);
    }
  };

  const handleToggleStream = async () => {
    setStreamBusy(true);
    try {
      if (ingestionStatus?.running) {
        const res = await api.stopIngestion();
        setIngestionStatus(res);
      } else {
        const res = await api.startIngestion(intervalSec);
        setIngestionStatus(res);
      }
      await fetchStats();
    } catch (err) {
      setError(err.message || 'Failed to control simulated log stream.');
    } finally {
      setStreamBusy(false);
    }
  };

  const handleIngestOnce = async () => {
    setStreamBusy(true);
    try {
      const res = await api.ingestOnce();
      if (res?.status) {
        setIngestionStatus(res.status);
      } else {
        await fetchIngestionStatus();
      }
      await fetchStats();
    } catch (err) {
      setError(err.message || 'Failed to ingest simulated event.');
    } finally {
      setStreamBusy(false);
    }
  };

  useEffect(() => {
    fetchStats();
    fetchIngestionStatus();
  }, []);

  useEffect(() => {
    const pollMs = ingestionStatus?.running ? 4000 : 30000;
    const timer = setInterval(() => {
      fetchStats();
      fetchIngestionStatus();
    }, pollMs);
    return () => clearInterval(timer);
  }, [ingestionStatus?.running]);

  if (loading && !stats) {
    return (
      <div className="flex flex-col items-center justify-center min-h-[60vh] space-y-4">
        <RefreshCw className="w-8 h-8 text-soc-accent animate-spin" />
        <p className="text-sm font-mono text-slate-400">Loading telemetry & model metrics from backend...</p>
      </div>
    );
  }

  const threatDist = stats?.threat_distribution || {};
  const threatEntries = Object.entries(threatDist);
  const totalThreatEntries = threatEntries.reduce((sum, [, count]) => sum + count, 0);

  const timelineData = stats?.timeline || [];
  const maxTimelineCount = Math.max(...timelineData.map(d => d.count || 0), 1);

  // Attack type color map
  const getThreatColor = (type) => {
    const key = (type || '').toUpperCase();
    if (key.includes('DOS')) return 'bg-rose-500';
    if (key.includes('PORTSCAN')) return 'bg-amber-500';
    if (key.includes('BRUTEFORCE') || key.includes('PASSWORD')) return 'bg-purple-500';
    if (key.includes('BOTNET')) return 'bg-red-600';
    if (key.includes('BENIGN')) return 'bg-emerald-500';
    return 'bg-blue-500';
  };

  return (
    <div className="space-y-6">
      {/* Top Bar with Live Refresh */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-2 border-b border-soc-border">
        <div>
          <h1 className="text-2xl font-bold font-mono tracking-tight text-slate-100 flex items-center space-x-3">
            <span>SOC OVERVIEW & TELEMETRY</span>
          </h1>
          <p className="text-xs text-slate-400 mt-1">
            Real-time multi-class attack detection, MITRE ATT&CK taxonomy, and HITL decision triage.
          </p>
        </div>

        <div className="flex items-center space-x-3">
          {lastRefreshed && (
            <span className="text-xs font-mono text-slate-400">
              Synced: <span className="text-slate-200">{lastRefreshed}</span>
            </span>
          )}
          <button
            onClick={fetchStats}
            disabled={loading}
            className="px-3 py-1.5 rounded-lg bg-soc-panel hover:bg-soc-border text-xs font-mono text-slate-300 border border-soc-border flex items-center space-x-1.5 transition-colors disabled:opacity-50"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin text-soc-accent' : ''}`} />
            <span>Refresh</span>
          </button>
        </div>
      </div>

      <SimulatedBanner />

      {/* Simulated Real-Time Log Ingestion Control Panel */}
      <div className="bg-soc-surface border border-soc-border rounded-xl p-4 shadow-sm flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div className="flex items-start space-x-3">
          <div className={`p-2.5 rounded-lg border ${
            ingestionStatus?.running
              ? 'bg-emerald-500/15 border-emerald-500/40 text-emerald-400'
              : 'bg-soc-panel border-soc-border text-slate-400'
          }`}>
            <Radio className={`w-5 h-5 ${ingestionStatus?.running ? 'animate-pulse' : ''}`} />
          </div>
          <div>
            <div className="flex items-center space-x-2.5">
              <h2 className="text-sm font-mono font-bold text-slate-100">
                SIMULATED LOG INGESTION STREAM
              </h2>
              <span className={`px-2 py-0.5 rounded-full text-[10px] font-mono font-bold border ${
                ingestionStatus?.running
                  ? 'bg-emerald-500/20 text-emerald-300 border-emerald-500/40'
                  : 'bg-slate-700/40 text-slate-400 border-slate-600/40'
              }`}>
                {ingestionStatus?.running ? 'STREAMING' : 'STOPPED'}
              </span>
              <span className="px-2 py-0.5 rounded bg-amber-500/10 text-amber-300 border border-amber-500/30 text-[10px] font-mono">
                DEMO • NO KAFKA • LIVE XGBOOST MODEL
              </span>
            </div>
            <p className="text-xs text-slate-400 mt-1 font-mono">
              Processed: <strong className="text-slate-200">{ingestionStatus?.events_processed ?? 0}</strong> events
              {ingestionStatus?.last_event && (
                <>
                  {' '}• Last: <span className="text-soc-accent">{ingestionStatus.last_event.event_id}</span>
                  {' '}({ingestionStatus.last_event.prediction} / {ingestionStatus.last_event.attack_category} @ {(ingestionStatus.last_event.attack_probability * 100).toFixed(1)}%)
                </>
              )}
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2.5 font-mono text-xs">
          <select
            value={intervalSec}
            onChange={(e) => setIntervalSec(Number(e.target.value))}
            disabled={ingestionStatus?.running || streamBusy}
            className="bg-soc-panel border border-soc-border rounded-lg px-2.5 py-1.5 text-slate-300 focus:outline-none focus:border-soc-accent disabled:opacity-50"
          >
            <option value={3}>Every 3s</option>
            <option value={5}>Every 5s</option>
            <option value={10}>Every 10s</option>
          </select>

          <button
            onClick={handleToggleStream}
            disabled={streamBusy}
            className={`px-3.5 py-1.5 rounded-lg font-semibold flex items-center space-x-1.5 transition-colors disabled:opacity-50 ${
              ingestionStatus?.running
                ? 'bg-rose-500/20 hover:bg-rose-500/30 text-rose-300 border border-rose-500/40'
                : 'bg-emerald-500/20 hover:bg-emerald-500/30 text-emerald-300 border border-emerald-500/40'
            }`}
          >
            {ingestionStatus?.running ? (
              <>
                <Square className="w-3.5 h-3.5" />
                <span>Stop Stream</span>
              </>
            ) : (
              <>
                <Play className="w-3.5 h-3.5" />
                <span>Start Stream</span>
              </>
            )}
          </button>

          <button
            onClick={handleIngestOnce}
            disabled={streamBusy}
            className="px-3 py-1.5 rounded-lg bg-soc-panel hover:bg-soc-border text-slate-200 border border-soc-border flex items-center space-x-1.5 transition-colors disabled:opacity-50"
          >
            <Zap className="w-3.5 h-3.5 text-soc-accent" />
            <span>Ingest 1 Event</span>
          </button>
        </div>
      </div>

      {error && (
        <div className="p-4 bg-rose-500/15 border border-rose-500/30 rounded-lg text-rose-300 text-sm flex items-center justify-between">
          <span>{error}</span>
          <button onClick={fetchStats} className="underline text-xs font-mono">Retry</button>
        </div>
      )}

      {/* KPI Stat Cards (Total, Malicious, Critical, High, Pending) */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-4">
        {/* Total Incidents */}
        <div className="bg-soc-surface border border-soc-border rounded-xl p-4 relative overflow-hidden shadow-sm">
          <div className="flex items-center justify-between text-slate-400 mb-2">
            <span className="text-xs font-mono uppercase tracking-wider">Total Telemetry</span>
            <Activity className="w-4 h-4 text-soc-accent" />
          </div>
          <div className="text-2xl font-bold font-mono text-slate-100">
            {stats?.total_incidents?.toLocaleString() || 0}
          </div>
          <div className="text-[11px] text-slate-400 mt-1 font-mono">
            Analyzed network flow logs
          </div>
        </div>

        {/* Malicious Incidents */}
        <div className="bg-soc-surface border border-rose-500/30 rounded-xl p-4 relative overflow-hidden shadow-sm">
          <div className="flex items-center justify-between text-rose-400 mb-2">
            <span className="text-xs font-mono uppercase tracking-wider">Malicious Events</span>
            <ShieldAlert className="w-4 h-4 text-rose-400" />
          </div>
          <div className="text-2xl font-bold font-mono text-rose-300">
            {stats?.malicious_incidents?.toLocaleString() || 0}
          </div>
          <div className="text-[11px] text-rose-400/80 mt-1 font-mono">
            {stats?.total_incidents > 0
              ? `${((stats.malicious_incidents / stats.total_incidents) * 100).toFixed(1)}% detection rate`
              : '0% detection rate'}
          </div>
        </div>

        {/* Critical Incidents */}
        <div className="bg-soc-surface border border-red-600/40 rounded-xl p-4 relative overflow-hidden shadow-sm">
          <div className="flex items-center justify-between text-red-400 mb-2">
            <span className="text-xs font-mono uppercase tracking-wider">P1 Critical</span>
            <Flame className="w-4 h-4 text-red-500 animate-pulse" />
          </div>
          <div className="text-2xl font-bold font-mono text-red-400">
            {stats?.critical_incidents || 0}
          </div>
          <div className="text-[11px] text-slate-400 mt-1 font-mono">
            HITL approval required
          </div>
        </div>

        {/* High Incidents */}
        <div className="bg-soc-surface border border-orange-500/30 rounded-xl p-4 relative overflow-hidden shadow-sm">
          <div className="flex items-center justify-between text-orange-400 mb-2">
            <span className="text-xs font-mono uppercase tracking-wider">P2 High</span>
            <AlertTriangle className="w-4 h-4 text-orange-400" />
          </div>
          <div className="text-2xl font-bold font-mono text-orange-300">
            {stats?.high_incidents || 0}
          </div>
          <div className="text-[11px] text-slate-400 mt-1 font-mono">
            Mandatory analyst sign-off
          </div>
        </div>

        {/* Pending HITL Review */}
        <div className="bg-soc-surface border border-amber-500/30 rounded-xl p-4 relative overflow-hidden shadow-sm">
          <div className="flex items-center justify-between text-amber-400 mb-2">
            <span className="text-xs font-mono uppercase tracking-wider">Pending HITL</span>
            <Clock className="w-4 h-4 text-amber-400" />
          </div>
          <div className="text-2xl font-bold font-mono text-amber-300">
            {stats?.pending_approval || 0}
          </div>
          <Link
            to="/approvals"
            className="text-[11px] text-soc-accent hover:underline mt-1 font-mono inline-flex items-center space-x-1"
          >
            <span>Review triage queue</span>
            <ArrowUpRight className="w-3 h-3" />
          </Link>
        </div>
      </div>

      {/* Visual Charts: Threat Distribution & Attack Timeline */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Threat Distribution */}
        <div className="bg-soc-surface border border-soc-border rounded-xl p-5 shadow-sm space-y-4">
          <div className="flex items-center justify-between">
            <div className="flex items-center space-x-2">
              <Layers className="w-4 h-4 text-soc-accent" />
              <h2 className="text-sm font-bold font-mono text-slate-200 uppercase tracking-wider">
                Threat Classification Distribution
              </h2>
            </div>
            <span className="text-xs font-mono text-slate-400">
              {totalThreatEntries} Classified Events
            </span>
          </div>

          {/* Progress bar visual */}
          <div className="h-3 w-full bg-soc-panel rounded-full overflow-hidden flex">
            {threatEntries.map(([type, count]) => {
              const pct = totalThreatEntries > 0 ? (count / totalThreatEntries) * 100 : 0;
              return (
                <div
                  key={type}
                  style={{ width: `${pct}%` }}
                  className={`${getThreatColor(type)} transition-all duration-500`}
                  title={`${type}: ${count} (${pct.toFixed(1)}%)`}
                />
              );
            })}
          </div>

          {/* Detailed Breakdown Legend */}
          <div className="grid grid-cols-2 sm:grid-cols-3 gap-3 pt-2">
            {threatEntries.map(([type, count]) => {
              const pct = totalThreatEntries > 0 ? ((count / totalThreatEntries) * 100).toFixed(1) : '0';
              return (
                <div key={type} className="bg-soc-panel/60 p-2.5 rounded-lg border border-soc-border">
                  <div className="flex items-center space-x-2">
                    <span className={`w-2.5 h-2.5 rounded-full ${getThreatColor(type)}`} />
                    <span className="text-xs font-semibold text-slate-200 font-mono">{type}</span>
                  </div>
                  <div className="flex items-baseline justify-between mt-1.5">
                    <span className="text-lg font-bold font-mono text-slate-100">{count}</span>
                    <span className="text-[11px] text-slate-400 font-mono">{pct}%</span>
                  </div>
                </div>
              );
            })}
          </div>
        </div>

        {/* Attack Timeline */}
        <div className="bg-soc-surface border border-soc-border rounded-xl p-5 shadow-sm space-y-4">
          <div className="flex items-center justify-between">
            <div className="flex items-center space-x-2">
              <TrendingUp className="w-4 h-4 text-soc-accent" />
              <h2 className="text-sm font-bold font-mono text-slate-200 uppercase tracking-wider">
                Attack & Ingestion Timeline
              </h2>
            </div>
            <div className="flex items-center space-x-3 text-xs font-mono">
              <span className="flex items-center space-x-1.5 text-rose-400">
                <span className="w-2 h-2 rounded-full bg-rose-500" />
                <span>Malicious</span>
              </span>
              <span className="flex items-center space-x-1.5 text-emerald-400">
                <span className="w-2 h-2 rounded-full bg-emerald-500" />
                <span>Benign</span>
              </span>
            </div>
          </div>

          {timelineData.length === 0 ? (
            <div className="h-44 flex items-center justify-center text-xs font-mono text-slate-500">
              No historical timeline data aggregated yet.
            </div>
          ) : (
            <div className="h-44 flex items-end space-x-2 pt-4 px-2">
              {timelineData.map((d, idx) => {
                const totalHeight = Math.max(15, (d.count / maxTimelineCount) * 120);
                const malPct = d.count > 0 ? (d.malicious / d.count) * 100 : 0;
                return (
                  <div key={idx} className="flex-1 flex flex-col items-center group relative">
                    {/* Tooltip */}
                    <div className="opacity-0 group-hover:opacity-100 pointer-events-none absolute -top-12 bg-soc-dark border border-soc-border px-2 py-1 rounded text-[10px] font-mono text-slate-200 whitespace-nowrap shadow-xl z-20 transition-opacity">
                      <div>Date: {d.date}</div>
                      <div className="text-rose-400">Malicious: {d.malicious}</div>
                      <div className="text-slate-400">Total: {d.count}</div>
                    </div>

                    {/* Bar Stack */}
                    <div
                      style={{ height: `${totalHeight}px` }}
                      className="w-full max-w-[32px] rounded-t overflow-hidden flex flex-col justify-end bg-slate-700/40 hover:brightness-125 transition-all"
                    >
                      <div
                        style={{ height: `${100 - malPct}%` }}
                        className="bg-emerald-500/70 w-full"
                      />
                      <div
                        style={{ height: `${malPct}%` }}
                        className="bg-rose-500 w-full"
                      />
                    </div>
                    <span className="text-[9px] font-mono text-slate-500 mt-2 truncate max-w-full">
                      {d.date ? d.date.slice(5) : idx}
                    </span>
                  </div>
                );
              })}
            </div>
          )}

          <div className="pt-2 border-t border-soc-border text-[11px] font-mono text-slate-400 flex items-center justify-between">
            <span>Dynamic aggregation from MongoDB telemetry database</span>
            <span className="text-soc-accent">30s live poll</span>
          </div>
        </div>
      </div>

      {/* Recent Incidents Table */}
      <div className="bg-soc-surface border border-soc-border rounded-xl shadow-sm overflow-hidden">
        <div className="p-5 border-b border-soc-border flex items-center justify-between">
          <div className="flex items-center space-x-2">
            <Activity className="w-4 h-4 text-soc-accent" />
            <h2 className="text-sm font-bold font-mono text-slate-200 uppercase tracking-wider">
              Recent Live Incidents & Telemetry
            </h2>
          </div>
          <Link
            to="/incidents"
            className="text-xs font-mono text-soc-accent hover:underline flex items-center space-x-1"
          >
            <span>View All Incidents</span>
            <ArrowUpRight className="w-3.5 h-3.5" />
          </Link>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-soc-panel/70 text-slate-400 font-mono uppercase tracking-wider border-b border-soc-border">
              <tr>
                <th className="py-3 px-4">Incident ID</th>
                <th className="py-3 px-4">Timestamp</th>
                <th className="py-3 px-4">Source & Target</th>
                <th className="py-3 px-4">Attack Type</th>
                <th className="py-3 px-4">Severity</th>
                <th className="py-3 px-4">Risk Tier</th>
                <th className="py-3 px-4">Approval Status</th>
                <th className="py-3 px-4 text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-soc-border font-mono">
              {stats?.recent_incidents?.length === 0 ? (
                <tr>
                  <td colSpan="8" className="py-8 text-center text-slate-500">
                    No incidents recorded yet. Analyze a log to populate the dashboard.
                  </td>
                </tr>
              ) : (
                stats?.recent_incidents?.map((inc) => (
                  <tr key={inc.incident_id} className="hover:bg-soc-panel/40 transition-colors">
                    <td className="py-3 px-4 font-semibold text-slate-200">
                      <Link to={`/incidents/${inc.incident_id}`} className="hover:text-soc-accent hover:underline">
                        {inc.incident_id}
                      </Link>
                    </td>
                    <td className="py-3 px-4 text-slate-400">
                      {inc.timestamp ? inc.timestamp.replace('T', ' ').slice(0, 19) : 'N/A'}
                    </td>
                    <td className="py-3 px-4 text-slate-300">
                      <div>{inc.source_ip}</div>
                      <div className="text-[11px] text-slate-500">
                        &rarr; {inc.destination_ip}:{inc.destination_port} ({inc.protocol || 'TCP'})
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
                    <td className="py-3 px-4 text-right">
                      <Link
                        to={`/incidents/${inc.incident_id}`}
                        className="inline-flex items-center space-x-1 px-2.5 py-1 rounded bg-soc-panel hover:bg-soc-border text-slate-300 hover:text-white border border-soc-border text-xs transition-colors"
                      >
                        <span>Triage</span>
                        <ExternalLink className="w-3 h-3" />
                      </Link>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
