import React, { useEffect, useState } from 'react';
import {
  Layers,
  Search,
  ExternalLink,
  Shield,
  Info,
  RefreshCw,
  Tag,
  Crosshair
} from 'lucide-react';
import { api } from '../api/client';
import SimulatedBanner from '../components/SimulatedBanner';

export default function MitrePage() {
  const [mappings, setMappings] = useState({});
  const [tactics, setTactics] = useState([]);
  const [techniques, setTechniques] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [search, setSearch] = useState('');
  const [selectedTactic, setSelectedTactic] = useState('');

  const fetchData = async () => {
    try {
      setLoading(true);
      setError(null);
      const [mapsData, tacticsData, techsData] = await Promise.all([
        api.getMitreMappings(),
        api.getMitreTactics(),
        api.getMitreTechniques()
      ]);
      setMappings(mapsData.mappings || mapsData || {});
      setTactics(tacticsData.tactics || tacticsData || []);
      setTechniques(techsData.techniques || techsData || []);
    } catch (err) {
      console.error('Failed to load MITRE mappings:', err);
      setError(err.message || 'Failed to fetch MITRE ATT&CK data.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchData();
  }, []);

  const mappingEntries = Object.entries(mappings);

  const filteredEntries = mappingEntries.filter(([attackType, m]) => {
    const q = search.toLowerCase();
    const matchSearch =
      attackType.toLowerCase().includes(q) ||
      m.technique_id?.toLowerCase().includes(q) ||
      m.technique_name?.toLowerCase().includes(q) ||
      m.tactic?.toLowerCase().includes(q) ||
      m.description?.toLowerCase().includes(q);

    const matchTactic = selectedTactic ? m.tactic === selectedTactic : true;
    return matchSearch && matchTactic;
  });

  return (
    <div className="space-y-6">
      {/* Top Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-2 border-b border-soc-border">
        <div>
          <h1 className="text-2xl font-bold font-mono tracking-tight text-slate-100 flex items-center space-x-3">
            <span>MITRE ATT&CK CONTEXT ENRICHMENT</span>
          </h1>
          <p className="text-xs text-slate-400 mt-1">
            Standardized mapping of classified network incursions to enterprise ATT&CK techniques & tactics.
          </p>
        </div>

        <button
          onClick={fetchData}
          disabled={loading}
          className="px-3 py-1.5 rounded-lg bg-soc-panel hover:bg-soc-border text-xs font-mono text-slate-300 border border-soc-border flex items-center space-x-1.5 transition-colors self-start sm:self-auto disabled:opacity-50"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin text-soc-accent' : ''}`} />
          <span>Refresh</span>
        </button>
      </div>

      <SimulatedBanner />

      {/* Architectural Separation Banner */}
      <div className="bg-soc-panel/50 border border-blue-500/30 rounded-xl p-4 text-xs font-mono text-slate-300 flex items-start space-x-3">
        <Info className="w-5 h-5 text-blue-400 shrink-0 mt-0.5" />
        <div className="space-y-1">
          <div className="font-bold text-blue-300 uppercase tracking-wider">
            Important Architectural Principle:
          </div>
          <p className="leading-relaxed text-slate-300">
            The machine learning model classifies flow patterns into attack categories (e.g., DoS, PortScan, BruteForce).
            MITRE context is provided via a deterministic enrichment layer. The ML model does <strong>not</strong> directly predict MITRE technique IDs.
          </p>
        </div>
      </div>

      {/* Filter Bar */}
      <div className="bg-soc-surface border border-soc-border rounded-xl p-4 shadow-sm flex flex-col md:flex-row gap-4">
        <div className="relative flex-1">
          <Search className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            placeholder="Search techniques by name, ID, tactic, or attack type..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            className="w-full bg-soc-panel border border-soc-border rounded-lg pl-9 pr-4 py-2 text-xs text-slate-200 placeholder-slate-500 font-mono focus:outline-none focus:border-soc-accent"
          />
        </div>

        <div className="w-full md:w-64">
          <select
            value={selectedTactic}
            onChange={(e) => setSelectedTactic(e.target.value)}
            className="w-full bg-soc-panel border border-soc-border rounded-lg px-3 py-2 text-xs text-slate-300 font-mono focus:outline-none focus:border-soc-accent"
          >
            <option value="">All MITRE Tactics</option>
            {tactics.map((tac) => {
              const name = typeof tac === 'string' ? tac : tac.name || tac.tactic;
              return (
                <option key={name} value={name}>
                  {name}
                </option>
              );
            })}
          </select>
        </div>
      </div>

      {error && (
        <div className="p-4 bg-rose-500/15 border border-rose-500/30 rounded-lg text-rose-300 text-sm flex items-center justify-between">
          <span>{error}</span>
          <button onClick={fetchData} className="underline text-xs font-mono">Retry</button>
        </div>
      )}

      {/* Mappings Grid */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
        {loading && mappingEntries.length === 0 ? (
          <div className="col-span-2 py-16 text-center text-slate-400 font-mono text-xs">
            <RefreshCw className="w-6 h-6 text-soc-accent animate-spin mx-auto mb-2" />
            Loading MITRE ATT&CK taxonomy...
          </div>
        ) : filteredEntries.length === 0 ? (
          <div className="col-span-2 py-16 text-center text-slate-500 font-mono text-xs">
            No matching MITRE technique mappings found for query "{search}".
          </div>
        ) : (
          filteredEntries.map(([attackType, m]) => (
            <div
              key={attackType}
              className="bg-soc-surface border border-soc-border rounded-xl p-5 shadow-sm space-y-4 hover:border-soc-accent/40 transition-colors"
            >
              {/* Header */}
              <div className="flex items-start justify-between">
                <div>
                  <span className="text-[10px] font-mono uppercase tracking-widest text-soc-accent font-semibold px-2 py-0.5 rounded bg-soc-accent/10 border border-soc-accent/30 inline-block mb-1.5">
                    Attack Category: {attackType}
                  </span>
                  <h2 className="text-base font-bold font-mono text-slate-100 flex items-center space-x-2">
                    <span>{m.technique_name}</span>
                  </h2>
                </div>

                <div className="text-right font-mono">
                  <span className="px-2 py-1 rounded bg-slate-800 text-soc-accent border border-soc-border text-xs font-bold block">
                    {m.technique_id}
                  </span>
                  {m.sub_technique && (
                    <span className="text-[10px] text-slate-400 block mt-1">
                      Sub: {m.sub_technique}
                    </span>
                  )}
                </div>
              </div>

              {/* Tactic Pill */}
              <div className="flex flex-wrap gap-2 text-xs font-mono">
                <div className="bg-soc-panel px-2.5 py-1 rounded border border-soc-border text-slate-300">
                  Tactic: <strong className="text-slate-100">{m.tactic}</strong> ({m.tactic_id})
                </div>
                {m.severity && (
                  <div className="bg-soc-panel px-2.5 py-1 rounded border border-soc-border text-slate-300">
                    Severity: <strong className="text-orange-400">{m.severity}</strong>
                  </div>
                )}
              </div>

              {/* Description */}
              <p className="text-xs text-slate-300 leading-relaxed font-mono bg-soc-panel/30 p-3 rounded-lg border border-soc-border">
                {m.description}
              </p>

              {/* Footer link to MITRE official */}
              <div className="pt-2 border-t border-soc-border flex items-center justify-between text-xs font-mono">
                <span className="text-slate-500">Confidence: {m.mapping_confidence || 'DETERMINISTIC'}</span>
                {m.mitre_url && (
                  <a
                    href={m.mitre_url}
                    target="_blank"
                    rel="noreferrer"
                    className="text-soc-accent hover:underline flex items-center space-x-1"
                  >
                    <span>View on attack.mitre.org</span>
                    <ExternalLink className="w-3 h-3" />
                  </a>
                )}
              </div>
            </div>
          ))
        )}
      </div>
    </div>
  );
}
