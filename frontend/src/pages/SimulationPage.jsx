import React, { useEffect, useState } from 'react';
import {
  Cpu,
  Sliders,
  PlayCircle,
  Terminal,
  ShieldCheck,
  AlertTriangle,
  RefreshCw,
  BookOpen,
  Award,
  Layers
} from 'lucide-react';
import { api } from '../api/client';
import SimulatedBanner from '../components/SimulatedBanner';

export default function SimulationPage() {
  const [strategies, setStrategies] = useState([]);
  const [assets, setAssets] = useState([]);
  const [loading, setLoading] = useState(true);
  const [simulating, setSimulating] = useState(false);
  const [error, setError] = useState(null);

  // Simulation Form Controls
  const [attackType, setAttackType] = useState('DoS');
  const [selectedAssetId, setSelectedAssetId] = useState('');
  const [sourceIp, setSourceIp] = useState('192.168.1.105');
  const [destIp, setDestIp] = useState('10.0.0.1');
  const [wSe, setWSe] = useState(0.6);
  const [wBi, setWBi] = useState(0.4);

  // Simulation Output
  const [dossier, setDossier] = useState(null);

  const fetchInitialData = async () => {
    try {
      setLoading(true);
      setError(null);
      const [stratsData, assetsData] = await Promise.all([
        api.getStrategies(),
        api.getBiaAssets()
      ]);
      setStrategies(stratsData.strategies || stratsData || []);
      setAssets(assetsData || []);
      if (assetsData && assetsData.length > 0) {
        setSelectedAssetId(assetsData[0].asset_id);
      }
    } catch (err) {
      console.error('Failed to load simulation dependencies:', err);
      setError(err.message || 'Failed to connect to simulation engine.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchInitialData();
  }, []);

  const runSimulation = async (e) => {
    if (e) e.preventDefault();
    setSimulating(true);
    setError(null);

    try {
      const payload = {
        attack_type: attackType,
        source_ip: sourceIp,
        destination_ip: destIp,
        asset_id: selectedAssetId || undefined,
        w_se: Number(wSe),
        w_bi: Number(wBi)
      };

      const result = await api.simulateResponse(payload);
      setDossier(result);
    } catch (err) {
      console.error('Simulation failed:', err);
      setError(err.message || 'Simulation execution failed.');
    } finally {
      setSimulating(false);
    }
  };

  useEffect(() => {
    if (assets.length > 0) {
      runSimulation();
    }
  }, [assets, attackType, selectedAssetId]);

  const candidates = dossier?.candidate_comparison_table || [];

  return (
    <div className="space-y-6">
      {/* Top Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-2 border-b border-soc-border">
        <div>
          <h1 className="text-2xl font-bold font-mono tracking-tight text-slate-100 flex items-center space-x-3">
            <span>AI RESPONSE SIMULATION & DECISION ENGINE</span>
          </h1>
          <p className="text-xs text-slate-400 mt-1">
            Simulate mitigation consequences, balance Security Effectiveness vs Business Impact, and rank candidate strategies.
          </p>
        </div>

        <button
          onClick={runSimulation}
          disabled={simulating}
          className="px-4 py-2 rounded-lg bg-soc-accent hover:bg-soc-accent-hover text-slate-900 font-mono font-semibold text-xs flex items-center space-x-2 transition-all shadow-glow-accent disabled:opacity-50"
        >
          <PlayCircle className={`w-4 h-4 ${simulating ? 'animate-spin' : ''}`} />
          <span>{simulating ? 'Simulating...' : 'Run Simulation'}</span>
        </button>
      </div>

      <SimulatedBanner />

      {/* Decision Formulation Box */}
      <div className="bg-soc-surface border border-soc-border rounded-xl p-5 shadow-sm space-y-3 font-mono">
        <div className="flex items-center justify-between">
          <div className="flex items-center space-x-2">
            <Cpu className="w-4 h-4 text-soc-accent" />
            <h2 className="text-sm font-bold text-slate-200 uppercase tracking-wider">
              Prototype Multi-Criteria Decision Formulation
            </h2>
          </div>
          <span className="text-[10px] px-2 py-0.5 rounded bg-amber-500/10 text-amber-300 border border-amber-500/30">
            Simulated Sandbox Only
          </span>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-4 text-xs">
          <div className="bg-soc-panel/70 p-3 rounded-lg border border-soc-border space-y-1">
            <div className="text-soc-accent font-bold">1. Security Effectiveness (SE)</div>
            <div className="text-slate-100 font-bold">SE = (P + M + T) / 3</div>
            <div className="text-[10px] text-slate-400">P = Stopping Prob, M = Mitigation Strength, T = Containment</div>
          </div>

          <div className="bg-soc-panel/70 p-3 rounded-lg border border-soc-border space-y-1">
            <div className="text-amber-400 font-bold">2. Business Impact (BI)</div>
            <div className="text-slate-100 font-bold">BI = (A + S + U + D) / 4</div>
            <div className="text-[10px] text-slate-400">Scaled by action disruption factor (0.05 to 1.00)</div>
          </div>

          <div className="bg-soc-panel/70 p-3 rounded-lg border border-soc-border space-y-1">
            <div className="text-emerald-400 font-bold">3. Composite Decision Score</div>
            <div className="text-slate-100 font-bold">DecisionScore = ({wSe} &times; SE) - ({wBi} &times; BI)</div>
            <div className="text-[10px] text-slate-400">Default weights 0.6 / 0.4 are configurable prototype defaults</div>
          </div>
        </div>
      </div>

      {/* Simulator Control Panel */}
      <form onSubmit={runSimulation} className="bg-soc-surface border border-soc-border rounded-xl p-5 shadow-sm space-y-4">
        <div className="flex items-center space-x-2 pb-2 border-b border-soc-border">
          <Sliders className="w-4 h-4 text-soc-accent" />
          <h3 className="text-xs font-bold font-mono text-slate-200 uppercase tracking-wider">
            Configure Incursion Parameters & Weights
          </h3>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4 text-xs font-mono">
          <div>
            <label className="block text-slate-400 mb-1.5">Classified Attack Type:</label>
            <select
              value={attackType}
              onChange={(e) => setAttackType(e.target.value)}
              className="w-full bg-soc-panel border border-soc-border rounded-lg px-3 py-2 text-slate-200 focus:outline-none focus:border-soc-accent"
            >
              <option value="DoS">DoS (Denial of Service)</option>
              <option value="PortScan">PortScan (Reconnaissance)</option>
              <option value="BruteForce">BruteForce (Credential Access)</option>
              <option value="Botnet">Botnet (Command & Control)</option>
            </select>
          </div>

          <div>
            <label className="block text-slate-400 mb-1.5">Target Enterprise Asset:</label>
            <select
              value={selectedAssetId}
              onChange={(e) => setSelectedAssetId(e.target.value)}
              className="w-full bg-soc-panel border border-soc-border rounded-lg px-3 py-2 text-slate-200 focus:outline-none focus:border-soc-accent"
            >
              {assets.map((a) => (
                <option key={a.asset_id} value={a.asset_id}>
                  {a.asset_name} ({a.asset_id})
                </option>
              ))}
            </select>
          </div>

          <div>
            <label className="block text-slate-400 mb-1.5">Adversary Source IP:</label>
            <input
              type="text"
              value={sourceIp}
              onChange={(e) => setSourceIp(e.target.value)}
              className="w-full bg-soc-panel border border-soc-border rounded-lg px-3 py-2 text-slate-200 focus:outline-none focus:border-soc-accent"
            />
          </div>

          <div className="flex items-center space-x-3 pt-6">
            <div className="flex-1">
              <span className="text-[11px] text-slate-400 block">SE Weight: <strong className="text-soc-accent">{wSe}</strong></span>
              <input
                type="range"
                min="0.1"
                max="0.9"
                step="0.1"
                value={wSe}
                onChange={(e) => {
                  const val = Number(e.target.value);
                  setWSe(val);
                  setWBi(Number((1.0 - val).toFixed(1)));
                }}
                className="w-full accent-soc-accent cursor-pointer"
              />
            </div>
            <div className="flex-1">
              <span className="text-[11px] text-slate-400 block">BI Weight: <strong className="text-amber-400">{wBi}</strong></span>
              <input
                type="range"
                min="0.1"
                max="0.9"
                step="0.1"
                value={wBi}
                onChange={(e) => {
                  const val = Number(e.target.value);
                  setWBi(val);
                  setWSe(Number((1.0 - val).toFixed(1)));
                }}
                className="w-full accent-amber-400 cursor-pointer"
              />
            </div>
          </div>
        </div>
      </form>

      {error && (
        <div className="p-4 bg-rose-500/15 border border-rose-500/30 rounded-lg text-rose-300 text-sm">
          {error}
        </div>
      )}

      {/* Response Center Comparison Table */}
      <div className="bg-soc-surface border border-soc-border rounded-xl shadow-sm overflow-hidden space-y-0">
        <div className="p-5 border-b border-soc-border flex items-center justify-between">
          <div className="flex items-center space-x-2">
            <Award className="w-4 h-4 text-soc-accent" />
            <h2 className="text-sm font-bold font-mono text-slate-200 uppercase tracking-wider">
              Response Strategy Comparison Center
            </h2>
          </div>
          {dossier?.recommended_strategy_name && (
            <div className="text-xs font-mono text-emerald-400 flex items-center space-x-1.5">
              <span>Top AI Recommendation:</span>
              <strong className="text-slate-100">{dossier.recommended_strategy_name}</strong>
            </div>
          )}
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs font-mono">
            <thead className="bg-soc-panel/80 text-slate-400 uppercase tracking-wider border-b border-soc-border">
              <tr>
                <th className="py-3 px-4">Rank</th>
                <th className="py-3 px-4">Response / Strategy</th>
                <th className="py-3 px-4">Action Type</th>
                <th className="py-3 px-4 text-center">Security Effectiveness (SE)</th>
                <th className="py-3 px-4 text-center">Business Impact (BI)</th>
                <th className="py-3 px-4 text-center">Decision Score</th>
                <th className="py-3 px-4 text-center">Status</th>
                <th className="py-3 px-4">Simulated Command</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-soc-border">
              {simulating ? (
                <tr>
                  <td colSpan="8" className="py-12 text-center text-slate-400">
                    <RefreshCw className="w-6 h-6 text-soc-accent animate-spin mx-auto mb-2" />
                    Calculating multi-criteria response ranking...
                  </td>
                </tr>
              ) : candidates.length === 0 ? (
                <tr>
                  <td colSpan="8" className="py-12 text-center text-slate-500">
                    No candidate strategies returned. Please run the simulation.
                  </td>
                </tr>
              ) : (
                candidates.map((c) => (
                  <tr
                    key={c.strategy_id}
                    className={`${
                      c.is_recommended
                        ? 'bg-soc-accent/10 border-l-4 border-soc-accent'
                        : 'hover:bg-soc-panel/40'
                    } transition-colors`}
                  >
                    <td className="py-3 px-4 font-bold text-slate-300">#{c.rank}</td>
                    <td className="py-3 px-4">
                      <div className="font-semibold text-slate-100">{c.strategy_name}</div>
                      <div className="text-[10px] text-slate-500">{c.strategy_id}</div>
                    </td>
                    <td className="py-3 px-4 text-slate-300">
                      <span className="px-2 py-0.5 rounded bg-soc-panel border border-soc-border text-[11px]">
                        {c.action_type}
                      </span>
                    </td>
                    <td className="py-3 px-4 text-center text-emerald-400 font-bold text-sm">
                      {c.security_effectiveness.toFixed(2)}
                      <div className="text-[10px] text-slate-500 font-normal">
                        P:{c.se_components?.P} M:{c.se_components?.M} T:{c.se_components?.T}
                      </div>
                    </td>
                    <td className="py-3 px-4 text-center text-amber-400 font-bold text-sm">
                      {c.business_impact.toFixed(2)}
                      <div className="text-[10px] text-slate-500 font-normal">
                        Disruption &times; {c.disruption_factor}
                      </div>
                    </td>
                    <td className="py-3 px-4 text-center font-bold text-base text-soc-accent">
                      {c.decision_score.toFixed(2)}
                    </td>
                    <td className="py-3 px-4 text-center">
                      {c.is_recommended ? (
                        <span className="px-2.5 py-1 rounded-full bg-emerald-500/20 text-emerald-300 border border-emerald-500/40 text-[10px] font-bold tracking-wider inline-flex items-center space-x-1">
                          <ShieldCheck className="w-3 h-3" />
                          <span>RECOMMENDED</span>
                        </span>
                      ) : (
                        <span className="text-slate-500 text-xs">Candidate</span>
                      )}
                    </td>
                    <td className="py-3 px-4">
                      <code className="text-[11px] text-slate-300 bg-slate-950 px-2 py-1 rounded border border-slate-800 block truncate max-w-xs" title={c.simulated_command}>
                        {c.simulated_command}
                      </code>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>

        {/* Strategy Explanations */}
        {dossier?.recommendation_summary && (
          <div className="p-4 bg-soc-panel/40 border-t border-soc-border text-xs font-mono text-slate-300 space-y-1">
            <span className="font-bold text-slate-200">Recommendation Rationale:</span>
            <p className="text-slate-400 leading-relaxed">{dossier.recommendation_summary}</p>
          </div>
        )}
      </div>

      {/* Prototype Strategy Library Catalog */}
      <div className="bg-soc-surface border border-soc-border rounded-xl p-5 shadow-sm space-y-4">
        <div className="flex items-center justify-between pb-2 border-b border-soc-border">
          <div className="flex items-center space-x-2">
            <BookOpen className="w-4 h-4 text-soc-accent" />
            <h2 className="text-sm font-bold font-mono text-slate-200 uppercase tracking-wider">
              Prototype Strategy Library Catalog (Module 6)
            </h2>
          </div>
          <span className="text-xs font-mono text-slate-400">{strategies.length} Configured Strategies</span>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
          {strategies.map((strat) => (
            <div
              key={strat.strategy_id}
              className="bg-soc-panel/40 border border-soc-border rounded-xl p-4 space-y-3 font-mono hover:border-slate-600 transition-colors"
            >
              <div className="flex items-start justify-between">
                <div>
                  <span className="text-[10px] uppercase tracking-wider text-soc-accent font-semibold px-1.5 py-0.5 rounded bg-soc-accent/10 border border-soc-accent/30">
                    {strat.action_type}
                  </span>
                  <h3 className="text-sm font-bold text-slate-100 mt-1">{strat.name}</h3>
                  <span className="text-[10px] text-slate-500">{strat.strategy_id}</span>
                </div>
              </div>

              <p className="text-xs text-slate-400 leading-relaxed">{strat.description}</p>

              <div className="grid grid-cols-3 gap-2 pt-2 border-t border-soc-border text-[11px] text-slate-300">
                <div>
                  <span className="text-slate-500 block text-[10px]">Strength</span>
                  <span className="font-bold text-emerald-400">{strat.mitigation_strength}</span>
                </div>
                <div>
                  <span className="text-slate-500 block text-[10px]">Containment</span>
                  <span className="font-bold text-blue-400">{strat.containment_capability}</span>
                </div>
                <div>
                  <span className="text-slate-500 block text-[10px]">Stop Prob</span>
                  <span className="font-bold text-amber-400">
                    {(strat.estimated_attack_stopping_probability * 100).toFixed(0)}%
                  </span>
                </div>
              </div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
