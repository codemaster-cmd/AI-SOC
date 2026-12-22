import React, { useEffect, useState } from 'react';
import {
  Building2,
  Cpu,
  Sliders,
  Server,
  Database,
  Globe,
  Shield,
  HelpCircle,
  RefreshCw,
  Calculator,
  AlertTriangle
} from 'lucide-react';
import { api } from '../api/client';
import SimulatedBanner from '../components/SimulatedBanner';

export default function BiaPage() {
  const [assets, setAssets] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  // Calculator State
  const [selectedAssetId, setSelectedAssetId] = useState('');
  const [formA, setFormA] = useState(85);
  const [formS, setFormS] = useState(90);
  const [formU, setFormU] = useState(80);
  const [formD, setFormD] = useState(75);
  const [calcResult, setCalcResult] = useState(null);
  const [calculating, setCalculating] = useState(false);

  const fetchAssets = async () => {
    try {
      setLoading(true);
      setError(null);
      const data = await api.getBiaAssets();
      setAssets(data);
      if (data.length > 0) {
        setSelectedAssetId(data[0].asset_id);
        setFormA(data[0].asset_criticality || 85);
        setFormS(data[0].service_importance || 90);
        setFormU(data[0].active_user_count_score || 80);
        setFormD(data[0].infrastructure_dependency || 75);
      }
    } catch (err) {
      console.error('Failed to load assets:', err);
      setError(err.message || 'Failed to fetch enterprise assets.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchAssets();
  }, []);

  const handleAssetSelect = (id) => {
    setSelectedAssetId(id);
    const found = assets.find((a) => a.asset_id === id);
    if (found) {
      setFormA(found.asset_criticality || 50);
      setFormS(found.service_importance || 50);
      setFormU(found.active_user_count_score || 50);
      setFormD(found.infrastructure_dependency || 50);
    }
  };

  const runCalculation = async () => {
    setCalculating(true);
    try {
      const selectedObj = assets.find((a) => a.asset_id === selectedAssetId) || {
        asset_id: 'CUSTOM-SIM-01',
        asset_name: 'Custom Simulated Node',
        asset_type: 'Server'
      };

      const payload = {
        asset: {
          asset_id: selectedObj.asset_id,
          asset_name: selectedObj.asset_name,
          asset_type: selectedObj.asset_type,
          asset_criticality: Number(formA),
          service_importance: Number(formS),
          active_user_count_score: Number(formU),
          infrastructure_dependency: Number(formD)
        }
      };

      const result = await api.calculateBia(payload);
      setCalcResult(result);
    } catch (err) {
      // Fallback local calculation
      const avg = (Number(formA) + Number(formS) + Number(formU) + Number(formD)) / 4;
      let level = 'LOW';
      if (avg >= 80) level = 'CRITICAL';
      else if (avg >= 60) level = 'HIGH';
      else if (avg >= 40) level = 'MEDIUM';

      setCalcResult({
        business_impact_score: avg,
        impact_level: level,
        component_scores: { A: Number(formA), S: Number(formS), U: Number(formU), D: Number(formD) },
        explanation: `${level} business impact because the asset has an aggregated metric of ${avg.toFixed(1)}/100.`
      });
    } finally {
      setCalculating(false);
    }
  };

  useEffect(() => {
    if (assets.length > 0) {
      runCalculation();
    }
  }, [formA, formS, formU, formD, selectedAssetId]);

  return (
    <div className="space-y-6">
      {/* Top Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-2 border-b border-soc-border">
        <div>
          <h1 className="text-2xl font-bold font-mono tracking-tight text-slate-100 flex items-center space-x-3">
            <span>BUSINESS IMPACT ANALYSIS (BIA)</span>
          </h1>
          <p className="text-xs text-slate-400 mt-1">
            Quantitative assessment of operational disruption associated with security containment strategies.
          </p>
        </div>

        <button
          onClick={fetchAssets}
          disabled={loading}
          className="px-3 py-1.5 rounded-lg bg-soc-panel hover:bg-soc-border text-xs font-mono text-slate-300 border border-soc-border flex items-center space-x-1.5 transition-colors self-start sm:self-auto disabled:opacity-50"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin text-soc-accent' : ''}`} />
          <span>Refresh Assets</span>
        </button>
      </div>

      <SimulatedBanner />

      {/* Formula Model Description */}
      <div className="bg-soc-surface border border-soc-border rounded-xl p-5 shadow-sm space-y-3">
        <div className="flex items-center justify-between">
          <div className="flex items-center space-x-2">
            <Calculator className="w-4 h-4 text-soc-accent" />
            <h2 className="text-sm font-bold font-mono text-slate-200 uppercase tracking-wider">
              Prototype Disruption Formulation
            </h2>
          </div>
          <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-amber-500/10 text-amber-300 border border-amber-500/30">
            Academic Prototype Model
          </span>
        </div>

        <div className="bg-soc-panel/70 p-4 rounded-lg border border-soc-border text-xs font-mono flex flex-col md:flex-row md:items-center justify-between gap-4">
          <div className="text-base text-slate-100 font-bold">
            BI = (A + S + U + D) / 4
          </div>
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-slate-300 text-[11px]">
            <div><strong className="text-soc-accent">A:</strong> Asset Criticality</div>
            <div><strong className="text-soc-accent">S:</strong> Service Importance</div>
            <div><strong className="text-soc-accent">U:</strong> Active User Count</div>
            <div><strong className="text-soc-accent">D:</strong> Infra Dependency</div>
          </div>
        </div>

        <p className="text-xs text-slate-400 leading-relaxed font-mono">
          Note: This formula represents an academic demonstration model rather than an empirically validated economic loss model.
          Weights and parameters are fully configurable per deployment environment.
        </p>
      </div>

      {/* 2-Column: Asset Profiles & Interactive Calculator */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Left Column: Demo Assets Catalog */}
        <div className="lg:col-span-2 bg-soc-surface border border-soc-border rounded-xl p-5 shadow-sm space-y-4">
          <div className="flex items-center justify-between pb-2 border-b border-soc-border">
            <div className="flex items-center space-x-2">
              <Server className="w-4 h-4 text-soc-accent" />
              <h2 className="text-sm font-bold font-mono text-slate-200 uppercase tracking-wider">
                Enterprise Demonstration Assets (Seed Profiles)
              </h2>
            </div>
            <span className="text-xs font-mono text-slate-400">
              {assets.length} Registered Nodes
            </span>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            {assets.map((asset) => {
              const isSelected = asset.asset_id === selectedAssetId;
              const avgScore = (
                (asset.asset_criticality +
                  asset.service_importance +
                  asset.active_user_count_score +
                  asset.infrastructure_dependency) /
                4
              ).toFixed(1);

              return (
                <div
                  key={asset.asset_id}
                  onClick={() => handleAssetSelect(asset.asset_id)}
                  className={`p-4 rounded-xl border transition-all cursor-pointer ${
                    isSelected
                      ? 'bg-soc-panel border-soc-accent shadow-glow-accent'
                      : 'bg-soc-panel/40 border-soc-border hover:border-slate-600'
                  }`}
                >
                  <div className="flex items-start justify-between">
                    <div>
                      <span className="text-[10px] font-mono text-soc-accent uppercase tracking-wider">
                        {asset.asset_type} • {asset.environment || 'Production'}
                      </span>
                      <h3 className="text-sm font-bold font-mono text-slate-100 mt-0.5">
                        {asset.asset_name}
                      </h3>
                      <div className="text-xs font-mono text-slate-400">
                        {asset.asset_id} {asset.ip_address && `(${asset.ip_address})`}
                      </div>
                    </div>
                    <div className="text-right">
                      <span className="text-lg font-bold font-mono text-amber-300">
                        {avgScore}
                      </span>
                      <span className="text-[10px] text-slate-500 block font-mono">Avg BI</span>
                    </div>
                  </div>

                  {/* Component bars */}
                  <div className="mt-3 space-y-1.5 text-[11px] font-mono">
                    <div className="flex justify-between text-slate-400">
                      <span>Criticality (A):</span>
                      <span className="text-slate-200 font-bold">{asset.asset_criticality}</span>
                    </div>
                    <div className="flex justify-between text-slate-400">
                      <span>Service Importance (S):</span>
                      <span className="text-slate-200 font-bold">{asset.service_importance}</span>
                    </div>
                    <div className="flex justify-between text-slate-400">
                      <span>Active Users (U):</span>
                      <span className="text-slate-200 font-bold">{asset.active_user_count_score}</span>
                    </div>
                    <div className="flex justify-between text-slate-400">
                      <span>Dependency (D):</span>
                      <span className="text-slate-200 font-bold">{asset.infrastructure_dependency}</span>
                    </div>
                  </div>
                </div>
              );
            })}
          </div>
        </div>

        {/* Right Column: Interactive BIA Calculator */}
        <div className="bg-soc-surface border border-soc-border rounded-xl p-5 shadow-sm space-y-5">
          <div className="flex items-center space-x-2 pb-2 border-b border-soc-border">
            <Sliders className="w-4 h-4 text-soc-accent" />
            <h2 className="text-sm font-bold font-mono text-slate-200 uppercase tracking-wider">
              Interactive BIA Simulator
            </h2>
          </div>

          {/* Form Sliders */}
          <div className="space-y-4 text-xs font-mono">
            <div>
              <div className="flex justify-between text-slate-300 mb-1">
                <span>Asset Criticality (A):</span>
                <span className="font-bold text-soc-accent">{formA} / 100</span>
              </div>
              <input
                type="range"
                min="0"
                max="100"
                value={formA}
                onChange={(e) => setFormA(Number(e.target.value))}
                className="w-full accent-soc-accent cursor-pointer"
              />
            </div>

            <div>
              <div className="flex justify-between text-slate-300 mb-1">
                <span>Service Importance (S):</span>
                <span className="font-bold text-soc-accent">{formS} / 100</span>
              </div>
              <input
                type="range"
                min="0"
                max="100"
                value={formS}
                onChange={(e) => setFormS(Number(e.target.value))}
                className="w-full accent-soc-accent cursor-pointer"
              />
            </div>

            <div>
              <div className="flex justify-between text-slate-300 mb-1">
                <span>Active User Count (U):</span>
                <span className="font-bold text-soc-accent">{formU} / 100</span>
              </div>
              <input
                type="range"
                min="0"
                max="100"
                value={formU}
                onChange={(e) => setFormU(Number(e.target.value))}
                className="w-full accent-soc-accent cursor-pointer"
              />
            </div>

            <div>
              <div className="flex justify-between text-slate-300 mb-1">
                <span>Infrastructure Dependency (D):</span>
                <span className="font-bold text-soc-accent">{formD} / 100</span>
              </div>
              <input
                type="range"
                min="0"
                max="100"
                value={formD}
                onChange={(e) => setFormD(Number(e.target.value))}
                className="w-full accent-soc-accent cursor-pointer"
              />
            </div>
          </div>

          {/* Calculated Result Card */}
          {calcResult && (
            <div className="bg-soc-panel/70 border border-soc-border rounded-xl p-4 space-y-3 font-mono">
              <div className="flex items-center justify-between">
                <span className="text-xs text-slate-400">Calculated Impact Score:</span>
                <span className="text-2xl font-bold text-amber-300">
                  {calcResult.business_impact_score.toFixed(1)}
                </span>
              </div>

              <div className="flex items-center justify-between text-xs">
                <span className="text-slate-400">Impact Rating:</span>
                <span className="px-2 py-0.5 rounded font-bold bg-amber-500/20 text-amber-300 border border-amber-500/40">
                  {calcResult.impact_level}
                </span>
              </div>

              <div className="text-[11px] text-slate-300 p-2.5 rounded bg-soc-panel/60 border border-soc-border leading-relaxed italic">
                "{calcResult.explanation}"
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
