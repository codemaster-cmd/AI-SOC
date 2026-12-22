import React, { useEffect, useState } from 'react';
import { useParams, Link, useNavigate } from 'react-router-dom';
import {
  ArrowLeft,
  ShieldAlert,
  AlertTriangle,
  CheckCircle,
  XCircle,
  Edit3,
  Layers,
  Building2,
  Cpu,
  Terminal,
  Activity,
  Info,
  Clock,
  User,
  ExternalLink,
  RefreshCw,
  FileText
} from 'lucide-react';
import { api } from '../api/client';
import SeverityBadge from '../components/SeverityBadge';
import StatusBadge from '../components/StatusBadge';
import RiskTierBadge from '../components/RiskTierBadge';
import SimulatedBanner from '../components/SimulatedBanner';
import ApprovalModal from '../components/ApprovalModal';

export default function IncidentDetailPage() {
  const { id } = useParams();
  const navigate = useNavigate();

  const [incident, setIncident] = useState(null);
  const [explanation, setExplanation] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  // Modal State
  const [modalOpen, setModalOpen] = useState(false);
  const [modalMode, setModalMode] = useState('approve'); // 'approve' | 'reject' | 'modify'

  const fetchIncident = async () => {
    try {
      setLoading(true);
      setError(null);
      const data = await api.getIncidentById(id);
      setIncident(data);

      if (data.shap_explanation) {
        setExplanation(data.shap_explanation);
      } else {
        try {
          const explData = await api.getIncidentExplanation(id);
          setExplanation(explData);
        } catch (explErr) {
          console.warn('Could not load on-the-fly SHAP explanation:', explErr);
        }
      }
    } catch (err) {
      console.error('Failed to retrieve incident details:', err);
      setError(err.message || 'Incident not found or backend API unavailable.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchIncident();
  }, [id]);

  const handleOpenModal = (mode) => {
    setModalMode(mode);
    setModalOpen(true);
  };

  const handleModalSuccess = () => {
    setModalOpen(false);
    fetchIncident();
  };

  if (loading) {
    return (
      <div className="flex flex-col items-center justify-center min-h-[60vh] space-y-4">
        <RefreshCw className="w-8 h-8 text-soc-accent animate-spin" />
        <p className="text-sm font-mono text-slate-400">Loading incident dossier from MongoDB...</p>
      </div>
    );
  }

  if (error || !incident) {
    return (
      <div className="space-y-6">
        <Link
          to="/incidents"
          className="inline-flex items-center space-x-2 text-xs font-mono text-soc-accent hover:underline"
        >
          <ArrowLeft className="w-4 h-4" />
          <span>Back to Incidents Catalog</span>
        </Link>
        <div className="p-6 bg-rose-500/15 border border-rose-500/30 rounded-xl text-rose-300 space-y-3">
          <div className="flex items-center space-x-2 font-bold font-mono">
            <ShieldAlert className="w-5 h-5" />
            <span>Incident Dossier Error</span>
          </div>
          <p className="text-sm">{error || `Incident ${id} was not found.`}</p>
          <button
            onClick={() => navigate('/incidents')}
            className="px-4 py-2 bg-soc-panel hover:bg-soc-border border border-soc-border rounded-lg text-xs font-mono text-slate-200"
          >
            Return to Catalog
          </button>
        </div>
      </div>
    );
  }

  const isCriticalOrHigh = incident.severity === 'CRITICAL' || incident.severity === 'HIGH';
  const isPending = incident.approval_status === 'PENDING_REVIEW';
  const mitre = incident.mitre_info || {};
  const bia = incident.business_impact || {};
  const rec = incident.recommended_response || {};
  const candidates = incident.candidate_responses || [];
  const riskAssessment = incident.risk_assessment || {};

  return (
    <div className="space-y-6 pb-12">
      {/* Top Nav & Breadcrumbs */}
      <div className="flex items-center justify-between pb-2 border-b border-soc-border">
        <Link
          to="/incidents"
          className="inline-flex items-center space-x-2 text-xs font-mono text-slate-400 hover:text-soc-accent transition-colors"
        >
          <ArrowLeft className="w-4 h-4" />
          <span>Back to Incidents Catalog</span>
        </Link>

        <div className="flex items-center space-x-3">
          <span className="text-xs font-mono text-slate-500">ID: {incident.incident_id}</span>
          <button
            onClick={fetchIncident}
            className="p-1.5 rounded-lg bg-soc-panel hover:bg-soc-border text-slate-400 hover:text-white border border-soc-border text-xs"
            title="Refresh Dossier"
          >
            <RefreshCw className="w-3.5 h-3.5" />
          </button>
        </div>
      </div>

      <SimulatedBanner />

      {/* Incident Header Banner */}
      <div className="bg-soc-surface border border-soc-border rounded-xl p-6 shadow-sm space-y-4">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          <div className="space-y-1">
            <div className="flex flex-wrap items-center gap-2">
              <h1 className="text-xl font-bold font-mono text-slate-100">
                {incident.incident_id}
              </h1>
              <span className="text-sm font-mono text-slate-400">•</span>
              <span className="text-base font-semibold text-rose-400 font-mono">
                {incident.attack_type || incident.prediction}
              </span>
              <SeverityBadge severity={incident.severity} />
              <RiskTierBadge priorityTier={incident.priority_tier} score={incident.risk_score} />
              <StatusBadge status={incident.approval_status} />
            </div>
            <div className="flex flex-wrap items-center gap-4 text-xs font-mono text-slate-400 pt-1">
              <span>Timestamp: <strong className="text-slate-200">{incident.timestamp ? incident.timestamp.replace('T', ' ').slice(0, 19) : 'N/A'}</strong></span>
              <span>Model: <strong className="text-slate-200">{incident.model_version || 'xgboost_v1.0'}</strong></span>
              <span>Execution: <strong className="text-amber-300">SIMULATED_ONLY</strong></span>
            </div>
          </div>

          {/* Action Trigger Buttons for Critical / High */}
          {isCriticalOrHigh && (
            <div className="flex items-center space-x-2 pt-2 lg:pt-0">
              <button
                onClick={() => handleOpenModal('approve')}
                className="px-4 py-2 rounded-lg bg-emerald-500/20 hover:bg-emerald-500/30 text-emerald-300 border border-emerald-500/40 text-xs font-mono font-semibold flex items-center space-x-1.5 transition-colors shadow-sm"
              >
                <CheckCircle className="w-4 h-4" />
                <span>Approve</span>
              </button>

              <button
                onClick={() => handleOpenModal('modify')}
                className="px-4 py-2 rounded-lg bg-amber-500/20 hover:bg-amber-500/30 text-amber-300 border border-amber-500/40 text-xs font-mono font-semibold flex items-center space-x-1.5 transition-colors shadow-sm"
              >
                <Edit3 className="w-4 h-4" />
                <span>Modify</span>
              </button>

              <button
                onClick={() => handleOpenModal('reject')}
                className="px-4 py-2 rounded-lg bg-rose-500/20 hover:bg-rose-500/30 text-rose-300 border border-rose-500/40 text-xs font-mono font-semibold flex items-center space-x-1.5 transition-colors shadow-sm"
              >
                <XCircle className="w-4 h-4" />
                <span>Reject</span>
              </button>
            </div>
          )}
        </div>

        {/* Existing Analyst Decision Record if already acted upon */}
        {incident.analyst_decision && (
          <div className="mt-4 p-4 rounded-lg bg-soc-panel/70 border border-soc-accent/30 text-xs font-mono space-y-2">
            <div className="flex items-center justify-between text-soc-accent font-semibold">
              <span className="flex items-center space-x-2">
                <CheckCircle className="w-4 h-4" />
                <span>Analyst Decision Recorded in MongoDB</span>
              </span>
              <span>{incident.analyst_decision.timestamp}</span>
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-2 text-slate-300">
              <div>Analyst: <strong className="text-slate-100">{incident.analyst_decision.analyst_id}</strong></div>
              <div>Action: <strong className="text-emerald-400">{incident.analyst_decision.decision}</strong></div>
              <div>Execution Mode: <strong className="text-amber-300">{incident.analyst_decision.execution_mode || 'SIMULATED'}</strong></div>
            </div>
            {incident.analyst_decision.notes && (
              <div className="text-slate-400">Notes: "{incident.analyst_decision.notes}"</div>
            )}
            {incident.analyst_decision.custom_command && (
              <div className="bg-slate-900 p-2 rounded text-slate-200">
                Command: <code>{incident.analyst_decision.custom_command}</code>
              </div>
            )}
          </div>
        )}
      </div>

      {/* Grid: 2 Column Layout */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Left Column (2 Cols): Telemetry + MITRE + Response Simulation Table */}
        <div className="lg:col-span-2 space-y-6">
          {/* Section 1: Telemetry & ML Prediction */}
          <div className="bg-soc-surface border border-soc-border rounded-xl p-5 shadow-sm space-y-4">
            <div className="flex items-center space-x-2 pb-2 border-b border-soc-border">
              <Activity className="w-4 h-4 text-soc-accent" />
              <h2 className="text-sm font-bold font-mono text-slate-200 uppercase tracking-wider">
                Telemetry & Machine Learning Inference
              </h2>
            </div>

            <div className="grid grid-cols-2 sm:grid-cols-4 gap-4 text-xs font-mono">
              <div className="bg-soc-panel/60 p-3 rounded-lg border border-soc-border">
                <span className="text-slate-400 block mb-1">Source IP</span>
                <span className="text-slate-100 font-bold">{incident.source_ip}</span>
                <span className="text-[10px] text-slate-500 block">Port: {incident.source_port || 'Ephemeral'}</span>
              </div>
              <div className="bg-soc-panel/60 p-3 rounded-lg border border-soc-border">
                <span className="text-slate-400 block mb-1">Target IP</span>
                <span className="text-slate-100 font-bold">{incident.destination_ip}</span>
                <span className="text-[10px] text-slate-500 block">Port: {incident.destination_port}</span>
              </div>
              <div className="bg-soc-panel/60 p-3 rounded-lg border border-soc-border">
                <span className="text-slate-400 block mb-1">Protocol</span>
                <span className="text-slate-100 font-bold">{incident.protocol || 'TCP'}</span>
                <span className="text-[10px] text-slate-500 block">Network Layer 4</span>
              </div>
              <div className="bg-soc-panel/60 p-3 rounded-lg border border-soc-border">
                <span className="text-slate-400 block mb-1">Attack Probability</span>
                <span className="text-rose-400 font-bold text-base">
                  {(incident.attack_probability * 100).toFixed(2)}%
                </span>
                <span className="text-[10px] text-slate-500 block">XGBoost Confidence</span>
              </div>
            </div>

          </div>

          {/* Section 1b: Explainable AI (SHAP) Model Attribution */}
          <div className="bg-soc-surface border border-soc-border rounded-xl p-5 shadow-sm space-y-4">
            <div className="flex items-center justify-between pb-2 border-b border-soc-border">
              <div className="flex items-center space-x-2">
                <Cpu className="w-4 h-4 text-soc-accent" />
                <h2 className="text-sm font-bold font-mono text-slate-200 uppercase tracking-wider">
                  Explainable AI (SHAP) Threat Attribution
                </h2>
              </div>
              <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-soc-accent/15 text-soc-accent border border-soc-accent/30 font-semibold">
                shap.TreeExplainer Output
              </span>
            </div>

            {/* Target Prediction Context */}
            <div className="flex flex-wrap items-center justify-between gap-2 p-3 bg-soc-panel/60 rounded-lg border border-soc-border text-xs font-mono">
              <div>
                <span className="text-slate-400">Prediction: </span>
                <span className={`font-bold ${incident.prediction === 'Malicious' ? 'text-rose-400' : 'text-emerald-400'}`}>
                  {incident.prediction}
                </span>
                <span className="text-slate-500 mx-2">•</span>
                <span className="text-slate-400">Attributed Category: </span>
                <strong className="text-slate-200">{explanation?.target_class || incident.attack_type || incident.prediction}</strong>
              </div>
              {explanation?.base_value !== undefined && (
                <div className="text-slate-400 text-[11px]">
                  Model Base Value: <span className="text-slate-200 font-bold">{explanation.base_value.toFixed(4)}</span>
                </div>
              )}
            </div>

            {/* Top Contributing Features List & Numerical Values */}
            <div>
              <div className="text-xs font-mono font-semibold text-slate-300 mb-2.5 flex items-center justify-between">
                <span>Top Contributing Features:</span>
                <span className="text-[10px] text-slate-400 font-normal">Actual SHAP Output (&Delta; log-odds)</span>
              </div>

              {explanation?.top_contributing_features && explanation.top_contributing_features.length > 0 ? (
                <div className="space-y-2">
                  {explanation.top_contributing_features.map((feat, idx) => {
                    const isPositive = feat.contribution_value >= 0;
                    const maxVal = Math.max(...explanation.top_contributing_features.map(f => Math.abs(f.contribution_value)), 0.01);
                    const barWidth = Math.min(100, Math.max(10, (Math.abs(feat.contribution_value) / maxVal) * 100));

                    return (
                      <div
                        key={feat.feature_name || idx}
                        className="p-3 bg-soc-panel/40 hover:bg-soc-panel/70 rounded-lg border border-soc-border transition-colors font-mono text-xs"
                      >
                        <div className="flex items-center justify-between mb-1.5">
                          <div className="flex items-center space-x-2">
                            <span className="w-5 h-5 rounded bg-soc-dark flex items-center justify-center text-[10px] text-slate-400 font-bold border border-soc-border">
                              {idx + 1}
                            </span>
                            <span className="font-bold text-slate-200">{feat.feature_name}</span>
                            {feat.observed_value !== undefined && (
                              <span className="text-[11px] text-slate-400">
                                (Observed: <strong className="text-slate-300">{feat.observed_value}</strong>)
                              </span>
                            )}
                          </div>

                          <div className="flex items-center space-x-3">
                            <span className={`font-bold text-xs ${isPositive ? 'text-rose-400' : 'text-blue-400'}`}>
                              {isPositive ? `+${feat.contribution_value.toFixed(4)}` : feat.contribution_value.toFixed(4)}
                            </span>
                            <span className={`text-[10px] px-2 py-0.5 rounded border ${
                              isPositive
                                ? 'bg-rose-500/10 text-rose-300 border-rose-500/30'
                                : 'bg-blue-500/10 text-blue-300 border-blue-500/30'
                            }`}>
                              {isPositive ? 'Increases Risk' : 'Decreases Risk'}
                            </span>
                          </div>
                        </div>

                        {/* Visual SHAP Magnitude Bar */}
                        <div className="w-full bg-slate-900 rounded-full h-1.5 overflow-hidden">
                          <div
                            style={{ width: `${barWidth}%` }}
                            className={`h-full rounded-full ${isPositive ? 'bg-rose-500' : 'bg-blue-500'}`}
                          />
                        </div>
                      </div>
                    );
                  })}
                </div>
              ) : (
                <div className="grid grid-cols-2 sm:grid-cols-3 gap-2">
                  {Object.entries(incident.top_contributing_features || {}).map(([feat, val]) => (
                    <div key={feat} className="bg-soc-panel/40 p-2.5 rounded border border-soc-border text-xs font-mono">
                      <span className="text-slate-400 block truncate" title={feat}>{feat}</span>
                      <span className="text-slate-200 font-semibold">{typeof val === 'number' ? val.toFixed(4) : val}</span>
                    </div>
                  ))}
                </div>
              )}
            </div>

            {/* Concise SOC Analyst Explanation Box */}
            <div className="p-3.5 bg-soc-panel/80 rounded-lg border border-soc-accent/30 text-xs font-mono space-y-1.5">
              <span className="font-bold text-soc-accent uppercase tracking-wider text-[11px] block">
                SOC Analyst Explanation:
              </span>
              <p className="text-slate-200 leading-relaxed italic">
                "{explanation?.explanation || incident.explanation_summary || 'The prediction was primarily influenced by the observed values of the top contributing security features.'}"
              </p>
            </div>

            {/* Scientific Non-Causality Disclaimer */}
            <div className="flex items-start space-x-2 text-[11px] font-mono text-slate-400 bg-slate-900/60 p-2.5 rounded border border-slate-800">
              <Info className="w-4 h-4 text-soc-accent shrink-0 mt-0.5" />
              <p className="leading-relaxed">
                {explanation?.disclaimer || 'These features contributed to the statistical model prediction and do not indicate direct causation.'}
              </p>
            </div>
          </div>

          {/* Section 2: MITRE ATT&CK Context */}
          <div className="bg-soc-surface border border-soc-border rounded-xl p-5 shadow-sm space-y-4">
            <div className="flex items-center justify-between pb-2 border-b border-soc-border">
              <div className="flex items-center space-x-2">
                <Layers className="w-4 h-4 text-soc-accent" />
                <h2 className="text-sm font-bold font-mono text-slate-200 uppercase tracking-wider">
                  MITRE ATT&CK Context Enrichment
                </h2>
              </div>
              <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-blue-500/20 text-blue-300 border border-blue-500/30">
                Controlled Taxonomy Mapping
              </span>
            </div>

            {mitre.technique_id ? (
              <div className="space-y-3">
                <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 text-xs font-mono">
                  <div className="bg-soc-panel/60 p-3 rounded-lg border border-soc-border">
                    <span className="text-slate-400 block mb-1">Tactic</span>
                    <span className="text-slate-100 font-bold">{mitre.tactic}</span>
                    <span className="text-[10px] text-soc-accent block font-mono">{mitre.tactic_id}</span>
                  </div>
                  <div className="bg-soc-panel/60 p-3 rounded-lg border border-soc-border">
                    <span className="text-slate-400 block mb-1">Technique</span>
                    <span className="text-slate-100 font-bold">{mitre.technique_name}</span>
                    <span className="text-[10px] text-soc-accent block font-mono">{mitre.technique_id}</span>
                  </div>
                  <div className="bg-soc-panel/60 p-3 rounded-lg border border-soc-border">
                    <span className="text-slate-400 block mb-1">External MITRE Link</span>
                    {mitre.mitre_url ? (
                      <a
                        href={mitre.mitre_url}
                        target="_blank"
                        rel="noreferrer"
                        className="text-soc-accent hover:underline flex items-center space-x-1 mt-1"
                      >
                        <span>attack.mitre.org</span>
                        <ExternalLink className="w-3 h-3" />
                      </a>
                    ) : (
                      <span className="text-slate-500">N/A</span>
                    )}
                  </div>
                </div>

                <div className="bg-soc-panel/40 p-3 rounded-lg border border-soc-border text-xs text-slate-300 leading-relaxed">
                  <span className="font-semibold text-slate-200 font-mono block mb-1">Description:</span>
                  {mitre.description || 'Deterministic enterprise ATT&CK technique mapping for identified network pattern.'}
                </div>
              </div>
            ) : (
              <div className="text-xs font-mono text-slate-500 py-3">
                No MITRE ATT&CK contextual mapping assigned for this classification (e.g. Benign or unmapped).
              </div>
            )}
          </div>

          {/* Section 3: Response Simulation & Candidate Table */}
          <div className="bg-soc-surface border border-soc-border rounded-xl p-5 shadow-sm space-y-4">
            <div className="flex items-center justify-between pb-2 border-b border-soc-border">
              <div className="flex items-center space-x-2">
                <Cpu className="w-4 h-4 text-soc-accent" />
                <h2 className="text-sm font-bold font-mono text-slate-200 uppercase tracking-wider">
                  Response Strategy Comparison & Decision Ranking
                </h2>
              </div>
              <span className="text-[10px] font-mono text-amber-300 bg-amber-500/10 border border-amber-500/30 px-2 py-0.5 rounded">
                Formula: (0.6 &times; SE) - (0.4 &times; BI)
              </span>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs font-mono">
                <thead className="bg-soc-panel/80 text-slate-400 uppercase tracking-wider border-b border-soc-border">
                  <tr>
                    <th className="py-2.5 px-3">Strategy Name</th>
                    <th className="py-2.5 px-3">Action Type</th>
                    <th className="py-2.5 px-3 text-center">Security Effectiveness (SE)</th>
                    <th className="py-2.5 px-3 text-center">Business Impact (BI)</th>
                    <th className="py-2.5 px-3 text-center">Decision Score</th>
                    <th className="py-2.5 px-3 text-right">Status</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-soc-border">
                  {candidates.length === 0 ? (
                    <tr>
                      <td colSpan="6" className="py-6 text-center text-slate-500">
                        No candidate response strategies generated for this incident.
                      </td>
                    </tr>
                  ) : (
                    candidates.map((c, idx) => {
                      const isTop = c.strategy_id === rec.strategy_id || idx === 0;
                      return (
                        <tr
                          key={c.strategy_id || idx}
                          className={`${
                            isTop ? 'bg-soc-accent/10 border-l-2 border-soc-accent' : 'hover:bg-soc-panel/40'
                          } transition-colors`}
                        >
                          <td className="py-2.5 px-3 font-semibold text-slate-200">
                            <div>{c.name || c.strategy_name}</div>
                            <div className="text-[10px] text-slate-500 font-normal">
                              {c.strategy_id}
                            </div>
                          </td>
                          <td className="py-2.5 px-3 text-slate-300">
                            <span className="px-1.5 py-0.5 rounded bg-soc-panel border border-soc-border text-[11px]">
                              {c.action_type || 'CONTAINMENT'}
                            </span>
                          </td>
                          <td className="py-2.5 px-3 text-center text-emerald-400 font-bold">
                            {c.security_effectiveness !== undefined
                              ? c.security_effectiveness.toFixed(1)
                              : c.mitigation_strength || 'N/A'}
                          </td>
                          <td className="py-2.5 px-3 text-center text-amber-400 font-bold">
                            {c.business_impact !== undefined
                              ? c.business_impact.toFixed(1)
                              : 'N/A'}
                          </td>
                          <td className="py-2.5 px-3 text-center font-bold text-soc-accent">
                            {c.decision_score !== undefined
                              ? c.decision_score.toFixed(2)
                              : 'N/A'}
                          </td>
                          <td className="py-2.5 px-3 text-right">
                            {isTop ? (
                              <span className="px-2 py-0.5 rounded-full bg-emerald-500/20 text-emerald-300 border border-emerald-500/40 text-[10px] font-bold">
                                RECOMMENDED
                              </span>
                            ) : (
                              <span className="text-slate-500 text-[11px]">Candidate</span>
                            )}
                          </td>
                        </tr>
                      );
                    })
                  )}
                </tbody>
              </table>
            </div>

            {/* Recommended Command Syntax Box */}
            {rec.simulated_command && (
              <div className="bg-slate-950 p-3.5 rounded-lg border border-soc-border text-xs font-mono space-y-1">
                <div className="flex items-center justify-between text-slate-400">
                  <span className="flex items-center space-x-1.5 text-soc-accent font-semibold">
                    <Terminal className="w-3.5 h-3.5" />
                    <span>Recommended Simulated Command Syntax:</span>
                  </span>
                  <span className="text-[10px] text-amber-400">NO REAL EXECUTION</span>
                </div>
                <div className="text-slate-100 bg-slate-900 p-2 rounded border border-slate-800 break-all select-all">
                  {rec.simulated_command}
                </div>
              </div>
            )}
          </div>
        </div>

        {/* Right Column (1 Col): Intelligent Risk Score & Business Impact Card */}
        <div className="space-y-6">
          {/* Intelligent Risk Score Card */}
          <div className="bg-soc-surface border border-soc-border rounded-xl p-5 shadow-sm space-y-4">
            <div className="flex items-center justify-between pb-2 border-b border-soc-border">
              <div className="flex items-center space-x-2">
                <AlertTriangle className="w-4 h-4 text-amber-400" />
                <h2 className="text-sm font-bold font-mono text-slate-200 uppercase tracking-wider">
                  Intelligent Risk Score
                </h2>
              </div>
              <RiskTierBadge priorityTier={incident.priority_tier} score={incident.risk_score} />
            </div>

            <div className="text-center py-2 bg-soc-panel/40 rounded-xl border border-soc-border">
              <div className="text-3xl font-extrabold font-mono text-slate-100">
                {incident.risk_score !== undefined ? incident.risk_score.toFixed(1) : 'N/A'}
              </div>
              <div className="text-[11px] font-mono text-slate-400 mt-1">
                Risk = (T + A + B + E) / 4
              </div>
            </div>

            {/* Component breakdown */}
            {riskAssessment.components ? (
              <div className="space-y-2 text-xs font-mono">
                <div className="flex justify-between items-center bg-soc-panel/60 p-2 rounded">
                  <span className="text-slate-400">T - Technical Severity:</span>
                  <span className="font-bold text-slate-200">
                    {riskAssessment.components.T_technical_severity.toFixed(1)} / 100
                  </span>
                </div>
                <div className="flex justify-between items-center bg-soc-panel/60 p-2 rounded">
                  <span className="text-slate-400">A - Asset Criticality:</span>
                  <span className="font-bold text-slate-200">
                    {riskAssessment.components.A_asset_criticality.toFixed(1)} / 100
                  </span>
                </div>
                <div className="flex justify-between items-center bg-soc-panel/60 p-2 rounded">
                  <span className="text-slate-400">B - Business Value:</span>
                  <span className="font-bold text-slate-200">
                    {riskAssessment.components.B_business_value.toFixed(1)} / 100
                  </span>
                </div>
                <div className="flex justify-between items-center bg-soc-panel/60 p-2 rounded">
                  <span className="text-slate-400">E - Exploit Probability:</span>
                  <span className="font-bold text-slate-200">
                    {riskAssessment.components.E_exploit_probability.toFixed(1)} / 100
                  </span>
                </div>
              </div>
            ) : null}

            <p className="text-[11px] text-slate-400 leading-relaxed font-mono">
              Quantifies incident triage seriousness independently from the mitigation response decision score.
            </p>
          </div>

          {/* Business Impact Analysis Card */}
          <div className="bg-soc-surface border border-soc-border rounded-xl p-5 shadow-sm space-y-4">
            <div className="flex items-center justify-between pb-2 border-b border-soc-border">
              <div className="flex items-center space-x-2">
                <Building2 className="w-4 h-4 text-soc-accent" />
                <h2 className="text-sm font-bold font-mono text-slate-200 uppercase tracking-wider">
                  Business Impact Analysis
                </h2>
              </div>
              <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-soc-panel border border-soc-border text-slate-300">
                BI = (A + S + U + D) / 4
              </span>
            </div>

            {bia.business_impact_score !== undefined ? (
              <div className="space-y-3">
                <div className="flex items-center justify-between bg-soc-panel/50 p-3 rounded-lg border border-soc-border">
                  <div>
                    <span className="text-xs text-slate-400 block font-mono">Impact Score</span>
                    <span className="text-2xl font-bold font-mono text-amber-300">
                      {bia.business_impact_score.toFixed(1)}
                    </span>
                  </div>
                  <div className="text-right">
                    <span className="text-xs text-slate-400 block font-mono">Impact Level</span>
                    <span className="text-xs font-bold font-mono px-2 py-0.5 rounded bg-amber-500/20 text-amber-300 border border-amber-500/40">
                      {bia.impact_level || 'MEDIUM'}
                    </span>
                  </div>
                </div>

                <div className="bg-soc-panel/40 p-3 rounded-lg border border-soc-border text-xs font-mono space-y-1">
                  <div className="text-slate-400">Affected Asset:</div>
                  <div className="font-bold text-slate-200">{bia.affected_asset_name || 'Production Asset'}</div>
                  <div className="text-[10px] text-slate-500">ID: {bia.affected_asset_id} • Type: {bia.affected_asset_type}</div>
                </div>

                {bia.component_scores && (
                  <div className="grid grid-cols-2 gap-2 text-[11px] font-mono">
                    <div className="bg-soc-panel/60 p-2 rounded">
                      <span className="text-slate-400">Criticality (A):</span>
                      <span className="float-right text-slate-200 font-bold">{bia.component_scores.A}</span>
                    </div>
                    <div className="bg-soc-panel/60 p-2 rounded">
                      <span className="text-slate-400">Importance (S):</span>
                      <span className="float-right text-slate-200 font-bold">{bia.component_scores.S}</span>
                    </div>
                    <div className="bg-soc-panel/60 p-2 rounded">
                      <span className="text-slate-400">User Count (U):</span>
                      <span className="float-right text-slate-200 font-bold">{bia.component_scores.U}</span>
                    </div>
                    <div className="bg-soc-panel/60 p-2 rounded">
                      <span className="text-slate-400">Dependency (D):</span>
                      <span className="float-right text-slate-200 font-bold">{bia.component_scores.D}</span>
                    </div>
                  </div>
                )}

                {bia.explanation && (
                  <div className="text-[11px] text-slate-400 italic bg-soc-panel/30 p-2.5 rounded border border-soc-border">
                    "{bia.explanation}"
                  </div>
                )}
              </div>
            ) : (
              <div className="text-xs font-mono text-slate-500 py-4">
                No asset business impact evaluation associated with this log.
              </div>
            )}
          </div>
        </div>
      </div>

      {/* HITL Action Modal */}
      {modalOpen && (
        <ApprovalModal
          incident={incident}
          initialMode={modalMode}
          onClose={() => setModalOpen(false)}
          onSuccess={handleModalSuccess}
        />
      )}
    </div>
  );
}
