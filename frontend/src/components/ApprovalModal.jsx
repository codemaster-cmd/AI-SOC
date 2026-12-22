import React, { useState } from 'react';
import { X, CheckCircle, AlertTriangle, Edit3, ShieldAlert, Terminal } from 'lucide-react';
import { api } from '../api/client';
import { useAuth } from '../context/AuthContext';

export default function ApprovalModal({ incident, initialMode = 'approve', onClose, onSuccess }) {
  const { user } = useAuth();
  const [mode, setMode] = useState(initialMode); // 'approve' | 'reject' | 'modify'
  const [notes, setNotes] = useState('');
  const [rejectReason, setRejectReason] = useState('False positive verified by Tier-2 investigation');
  const [selectedStrategyId, setSelectedStrategyId] = useState(() => {
    return incident?.recommended_response?.strategy_id || 'STRAT-BLOCK-IP';
  });
  const [customCommand, setCustomCommand] = useState(() => {
    return incident?.recommended_response?.simulated_command || '';
  });
  const [modifyJustification, setModifyJustification] = useState(
    'Downgrade containment intensity to prevent customer-facing operational outage.'
  );
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);

  if (!incident) return null;

  const candidateStrategies = incident.candidate_responses || [];
  const recommended = incident.recommended_response || {};

  const handleSubmit = async (e) => {
    e.preventDefault();
    setLoading(true);
    setError(null);

    const analystId = user?.analyst_id || 'soc_analyst_1';

    try {
      if (mode === 'approve') {
        await api.approveIncident(incident.incident_id, {
          analyst_id: analystId,
          notes: notes || 'Analyst approved recommended mitigation strategy.'
        });
      } else if (mode === 'reject') {
        if (!rejectReason.trim()) {
          setError('Rejection reason is mandatory.');
          setLoading(false);
          return;
        }
        await api.rejectIncident(incident.incident_id, {
          analyst_id: analystId,
          reason: rejectReason,
          notes: notes
        });
      } else if (mode === 'modify') {
        if (!modifyJustification.trim()) {
          setError('Modification justification is mandatory.');
          setLoading(false);
          return;
        }
        await api.modifyIncident(incident.incident_id, {
          analyst_id: analystId,
          selected_strategy_id: selectedStrategyId,
          custom_command: customCommand || undefined,
          justification: modifyJustification
        });
      }

      onSuccess && onSuccess();
      onClose();
    } catch (err) {
      setError(err.message || 'Operation failed.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-950/80 backdrop-blur-sm animate-fadeIn">
      <div className="bg-slate-900 border border-slate-750 w-full max-w-2xl rounded-xl shadow-2xl overflow-hidden flex flex-col max-h-[90vh]">
        {/* Modal Header */}
        <div className="flex items-center justify-between px-6 py-4 border-b border-slate-800 bg-slate-850/80">
          <div className="flex items-center gap-3">
            <div className={`p-2 rounded-lg ${
              mode === 'approve' ? 'bg-emerald-950/80 text-emerald-400 border border-emerald-800/80' :
              mode === 'reject' ? 'bg-red-950/80 text-red-400 border border-red-800/80' :
              'bg-sky-950/80 text-sky-400 border border-sky-800/80'
            }`}>
              {mode === 'approve' && <CheckCircle className="w-5 h-5" />}
              {mode === 'reject' && <ShieldAlert className="w-5 h-5" />}
              {mode === 'modify' && <Edit3 className="w-5 h-5" />}
            </div>
            <div>
              <h3 className="text-base font-semibold text-slate-100 capitalize">
                Human-in-the-Loop Action: {mode} Response
              </h3>
              <p className="text-xs text-slate-400">
                Incident: <span className="font-mono text-slate-200">{incident.incident_id}</span> ({incident.severity || 'HIGH'})
              </p>
            </div>
          </div>
          <button
            onClick={onClose}
            className="p-1 rounded-lg text-slate-400 hover:text-slate-200 hover:bg-slate-800 transition"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Tab switchers */}
        <div className="flex border-b border-slate-800 bg-slate-900/50 px-6 pt-3 gap-2">
          <button
            type="button"
            onClick={() => setMode('approve')}
            className={`pb-2.5 px-3 text-xs font-medium border-b-2 transition ${
              mode === 'approve'
                ? 'border-emerald-500 text-emerald-400'
                : 'border-transparent text-slate-400 hover:text-slate-200'
            }`}
          >
            Approve Recommendation
          </button>
          <button
            type="button"
            onClick={() => setMode('reject')}
            className={`pb-2.5 px-3 text-xs font-medium border-b-2 transition ${
              mode === 'reject'
                ? 'border-red-500 text-red-400'
                : 'border-transparent text-slate-400 hover:text-slate-200'
            }`}
          >
            Reject Mitigation
          </button>
          <button
            type="button"
            onClick={() => setMode('modify')}
            className={`pb-2.5 px-3 text-xs font-medium border-b-2 transition ${
              mode === 'modify'
                ? 'border-sky-500 text-sky-400'
                : 'border-transparent text-slate-400 hover:text-slate-200'
            }`}
          >
            Modify / Override
          </button>
        </div>

        {/* Modal Form Body */}
        <form onSubmit={handleSubmit} className="p-6 overflow-y-auto space-y-4">
          {error && (
            <div className="p-3 text-xs bg-red-950/70 border border-red-800 text-red-300 rounded-lg flex items-center gap-2">
              <AlertTriangle className="w-4 h-4 shrink-0 text-red-400" />
              <span>{error}</span>
            </div>
          )}

          {/* Current Recommendation Summary */}
          <div className="bg-slate-950/60 border border-slate-800 rounded-lg p-3 text-xs space-y-2">
            <div className="flex items-center justify-between text-slate-400 font-medium">
              <span>Current Recommendation:</span>
              <span className="font-mono text-sky-400 font-semibold">{recommended.strategy_id || 'STRAT-BLOCK-IP'}</span>
            </div>
            <div className="text-slate-200 font-medium">{recommended.strategy_name || recommended.name || 'Perimeter Firewall Source IP Block'}</div>
            {recommended.simulated_command && (
              <div className="bg-slate-900 border border-slate-800 p-2 rounded font-mono text-[11px] text-emerald-400 flex items-center gap-2 overflow-x-auto">
                <Terminal className="w-3.5 h-3.5 shrink-0 text-slate-500" />
                <code>{recommended.simulated_command}</code>
              </div>
            )}
            <div className="flex gap-4 pt-1 text-[11px] text-slate-400">
              <span>Security Effectiveness: <strong className="text-slate-200">{recommended.security_effectiveness || 87.7}</strong></span>
              <span>Business Impact: <strong className="text-slate-200">{recommended.business_impact || 4.6}</strong></span>
              <span>Decision Score: <strong className="text-sky-300">{incident.decision_score || 50.75}</strong></span>
            </div>
          </div>

          {/* Mode 1: Approve Form */}
          {mode === 'approve' && (
            <div className="space-y-3">
              <p className="text-xs text-slate-300">
                Approving this mitigation authorizes the simulated execution of <strong>{recommended.name || recommended.strategy_name || 'the recommended response'}</strong>. An immutable audit entry will be recorded in MongoDB.
              </p>
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1">
                  Analyst Approval Notes (Optional)
                </label>
                <textarea
                  rows="3"
                  value={notes}
                  onChange={(e) => setNotes(e.target.value)}
                  placeholder="e.g., Verified threat vector targeting destination port 80. Approved perimeter firewall drop rule."
                  className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs text-slate-200 placeholder-slate-500 focus:outline-none focus:border-emerald-500"
                />
              </div>
            </div>
          )}

          {/* Mode 2: Reject Form */}
          {mode === 'reject' && (
            <div className="space-y-3">
              <p className="text-xs text-rose-300/90">
                Rejecting this response will cancel simulated containment actions. The incident will transition to <strong>REJECTED</strong> and will NOT be executed.
              </p>
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1">
                  Rejection Reason <span className="text-red-400">*</span>
                </label>
                <select
                  value={rejectReason}
                  onChange={(e) => setRejectReason(e.target.value)}
                  className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs text-slate-200 focus:outline-none focus:border-red-500 mb-2"
                >
                  <option value="False positive verified by Tier-2 investigation">False positive verified by Tier-2 investigation</option>
                  <option value="Scheduled maintenance / backup synchronization window">Scheduled maintenance / backup synchronization window</option>
                  <option value="Authorized penetration test / red-team simulation">Authorized penetration test / red-team simulation</option>
                  <option value="Disruption risk exceeds threat containment benefit">Disruption risk exceeds threat containment benefit</option>
                  <option value="Manual containment already performed out-of-band">Manual containment already performed out-of-band</option>
                  <option value="Custom operational exception">Other operational exception</option>
                </select>
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1">
                  Additional Analyst Notes
                </label>
                <textarea
                  rows="2"
                  value={notes}
                  onChange={(e) => setNotes(e.target.value)}
                  placeholder="Provide context for audit records..."
                  className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs text-slate-200 placeholder-slate-500 focus:outline-none focus:border-red-500"
                />
              </div>
            </div>
          )}

          {/* Mode 3: Modify Form */}
          {mode === 'modify' && (
            <div className="space-y-3">
              <p className="text-xs text-slate-300">
                Override the recommended strategy by choosing an alternative from evaluated candidates or customizing the simulated parameters.
              </p>
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1">
                  Select Alternative Strategy
                </label>
                <select
                  value={selectedStrategyId}
                  onChange={(e) => {
                    setSelectedStrategyId(e.target.value);
                    const match = candidateStrategies.find(c => c.strategy_id === e.target.value);
                    if (match && match.simulated_command) {
                      setCustomCommand(match.simulated_command);
                    }
                  }}
                  className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs text-slate-200 focus:outline-none focus:border-sky-500"
                >
                  {candidateStrategies.map((cand) => (
                    <option key={cand.strategy_id} value={cand.strategy_id}>
                      {cand.name} ({cand.action_type})
                    </option>
                  ))}
                  {candidateStrategies.length === 0 && (
                    <>
                      <option value="STRAT-BLOCK-IP">Perimeter Firewall Source IP Block (BLOCK_IP)</option>
                      <option value="STRAT-RATE-LIMIT">Dynamic Ingress Rate Limiting (RATE_LIMIT)</option>
                      <option value="STRAT-ISOLATE-HOST">Network Segment Host Isolation (ISOLATE_HOST)</option>
                    </>
                  )}
                </select>
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1">
                  Simulated Command Syntax
                </label>
                <input
                  type="text"
                  value={customCommand}
                  onChange={(e) => setCustomCommand(e.target.value)}
                  placeholder="e.g. iptables -I INPUT -s 1.2.3.4 -j DROP"
                  className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs font-mono text-emerald-400 focus:outline-none focus:border-sky-500"
                />
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1">
                  Modification Justification <span className="text-red-400">*</span>
                </label>
                <textarea
                  rows="2"
                  value={modifyJustification}
                  onChange={(e) => setModifyJustification(e.target.value)}
                  placeholder="Mandatory reason for overriding recommendation..."
                  className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs text-slate-200 placeholder-slate-500 focus:outline-none focus:border-sky-500"
                  required
                />
              </div>
            </div>
          )}

          {/* Action buttons */}
          <div className="pt-3 border-t border-slate-800 flex items-center justify-between">
            <span className="text-[11px] text-slate-400">
              Analyst Actor: <strong className="text-slate-300">{user?.name || 'Alex Vance'}</strong>
            </span>
            <div className="flex gap-2">
              <button
                type="button"
                onClick={onClose}
                disabled={loading}
                className="px-4 py-2 rounded-lg text-xs font-medium bg-slate-800 hover:bg-slate-700 text-slate-300 transition"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={loading}
                className={`px-4 py-2 rounded-lg text-xs font-semibold text-white transition flex items-center gap-1.5 ${
                  mode === 'approve' ? 'bg-emerald-600 hover:bg-emerald-500' :
                  mode === 'reject' ? 'bg-red-600 hover:bg-red-500' :
                  'bg-sky-600 hover:bg-sky-500'
                } disabled:opacity-50`}
              >
                {loading ? 'Processing...' : (
                  <>
                    {mode === 'approve' && <CheckCircle className="w-3.5 h-3.5" />}
                    {mode === 'reject' && <ShieldAlert className="w-3.5 h-3.5" />}
                    {mode === 'modify' && <Edit3 className="w-3.5 h-3.5" />}
                    <span>Confirm {mode.charAt(0).toUpperCase() + mode.slice(1)}</span>
                  </>
                )}
              </button>
            </div>
          </div>
        </form>
      </div>
    </div>
  );
}
