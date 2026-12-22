import React, { useState } from 'react';
import { useNavigate, useLocation } from 'react-router-dom';
import { Shield, Lock, User, Key, AlertCircle, ArrowRight, UserPlus, LogIn, CheckCircle2 } from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import SimulatedBanner from '../components/SimulatedBanner';

export default function LoginPage() {
  const { login, register } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();
  const from = location.state?.from?.pathname || '/';

  const [activeTab, setActiveTab] = useState('login'); // 'login' | 'register'

  // Login form state
  const [username, setUsername] = useState('soc_analyst');
  const [password, setPassword] = useState('password123');

  // Register form state
  const [regUsername, setRegUsername] = useState('');
  const [regPassword, setRegPassword] = useState('');
  const [regName, setRegName] = useState('');
  const [regRole, setRegRole] = useState('ANALYST');

  const [error, setError] = useState('');
  const [successMsg, setSuccessMsg] = useState('');
  const [loading, setLoading] = useState(false);

  const handleLoginSubmit = async (e) => {
    e.preventDefault();
    setError('');
    setSuccessMsg('');
    setLoading(true);

    try {
      const result = await login(username, password);
      if (result.success) {
        navigate(from, { replace: true });
      } else {
        setError(result.error || 'Authentication failed. Please verify credentials.');
      }
    } catch (err) {
      setError(err.message || 'Authentication failed. Please verify credentials.');
    } finally {
      setLoading(false);
    }
  };

  const handleRegisterSubmit = async (e) => {
    e.preventDefault();
    setError('');
    setSuccessMsg('');

    if (regPassword.length < 6) {
      setError('Password must be at least 6 characters.');
      return;
    }

    setLoading(true);

    try {
      const result = await register({
        username: regUsername.trim(),
        password: regPassword,
        name: regName.trim() || regUsername.trim(),
        role: regRole
      });

      if (result.success) {
        setSuccessMsg(`Account created for ${result.user?.name}! Redirecting to SOC dashboard...`);
        setTimeout(() => {
          navigate(from, { replace: true });
        }, 800);
      } else {
        setError(result.error || 'Registration failed. Username may already exist.');
      }
    } catch (err) {
      setError(err.message || 'Registration failed.');
    } finally {
      setLoading(false);
    }
  };

  const handleQuickFill = (u, p) => {
    setUsername(u);
    setPassword(p);
    setActiveTab('login');
    setError('');
  };

  return (
    <div className="min-h-screen bg-soc-dark flex flex-col justify-center items-center px-4 py-12 relative overflow-hidden">
      {/* Background ambient grid glow */}
      <div className="absolute inset-0 bg-[radial-gradient(#1e293b_1px,transparent_1px)] [background-size:24px_24px] opacity-40 pointer-events-none" />
      <div className="absolute top-1/4 left-1/2 -translate-x-1/2 -translate-y-1/2 w-96 h-96 bg-soc-accent/10 rounded-full blur-3xl pointer-events-none" />

      <div className="w-full max-w-md relative z-10 space-y-6">
        {/* Header Branding */}
        <div className="text-center space-y-2">
          <div className="inline-flex p-3 rounded-2xl bg-soc-surface border border-soc-border shadow-glow-accent mb-2">
            <Shield className="w-10 h-10 text-soc-accent" />
          </div>
          <h1 className="text-2xl font-bold font-mono tracking-tight text-slate-100">
            AI-SOC ANALYST CONSOLE
          </h1>
          <p className="text-sm text-slate-400">
            Human-in-the-Loop Intelligent Threat Detection & Response
          </p>
        </div>

        {/* Auth Mode Toggle Tabs */}
        <div className="flex bg-soc-surface/80 p-1 rounded-xl border border-soc-border">
          <button
            type="button"
            onClick={() => { setActiveTab('login'); setError(''); setSuccessMsg(''); }}
            className={`flex-1 py-2 text-xs font-mono font-semibold rounded-lg flex items-center justify-center space-x-2 transition-all ${
              activeTab === 'login'
                ? 'bg-soc-accent text-slate-900 shadow-glow-accent'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            <LogIn className="w-3.5 h-3.5" />
            <span>Sign In</span>
          </button>
          <button
            type="button"
            onClick={() => { setActiveTab('register'); setError(''); setSuccessMsg(''); }}
            className={`flex-1 py-2 text-xs font-mono font-semibold rounded-lg flex items-center justify-center space-x-2 transition-all ${
              activeTab === 'register'
                ? 'bg-soc-accent text-slate-900 shadow-glow-accent'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            <UserPlus className="w-3.5 h-3.5" />
            <span>Register Account</span>
          </button>
        </div>

        {/* Card */}
        <div className="bg-soc-surface/90 border border-soc-border rounded-xl p-8 backdrop-blur-md shadow-2xl">
          {error && (
            <div className="mb-6 p-3.5 bg-rose-500/15 border border-rose-500/30 rounded-lg flex items-start space-x-3 text-rose-300 text-sm">
              <AlertCircle className="w-5 h-5 shrink-0 mt-0.5" />
              <span>{error}</span>
            </div>
          )}

          {successMsg && (
            <div className="mb-6 p-3.5 bg-emerald-500/15 border border-emerald-500/30 rounded-lg flex items-start space-x-3 text-emerald-300 text-sm">
              <CheckCircle2 className="w-5 h-5 shrink-0 mt-0.5" />
              <span>{successMsg}</span>
            </div>
          )}

          {activeTab === 'login' ? (
            /* Login Form */
            <form onSubmit={handleLoginSubmit} className="space-y-5">
              <div>
                <label className="block text-xs font-mono font-medium text-slate-300 mb-2 uppercase tracking-wider">
                  Analyst Username
                </label>
                <div className="relative">
                  <User className="w-4 h-4 text-slate-500 absolute left-3.5 top-1/2 -translate-y-1/2" />
                  <input
                    type="text"
                    value={username}
                    onChange={(e) => setUsername(e.target.value)}
                    required
                    placeholder="e.g. soc_analyst"
                    className="w-full bg-soc-panel border border-soc-border rounded-lg pl-10 pr-4 py-2.5 text-sm text-slate-200 placeholder-slate-500 focus:outline-none focus:border-soc-accent focus:ring-1 focus:ring-soc-accent font-mono transition-all"
                  />
                </div>
              </div>

              <div>
                <label className="block text-xs font-mono font-medium text-slate-300 mb-2 uppercase tracking-wider">
                  Security Passcode
                </label>
                <div className="relative">
                  <Key className="w-4 h-4 text-slate-500 absolute left-3.5 top-1/2 -translate-y-1/2" />
                  <input
                    type="password"
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    required
                    placeholder="Enter passcode"
                    className="w-full bg-soc-panel border border-soc-border rounded-lg pl-10 pr-4 py-2.5 text-sm text-slate-200 placeholder-slate-500 focus:outline-none focus:border-soc-accent focus:ring-1 focus:ring-soc-accent font-mono transition-all"
                  />
                </div>
              </div>

              <button
                type="submit"
                disabled={loading}
                className="w-full mt-2 py-3 px-4 bg-sky-500 hover:bg-sky-400 text-slate-950 font-bold rounded-lg text-sm transition-all shadow-lg shadow-sky-500/20 flex items-center justify-center space-x-2 disabled:opacity-50 cursor-pointer"
              >
                {loading ? (
                  <span>Authenticating Session...</span>
                ) : (
                  <>
                    <span>Sign In &amp; Enter SOC Dashboard</span>
                    <ArrowRight className="w-4 h-4" />
                  </>
                )}
              </button>
            </form>
          ) : (
            /* Register Form */
            <form onSubmit={handleRegisterSubmit} className="space-y-4">
              <div>
                <label className="block text-xs font-mono font-medium text-slate-300 mb-1.5 uppercase tracking-wider">
                  Desired Username
                </label>
                <div className="relative">
                  <User className="w-4 h-4 text-slate-500 absolute left-3.5 top-1/2 -translate-y-1/2" />
                  <input
                    type="text"
                    value={regUsername}
                    onChange={(e) => setRegUsername(e.target.value)}
                    required
                    placeholder="e.g. analyst_sarah"
                    className="w-full bg-soc-panel border border-soc-border rounded-lg pl-10 pr-4 py-2 text-sm text-slate-200 placeholder-slate-500 focus:outline-none focus:border-soc-accent focus:ring-1 focus:ring-soc-accent font-mono transition-all"
                  />
                </div>
              </div>

              <div>
                <label className="block text-xs font-mono font-medium text-slate-300 mb-1.5 uppercase tracking-wider">
                  Full Name / Display Alias
                </label>
                <input
                  type="text"
                  value={regName}
                  onChange={(e) => setRegName(e.target.value)}
                  placeholder="e.g. Sarah Connor"
                  className="w-full bg-soc-panel border border-soc-border rounded-lg px-4 py-2 text-sm text-slate-200 placeholder-slate-500 focus:outline-none focus:border-soc-accent focus:ring-1 focus:ring-soc-accent font-mono transition-all"
                />
              </div>

              <div>
                <label className="block text-xs font-mono font-medium text-slate-300 mb-1.5 uppercase tracking-wider">
                  Operational Role
                </label>
                <select
                  value={regRole}
                  onChange={(e) => setRegRole(e.target.value)}
                  className="w-full bg-soc-panel border border-soc-border rounded-lg px-3 py-2 text-sm text-slate-200 focus:outline-none focus:border-soc-accent focus:ring-1 focus:ring-soc-accent font-mono transition-all"
                >
                  <option value="ANALYST">ANALYST (SOC Tier-1/Tier-2 Analyst)</option>
                  <option value="ADMIN">ADMIN (SOC Lead / Incident Commander)</option>
                </select>
                <span className="block text-[11px] text-slate-400 mt-1">
                  {regRole === 'ADMIN'
                    ? 'Lead permissions: Full approval, strategy override, and user administration.'
                    : 'Analyst permissions: Review incidents, approve simulated playbooks, view telemetry.'}
                </span>
              </div>

              <div>
                <label className="block text-xs font-mono font-medium text-slate-300 mb-1.5 uppercase tracking-wider">
                  Passcode (min 6 chars)
                </label>
                <div className="relative">
                  <Key className="w-4 h-4 text-slate-500 absolute left-3.5 top-1/2 -translate-y-1/2" />
                  <input
                    type="password"
                    value={regPassword}
                    onChange={(e) => setRegPassword(e.target.value)}
                    required
                    placeholder="Choose secure passcode"
                    className="w-full bg-soc-panel border border-soc-border rounded-lg pl-10 pr-4 py-2 text-sm text-slate-200 placeholder-slate-500 focus:outline-none focus:border-soc-accent focus:ring-1 focus:ring-soc-accent font-mono transition-all"
                  />
                </div>
              </div>

              <button
                type="submit"
                disabled={loading}
                className="w-full mt-3 py-3 px-4 bg-sky-500 hover:bg-sky-400 text-slate-950 font-bold rounded-lg text-sm transition-all shadow-lg shadow-sky-500/20 flex items-center justify-center space-x-2 disabled:opacity-50 cursor-pointer"
              >
                {loading ? (
                  <span>Registering Credentials...</span>
                ) : (
                  <>
                    <span>Create Account &amp; Log In</span>
                    <ArrowRight className="w-4 h-4" />
                  </>
                )}
              </button>
            </form>
          )}

          {/* Quick Demo Credentials */}
          <div className="mt-8 pt-6 border-t border-soc-border">
            <div className="text-xs font-mono uppercase tracking-wider text-slate-400 mb-3 flex items-center justify-between">
              <span>Quick Demo Accounts:</span>
              <span className="text-[10px] text-soc-accent">Click to autofill</span>
            </div>
            <div className="grid grid-cols-1 gap-2">
              <button
                type="button"
                onClick={() => handleQuickFill('soc_analyst', 'password123')}
                className="w-full text-left p-2.5 rounded-lg bg-soc-panel/70 hover:bg-soc-panel border border-soc-border hover:border-soc-accent/40 text-xs transition-colors flex items-center justify-between"
              >
                <div>
                  <span className="font-semibold text-slate-200 font-mono">soc_analyst</span>
                  <span className="text-slate-400 ml-2">(Senior SOC Analyst)</span>
                </div>
                <span className="text-[10px] text-emerald-400 font-mono">Tier-2</span>
              </button>

              <button
                type="button"
                onClick={() => handleQuickFill('soc_lead', 'password123')}
                className="w-full text-left p-2.5 rounded-lg bg-soc-panel/70 hover:bg-soc-panel border border-soc-border hover:border-soc-accent/40 text-xs transition-colors flex items-center justify-between"
              >
                <div>
                  <span className="font-semibold text-slate-200 font-mono">soc_lead</span>
                  <span className="text-slate-400 ml-2">(IR Incident Commander)</span>
                </div>
                <span className="text-[10px] text-soc-accent font-mono">Lead / Admin</span>
              </button>
            </div>
          </div>
        </div>

        {/* Prototype Safety Notice */}
        <SimulatedBanner />
      </div>
    </div>
  );
}
