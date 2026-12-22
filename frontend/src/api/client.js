/**
 * Centralized API Client for AI-SOC Backend
 * Consumes FastAPI endpoints on /api/v1 (proxied via Vite or direct baseURL)
 */

const API_BASE = '/api/v1';

async function fetchJSON(url, options = {}) {
  const token = localStorage.getItem('ai_soc_token');
  const headers = {
    'Content-Type': 'application/json',
    ...(token ? { 'Authorization': `Bearer ${token}` } : {}),
    ...(options.headers || {})
  };

  const response = await fetch(`${API_BASE}${url}`, {
    ...options,
    headers
  });

  if (!response.ok) {
    let errorDetail = 'API Request Failed';
    try {
      const err = await response.json();
      errorDetail = err.detail || JSON.stringify(err);
    } catch {
      errorDetail = await response.text();
    }
    throw new Error(errorDetail);
  }

  return response.json();
}

export const api = {
  // Auth
  login: (credentials) => fetchJSON('/auth/login', {
    method: 'POST',
    body: JSON.stringify(credentials)
  }),

  register: (payload) => fetchJSON('/auth/register', {
    method: 'POST',
    body: JSON.stringify(payload)
  }),

  getMe: () => fetchJSON('/auth/me'),

  // Health
  getHealth: () => fetchJSON('/health'),

  // Dashboard Overview
  getDashboardStats: () => fetchJSON('/dashboard/stats'),

  // Incidents
  getIncidents: ({ status, severity, limit = 50, skip = 0 } = {}) => {
    const params = new URLSearchParams();
    if (status) params.append('status', status);
    if (severity) params.append('severity', severity);
    if (limit) params.append('limit', limit);
    if (skip) params.append('skip', skip);
    return fetchJSON(`/incidents?${params.toString()}`);
  },

  getIncidentById: (id) => fetchJSON(`/incidents/${id}`),
  getIncidentExplanation: (id) => fetchJSON(`/incidents/${id}/explanation`),

  updateIncidentStatus: (id, { status, analyst_notes, actor }) => fetchJSON(`/incidents/${id}/status`, {
    method: 'PATCH',
    body: JSON.stringify({ status, analyst_notes, actor })
  }),

  // Human-in-the-Loop Governance
  approveIncident: (id, { analyst_id, notes } = {}) => fetchJSON(`/incidents/${id}/approve`, {
    method: 'POST',
    body: JSON.stringify({ analyst_id: analyst_id || 'soc_analyst_1', notes })
  }),

  rejectIncident: (id, { analyst_id, reason, notes }) => fetchJSON(`/incidents/${id}/reject`, {
    method: 'POST',
    body: JSON.stringify({ analyst_id: analyst_id || 'soc_analyst_1', reason, notes })
  }),

  modifyIncident: (id, { analyst_id, selected_strategy_id, custom_command, justification, custom_parameters }) => fetchJSON(`/incidents/${id}/modify`, {
    method: 'POST',
    body: JSON.stringify({
      analyst_id: analyst_id || 'soc_analyst_1',
      selected_strategy_id,
      custom_command,
      justification: justification || 'Analyst modified response parameters.',
      custom_parameters
    })
  }),

  executeIncident: (id, { actor } = {}) => fetchJSON(`/incidents/${id}/execute`, {
    method: 'POST',
    body: JSON.stringify({ actor: actor || 'soc_analyst_1' })
  }),

  // MITRE ATT&CK
  getMitreMappings: () => fetchJSON('/mitre/mappings'),
  getMitreTactics: () => fetchJSON('/mitre/tactics'),
  getMitreTechniques: () => fetchJSON('/mitre/techniques'),

  // Business Impact Analysis
  getBiaAssets: () => fetchJSON('/bia/assets'),
  getBiaAssetById: (id) => fetchJSON(`/bia/assets/${id}`),
  calculateBia: ({ asset, incident, custom_weights }) => fetchJSON('/bia/calculate', {
    method: 'POST',
    body: JSON.stringify({ asset, incident, custom_weights })
  }),

  // Response Strategy Library & Simulation
  getStrategies: () => fetchJSON('/strategies'),
  getStrategyById: (id) => fetchJSON(`/strategies/${id}`),
  getSimulationConfig: () => fetchJSON('/simulation/config'),
  simulateResponse: (payload) => fetchJSON('/simulation/simulate', {
    method: 'POST',
    body: JSON.stringify(payload)
  }),
  getIncidentSimulation: (id) => fetchJSON(`/simulation/incident/${id}`),

  // Intelligent Risk Score
  getRiskConfig: () => fetchJSON('/risk/config'),
  calculateRisk: (payload) => fetchJSON('/risk/calculate', {
    method: 'POST',
    body: JSON.stringify(payload)
  }),
  getIncidentRisk: (id) => fetchJSON(`/risk/incident/${id}`),

  // Audit Logs
  getAuditLogs: ({ limit = 100, skip = 0, incident_id, event_type, actor } = {}) => {
    const params = new URLSearchParams();
    if (limit) params.append('limit', limit);
    if (skip) params.append('skip', skip);
    if (incident_id) params.append('incident_id', incident_id);
    if (event_type) params.append('event_type', event_type);
    if (actor) params.append('actor', actor);
    return fetchJSON(`/audit-logs?${params.toString()}`);
  },
  getIncidentLifecycle: (incidentId) => fetchJSON(`/audit-logs/incident/${incidentId}`),

  // Simulated Real-Time Log Ingestion (Demo Stream)
  getIngestionStatus: () => fetchJSON('/ingestion/status'),
  startIngestion: (intervalSeconds = 5.0) => fetchJSON('/ingestion/start', {
    method: 'POST',
    body: JSON.stringify({ interval_seconds: intervalSeconds })
  }),
  stopIngestion: () => fetchJSON('/ingestion/stop', {
    method: 'POST'
  }),
  ingestOnce: () => fetchJSON('/ingestion/ingest-once', {
    method: 'POST'
  }),

  // Telemetry Analysis & Threat Explainability
  analyzeLog: (payload) => fetchJSON('/logs/analyze', {
    method: 'POST',
    body: JSON.stringify(payload)
  }),
  explainThreat: (payload) => fetchJSON('/threat/explain', {
    method: 'POST',
    body: JSON.stringify(payload)
  })
};
