// frontend/src/services/apiClient.js
/**
 * API Client for Cyber-ROI Optimizer Backend.
 * Communicates with FastAPI endpoints (/vulnerabilities, /optimize, /baseline, /health).
 */

const API_BASE_URL = import.meta.env.VITE_API_URL || '/api';

/**
 * Helper to execute fetch requests with error handling
 */
async function fetchJson(endpoint, options = {}) {
  const url = `${API_BASE_URL}${endpoint}`;
  try {
    const res = await fetch(url, {
      headers: {
        'Content-Type': 'application/json',
        ...(options.headers || {}),
      },
      ...options,
    });

    if (!res.ok) {
      const errorBody = await res.json().catch(() => ({}));
      const errorMsg = errorBody.detail || errorBody.message || `HTTP ${res.status}: ${res.statusText}`;
      throw new Error(errorMsg);
    }

    return await res.json();
  } catch (err) {
    console.error(`[API Client] Error on ${endpoint}:`, err);
    throw err;
  }
}

export async function checkHealth() {
  return await fetchJson('/health');
}

export async function getVulnerabilities({ cveId = '', kevOnly = false } = {}) {
  const params = new URLSearchParams();
  if (cveId) params.append('cve_id', cveId);
  if (kevOnly) params.append('kev_only', 'true');
  
  const query = params.toString() ? `?${params.toString()}` : '';
  return await fetchJson(`/vulnerabilities${query}`);
}

export async function optimizeRemediation(timeBudgetHours, vulnerabilities = null) {
  const payload = {
    time_budget_hours: parseFloat(timeBudgetHours),
    ...(vulnerabilities && vulnerabilities.length > 0 ? { vulnerabilities } : {}),
  };
  return await fetchJson('/optimize', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

export async function runBaseline(timeBudgetHours, vulnerabilities = null) {
  const payload = {
    time_budget_hours: parseFloat(timeBudgetHours),
    ...(vulnerabilities && vulnerabilities.length > 0 ? { vulnerabilities } : {}),
  };
  return await fetchJson('/baseline', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}
