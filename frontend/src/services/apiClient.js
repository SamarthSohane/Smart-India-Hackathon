// frontend/src/services/apiClient.js
/**
 * API Client for Cyber-ROI Optimizer Backend.
 * Communicates with FastAPI endpoints (/vulnerabilities, /optimize, /baseline, /upload-and-optimize, /upload-preview, /health).
 */

const API_BASE_URL = import.meta.env.VITE_API_URL || 'http://localhost:8000';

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

/**
 * Uploads a vulnerability report (CSV or JSON) and immediately executes
 * enrichment and 0/1 knapsack optimization within the time budget.
 */
export async function uploadAndOptimize(file, timeBudgetHours) {
  const formData = new FormData();
  formData.append('file', file);
  formData.append('time_budget_hours', String(parseFloat(timeBudgetHours)));

  const url = `${API_BASE_URL}/upload-and-optimize`;
  try {
    const res = await fetch(url, {
      method: 'POST',
      body: formData,
    });

    if (!res.ok) {
      const errorBody = await res.json().catch(() => ({}));
      const errorMsg = errorBody.detail || errorBody.message || `HTTP ${res.status}: ${res.statusText}`;
      throw new Error(errorMsg);
    }

    return await res.json();
  } catch (err) {
    console.error('[API Client] Upload and optimize error:', err);
    throw err;
  }
}

/**
 * Uploads and previews parsed and enriched vulnerabilities from a scan file.
 */
export async function uploadPreview(file) {
  const formData = new FormData();
  formData.append('file', file);

  const url = `${API_BASE_URL}/upload-preview`;
  try {
    const res = await fetch(url, {
      method: 'POST',
      body: formData,
    });

    if (!res.ok) {
      const errorBody = await res.json().catch(() => ({}));
      const errorMsg = errorBody.detail || errorBody.message || `HTTP ${res.status}: ${res.statusText}`;
      throw new Error(errorMsg);
    }

    return await res.json();
  } catch (err) {
    console.error('[API Client] Upload preview error:', err);
    throw err;
  }
}
