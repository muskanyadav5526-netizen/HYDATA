const API_BASE = import.meta.env.VITE_API_BASE_URL || '/api';
const ADMIN_TOKEN_STORAGE_KEY = 'hydata_admin_session_token';

export function getStoredAdminToken() {
  try {
    return window.sessionStorage.getItem(ADMIN_TOKEN_STORAGE_KEY) || '';
  } catch {
    return '';
  }
}

export function setStoredAdminToken(token) {
  try {
    if (token) {
      window.sessionStorage.setItem(ADMIN_TOKEN_STORAGE_KEY, token);
    } else {
      window.sessionStorage.removeItem(ADMIN_TOKEN_STORAGE_KEY);
    }
  } catch {
    // Ignore storage errors in restricted environments
  }
}

async function request(path, options = {}) {
  const { authRequired = false, ...fetchOptions } = options;
  const token = authRequired ? getStoredAdminToken() : '';

  const headers = {
    'Content-Type': 'application/json',
    ...(fetchOptions.headers || {}),
  };
  if (token) {
    headers.Authorization = `Bearer ${token}`;
  }

  const res = await fetch(`${API_BASE}${path}`, {
    ...fetchOptions,
    headers,
  });

  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    if (authRequired && res.status === 401) {
      setStoredAdminToken('');
    }
    const err = new Error(data.detail || `Request failed with status ${res.status}`);
    err.status = res.status;
    throw err;
  }
  return data;
}

export const api = {
  getDashboard: () => request('/dashboard'),
  getMessageById: (logId) => request(`/messages/${logId}`),
  runInterceptionPipeline: (payload) =>
    request('/simulate/interception-pipeline', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  startSimulationSession: (payload) =>
    request('/simulate/session/start', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  executeSimulationStep: (sessionId, payload) =>
    request(`/simulate/session/${encodeURIComponent(sessionId)}/step`, {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  runSimulationPreset: (payload) =>
    request('/simulate/preset', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  transmitReading: (payload) =>
    request('/simulate/transmit', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  runSimulation: (payload) =>
    request('/simulate/run', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  runConnectionCycle: (deviceId, waterLevel) => {
    const params = new URLSearchParams({ device_id: deviceId });
    if (waterLevel !== null && waterLevel !== undefined && waterLevel !== '') {
      params.set('water_level', String(waterLevel));
    }
    return request(`/simulate/connection-cycle?${params.toString()}`, {
      method: 'POST',
    });
  },
  toggleDeviceConnection: (deviceId, status) =>
    request(`/devices/${encodeURIComponent(deviceId)}/connection`, {
      method: 'POST',
      body: JSON.stringify({ status }),
    }),
  registerDevice: (payload) =>
    request('/devices/register', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  updateConfig: (payload) =>
    request('/controller/config', {
      method: 'PUT',
      body: JSON.stringify(payload),
    }),
  acknowledgeSecurity: () =>
    request('/security/acknowledge', {
      method: 'POST',
    }),
  clearControllerBlock: () =>
    request('/controller/clear-block', {
      method: 'POST',
    }),
  setSystemFaults: (payload) =>
    request('/system/faults', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  simulateStale: (ageSeconds = null) =>
    request('/system/simulate-stale', {
      method: 'POST',
      body: JSON.stringify(ageSeconds ? { age_seconds: ageSeconds } : {}),
    }),
  resetSystem: () =>
    request('/system/reset', {
      method: 'POST',
    }),

  // ==================== ADMIN CONTROL CENTRE APIS ====================
  adminAuthStatus: () => request('/admin/auth/status', { authRequired: true }),
  adminDemoCredentials: () => request('/admin/auth/demo-credentials'),
  adminSetup: (payload) =>
    request('/admin/auth/setup', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  adminLogin: (payload) =>
    request('/admin/auth/login', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  adminLogout: () =>
    request('/admin/auth/logout', {
      method: 'POST',
      authRequired: true,
    }),
  getAdminOverview: (window = 'all') =>
    request(`/admin/overview?window=${encodeURIComponent(window)}`, { authRequired: true }),
  getAdminSensors: (window = 'all') =>
    request(`/admin/sensors?window=${encodeURIComponent(window)}`, { authRequired: true }),
  getAdminSensorDetail: (deviceId, window = 'all') =>
    request(`/admin/sensors/${encodeURIComponent(deviceId)}?window=${encodeURIComponent(window)}`, {
      authRequired: true,
    }),
  updateSensorLocation: (deviceId, payload) =>
    request(`/admin/sensors/${encodeURIComponent(deviceId)}/location`, {
      method: 'PUT',
      authRequired: true,
      body: JSON.stringify(payload),
    }),
  assignDemoLocations: () =>
    request('/admin/sensors/demo-locations', {
      method: 'POST',
      authRequired: true,
    }),
  getAdminZones: (window = 'all') =>
    request(`/admin/zones?window=${encodeURIComponent(window)}`, { authRequired: true }),
  downloadZoneReportCsv: async (window = 'all') => {
    const token = getStoredAdminToken();
    const res = await fetch(`${API_BASE}/admin/zones/report?window=${encodeURIComponent(window)}`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    if (!res.ok) {
      if (res.status === 401) setStoredAdminToken('');
      const data = await res.json().catch(() => ({}));
      const err = new Error(data.detail || `Failed to download report (${res.status})`);
      err.status = res.status;
      throw err;
    }
    return res.text();
  },
  queryAdminChatbot: (question, context = {}) =>
    request('/admin/chatbot/query', {
      method: 'POST',
      authRequired: true,
      body: JSON.stringify({ question, context }),
    }),
};
