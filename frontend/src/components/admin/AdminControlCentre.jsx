import React, { useCallback, useEffect, useState } from 'react';
import {
  Bot,
  Cpu,
  LayoutDashboard,
  LogOut,
  Map as MapIcon,
  RefreshCw,
  ShieldCheck,
} from 'lucide-react';
import { api, getStoredAdminToken, setStoredAdminToken } from '../../api/client';
import { AdminChatbotView } from './AdminChatbotView';
import { AdminGeoMapView } from './AdminGeoMapView';
import { AdminLoginView } from './AdminLoginView';
import { AdminOverviewView } from './AdminOverviewView';
import { AdminSensorsView } from './AdminSensorsView';

const ADMIN_NAV = [
  { id: 'overview', label: 'Overview', icon: LayoutDashboard },
  { id: 'sensors', label: 'Registered Sensors', icon: Cpu },
  { id: 'map', label: 'Geographical Risk Map', icon: MapIcon },
  { id: 'chatbot', label: 'HYDATA Intelligence', icon: Bot },
];

export function AdminControlCentre({ onInspectEventById }) {
  const [authChecking, setAuthChecking] = useState(true);
  const [adminConfigured, setAdminConfigured] = useState(true);
  const [demoAutofillEnabled, setDemoAutofillEnabled] = useState(false);
  const [sessionUser, setSessionUser] = useState(null);
  const [authError, setAuthError] = useState('');

  const [subView, setSubView] = useState('overview');
  const [windowRange, setWindowRange] = useState('all');
  const [selectedSensorId, setSelectedSensorId] = useState(null);

  const [overview, setOverview] = useState(null);
  const [sensorsData, setSensorsData] = useState(null);
  const [zonesData, setZonesData] = useState(null);
  const [loadingData, setLoadingData] = useState(false);
  const [dataError, setDataError] = useState('');

  const checkAuth = useCallback(async () => {
    setAuthChecking(true);
    try {
      const status = await api.adminAuthStatus();
      setAdminConfigured(Boolean(status.admin_configured));
      setDemoAutofillEnabled(Boolean(status.demo_autofill_enabled));
      if (status.authenticated) {
        setSessionUser({
          username: status.username,
          role: status.role,
          expires_at: status.expires_at,
        });
      } else {
        setStoredAdminToken('');
        setSessionUser(null);
      }
    } catch (err) {
      setSessionUser(null);
      setAuthError(err.message || 'Unable to verify administrator session.');
    } finally {
      setAuthChecking(false);
    }
  }, []);

  useEffect(() => {
    checkAuth();
  }, [checkAuth]);

  const loadAdminDatasets = useCallback(async () => {
    if (!sessionUser || !getStoredAdminToken()) return;
    setLoadingData(true);
    setDataError('');
    try {
      const [ov, sns, zns] = await Promise.all([
        api.getAdminOverview(windowRange),
        api.getAdminSensors(windowRange),
        api.getAdminZones(windowRange),
      ]);
      setOverview(ov);
      setSensorsData(sns);
      setZonesData(zns);
    } catch (err) {
      if (err.status === 401 || err.status === 403) {
        setSessionUser(null);
        setAuthError('Administrator session expired. Please sign in again.');
      } else {
        setDataError(err.message || 'Failed to load Admin Control Centre data.');
      }
    } finally {
      setLoadingData(false);
    }
  }, [sessionUser, windowRange]);

  useEffect(() => {
    if (sessionUser) {
      loadAdminDatasets();
    }
  }, [sessionUser, loadAdminDatasets]);

  const handleLogout = async () => {
    try {
      await api.adminLogout();
    } catch {
      // Clear client session cleanly even if backend token already expired
    } finally {
      setStoredAdminToken('');
      setSessionUser(null);
      setOverview(null);
      setSensorsData(null);
      setZonesData(null);
      setAuthError('');
      setAdminConfigured(true);
    }
  };

  const handleOpenSensor = (deviceId) => {
    setSelectedSensorId(deviceId);
    setSubView('sensors');
  };

  if (authChecking) {
    return (
      <div className="card-panel" style={{ textAlign: 'center', padding: '48px 20px' }}>
        Verifying administrator session...
      </div>
    );
  }

  if (!sessionUser) {
    return (
      <AdminLoginView
        adminConfigured={adminConfigured}
        demoAutofillEnabled={demoAutofillEnabled}
        initialError={authError}
        onAuthenticated={(user) => {
          setAuthError('');
          setAdminConfigured(true);
          setSessionUser(user);
          setSubView('overview');
        }}
      />
    );
  }

  return (
    <div className="view-animate admin-shell" style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
      {/* Dedicated Admin Control Centre Sub-Header & Role Bar */}
      <div className="card-panel admin-header-bar">
        <div style={{ display: 'flex', alignItems: 'center', gap: '12px', flexWrap: 'wrap' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '9px' }}>
            <ShieldCheck size={20} color="#a78bfa" />
            <div>
              <h2 style={{ margin: 0, fontSize: '1.08rem', color: '#f8fafc' }}>
                Admin Control Centre
              </h2>
              <div className="mono" style={{ fontSize: '0.68rem', color: '#c4b5fd' }}>
                Signed in as {sessionUser.username} ({sessionUser.role})
              </div>
            </div>
          </div>

          <nav className="admin-subnav" aria-label="Admin Control Centre Navigation">
            {ADMIN_NAV.map((item) => {
              const Icon = item.icon;
              const active = subView === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  className={`subtab-btn ${active ? 'active' : ''}`}
                  onClick={() => setSubView(item.id)}
                >
                  <Icon size={14} color={active ? '#c4b5fd' : '#64748b'} />
                  <span>{item.label}</span>
                </button>
              );
            })}
          </nav>
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
          {subView !== 'chatbot' && (
            <select
              aria-label="Monitoring Time Window"
              className="select"
              style={{ width: 'auto', fontSize: '0.76rem', padding: '6px 10px' }}
              value={windowRange}
              onChange={(e) => setWindowRange(e.target.value)}
            >
              <option value="all">Window: All History</option>
              <option value="24h">Window: Last 24 Hours</option>
              <option value="7d">Window: Last 7 Days</option>
              <option value="1h">Window: Last 1 Hour</option>
            </select>
          )}

          <button
            type="button"
            className="btn btn-sm"
            onClick={loadAdminDatasets}
            disabled={loadingData}
            title="Refresh live database telemetry"
          >
            <RefreshCw size={13} />
            Refresh
          </button>

          <button
            type="button"
            className="btn btn-sm"
            onClick={handleLogout}
            style={{ borderColor: 'rgba(244, 63, 94, 0.36)', color: '#fda4af' }}
          >
            <LogOut size={13} />
            Logout
          </button>
        </div>
      </div>

      {dataError && (
        <div className="error-banner" role="alert">
          <span>{dataError}</span>
          <button type="button" className="btn btn-sm" onClick={() => setDataError('')}>
            Dismiss
          </button>
        </div>
      )}

      {subView === 'overview' && (
        <AdminOverviewView
          overview={overview}
          loading={loadingData}
          onNavigateSubView={setSubView}
          onSelectSensor={handleOpenSensor}
          onInspectEventById={onInspectEventById}
        />
      )}

      {subView === 'sensors' && (
        <AdminSensorsView
          sensorsData={sensorsData}
          loading={loadingData}
          selectedSensorId={selectedSensorId}
          onSelectSensorId={setSelectedSensorId}
          onRefresh={loadAdminDatasets}
          onInspectEventById={onInspectEventById}
          windowRange={windowRange}
        />
      )}

      {subView === 'map' && (
        <AdminGeoMapView
          zonesData={zonesData}
          loading={loadingData}
          windowRange={windowRange}
          onRefresh={loadAdminDatasets}
          onOpenSensorDetail={handleOpenSensor}
        />
      )}

      {subView === 'chatbot' && (
        <AdminChatbotView
          onOpenSensor={handleOpenSensor}
          onInspectEventById={onInspectEventById}
        />
      )}
    </div>
  );
}
