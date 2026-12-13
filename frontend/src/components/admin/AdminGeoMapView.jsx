import React, { useEffect, useMemo, useRef, useState } from 'react';
import L from 'leaflet';
import 'leaflet/dist/leaflet.css';
import 'leaflet.markercluster/dist/MarkerCluster.Default.css';
import 'leaflet.markercluster';
import {
  AlertTriangle,
  ArrowRight,
  Download,
  Layers,
  MapPin,
  Sparkles,
  WifiOff,
} from 'lucide-react';
import { api } from '../../api/client';
import { formatShortTimestamp, getRiskMeta, OperationalBadge, RiskBadge } from './adminBadges';

function escapeHtml(val) {
  return String(val ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

export function AdminGeoMapView({
  zonesData,
  loading,
  windowRange,
  onRefresh,
  onOpenSensorDetail,
}) {
  const mapContainerRef = useRef(null);
  const mapInstanceRef = useRef(null);
  const clusterLayerRef = useRef(null);
  const zoneLayerRef = useRef(null);

  const [riskFilter, setRiskFilter] = useState('ALL');
  const [zoneFilter, setZoneFilter] = useState('ALL');
  const [recentSuspiciousOnly, setRecentSuspiciousOnly] = useState(false);
  const [clusteringEnabled, setClusteringEnabled] = useState(true);
  const [selectedMarkerSensor, setSelectedMarkerSensor] = useState(null);
  const [tileError, setTileError] = useState(false);
  const [assigningDemo, setAssigningDemo] = useState(false);
  const [downloadingCsv, setDownloadingCsv] = useState(false);
  const [actionMsg, setActionMsg] = useState('');

  const sensors = zonesData?.sensors || [];
  const configuredSensors = zonesData?.configured_sensors || [];
  const unconfiguredSensors = zonesData?.unconfigured_sensors || [];
  const zones = zonesData?.zones || [];

  const visibleMarkers = useMemo(() => {
    return configuredSensors.filter((s) => {
      if (riskFilter !== 'ALL' && s.risk_level !== riskFilter) return false;
      if (zoneFilter !== 'ALL' && s.zone !== zoneFilter) return false;
      if (recentSuspiciousOnly && s.suspicious_events <= 0) return false;
      return true;
    });
  }, [configuredSensors, riskFilter, zoneFilter, recentSuspiciousOnly]);

  // Initialize Leaflet Map once
  useEffect(() => {
    const container = mapContainerRef.current;
    if (!container || mapInstanceRef.current) return undefined;

    const map = L.map(container, {
      center: [28.615, 77.215],
      zoom: 12,
      zoomControl: true,
    });

    const tileUrl =
      import.meta.env.VITE_MAP_TILE_URL || 'https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png';
    const tileLayer = L.tileLayer(tileUrl, {
      attribution: '&copy; OpenStreetMap contributors',
      maxZoom: 18,
    });

    let errCount = 0;
    tileLayer.on('tileerror', () => {
      errCount += 1;
      if (errCount >= 2) {
        setTileError(true);
      }
    });
    tileLayer.on('load', () => {
      setTileError(false);
    });
    tileLayer.addTo(map);

    zoneLayerRef.current = L.layerGroup().addTo(map);
    mapInstanceRef.current = map;

    return () => {
      map.remove();
      mapInstanceRef.current = null;
      clusterLayerRef.current = null;
      zoneLayerRef.current = null;
    };
  }, []);

  // Re-render markers, clustering & zone hotspot overlays whenever visible markers or filters change
  useEffect(() => {
    const map = mapInstanceRef.current;
    const zoneLayer = zoneLayerRef.current;
    if (!map || !zoneLayer) return;

    if (clusterLayerRef.current) {
      map.removeLayer(clusterLayerRef.current);
      clusterLayerRef.current = null;
    }
    zoneLayer.clearLayers();

    // Render zone risk hotspot overlays where zones are configured
    zones.forEach((z) => {
      if (zoneFilter !== 'ALL' && z.zone_name !== zoneFilter) return;
      const meta = getRiskMeta(z.zone_risk_level);
      const radiusMeters = z.is_hotspot ? 1900 : 1150;
      const circle = L.circle([z.centroid_lat, z.centroid_lng], {
        radius: radiusMeters,
        color: meta.dot,
        weight: z.is_hotspot ? 2 : 1.2,
        dashArray: z.is_hotspot ? '6 5' : undefined,
        fillColor: meta.dot,
        fillOpacity: z.is_hotspot ? 0.14 : 0.06,
      });
      circle.bindTooltip(
        `${escapeHtml(z.zone_name)} · ${escapeHtml(z.zone_risk_level)}${z.is_hotspot ? ' (HOTSPOT)' : ''} · ${z.suspicious_events} suspicious`,
        { sticky: true }
      );
      circle.addTo(zoneLayer);
    });

    // Render sensor markers (with optional MarkerClusterGroup for high density)
    const useCluster = clusteringEnabled && typeof L.markerClusterGroup === 'function';
    const markerLayer = useCluster
      ? L.markerClusterGroup({
          maxClusterRadius: 40,
          disableClusteringAtZoom: 14,
          spiderfyOnMaxZoom: true,
        })
      : L.layerGroup();

    visibleMarkers.forEach((s) => {
      const meta = getRiskMeta(s.risk_level);
      const icon = L.divIcon({
        className: 'hydata-leaflet-pin-wrap',
        html: `<div class="hydata-map-pin" style="background:${meta.dot};box-shadow:0 0 12px ${meta.dot};"><span></span></div>`,
        iconSize: [24, 24],
        iconAnchor: [12, 12],
      });

      const marker = L.marker([s.latitude, s.longitude], { icon });
      const popupHtml = `
        <div style="min-width:210px;font-family:Inter,sans-serif;color:#f1f5f9;">
          <div style="font-weight:700;font-size:13px;">${escapeHtml(s.device_id)}</div>
          <div style="font-size:11px;color:#94a3b8;margin-bottom:6px;">${escapeHtml(s.device_name)}</div>
          <div style="font-size:11px;">Zone: <strong>${escapeHtml(s.zone)}</strong> (Simulated)</div>
          <div style="font-size:11px;">Risk: <strong style="color:${meta.color};">${escapeHtml(meta.label)}</strong> · Op: <strong>${escapeHtml(s.operational_status)}</strong></div>
          <div style="font-size:11px;margin-top:4px;">Acc: ${s.accepted_readings} · Rej: ${s.rejected_readings} · Susp: ${s.suspicious_events}</div>
        </div>
      `;
      marker.bindPopup(popupHtml);
      marker.on('click', () => {
        setSelectedMarkerSensor(s);
      });
      markerLayer.addLayer(marker);
    });

    markerLayer.addTo(map);
    clusterLayerRef.current = markerLayer;

    if (visibleMarkers.length > 0) {
      const bounds = L.latLngBounds(visibleMarkers.map((s) => [s.latitude, s.longitude]));
      map.fitBounds(bounds, { padding: [46, 46], maxZoom: 13 });
    }
  }, [visibleMarkers, zones, zoneFilter, clusteringEnabled]);

  const handleAssignDemo = async () => {
    setAssigningDemo(true);
    setActionMsg('');
    try {
      const res = await api.assignDemoLocations();
      setActionMsg(
        res.assigned_device_ids?.length > 0
          ? `Assigned simulated demonstration coordinates to ${res.assigned_device_ids.join(', ')}.`
          : 'All registered sensors already have configured coordinates.'
      );
      if (onRefresh) await onRefresh();
    } catch (err) {
      setActionMsg(err.message || 'Failed to assign demo coordinates.');
    } finally {
      setAssigningDemo(false);
    }
  };

  const handleDownloadCsv = async () => {
    setDownloadingCsv(true);
    try {
      const csvText = await api.downloadZoneReportCsv(windowRange);
      const blob = new Blob([csvText], { type: 'text/csv;charset=utf-8;' });
      const url = URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.download = `hydata-zone-report-${windowRange}.csv`;
      document.body.appendChild(link);
      link.click();
      document.body.removeChild(link);
      URL.revokeObjectURL(url);
      setActionMsg('Zone-level CSV security report downloaded.');
    } catch (err) {
      setActionMsg(err.message || 'CSV download failed.');
    } finally {
      setDownloadingCsv(false);
    }
  };

  return (
    <div className="view-animate" style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
      {/* Simulated Location Notice & Missing-Coordinate Controls */}
      <div className="card-panel">
        <div className="card-header" style={{ marginBottom: '10px', flexWrap: 'wrap' }}>
          <div>
            <h3 className="card-title">
              <MapPin size={17} color="#a78bfa" />
              Geographical Risk Monitoring Map
            </h3>
            <p style={{ margin: '3px 0 0', fontSize: '0.75rem', color: 'var(--text-secondary)' }}>
              {zonesData?.demo_coordinate_disclaimer ||
                'Simulated demonstration coordinates visualize municipal zone supervision needs and hotspot clusters.'}
            </p>
          </div>

          <div style={{ display: 'flex', gap: '8px', flexWrap: 'wrap' }}>
            {unconfiguredSensors.length > 0 && (
              <button
                type="button"
                className="btn btn-primary btn-sm"
                onClick={handleAssignDemo}
                disabled={assigningDemo}
              >
                <Sparkles size={13} />
                {assigningDemo ? 'Assigning...' : `Assign Simulated Demo Locations (${unconfiguredSensors.length})`}
              </button>
            )}
            <button
              type="button"
              className="btn btn-sm"
              onClick={handleDownloadCsv}
              disabled={downloadingCsv}
            >
              <Download size={13} color="#38bdf8" />
              {downloadingCsv ? 'Generating...' : 'Download Zone Report (CSV)'}
            </button>
          </div>
        </div>

        {actionMsg && (
          <div className="notice-box" style={{ marginBottom: '10px', borderColor: 'rgba(56, 189, 248, 0.35)', background: 'rgba(56, 189, 248, 0.1)', color: '#bae6fd' }}>
            {actionMsg}
          </div>
        )}

        {unconfiguredSensors.length > 0 && (
          <div className="notice-box" style={{ marginBottom: '10px' }}>
            <strong>Location not configured:</strong>{' '}
            {unconfiguredSensors.map((s) => s.device_id).join(', ')}. Configure simulated demo coordinates individually in{' '}
            <em>Registered Sensors</em> or click <strong>Assign Simulated Demo Locations</strong> above.
          </div>
        )}

        {/* Map Filters + Legend */}
        <div className="admin-map-toolbar">
          <div style={{ display: 'flex', gap: '8px', flexWrap: 'wrap', alignItems: 'center' }}>
            <select
              aria-label="Filter map by risk"
              className="select"
              style={{ width: 'auto' }}
              value={riskFilter}
              onChange={(e) => setRiskFilter(e.target.value)}
            >
              <option value="ALL">All Sensors ({configuredSensors.length})</option>
              <option value="HEALTHY">Healthy Only</option>
              <option value="ATTENTION">Attention Only</option>
              <option value="HIGH_RISK">High Risk Only</option>
              <option value="INSUFFICIENT_DATA">Insufficient Data</option>
            </select>

            <select
              aria-label="Filter map by geographical zone"
              className="select"
              style={{ width: 'auto' }}
              value={zoneFilter}
              onChange={(e) => setZoneFilter(e.target.value)}
            >
              <option value="ALL">All Zones</option>
              {zones.map((z) => (
                <option key={z.zone_name} value={z.zone_name}>
                  {z.zone_name} ({z.sensor_count})
                </option>
              ))}
            </select>

            <label className="admin-checkbox-pill">
              <input
                type="checkbox"
                checked={recentSuspiciousOnly}
                onChange={(e) => setRecentSuspiciousOnly(e.target.checked)}
              />
              <span>Suspicious Activity Only</span>
            </label>

            <label className="admin-checkbox-pill">
              <input
                type="checkbox"
                checked={clusteringEnabled}
                onChange={(e) => setClusteringEnabled(e.target.checked)}
              />
              <span>Cluster Markers</span>
            </label>
          </div>

          <div className="admin-map-legend" aria-label="Map Marker Legend">
            <span><i style={{ background: '#10b981' }} /> Healthy</span>
            <span><i style={{ background: '#f59e0b' }} /> Attention</span>
            <span><i style={{ background: '#f43f5e' }} /> High Risk</span>
            <span><i style={{ background: '#64748b' }} /> Insufficient Data</span>
          </div>
        </div>
      </div>

      {/* Main Map Visual Centrepiece + Marker Detail Panel */}
      <div className="admin-map-grid">
        <div className="card-panel admin-map-frame">
          {tileError && (
            <div className="admin-tile-fallback-banner">
              <WifiOff size={14} color="#fbbf24" />
              <span>
                OpenStreetMap base tiles could not be loaded (offline environment) — rendering interactive spatial grid &amp; sensor markers.
              </span>
            </div>
          )}
          <div
            ref={mapContainerRef}
            className={`admin-leaflet-container ${tileError ? 'tile-offline-grid' : ''}`}
            aria-label="Interactive Geographical Sensor Risk Map"
          />
          {!loading && configuredSensors.length === 0 && (
            <div className="admin-map-empty-overlay">
              <MapPin size={22} color="#a78bfa" />
              <strong>No sensors have simulated coordinates configured yet</strong>
              <span>Assign simulated demo locations to plot sensors on the geographical map.</span>
            </div>
          )}
        </div>

        {/* Selected Sensor Side Inspection Card */}
        <aside className="card-panel" aria-label="Selected Map Sensor Summary">
          <div className="card-header" style={{ marginBottom: '10px' }}>
            <h4 className="card-title" style={{ fontSize: '0.92rem' }}>
              <AlertTriangle size={15} color="#a78bfa" />
              Marker Details
            </h4>
            {selectedMarkerSensor && <RiskBadge riskLevel={selectedMarkerSensor.risk_level} />}
          </div>

          {selectedMarkerSensor ? (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
              <div>
                <div className="mono" style={{ fontWeight: 800, fontSize: '1rem', color: '#f8fafc' }}>
                  {selectedMarkerSensor.device_id}
                </div>
                <div style={{ fontSize: '0.78rem', color: 'var(--text-secondary)' }}>
                  {selectedMarkerSensor.device_name}
                </div>
              </div>

              <div className="inspect-pane" style={{ fontSize: '0.76rem' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: '4px' }}>
                  <span style={{ color: 'var(--text-secondary)' }}>Assigned Zone</span>
                  <strong>{selectedMarkerSensor.zone}</strong>
                </div>
                <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: '4px' }}>
                  <span style={{ color: 'var(--text-secondary)' }}>Operational Status</span>
                  <OperationalBadge status={selectedMarkerSensor.operational_status} />
                </div>
                <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: '4px' }}>
                  <span style={{ color: 'var(--text-secondary)' }}>Accepted / Rejected</span>
                  <span className="mono">
                    <strong style={{ color: '#34d399' }}>{selectedMarkerSensor.accepted_readings}</strong> /{' '}
                    <strong style={{ color: '#fda4af' }}>{selectedMarkerSensor.rejected_readings}</strong>
                  </span>
                </div>
                <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: '4px' }}>
                  <span style={{ color: 'var(--text-secondary)' }}>Suspicious Events</span>
                  <strong className="mono" style={{ color: '#fbbf24' }}>{selectedMarkerSensor.suspicious_events}</strong>
                </div>
                <div style={{ display: 'flex', justifyContent: 'space-between' }}>
                  <span style={{ color: 'var(--text-secondary)' }}>Last Comm</span>
                  <span className="mono">{formatShortTimestamp(selectedMarkerSensor.last_communication_at)}</span>
                </div>
              </div>

              <div className="inspect-pane" style={{ fontSize: '0.75rem' }}>
                <div className="event-stage-title">Main Risk Reason</div>
                <p style={{ margin: 0, color: '#e2e8f0', lineHeight: 1.45 }}>
                  {selectedMarkerSensor.risk_reason}
                </p>
              </div>

              <button
                type="button"
                className="btn btn-primary btn-sm"
                onClick={() => onOpenSensorDetail(selectedMarkerSensor.device_id)}
              >
                Open Full Sensor Details <ArrowRight size={13} />
              </button>
            </div>
          ) : (
            <div className="empty-state">
              Click any sensor marker on the map to inspect its zone, risk classification, accepted/rejected telemetry, and open full sensor diagnostics.
            </div>
          )}
        </aside>
      </div>

      {/* Geographical Zone Summaries & Hotspot Identification */}
      <div className="card-panel">
        <div className="card-header" style={{ marginBottom: '12px' }}>
          <h3 className="card-title">
            <Layers size={16} color="#38bdf8" />
            Zone-Level Supervision Summaries ({zones.length})
          </h3>
          <span className="badge badge-neutral mono">Aggregated from Zone Sensors</span>
        </div>

        {zones.length === 0 ? (
          <div className="empty-state">
            No geographical zones configured yet. Assign simulated demo coordinates to aggregate zone supervision metrics.
          </div>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Zone</th>
                  <th>Zone Risk</th>
                  <th>Sensors</th>
                  <th>Healthy / Att / High</th>
                  <th>Accepted / Rejected</th>
                  <th>Suspicious Events</th>
                  <th>Main Event Categories</th>
                </tr>
              </thead>
              <tbody>
                {zones.map((z) => (
                  <tr key={z.zone_name}>
                    <td>
                      <strong style={{ color: '#f8fafc' }}>{z.zone_name}</strong>
                      {z.is_hotspot && (
                        <span className="badge badge-fail mono" style={{ marginLeft: '6px', fontSize: '0.6rem' }}>
                          HOTSPOT
                        </span>
                      )}
                    </td>
                    <td>
                      <RiskBadge riskLevel={z.zone_risk_level} />
                    </td>
                    <td className="mono">{z.sensor_count}</td>
                    <td className="mono">
                      <span style={{ color: '#34d399' }}>{z.healthy_count}</span> /{' '}
                      <span style={{ color: '#fbbf24' }}>{z.attention_count}</span> /{' '}
                      <span style={{ color: '#fda4af' }}>{z.high_risk_count}</span>
                    </td>
                    <td className="mono">
                      <span style={{ color: '#34d399' }}>{z.total_accepted}</span> /{' '}
                      <span style={{ color: '#fda4af' }}>{z.total_rejected}</span>
                    </td>
                    <td className="mono" style={{ fontWeight: 700, color: '#fbbf24' }}>
                      {z.suspicious_events}
                    </td>
                    <td style={{ fontSize: '0.73rem', color: 'var(--text-secondary)' }}>
                      {z.main_event_categories.map((c) => `${c.category} (${c.count})`).join(', ') || 'None'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
