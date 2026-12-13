import React, { useState } from 'react';
import { PlusCircle, X } from 'lucide-react';

export function DeviceRegistryModal({ open, onClose, onRegister, busy }) {
  const [deviceId, setDeviceId] = useState('TANK-SENSOR-03');
  const [deviceName, setDeviceName] = useState('District Zone-B Sensor');
  const [tankId, setTankId] = useState('SMART-TANK-A');

  if (!open) return null;

  const handleSubmit = async (e) => {
    e.preventDefault();
    await onRegister({
      device_id: deviceId.trim(),
      device_name: deviceName.trim(),
      tank_id: tankId.trim(),
    });
    onClose();
  };

  return (
    <div className="modal-backdrop" role="dialog" aria-modal="true" aria-label="Register Sensor Device">
      <div className="modal-card">
        <div className="panel-header">
          <h3 className="panel-title">
            <PlusCircle size={18} color="#22d3ee" />
            Register New Virtual Sensor
          </h3>
          <button type="button" className="btn btn-sm" onClick={onClose}>
            <X size={14} />
          </button>
        </div>

        <form onSubmit={handleSubmit}>
          <div className="field-group">
            <label className="field-label" htmlFor="reg-id">
              Unique Device ID
            </label>
            <input
              id="reg-id"
              className="input mono"
              required
              pattern="^[A-Za-z0-9_]+(-[A-Za-z0-9_]+)*$"
              value={deviceId}
              onChange={(e) => setDeviceId(e.target.value)}
            />
          </div>

          <div className="field-group">
            <label className="field-label" htmlFor="reg-name">
              Sensor Name
            </label>
            <input
              id="reg-name"
              className="input"
              required
              value={deviceName}
              onChange={(e) => setDeviceName(e.target.value)}
            />
          </div>

          <div className="field-group">
            <label className="field-label" htmlFor="reg-tank">
              Tank Assignment
            </label>
            <input
              id="reg-tank"
              className="input mono"
              required
              value={tankId}
              onChange={(e) => setTankId(e.target.value)}
            />
          </div>

          <div className="notice-box" style={{ marginBottom: '14px' }}>
            The Security Gateway provisions a unique 256-bit secret server-side in SQLite and issues
            only a public credential reference (<span className="mono">cred_ref</span>) to the UI.
          </div>

          <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '8px' }}>
            <button type="button" className="btn" onClick={onClose}>
              Cancel
            </button>
            <button type="submit" className="btn btn-primary" disabled={busy}>
              Register Device
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
