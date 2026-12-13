import React, { useState } from 'react';
import { AlertCircle, KeyRound, Lock, ShieldCheck, UserPlus } from 'lucide-react';
import { api, setStoredAdminToken } from '../../api/client';

export function AdminLoginView({
  adminConfigured,
  demoAutofillEnabled = false,
  onAuthenticated,
  initialError = '',
}) {
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [fillingDemo, setFillingDemo] = useState(false);
  const [demoPopulatedNotice, setDemoPopulatedNotice] = useState('');
  const [error, setError] = useState(initialError);

  const isSetupMode = !adminConfigured;
  const canUseDemoAutofill = !isSetupMode && demoAutofillEnabled;

  const handleDemoAutofill = async () => {
    if (!canUseDemoAutofill || submitting || fillingDemo) return;
    setError('');
    setFillingDemo(true);
    try {
      const creds = await api.adminDemoCredentials();
      setUsername(creds.email || '');
      setPassword(creds.password || '');
      setDemoPopulatedNotice(
        'Local hackathon demo credentials populated. Review or edit them, then click Sign In.'
      );
    } catch (err) {
      setDemoPopulatedNotice('');
      setError(err.message || 'Demo credential autofill is unavailable.');
    } finally {
      setFillingDemo(false);
    }
  };

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError('');

    if (isSetupMode) {
      if (username.trim().length < 3) {
        setError('Administrator email or username must be at least 3 characters.');
        return;
      }
      if (password.length < 8) {
        setError('Password must be at least 8 characters.');
        return;
      }
      if (password !== confirmPassword) {
        setError('Passwords do not match.');
        return;
      }
    }

    setSubmitting(true);
    try {
      const res = isSetupMode
        ? await api.adminSetup({ username: username.trim(), password })
        : await api.adminLogin({ username: username.trim(), password });

      setStoredAdminToken(res.access_token);
      setPassword('');
      setConfirmPassword('');
      setDemoPopulatedNotice('');
      onAuthenticated({
        username: res.username,
        role: res.role,
        expires_at: res.expires_at,
      });
    } catch (err) {
      setError(err.message || 'Authentication failed.');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <section className="admin-login-shell view-animate" aria-label="Administrator Authentication">
      <div className="card-panel admin-login-card">
        <div className="admin-login-head">
          {canUseDemoAutofill ? (
            <button
              type="button"
              className="admin-login-icon admin-demo-lock-btn"
              onClick={handleDemoAutofill}
              disabled={submitting || fillingDemo}
              title="Demo shortcut (dev only): populate local demo administrator credentials"
              aria-label="Fill demo administrator credentials"
            >
              <Lock size={22} color="#a78bfa" />
            </button>
          ) : (
            <span className="admin-login-icon">
              {isSetupMode ? <UserPlus size={22} color="#a78bfa" /> : <Lock size={22} color="#a78bfa" />}
            </span>
          )}
          <div>
            <div className="sim-section-tag mono" style={{ display: 'inline-block', marginBottom: '6px' }}>
              ROLE-PROTECTED ACCESS
            </div>
            <h2 style={{ margin: 0, fontSize: '1.35rem', color: '#f8fafc' }}>
              {isSetupMode ? 'Initial Super Admin Setup' : 'HYDATA Admin Control Centre'}
            </h2>
          </div>
        </div>

        <p style={{ margin: '0 0 18px', fontSize: '0.84rem', color: 'var(--text-secondary)', lineHeight: 1.5 }}>
          {isSetupMode
            ? 'No administrator account is configured yet. Create the initial Super Admin credentials to unlock Sensor Intelligence, Geographical Risk Monitoring, and HYDATA Intelligence.'
            : 'Sign in with your Super Admin credentials to access Sensor Intelligence, Geographical Risk Monitoring, and HYDATA Intelligence.'}
        </p>

        {error && (
          <div className="error-banner" role="alert" style={{ marginBottom: '14px' }}>
            <span style={{ display: 'inline-flex', alignItems: 'center', gap: '8px' }}>
              <AlertCircle size={15} />
              {error}
            </span>
          </div>
        )}

        {demoPopulatedNotice && (
          <div className="admin-demo-notice" role="status">
            {demoPopulatedNotice}
          </div>
        )}

        <form onSubmit={handleSubmit} className="admin-login-form">
          <div className="field-group">
            <label htmlFor="hydata-admin-user" className="field-label">
              Administrator Email
            </label>
            <input
              id="hydata-admin-user"
              type="text"
              inputMode="email"
              className="input mono"
              autoComplete="username"
              required
              placeholder="admin@gmail.com"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              disabled={submitting}
            />
          </div>

          <div className="field-group">
            <label htmlFor="hydata-admin-pass" className="field-label">
              Password {isSetupMode ? '(min 8 characters)' : ''}
            </label>
            <input
              id="hydata-admin-pass"
              type="password"
              className="input"
              autoComplete={isSetupMode ? 'new-password' : 'current-password'}
              required
              minLength={isSetupMode ? 8 : 1}
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              disabled={submitting}
            />
          </div>

          {isSetupMode && (
            <div className="field-group">
              <label htmlFor="hydata-admin-pass-confirm" className="field-label">
                Confirm Password
              </label>
              <input
                id="hydata-admin-pass-confirm"
                type="password"
                className="input"
                autoComplete="new-password"
                required
                minLength={8}
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
                disabled={submitting}
              />
            </div>
          )}

          <button type="submit" className="send-reading-btn" disabled={submitting} style={{ marginTop: '6px' }}>
            <KeyRound size={15} />
            {submitting
              ? isSetupMode
                ? 'Creating Super Admin...'
                : 'Verifying Credentials...'
              : isSetupMode
              ? 'Create Super Admin & Enter'
              : 'Sign In to Admin Control Centre'}
          </button>
        </form>

        <div className="notice-box" style={{ marginTop: '16px', display: 'flex', gap: '8px', alignItems: 'flex-start' }}>
          <ShieldCheck size={16} color="#fbbf24" style={{ flexShrink: 0, marginTop: '1px' }} />
          <span>
            Passwords are hashed server-side using PBKDF2-HMAC-SHA256 (260,000 iterations) and every `/api/admin/*` route enforces Bearer session verification.
          </span>
        </div>
      </div>
    </section>
  );
}
