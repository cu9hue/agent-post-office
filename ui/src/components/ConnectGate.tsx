import { useState, type FormEvent } from 'react';
import { ApiError, ApoControlClient, type ConnectionConfig } from '../api';
import type { ControlStatus } from '../types';

interface ConnectGateProps {
  initialBaseUrl: string;
  initialError?: string | null;
  onConnected: (
    cfg: ConnectionConfig,
    status: ControlStatus,
    persistSession: boolean,
  ) => void;
}

export function ConnectGate({
  initialBaseUrl,
  initialError = null,
  onConnected,
}: ConnectGateProps) {
  const [baseUrl, setBaseUrl] = useState(initialBaseUrl);
  const [token, setToken] = useState('');
  const [persistSession, setPersistSession] = useState(false);
  const [showToken, setShowToken] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(initialError);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    const trimmedToken = token.trim();
    if (!trimmedToken) {
      setError('Enter your Human Control Plane bearer token.');
      return;
    }

    setBusy(true);
    setError(null);
    try {
      const cfg: ConnectionConfig = {
        baseUrl: baseUrl.trim(),
        token: trimmedToken,
      };
      const client = new ApoControlClient(cfg);
      const status = await client.getStatus();
      onConnected(cfg, status, persistSession);
    } catch (err) {
      if (err instanceof ApiError) {
        if (err.status === 403) {
          setError(
            `Access denied (403): ${err.message}. Use the Human Control Plane token, not a host token.`,
          );
        } else if (err.status === 401) {
          setError(`Authentication failed (401): ${err.message}`);
        } else {
          setError(`Hub returned HTTP ${err.status}: ${err.message}`);
        }
      } else {
        setError(
          err instanceof Error
            ? `Cannot reach APO Hub: ${err.message}`
            : 'Cannot reach APO Hub.',
        );
      }
    } finally {
      setBusy(false);
    }
  };

  return (
    <main className="connect-wrap">
      <section className="sheet connect-sheet" aria-labelledby="connect-heading">
        <p className="connect-eyebrow">Agent Post Office · Human Control Plane</p>
        <h1 id="connect-heading" className="connect-title">
          Connect to APO Hub
        </h1>
        <p className="sheet-subtitle" style={{ marginBottom: '1.25rem' }}>
          Sign in with your dedicated Control Plane token from Keychain or{' '}
          <code className="mono">control.token</code>. Tokens stay strictly in
          browser memory or this tab&apos;s sessionStorage and are never written
          to source or URLs.
        </p>

        <form className="stack-md" onSubmit={handleSubmit} noValidate>
          <div className="field">
            <label htmlFor="apo-base-url">Hub Base URL</label>
            <input
              id="apo-base-url"
              type="url"
              className="input mono-input"
              value={baseUrl}
              onChange={(e) => setBaseUrl(e.target.value)}
              placeholder="Leave blank for Vite dev proxy, or http://127.0.0.1:8080"
              aria-describedby="apo-base-url-help"
              autoComplete="off"
            />
            <span id="apo-base-url-help" className="help-text">
              Blank routes through the local Vite dev proxy to{' '}
              <code className="mono">127.0.0.1:8080</code>. Direct loopback URLs
              require <code className="mono">control_cors.allow_loopback_dev = true</code>.
            </span>
          </div>

          <div className="field">
            <label htmlFor="apo-control-token">
              Human Control Bearer Token <span aria-hidden="true">*</span>
            </label>
            <div className="row" style={{ flexWrap: 'nowrap' }}>
              <input
                id="apo-control-token"
                type={showToken ? 'text' : 'password'}
                className="input mono-input"
                style={{ flex: 1 }}
                value={token}
                onChange={(e) => setToken(e.target.value)}
                required
                aria-required="true"
                aria-invalid={!!error}
                aria-describedby={error ? 'connect-error' : undefined}
                autoComplete="off"
                spellCheck={false}
              />
              <button
                type="button"
                className="btn"
                onClick={() => setShowToken((prev) => !prev)}
                aria-label={showToken ? 'Hide bearer token' : 'Show bearer token'}
              >
                {showToken ? 'Hide' : 'Show'}
              </button>
            </div>
          </div>

          <div className="row">
            <input
              id="apo-persist-session"
              type="checkbox"
              checked={persistSession}
              onChange={(e) => setPersistSession(e.target.checked)}
            />
            <label htmlFor="apo-persist-session" style={{ fontSize: '0.875rem' }}>
              Keep token in this tab&apos;s <code className="mono">sessionStorage</code>{' '}
              (cleared on Disconnect or tab close)
            </label>
          </div>

          {error && (
            <div id="connect-error" className="alert alert-error" role="alert">
              {error}
            </div>
          )}

          <div className="row" style={{ marginTop: '0.25rem' }}>
            <button
              type="submit"
              className="btn btn-primary"
              disabled={busy}
            >
              {busy ? 'Verifying token...' : 'Open Control Plane'}
            </button>
          </div>
        </form>
      </section>
    </main>
  );
}
