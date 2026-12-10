import { useCallback, useEffect, useMemo, useState } from 'react';
import { ApoControlClient, type ConnectionConfig } from './api';
import { ApprovalsView } from './components/ApprovalsView';
import { AuditTraceView } from './components/AuditTraceView';
import { ConnectGate } from './components/ConnectGate';
import { OpsView } from './components/OpsView';
import { ThreadsView } from './components/ThreadsView';
import type { ControlStatus } from './types';

type TabKey = 'threads' | 'approvals' | 'ops' | 'audit';

const SESSION_STORAGE_KEY = 'apo.control.connection.v1';

function loadSavedConnection(): ConnectionConfig | null {
  try {
    const raw = sessionStorage.getItem(SESSION_STORAGE_KEY);
    if (!raw) {
      return null;
    }
    const parsed = JSON.parse(raw) as Partial<ConnectionConfig>;
    if (typeof parsed.token === 'string' && parsed.token.trim().length > 0) {
      return {
        baseUrl: typeof parsed.baseUrl === 'string' ? parsed.baseUrl : '',
        token: parsed.token,
      };
    }
  } catch {
    // Ignore storage read failures
  }
  return null;
}

export function App() {
  const [connection, setConnection] = useState<ConnectionConfig | null>(() =>
    loadSavedConnection(),
  );
  const [status, setStatus] = useState<ControlStatus | null>(null);
  const [activeTab, setActiveTab] = useState<TabKey>('threads');
  const [sseState, setSseState] = useState<
    'connecting' | 'live' | 'reconnecting' | 'error'
  >('connecting');
  const [latestSeq, setLatestSeq] = useState<number>(0);
  const [refreshNonce, setRefreshNonce] = useState<number>(0);
  const [pendingApprovals, setPendingApprovals] = useState<number>(0);
  const [selectedTraceId, setSelectedTraceId] = useState<string>('');
  const [openApiModal, setOpenApiModal] = useState<string | null>(null);
  const [bannerError, setBannerError] = useState<string | null>(null);

  const client = useMemo(
    () => (connection ? new ApoControlClient(connection) : null),
    [connection],
  );

  const handleDisconnect = useCallback(() => {
    try {
      sessionStorage.removeItem(SESSION_STORAGE_KEY);
    } catch {
      // Ignore storage failures
    }
    setConnection(null);
    setStatus(null);
    setOpenApiModal(null);
    setBannerError(null);
    setLatestSeq(0);
    setPendingApprovals(0);
  }, []);

  const refreshStatusAndCounts = useCallback(async () => {
    if (!client) {
      return;
    }
    try {
      const [st, pending] = await Promise.all([
        client.getStatus(),
        client.listApprovals('pending'),
      ]);
      setStatus(st);
      setPendingApprovals(pending.length);
      setBannerError(null);
    } catch (err) {
      setBannerError(
        err instanceof Error ? err.message : 'Lost connection to APO Hub',
      );
    }
  }, [client]);

  useEffect(() => {
    if (!client) {
      return;
    }
    void refreshStatusAndCounts();
    const unsubscribe = client.subscribeEvents({
      onStateChange: setSseState,
      onAuthError: () => {
        setBannerError('Control Plane token rejected. Please reconnect.');
      },
      onEvent: (_name, ev) => {
        if (ev && typeof ev.event_seq === 'number') {
          setLatestSeq((prev) => Math.max(prev, ev.event_seq));
        }
        setRefreshNonce((n) => n + 1);
        void refreshStatusAndCounts();
      },
    });
    return unsubscribe;
  }, [client, refreshStatusAndCounts]);

  const handleConnected = (
    cfg: ConnectionConfig,
    initialStatus: ControlStatus,
    persistSession: boolean,
  ) => {
    if (persistSession) {
      try {
        sessionStorage.setItem(SESSION_STORAGE_KEY, JSON.stringify(cfg));
      } catch {
        // Ignore storage quota errors
      }
    } else {
      try {
        sessionStorage.removeItem(SESSION_STORAGE_KEY);
      } catch {
        // Ignore storage failures
      }
    }
    setStatus(initialStatus);
    setConnection(cfg);
  };

  const handleInspectTrace = (traceId: string) => {
    setSelectedTraceId(traceId);
    setActiveTab('audit');
  };

  const handleViewOpenApi = async () => {
    if (!client) {
      return;
    }
    try {
      const yaml = await client.getOpenApiYaml();
      setOpenApiModal(yaml);
    } catch (err) {
      setBannerError(
        err instanceof Error ? err.message : 'Could not load OpenAPI YAML',
      );
    }
  };

  if (!connection || !client) {
    return (
      <ConnectGate
        initialBaseUrl=""
        onConnected={handleConnected}
      />
    );
  }

  const activeHalts = status?.active_halts ?? [];

  return (
    <div className="app-shell">
      <header className="postmark-bar">
        <div className="postmark-inner">
          <div className="masthead">
            <h1 className="masthead-title">Agent Post Office</h1>
            <span className="masthead-authority">
              {status
                ? `${status.owner}@${status.public_authority} · ${status.kid}`
                : 'Connecting...'}
            </span>
          </div>

          <div className="postmark-meta">
            <span className="sse-indicator" aria-live="polite">
              <span className={`sse-dot ${sseState}`} aria-hidden="true" />
              SSE {sseState}
              {latestSeq > 0 ? ` · seq #${latestSeq}` : ''}
            </span>
            <button
              type="button"
              className="btn btn-ghost-dark"
              onClick={() => void handleViewOpenApi()}
            >
              OpenAPI 3.1
            </button>
            <button
              type="button"
              className="btn btn-ghost-dark"
              onClick={handleDisconnect}
            >
              Disconnect
            </button>
          </div>
        </div>
      </header>

      {activeHalts.length > 0 && (
        <div className="halt-ribbon" role="alert">
          <div className="halt-ribbon-inner">
            <span>
              <strong>HALT ACTIVE:</strong>{' '}
              {activeHalts
                .map((h) => `${h.scope} (${h.reason})`)
                .join(' · ')}
            </span>
            <button
              type="button"
              className="btn btn-ghost-dark"
              onClick={() => setActiveTab('ops')}
            >
              Manage Halts
            </button>
          </div>
        </div>
      )}

      <nav className="primary-nav" aria-label="Control Plane sections">
        <div className="primary-nav-inner" role="tablist">
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === 'threads'}
            className="nav-tab"
            onClick={() => setActiveTab('threads')}
          >
            Threads &amp; Inbox
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === 'approvals'}
            className="nav-tab"
            onClick={() => setActiveTab('approvals')}
          >
            Approvals
            {pendingApprovals > 0 && (
              <span className="nav-count" aria-label={`${pendingApprovals} pending`}>
                {pendingApprovals}
              </span>
            )}
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === 'ops'}
            className="nav-tab"
            onClick={() => setActiveTab('ops')}
          >
            Peers, Contacts &amp; Outbox
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === 'audit'}
            className="nav-tab"
            onClick={() => setActiveTab('audit')}
          >
            Audit &amp; Trace Explorer
          </button>
        </div>
      </nav>

      <main className="workspace stack-md">
        {bannerError && (
          <div className="alert alert-error row-between" role="alert">
            <span>{bannerError}</span>
            <button
              type="button"
              className="btn"
              onClick={handleDisconnect}
            >
              Reconnect
            </button>
          </div>
        )}

        {openApiModal && (
          <section className="sheet stack-sm" aria-label="OpenAPI 3.1 Specification">
            <div className="row-between">
              <h2 className="sheet-title">OpenAPI 3.1 Specification (/v1/control/openapi.yaml)</h2>
              <button
                type="button"
                className="btn"
                onClick={() => setOpenApiModal(null)}
              >
                Close Spec
              </button>
            </div>
            <pre className="code-block" style={{ maxHeight: '360px', overflowY: 'auto' }}>
              {openApiModal}
            </pre>
          </section>
        )}

        {activeTab === 'threads' && (
          <ThreadsView
            client={client}
            refreshNonce={refreshNonce}
            onInspectTrace={handleInspectTrace}
          />
        )}

        {activeTab === 'approvals' && (
          <ApprovalsView
            client={client}
            refreshNonce={refreshNonce}
            onPendingCountChange={setPendingApprovals}
            onInspectTrace={handleInspectTrace}
          />
        )}

        {activeTab === 'ops' && (
          <OpsView
            client={client}
            refreshNonce={refreshNonce}
            onHaltsUpdated={() => {
              void refreshStatusAndCounts();
              setRefreshNonce((n) => n + 1);
            }}
          />
        )}

        {activeTab === 'audit' && (
          <AuditTraceView
            client={client}
            refreshNonce={refreshNonce}
            selectedTraceId={selectedTraceId}
            onSelectTraceId={setSelectedTraceId}
          />
        )}
      </main>
    </div>
  );
}
