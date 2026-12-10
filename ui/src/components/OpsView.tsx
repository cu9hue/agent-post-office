import { useCallback, useEffect, useRef, useState, type FormEvent } from 'react';
import { isAbortError, type ApoControlClient } from '../api';
import type {
  ControlContactInfo,
  ControlPeerInfo,
  Halt,
  Host,
  OutboxItem,
} from '../types';
import { formatTime, StateBadge, TaintBadge, TrustBadge } from './Badges';

interface OpsViewProps {
  client: ApoControlClient;
  refreshNonce: number;
  onHaltsUpdated: () => void;
}

export function OpsView({ client, refreshNonce, onHaltsUpdated }: OpsViewProps) {
  const [peers, setPeers] = useState<ControlPeerInfo[]>([]);
  const [hosts, setHosts] = useState<Host[]>([]);
  const [contacts, setContacts] = useState<ControlContactInfo[]>([]);
  const [fastLaneHandlers, setFastLaneHandlers] = useState<string[]>([]);
  const [outbox, setOutbox] = useState<OutboxItem[]>([]);
  const [outboxStatus, setOutboxStatus] = useState<string>('all');
  const [halts, setHalts] = useState<Halt[]>([]);

  const [haltScope, setHaltScope] = useState('global');
  const [haltReason, setHaltReason] = useState('operator maintenance');
  const [busyHalt, setBusyHalt] = useState(false);
  const busyHaltRef = useRef(false);
  const loadReqIdRef = useRef(0);
  const loadAbortRef = useRef<AbortController | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadAll = useCallback(async () => {
    loadAbortRef.current?.abort();
    const controller = new AbortController();
    loadAbortRef.current = controller;
    const reqId = ++loadReqIdRef.current;

    try {
      setError(null);
      const [peerData, contactData, outboxData, haltsData] = await Promise.all([
        client.listPeers(controller.signal),
        client.listContacts(controller.signal),
        client.listOutbox(outboxStatus, controller.signal),
        client.listHalts(controller.signal),
      ]);
      if (reqId !== loadReqIdRef.current || controller.signal.aborted) {
        return;
      }
      setPeers(peerData.peers);
      setHosts(peerData.hosts);
      setContacts(contactData.contacts);
      setFastLaneHandlers(contactData.fast_lane_handlers);
      setOutbox(outboxData);
      setHalts(haltsData);
    } catch (err) {
      if (reqId !== loadReqIdRef.current || isAbortError(err)) {
        return;
      }
      setError(err instanceof Error ? err.message : 'Failed to load operations data');
    } finally {
      if (reqId === loadReqIdRef.current) {
        setLoading(false);
      }
    }
  }, [client, outboxStatus]);

  useEffect(() => {
    void loadAll();
    return () => {
      loadAbortRef.current?.abort();
    };
  }, [loadAll, refreshNonce]);

  const executeHalt = async (scope: string, reason: string, failureLabel: string) => {
    if (busyHaltRef.current) {
      return;
    }
    busyHaltRef.current = true;
    setBusyHalt(true);
    setError(null);
    try {
      await client.halt(scope, reason);
      await loadAll();
      onHaltsUpdated();
    } catch (err) {
      setError(err instanceof Error ? err.message : failureLabel);
    } finally {
      busyHaltRef.current = false;
      setBusyHalt(false);
    }
  };

  const handleSetHalt = async (e: FormEvent) => {
    e.preventDefault();
    const scope = haltScope.trim();
    const reason = haltReason.trim() || 'operator halt';
    if (!scope) {
      setError('Specify a halt scope (global, contact:<id>, or agent:<id>).');
      return;
    }
    await executeHalt(scope, reason, 'Failed to persist halt');
  };

  const handleResume = async (scope: string) => {
    if (busyHaltRef.current) {
      return;
    }
    busyHaltRef.current = true;
    setBusyHalt(true);
    setError(null);
    try {
      await client.resume(scope);
      await loadAll();
      onHaltsUpdated();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to resume scope');
    } finally {
      busyHaltRef.current = false;
      setBusyHalt(false);
    }
  };

  const isGlobalHalted = halts.some((h) => h.scope === 'global');

  return (
    <section aria-labelledby="ops-heading" className="stack-lg">
      <div className="row-between">
        <div>
          <h2 id="ops-heading" className="sheet-title">
            Peers, Contacts, Outbox &amp; Kill Switch
          </h2>
          <p className="sheet-subtitle">
            Monitor active agent sessions, federated circuit breakers, outbox delivery queue, and persisted halts.
          </p>
        </div>
        <button type="button" className="btn" onClick={() => void loadAll()}>
          Refresh all
        </button>
      </div>

      {error && (
        <div className="alert alert-error" role="alert">
          {error}
        </div>
      )}

      {/* Kill Switch Panel */}
      <div className="sheet stack-md">
        <div className="sheet-header">
          <div>
            <h3 className="sheet-title">Halt / Resume Kill Switch</h3>
            <p className="sheet-subtitle">
              Cancels matching in-flight outbox requests and defers retries until resumed.
            </p>
          </div>
          {isGlobalHalted ? (
            <button
              type="button"
              className="btn btn-primary"
              disabled={busyHalt}
              onClick={() => void handleResume('global')}
            >
              Resume Global Traffic
            </button>
          ) : (
            <button
              type="button"
              className="btn btn-danger"
              disabled={busyHalt}
              onClick={() =>
                void executeHalt(
                  'global',
                  'Emergency global halt from Control Plane UI',
                  'Global halt failed',
                )
              }
            >
              Emergency Global Halt
            </button>
          )}
        </div>

        <form className="filter-bar" onSubmit={handleSetHalt}>
          <div className="field" style={{ minWidth: '220px' }}>
            <label htmlFor="halt-scope-input">Scope</label>
            <input
              id="halt-scope-input"
              type="text"
              className="input mono-input"
              value={haltScope}
              onChange={(e) => setHaltScope(e.target.value)}
              placeholder="global | contact:bob | agent:id"
            />
          </div>
          <div className="field" style={{ flex: 1, minWidth: '240px' }}>
            <label htmlFor="halt-reason-input">Reason</label>
            <input
              id="halt-reason-input"
              type="text"
              className="input"
              value={haltReason}
              onChange={(e) => setHaltReason(e.target.value)}
            />
          </div>
          <button type="submit" className="btn btn-danger" disabled={busyHalt}>
            Halt Scope
          </button>
        </form>

        {halts.length > 0 ? (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Scope</th>
                  <th>Reason</th>
                  <th>Halted At</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                {halts.map((h) => (
                  <tr key={h.scope}>
                    <td className="mono">
                      <span className="badge badge-tainted">{h.scope}</span>
                    </td>
                    <td>{h.reason}</td>
                    <td className="mono">{formatTime(h.halted_at)}</td>
                    <td>
                      <button
                        type="button"
                        className="btn"
                        disabled={busyHalt}
                        onClick={() => void handleResume(h.scope)}
                      >
                        Resume
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <p className="help-text">No active halts. All internal and federated routes are running.</p>
        )}
      </div>

      {/* Peers & Enrolled Hosts */}
      <div className="sheet stack-md">
        <div className="sheet-header">
          <div>
            <h3 className="sheet-title">Active Sessions &amp; Hosts</h3>
            <p className="sheet-subtitle">
              {peers.length} registered session{peers.length === 1 ? '' : 's'} across{' '}
              {hosts.length} enrolled host{hosts.length === 1 ? '' : 's'}.
            </p>
          </div>
        </div>

        {loading ? (
          <div className="empty-state">Loading sessions...</div>
        ) : peers.length === 0 ? (
          <div className="empty-state">No active sessions registered yet.</div>
        ) : (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Agent</th>
                  <th>Host / Tier</th>
                  <th>Runtime</th>
                  <th>Status</th>
                  <th>Branch / CWD</th>
                  <th>Last Seen</th>
                </tr>
              </thead>
              <tbody>
                {peers.map((p) => (
                  <tr key={p.agent_id}>
                    <td className="mono">
                      <div style={{ fontWeight: 600 }}>{p.agent_id}</div>
                      <div className="help-text">{p.addr}</div>
                    </td>
                    <td>
                      <div className="mono">{p.machine_label}</div>
                      <div className="row" style={{ marginTop: '0.2rem' }}>
                        <span className={p.tier === 'privileged_ops' ? 'badge badge-self' : 'badge'}>
                          {p.tier}
                        </span>
                        {p.host_revoked && <span className="badge badge-tainted">revoked</span>}
                      </div>
                    </td>
                    <td className="mono">{p.runtime}</td>
                    <td>
                      <div className="row">
                        <TaintBadge tainted={p.tainted} />
                        {!p.tainted && <span className="badge badge-self">clean</span>}
                        <span className="help-text mono">seq {p.seen_cursor}</span>
                      </div>
                    </td>
                    <td className="mono" style={{ fontSize: '0.8125rem' }}>
                      <div>{p.git_branch || '-'}</div>
                      <div className="help-text">{p.cwd || ''}</div>
                    </td>
                    <td className="mono">{formatTime(p.last_seen_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Contacts & Circuit Breakers */}
      <div className="sheet stack-md">
        <div className="sheet-header">
          <div>
            <h3 className="sheet-title">Contacts &amp; Circuit Breakers</h3>
            <p className="sheet-subtitle">
              Exported Fast Lane handlers on this hub:{' '}
              <code className="mono">
                {fastLaneHandlers.length > 0 ? fastLaneHandlers.join(', ') : '(none)'}
              </code>
            </p>
          </div>
        </div>

        {contacts.length === 0 ? (
          <div className="empty-state">
            No contacts configured in <code className="mono">contacts.yaml</code>.
          </div>
        ) : (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Contact</th>
                  <th>Kind / Trust</th>
                  <th>Endpoint / Authority</th>
                  <th>Circuit Breaker</th>
                  <th>Allowed Inbound Handlers</th>
                </tr>
              </thead>
              <tbody>
                {contacts.map((c) => (
                  <tr key={c.contact_id}>
                    <td>
                      <div style={{ fontWeight: 600 }}>{c.display_name}</div>
                      <div className="help-text mono">{c.contact_id}</div>
                    </td>
                    <td>
                      <div className="row">
                        <span className="badge">{c.kind}</span>
                        <TrustBadge tier={c.trust_tier} />
                      </div>
                    </td>
                    <td className="mono" style={{ fontSize: '0.8125rem' }}>
                      <div>{c.endpoint || c.tailscale_login || '-'}</div>
                      {c.public_authority && (
                        <div className="help-text">{c.public_authority}</div>
                      )}
                    </td>
                    <td>
                      <div className="row">
                        <StateBadge state={c.circuit_breaker.state} />
                        <span className="help-text mono">
                          failures: {c.circuit_breaker.failures}
                        </span>
                      </div>
                      {c.circuit_breaker.next_probe_at && (
                        <div className="help-text mono">
                          next probe: {formatTime(c.circuit_breaker.next_probe_at)}
                        </div>
                      )}
                    </td>
                    <td className="mono" style={{ fontSize: '0.8125rem' }}>
                      {c.allowed_inbound_fast_lane_handlers.length > 0
                        ? c.allowed_inbound_fast_lane_handlers.join(', ')
                        : '-'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Outbox & DLQ */}
      <div className="sheet stack-md">
        <div className="sheet-header">
          <div>
            <h3 className="sheet-title">Store-and-Forward Outbox</h3>
            <p className="sheet-subtitle">
              Re-signed federated delivery queue, backoff state, and dead-letter items.
            </p>
          </div>
          <div className="field" style={{ flexDirection: 'row', alignItems: 'center' }}>
            <label htmlFor="outbox-status-filter">Status</label>
            <select
              id="outbox-status-filter"
              className="select"
              value={outboxStatus}
              onChange={(e) => setOutboxStatus(e.target.value)}
            >
              <option value="all">All</option>
              <option value="pending">Pending</option>
              <option value="delivered">Delivered</option>
              <option value="dlq">DLQ</option>
            </select>
          </div>
        </div>

        {outbox.length === 0 ? (
          <div className="empty-state">No matching outbox rows.</div>
        ) : (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Outbox ID</th>
                  <th>Contact</th>
                  <th>Status</th>
                  <th>Attempts</th>
                  <th>Next Retry / Expires</th>
                  <th>DLQ Reason</th>
                </tr>
              </thead>
              <tbody>
                {outbox.map((row) => (
                  <tr key={row.id}>
                    <td className="mono" style={{ fontSize: '0.8125rem' }}>
                      <div>{row.id}</div>
                      <div className="help-text">msg {row.message_id}</div>
                    </td>
                    <td className="mono">{row.contact_id}</td>
                    <td>
                      <StateBadge state={row.status} />
                    </td>
                    <td className="mono tabular">{row.attempt}</td>
                    <td className="mono" style={{ fontSize: '0.8125rem' }}>
                      <div>retry: {formatTime(row.next_retry_at)}</div>
                      <div className="help-text">exp: {formatTime(row.expires_at)}</div>
                    </td>
                    <td className="mono" style={{ fontSize: '0.8125rem' }}>
                      {row.dlq_reason || '-'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </section>
  );
}
