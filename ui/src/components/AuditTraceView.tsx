import { useCallback, useEffect, useRef, useState, type FormEvent } from 'react';
import { isAbortError, type ApoControlClient } from '../api';
import type { AuditEvent, AuditVerifyReport, TraceDetail } from '../types';
import {
  formatTime,
  formatTokens,
  formatUsd,
  LaneBadge,
  shortHash,
  StateBadge,
  TaintBadge,
  TrustBadge,
} from './Badges';

interface AuditTraceViewProps {
  client: ApoControlClient;
  refreshNonce: number;
  selectedTraceId: string;
  onSelectTraceId: (traceId: string) => void;
}

export function AuditTraceView({
  client,
  refreshNonce,
  selectedTraceId,
  onSelectTraceId,
}: AuditTraceViewProps) {
  const [draftEventType, setDraftEventType] = useState('');
  const [draftActor, setDraftActor] = useState('');
  const [draftTrace, setDraftTrace] = useState('');
  const [appliedFilters, setAppliedFilters] = useState({
    event_type: '',
    actor: '',
    trace_id: '',
  });
  const [events, setEvents] = useState<AuditEvent[]>([]);
  const [expandedSeq, setExpandedSeq] = useState<number | null>(null);
  const [loadingAudit, setLoadingAudit] = useState(true);

  const [verifySource, setVerifySource] = useState<'all' | 'local' | 'mirror'>('all');
  const [verifyReport, setVerifyReport] = useState<AuditVerifyReport | null>(null);
  const [verifying, setVerifying] = useState(false);

  const [traceInput, setTraceInput] = useState(selectedTraceId);
  const [traceDetail, setTraceDetail] = useState<TraceDetail | null>(null);
  const [loadingTrace, setLoadingTrace] = useState(false);
  const [traceError, setTraceError] = useState<string | null>(null);
  const [auditError, setAuditError] = useState<string | null>(null);

  const auditReqIdRef = useRef(0);
  const auditAbortRef = useRef<AbortController | null>(null);
  const traceReqIdRef = useRef(0);
  const traceAbortRef = useRef<AbortController | null>(null);

  const loadAudit = useCallback(async () => {
    auditAbortRef.current?.abort();
    const controller = new AbortController();
    auditAbortRef.current = controller;
    const reqId = ++auditReqIdRef.current;

    try {
      setAuditError(null);
      const list = await client.listAuditEvents(
        {
          event_type: appliedFilters.event_type,
          actor: appliedFilters.actor,
          trace_id: appliedFilters.trace_id,
          limit: 120,
        },
        controller.signal,
      );
      if (reqId !== auditReqIdRef.current || controller.signal.aborted) {
        return;
      }
      setEvents(list);
    } catch (err) {
      if (reqId !== auditReqIdRef.current || isAbortError(err)) {
        return;
      }
      setAuditError(err instanceof Error ? err.message : 'Failed to load audit events');
    } finally {
      if (reqId === auditReqIdRef.current) {
        setLoadingAudit(false);
      }
    }
  }, [client, appliedFilters]);

  useEffect(() => {
    void loadAudit();
    return () => {
      auditAbortRef.current?.abort();
    };
  }, [loadAudit, refreshNonce]);

  const loadTrace = useCallback(
    async (id: string) => {
      traceAbortRef.current?.abort();
      const trimmed = id.trim();
      if (!trimmed) {
        setTraceDetail(null);
        setTraceError(null);
        setLoadingTrace(false);
        return;
      }
      const controller = new AbortController();
      traceAbortRef.current = controller;
      const reqId = ++traceReqIdRef.current;

      setLoadingTrace(true);
      setTraceError(null);
      try {
        const detail = await client.getTrace(trimmed, controller.signal);
        if (reqId !== traceReqIdRef.current || controller.signal.aborted) {
          return;
        }
        setTraceDetail(detail);
      } catch (err) {
        if (reqId !== traceReqIdRef.current || isAbortError(err)) {
          return;
        }
        setTraceDetail(null);
        setTraceError(err instanceof Error ? err.message : 'Trace lookup failed');
      } finally {
        if (reqId === traceReqIdRef.current) {
          setLoadingTrace(false);
        }
      }
    },
    [client],
  );

  useEffect(() => {
    setTraceInput(selectedTraceId);
    if (selectedTraceId) {
      void loadTrace(selectedTraceId);
    } else {
      traceAbortRef.current?.abort();
      setTraceDetail(null);
      setTraceError(null);
      setLoadingTrace(false);
    }
    return () => {
      traceAbortRef.current?.abort();
    };
  }, [selectedTraceId, loadTrace]);

  const handleTraceSubmit = (e: FormEvent) => {
    e.preventDefault();
    const nextId = traceInput.trim();
    if (nextId === selectedTraceId) {
      void loadTrace(nextId);
    } else {
      onSelectTraceId(nextId);
    }
  };

  const handleVerify = async () => {
    setVerifying(true);
    setAuditError(null);
    try {
      const report = await client.verifyAudit(verifySource);
      setVerifyReport(report);
    } catch (err) {
      setVerifyReport(null);
      setAuditError(err instanceof Error ? err.message : 'Audit verification failed');
    } finally {
      setVerifying(false);
    }
  };

  return (
    <section aria-labelledby="audit-heading" className="stack-lg">
      <div className="row-between">
        <div>
          <h2 id="audit-heading" className="sheet-title">
            Audit Chain &amp; Trace Explorer
          </h2>
          <p className="sheet-subtitle">
            Verify serialized SHA-256 audit integrity, inspect off-box checkpoints, and correlate per-trace token spend.
          </p>
        </div>
      </div>

      {auditError && (
        <div className="alert alert-error" role="alert">
          {auditError}
        </div>
      )}

      {/* Chain Integrity Verification Panel */}
      <div className="sheet stack-md">
        <div className="row-between">
          <div>
            <h3 className="sheet-title">Cryptographic Chain Verification</h3>
            <p className="sheet-subtitle">
              Verifies every <code className="mono">audit_events</code> link and Ed25519-signed checkpoints against the pinned hub keyring.
            </p>
          </div>
          <div className="row">
            <div className="field" style={{ flexDirection: 'row', alignItems: 'center' }}>
              <label htmlFor="verify-source-select">Sink</label>
              <select
                id="verify-source-select"
                className="select"
                value={verifySource}
                onChange={(e) =>
                  setVerifySource(e.target.value as 'all' | 'local' | 'mirror')
                }
              >
                <option value="all">Local + Mirror</option>
                <option value="local">Local Sink</option>
                <option value="mirror">Off-Box Mirror</option>
              </select>
            </div>
            <button
              type="button"
              className="btn btn-primary"
              disabled={verifying}
              onClick={() => void handleVerify()}
            >
              {verifying ? 'Verifying...' : 'Verify Hash Chain'}
            </button>
          </div>
        </div>

        {verifyReport && (
          <div
            className={`alert ${verifyReport.valid ? 'alert-success' : 'alert-error'} stack-sm`}
            role="status"
            aria-live="polite"
          >
            <div className="row-between">
              <strong>
                {verifyReport.valid
                  ? 'PASS: Hash chain and signed checkpoints verified'
                  : 'FAILED: Audit integrity violation detected'}
              </strong>
              <span className="mono" style={{ fontSize: '0.8125rem' }}>
                events={verifyReport.total_events} · last_seq={verifyReport.last_seq} ·
                checkpoints={verifyReport.checkpoints_verified}
              </span>
            </div>
            <div className="mono" style={{ fontSize: '0.75rem' }}>
              last_hash: {verifyReport.last_hash}
            </div>
            {verifyReport.errors.length > 0 && (
              <ul style={{ margin: '0.25rem 0 0 1.2rem', padding: 0 }}>
                {verifyReport.errors.map((err, i) => (
                  <li key={i} className="mono" style={{ fontSize: '0.8125rem' }}>
                    {err}
                  </li>
                ))}
              </ul>
            )}
          </div>
        )}
      </div>

      {/* Trace & Token-Spend Explorer */}
      <div className="sheet stack-md">
        <div className="sheet-header">
          <div>
            <h3 className="sheet-title">Trace &amp; Token-Spend Explorer</h3>
            <p className="sheet-subtitle">
              Enter any <code className="mono">trace_id</code> or{' '}
              <code className="mono">msg_id</code> (or click a trace link in Threads or Audit).
            </p>
          </div>
        </div>

        <form className="filter-bar" onSubmit={handleTraceSubmit}>
          <div className="field" style={{ flex: 1, minWidth: '260px' }}>
            <label htmlFor="trace-lookup-input">Trace ID or Message ID</label>
            <input
              id="trace-lookup-input"
              type="text"
              className="input mono-input"
              value={traceInput}
              onChange={(e) => setTraceInput(e.target.value)}
              placeholder="trc_01J... or msg_01J..."
            />
          </div>
          <button type="submit" className="btn btn-primary" disabled={loadingTrace}>
            {loadingTrace ? 'Loading...' : 'Inspect Trace'}
          </button>
        </form>

        {traceError && (
          <div className="alert alert-error" role="alert">
            {traceError}
          </div>
        )}

        {traceDetail && (
          <div className="stack-md" aria-live="polite">
            <div className="row-between">
              <h4 className="mono">{traceDetail.trace_id}</h4>
              <span className="help-text mono">
                {traceDetail.messages.length} msg(s) · {traceDetail.transitions.length} transition(s) ·{' '}
                {traceDetail.audit_events.length} audit event(s)
              </span>
            </div>

            <div className="metrics-strip">
              <div>
                <div className="metric-label">Total Input Tokens</div>
                <div className="metric-value">
                  {formatTokens(traceDetail.usage.total_input_tokens)}
                </div>
              </div>
              <div>
                <div className="metric-label">Total Output Tokens</div>
                <div className="metric-value">
                  {formatTokens(traceDetail.usage.total_output_tokens)}
                </div>
              </div>
              <div>
                <div className="metric-label">Total Spend (USD)</div>
                <div className="metric-value">
                  {formatUsd(traceDetail.usage.total_cost_usd)}
                </div>
              </div>
              <div>
                <div className="metric-label">Approvals / Outbox</div>
                <div className="metric-value">
                  {traceDetail.approvals.length} / {traceDetail.outbox.length}
                </div>
              </div>
            </div>

            {traceDetail.usage.breakdown.length > 0 && (
              <div className="stack-sm">
                <h4 style={{ fontSize: '0.875rem', textTransform: 'uppercase', letterSpacing: '0.04em', color: 'var(--ink-secondary)' }}>
                  Per-Agent / Model Spend Breakdown
                </h4>
                <div className="table-wrap">
                  <table className="data-table">
                    <thead>
                      <tr>
                        <th>Agent ID</th>
                        <th>Model</th>
                        <th>Input Tokens</th>
                        <th>Output Tokens</th>
                        <th>Cost (USD)</th>
                        <th>Entries</th>
                      </tr>
                    </thead>
                    <tbody>
                      {traceDetail.usage.breakdown.map((b, idx) => (
                        <tr key={`${b.agent_id}-${b.model || 'none'}-${idx}`}>
                          <td className="mono">{b.agent_id}</td>
                          <td className="mono">{b.model || '-'}</td>
                          <td className="mono tabular">{formatTokens(b.input_tokens)}</td>
                          <td className="mono tabular">{formatTokens(b.output_tokens)}</td>
                          <td className="mono tabular">{formatUsd(b.cost_usd)}</td>
                          <td className="mono tabular">{b.entries}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            )}

            {traceDetail.messages.length > 0 && (
              <div className="stack-sm">
                <h4 style={{ fontSize: '0.875rem', textTransform: 'uppercase', letterSpacing: '0.04em', color: 'var(--ink-secondary)' }}>
                  Messages in Trace
                </h4>
                {traceDetail.messages.map(({ message: m, state }) => (
                  <div key={m.id} className="message-card">
                    <div className="row-between">
                      <span className="mono" style={{ fontSize: '0.875rem', fontWeight: 600 }}>
                        {m.from_addr} -&gt; {m.to_addr}
                      </span>
                      <span className="help-text mono">{formatTime(m.received_at)}</span>
                    </div>
                    <div className="row">
                      <TrustBadge tier={m.trust_tier} />
                      <TaintBadge tainted={m.tainted} />
                      <LaneBadge lane={m.lane} />
                      <StateBadge state={state.state} />
                      <span className="help-text mono">{m.id}</span>
                    </div>
                    {m.body && <p className="message-body">{m.body}</p>}
                  </div>
                ))}
              </div>
            )}

            {traceDetail.transitions.length > 0 && (
              <div className="stack-sm">
                <h4 style={{ fontSize: '0.875rem', textTransform: 'uppercase', letterSpacing: '0.04em', color: 'var(--ink-secondary)' }}>
                  CAS State Transitions
                </h4>
                <div className="table-wrap">
                  <table className="data-table">
                    <thead>
                      <tr>
                        <th>Seq</th>
                        <th>Message</th>
                        <th>Transition</th>
                        <th>Actor</th>
                        <th>Timestamp</th>
                      </tr>
                    </thead>
                    <tbody>
                      {traceDetail.transitions.map((t) => (
                        <tr key={t.seq}>
                          <td className="mono tabular">{t.seq}</td>
                          <td className="mono">{t.message_id}</td>
                          <td className="mono">
                            {t.from_state || 'NONE'} -&gt; {t.to_state}
                          </td>
                          <td className="mono">{t.actor}</td>
                          <td className="mono">{formatTime(t.ts)}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            )}
          </div>
        )}
      </div>

      {/* Filterable Audit Event Stream */}
      <div className="sheet stack-md">
        <div className="sheet-header">
          <div>
            <h3 className="sheet-title">Audit Event Stream</h3>
            <p className="sheet-subtitle">
              Append-only, hash-chained drop-copy log (newest first).
            </p>
          </div>
          <button type="button" className="btn" onClick={() => void loadAudit()}>
            Refresh log
          </button>
        </div>

        <form
          className="filter-bar"
          onSubmit={(e) => {
            e.preventDefault();
            setAppliedFilters({
              event_type: draftEventType,
              actor: draftActor,
              trace_id: draftTrace,
            });
          }}
        >
          <div className="field">
            <label htmlFor="audit-event-type">Event Type</label>
            <input
              id="audit-event-type"
              type="text"
              className="input mono-input"
              value={draftEventType}
              onChange={(e) => setDraftEventType(e.target.value)}
              placeholder="e.g. message.sent"
            />
          </div>
          <div className="field">
            <label htmlFor="audit-actor">Actor</label>
            <input
              id="audit-actor"
              type="text"
              className="input mono-input"
              value={draftActor}
              onChange={(e) => setDraftActor(e.target.value)}
              placeholder="e.g. human_operator"
            />
          </div>
          <div className="field">
            <label htmlFor="audit-trace">Trace ID</label>
            <input
              id="audit-trace"
              type="text"
              className="input mono-input"
              value={draftTrace}
              onChange={(e) => setDraftTrace(e.target.value)}
              placeholder="trc_..."
            />
          </div>
          <button type="submit" className="btn">
            Apply Filters
          </button>
        </form>

        {loadingAudit ? (
          <div className="empty-state">Loading audit events...</div>
        ) : events.length === 0 ? (
          <div className="empty-state">No audit events match the current filter.</div>
        ) : (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Seq</th>
                  <th>Timestamp</th>
                  <th>Event Type</th>
                  <th>Actor</th>
                  <th>Trace</th>
                  <th>Event Hash</th>
                  <th>Details</th>
                </tr>
              </thead>
              <tbody>
                {events.map((ev) => {
                  const isOpen = expandedSeq === ev.seq;
                  return (
                    <tr key={ev.seq}>
                      <td className="mono tabular">{ev.seq}</td>
                      <td className="mono" style={{ fontSize: '0.8125rem', whiteSpace: 'nowrap' }}>
                        {formatTime(ev.ts)}
                      </td>
                      <td className="mono" style={{ fontWeight: 600 }}>
                        {ev.event_type}
                      </td>
                      <td className="mono">{ev.actor}</td>
                      <td>
                        <button
                          type="button"
                          className="btn-link"
                          onClick={() => {
                            if (ev.trace_id === selectedTraceId) {
                              void loadTrace(ev.trace_id);
                            } else {
                              onSelectTraceId(ev.trace_id);
                            }
                          }}
                        >
                          {ev.trace_id}
                        </button>
                      </td>
                      <td className="mono" title={ev.event_hash}>
                        {shortHash(ev.event_hash, 12)}
                      </td>
                      <td>
                        <button
                          type="button"
                          className="btn-link"
                          aria-expanded={isOpen}
                          onClick={() => setExpandedSeq(isOpen ? null : ev.seq)}
                        >
                          {isOpen ? 'Hide JSON' : 'Inspect'}
                        </button>
                        {isOpen && (
                          <pre className="code-block" style={{ marginTop: '0.5rem' }}>
                            {(() => {
                              try {
                                return JSON.stringify(JSON.parse(ev.details_json), null, 2);
                              } catch {
                                return ev.details_json;
                              }
                            })()}
                          </pre>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </section>
  );
}
