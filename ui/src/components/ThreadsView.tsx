import { useCallback, useEffect, useRef, useState } from 'react';
import { isAbortError, type ApoControlClient } from '../api';
import type { ThreadDetail, ThreadSummary } from '../types';
import {
  formatTime,
  formatTokens,
  formatUsd,
  LaneBadge,
  StateBadge,
  TaintBadge,
  TrustBadge,
} from './Badges';

interface ThreadsViewProps {
  client: ApoControlClient;
  refreshNonce: number;
  onInspectTrace: (traceId: string) => void;
}

export function ThreadsView({
  client,
  refreshNonce,
  onInspectTrace,
}: ThreadsViewProps) {
  const [threads, setThreads] = useState<ThreadSummary[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [detail, setDetail] = useState<ThreadDetail | null>(null);
  const [loadingList, setLoadingList] = useState(true);
  const [loadingDetail, setLoadingDetail] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const listReqIdRef = useRef(0);
  const listAbortRef = useRef<AbortController | null>(null);

  const loadThreads = useCallback(async () => {
    listAbortRef.current?.abort();
    const controller = new AbortController();
    listAbortRef.current = controller;
    const reqId = ++listReqIdRef.current;

    try {
      setError(null);
      const list = await client.listThreads(80, controller.signal);
      if (reqId !== listReqIdRef.current || controller.signal.aborted) {
        return;
      }
      setThreads(list);
      setSelectedId((prev) => {
        if (prev && list.some((t) => t.thread.thread_id === prev)) {
          return prev;
        }
        return list.length > 0 ? list[0].thread.thread_id : null;
      });
    } catch (err) {
      if (reqId !== listReqIdRef.current || isAbortError(err)) {
        return;
      }
      setError(err instanceof Error ? err.message : 'Failed to load threads');
    } finally {
      if (reqId === listReqIdRef.current) {
        setLoadingList(false);
      }
    }
  }, [client]);

  useEffect(() => {
    void loadThreads();
    return () => {
      listAbortRef.current?.abort();
    };
  }, [loadThreads, refreshNonce]);

  useEffect(() => {
    if (!selectedId) {
      setDetail(null);
      setLoadingDetail(false);
      return;
    }
    const controller = new AbortController();
    setLoadingDetail(true);
    client
      .getThread(selectedId, controller.signal)
      .then((d) => {
        if (!controller.signal.aborted) {
          setDetail(d);
        }
      })
      .catch((err) => {
        if (!controller.signal.aborted && !isAbortError(err)) {
          setError(err instanceof Error ? err.message : 'Failed to load thread detail');
        }
      })
      .finally(() => {
        if (!controller.signal.aborted) {
          setLoadingDetail(false);
        }
      });
    return () => {
      controller.abort();
    };
  }, [client, selectedId, refreshNonce]);

  return (
    <section aria-labelledby="threads-heading" className="stack-md">
      <div className="row-between">
        <div>
          <h2 id="threads-heading" className="sheet-title">
            Threads &amp; Inbox
          </h2>
          <p className="sheet-subtitle">
            Broker-ordered message timelines with trust, taint, lane badges, and trace spend.
          </p>
        </div>
        <button type="button" className="btn" onClick={() => void loadThreads()}>
          Refresh threads
        </button>
      </div>

      {error && (
        <div className="alert alert-error" role="alert">
          {error}
        </div>
      )}

      {loadingList ? (
        <div className="empty-state" role="status">
          Loading threads...
        </div>
      ) : threads.length === 0 ? (
        <div className="empty-state">
          No threads recorded yet. Messages sent via MCP, Tier 0 links, or federation appear here live.
        </div>
      ) : (
        <div className="threads-grid">
          <div className="stack-sm">
            <ul className="thread-list" aria-label="Threads">
              {threads.map((item) => {
                const isSelected = item.thread.thread_id === selectedId;
                const latest = item.latest_message;
                const totalTokens = item.total_input_tokens + item.total_output_tokens;
                return (
                  <li key={item.thread.thread_id}>
                    <button
                      type="button"
                      className={`thread-item-btn${isSelected ? ' selected' : ''}`}
                      aria-current={isSelected ? 'true' : undefined}
                      onClick={() => setSelectedId(item.thread.thread_id)}
                    >
                      <div className="row-between" style={{ width: '100%' }}>
                        <span className="mono" style={{ fontSize: '0.8125rem', fontWeight: 600 }}>
                          {item.thread.thread_id}
                        </span>
                        <span className="mono" style={{ fontSize: '0.75rem', color: 'var(--ink-muted)' }}>
                          {item.message_count} msg{item.message_count === 1 ? '' : 's'}
                        </span>
                      </div>

                      <div className="row">
                        {item.trust_tiers.map((tier) => (
                          <TrustBadge key={tier} tier={tier} />
                        ))}
                        <TaintBadge tainted={item.thread.tainted} />
                        {item.lanes.map((lane) => (
                          <LaneBadge key={lane} lane={lane} />
                        ))}
                        {item.latest_state && <StateBadge state={item.latest_state} />}
                      </div>

                      {latest?.subject && (
                        <strong style={{ fontSize: '0.875rem' }}>{latest.subject}</strong>
                      )}

                      <p className="thread-preview">
                        {latest?.body ||
                          (latest?.handler_name
                            ? `Fast Lane handler: ${latest.handler_name}`
                            : 'Structured payload')}
                      </p>

                      <div className="row-between" style={{ width: '100%', fontSize: '0.75rem', color: 'var(--ink-muted)' }}>
                        <span className="mono">
                          {item.participants.slice(0, 2).join(' -> ')}
                          {item.participants.length > 2 ? ` +${item.participants.length - 2}` : ''}
                        </span>
                        {(totalTokens > 0 || item.total_cost_usd > 0) && (
                          <span className="mono">
                            {formatTokens(totalTokens)} tok · {formatUsd(item.total_cost_usd)}
                          </span>
                        )}
                      </div>
                    </button>
                  </li>
                );
              })}
            </ul>
          </div>

          <div className="sheet stack-md" aria-live="polite">
            {!detail || detail.thread.thread_id !== selectedId ? (
              <div className="empty-state" role="status">
                {loadingDetail ? 'Loading thread timeline...' : 'Select a thread to inspect.'}
              </div>
            ) : (
              <>
                <div className="sheet-header">
                  <div className="stack-sm">
                    <div className="row">
                      <h3 className="mono" style={{ fontSize: '1rem' }}>
                        {detail.thread.thread_id}
                      </h3>
                      <TaintBadge tainted={detail.thread.tainted} />
                      <span className="badge">turns {detail.thread.turn_count}</span>
                    </div>
                    <p className="help-text mono">
                      Participants: {detail.participants.join(', ') || '-'}
                    </p>
                  </div>
                  <span className="help-text mono">
                    Created {formatTime(detail.thread.created_at)}
                  </span>
                </div>

                <div className="metrics-strip" aria-label="Thread token spend summary">
                  <div>
                    <div className="metric-label">Input Tokens</div>
                    <div className="metric-value">
                      {formatTokens(detail.usage.total_input_tokens)}
                    </div>
                  </div>
                  <div>
                    <div className="metric-label">Output Tokens</div>
                    <div className="metric-value">
                      {formatTokens(detail.usage.total_output_tokens)}
                    </div>
                  </div>
                  <div>
                    <div className="metric-label">Total Spend</div>
                    <div className="metric-value">
                      {formatUsd(detail.usage.total_cost_usd)}
                    </div>
                  </div>
                  <div>
                    <div className="metric-label">Usage Entries</div>
                    <div className="metric-value">{detail.usage.records.length}</div>
                  </div>
                </div>

                <div className="stack-md">
                  {detail.messages.map(({ message: msg, state }) => (
                    <article key={msg.id} className="message-card">
                      <div className="row-between">
                        <div className="row">
                          <span className="mono" style={{ fontWeight: 600, fontSize: '0.8125rem' }}>
                            #{msg.thread_seq}
                          </span>
                          <span className="mono" style={{ fontSize: '0.875rem' }}>
                            {msg.from_addr} -&gt; {msg.to_addr}
                          </span>
                        </div>
                        <span className="help-text mono">{formatTime(msg.received_at)}</span>
                      </div>

                      <div className="row">
                        <TrustBadge tier={msg.trust_tier} />
                        <TaintBadge tainted={msg.tainted} />
                        <LaneBadge lane={msg.lane} />
                        <StateBadge state={state.state} />
                        {msg.handler_name && (
                          <span className="badge">handler:{msg.handler_name}</span>
                        )}
                      </div>

                      {msg.subject && (
                        <div style={{ fontWeight: 600, fontSize: '0.9375rem' }}>
                          {msg.subject}
                        </div>
                      )}

                      {msg.body && <p className="message-body">{msg.body}</p>}

                      {msg.structured_json && (
                        <pre className="code-block">
                          {(() => {
                            try {
                              return JSON.stringify(JSON.parse(msg.structured_json), null, 2);
                            } catch {
                              return msg.structured_json;
                            }
                          })()}
                        </pre>
                      )}

                      <div className="row-between" style={{ fontSize: '0.75rem', color: 'var(--ink-muted)' }}>
                        <span className="mono">
                          msg: {msg.id} · hops: {msg.hop_count}
                          {state.claimed_by ? ` · leased by ${state.claimed_by}` : ''}
                        </span>
                        <button
                          type="button"
                          className="btn-link"
                          onClick={() => onInspectTrace(msg.trace_id)}
                        >
                          Trace {msg.trace_id}
                        </button>
                      </div>
                    </article>
                  ))}
                </div>
              </>
            )}
          </div>
        </div>
      )}
    </section>
  );
}
