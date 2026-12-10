import { useCallback, useEffect, useRef, useState } from 'react';
import { isAbortError, type ApoControlClient } from '../api';
import type { ApprovalActionResponse, ApprovalWithMessage } from '../types';
import {
  formatTime,
  LaneBadge,
  StateBadge,
  TaintBadge,
  TrustBadge,
} from './Badges';

interface ApprovalsViewProps {
  client: ApoControlClient;
  refreshNonce: number;
  onPendingCountChange: (count: number) => void;
  onInspectTrace: (traceId: string) => void;
}

const MODE_LABELS: Record<string, string> = {
  human_qa: 'Human Q&A (Zero-LLM Answer)',
  proposal_exec: 'Deterministic Proposal Execution',
  tier0_mint: 'Tier 0 Zero-Install Link Mint',
  reply_release: 'Tainted Thread Outbound Reply Release',
};

function formatProposalJson(raw: string | null): string {
  if (!raw) {
    return '{}';
  }
  try {
    return JSON.stringify(JSON.parse(raw), null, 2);
  } catch {
    return raw;
  }
}

export function ApprovalsView({
  client,
  refreshNonce,
  onPendingCountChange,
  onInspectTrace,
}: ApprovalsViewProps) {
  const [statusFilter, setStatusFilter] = useState<string>('pending');
  const [items, setItems] = useState<ApprovalWithMessage[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [replyDrafts, setReplyDrafts] = useState<Record<string, string>>({});
  const [noteDrafts, setNoteDrafts] = useState<Record<string, string>>({});
  const [busyIds, setBusyIds] = useState<Set<string>>(() => new Set());
  const busyIdsRef = useRef<Set<string>>(new Set());
  const loadReqIdRef = useRef(0);
  const loadAbortRef = useRef<AbortController | null>(null);
  const [lastOutcome, setLastOutcome] = useState<{
    kind: 'approved' | 'rejected';
    approvalId: string;
    detail: ApprovalActionResponse | null;
  } | null>(null);

  const loadApprovals = useCallback(async () => {
    loadAbortRef.current?.abort();
    const controller = new AbortController();
    loadAbortRef.current = controller;
    const reqId = ++loadReqIdRef.current;

    try {
      setError(null);
      const list = await client.listApprovals(statusFilter, controller.signal);
      if (reqId !== loadReqIdRef.current || controller.signal.aborted) {
        return;
      }
      setItems(list);
      if (statusFilter === 'pending') {
        onPendingCountChange(list.length);
      } else {
        const pending = await client.listApprovals('pending', controller.signal);
        if (reqId !== loadReqIdRef.current || controller.signal.aborted) {
          return;
        }
        onPendingCountChange(pending.length);
      }
    } catch (err) {
      if (reqId !== loadReqIdRef.current || isAbortError(err)) {
        return;
      }
      setError(err instanceof Error ? err.message : 'Failed to load approvals');
    } finally {
      if (reqId === loadReqIdRef.current) {
        setLoading(false);
      }
    }
  }, [client, statusFilter, onPendingCountChange]);

  useEffect(() => {
    void loadApprovals();
    return () => {
      loadAbortRef.current?.abort();
    };
  }, [loadApprovals, refreshNonce]);

  const handleApprove = async (item: ApprovalWithMessage) => {
    const id = item.approval.approval_id;
    if (busyIdsRef.current.has(id)) {
      return;
    }
    const reply = (replyDrafts[id] || '').trim();
    const note = (noteDrafts[id] || '').trim();
    if (item.approval.mode === 'human_qa' && !reply) {
      setError('A direct human reply is required to approve a human_qa request.');
      return;
    }

    busyIdsRef.current.add(id);
    setBusyIds(new Set(busyIdsRef.current));
    setError(null);
    try {
      const res = await client.approve(id, {
        reply: item.approval.mode === 'human_qa' ? reply : undefined,
        note: note || undefined,
      });
      setLastOutcome({ kind: 'approved', approvalId: id, detail: res });
      await loadApprovals();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Approval request failed');
    } finally {
      busyIdsRef.current.delete(id);
      setBusyIds(new Set(busyIdsRef.current));
    }
  };

  const handleReject = async (approvalId: string) => {
    if (busyIdsRef.current.has(approvalId)) {
      return;
    }
    const note = (noteDrafts[approvalId] || '').trim();
    busyIdsRef.current.add(approvalId);
    setBusyIds(new Set(busyIdsRef.current));
    setError(null);
    try {
      await client.reject(approvalId, note || undefined);
      setLastOutcome({ kind: 'rejected', approvalId, detail: null });
      await loadApprovals();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Reject request failed');
    } finally {
      busyIdsRef.current.delete(approvalId);
      setBusyIds(new Set(busyIdsRef.current));
    }
  };

  return (
    <section aria-labelledby="approvals-heading" className="stack-md">
      <div className="row-between">
        <div>
          <h2 id="approvals-heading" className="sheet-title">
            Approvals Queue
          </h2>
          <p className="sheet-subtitle">
            Review and decide human Q&amp;A, hashed action proposals, Tier 0 link mints, and tainted reply releases.
          </p>
        </div>

        <div className="row">
          <div className="field" style={{ flexDirection: 'row', alignItems: 'center' }}>
            <label htmlFor="approval-status-filter">Status</label>
            <select
              id="approval-status-filter"
              className="select"
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value)}
            >
              <option value="pending">Pending</option>
              <option value="approved">Approved</option>
              <option value="rejected">Rejected</option>
              <option value="expired">Expired</option>
              <option value="all">All</option>
            </select>
          </div>
          <button type="button" className="btn" onClick={() => void loadApprovals()}>
            Refresh
          </button>
        </div>
      </div>

      {error && (
        <div className="alert alert-error" role="alert">
          {error}
        </div>
      )}

      {lastOutcome && (
        <div className="alert alert-success stack-sm" role="status" aria-live="polite">
          <div>
            <strong>
              {lastOutcome.kind === 'approved' ? 'Approved' : 'Rejected'}
            </strong>{' '}
            <code className="mono">{lastOutcome.approvalId}</code>
          </div>
          {lastOutcome.detail?.reply_url && (
            <div>
              Tier 0 Reply Link:{' '}
              <code className="mono">{lastOutcome.detail.reply_url}</code>
            </div>
          )}
          {lastOutcome.detail?.outbox_id && (
            <div>
              Queued Outbox ID:{' '}
              <code className="mono">{lastOutcome.detail.outbox_id}</code>
            </div>
          )}
          {lastOutcome.detail?.proposal_result !== undefined && (
            <pre className="code-block">
              {JSON.stringify(lastOutcome.detail.proposal_result, null, 2)}
            </pre>
          )}
        </div>
      )}

      {loading ? (
        <div className="empty-state" role="status">
          Loading approvals...
        </div>
      ) : items.length === 0 ? (
        <div className="empty-state">
          No {statusFilter === 'all' ? '' : `${statusFilter} `}approvals right now.
        </div>
      ) : (
        <div className="stack-md">
          {items.map((item) => {
            const { approval: apr, message: msg } = item;
            const isPending = apr.decision === 'pending';
            const isBusy = busyIds.has(apr.approval_id);
            const replyId = `reply-${apr.approval_id}`;
            const noteId = `note-${apr.approval_id}`;

            return (
              <article
                key={apr.approval_id}
                className={`approval-card${isPending ? ' pending' : ''}`}
              >
                <div className="row-between">
                  <div className="row">
                    <span className="badge badge-human">
                      {MODE_LABELS[apr.mode] || apr.mode}
                    </span>
                    <StateBadge state={apr.decision} />
                    {apr.mode === 'proposal_exec' && (
                      <span className="badge">exec:{apr.exec_state}</span>
                    )}
                    <TrustBadge tier={msg.trust_tier} />
                    <TaintBadge tainted={msg.tainted} />
                    <LaneBadge lane={msg.lane} />
                  </div>
                  <span className="help-text mono">
                    Expires {formatTime(apr.expires_at)}
                  </span>
                </div>

                <div className="row-between" style={{ fontSize: '0.875rem' }}>
                  <span className="mono">
                    {msg.from_addr} -&gt; {msg.to_addr}
                  </span>
                  <div className="row">
                    <span className="help-text mono">{apr.approval_id}</span>
                    <button
                      type="button"
                      className="btn-link"
                      onClick={() => onInspectTrace(msg.trace_id)}
                    >
                      Trace {msg.trace_id}
                    </button>
                  </div>
                </div>

                {msg.subject && (
                  <div style={{ fontWeight: 600 }}>{msg.subject}</div>
                )}

                {msg.body && <p className="message-body">{msg.body}</p>}

                {apr.mode === 'proposal_exec' && (
                  <div className="stack-sm">
                    <div className="help-text mono">
                      Immutable proposal_hash:{' '}
                      <strong>{apr.proposal_hash || '(none)'}</strong>
                    </div>
                    <pre className="code-block">
                      {formatProposalJson(apr.proposal_json)}
                    </pre>
                  </div>
                )}

                {isPending ? (
                  <div className="stack-sm" style={{ paddingTop: '0.5rem', borderTop: '1px solid var(--rule-subtle)' }}>
                    {apr.mode === 'human_qa' && (
                      <div className="field">
                        <label htmlFor={replyId}>
                          Direct Human Answer (sent verbatim without LLM){' '}
                          <span aria-hidden="true">*</span>
                        </label>
                        <textarea
                          id={replyId}
                          className="textarea"
                          value={replyDrafts[apr.approval_id] || ''}
                          onChange={(e) =>
                            setReplyDrafts((prev) => ({
                              ...prev,
                              [apr.approval_id]: e.target.value,
                            }))
                          }
                          placeholder="Type your direct answer to send back..."
                          required
                          aria-required="true"
                        />
                      </div>
                    )}

                    <div className="field">
                      <label htmlFor={noteId}>Operator Note (optional)</label>
                      <input
                        id={noteId}
                        type="text"
                        className="input"
                        value={noteDrafts[apr.approval_id] || ''}
                        onChange={(e) =>
                          setNoteDrafts((prev) => ({
                            ...prev,
                            [apr.approval_id]: e.target.value,
                          }))
                        }
                        placeholder="Audit note or rejection reason"
                      />
                    </div>

                    <div className="row">
                      <button
                        type="button"
                        className="btn btn-primary"
                        disabled={isBusy}
                        onClick={() => void handleApprove(item)}
                      >
                        {isBusy
                          ? 'Processing...'
                          : apr.mode === 'proposal_exec'
                            ? 'Approve & Execute Proposal'
                            : apr.mode === 'tier0_mint'
                              ? 'Approve & Mint Reply Link'
                              : apr.mode === 'reply_release'
                                ? 'Approve & Release Reply'
                                : 'Approve & Send Answer'}
                      </button>
                      <button
                        type="button"
                        className="btn btn-danger"
                        disabled={isBusy}
                        onClick={() => void handleReject(apr.approval_id)}
                      >
                        Reject
                      </button>
                    </div>
                  </div>
                ) : (
                  <div className="help-text mono">
                    Decided by {apr.decided_by || '-'} at {formatTime(apr.decided_at)}
                    {apr.note ? ` · note: ${apr.note}` : ''}
                  </div>
                )}
              </article>
            );
          })}
        </div>
      )}
    </section>
  );
}
