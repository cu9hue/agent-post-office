import type {
  Approval,
  ApprovalActionResponse,
  ApprovalWithMessage,
  AuditEvent,
  AuditVerifyReport,
  ControlContactInfo,
  ControlPeerInfo,
  ControlStatus,
  Halt,
  Host,
  OutboxItem,
  StreamEvent,
  ThreadDetail,
  ThreadSummary,
  TraceDetail,
} from './types';

export interface ConnectionConfig {
  baseUrl: string;
  token: string;
}

export interface ClientOptions {
  onAuthError?: (status: number, message: string) => void;
}

export class ApiError extends Error {
  readonly status: number;

  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

export function isAbortError(err: unknown): boolean {
  return err instanceof DOMException && err.name === 'AbortError';
}

function normalizeBaseUrl(raw: string): string {
  return raw.trim().replace(/\/+$/, '');
}

function abortableSleep(ms: number, signal: AbortSignal): Promise<void> {
  if (signal.aborted) {
    return Promise.resolve();
  }
  return new Promise((resolve) => {
    const onAbort = () => {
      clearTimeout(timer);
      resolve();
    };
    const timer = setTimeout(() => {
      signal.removeEventListener('abort', onAbort);
      resolve();
    }, ms);
    signal.addEventListener('abort', onAbort, { once: true });
  });
}

export class ApoControlClient {
  private readonly baseUrl: string;
  private readonly token: string;
  private readonly onAuthError?: (status: number, message: string) => void;

  constructor(cfg: ConnectionConfig, options?: ClientOptions) {
    this.baseUrl = normalizeBaseUrl(cfg.baseUrl);
    this.token = cfg.token.trim();
    this.onAuthError = options?.onAuthError;
  }

  private url(path: string): string {
    return `${this.baseUrl}${path}`;
  }

  private async requestJson<T>(
    path: string,
    init: RequestInit = {},
  ): Promise<T> {
    const headers = new Headers(init.headers);
    headers.set('Authorization', `Bearer ${this.token}`);
    if (init.body && !headers.has('Content-Type')) {
      headers.set('Content-Type', 'application/json');
    }

    const resp = await fetch(this.url(path), {
      ...init,
      headers,
    });

    if (!resp.ok) {
      let detail = `HTTP ${resp.status}`;
      try {
        const errBody = (await resp.json()) as { error?: string };
        if (errBody.error) {
          detail = errBody.error;
        }
      } catch {
        // Ignore non-JSON error bodies
      }
      if (resp.status === 401 || resp.status === 403) {
        this.onAuthError?.(resp.status, detail);
      }
      throw new ApiError(resp.status, detail);
    }

    return (await resp.json()) as T;
  }

  getStatus(signal?: AbortSignal): Promise<ControlStatus> {
    return this.requestJson<ControlStatus>('/v1/control/status', { signal });
  }

  async getOpenApiYaml(signal?: AbortSignal): Promise<string> {
    const resp = await fetch(this.url('/v1/control/openapi.yaml'), {
      headers: {
        Authorization: `Bearer ${this.token}`,
      },
      signal,
    });
    if (!resp.ok) {
      const detail = `Failed to fetch OpenAPI spec (${resp.status})`;
      if (resp.status === 401 || resp.status === 403) {
        this.onAuthError?.(resp.status, detail);
      }
      throw new ApiError(resp.status, detail);
    }
    return resp.text();
  }

  async listThreads(limit = 50, signal?: AbortSignal): Promise<ThreadSummary[]> {
    const data = await this.requestJson<{ threads: ThreadSummary[] }>(
      `/v1/control/threads?limit=${encodeURIComponent(String(limit))}`,
      { signal },
    );
    return data.threads;
  }

  getThread(threadId: string, signal?: AbortSignal): Promise<ThreadDetail> {
    return this.requestJson<ThreadDetail>(
      `/v1/control/threads/${encodeURIComponent(threadId)}`,
      { signal },
    );
  }

  async listApprovals(
    status?: string,
    signal?: AbortSignal,
  ): Promise<ApprovalWithMessage[]> {
    const qs =
      status && status !== 'all'
        ? `?status=${encodeURIComponent(status)}`
        : '';
    const data = await this.requestJson<{ approvals: ApprovalWithMessage[] }>(
      `/v1/control/approvals${qs}`,
      { signal },
    );
    return data.approvals;
  }

  approve(
    approvalId: string,
    payload: { reply?: string; note?: string },
  ): Promise<ApprovalActionResponse> {
    return this.requestJson<ApprovalActionResponse>(
      `/v1/control/approvals/${encodeURIComponent(approvalId)}/approve`,
      {
        method: 'POST',
        body: JSON.stringify(payload),
      },
    );
  }

  async reject(approvalId: string, note?: string): Promise<Approval> {
    const data = await this.requestJson<{ approval: Approval }>(
      `/v1/control/approvals/${encodeURIComponent(approvalId)}/reject`,
      {
        method: 'POST',
        body: JSON.stringify({ note: note || undefined }),
      },
    );
    return data.approval;
  }

  listPeers(signal?: AbortSignal): Promise<{ peers: ControlPeerInfo[]; hosts: Host[] }> {
    return this.requestJson<{ peers: ControlPeerInfo[]; hosts: Host[] }>(
      '/v1/control/peers',
      { signal },
    );
  }

  listContacts(signal?: AbortSignal): Promise<{
    contacts: ControlContactInfo[];
    fast_lane_handlers: string[];
  }> {
    return this.requestJson<{
      contacts: ControlContactInfo[];
      fast_lane_handlers: string[];
    }>('/v1/control/contacts', { signal });
  }

  async listOutbox(status?: string, signal?: AbortSignal): Promise<OutboxItem[]> {
    const qs =
      status && status !== 'all'
        ? `?status=${encodeURIComponent(status)}`
        : '';
    const data = await this.requestJson<{ outbox: OutboxItem[] }>(
      `/v1/control/outbox${qs}`,
      { signal },
    );
    return data.outbox;
  }

  async listHalts(signal?: AbortSignal): Promise<Halt[]> {
    const data = await this.requestJson<{ halts: Halt[] }>('/v1/control/halts', {
      signal,
    });
    return data.halts;
  }

  halt(scope: string, reason: string): Promise<Halt> {
    return this.requestJson<Halt>('/v1/control/halt', {
      method: 'POST',
      body: JSON.stringify({ scope, reason }),
    });
  }

  resume(scope: string): Promise<{ scope: string; removed: boolean }> {
    return this.requestJson<{ scope: string; removed: boolean }>(
      '/v1/control/resume',
      {
        method: 'POST',
        body: JSON.stringify({ scope }),
      },
    );
  }

  async listAuditEvents(
    filters: {
      event_type?: string;
      actor?: string;
      trace_id?: string;
      limit?: number;
    },
    signal?: AbortSignal,
  ): Promise<AuditEvent[]> {
    const params = new URLSearchParams();
    if (filters.event_type?.trim()) {
      params.set('event_type', filters.event_type.trim());
    }
    if (filters.actor?.trim()) {
      params.set('actor', filters.actor.trim());
    }
    if (filters.trace_id?.trim()) {
      params.set('trace_id', filters.trace_id.trim());
    }
    if (filters.limit) {
      params.set('limit', String(filters.limit));
    }
    const qs = params.toString() ? `?${params.toString()}` : '';
    const data = await this.requestJson<{ events: AuditEvent[] }>(
      `/v1/control/audit${qs}`,
      { signal },
    );
    return data.events;
  }

  verifyAudit(
    source: 'all' | 'local' | 'mirror' = 'all',
    signal?: AbortSignal,
  ): Promise<AuditVerifyReport> {
    return this.requestJson<AuditVerifyReport>(
      `/v1/control/audit/verify?source=${encodeURIComponent(source)}`,
      { signal },
    );
  }

  getTrace(traceOrMsgId: string, signal?: AbortSignal): Promise<TraceDetail> {
    return this.requestJson<TraceDetail>(
      `/v1/control/traces/${encodeURIComponent(traceOrMsgId.trim())}`,
      { signal },
    );
  }

  /**
   * Header-authenticated SSE subscriber (`Authorization: Bearer <token>`) with `Last-Event-ID`
   * cursor tracking, explicit `resync_required` handling, and cancellable exponential reconnect.
   * Never leaks bearer tokens into query strings.
   */
  subscribeEvents(handlers: {
    initialLastEventId?: number;
    onCursorReset?: (seq: number) => void;
    onEvent: (eventName: string, event: StreamEvent | null, rawData: string) => void;
    onStateChange: (state: 'connecting' | 'live' | 'reconnecting' | 'error') => void;
    onAuthError?: (status: number, message: string) => void;
  }): () => void {
    const controller = new AbortController();
    let lastEventId = Math.max(0, handlers.initialLastEventId ?? 0);
    let hasConnectedOnce = false;
    let stopped = false;

    const run = async () => {
      let backoffMs = 800;
      while (!stopped) {
        handlers.onStateChange(hasConnectedOnce ? 'reconnecting' : 'connecting');
        try {
          const headers: Record<string, string> = {
            Authorization: `Bearer ${this.token}`,
            Accept: 'text/event-stream',
          };
          if (lastEventId > 0) {
            headers['Last-Event-ID'] = String(lastEventId);
          }

          const resp = await fetch(this.url('/v1/control/events'), {
            headers,
            signal: controller.signal,
          });

          if (resp.status === 401 || resp.status === 403) {
            const detail = `SSE authentication failed (HTTP ${resp.status})`;
            handlers.onStateChange('error');
            this.onAuthError?.(resp.status, detail);
            handlers.onAuthError?.(resp.status, detail);
            return;
          }
          if (!resp.ok || !resp.body) {
            throw new Error(`SSE HTTP ${resp.status}`);
          }

          hasConnectedOnce = true;
          handlers.onStateChange('live');
          backoffMs = 800;

          const reader = resp.body.getReader();
          const decoder = new TextDecoder();
          let buffer = '';
          let eventName = 'message';
          let eventId: string | null = null;
          let dataLines: string[] = [];

          const flushFrame = () => {
            if (dataLines.length === 0) {
              eventName = 'message';
              eventId = null;
              return;
            }
            const rawData = dataLines.join('\n');
            if (eventId !== null && eventId !== '') {
              const parsedId = Number(eventId);
              if (Number.isFinite(parsedId) && parsedId > lastEventId) {
                lastEventId = parsedId;
              }
            }

            if (eventName === 'resync_required') {
              try {
                const payload = JSON.parse(rawData) as {
                  reset_event_seq?: number;
                  min_retained_event_seq?: number;
                  last_sent_seq?: number;
                };
                if (
                  typeof payload.reset_event_seq === 'number' &&
                  Number.isSafeInteger(payload.reset_event_seq) &&
                  payload.reset_event_seq >= 0 &&
                  payload.reset_event_seq < lastEventId
                ) {
                  lastEventId = payload.reset_event_seq;
                  handlers.onCursorReset?.(lastEventId);
                } else if (typeof payload.min_retained_event_seq === 'number') {
                  lastEventId = Math.max(
                    lastEventId,
                    Math.max(0, payload.min_retained_event_seq - 1),
                  );
                } else if (typeof payload.last_sent_seq === 'number') {
                  lastEventId = Math.max(
                    lastEventId,
                    Math.max(0, payload.last_sent_seq),
                  );
                }
              } catch {
                // Ignore malformed resync payload
              }
              handlers.onEvent(eventName, null, rawData);
              eventName = 'message';
              eventId = null;
              dataLines = [];
              return;
            }

            let parsed: StreamEvent | null = null;
            try {
              parsed = JSON.parse(rawData) as StreamEvent;
              if (
                parsed &&
                typeof parsed.event_seq === 'number' &&
                parsed.event_seq > lastEventId
              ) {
                lastEventId = parsed.event_seq;
              }
            } catch {
              parsed = null;
            }
            handlers.onEvent(eventName, parsed, rawData);
            eventName = 'message';
            eventId = null;
            dataLines = [];
          };

          const processLine = (rawLine: string) => {
            const line = rawLine.replace(/\r$/, '');
            if (line === '') {
              flushFrame();
            } else if (line.startsWith(':')) {
              // SSE keepalive comment
            } else if (line.startsWith('event:')) {
              eventName = line.slice(6).replace(/^ /, '');
            } else if (line.startsWith('id:')) {
              eventId = line.slice(3).replace(/^ /, '');
            } else if (line.startsWith('data:')) {
              // Per WHATWG SSE spec: strip at most one single leading U+0020 space.
              dataLines.push(line.slice(5).replace(/^ /, ''));
            }
          };

          while (!stopped) {
            const { value, done } = await reader.read();
            if (done) {
              buffer += decoder.decode();
              if (buffer.length > 0) {
                const trailingLines = buffer.split('\n');
                buffer = '';
                for (const trailingLine of trailingLines) {
                  processLine(trailingLine);
                }
              }
              if (dataLines.length > 0) {
                flushFrame();
              }
              break;
            }
            buffer += decoder.decode(value, { stream: true });
            let newlineIdx = buffer.indexOf('\n');
            while (newlineIdx !== -1) {
              const line = buffer.slice(0, newlineIdx);
              buffer = buffer.slice(newlineIdx + 1);
              processLine(line);
              newlineIdx = buffer.indexOf('\n');
            }
          }
        } catch (err) {
          if (stopped || isAbortError(err)) {
            return;
          }
          handlers.onStateChange('reconnecting');
        }

        if (!stopped) {
          await abortableSleep(backoffMs, controller.signal);
          backoffMs = Math.min(backoffMs * 2, 10_000);
        }
      }
    };

    void run();

    return () => {
      stopped = true;
      controller.abort();
    };
  }
}
