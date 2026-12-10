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

export class ApiError extends Error {
  readonly status: number;

  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

function normalizeBaseUrl(raw: string): string {
  return raw.trim().replace(/\/+$/, '');
}

export class ApoControlClient {
  private readonly baseUrl: string;
  private readonly token: string;

  constructor(cfg: ConnectionConfig) {
    this.baseUrl = normalizeBaseUrl(cfg.baseUrl);
    this.token = cfg.token.trim();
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
      throw new ApiError(resp.status, detail);
    }

    return (await resp.json()) as T;
  }

  getStatus(): Promise<ControlStatus> {
    return this.requestJson<ControlStatus>('/v1/control/status');
  }

  async getOpenApiYaml(): Promise<string> {
    const resp = await fetch(this.url('/v1/control/openapi.yaml'), {
      headers: {
        Authorization: `Bearer ${this.token}`,
      },
    });
    if (!resp.ok) {
      throw new ApiError(resp.status, `Failed to fetch OpenAPI spec (${resp.status})`);
    }
    return resp.text();
  }

  async listThreads(limit = 50): Promise<ThreadSummary[]> {
    const data = await this.requestJson<{ threads: ThreadSummary[] }>(
      `/v1/control/threads?limit=${encodeURIComponent(String(limit))}`,
    );
    return data.threads;
  }

  getThread(threadId: string): Promise<ThreadDetail> {
    return this.requestJson<ThreadDetail>(
      `/v1/control/threads/${encodeURIComponent(threadId)}`,
    );
  }

  async listApprovals(status?: string): Promise<ApprovalWithMessage[]> {
    const qs =
      status && status !== 'all'
        ? `?status=${encodeURIComponent(status)}`
        : '';
    const data = await this.requestJson<{ approvals: ApprovalWithMessage[] }>(
      `/v1/control/approvals${qs}`,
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

  listPeers(): Promise<{ peers: ControlPeerInfo[]; hosts: Host[] }> {
    return this.requestJson<{ peers: ControlPeerInfo[]; hosts: Host[] }>(
      '/v1/control/peers',
    );
  }

  listContacts(): Promise<{
    contacts: ControlContactInfo[];
    fast_lane_handlers: string[];
  }> {
    return this.requestJson<{
      contacts: ControlContactInfo[];
      fast_lane_handlers: string[];
    }>('/v1/control/contacts');
  }

  async listOutbox(status?: string): Promise<OutboxItem[]> {
    const qs =
      status && status !== 'all'
        ? `?status=${encodeURIComponent(status)}`
        : '';
    const data = await this.requestJson<{ outbox: OutboxItem[] }>(
      `/v1/control/outbox${qs}`,
    );
    return data.outbox;
  }

  async listHalts(): Promise<Halt[]> {
    const data = await this.requestJson<{ halts: Halt[] }>('/v1/control/halts');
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

  async listAuditEvents(filters: {
    event_type?: string;
    actor?: string;
    trace_id?: string;
    limit?: number;
  }): Promise<AuditEvent[]> {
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
    );
    return data.events;
  }

  verifyAudit(source: 'all' | 'local' | 'mirror' = 'all'): Promise<AuditVerifyReport> {
    return this.requestJson<AuditVerifyReport>(
      `/v1/control/audit/verify?source=${encodeURIComponent(source)}`,
    );
  }

  getTrace(traceOrMsgId: string): Promise<TraceDetail> {
    return this.requestJson<TraceDetail>(
      `/v1/control/traces/${encodeURIComponent(traceOrMsgId.trim())}`,
    );
  }

  /**
   * Header-authenticated SSE subscriber (`Authorization: Bearer <token>`) with `Last-Event-ID`
   * cursor tracking and exponential reconnect. Never leaks bearer tokens into query strings.
   */
  subscribeEvents(handlers: {
    onEvent: (eventName: string, event: StreamEvent | null, rawData: string) => void;
    onStateChange: (state: 'connecting' | 'live' | 'reconnecting' | 'error') => void;
    onAuthError?: (status: number) => void;
  }): () => void {
    const controller = new AbortController();
    let lastEventId = 0;
    let stopped = false;

    const run = async () => {
      let backoffMs = 800;
      while (!stopped) {
        handlers.onStateChange(lastEventId > 0 ? 'reconnecting' : 'connecting');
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
            handlers.onStateChange('error');
            handlers.onAuthError?.(resp.status);
            return;
          }
          if (!resp.ok || !resp.body) {
            throw new Error(`SSE HTTP ${resp.status}`);
          }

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
            if (eventId) {
              const parsedId = Number(eventId);
              if (Number.isFinite(parsedId) && parsedId > lastEventId) {
                lastEventId = parsedId;
              }
            }
            let parsed: StreamEvent | null = null;
            try {
              parsed = JSON.parse(rawData) as StreamEvent;
              if (parsed && typeof parsed.event_seq === 'number' && parsed.event_seq > lastEventId) {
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

          while (!stopped) {
            const { value, done } = await reader.read();
            if (done) {
              break;
            }
            buffer += decoder.decode(value, { stream: true });
            let newlineIdx = buffer.indexOf('\n');
            while (newlineIdx !== -1) {
              const line = buffer.slice(0, newlineIdx).replace(/\r$/, '');
              buffer = buffer.slice(newlineIdx + 1);
              if (line === '') {
                flushFrame();
              } else if (line.startsWith(':')) {
                // SSE keepalive comment
              } else if (line.startsWith('event:')) {
                eventName = line.slice(6).trim();
              } else if (line.startsWith('id:')) {
                eventId = line.slice(3).trim();
              } else if (line.startsWith('data:')) {
                dataLines.push(line.slice(5).trimStart());
              }
              newlineIdx = buffer.indexOf('\n');
            }
          }
        } catch (err) {
          if (stopped || (err instanceof DOMException && err.name === 'AbortError')) {
            return;
          }
          handlers.onStateChange('reconnecting');
        }

        if (!stopped) {
          await new Promise((resolve) => setTimeout(resolve, backoffMs));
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
