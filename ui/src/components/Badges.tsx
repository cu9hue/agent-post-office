export function TrustBadge({ tier }: { tier: string }) {
  const norm = tier.toLowerCase();
  if (norm === 'self') {
    return <span className="badge badge-self">SELF</span>;
  }
  if (norm === 'org_peer') {
    return <span className="badge badge-peer">ORG_PEER</span>;
  }
  if (norm === 'org_peer_human') {
    return <span className="badge badge-human">ORG_PEER_HUMAN</span>;
  }
  return <span className="badge">{tier.toUpperCase()}</span>;
}

export function TaintBadge({ tainted }: { tainted: boolean }) {
  if (!tainted) {
    return null;
  }
  return <span className="badge badge-tainted">TAINTED</span>;
}

export function LaneBadge({ lane }: { lane: string }) {
  const norm = lane.toLowerCase();
  const cls =
    norm === 'fast_lane'
      ? 'badge badge-peer'
      : norm === 'zero_install'
        ? 'badge badge-human'
        : 'badge';
  return <span className={cls}>{lane.replace(/_/g, ' ')}</span>;
}

export function StateBadge({ state }: { state: string }) {
  const norm = state.toLowerCase();
  let cls = 'badge';
  if (norm === 'completed' || norm === 'delivered' || norm === 'approved' || norm === 'closed') {
    cls = 'badge badge-self';
  } else if (norm === 'pending_approval' || norm === 'pending' || norm === 'half_open' || norm === 'in_progress') {
    cls = 'badge badge-human';
  } else if (norm === 'rejected' || norm === 'expired' || norm === 'dlq' || norm === 'open') {
    cls = 'badge badge-tainted';
  }
  return <span className={cls}>{state.replace(/_/g, ' ')}</span>;
}

export function formatTokens(n: number): string {
  return new Intl.NumberFormat('en-US').format(n);
}

export function formatUsd(cost: number): string {
  if (cost === 0) {
    return '$0.00';
  }
  if (cost < 0.01) {
    return `$${cost.toFixed(6)}`;
  }
  return `$${cost.toFixed(4)}`;
}

export function formatTime(iso: string | null | undefined): string {
  if (!iso) {
    return '-';
  }
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) {
    return iso;
  }
  return d.toISOString().replace('T', ' ').replace(/\.\d+Z$/, ' UTC');
}

export function shortHash(hash: string, len = 12): string {
  if (hash.length <= len) {
    return hash;
  }
  return `${hash.slice(0, len)}...`;
}
