export function fmtBytes(bytes: number): string {
  if (!bytes || bytes <= 0) return '—';
  const gi = 1024 ** 3;
  const ti = 1024 ** 4;
  if (bytes >= ti) return `${(bytes / ti).toFixed(1)} TB`;
  if (bytes >= gi) return `${Math.round(bytes / gi)} GB`;
  return `${Math.round(bytes / (1024 ** 2))} MB`;
}

export function fmtUptime(sec: number): string {
  if (!sec || sec <= 0) return '—';
  const d = Math.floor(sec / 86400);
  const h = Math.floor((sec % 86400) / 3600);
  const m = Math.floor((sec % 3600) / 60);
  if (d > 0) return `${d}d ${h}h`;
  if (h > 0) return `${h}h ${m}m`;
  return `${m}m`;
}

export function relTime(iso?: string): string {
  if (!iso) return '—';
  const t = Date.parse(iso);
  if (Number.isNaN(t)) return iso.slice(0, 10);
  const diff = Date.now() - t;
  if (diff < 60_000) return 'just now';
  if (diff < 3_600_000) return `${Math.floor(diff / 60_000)}m ago`;
  if (diff < 86_400_000) return `${(diff / 3_600_000).toFixed(1)}h ago`;
  return `${Math.floor(diff / 86_400_000)}d ago`;
}

export function shortUser(u?: string): string {
  if (!u) return '—';
  const idx = u.lastIndexOf('\\');
  const name = u.slice(idx + 1);
  const at = name.indexOf('@');
  return at > 0 ? name.slice(0, at) : name || '—';
}

export function platLabel(p?: string): string {
  switch ((p || '').toLowerCase()) {
    case 'windows': return 'Windows';
    case 'linux': return 'Linux';
    case 'macos': return 'macOS';
    case '':
    case 'all': return 'All';
    default: return p || '';
  }
}

export function cmpIP(a: string, b: string): number {
  const parse = (s: string) => {
    const clean = s.split('/')[0].trim();
    const parts = clean.split('.');
    if (parts.length !== 4) return null;
    const nums = parts.map(Number);
    if (nums.some((n) => Number.isNaN(n) || n < 0 || n > 255)) return null;
    return nums;
  };
  const pa = parse(a);
  const pb = parse(b);
  if (pa && pb) {
    for (let i = 0; i < 4; i++) {
      if (pa[i] !== pb[i]) return pa[i] - pb[i];
    }
    return 0;
  }
  if (pa) return -1;
  if (pb) return 1;
  return a.localeCompare(b);
}

export const FLAG_META: Record<string, { label: string; short: string; sev: 'bad' | 'warn'; hint: string }> = {
  eol: { label: 'End-of-life OS', short: 'EOL', sev: 'bad', hint: 'Lifecycle rule match' },
  sb: { label: 'Secure Boot off', short: 'No SB', sev: 'warn', hint: 'Disabled in firmware' },
  kb: { label: 'Stale updates', short: 'Updates', sev: 'warn', hint: 'Over 90 days or unknown' },
  disk: { label: 'Low disk space', short: 'Disk', sev: 'warn', hint: 'Under 15% free' },
  clock: { label: 'Clock drift', short: 'Clock', sev: 'warn', hint: 'Over 1 min or unsynced' },
  retired_reporting: { label: 'Retired reporting', short: 'Retired+', sev: 'warn', hint: 'Seen within 7 days' },
};

export function collectionTitle(col: string): string {
  const map: Record<string, string> = {
    all: 'All Devices',
    active: 'Active Devices',
    stale: 'Stale (>7d)',
    missing: 'Missing (>30d)',
    overdue: 'Stale / Missing',
    retired: 'Retired Devices',
    'att:any': 'Needs Attention',
    'att:eol': 'EOL OS Build',
    'att:sb': 'Secure Boot Off',
    'att:kb': 'Stale Updates',
    'att:disk': 'Low Disk (<15%)',
    'att:clock': 'Clock Drift',
    'att:retired_reporting': 'Retired Reporting',
    'role:desktop': 'Desktops',
    'role:server': 'Servers',
    'role:appliance': 'Appliances',
    'role:lab': 'Labs',
  };
  if (map[col]) return map[col];
  if (col.startsWith('os:')) return col.slice(3);
  if (col.startsWith('plat:')) return platLabel(col.slice(5));
  if (col.startsWith('bldg:')) return col.slice(5);
  return 'Devices';
}

export function matchCollection(d: {
  status: string;
  retired: boolean;
  retiredReporting: boolean;
  role: string;
  isEol: boolean;
  secureBoot: boolean | null;
  staleKb: boolean;
  lowDisk: boolean;
  clockDrift: boolean;
  osLabel: string;
  platform: string;
  building: string;
}, col: string): boolean {
  if (!col || col === 'all') return true;
  if (col === 'active') return d.status === 'active';
  if (col === 'stale') return d.status === 'stale';
  if (col === 'missing') return d.status === 'missing';
  if (col === 'overdue') return d.status === 'stale' || d.status === 'missing';
  if (col === 'retired') return d.retired;
  if (col === 'role:desktop') return !d.retired && d.role === 'desktop';
  if (col === 'role:server') return !d.retired && d.role === 'server';
  if (col === 'role:appliance') return !d.retired && d.role === 'appliance';
  if (col === 'role:lab') return !d.retired && d.role === 'lab';
  if (col === 'att:any') {
    return d.retiredReporting || (!d.retired && (d.isEol || d.secureBoot === false || d.staleKb || d.lowDisk || d.clockDrift));
  }
  if (col === 'att:eol') return !d.retired && d.isEol;
  if (col === 'att:sb') return !d.retired && d.secureBoot === false;
  if (col === 'att:kb') return !d.retired && d.staleKb;
  if (col === 'att:disk') return !d.retired && d.lowDisk;
  if (col === 'att:clock') return !d.retired && d.clockDrift;
  if (col === 'att:retired_reporting') return d.retiredReporting;
  if (col.startsWith('os:')) return d.osLabel === col.slice(3);
  if (col.startsWith('plat:')) return !d.retired && d.platform.toLowerCase() === col.slice(5).toLowerCase();
  if (col.startsWith('bldg:')) return !d.retired && d.building.toLowerCase() === col.slice(5).toLowerCase();
  return true;
}
