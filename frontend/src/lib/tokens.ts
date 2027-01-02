import type { DeviceSummary } from '../types';
import { FLAG_META, platLabel } from './format.ts';

export interface FilterToken {
  key: string;
  value: string;
}

export interface SavedView {
  id: string;
  name: string;
  col: string;
  tokens: FilterToken[];
  q: string;
}

export const KEY_LABELS: Record<string, string> = {
  intune: 'intune',
  encrypted: 'encrypted',
  os: 'os',
  status: 'status',
  role: 'role',
  platform: 'platform',
  building: 'building',
  flag: 'flag',
  type: 'type',
  disk: 'disk',
  ram: 'ram',
  mfg: 'vendor',
};

export const KEY_ALIASES: Record<string, string> = {
  intune: 'intune',
  mdm: 'intune',
  compliance: 'intune',
  enc: 'encrypted',
  encrypted: 'encrypted',
  bitlocker: 'encrypted',
  os: 'os',
  status: 'status',
  role: 'role',
  plat: 'platform',
  platform: 'platform',
  bldg: 'building',
  building: 'building',
  site: 'building',
  flag: 'flag',
  issue: 'flag',
  type: 'type',
  vm: 'type',
  virtual: 'type',
  disk: 'disk',
  ram: 'ram',
  mem: 'ram',
  mfg: 'mfg',
  vendor: 'mfg',
  make: 'mfg',
};

export function formatTokenValue(key: string, value: string): string {
  if (key === 'intune') {
    if (value === 'enrolled') return 'Enrolled';
    if (value === 'not_enrolled') return 'Not enrolled';
    if (value === 'compliant') return 'Compliant';
    if (value === 'noncompliant') return 'Noncompliant';
  }
  if (key === 'encrypted') return value === 'yes' ? 'Yes' : value === 'no' ? 'No' : 'Unknown';
  if (key === 'platform') return platLabel(value);
  if (key === 'flag') return FLAG_META[value]?.short || value;
  if (key === 'disk') return `< ${value}%`;
  if (key === 'ram') {
    if (value === 'le8') return '≤ 8 GB';
    if (value === 'ge16') return '≥ 16 GB';
    if (value === 'ge32') return '≥ 32 GB';
  }
  if (key === 'type') return value === 'virtual' ? 'Virtual' : 'Physical';
  return value;
}

export function matchToken(d: DeviceSummary, tok: FilterToken): boolean {
  const { key, value } = tok;
  const v = value.toLowerCase();
  switch (key) {
    case 'intune':
      if (v === 'enrolled' || v === 'yes') return d.intuneEnrolled;
      if (v === 'not_enrolled' || v === 'no') return !d.intuneEnrolled;
      if (v === 'compliant') return d.intuneComplianceState.toLowerCase() === 'compliant';
      if (v === 'noncompliant') return d.intuneComplianceState.toLowerCase() === 'noncompliant';
      return d.intuneComplianceState.toLowerCase().includes(v);
    case 'encrypted':
      if (v === 'yes' || v === 'true') return d.intuneEncrypted === true;
      if (v === 'no' || v === 'false') return d.intuneEncrypted === false;
      return d.intuneEncrypted === null;
    case 'os':
      return d.osLabel.toLowerCase() === v || d.osLabel.toLowerCase().includes(v);
    case 'status':
      return d.status === v;
    case 'role':
      return d.role === v;
    case 'platform':
      return d.platform.toLowerCase() === v;
    case 'building':
      return d.building.toLowerCase() === v || d.building.toLowerCase().includes(v);
    case 'flag':
      if (v === 'any') return (d.flags || []).length > 0;
      return (d.flags || []).includes(v);
    case 'type':
      if (v === 'virtual' || v === 'vm' || v === 'yes') return d.isVirtual;
      return !d.isVirtual;
    case 'disk': {
      const thresh = Number(v.replace(/[^0-9]/g, ''));
      if (!Number.isFinite(thresh) || d.diskTotal <= 0) return false;
      return d.diskFreePct < thresh;
    }
    case 'ram': {
      const gb = d.ramBytes / 1024 ** 3;
      if (v === 'le8') return gb > 0 && gb <= 8.5;
      if (v === 'ge16') return gb >= 15.5;
      if (v === 'ge32') return gb >= 31.5;
      const n = Number(v.replace(/[^0-9]/g, ''));
      return Number.isFinite(n) ? gb >= n - 0.5 : true;
    }
    case 'mfg':
      return (d.manufacturer || '').toLowerCase().includes(v);
    default:
      return true;
  }
}

export function compileFilter(tokens: FilterToken[]) {
  const byKey = new Map<string, FilterToken[]>();
  for (const t of tokens) {
    if (!byKey.has(t.key)) byKey.set(t.key, []);
    byKey.get(t.key)!.push(t);
  }
  const groups = [...byKey.values()];
  return (device: DeviceSummary) =>
    groups.every(group => group.some(token => matchToken(device, token)));
}

export function parseRawToken(raw: string): FilterToken | null {
  const m = raw.trim().match(/^([a-zA-Z]+):(.+)$/);
  if (!m) return null;
  const key = KEY_ALIASES[m[1].toLowerCase()];
  if (!key) return null;
  let val = m[2].trim().replace(/^["']|["']$/g, '');
  if (!val) return null;
  if (key === 'intune') {
    const lv = val.toLowerCase();
    if (lv === 'yes' || lv === 'true' || lv === '1') val = 'enrolled';
    else if (lv === 'no' || lv === 'false' || lv === '0' || lv === 'none') val = 'not_enrolled';
  }
  if (key === 'type') {
    const lv = val.toLowerCase();
    if (lv === 'vm' || lv === 'yes' || lv === 'true') val = 'virtual';
    else if (lv === 'phys' || lv === 'no' || lv === 'false') val = 'physical';
  }
  if (key === 'disk') val = val.replace(/^</, '').replace(/%$/, '');
  return { key, value: val };
}
