import assert from 'node:assert/strict';
import test from 'node:test';
import { shortUser } from '../src/lib/format.ts';
import { compileFilter, parseRawToken } from '../src/lib/tokens.ts';

test('multiple sites broaden a search while encryption narrows it', () => {
  const fleet = [
    { building: 'North Hall', intuneEncrypted: false },
    { building: 'South', intuneEncrypted: false },
    { building: 'West', intuneEncrypted: false },
    { building: 'South', intuneEncrypted: true },
    { building: 'North Hall', intuneEncrypted: null },
  ];
  const matches = compileFilter(['site:"North Hall"', 'site:South', 'bitlocker:no'].map(parseRawToken));
  assert.deepEqual(fleet.filter(matches), fleet.slice(0, 2));
});

test('low disk excludes unknown capacity and the threshold itself', () => {
  const matches = compileFilter([parseRawToken('disk:<10%')]);
  assert.equal(matches({ diskTotal: 0, diskFreePct: 0 }), false);
  assert.equal(matches({ diskTotal: 100, diskFreePct: 10 }), false);
  assert.equal(matches({ diskTotal: 100, diskFreePct: 9 }), true);
});

test('inventory shows the same username for email and Windows logins', () => {
  for (const login of ['Jane.Doe@example.org', 'SCHOOL\\Jane.Doe', 'Jane.Doe']) {
    assert.equal(shortUser(login), 'Jane.Doe');
  }
  assert.equal(shortUser(''), '—');
});
