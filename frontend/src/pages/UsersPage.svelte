<script lang="ts">
  import { Search, X } from '@lucide/svelte';
  import type { UserEntry } from '../types';
  import { apiJSON } from '../lib/api';
  import { relTime } from '../lib/format';

  let {
    search,
    navigate,
  }: {
    search: URLSearchParams;
    navigate: (to: string, opts?: { replace?: boolean }) => void;
  } = $props();

  let users = $state<UserEntry[]>([]);
  let loading = $state(true);
  let q = $state('');
  const selectedKey = $derived(search.get('u') || '');

  $effect(() => {
    q = search.get('q') || '';
  });

  $effect(() => {
    let active = true;
    apiJSON<{ users: UserEntry[] }>('/api/ui/users')
      .then((res) => { if (active) users = res.users || []; })
      .finally(() => { if (active) loading = false; });
    return () => { active = false; };
  });

  const filtered = $derived.by(() => {
    const ql = q.trim().toLowerCase();
    if (!ql) return users;
    return users.filter((u) => `${u.username} ${u.short} ${u.aliases.join(' ')}`.toLowerCase().includes(ql));
  });

  const selected = $derived.by(() => {
    if (selectedKey) {
      const low = selectedKey.toLowerCase();
      const found = filtered.find(
        (u) => u.username.toLowerCase() === low || u.short.toLowerCase() === low || u.aliases.some((a) => a.toLowerCase() === low),
      );
      if (found) return found;
    }
    return filtered[0] || null;
  });

  function selectUser(u: string) {
    const p = new URLSearchParams();
    p.set('u', u);
    if (q) p.set('q', q);
    navigate(`/users?${p.toString()}`, { replace: true });
  }
</script>

<header class="ng-topbar">
  <div class="ng-crumb">
    <span>User Lookup</span>
    <span class="ng-crumb-badge">{filtered.length}</span>
  </div>
  <div class="ng-toolbar-actions">
    <div class="search-wrap" style="max-width:260px;min-width:180px">
      <Search size={13} />
      <input class="ng-input" placeholder="Filter accounts or aliases…" bind:value={q} />
      {#if q}<button type="button" class="search-clear" onclick={() => { q = ''; }}><X size={12} /></button>{/if}
    </div>
  </div>
</header>

<div class="ng-content no-scroll">
  {#if loading}
    <div class="ng-empty">Loading accounts…</div>
  {:else}
    <div class="ng-user-split">
      <aside class="ng-user-rail" aria-label="Accounts">
        <div class="ng-user-rail-hdr"><span>Accounts</span><span class="muted">Devices</span></div>
        <div class="ng-user-list">
          {#each filtered as u (u.username)}
            {const active = $derived(selected?.username === u.username)}
            <button type="button" class="ng-user-row {active ? 'active' : ''}" onclick={() => selectUser(u.username)} title={u.aliases.join(', ')}>
              <span style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap">{u.short}</span>
              <span style="font-size:12px;color:{active ? 'var(--ng-accent-text)' : 'var(--ng-ink-3)'}">{u.deviceCount}</span>
            </button>
          {:else}
            <div class="ng-empty">No matching accounts.</div>
          {/each}
        </div>
      </aside>

      <section class="ng-user-detail">
        {#if selected}
          <div class="ng-panel" style="padding:12px 14px;display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:12px">
            <div>
              <div style="font-size:18px;font-weight:700;letter-spacing:-0.02em">{selected.short}</div>
              <div style="display:flex;gap:5px;flex-wrap:wrap;margin-top:4px;align-items:center">
                <span class="muted" style="font-size:12px">Aliases:</span>
                {#each selected.aliases as a (a)}<span class="pill mono">{a}</span>{/each}
              </div>
            </div>
            <div style="display:flex;gap:16px">
              <div><div class="muted" style="font-size:11px;text-transform:uppercase;font-weight:700">Devices</div><div style="font-size:22px;font-weight:700">{selected.deviceCount}</div></div>
              <div><div class="muted" style="font-size:11px;text-transform:uppercase;font-weight:700">Primary</div><div style="font-size:22px;font-weight:700;color:var(--ng-ok)">{selected.primaryCount}</div></div>
              <div><div class="muted" style="font-size:11px;text-transform:uppercase;font-weight:700">User Apps</div><div style="font-size:22px;font-weight:700">{selected.appCount}</div></div>
              <div><div class="muted" style="font-size:11px;text-transform:uppercase;font-weight:700">Last Active</div><div style="font-size:14px;font-weight:650;margin-top:6px">{relTime(selected.lastUse)}</div></div>
            </div>
          </div>

          <div class="ng-panel">
            <div class="ng-panel-hdr"><span>Devices used by {selected.short}</span><span class="ng-panel-hdr-sub">{selected.devices.length} total</span></div>
            <div class="ng-table-wrap">
              <table class="ng-grid">
                <thead><tr><th>Hostname</th><th>Location</th><th>Role</th><th>Status</th><th>Last Use</th><th>Logons</th><th>Assignment</th></tr></thead>
                <tbody>
                  {#each selected.devices as d (d.id)}
                    <tr class="row-clickable" onclick={() => navigate(`/devices/${d.id}`)}>
                      <td>
                        <button type="button" class="host-link" onclick={(e) => { e.stopPropagation(); navigate(`/devices/${d.id}`); }}>{d.hostname}</button>
                        {#if d.isShared} <span class="pill">Shared</span>{/if}
                      </td>
                      <td>{d.building || '—'}{d.room ? ` · ${d.room}` : ''}</td>
                      <td>{d.role}</td>
                      <td><span class="dot {d.status}"></span>{d.status}</td>
                      <td>{relTime(d.lastUse)}</td>
                      <td>{d.logons}</td>
                      <td>{#if d.primary}<span class="pill ok">Primary</span>{:else}<span class="pill">Secondary</span>{/if}</td>
                    </tr>
                  {/each}
                </tbody>
              </table>
            </div>
          </div>

          <div class="ng-panel" style="margin-bottom:0">
            <div class="ng-panel-hdr"><span>Per-User Software</span><span class="ng-panel-hdr-sub">{selected.apps.length} total</span></div>
            <div class="ng-table-wrap">
              <table class="ng-grid">
                <thead><tr><th>Device</th><th>Application</th><th>Version</th></tr></thead>
                <tbody>
                  {#each selected.apps as a, i (`${a.deviceId}-${a.name}-${i}`)}
                    <tr>
                      <td><button type="button" class="host-link" style="font-weight:500" onclick={() => navigate(`/devices/${a.deviceId}?tab=software`)}>{a.hostname}</button></td>
                      <td><strong>{a.name}</strong></td>
                      <td class="mono">{a.version}</td>
                    </tr>
                  {:else}
                    <tr><td colspan="3" class="ng-empty">No per-user installs recorded for this account.</td></tr>
                  {/each}
                </tbody>
              </table>
            </div>
          </div>
        {:else}
          <div class="ng-empty">Select an account to view devices and software.</div>
        {/if}
      </section>
    </div>
  {/if}
</div>
