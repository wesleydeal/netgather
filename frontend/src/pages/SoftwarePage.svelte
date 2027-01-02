<script lang="ts">
  import { Search, X, ChevronRight, ChevronDown, AlertTriangle } from '@lucide/svelte';
  import type { SoftwareItem } from '../types';
  import { apiJSON } from '../lib/api';

  interface AppGroup {
    name: string;
    publisher: string;
    isRuntime: boolean;
    versions: SoftwareItem[];
    totalDevices: number;
    machineTotal: number;
    userTotal: number;
    allDeviceIds: string[];
  }

  let { navigate }: { navigate: (to: string) => void } = $props();

  let items = $state<SoftwareItem[]>([]);
  let loading = $state(true);
  let q = $state('');
  let order = $state<'alpha' | 'most' | 'drift' | 'user'>('most');
  let showRuntimes = $state(false);
  let grouped = $state(true);
  let expanded = $state<Record<string, boolean>>({});
  let rowLimit = $state(250);

  $effect(() => {
    void q;
    void showRuntimes;
    void grouped;
    rowLimit = 250;
  });

  $effect(() => {
    let active = true;
    apiJSON<{ items: SoftwareItem[] }>('/api/ui/software')
      .then((res) => { if (active) items = res.items || []; })
      .finally(() => { if (active) loading = false; });
    return () => { active = false; };
  });

  const filtered = $derived.by(() => {
    const ql = q.trim().toLowerCase();
    return items.filter((it) => {
      if (!showRuntimes && it.isRuntime) return false;
      if (ql && !`${it.name} ${it.version} ${it.publisher}`.toLowerCase().includes(ql)) return false;
      return true;
    });
  });

  const groups = $derived.by<AppGroup[]>(() => {
    const map = new Map<string, AppGroup>();
    for (const it of filtered) {
      let g = map.get(it.name);
      if (!g) {
        g = { name: it.name, publisher: it.publisher, isRuntime: it.isRuntime, versions: [], totalDevices: 0, machineTotal: 0, userTotal: 0, allDeviceIds: [] };
        map.set(it.name, g);
      }
      g.versions.push(it);
      g.machineTotal += it.machine;
      g.userTotal += it.user;
      for (const id of it.deviceIds) {
        if (!g.allDeviceIds.includes(id)) g.allDeviceIds.push(id);
      }
    }
    const list = Array.from(map.values()).map((g) => ({ ...g, totalDevices: g.allDeviceIds.length }));
    list.sort((a, b) => {
      if (order === 'most') return b.totalDevices - a.totalDevices || a.name.localeCompare(b.name);
      if (order === 'drift') return b.versions.length - a.versions.length || b.totalDevices - a.totalDevices;
      if (order === 'user') return b.userTotal - a.userTotal || a.name.localeCompare(b.name);
      return a.name.localeCompare(b.name);
    });
    return list;
  });

  const flatSorted = $derived.by(() => {
    const list = [...filtered];
    list.sort((a, b) => {
      if (order === 'most') return b.deviceCount - a.deviceCount || a.name.localeCompare(b.name);
      if (order === 'user') return b.user - a.user || a.name.localeCompare(b.name);
      return a.name.localeCompare(b.name) || b.version.localeCompare(a.version);
    });
    return list;
  });

  const driftCount = $derived(groups.filter((g) => g.versions.length > 1).length);

  function openDevices(name: string, ver: string, ids: string[]) {
    const p = new URLSearchParams({ col: 'all', sw_name: name, sw_ids: ids.join(',') });
    if (ver) p.set('sw_ver', ver);
    navigate(`/devices?${p.toString()}`);
  }
</script>

<header class="ng-topbar">
  <div class="ng-crumb">
    <span>Software Catalog</span>
    <span class="ng-crumb-badge">{grouped ? `${groups.length} apps` : `${flatSorted.length} versions`}</span>
    {#if driftCount > 0}
      <button type="button" class="pill warn" onclick={() => { grouped = true; order = 'drift'; }} title="Sort by version spread">
        <AlertTriangle size={11} /> {driftCount} with version drift
      </button>
    {/if}
  </div>
  <div class="ng-toolbar-actions">
    <div class="search-wrap" style="max-width:230px;min-width:160px">
      <Search size={13} />
      <input class="ng-input" placeholder="Name, publisher, version…" bind:value={q} />
      {#if q}<button type="button" class="search-clear" onclick={() => { q = ''; }}><X size={12} /></button>{/if}
    </div>
    <select class="ng-select" bind:value={order} aria-label="Sort software">
      <option value="most">Most devices</option>
      <option value="drift">Most version drift</option>
      <option value="alpha">Application A–Z</option>
      <option value="user">Most per-user installs</option>
    </select>
    <div class="ng-seg">
      <button type="button" class={grouped ? 'active' : ''} onclick={() => { grouped = true; }}>Grouped</button>
      <button type="button" class={!grouped ? 'active' : ''} onclick={() => { grouped = false; }}>Flat</button>
    </div>
    <button type="button" class="ng-btn {showRuntimes ? 'active' : ''}" onclick={() => { showRuntimes = !showRuntimes; }}>
      {showRuntimes ? 'Hide runtimes' : 'Show runtimes'}
    </button>
  </div>
</header>

<div class="ng-content">
  <div class="ng-table-wrap" style="height:100%">
    {#if loading}
      <div class="ng-empty">Loading software catalog…</div>
    {:else if grouped}
      <table class="ng-grid">
        <thead>
          <tr><th style="width:28px"></th><th>Application</th><th>Publisher</th><th>Versions</th><th>Machine</th><th>Per-User</th><th>Devices</th></tr>
        </thead>
        <tbody>
          {#each groups.slice(0, rowLimit) as g (g.name)}
            {const hasMulti = $derived(g.versions.length > 1)}
            {const isOpen = $derived(!!expanded[g.name])}
            <tr class={hasMulti ? 'row-clickable' : ''} onclick={hasMulti ? () => { expanded[g.name] = !expanded[g.name]; } : undefined}>
              <td>
                {#if hasMulti}
                  <button type="button" class="expand-btn" aria-label={isOpen ? 'Collapse versions' : 'Expand versions'}>
                    {#if isOpen}<ChevronDown size={13} />{:else}<ChevronRight size={13} />{/if}
                  </button>
                {/if}
              </td>
              <td><strong>{g.name}</strong>{#if g.isRuntime} <span class="pill">runtime</span>{/if}</td>
              <td class="muted">{g.publisher || '—'}</td>
              <td>
                {#if hasMulti}<span class="pill warn">{g.versions.length} versions</span>
                {:else}<span class="mono">{g.versions[0]?.version}</span>{/if}
              </td>
              <td>{g.machineTotal || '—'}</td>
              <td>{#if g.userTotal}<span class="pill accent">{g.userTotal}</span>{:else}—{/if}</td>
              <td>
                <button type="button" class="pill" onclick={(e) => { e.stopPropagation(); openDevices(g.name, '', g.allDeviceIds); }}>
                  {g.totalDevices} device{g.totalDevices !== 1 ? 's' : ''}
                </button>
              </td>
            </tr>
            {#if isOpen}
              {#each g.versions as v (v.id)}
                <tr class="sub-row">
                  <td></td>
                  <td class="mono" style="padding-left:22px">{v.version}</td>
                  <td class="muted">{v.arch || '—'}</td>
                  <td><span class="muted">Version slice</span></td>
                  <td>{v.machine || '—'}</td>
                  <td>{#if v.user}<span class="pill accent">{v.user}</span>{:else}—{/if}</td>
                  <td>
                    <button type="button" class="pill accent" onclick={() => openDevices(v.name, v.version, v.deviceIds)}>
                      {v.deviceCount} device{v.deviceCount !== 1 ? 's' : ''}
                    </button>
                  </td>
                </tr>
              {/each}
            {/if}
          {:else}
            <tr><td colspan="7" class="ng-empty">No matching software.</td></tr>
          {/each}
          {#if groups.length > rowLimit}
            <tr>
              <td colspan="7" style="text-align:center;padding:10px">
                <button type="button" class="ng-btn sm" onclick={() => { rowLimit += 500; }}>
                  Showing {rowLimit} of {groups.length} apps — show more
                </button>
              </td>
            </tr>
          {/if}
        </tbody>
      </table>
    {:else}
      <table class="ng-grid">
        <thead>
          <tr><th>Application</th><th>Version</th><th>Arch</th><th>Publisher</th><th>Machine</th><th>Per-User</th><th>Devices</th></tr>
        </thead>
        <tbody>
          {#each flatSorted.slice(0, rowLimit) as it (it.id)}
            <tr>
              <td><strong>{it.name}</strong>{#if it.isRuntime} <span class="pill">runtime</span>{/if}</td>
              <td class="mono">{it.version}</td>
              <td>{it.arch || '—'}</td>
              <td class="muted">{it.publisher || '—'}</td>
              <td>{it.machine || '—'}</td>
              <td>{#if it.user}<span class="pill accent">{it.user}</span>{:else}—{/if}</td>
              <td>
                <button type="button" class="pill" onclick={() => openDevices(it.name, it.version, it.deviceIds)}>
                  {it.deviceCount} device{it.deviceCount !== 1 ? 's' : ''}
                </button>
              </td>
            </tr>
          {:else}
            <tr><td colspan="7" class="ng-empty">No matching software.</td></tr>
          {/each}
          {#if flatSorted.length > rowLimit}
            <tr>
              <td colspan="7" style="text-align:center;padding:10px">
                <button type="button" class="ng-btn sm" onclick={() => { rowLimit += 500; }}>
                  Showing {rowLimit} of {flatSorted.length} versions — show more
                </button>
              </td>
            </tr>
          {/if}
        </tbody>
      </table>
    {/if}
  </div>
</div>
