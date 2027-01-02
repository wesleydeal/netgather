<script lang="ts">
  import {
    Search, Monitor, Server, Network, Box, Users, AlertTriangle, Settings,
    LayoutDashboard, Sun, Moon, Download, Rows3, CornerDownLeft,
  } from '@lucide/svelte';
  import type { BootstrapData } from '../types';

  interface CmdItem {
    id: string;
    group: string;
    label: string;
    meta?: string;
    icon: any;
    run: () => void;
  }

  let {
    open,
    onClose,
    data,
    navigate,
    theme,
    toggleTheme,
    toggleDensity,
  }: {
    open: boolean;
    onClose: () => void;
    data: BootstrapData | null;
    navigate: (to: string) => void;
    theme: 'light' | 'dark';
    toggleTheme: () => void;
    toggleDensity: () => void;
  } = $props();

  let query = $state('');
  let idx = $state(0);
  let inputEl = $state<HTMLInputElement | null>(null);

  $effect(() => {
    if (open) {
      query = '';
      idx = 0;
      setTimeout(() => inputEl?.focus(), 10);
    }
  });

  $effect(() => {
    void query;
    idx = 0;
  });

  const items = $derived.by(() => {
    const q = query.trim().toLowerCase();
    const out: CmdItem[] = [];

    const nav: CmdItem[] = [
      { id: 'nav-ov', group: 'Navigate', label: 'Overview', meta: 'Dashboard', icon: LayoutDashboard, run: () => navigate('/') },
      { id: 'nav-inv', group: 'Navigate', label: 'Inventory', meta: `${data?.counts.total ?? 0} devices`, icon: Monitor, run: () => navigate('/devices') },
      { id: 'nav-att', group: 'Navigate', label: 'Needs Attention', meta: `${data?.counts.attention ?? 0} flagged`, icon: AlertTriangle, run: () => navigate('/devices?col=att:any') },
      { id: 'nav-sw', group: 'Navigate', label: 'Software Catalog', meta: 'Group & version drift', icon: Box, run: () => navigate('/software') },
      { id: 'nav-users', group: 'Navigate', label: 'User Lookup', meta: 'Profiles & aliases', icon: Users, run: () => navigate('/users') },
      { id: 'nav-net', group: 'Navigate', label: 'Network Overview', meta: `${data?.counts.netTotal ?? 0} nodes`, icon: Network, run: () => navigate('/network') },
      { id: 'nav-topo', group: 'Navigate', label: 'Network Topology', meta: 'Interactive map', icon: Network, run: () => navigate('/network/topology') },
      { id: 'nav-ep', group: 'Navigate', label: 'Network Endpoints', meta: 'MAC / OUI explorer', icon: Network, run: () => navigate('/network/endpoints') },
      { id: 'nav-q', group: 'Navigate', label: 'Quarantine', meta: `${data?.counts.quarantine ?? 0} pending`, icon: AlertTriangle, run: () => navigate('/quarantine') },
      { id: 'nav-set', group: 'Navigate', label: 'Settings', meta: 'Subnets, tokens, rules', icon: Settings, run: () => navigate('/settings') },
    ];
    const actions: CmdItem[] = [
      { id: 'act-theme', group: 'Actions', label: `Switch to ${theme === 'dark' ? 'light' : 'dark'} theme`, icon: theme === 'dark' ? Sun : Moon, run: toggleTheme },
      { id: 'act-density', group: 'Actions', label: 'Toggle table row density', icon: Rows3, run: toggleDensity },
      { id: 'act-csv', group: 'Actions', label: 'Export inventory CSV', icon: Download, run: () => { window.location.href = '/devices.csv?col=all'; } },
    ];

    const matches = (it: CmdItem) =>
      !q || `${it.label} ${it.meta || ''}`.toLowerCase().includes(q);

    if (q && data) {
      const devMatches = data.devices
        .filter((d) =>
          [d.hostname, d.primaryIp, d.primaryMac, d.primaryUser, d.currentUser, d.room, d.building, d.serial, d.model, d.osLabel]
            .join(' ')
            .toLowerCase()
            .includes(q),
        )
        .slice(0, 8);
      for (const d of devMatches) {
        out.push({
          id: `dev-${d.id}`,
          group: 'Devices',
          label: d.hostname,
          meta: [d.primaryIp, d.room || d.building, d.primaryUserShort].filter(Boolean).join(' · '),
          icon: d.role === 'server' ? Server : Monitor,
          run: () => navigate(`/devices/${d.id}`),
        });
      }
      const netMatches = data.networkDevices
        .filter((n) => `${n.name} ${n.host} ${n.building} ${n.model}`.toLowerCase().includes(q))
        .slice(0, 5);
      for (const n of netMatches) {
        out.push({
          id: `net-${n.id}`,
          group: 'Network',
          label: n.name,
          meta: [n.kind === 'smartzone' ? 'SmartZone' : 'Switch', n.host, n.building].filter(Boolean).join(' · '),
          icon: Network,
          run: () => navigate(`/network/${n.id}`),
        });
      }
      if (out.length === 0) {
        out.push({
          id: 'search-inv',
          group: 'Search',
          label: `Filter inventory for “${query}”`,
          icon: Search,
          run: () => navigate(`/devices?q=${encodeURIComponent(query)}`),
        });
      }
    }

    out.push(...nav.filter(matches), ...actions.filter(matches));

    if (!q && data) {
      for (const d of data.devices.slice(0, 4)) {
        out.push({
          id: `quick-${d.id}`,
          group: 'Quick jump',
          label: d.hostname,
          meta: [d.status, d.primaryIp || d.building].filter(Boolean).join(' · '),
          icon: d.role === 'server' ? Server : Monitor,
          run: () => navigate(`/devices/${d.id}`),
        });
      }
    }
    return out;
  });

  const groups = $derived.by(() => {
    const out: { name: string; rows: { item: CmdItem; flatIdx: number }[] }[] = [];
    items.forEach((item, flatIdx) => {
      let g = out.find((x) => x.name === item.group);
      if (!g) {
        g = { name: item.group, rows: [] };
        out.push(g);
      }
      g.rows.push({ item, flatIdx });
    });
    return out;
  });

  function exec(item?: CmdItem) {
    if (!item) return;
    onClose();
    item.run();
  }

  function onKeyDown(e: KeyboardEvent) {
    if (e.key === 'Escape') {
      e.preventDefault();
      onClose();
    } else if (e.key === 'ArrowDown') {
      e.preventDefault();
      idx = Math.min(idx + 1, items.length - 1);
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      idx = Math.max(idx - 1, 0);
    } else if (e.key === 'Enter') {
      e.preventDefault();
      exec(items[idx]);
    }
  }
</script>

{#if open}
  <!-- svelte-ignore a11y_no_static_element_interactions -->
  <div class="cmd-backdrop" onmousedown={onClose} role="dialog" aria-modal="true" aria-label="Command palette" tabindex="-1">
    <!-- svelte-ignore a11y_no_static_element_interactions -->
    <div class="cmd-dialog" onmousedown={(e) => e.stopPropagation()} onkeydown={onKeyDown}>
      <div class="cmd-input-row">
        <Search size={16} class="muted" />
        <input
          bind:this={inputEl}
          placeholder="Jump to device, IP, user, switch, or action…"
          bind:value={query}
        />
        <span class="kbd-light">Esc</span>
      </div>
      <div class="cmd-list">
        {#if groups.length === 0}
          <div class="ng-empty">No matches for “{query}”.</div>
        {:else}
          {#each groups as g (g.name)}
            <div class="cmd-group-lbl">{g.name}</div>
            {#each g.rows as row (row.item.id)}
              {const Icon = $derived(row.item.icon)}
              <button
                type="button"
                class="cmd-item {row.flatIdx === idx ? 'active' : ''}"
                onmouseenter={() => { idx = row.flatIdx; }}
                onclick={() => exec(row.item)}
              >
                <Icon size={14} />
                <span>{row.item.label}</span>
                {#if row.item.meta}
                  <span class="cmd-meta">{row.item.meta}</span>
                {/if}
              </button>
            {/each}
          {/each}
        {/if}
      </div>
      <div class="cmd-foot">
        <span><CornerDownLeft size={11} style="vertical-align:middle" /> Open</span>
        <span>↑↓ Navigate</span>
        <span>Esc Close</span>
      </div>
    </div>
  </div>
{/if}
