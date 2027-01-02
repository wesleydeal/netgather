<script lang="ts">
  import {
    Search, X, RefreshCw, ArrowLeft, ArrowUpRight, ZoomIn, ZoomOut, Maximize2,
    Network, Wifi, Server, Monitor,
  } from '@lucide/svelte';
  import type { MACSighting, NetAP, NetDevice, SwitchPort, TopoEdge, TopoNode } from '../types';
  import { apiJSON } from '../lib/api';
  import { fmtUptime, relTime } from '../lib/format';
  import CopyText from '../components/CopyText.svelte';

  let {
    pathname,
    search,
    navigate,
    notify,
  }: {
    pathname: string;
    search: URLSearchParams;
    navigate: (to: string, opts?: { replace?: boolean }) => void;
    notify: (text: string, kind?: 'ok' | 'bad' | 'info') => void;
  } = $props();

  const detailMatch = $derived(pathname.match(/^\/network\/(\d+)$/));
  const mode = $derived<'overview' | 'endpoints' | 'topology' | 'detail'>(
    pathname === '/network/topology' ? 'topology'
      : pathname === '/network/endpoints' ? 'endpoints'
        : detailMatch ? 'detail'
          : 'overview',
  );
  const detailId = $derived(detailMatch ? Number(detailMatch[1]) : 0);

  // Overview state
  let netDevices = $state<NetDevice[]>([]);
  let aps = $state<NetAP[]>([]);
  let searchResults = $state<MACSighting[]>([]);
  let netQ = $state('');
  let netLoading = $state(false);
  let polling = $state(false);

  // Detail state
  let detailDev = $state<NetDevice | null>(null);
  let ports = $state<SwitchPort[]>([]);
  let detailAPs = $state<NetAP[]>([]);
  let detailClients = $state<MACSighting[]>([]);
  let detailLoading = $state(false);
  let portFilter = $state<'all' | 'up' | 'uplink' | 'ap' | 'down'>('all');
  let vlanFilter = $state('');
  let selectedPortIdx = $state<number | null>(null);

  // Endpoints state
  let endpoints = $state<MACSighting[]>([]);
  let epSummary = $state({ total: 0, managed: 0, unmanaged: 0, wired: 0, wireless: 0, arpOnly: 0, vlans: [] as number[] });
  let epLoading = $state(false);
  let epQ = $state('');
  let epScope = $state<'all' | 'managed' | 'unmanaged'>('all');
  let epSource = $state<'all' | 'wired' | 'wireless' | 'arp'>('all');
  let epVlan = $state('');
  let epLimit = $state(300);

  $effect(() => {
    void epQ;
    void epScope;
    void epSource;
    void epVlan;
    epLimit = 300;
  });

  // Topology state
  let showAps = $state(false);
  let topoNodes = $state<TopoNode[]>([]);
  let topoEdges = $state<TopoEdge[]>([]);
  let topoDims = $state({ w: 960, h: 520 });
  let topoSelected = $state<TopoNode | null>(null);
  let pan = $state({ x: 24, y: 24, scale: 0.92 });
  let dragging = $state(false);
  let stageEl = $state<HTMLDivElement | null>(null);
  let dragState: { sx: number; sy: number; ox: number; oy: number; moved: boolean } | null = null;

  $effect(() => {
    if (mode === 'topology') {
      showAps = search.get('aps') === '1';
    }
  });

  async function loadOverview(q = '') {
    const res = await apiJSON<{ devices: NetDevice[]; aps: NetAP[]; results: MACSighting[]; polling: boolean }>(
      `/api/ui/network${q ? `?q=${encodeURIComponent(q)}` : ''}`,
    );
    netDevices = res.devices || [];
    aps = res.aps || [];
    searchResults = res.results || [];
    polling = res.polling;
  }

  $effect(() => {
    if (mode !== 'overview') return;
    netLoading = true;
    loadOverview().finally(() => { netLoading = false; });
  });

  $effect(() => {
    if (mode !== 'overview') return;
    const q = netQ.trim();
    if (!q) { searchResults = []; return; }
    const t = setTimeout(() => { loadOverview(q); }, 180);
    return () => clearTimeout(t);
  });

  $effect(() => {
    if (mode !== 'detail' || !detailId) return;
    let active = true;
    detailLoading = true;
    apiJSON<{ device: NetDevice; ports?: SwitchPort[]; aps?: NetAP[]; clients?: MACSighting[] }>(`/api/ui/network/${detailId}`)
      .then((res) => {
        if (!active) return;
        detailDev = res.device;
        ports = res.ports || [];
        detailAPs = res.aps || [];
        detailClients = res.clients || [];
        const want = search.get('port');
        if (want && res.ports) {
          const hit = res.ports.find((p) => String(p.ifIndex) === want || p.ifName.toLowerCase() === want.toLowerCase());
          if (hit) selectedPortIdx = hit.ifIndex;
        } else if (res.ports?.length) {
          const first = res.ports.find((p) => p.linkUp && (p.sightings.length > 0 || p.role !== 'access')) || res.ports[0];
          selectedPortIdx = first.ifIndex;
        }
      })
      .finally(() => { if (active) detailLoading = false; });
    return () => { active = false; };
  });

  $effect(() => {
    if (mode !== 'endpoints') return;
    epLoading = true;
    apiJSON<{ endpoints: MACSighting[]; summary: typeof epSummary }>('/api/ui/network/endpoints')
      .then((res) => { endpoints = res.endpoints || []; epSummary = res.summary; })
      .finally(() => { epLoading = false; });
  });

  function fitTopo() {
    const r = stageEl?.getBoundingClientRect();
    if (!r || !topoDims.w || !topoDims.h) return;
    const pad = 40;
    const s = Math.max(0.3, Math.min(1.1, Math.min((r.width - pad * 2) / topoDims.w, (r.height - pad * 2) / topoDims.h)));
    pan = { x: (r.width - topoDims.w * s) / 2, y: (r.height - topoDims.h * s) / 2, scale: s };
  }

  $effect(() => {
    if (mode !== 'topology') return;
    const incAps = showAps;
    apiJSON<{ nodes: TopoNode[]; edges: TopoEdge[]; width: number; height: number }>(
      `/api/ui/network/topology${incAps ? '?aps=1' : ''}`,
    ).then((res) => {
      topoNodes = res.nodes || [];
      topoEdges = res.edges || [];
      topoDims = { w: res.width || 960, h: res.height || 520 };
      requestAnimationFrame(fitTopo);
    });
  });

  const portGroups = $derived.by(() => {
    const map = new Map<string, SwitchPort[]>();
    for (const p of ports) {
      if (!map.has(p.module)) map.set(p.module, []);
      map.get(p.module)!.push(p);
    }
    return Array.from(map.entries());
  });

  const portVlans = $derived(Array.from(new Set(ports.map((p) => p.pvid).filter(Boolean))).sort((a, b) => a - b));
  const selectedPort = $derived(ports.find((p) => p.ifIndex === selectedPortIdx) || null);

  function matchesPort(p: SwitchPort) {
    if (vlanFilter && String(p.pvid) !== vlanFilter) return false;
    if (portFilter === 'up') return p.linkUp;
    if (portFilter === 'uplink') return p.role === 'uplink' || p.role === 'downlink' || p.role === 'firewall';
    if (portFilter === 'ap') return p.role === 'ap';
    if (portFilter === 'down') return !p.linkUp;
    return true;
  }

  const filteredEndpoints = $derived.by(() => {
    const ql = epQ.trim().toLowerCase();
    return endpoints.filter((e) => {
      if (epScope === 'managed' && !e.windowsDeviceId) return false;
      if (epScope === 'unmanaged' && e.windowsDeviceId) return false;
      if (epSource === 'wired' && e.sourceKind !== 'switch') return false;
      if (epSource === 'wireless' && e.sourceKind !== 'wireless') return false;
      if (epSource === 'arp' && e.sourceKind !== 'arp') return false;
      if (epVlan && String(e.vlanId) !== epVlan) return false;
      if (ql && !`${e.mac} ${e.vendor} ${e.ip} ${e.hostname} ${e.windowsDeviceHost} ${e.netDeviceName} ${e.portName} ${e.ssid}`.toLowerCase().includes(ql)) return false;
      return true;
    });
  });

  const connectedKeys = $derived.by(() => {
    if (!topoSelected) return null;
    const set = new Set<string>([topoSelected.key]);
    for (const e of topoEdges) {
      if (e.fromKey === topoSelected.key) set.add(e.toKey);
      if (e.toKey === topoSelected.key) set.add(e.fromKey);
    }
    return set;
  });

  async function pollAll() {
    try {
      const res = await apiJSON<{ message: string }>('/api/ui/network/poll', { method: 'POST' });
      notify(res.message || 'Poll started', 'info');
      polling = true;
    } catch (e: any) {
      notify(e.message || 'Poll failed', 'bad');
    }
  }

  async function pollOne() {
    try {
      await apiJSON(`/api/ui/network/${detailId}/poll`, { method: 'POST' });
      notify('Poll completed', 'ok');
    } catch (e: any) {
      notify(e.message || 'Poll failed (demo switch)', 'bad');
    }
  }
</script>

{#snippet subNav(active: 'overview' | 'endpoints' | 'topology')}
  <div class="ng-seg">
    <button type="button" class={active === 'overview' ? 'active' : ''} onclick={() => navigate('/network')}><Server size={12} /> Infrastructure</button>
    <button type="button" class={active === 'endpoints' ? 'active' : ''} onclick={() => navigate('/network/endpoints')}><Monitor size={12} /> Endpoints</button>
    <button type="button" class={active === 'topology' ? 'active' : ''} onclick={() => navigate('/network/topology')}><Network size={12} /> Topology</button>
  </div>
{/snippet}

{#if mode === 'overview'}
  <header class="ng-topbar">
    <div class="ng-crumb"><span>Network</span><span class="ng-crumb-badge">{netDevices.length}</span></div>
    <div class="ng-toolbar-actions">
      <div class="search-wrap" style="max-width:250px;min-width:180px">
        <Search size={13} />
        <input class="ng-input" placeholder="Search MAC, IP, port, AP, SSID…" bind:value={netQ} />
        {#if netQ}<button type="button" class="search-clear" onclick={() => { netQ = ''; }}><X size={12} /></button>{/if}
      </div>
      {@render subNav('overview')}
      <button type="button" class="ng-btn" onclick={pollAll} disabled={polling}>
        <RefreshCw size={13} class={polling ? 'spin' : ''} /> {polling ? 'Polling…' : 'Poll now'}
      </button>
    </div>
  </header>

  <div class="ng-content">
    <div class="ng-pad">
      {#if netLoading}
        <div class="ng-empty">Loading network devices…</div>
      {:else}
        {#if netQ.trim()}
          <div class="ng-panel">
            <div class="ng-panel-hdr"><span>Matches for “{netQ.trim()}”</span><span class="ng-panel-hdr-sub">{searchResults.length} sightings</span></div>
            <div class="ng-table-wrap">
              <table class="ng-grid">
                <thead><tr><th>MAC</th><th>Vendor</th><th>Device</th><th>Source</th><th>Location</th><th>VLAN / SSID</th><th>IP</th><th>Last Seen</th></tr></thead>
                <tbody>
                  {#each searchResults as m, i (`${m.mac}-${m.netDeviceId}-${i}`)}
                    <tr>
                      <td><CopyText value={m.mac} mono /></td>
                      <td class="muted">{m.vendor || '—'}</td>
                      <td>{#if m.windowsDeviceId}<button type="button" class="host-link" onclick={() => navigate(`/devices/${m.windowsDeviceId}`)}>{m.windowsDeviceHost}</button>{:else}{m.hostname || '—'}{/if}</td>
                      <td>{#if m.sourceKind === 'wireless'}<span class="pill accent">Wi-Fi</span>{:else}<span class="pill {m.isUplink ? 'warn' : ''}">{m.isUplink ? 'Uplink' : 'Port'}</span>{/if}</td>
                      <td><button type="button" class="host-link" onclick={() => navigate(m.sourceKind === 'wireless' ? `/network/${m.netDeviceId}` : `/network/${m.netDeviceId}?port=${encodeURIComponent(m.portName)}`)}>{m.sourceKind === 'wireless' ? m.portName : `${m.netDeviceName} · ${m.portName}`}</button></td>
                      <td>{m.sourceKind === 'wireless' ? `${m.ssid || ''}${m.rssi ? ` (${m.rssi} dBm)` : ''}` : (m.vlanId ? `VLAN ${m.vlanId}` : '—')}</td>
                      <td><CopyText value={m.ip} mono /></td>
                      <td>{relTime(m.lastSeenAt)}</td>
                    </tr>
                  {:else}
                    <tr><td colspan="8" class="ng-empty">No MAC sightings match “{netQ.trim()}”.</td></tr>
                  {/each}
                </tbody>
              </table>
            </div>
          </div>
        {/if}

        <div class="ng-panel">
          <div class="ng-panel-hdr">
            <span>Switches &amp; Controllers</span>
            <button type="button" class="host-link" style="font-size:12px" onclick={() => navigate('/settings')}>Manage in Settings</button>
          </div>
          <div class="ng-table-wrap">
            <table class="ng-grid">
              <thead><tr><th>Name</th><th>Kind</th><th>Model</th><th>Firmware</th><th>Building</th><th>Ports / APs</th><th>MACs / Clients</th><th>Uptime</th><th>Status</th><th>Last Poll</th></tr></thead>
              <tbody>
                {#each netDevices as d (d.id)}
                  <tr class="row-clickable" onclick={() => navigate(`/network/${d.id}`)}>
                    <td><button type="button" class="host-link" onclick={(e) => { e.stopPropagation(); navigate(`/network/${d.id}`); }}>{d.displayName}</button> <span class="muted" style="font-size:11.5px">{d.host}</span></td>
                    <td>{#if d.kind === 'smartzone'}<span class="pill accent">SmartZone</span>{:else}<span class="pill">Switch</span>{/if}</td>
                    <td>{d.model || d.modelHint || '—'}</td>
                    <td class="mono">{d.firmware || '—'}</td>
                    <td>{d.building || '—'}</td>
                    <td>{d.kind === 'smartzone' ? `${d.apCount} APs` : `${d.upPortCount} / ${d.portCount} up`}</td>
                    <td>{d.kind === 'smartzone' ? `${d.clientCount} clients` : `${d.macCount} MACs`}</td>
                    <td>{fmtUptime(d.uptimeSeconds)}</td>
                    <td>
                      {#if !d.enabled}<span class="pill">Paused</span>
                      {:else if d.lastError}<span class="pill bad" title={d.lastError}>Error</span>
                      {:else if d.lastSuccessAt}<span class="pill ok">OK</span>
                      {:else}<span class="pill">Pending</span>{/if}
                    </td>
                    <td>{d.lastPolledAt ? relTime(d.lastPolledAt) : 'Never'}</td>
                  </tr>
                {/each}
              </tbody>
            </table>
          </div>
        </div>

        {#if aps.length > 0}
          <div class="ng-panel" style="margin-bottom:0">
            <div class="ng-panel-hdr"><span><Wifi size={13} style="vertical-align:-2px;margin-right:5px" />Wireless Access Points</span><span class="ng-panel-hdr-sub">{aps.length} total</span></div>
            <div class="ng-table-wrap">
              <table class="ng-grid">
                <thead><tr><th>AP Name</th><th>Model</th><th>MAC</th><th>IP</th><th>Zone</th><th>Switch Port</th><th>Clients</th><th>Status</th></tr></thead>
                <tbody>
                  {#each aps as ap (ap.id)}
                    <tr>
                      <td><strong>{ap.name || ap.apMac}</strong></td>
                      <td>{ap.model || '—'}</td>
                      <td><CopyText value={ap.apMac} mono /></td>
                      <td><CopyText value={ap.ip} mono /></td>
                      <td>{ap.zoneName || '—'}</td>
                      <td>{#if ap.switchId}<button type="button" class="host-link" onclick={() => navigate(`/network/${ap.switchId}?port=${encodeURIComponent(ap.switchPort)}`)}>{ap.switchName} · {ap.switchPort}</button>{:else}—{/if}</td>
                      <td>{ap.clientCount}</td>
                      <td><span class="pill {ap.status.includes('Online') ? 'ok' : 'warn'}">{ap.status || '—'}</span></td>
                    </tr>
                  {/each}
                </tbody>
              </table>
            </div>
          </div>
        {/if}
      {/if}
    </div>
  </div>

{:else if mode === 'detail'}
  {#if detailLoading}
    <div class="ng-content"><div class="ng-empty">Loading device…</div></div>
  {:else if !detailDev}
    <div class="ng-content"><div class="ng-empty">Network device not found.</div></div>
  {:else}
    <header class="ng-topbar">
      <div class="ng-crumb">
        <button type="button" class="ng-btn sm" onclick={() => navigate('/network')}><ArrowLeft size={13} /> Network</button>
        <span class="ng-crumb-muted">/</span>
        <span>{detailDev.displayName}</span>
        <span class="pill {detailDev.lastError ? 'bad' : detailDev.lastSuccessAt ? 'ok' : ''}">{detailDev.lastError ? 'Error' : detailDev.lastSuccessAt ? 'OK' : 'Pending'}</span>
      </div>
      <div class="ng-toolbar-actions">
        <CopyText value={detailDev.host} mono className="muted" />
        {@render subNav('overview')}
        <button type="button" class="ng-btn primary" onclick={pollOne}><RefreshCw size={13} /> Poll now</button>
      </div>
    </header>

    <div class="ng-content">
      <div class="ng-pad">
        {#if detailDev.lastError}<div class="ng-alert bad"><strong>Last poll error:</strong> {detailDev.lastError}</div>{/if}
        <div class="ng-panel">
          <div class="ng-panel-hdr">
            <span>{detailDev.model || detailDev.modelHint || detailDev.kind}</span>
            <span class="ng-panel-hdr-sub">
              {#if detailDev.building}{detailDev.building} · {/if}
              {#if detailDev.firmware}{detailDev.firmware} · {/if}
              Uptime {fmtUptime(detailDev.uptimeSeconds)} · {detailDev.kind === 'switch' ? `${detailDev.upPortCount}/${detailDev.portCount} ports up · ${detailDev.macCount} MACs` : `${detailDev.apCount} APs · ${detailDev.clientCount} clients`}
            </span>
          </div>
        </div>

        {#if detailDev.kind === 'switch'}
          {#if selectedPort}
            <div class="ng-panel">
              <div class="ng-panel-hdr">
                <span>Port {selectedPort.ifName}{selectedPort.ifAlias ? ` — ${selectedPort.ifAlias}` : ''}</span>
                <span class="ng-panel-hdr-sub">
                  {selectedPort.role}{selectedPort.linkUp && selectedPort.speedMbps ? ` · ${selectedPort.speedMbps} Mbps` : ''}
                  {selectedPort.pvid ? ` · VLAN ${selectedPort.pvid}${selectedPort.vlanName ? ` (${selectedPort.vlanName})` : ''}` : ''}
                  {#if selectedPort.peerDeviceId}
                    · <button type="button" class="host-link" onclick={() => navigate(`/network/${selectedPort.peerDeviceId}`)}>{selectedPort.peerName}</button>
                  {:else if selectedPort.lldpSysName} · LLDP: {selectedPort.lldpSysName}{/if}
                </span>
              </div>
              <div class="ng-table-wrap" style="max-height:220px">
                <table class="ng-grid">
                  <thead><tr><th>MAC</th><th>Vendor</th><th>Device</th><th>IP</th><th>VLAN</th><th>Last Seen</th></tr></thead>
                  <tbody>
                    {#each selectedPort.sightings as m, i (`${m.mac}-${i}`)}
                      <tr>
                        <td><CopyText value={m.mac} mono /></td>
                        <td class="muted">{m.vendor || '—'}</td>
                        <td>{#if m.windowsDeviceId}<button type="button" class="host-link" onclick={() => navigate(`/devices/${m.windowsDeviceId}`)}>{m.windowsDeviceHost}</button>{:else}{m.hostname || 'Unmanaged'}{/if}</td>
                        <td><CopyText value={m.ip} mono /></td>
                        <td>{m.vlanId || '—'}</td>
                        <td>{relTime(m.lastSeenAt)}</td>
                      </tr>
                    {:else}
                      <tr><td colspan="6" class="ng-empty">No individual access MACs recorded on this port ({selectedPort.macCount} total learned).</td></tr>
                    {/each}
                  </tbody>
                </table>
              </div>
            </div>
          {/if}

          <div class="ng-panel">
            <div class="ng-panel-hdr">
              <span>Interactive Switch Faceplate</span>
              <div class="ng-inline-form">
                <div class="ng-seg">
                  {#each ([['all', 'All'], ['up', 'Up'], ['uplink', 'Uplinks'], ['ap', 'APs'], ['down', 'Down']] as const) as [k, lbl] (k)}
                    <button type="button" class={portFilter === k ? 'active' : ''} onclick={() => { portFilter = k; }}>{lbl}</button>
                  {/each}
                </div>
                <select class="ng-select" bind:value={vlanFilter} aria-label="Filter by VLAN">
                  <option value="">All VLANs</option>
                  {#each portVlans as v (v)}<option value={String(v)}>VLAN {v}</option>{/each}
                </select>
              </div>
            </div>
            <div class="ng-panel-body">
              <div class="ng-port-legend" style="margin-bottom:10px">
                <span><i class="ng-jack-dot up"></i>Access (up)</span>
                <span><i class="ng-jack-dot uplink"></i>Uplink / FW</span>
                <span><i class="ng-jack-dot downlink"></i>Downlink</span>
                <span><i class="ng-jack-dot ap"></i>AP</span>
                <span><i class="ng-jack-dot down"></i>Down</span>
                <span><i class="ng-jack-dot disabled"></i>Disabled</span>
              </div>
              {#each portGroups as [mod, list] (mod)}
                <div class="ng-port-group">
                  <div class="ng-port-group-lbl">{mod}</div>
                  <div class="ng-port-grid">
                    {#each list as p (p.ifIndex)}
                      {const cls = $derived(!p.adminUp ? 'disabled' : !p.linkUp ? 'down' : p.role === 'firewall' ? 'firewall' : p.role === 'uplink' ? 'uplink' : p.role === 'downlink' || p.role === 'peer' ? 'downlink' : p.role === 'ap' ? 'ap' : 'up')}
                      <button
                        type="button"
                        class="ng-jack {cls} {selectedPortIdx === p.ifIndex ? 'selected' : ''} {!matchesPort(p) ? 'dimmed' : ''}"
                        onclick={() => { selectedPortIdx = p.ifIndex; }}
                        title="{p.ifName}{p.ifAlias ? ` — ${p.ifAlias}` : ''}{p.pvid ? ` · VLAN ${p.pvid}` : ''} · {p.macCount} MACs"
                      >
                        <span class="ng-jack-name">{p.ifName}</span>
                        <span class="ng-jack-meta">{p.role === 'uplink' ? 'UP' : p.role === 'downlink' ? 'DN' : p.role === 'firewall' ? 'FW' : p.role === 'ap' ? 'AP' : p.pvid ? `V${p.pvid}` : '—'}</span>
                      </button>
                    {/each}
                  </div>
                </div>
              {/each}
            </div>
          </div>

          <div class="ng-panel" style="margin-bottom:0">
            <div class="ng-panel-hdr"><span>All Ports ({ports.length})</span></div>
            <div class="ng-table-wrap">
              <table class="ng-grid">
                <thead><tr><th>Port</th><th>Alias</th><th>Status</th><th>Speed</th><th>VLAN</th><th>Role</th><th>LLDP Neighbor</th><th>MACs</th></tr></thead>
                <tbody>
                  {#each ports.filter(matchesPort) as p (p.ifIndex)}
                    <tr class="row-clickable {selectedPortIdx === p.ifIndex ? 'selected' : ''}" onclick={() => { selectedPortIdx = p.ifIndex; }}>
                      <td><strong>{p.ifName}</strong></td>
                      <td>{p.ifAlias || '—'}</td>
                      <td>{#if !p.adminUp}<span class="pill">Disabled</span>{:else if p.linkUp}<span class="pill ok">Up</span>{:else}<span class="pill">Down</span>{/if}</td>
                      <td>{p.linkUp && p.speedMbps ? `${p.speedMbps} Mbps` : '—'}</td>
                      <td>{p.pvid ? `${p.pvid} ${p.vlanName ? `(${p.vlanName})` : ''}` : '—'}</td>
                      <td>
                        {#if !p.linkUp}—
                        {:else if p.role === 'firewall'}<span class="pill accent">Firewall</span>
                        {:else if p.role === 'uplink'}<span class="pill uplink">Uplink</span>
                        {:else if p.role === 'downlink'}<span class="pill downlink">Downlink</span>
                        {:else if p.role === 'ap'}<span class="pill warn">AP</span>
                        {:else}Access{/if}
                      </td>
                      <td>
                        {#if p.peerDeviceId}<button type="button" class="host-link" onclick={(e) => { e.stopPropagation(); navigate(`/network/${p.peerDeviceId}`); }}>{p.peerName}</button>
                        {:else}{p.lldpSysName || '—'}{/if}
                      </td>
                      <td>{p.macCount}</td>
                    </tr>
                  {/each}
                </tbody>
              </table>
            </div>
          </div>
        {:else}
          <div class="ng-panel">
            <div class="ng-panel-hdr"><span>Managed APs ({detailAPs.length})</span></div>
            <div class="ng-table-wrap">
              <table class="ng-grid">
                <thead><tr><th>AP Name</th><th>Model</th><th>MAC</th><th>IP</th><th>Zone</th><th>Switch Port</th><th>Clients</th><th>Status</th></tr></thead>
                <tbody>
                  {#each detailAPs as ap (ap.id)}
                    <tr>
                      <td><strong>{ap.name || ap.apMac}</strong></td>
                      <td>{ap.model || '—'}</td>
                      <td><CopyText value={ap.apMac} mono /></td>
                      <td><CopyText value={ap.ip} mono /></td>
                      <td>{ap.zoneName || '—'}</td>
                      <td>{#if ap.switchId}<button type="button" class="host-link" onclick={() => navigate(`/network/${ap.switchId}?port=${encodeURIComponent(ap.switchPort)}`)}>{ap.switchName} · {ap.switchPort}</button>{:else}—{/if}</td>
                      <td>{ap.clientCount}</td>
                      <td><span class="pill {ap.status.includes('Online') ? 'ok' : 'warn'}">{ap.status}</span></td>
                    </tr>
                  {/each}
                </tbody>
              </table>
            </div>
          </div>
          <div class="ng-panel" style="margin-bottom:0">
            <div class="ng-panel-hdr"><span>Wireless Clients ({detailClients.length})</span></div>
            <div class="ng-table-wrap">
              <table class="ng-grid">
                <thead><tr><th>MAC</th><th>Vendor</th><th>Device</th><th>AP</th><th>SSID</th><th>Radio / RSSI</th><th>IP</th><th>Last Seen</th></tr></thead>
                <tbody>
                  {#each detailClients as m, i (`${m.mac}-${i}`)}
                    <tr>
                      <td><CopyText value={m.mac} mono /></td>
                      <td class="muted">{m.vendor || '—'}</td>
                      <td>{#if m.windowsDeviceId}<button type="button" class="host-link" onclick={() => navigate(`/devices/${m.windowsDeviceId}`)}>{m.windowsDeviceHost}</button>{:else}{m.hostname || '—'}{/if}</td>
                      <td>{m.portName}</td>
                      <td>{m.ssid || '—'}</td>
                      <td>{m.radio}{m.rssi ? ` · ${m.rssi} dBm` : ''}</td>
                      <td><CopyText value={m.ip} mono /></td>
                      <td>{relTime(m.lastSeenAt)}</td>
                    </tr>
                  {/each}
                </tbody>
              </table>
            </div>
          </div>
        {/if}
      </div>
    </div>
  {/if}

{:else if mode === 'endpoints'}
  <header class="ng-topbar">
    <div class="ng-crumb"><span>Network Endpoints</span><span class="ng-crumb-badge">{filteredEndpoints.length} / {epSummary.total}</span></div>
    <div class="ng-toolbar-actions">{@render subNav('endpoints')}</div>
  </header>
  <div class="filters">
    <div class="filters-row">
      <div class="search-wrap" style="max-width:290px">
        <Search size={13} />
        <input class="ng-input" placeholder="Search MAC, OUI vendor, IP, hostname, AP…" bind:value={epQ} />
        {#if epQ}<button type="button" class="search-clear" onclick={() => { epQ = ''; }}><X size={12} /></button>{/if}
      </div>
      <div class="ng-seg">
        {#each ([['all', `All (${epSummary.total})`], ['managed', `Managed (${epSummary.managed})`], ['unmanaged', `Unmanaged (${epSummary.unmanaged})`]] as const) as [k, lbl] (k)}
          <button type="button" class={epScope === k ? 'active' : ''} onclick={() => { epScope = k; }}>{lbl}</button>
        {/each}
      </div>
      <div class="ng-seg">
        {#each ([['all', 'Any source'], ['wired', `Wired (${epSummary.wired})`], ['wireless', `Wi-Fi (${epSummary.wireless})`], ['arp', `ARP (${epSummary.arpOnly})`]] as const) as [k, lbl] (k)}
          <button type="button" class={epSource === k ? 'active' : ''} onclick={() => { epSource = k; }}>{lbl}</button>
        {/each}
      </div>
      <select class="ng-select" bind:value={epVlan}>
        <option value="">All VLANs</option>
        {#each epSummary.vlans as v (v)}<option value={String(v)}>VLAN {v}</option>{/each}
      </select>
    </div>
  </div>
  <div class="ng-content">
    <div class="ng-table-wrap" style="height:100%">
      {#if epLoading}
        <div class="ng-empty">Loading endpoints…</div>
      {:else}
        <table class="ng-grid">
          <thead><tr><th>MAC</th><th>Vendor (IEEE OUI)</th><th>IP</th><th>Device / Hostname</th><th>Source</th><th>Location</th><th>VLAN / SSID</th><th>Last Seen</th></tr></thead>
          <tbody>
            {#each filteredEndpoints.slice(0, epLimit) as e, i (`${e.mac}-${i}`)}
              <tr>
                <td><CopyText value={e.mac} mono /></td>
                <td class="muted">{e.vendor || '—'}</td>
                <td><CopyText value={e.ip} mono /></td>
                <td>{#if e.windowsDeviceId}<button type="button" class="host-link" onclick={() => navigate(`/devices/${e.windowsDeviceId}`)}>{e.windowsDeviceHost}</button>{:else}{e.hostname || '—'}{/if}</td>
                <td>
                  {#if e.sourceKind === 'wireless'}<span class="pill accent">Wi-Fi</span>
                  {:else if e.sourceKind === 'arp'}<span class="pill">ARP</span>
                  {:else if e.isUplink}<span class="pill warn">Uplink</span>
                  {:else}<span class="pill">Wired</span>{/if}
                </td>
                <td>
                  {#if e.sourceKind === 'wireless'}<button type="button" class="host-link" onclick={() => navigate(`/network/${e.netDeviceId}`)}>{e.portName}</button>
                  {:else if e.netDeviceId}<button type="button" class="host-link" onclick={() => navigate(`/network/${e.netDeviceId}?port=${encodeURIComponent(e.portName)}`)}>{e.netDeviceName}{e.portName ? ` · ${e.portName}` : ''}</button>
                  {:else}—{/if}
                </td>
                <td>{e.sourceKind === 'wireless' ? `${e.ssid || ''}${e.rssi ? ` (${e.rssi} dBm)` : ''}` : e.vlanId ? `VLAN ${e.vlanId}` : '—'}</td>
                <td>{relTime(e.lastSeenAt)}</td>
              </tr>
            {:else}
              <tr><td colspan="8" class="ng-empty">No matching endpoints.</td></tr>
            {/each}
            {#if filteredEndpoints.length > epLimit}
              <tr>
                <td colspan="8" style="text-align:center;padding:10px">
                  <button type="button" class="ng-btn sm" onclick={() => { epLimit += 500; }}>
                    Showing {epLimit} of {filteredEndpoints.length} endpoints — show more
                  </button>
                </td>
              </tr>
            {/if}
          </tbody>
        </table>
      {/if}
    </div>
  </div>

{:else}
  <header class="ng-topbar">
    <div class="ng-crumb"><span>Topology</span><span class="ng-crumb-badge">{topoNodes.length} nodes</span></div>
    <div class="ng-toolbar-actions">
      <button type="button" class="ng-btn {showAps ? 'active' : ''}" onclick={() => { showAps = !showAps; }}>
        <Wifi size={13} /> {showAps ? 'Hide APs' : 'Show APs'}
      </button>
      <button type="button" class="ng-btn sm" onclick={() => { pan.scale = Math.max(0.25, pan.scale / 1.18); }} title="Zoom out"><ZoomOut size={13} /></button>
      <button type="button" class="ng-btn sm" onclick={() => { pan.scale = Math.min(2.6, pan.scale * 1.18); }} title="Zoom in"><ZoomIn size={13} /></button>
      <button type="button" class="ng-btn sm" onclick={fitTopo}><Maximize2 size={12} /> Fit</button>
      {@render subNav('topology')}
    </div>
  </header>

  <div class="topo-legend-bar">
    <span><i class="topo-swatch sw-10g"></i>10G</span>
    <span><i class="topo-swatch sw-1g"></i>1G</span>
    <span><i class="topo-swatch sw-100m"></i>100M</span>
    <span><i class="topo-swatch sw-ap"></i>AP uplink</span>
    <span class="muted" style="margin-left:auto">Drag to pan · Scroll to zoom · Click a node to inspect</span>
  </div>

  <div class="topo-stage">
    <!-- svelte-ignore a11y_no_static_element_interactions -->
    <div
      bind:this={stageEl}
      class="topo-canvas {dragging ? 'panning' : ''}"
      onpointerdown={(e) => {
        if (e.button !== 0) return;
        dragState = { sx: e.clientX, sy: e.clientY, ox: pan.x, oy: pan.y, moved: false };
      }}
      onpointermove={(e) => {
        if (!dragState) return;
        const dx = e.clientX - dragState.sx;
        const dy = e.clientY - dragState.sy;
        if (!dragState.moved && (Math.abs(dx) > 4 || Math.abs(dy) > 4)) {
          dragState.moved = true;
          dragging = true;
          try { (e.currentTarget as HTMLElement).setPointerCapture(e.pointerId); } catch {}
        }
        if (dragState.moved) {
          pan = { ...pan, x: dragState.ox + dx, y: dragState.oy + dy };
        }
      }}
      onpointerup={() => {
        const wasMoved = !!dragState?.moved;
        dragging = false;
        if (!wasMoved) dragState = null;
        else setTimeout(() => { dragState = null; }, 0);
      }}
      onwheel={(e) => {
        e.preventDefault();
        const r = e.currentTarget.getBoundingClientRect();
        const cx = e.clientX - r.left;
        const cy = e.clientY - r.top;
        const f = e.deltaY < 0 ? 1.12 : 1 / 1.12;
        const ns = Math.max(0.25, Math.min(2.8, pan.scale * f));
        const ratio = ns / pan.scale;
        pan = { x: cx - (cx - pan.x) * ratio, y: cy - (cy - pan.y) * ratio, scale: ns };
      }}
    >
      <svg width="100%" height="100%">
        <g transform="translate({pan.x.toFixed(1)} {pan.y.toFixed(1)}) scale({pan.scale.toFixed(4)})">
          {#each topoEdges as e, i (i)}
            {const dim = $derived(connectedKeys && !(connectedKeys.has(e.fromKey) && connectedKeys.has(e.toKey)))}
            {const spd = $derived(e.speedMbps >= 10000 ? 'spd-10g' : e.speedMbps >= 1000 ? 'spd-1g' : '')}
            <g class="topo-edge {e.kind} {spd} {dim ? 'dimmed' : ''}">
              <path d={e.path} />
              {#if e.label && e.kind !== 'ap'}
                <rect class="topo-edge-bg" x={e.lx - e.labelW / 2} y={e.ly - 9} width={e.labelW} height={18} rx={3} />
                <text class="topo-edge-lbl" x={e.lx} y={e.ly} text-anchor="middle" dominant-baseline="central">{e.label}</text>
              {/if}
              {#if e.detail && e.kind !== 'ap'}
                <text class="topo-edge-ports" x={e.lx} y={e.ly + 16} text-anchor="middle" dominant-baseline="central">
                  {e.detail.length > 22 ? e.detail.slice(0, 21) + '…' : e.detail}
                </text>
              {/if}
            </g>
          {/each}
          {#each topoNodes as n (n.key)}
            {const dim = $derived(connectedKeys && !connectedKeys.has(n.key))}
            {const sel = $derived(topoSelected?.key === n.key)}
            {const sub = $derived(n.sub_label || '')}
            <!-- svelte-ignore a11y_click_events_have_key_events, a11y_no_static_element_interactions -->
            <g
              class="topo-node {n.kind} st-{n.status} {dim ? 'dimmed' : ''} {sel ? 'selected' : ''}"
              transform="translate({n.x},{n.y})"
              onclick={(ev) => {
                ev.stopPropagation();
                if (!dragState?.moved) topoSelected = sel ? null : n;
              }}
            >
              <rect x="0" y="0" width={n.width} height={n.height} rx="5" />
              {#if n.kind === 'switch'}
                <circle class="topo-dot {n.status}" cx="13" cy="18" r="4" />
                <text class="topo-title" x="23" y="18" dominant-baseline="central">{n.label}</text>
                <text class="topo-sub" x="11" y="36" dominant-baseline="central">{sub.length > 29 ? sub.slice(0, 28) + '…' : sub}</text>
                {#if n.port_summary}<text class="topo-meta" x="11" y="49" dominant-baseline="central">{n.port_summary}</text>{/if}
              {:else if n.kind === 'firewall'}
                <text class="topo-title" x={n.width / 2} y="19" text-anchor="middle" dominant-baseline="central">{n.label}</text>
                <text class="topo-sub" x={n.width / 2} y="36" text-anchor="middle" dominant-baseline="central">{sub}</text>
              {:else if n.kind === 'ap'}
                <circle class="topo-dot {n.status}" cx="12" cy="15" r="3.5" />
                <text class="topo-ap-title" x="21" y="15" dominant-baseline="central">{n.label}</text>
                <text class="topo-meta" x="12" y="30" dominant-baseline="central">{n.switch_port ? `${n.switch_port} · ` : ''}{sub}</text>
              {:else}
                <text class="topo-title" x={n.width / 2} y="18" text-anchor="middle" dominant-baseline="central">{n.label}</text>
                <text class="topo-sub" x={n.width / 2} y="35" text-anchor="middle" dominant-baseline="central">{sub}</text>
              {/if}
            </g>
          {/each}
        </g>
      </svg>
    </div>

    {#if topoSelected}
      <aside class="inspector" style="flex:0 0 290px">
        <div class="inspect-head">
          <Network size={14} /><strong>{topoSelected.label}</strong>
          <button type="button" onclick={() => { topoSelected = null; }}><X size={15} /></button>
        </div>
        <div class="inspect-body">
          <div class="inspect-name">
            <div class="inspect-title" style="color:var(--ng-ink)">{topoSelected.label}</div>
            <div class="inspect-sub"><span><i class="dot {topoSelected.status}"></i>{topoSelected.status}</span><span>· {topoSelected.kind}</span></div>
          </div>
          <dl class="inspect-dl">
            {#if topoSelected.sub_label}<dt>Details</dt><dd>{topoSelected.sub_label}</dd>{/if}
            {#if topoSelected.port_summary}<dt>Ports</dt><dd>{topoSelected.port_summary}</dd>{/if}
            {#if topoSelected.switch_port}<dt>Switch port</dt><dd>{topoSelected.switch_port}</dd>{/if}
            {#if topoSelected.client_count}<dt>Clients</dt><dd>{topoSelected.client_count}</dd>{/if}
            <dt>Tier</dt><dd>Depth {topoSelected.depth}</dd>
          </dl>
        </div>
        {#if topoSelected.device_id}
          <div class="inspect-footer">
            <button type="button" class="ng-btn primary sm" onclick={() => navigate(`/network/${topoSelected!.device_id}`)}>
              <ArrowUpRight size={12} /> Open switch faceplate
            </button>
          </div>
        {/if}
      </aside>
    {/if}
  </div>
{/if}
