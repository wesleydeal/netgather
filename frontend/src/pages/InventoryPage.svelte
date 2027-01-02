<script lang="ts">
  import {
    X, PanelRight, Download, ChevronUp, ChevronDown, ArrowUpRight,
    Monitor, Server, Box, History, Edit3, Check, Menu,
  } from '@lucide/svelte';
  import type { BootstrapData, DeviceDetailResponse, DeviceSummary } from '../types';
  import { cmpIP, collectionTitle, FLAG_META, fmtBytes, matchCollection, platLabel, relTime, shortUser } from '../lib/format';
  import { apiJSON } from '../lib/api';
  import { compileFilter, type FilterToken, type SavedView } from '../lib/tokens';
  import CopyText from '../components/CopyText.svelte';
  import InventorySidebar from '../components/InventorySidebar.svelte';
  import TokenFilterBar from '../components/TokenFilterBar.svelte';

  type SortKey = 'hostname' | 'status' | 'seen' | 'user' | 'location' | 'ip' | 'role' | 'os' | 'ram' | 'disk';

  const COLS: { key: SortKey | ''; label: string; hideNarrow?: boolean }[] = [
    { key: 'hostname', label: 'Hostname' },
    { key: 'status', label: 'Status' },
    { key: 'seen', label: 'Last seen' },
    { key: 'user', label: 'User' },
    { key: 'location', label: 'Location' },
    { key: '', label: 'Flags' },
    { key: 'ip', label: 'IP address' },
    { key: 'role', label: 'Role', hideNarrow: true },
    { key: 'os', label: 'OS', hideNarrow: true },
    { key: 'ram', label: 'RAM', hideNarrow: true },
    { key: 'disk', label: 'Disk free', hideNarrow: true },
  ];

  let {
    data,
    search,
    navigate,
    onDeviceUpdated,
    notify,
  }: {
    data: BootstrapData;
    search: URLSearchParams;
    navigate: (to: string, opts?: { replace?: boolean }) => void;
    onDeviceUpdated: () => void;
    notify: (text: string, kind?: 'ok' | 'bad' | 'info') => void;
  } = $props();

  const col = $derived(search.get('col') || 'all');
  const q = $derived(search.get('q') || '');
  const statusF = $derived(search.get('status') || '');
  const roleF = $derived(search.get('role') || '');
  const platF = $derived(search.get('platform') || '');
  const bldgF = $derived(search.get('building') || '');
  const issueF = $derived(search.get('issue') || '');
  const swName = $derived(search.get('sw_name') || '');
  const swVer = $derived(search.get('sw_ver') || '');
  const swIdsParam = $derived(search.get('sw_ids') || '');
  const sortKey = $derived((search.get('sort') || 'hostname') as SortKey);
  const sortDir = $derived(search.get('dir') === 'desc' ? 'desc' : 'asc');

  let sidebarOpen = $state(false);
  let inspectorOpen = $state(true);
  try {
    inspectorOpen = !sessionStorage.getItem('ng-inspector-closed');
  } catch {}
  let selectedId = $state('');
  let editing = $state(false);
  let editDraft = $state({ roleOverride: '', room: '', owner: '', primaryUserOverride: '', retired: false });
  let saving = $state(false);
  let localQ = $state('');

  let savedViews = $state<SavedView[]>((() => {
    try {
      const raw = localStorage.getItem('ng-saved-views');
      if (raw) return JSON.parse(raw);
    } catch {}
    return [
      {
        id: 'preset-unenc-intune',
        name: 'Intune unencrypted',
        col: 'all',
        tokens: [{ key: 'intune', value: 'enrolled' }, { key: 'encrypted', value: 'no' }],
        q: '',
      },
    ];
  })());

  function persistViews(next: SavedView[]) {
    savedViews = next;
    try { localStorage.setItem('ng-saved-views', JSON.stringify(next)); } catch {}
  }

  $effect(() => {
    localQ = q;
  });

  $effect(() => {
    const cur = localQ;
    if (cur === q) return;
    if (/^[a-zA-Z]+:/.test(cur.trim())) return;
    const t = setTimeout(() => {
      const next = new URLSearchParams(search);
      if (!cur) next.delete('q');
      else next.set('q', cur);
      const qs = next.toString();
      navigate(`/devices${qs ? `?${qs}` : ''}`, { replace: true });
    }, 90);
    return () => clearTimeout(t);
  });

  const tokens = $derived.by<FilterToken[]>(() => {
    const out: FilterToken[] = [];
    if (statusF) out.push({ key: 'status', value: statusF });
    if (roleF) out.push({ key: 'role', value: roleF });
    if (platF) out.push({ key: 'platform', value: platF });
    if (bldgF) out.push({ key: 'building', value: bldgF });
    if (issueF) out.push({ key: 'flag', value: issueF });
    for (const raw of search.getAll('f')) {
      const idx = raw.indexOf(':');
      if (idx > 0) out.push({ key: raw.slice(0, idx), value: raw.slice(idx + 1) });
    }
    return out;
  });

  function setTokens(nextTokens: FilterToken[], clearQuery = false) {
    const next = new URLSearchParams();
    next.set('col', col);
    if (sortKey !== 'hostname') next.set('sort', sortKey);
    if (sortDir !== 'asc') next.set('dir', sortDir);
    if (clearQuery) localQ = '';
    else if (localQ.trim()) next.set('q', localQ.trim());
    if (swName) next.set('sw_name', swName);
    if (swVer) next.set('sw_ver', swVer);
    if (swIdsParam) next.set('sw_ids', swIdsParam);
    for (const t of nextTokens) next.append('f', `${t.key}:${t.value}`);
    navigate(`/devices?${next.toString()}`, { replace: true });
  }

  function setParam(updates: Record<string, string>) {
    const next = new URLSearchParams(search);
    for (const [k, v] of Object.entries(updates)) {
      if (!v) next.delete(k);
      else next.set(k, v);
    }
    const qs = next.toString();
    navigate(`/devices${qs ? `?${qs}` : ''}`, { replace: true });
  }

  const swIdSet = $derived(swIdsParam ? new Set(swIdsParam.split(',').filter(Boolean)) : null);
  const colDevices = $derived(data.devices.filter((d) => matchCollection(d, col) && (!swIdSet || swIdSet.has(d.id))));

  const savedViewCounts = $derived.by(() => {
    const map: Record<string, number> = {};
    for (const sv of savedViews) {
      const ql = (sv.q || '').trim().toLowerCase();
      const matches = compileFilter(sv.tokens);
      map[sv.id] = data.devices.filter((d) => {
        if (!matchCollection(d, sv.col || 'all')) return false;
        if (!matches(d)) return false;
        if (ql && !`${d.hostname} ${d.primaryIp} ${d.primaryUser} ${d.building} ${d.room} ${d.osLabel}`.toLowerCase().includes(ql)) return false;
        return true;
      }).length;
    }
    return map;
  });

  const filtered = $derived.by(() => {
    const rawQ = localQ.trim();
    const ql = /^[a-zA-Z]+:/.test(rawQ) ? '' : rawQ.toLowerCase();
    const matches = compileFilter(tokens);
    const list = colDevices.filter((d) => {
      if (!matches(d)) return false;
      if (ql) {
        const hay = [
          d.hostname, d.domain, d.role, d.primaryUser, d.currentUser,
          d.building, d.room, d.hypervisorHost, d.hypervisorName,
          d.osLabel, d.osBuild, d.primaryIp, d.primaryMac, d.serial, d.model,
          d.manufacturer, d.intuneComplianceState, d.deviceCategory,
          d.netLoc?.shortLabel || '',
        ].join(' ').toLowerCase();
        if (!hay.includes(ql)) return false;
      }
      return true;
    });
    const mult = sortDir === 'desc' ? -1 : 1;
    list.sort((a, b) => {
      switch (sortKey) {
        case 'status': return mult * a.status.localeCompare(b.status);
        case 'role': return mult * a.role.localeCompare(b.role);
        case 'user': return mult * shortUser(a.primaryUser || a.currentUser).localeCompare(shortUser(b.primaryUser || b.currentUser));
        case 'location': {
          const ka = a.isVirtual ? `virtual ${a.hypervisorName || a.hypervisorHost}` : `${a.building} ${a.room}`;
          const kb = b.isVirtual ? `virtual ${b.hypervisorName || b.hypervisorHost}` : `${b.building} ${b.room}`;
          return mult * ka.localeCompare(kb);
        }
        case 'os': return mult * a.osLabel.localeCompare(b.osLabel);
        case 'ram': return mult * (a.ramBytes - b.ramBytes);
        case 'disk': return mult * (a.diskFreePct - b.diskFreePct);
        case 'ip': return mult * cmpIP(a.primaryIp, b.primaryIp);
        case 'seen': return mult * a.lastSeenAt.localeCompare(b.lastSeenAt);
        default: return mult * a.hostname.toLowerCase().localeCompare(b.hostname.toLowerCase());
      }
    });
    return list;
  });

  const selectedIndex = $derived.by(() => {
    const i = filtered.findIndex((d) => d.id === selectedId);
    return i >= 0 ? i : 0;
  });
  const selectedDevice: DeviceSummary | null = $derived(filtered[selectedIndex] || null);

  $effect(() => {
    const d = selectedDevice;
    if (d) {
      editDraft = {
        roleOverride: d.roleOverride || '',
        room: d.room || '',
        owner: '',
        primaryUserOverride: '',
        retired: d.retired,
      };
      editing = false;
    }
  });

  function toggleInspector() {
    inspectorOpen = !inspectorOpen;
    try {
      if (inspectorOpen) sessionStorage.removeItem('ng-inspector-closed');
      else sessionStorage.setItem('ng-inspector-closed', '1');
    } catch {}
  }

  function closeInspector() {
    inspectorOpen = false;
    try { sessionStorage.setItem('ng-inspector-closed', '1'); } catch {}
  }

  $effect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.metaKey || e.ctrlKey || e.altKey) return;
      const t = e.target as HTMLElement;
      if (t?.matches('input,select,textarea') || t?.isContentEditable) return;
      if (e.key === 'i') {
        e.preventDefault();
        toggleInspector();
      } else if ((e.key === 'ArrowDown' || e.key === 'j') && filtered.length) {
        e.preventDefault();
        selectedId = filtered[Math.min(selectedIndex + 1, filtered.length - 1)].id;
      } else if ((e.key === 'ArrowUp' || e.key === 'k') && filtered.length) {
        e.preventDefault();
        selectedId = filtered[Math.max(selectedIndex - 1, 0)].id;
      } else if (e.key === 'Enter' && selectedDevice && inspectorOpen) {
        e.preventDefault();
        navigate(`/devices/${selectedDevice.id}`);
      } else if (e.key === 'Escape' && inspectorOpen && !editing) {
        closeInspector();
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  });

  function handleSort(key: SortKey) {
    if (sortKey === key) setParam({ dir: sortDir === 'asc' ? 'desc' : 'asc' });
    else setParam({ sort: key, dir: key === 'seen' ? 'desc' : 'asc' });
  }

  async function openQuickEdit() {
    if (!selectedDevice) return;
    editing = true;
    try {
      const detail = await apiJSON<DeviceDetailResponse>(`/api/ui/devices/${selectedDevice.id}`);
      editDraft = {
        roleOverride: detail.device.roleOverride || '',
        room: detail.device.room || '',
        owner: detail.device.owner || '',
        primaryUserOverride: detail.device.primaryUserOverride || '',
        retired: !!detail.device.retired,
      };
    } catch {}
  }

  async function saveQuickEdit(e: SubmitEvent) {
    e.preventDefault();
    if (!selectedDevice) return;
    saving = true;
    try {
      await apiJSON(`/api/ui/devices/${selectedDevice.id}`, {
        method: 'PATCH',
        body: JSON.stringify(editDraft),
      });
      editing = false;
      notify(`Saved ${selectedDevice.hostname}`, 'ok');
      onDeviceUpdated();
    } catch (err: any) {
      notify(err.message || 'Save failed', 'bad');
    } finally {
      saving = false;
    }
  }

  const csvURL = $derived.by(() => {
    const p = new URLSearchParams({ col, sort: sortKey, dir: sortDir });
    if (localQ.trim()) p.set('q', localQ.trim());
    for (const t of tokens) p.append('f', `${t.key}:${t.value}`);
    return `/devices.csv?${p.toString()}`;
  });

  const title = $derived(swName ? `${swName} ${swVer}`.trim() : collectionTitle(col));
</script>

<div class="ng-body with-sidebar">
  <button type="button" class="menu-toggle" aria-expanded={sidebarOpen} onclick={() => { sidebarOpen = !sidebarOpen; }}>
    <Menu size={15} /> Collections
  </button>

  <InventorySidebar
    counts={data.counts}
    activeCol={col}
    onSelectCol={(nextCol) => {
      const next = new URLSearchParams(search);
      next.set('col', nextCol);
      navigate(`/devices?${next.toString()}`);
    }}
    open={sidebarOpen}
    onCloseMobile={() => { sidebarOpen = false; }}
    {savedViews}
    {savedViewCounts}
    onApplySavedView={(sv) => {
      const next = new URLSearchParams({ col: sv.col || 'all' });
      if (sv.q) next.set('q', sv.q);
      for (const t of sv.tokens) next.append('f', `${t.key}:${t.value}`);
      navigate(`/devices?${next.toString()}`);
    }}
    onDeleteSavedView={(id) => {
      persistViews(savedViews.filter((v) => v.id !== id));
      notify('Removed saved view', 'info');
    }}
  />

  <main class="ng-workspace">
    <header class="ng-topbar">
      <div class="ng-crumb">
        {#if swName}<span class="ng-crumb-muted">Software /</span>{/if}
        <span>{title}</span>
        <span class="ng-crumb-badge">{filtered.length}</span>
      </div>
      <div class="ng-toolbar-actions">
        {#if swName}
          <button type="button" class="ng-btn sm active" onclick={() => navigate('/devices')}>Clear software ×</button>
        {/if}
        {#if filtered.length > 0}
          <button type="button" class="ng-btn {inspectorOpen ? 'active' : ''}" onclick={toggleInspector}>
            <PanelRight size={13} /> Inspector
          </button>
        {/if}
        <a class="ng-btn" href={csvURL}><Download size={13} /> Export CSV</a>
      </div>
    </header>

    <TokenFilterBar
      devices={colDevices}
      {tokens}
      bind:query={localQ}
      onTokensChange={setTokens}
      onReset={() => { localQ = ''; navigate('/devices'); }}
      onSaveView={(name) => {
        persistViews([...savedViews, { id: `sv-${Date.now()}`, name, col, tokens, q: localQ.trim() }]);
        notify(`Saved view “${name}”`, 'ok');
      }}
      showReset={tokens.length > 0 || !!localQ.trim() || col !== 'all' || !!swName}
    />

    <div class="device-work {inspectorOpen && selectedDevice ? 'inspector-open' : ''}">
      <div class="ng-table-wrap">
        <table class="ng-grid sticky-col-table">
          <thead>
            <tr>
              {#each COLS as c (c.label)}
                <th
                  class="{c.key ? 'sortable' : ''} {c.hideNarrow ? 'hide-narrow' : ''}"
                  aria-sort={c.key && c.key === sortKey ? (sortDir === 'asc' ? 'ascending' : 'descending') : undefined}
                  onclick={c.key ? () => handleSort(c.key as SortKey) : undefined}
                >
                  <span class="th-inner">
                    {c.label}
                    {#if c.key && c.key === sortKey}
                      {#if sortDir === 'asc'}<ChevronUp size={12} />{:else}<ChevronDown size={12} />{/if}
                    {/if}
                  </span>
                </th>
              {/each}
            </tr>
          </thead>
          <tbody>
            {#each filtered as d (d.id)}
              {const sel = $derived(inspectorOpen && selectedDevice?.id === d.id)}
              <tr
                class="row-clickable {sel ? 'selected' : ''}"
                onclick={() => { selectedId = d.id; if (!inspectorOpen) inspectorOpen = true; }}
                ondblclick={() => navigate(`/devices/${d.id}`)}
              >
                <td>
                  <div style="display:inline-flex;align-items:center;gap:6px">
                    {#if d.role === 'server'}<Server size={13} class="muted" />{:else}<Monitor size={13} class="muted" />{/if}
                    <button type="button" class="host-link" onclick={(e) => { e.stopPropagation(); navigate(`/devices/${d.id}`); }}>
                      {d.hostname}
                    </button>
                  </div>
                </td>
                <td><span class="dot {d.status}"></span>{d.status}</td>
                <td title={d.lastSeenAt}>{relTime(d.lastSeenAt)}</td>
                <td title={d.primaryUser || d.currentUser}>{shortUser(d.primaryUser || d.currentUser)}</td>
                <td>
                  {#if d.isVirtual}
                    {#if d.hypervisorHostId}
                      <button type="button" class="host-link" style="font-weight:500" onclick={(e) => { e.stopPropagation(); navigate(`/devices/${d.hypervisorHostId}`); }}>{d.hypervisorName}</button>
                    {:else}
                      {d.hypervisorHost || 'Virtual'}
                    {/if}
                  {:else if d.building}
                    {d.building}{#if d.room}<span class="muted"> · {d.room}</span>{/if}
                  {:else}
                    {d.room || '—'}
                  {/if}
                </td>
                <td>
                  <div class="flags-cell">
                    {#each d.flags || [] as fk (fk)}
                      {const m = $derived(FLAG_META[fk])}
                      {#if m}<span class="pill {m.sev}" title={m.label}>{m.short}</span>{/if}
                    {/each}
                  </div>
                </td>
                <td><CopyText value={d.primaryIp} mono /></td>
                <td class="hide-narrow">{d.role}</td>
                <td class="hide-narrow" title="{d.osName} {d.osVersion} ({d.osBuild})" style="max-width:185px;overflow:hidden;text-overflow:ellipsis">{d.osLabel}</td>
                <td class="hide-narrow">{fmtBytes(d.ramBytes)}</td>
                <td class="hide-narrow">
                  {#if d.diskTotal > 0}
                    <span class={['disk-free', { low: d.lowDisk }]}
                      title="{d.diskFree === 0 ? '0 GB' : fmtBytes(d.diskFree)} free of {fmtBytes(d.diskTotal)}">{d.diskFreePct}%</span>
                  {:else}
                    <span class="muted">—</span>
                  {/if}
                </td>
              </tr>
            {:else}
              <tr><td colspan="11" class="ng-empty">No devices match the current filters.</td></tr>
            {/each}
          </tbody>
        </table>
      </div>

      {#if inspectorOpen && selectedDevice}
        <aside class="inspector" aria-label="Device inspector">
          <div class="inspect-head">
            <PanelRight size={14} />
            <strong>{selectedDevice.hostname}</strong>
            <button type="button" disabled={selectedIndex <= 0} onclick={() => { selectedId = filtered[selectedIndex - 1].id; }} title="Previous (↑)">
              <ChevronUp size={15} />
            </button>
            <button type="button" disabled={selectedIndex >= filtered.length - 1} onclick={() => { selectedId = filtered[selectedIndex + 1].id; }} title="Next (↓)">
              <ChevronDown size={15} />
            </button>
            <button type="button" onclick={closeInspector} title="Close (Esc)"><X size={15} /></button>
          </div>

          <div class="inspect-body">
            <div class="inspect-name">
              <div class="inspect-name-row">
                <button type="button" class="host-link inspect-title" onclick={() => navigate(`/devices/${selectedDevice.id}`)}>
                  {selectedDevice.hostname} <ArrowUpRight size={14} />
                </button>
                <button type="button" class="ng-btn sm {editing ? 'active' : ''}" onclick={() => editing ? (editing = false) : openQuickEdit()}>
                  <Edit3 size={11} /> {editing ? 'Cancel' : 'Edit'}
                </button>
              </div>
              <div class="inspect-sub">
                <span><i class="dot {selectedDevice.status}"></i>{selectedDevice.status}</span>
                <span>· {selectedDevice.role}</span>
                {#if selectedDevice.isVirtual}<span>· VM</span>{/if}
                <span>· {platLabel(selectedDevice.platform)}</span>
              </div>
            </div>

            {#if editing}
              <form class="inspect-edit-form" onsubmit={saveQuickEdit}>
                <div>
                  <label for="qe-role">Role override</label>
                  <select id="qe-role" class="ng-select" bind:value={editDraft.roleOverride}>
                    <option value="">Automatic ({selectedDevice.roleDetected})</option>
                    <option value="desktop">desktop</option>
                    <option value="server">server</option>
                    <option value="lab">lab</option>
                    <option value="appliance">appliance</option>
                  </select>
                </div>
                <div>
                  <label for="qe-room">Room / Location</label>
                  <input id="qe-room" class="ng-input" bind:value={editDraft.room} />
                </div>
                <div>
                  <label for="qe-owner">Owner / Department</label>
                  <input id="qe-owner" class="ng-input" bind:value={editDraft.owner} />
                </div>
                <div>
                  <label for="qe-user">Primary user override</label>
                  <input id="qe-user" class="ng-input" bind:value={editDraft.primaryUserOverride} placeholder="Automatic" />
                </div>
                <label style="display:flex;align-items:center;gap:6px;text-transform:none;font-size:12.5px;color:var(--ng-ink)">
                  <input type="checkbox" bind:checked={editDraft.retired} /> Retired
                </label>
                <button type="submit" class="ng-btn primary" disabled={saving}>
                  <Check size={13} /> {saving ? 'Saving…' : 'Save changes'}
                </button>
              </form>
            {:else}
              <dl class="inspect-dl">
                <dt>Last seen</dt><dd title={selectedDevice.lastSeenAt}>{relTime(selectedDevice.lastSeenAt)}</dd>
                <dt>Primary user</dt>
                <dd>
                  {#if selectedDevice.primaryUser}
                    <button type="button" class="host-link" style="font-weight:550" onclick={() => navigate(`/users?u=${encodeURIComponent(selectedDevice.primaryUserShort)}`)}>
                      {selectedDevice.primaryUser}
                    </button>
                  {:else}—{/if}
                </dd>
                <dt>Current user</dt><dd>{selectedDevice.currentUser || '—'}</dd>
                <dt>Location</dt><dd>{selectedDevice.building || '—'}{selectedDevice.room ? ` · ${selectedDevice.room}` : ''}</dd>
                {#if selectedDevice.netLoc}
                  <dt>{selectedDevice.netLoc.sourceKind === 'wireless' ? 'AP' : 'Switch port'}</dt>
                  <dd>
                    <button
                      type="button"
                      class="host-link"
                      style="font-weight:550"
                      onclick={() => navigate(
                        selectedDevice.netLoc!.sourceKind === 'wireless'
                          ? `/network/${selectedDevice.netLoc!.netDeviceId}`
                          : `/network/${selectedDevice.netLoc!.netDeviceId}?port=${encodeURIComponent(selectedDevice.netLoc!.portName)}`,
                      )}
                    >
                      {selectedDevice.netLoc.shortLabel}
                    </button>
                  </dd>
                {/if}
                {#if selectedDevice.isVirtual}
                  <dt>Host</dt>
                  <dd>
                    {#if selectedDevice.hypervisorHostId}
                      <button type="button" class="host-link" onclick={() => navigate(`/devices/${selectedDevice.hypervisorHostId}`)}>
                        {selectedDevice.hypervisorName}
                      </button>
                    {:else}{selectedDevice.hypervisorHost || '—'}{/if}
                  </dd>
                {/if}
                <dt>IP address</dt><dd><CopyText value={selectedDevice.primaryIp} mono /></dd>
                <dt>MAC</dt><dd><CopyText value={selectedDevice.primaryMac} mono /></dd>
              </dl>

              <div class="inspect-sec">System</div>
              <dl class="inspect-dl">
                <dt>Model</dt><dd>{selectedDevice.model || '—'}</dd>
                <dt>Serial</dt><dd><CopyText value={selectedDevice.serial} mono /></dd>
                <dt>OS</dt><dd>{selectedDevice.osLabel}</dd>
                <dt>Build</dt><dd class="mono">{selectedDevice.osBuild || '—'}</dd>
                <dt>Last update</dt><dd>{selectedDevice.latestKbDate || 'Unknown'}</dd>
                <dt>Secure Boot</dt>
                <dd>
                  {#if selectedDevice.secureBoot === null}Unknown
                  {:else if selectedDevice.secureBoot}<span class="pill ok">Enabled</span>
                  {:else}<span class="pill warn">Disabled</span>{/if}
                </dd>
                <dt>Memory</dt><dd>{fmtBytes(selectedDevice.ramBytes)}</dd>
                <dt>Disk free ({selectedDevice.diskFreePct}%)</dt>
                <dd>{selectedDevice.diskTotal > 0 ? `${fmtBytes(selectedDevice.diskFree)} / ${fmtBytes(selectedDevice.diskTotal)}` : '—'}</dd>
              </dl>
              {#if selectedDevice.diskTotal > 0}
                <div class="capacity {selectedDevice.lowDisk ? 'low' : ''}">
                  <div style="width:{Math.max(2, 100 - selectedDevice.diskFreePct)}%"></div>
                </div>
              {/if}

              {#if (selectedDevice.flags || []).length > 0}
                <div class="inspect-flags">
                  {#each selectedDevice.flags || [] as fk (fk)}
                    {const m = $derived(FLAG_META[fk])}
                    {#if m}<div class={m.sev === 'bad' ? 'critical' : ''}>• {m.label} — {m.hint}</div>{/if}
                  {/each}
                </div>
              {/if}
            {/if}
          </div>

          <div class="inspect-footer">
            <button type="button" class="ng-btn primary sm" onclick={() => navigate(`/devices/${selectedDevice.id}`)}>
              <ArrowUpRight size={12} /> Full details
            </button>
            <button type="button" class="ng-btn sm" onclick={() => navigate(`/devices/${selectedDevice.id}?tab=software`)}>
              <Box size={12} /> Software
            </button>
            <button type="button" class="ng-btn sm" onclick={() => navigate(`/devices/${selectedDevice.id}?tab=history`)}>
              <History size={12} /> History
            </button>
          </div>
        </aside>
      {/if}
    </div>
  </main>
</div>
