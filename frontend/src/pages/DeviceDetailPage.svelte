<script lang="ts">
  import { ArrowLeft, ExternalLink, Search, Check, Server } from '@lucide/svelte';
  import type { DeviceDetailResponse } from '../types';
  import { apiJSON } from '../lib/api';
  import { fmtBytes, relTime } from '../lib/format';
  import CopyText from '../components/CopyText.svelte';

  type Tab = 'summary' | 'software' | 'network' | 'users' | 'history' | 'edit';

  let {
    id,
    search,
    navigate,
    onDeviceUpdated,
    notify,
  }: {
    id: string;
    search: URLSearchParams;
    navigate: (to: string, opts?: { replace?: boolean }) => void;
    onDeviceUpdated: () => void;
    notify: (text: string, kind?: 'ok' | 'bad' | 'info') => void;
  } = $props();

  const tab = $derived((search.get('tab') || 'summary') as Tab);
  let data = $state<DeviceDetailResponse | null>(null);
  let loading = $state(true);
  let err = $state('');
  let swFilter = $state('');
  let swScope = $state<'all' | 'machine' | 'user'>('all');
  let showRuntimes = $state(false);
  let form = $state({ roleOverride: '', room: '', owner: '', primaryUserOverride: '', notes: '', retired: false });
  let saving = $state(false);

  $effect(() => {
    const devId = id;
    let active = true;
    loading = true;
    err = '';
    apiJSON<DeviceDetailResponse>(`/api/ui/devices/${devId}`)
      .then((res) => {
        if (!active) return;
        data = res;
        form = {
          roleOverride: res.device.roleOverride || '',
          room: res.device.room || '',
          owner: res.device.owner || '',
          primaryUserOverride: res.device.primaryUserOverride || '',
          notes: res.device.notes || '',
          retired: res.device.retired,
        };
      })
      .catch((e) => { if (active) err = e.message || 'Failed to load device'; })
      .finally(() => { if (active) loading = false; });
    return () => { active = false; };
  });

  function setTab(nextTab: Tab) {
    const next = new URLSearchParams(search);
    next.set('tab', nextTab);
    navigate(`/devices/${id}?${next.toString()}`, { replace: true });
  }

  const filteredSW = $derived.by(() => {
    if (!data) return [];
    const q = swFilter.trim().toLowerCase();
    return data.software.filter((sw) => {
      if (!showRuntimes && sw.isRuntime) return false;
      if (swScope !== 'all' && sw.scope !== swScope) return false;
      if (q && !`${sw.name} ${sw.version} ${sw.publisher} ${sw.installUser}`.toLowerCase().includes(q)) return false;
      return true;
    });
  });

  async function saveMetadata(e: SubmitEvent) {
    e.preventDefault();
    saving = true;
    try {
      const updated = await apiJSON<DeviceDetailResponse>(`/api/ui/devices/${id}`, {
        method: 'PATCH',
        body: JSON.stringify(form),
      });
      data = updated;
      notify('Device metadata saved', 'ok');
      onDeviceUpdated();
      setTab('summary');
    } catch (e: any) {
      notify(e.message || 'Could not save metadata', 'bad');
    } finally {
      saving = false;
    }
  }
</script>

{#if loading && !data}
  <div class="ng-content"><div class="ng-empty">Loading device…</div></div>
{:else if err || !data}
  <div class="ng-content">
    <div class="ng-pad">
      <div class="ng-alert bad">{err || 'Device not found'}</div>
      <button type="button" class="ng-btn" onclick={() => navigate('/devices')}><ArrowLeft size={13} /> Back to inventory</button>
    </div>
  </div>
{:else}
  {const d = $derived(data.device)}
  <header class="ng-topbar">
    <div class="ng-crumb">
      <button type="button" class="ng-btn sm" onclick={() => window.history.length > 1 ? window.history.back() : navigate('/devices')}>
        <ArrowLeft size={13} /> Back
      </button>
      <span class="ng-crumb-muted">Devices /</span>
      <span>{d.hostname}</span>
      <span class="pill {d.status === 'active' ? 'ok' : d.status === 'stale' ? 'warn' : d.status === 'retired' ? '' : 'bad'}">{d.status}</span>
    </div>
    <div class="ng-toolbar-actions">
      <span class="pill accent">{d.role}</span>
      <span class="muted">Seen {relTime(d.lastSeenAt)}</span>
    </div>
  </header>

  <div class="ng-sheet-wrap">
    <div class="ng-sheet-tabs" role="tablist" aria-label="Device sections">
      {#each [
        ['summary', 'Summary', undefined],
        ['software', 'Software', data.software.filter((s) => !s.isRuntime).length],
        ['network', 'Network', data.nics.length],
        ['users', 'Users', data.profiles.length],
        ['history', 'History', data.changes.length],
        ['edit', 'Edit Metadata', undefined],
      ] as [k, label, cnt] (k)}
        <button
          type="button"
          role="tab"
          aria-selected={tab === k}
          class="ng-sheet-tab {tab === k ? 'active' : ''}"
          onclick={() => setTab(k as Tab)}
        >
          {label}
          {#if cnt !== undefined}<span class="tab-count">{cnt}</span>{/if}
        </button>
      {/each}
    </div>

    <div class="ng-sheet" role="tabpanel">
      {#if tab === 'summary'}
        <div class="ng-two-col" style="margin-bottom:12px">
          <div class="ng-panel" style="margin-bottom:0">
            <div class="ng-panel-hdr">
              <span>System Status</span>
              <span class="ng-panel-hdr-sub">{d.isVirtual ? 'Virtual Machine' : 'Physical'}</span>
            </div>
            <table class="ng-kv">
              <tbody>
                <tr><th>Hostname</th><td><CopyText value={d.fqdn || d.hostname} /></td></tr>
                <tr><th>Role</th><td><span class="pill accent">{d.role}</span>{#if d.roleOverride}<span class="muted"> (override)</span>{/if}</td></tr>
                {#if d.hypervisorHost}
                  <tr>
                    <th>{d.hypervisorKind === 'proxmox' ? 'Proxmox Host' : d.hypervisorKind === 'hyperv' ? 'Hyper-V Host' : 'Hypervisor'}</th>
                    <td>
                      {#if d.hypervisorHostId}
                        <button type="button" class="host-link" onclick={() => navigate(`/devices/${d.hypervisorHostId}`)}>{d.hypervisorName}</button>
                      {:else}{d.hypervisorHost}{/if}
                      {#if d.vmName && d.vmName !== d.hostname}<div class="muted" style="font-size:11.5px">VM: {d.vmName}</div>{/if}
                    </td>
                  </tr>
                {/if}
                <tr>
                  <th>Primary User</th>
                  <td>
                    {#if d.primaryUser}
                      <button type="button" class="host-link" onclick={() => navigate(`/users?u=${encodeURIComponent(d.primaryUser)}`)}>{d.primaryUser}</button>
                    {:else}—{/if}
                    {#if d.primaryUserOverride}<span class="muted"> (override)</span>{/if}
                  </td>
                </tr>
                <tr><th>Current User</th><td>{d.currentUser || 'None'}</td></tr>
                <tr><th>Location</th><td>{d.building || '—'}{d.room ? ` · ${d.room}` : ''}</td></tr>
                {#if d.primaryIp}
                  <tr><th>IP Address</th><td><CopyText value={d.primaryIp} mono />{#if d.ipFromNetwork}<span class="muted"> (via network)</span>{/if}</td></tr>
                {/if}
                {#if data.netLoc}
                  <tr>
                    <th>{data.netLoc.sourceKind === 'wireless' ? 'Wireless AP' : 'Switch Port'}</th>
                    <td>
                      <button
                        type="button"
                        class="host-link"
                        onclick={() => navigate(
                          data!.netLoc!.sourceKind === 'wireless'
                            ? `/network/${data!.netLoc!.netDeviceId}`
                            : `/network/${data!.netLoc!.netDeviceId}?port=${encodeURIComponent(data!.netLoc!.portName)}`,
                        )}
                      >
                        {data.netLoc.sourceKind === 'wireless'
                          ? `${data.netLoc.portName}${data.netLoc.ssid ? ` · ${data.netLoc.ssid}` : ''}`
                          : `${data.netLoc.netDeviceName} · ${data.netLoc.portName}`}
                      </button>
                      {#if data.netLoc.vlanId}<span class="muted"> (VLAN {data.netLoc.vlanId})</span>{/if}
                      {#if data.netLoc.rssi}<span class="muted"> ({data.netLoc.rssi} dBm)</span>{/if}
                      <div class="muted" style="font-size:11.5px">via <CopyText value={data.netLoc.mac} mono /> · {relTime(data.netLoc.lastSeenAt)}</div>
                    </td>
                  </tr>
                {/if}
                <tr><th>Owner</th><td>{d.owner || '—'}</td></tr>
                <tr><th>Last Seen</th><td>{relTime(d.lastSeenAt)} <span class="muted">(first: {relTime(d.firstSeenAt)})</span></td></tr>
              </tbody>
            </table>
          </div>

          <div class="ng-panel" style="margin-bottom:0">
            <div class="ng-panel-hdr">
              <span>Hardware &amp; OS</span>
              <span class="ng-panel-hdr-sub">{d.manufacturer}</span>
            </div>
            <table class="ng-kv">
              <tbody>
                <tr><th>Model / Serial</th><td>{d.model}{#if d.serial} · <CopyText value={d.serial} mono />{/if}</td></tr>
                <tr><th>SMBIOS UUID</th><td><CopyText value={d.smbiosUuid} mono /></td></tr>
                <tr><th>CPU / RAM</th><td>{d.cpuModel || '—'}{#if d.cpuCores} ({d.cpuCores}c/{d.cpuThreads}t){/if} · {fmtBytes(d.ramBytes)}</td></tr>
                <tr><th>OS / Build</th><td>{d.osName} {d.osVersion} <span class="mono">({d.osBuild})</span> {#if d.isEol}<span class="pill bad">EOL</span>{/if}</td></tr>
                <tr>
                  <th>Boot / Secure</th>
                  <td>
                    {d.bootMode || '—'} ·
                    {#if d.secureBoot === null}—
                    {:else if d.secureBoot}<span class="pill ok">Enabled</span>
                    {:else}<span class="pill warn">Disabled</span>{/if}
                  </td>
                </tr>
                <tr>
                  <th>Disk free</th>
                  <td>
                    {#if d.diskTotal > 0}
                      {d.diskFree === 0 ? '0 GB' : fmtBytes(d.diskFree)} of {fmtBytes(d.diskTotal)}
                      <span class={['disk-free', { low: d.lowDisk }]}>{d.diskFreePct}%</span>
                    {:else}—{/if}
                  </td>
                </tr>
                <tr><th>Time Sync</th><td>{d.timeSource || '—'}{#if d.timeOffsetMs !== null} · ±{d.timeOffsetMs.toFixed(1)}ms{/if} {#if d.clockDrift}<span class="pill warn">Drift</span>{/if}</td></tr>
                {#if d.intuneLastSyncAt}
                  <tr>
                    <th>Intune</th>
                    <td>
                      {#if d.deviceCategory}{d.deviceCategory} · {/if}
                      <span class="pill {d.intuneComplianceState === 'compliant' ? 'ok' : d.intuneComplianceState === 'noncompliant' ? 'bad' : ''}">{d.intuneComplianceState || 'unknown'}</span>
                      {#if d.intuneEncrypted !== null}
                        {' '}<span class="pill {d.intuneEncrypted ? 'ok' : 'warn'}">{d.intuneEncrypted ? 'Encrypted' : 'Not encrypted'}</span>
                      {/if}
                      {' '}<span class="muted">synced {relTime(d.intuneLastSyncAt)}</span>
                    </td>
                  </tr>
                {/if}
              </tbody>
            </table>
          </div>
        </div>

        {#if data.hostedVms.length > 0}
          <div class="ng-panel">
            <div class="ng-panel-hdr"><span>Hosted VMs ({data.hostedVms.length})</span></div>
            <div class="ng-panel-body" style="display:flex;gap:7px;flex-wrap:wrap">
              {#each data.hostedVms as vm (vm.id)}
                <button type="button" class="ng-btn" onclick={() => navigate(`/devices/${vm.id}`)}>
                  <Server size={12} />
                  <span class="dot {vm.status}" style="margin-right:0"></span>
                  <span>{vm.hostname}</span>
                  {#if vm.vmName && vm.vmName !== vm.hostname}<span class="muted">({vm.vmName})</span>{/if}
                </button>
              {/each}
            </div>
          </div>
        {/if}

        <div class="ng-two-col">
          <section class="ng-panel" style="margin-bottom:0">
            <div class="ng-panel-hdr">
              <span>Recent updates ({data.updateCount})</span>
              {#if data.updates?.length}<span class="ng-panel-hdr-sub">Microsoft Update Catalog</span>{/if}
            </div>
            {#if data.updates?.length}
              <table class="ng-kv">
                <tbody>
                  {#each data.updates as u (u.date || 'unknown')}
                    <tr>
                      <th style="width:120px">{u.date || 'Unknown'}</th>
                      <td>
                        <div class="update-links">
                          {#each u.items as it (it.kb)}
                            {#if it.linkable}
                              <a class="host-link" href="https://www.catalog.update.microsoft.com/Search.aspx?q={encodeURIComponent(it.kb)}" target="_blank" rel="noopener noreferrer">{it.kb} <ExternalLink size={11} /></a>
                            {:else}<span>{it.kb}</span>{/if}
                          {/each}
                        </div>
                      </td>
                    </tr>
                  {/each}
                </tbody>
              </table>
            {:else}
              <div class="ng-panel-body muted">No updates recorded.</div>
            {/if}
          </section>

          <section class="ng-panel" style="margin-bottom:0">
            <div class="ng-panel-hdr">
              <span>Notes</span>
              <button type="button" class="host-link" style="font-size:12px" onclick={() => setTab('edit')}>Edit notes</button>
            </div>
            <div class="ng-panel-body device-notes {d.notes ? '' : 'muted'}">{d.notes || 'No notes.'}</div>
          </section>
        </div>

      {:else if tab === 'software'}
        <div class="ng-panel" style="margin-bottom:0">
          <div class="ng-panel-hdr">
            <span>Installed Software ({filteredSW.length})</span>
            <div class="ng-inline-form">
              <div class="search-wrap" style="max-width:220px;min-width:150px">
                <Search size={12} />
                <input class="ng-input" placeholder="Name, version, user…" bind:value={swFilter} />
              </div>
              <div class="ng-seg">
                {#each (['all', 'machine', 'user'] as const) as s (s)}
                  <button type="button" class={swScope === s ? 'active' : ''} onclick={() => { swScope = s; }}>
                    {s[0].toUpperCase() + s.slice(1)}
                  </button>
                {/each}
              </div>
              <button type="button" class="ng-btn sm {showRuntimes ? 'active' : ''}" onclick={() => { showRuntimes = !showRuntimes; }}>
                {showRuntimes ? 'Hide runtimes' : 'Show runtimes'}
              </button>
            </div>
          </div>
          <div class="ng-table-wrap">
            <table class="ng-grid">
              <thead><tr><th>Name</th><th>Version</th><th>Publisher</th><th>Scope</th><th>Install User</th></tr></thead>
              <tbody>
                {#each filteredSW as sw, i (`${sw.id}-${sw.installUser}-${i}`)}
                  <tr>
                    <td><strong>{sw.name}</strong>{#if sw.isRuntime} <span class="pill">runtime</span>{/if}</td>
                    <td class="mono">{sw.version}</td>
                    <td>{sw.publisher}</td>
                    <td><span class="pill {sw.scope === 'user' ? 'accent' : ''}">{sw.scope}</span></td>
                    <td>{sw.installUser || '—'}</td>
                  </tr>
                {:else}
                  <tr><td colspan="5" class="ng-empty">No matching software entries.</td></tr>
                {/each}
              </tbody>
            </table>
          </div>
        </div>

      {:else if tab === 'network'}
        {#if data.netLoc}
          <div class="ng-alert">
            {#if data.netLoc.sourceKind === 'wireless'}
              Connected wirelessly via <strong>{data.netLoc.portName}</strong>{data.netLoc.ssid ? ` (${data.netLoc.ssid})` : ''}{data.netLoc.rssi ? ` · ${data.netLoc.rssi} dBm` : ''}
            {:else}
              Connected on switch port <button type="button" class="host-link" onclick={() => navigate(`/network/${data!.netLoc!.netDeviceId}?port=${encodeURIComponent(data!.netLoc!.portName)}`)}>{data.netLoc.netDeviceName} · {data.netLoc.portName}</button>{data.netLoc.vlanId ? ` (VLAN ${data.netLoc.vlanId})` : ''}
            {/if}
            <span> · <CopyText value={data.netLoc.mac} mono /></span>
          </div>
        {/if}
        <div class="ng-panel" style="margin-bottom:0">
          <div class="ng-panel-hdr"><span>Network Interfaces</span></div>
          <div class="ng-table-wrap">
            <table class="ng-grid">
              <thead><tr><th>Adapter</th><th>Type</th><th>Link</th><th>Speed</th><th>MAC</th><th>IPv4</th><th>Gateway</th><th>DHCP</th></tr></thead>
              <tbody>
                {#each data.nics as n, i (`${n.name}-${i}`)}
                  <tr>
                    <td>{n.name}{#if n.isVirtual} <span class="pill">virtual</span>{/if}</td>
                    <td>{n.type}</td>
                    <td><span class="pill {n.linkUp ? 'ok' : ''}">{n.linkUp ? 'Up' : 'Down'}</span></td>
                    <td>{n.speedMbps ? `${n.speedMbps} Mbps` : '—'}</td>
                    <td><CopyText value={n.mac} mono /></td>
                    <td><CopyText value={n.ipv4} mono /></td>
                    <td>{n.gateway || '—'}</td>
                    <td>{n.dhcp || '—'}</td>
                  </tr>
                {:else}
                  <tr><td colspan="8" class="ng-empty">No network interfaces recorded.</td></tr>
                {/each}
              </tbody>
            </table>
          </div>
        </div>

      {:else if tab === 'users'}
        <div class="ng-panel" style="margin-bottom:0">
          <div class="ng-panel-hdr"><span>User Profiles</span></div>
          <div class="ng-table-wrap">
            <table class="ng-grid">
              <thead><tr><th>Account</th><th>Last Use</th><th>Recent Logons</th><th>Status</th></tr></thead>
              <tbody>
                {#each data.profiles as p (p.username)}
                  <tr>
                    <td>
                      {#if !p.ignored}
                        <button type="button" class="host-link" onclick={() => navigate(`/users?u=${encodeURIComponent(p.canonicalUser)}`)}>{p.username}</button>
                      {:else}{p.username}{/if}
                    </td>
                    <td>{relTime(p.lastUse)}</td>
                    <td>{p.logons}</td>
                    <td>
                      {#if p.ignored}<span class="pill">Ignored</span>
                      {:else if p.isPrimary}<span class="pill ok">Primary</span>
                      {:else}<span class="pill">Candidate</span>{/if}
                    </td>
                  </tr>
                {:else}
                  <tr><td colspan="4" class="ng-empty">No user profiles recorded.</td></tr>
                {/each}
              </tbody>
            </table>
          </div>
        </div>

      {:else if tab === 'history'}
        <div class="ng-panel" style="margin-bottom:0">
          <div class="ng-panel-hdr"><span>Change Timeline</span></div>
          <div class="ng-table-wrap">
            <table class="ng-grid">
              <thead><tr><th>Time</th><th>Category</th><th>Summary</th></tr></thead>
              <tbody>
                {#each data.changes as c, i (i)}
                  <tr>
                    <td>{relTime(c.date)}</td>
                    <td><span class="pill accent">{c.category}</span></td>
                    <td class="wrap">{c.summary}</td>
                  </tr>
                {:else}
                  <tr><td colspan="3" class="ng-empty">No changes recorded yet.</td></tr>
                {/each}
              </tbody>
            </table>
          </div>
        </div>

      {:else if tab === 'edit'}
        <div class="ng-panel" style="margin-bottom:0;max-width:760px">
          <div class="ng-panel-hdr"><span>Device Properties</span></div>
          <div class="ng-panel-body">
            <form class="ng-form-grid" onsubmit={saveMetadata}>
              <div class="ng-field">
                <label for="ed-role">Role Override</label>
                <select id="ed-role" class="ng-select" bind:value={form.roleOverride}>
                  <option value="">Automatic ({d.roleDetected})</option>
                  <option value="desktop">desktop</option>
                  <option value="server">server</option>
                  <option value="appliance">appliance</option>
                  <option value="lab">lab</option>
                </select>
              </div>
              <div class="ng-field">
                <label for="ed-room">Room / Location</label>
                <input id="ed-room" class="ng-input" bind:value={form.room} />
              </div>
              <div class="ng-field">
                <label for="ed-user">Primary User Override</label>
                <input id="ed-user" class="ng-input" bind:value={form.primaryUserOverride} placeholder="Automatic" />
              </div>
              <div class="ng-field">
                <label for="ed-owner">Owner / Department</label>
                <input id="ed-owner" class="ng-input" bind:value={form.owner} />
              </div>
              <div class="ng-field full">
                <label for="ed-notes">Notes</label>
                <textarea id="ed-notes" class="ng-textarea" rows="5" bind:value={form.notes}></textarea>
              </div>
              <div class="ng-field full" style="display:flex;justify-content:space-between;align-items:center">
                <label style="display:inline-flex;align-items:center;gap:6px;text-transform:none;font-size:13px;color:var(--ng-ink);margin:0">
                  <input type="checkbox" bind:checked={form.retired} /> Mark device as retired
                </label>
                <button type="submit" class="ng-btn primary" disabled={saving}>
                  <Check size={13} /> {saving ? 'Saving…' : 'Save Changes'}
                </button>
              </div>
            </form>
          </div>
        </div>
      {/if}
    </div>
  </div>
{/if}
