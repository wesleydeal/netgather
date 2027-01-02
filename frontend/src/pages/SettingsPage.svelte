<script lang="ts">
  import { Copy, Check, Plus, Trash2, RefreshCw } from '@lucide/svelte';
  import type { SettingsData } from '../types';
  import { apiJSON } from '../lib/api';
  import { platLabel, relTime } from '../lib/format';

  type Sec = 'subnets' | 'network' | 'tokens' | 'admins' | 'lifecycle' | 'aliases' | 'retention';

  let {
    onChanged,
    notify,
  }: {
    onChanged: () => void;
    notify: (text: string, kind?: 'ok' | 'bad' | 'info') => void;
  } = $props();

  let data = $state<SettingsData | null>(null);
  let loading = $state(true);
  let section = $state<Sec>('subnets');
  let newToken = $state<{ label: string; token: string } | null>(null);
  let copiedTok = $state(false);

  let subnetF = $state({ cidr: '', vlan: '', building: '', label: '' });
  let tokLabel = $state('');
  let adminEmail = $state('');
  let eolF = $state({ platform: 'windows', osMatch: '', build: '', note: '' });
  let igF = $state({ pattern: '', reason: '' });
  let aliasF = $state({ kind: 'strip_prefix', pattern: '', target: '', note: '' });
  let netF = $state({ name: '', host: '', kind: 'switch', profile: 'default', building: '', modelHint: '' });

  const sections: [Sec, string][] = [
    ['subnets', 'Subnets & locations'],
    ['network', 'Network devices'],
    ['tokens', 'Agent tokens'],
    ['admins', 'Admin access'],
    ['lifecycle', 'OS lifecycle rules'],
    ['aliases', 'User aliases'],
    ['retention', 'Accounts & retention'],
  ];

  function load() {
    return apiJSON<SettingsData>('/api/ui/settings')
      .then((res) => { data = res; })
      .finally(() => { loading = false; });
  }

  $effect(() => { load(); });

  async function mutate(url: string, opts: RequestInit, okMsg: string) {
    try {
      data = await apiJSON<SettingsData>(url, opts);
      notify(okMsg, 'ok');
      if (!url.startsWith('/api/ui/settings/admins') && !url.startsWith('/api/ui/settings/tokens')) {
        onChanged();
      }
    } catch (e: any) {
      notify(e.message || 'Action failed', 'bad');
    }
  }

  async function createToken(e: SubmitEvent) {
    e.preventDefault();
    if (!tokLabel.trim()) return;
    try {
      const res = await apiJSON<{ label: string; token: string }>('/api/ui/settings/tokens', {
        method: 'POST',
        body: JSON.stringify({ label: tokLabel.trim() }),
      });
      newToken = res;
      tokLabel = '';
      notify(`Created token "${res.label}"`, 'ok');
      load();
    } catch (err: any) {
      notify(err.message || 'Failed to create token', 'bad');
    }
  }
</script>

<div class="ng-body with-sidebar">
  <aside class="ng-sidebar" aria-label="Settings sections">
    <div class="ng-tree-group">
      <div class="ng-tree-hdr">Settings</div>
      {#each sections as [k, lbl] (k)}
        <button type="button" class="ng-tree-item {section === k ? 'active' : ''}" onclick={() => { section = k; }}>
          <span class="ng-tree-label">{lbl}</span>
        </button>
      {/each}
    </div>
  </aside>

  <main class="ng-workspace">
    <header class="ng-topbar">
      <div class="ng-crumb">
        <span class="ng-crumb-muted">Settings /</span>
        <span>{sections.find(([k]) => k === section)?.[1]}</span>
      </div>
    </header>

    <div class="ng-content">
      <div class="ng-pad" style="max-width:980px">
        {#if loading || !data}
          <div class="ng-empty">Loading settings…</div>
        {:else}
          {#if newToken}
            <div class="ng-alert" style="justify-content:space-between">
              <div>
                <strong>New token created for {newToken.label}</strong> — copy it now; it won’t be shown again.<br />
                <code class="mono" style="font-weight:700;user-select:all">{newToken.token}</code>
              </div>
              <button type="button" class="ng-btn primary sm" onclick={() => {
                navigator.clipboard?.writeText(newToken!.token).then(() => { copiedTok = true; setTimeout(() => { copiedTok = false; }, 1500); });
              }}>
                {#if copiedTok}<Check size={12} /> Copied{:else}<Copy size={12} /> Copy{/if}
              </button>
            </div>
          {/if}

          {#if section === 'subnets'}
            <div class="ng-panel">
              <div class="ng-panel-hdr"><span>Subnets &amp; Locations</span><span class="ng-panel-hdr-sub">{data.subnets.length} mapped</span></div>
              <div class="ng-table-wrap">
                <table class="ng-grid">
                  <thead><tr><th>CIDR</th><th>VLAN</th><th>Building</th><th>Label</th><th></th></tr></thead>
                  <tbody>
                    {#each data.subnets as sn (sn.id)}
                      <tr>
                        <td class="mono">{sn.cidr}</td><td>{sn.vlan || '—'}</td><td>{sn.building}</td><td>{sn.label}</td>
                        <td style="text-align:right"><button type="button" class="ng-btn danger sm" onclick={() => mutate(`/api/ui/settings/subnets/${sn.id}`, { method: 'DELETE' }, 'Subnet removed')}><Trash2 size={11} /> Remove</button></td>
                      </tr>
                    {/each}
                  </tbody>
                </table>
              </div>
              <div class="ng-panel-body" style="border-top:1px solid var(--ng-border-soft)">
                <form class="ng-inline-form" onsubmit={(e) => { e.preventDefault(); mutate('/api/ui/settings/subnets', { method: 'POST', body: JSON.stringify(subnetF) }, 'Subnet added'); subnetF = { cidr: '', vlan: '', building: '', label: '' }; }}>
                  <input class="ng-input mono" style="width:150px" placeholder="10.10.20.0/24" bind:value={subnetF.cidr} required />
                  <input class="ng-input" style="width:72px" placeholder="VLAN" bind:value={subnetF.vlan} />
                  <input class="ng-input" style="width:150px" placeholder="Building" bind:value={subnetF.building} required />
                  <input class="ng-input" style="flex:1;min-width:140px" placeholder="Label" bind:value={subnetF.label} required />
                  <button type="submit" class="ng-btn primary"><Plus size={12} /> Add Subnet</button>
                </form>
              </div>
            </div>

          {:else if section === 'network'}
            <div class="ng-panel">
              <div class="ng-panel-hdr"><span>Managed Switches &amp; SmartZone</span><span class="ng-panel-hdr-sub">Poll interval: {data.netPollMin ? `${data.netPollMin}m` : 'disabled'}</span></div>
              <div class="ng-table-wrap">
                <table class="ng-grid">
                  <thead><tr><th>Name</th><th>Host</th><th>Kind</th><th>Building</th><th>Model</th><th>Status</th><th></th></tr></thead>
                  <tbody>
                    {#each data.networkDevices as d (d.id)}
                      <tr>
                        <td><strong>{d.displayName}</strong></td><td class="mono">{d.host}</td><td>{d.kind === 'smartzone' ? 'SmartZone' : 'Switch'}</td><td>{d.building || '—'}</td><td>{d.model || d.modelHint || '—'}</td>
                        <td>{#if !d.enabled}<span class="pill">Paused</span>{:else if d.lastError}<span class="pill bad" title={d.lastError}>Error</span>{:else}<span class="pill ok">OK</span>{/if}</td>
                        <td style="text-align:right">
                          <div class="ng-inline-form" style="justify-content:flex-end">
                            <button type="button" class="ng-btn sm" onclick={() => mutate(`/api/ui/settings/network/${d.id}/toggle`, { method: 'POST' }, 'Updated polling state')}>{d.enabled ? 'Pause' : 'Resume'}</button>
                            <button type="button" class="ng-btn danger sm" onclick={() => mutate(`/api/ui/settings/network/${d.id}`, { method: 'DELETE' }, 'Network device removed')}>Remove</button>
                          </div>
                        </td>
                      </tr>
                    {/each}
                  </tbody>
                </table>
              </div>
              <div class="ng-panel-body" style="border-top:1px solid var(--ng-border-soft)">
                <form class="ng-inline-form" onsubmit={(e) => { e.preventDefault(); mutate('/api/ui/settings/network', { method: 'POST', body: JSON.stringify(netF) }, 'Network device added'); netF = { name: '', host: '', kind: 'switch', profile: 'default', building: '', modelHint: '' }; }}>
                  <input class="ng-input" style="width:130px" placeholder="Name" bind:value={netF.name} />
                  <input class="ng-input mono" style="width:130px" placeholder="IP / Host" bind:value={netF.host} required />
                  <select class="ng-select" bind:value={netF.kind}><option value="switch">Switch (SNMP)</option><option value="smartzone">SmartZone (API)</option></select>
                  <input class="ng-input" style="width:110px" placeholder="Building" bind:value={netF.building} />
                  <input class="ng-input" style="width:120px" placeholder="Model hint" bind:value={netF.modelHint} />
                  <button type="submit" class="ng-btn primary"><Plus size={12} /> Add</button>
                </form>
              </div>
            </div>
            <div class="ng-panel">
              <div class="ng-panel-hdr"><span>Intune Sync (MDM Devices)</span><span class="ng-panel-hdr-sub">{data.intuneConfigured ? `Every ${data.intunePollMin}m` : 'not configured'}</span></div>
              <div class="ng-panel-body" style="display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap">
                <span class="muted">{data.intuneState.lastSuccessAt ? `Last synced ${relTime(data.intuneState.lastSuccessAt)} · ${data.intuneState.devicesSynced} synced, ${data.intuneState.devicesSkipped} skipped (${data.intuneState.devicesSeen} seen)` : 'Configure Intune Graph credentials via environment variables.'}</span>
                {#if data.intuneConfigured}<button type="button" class="ng-btn primary sm" onclick={() => mutate('/api/ui/settings/intune/sync', { method: 'POST' }, 'Intune sync triggered')}><RefreshCw size={12} /> Sync Now</button>{/if}
              </div>
            </div>

          {:else if section === 'tokens'}
            <div class="ng-panel">
              <div class="ng-panel-hdr"><span>Agent Ingest Tokens</span></div>
              <div class="ng-table-wrap">
                <table class="ng-grid">
                  <thead><tr><th>Label</th><th>Fingerprint</th><th>Last Used</th><th></th></tr></thead>
                  <tbody>
                    {#each data.tokens as t (t.id)}
                      <tr>
                        <td><strong>{t.label}</strong></td><td class="mono">{t.prefix}</td>
                        <td>{#if t.revokedAt}<span class="pill bad">Revoked</span>{:else if t.lastUsed}{relTime(t.lastUsed)}{:else}Never{/if}</td>
                        <td style="text-align:right">{#if !t.revokedAt}<button type="button" class="ng-btn danger sm" onclick={() => mutate(`/api/ui/settings/tokens/${t.id}/revoke`, { method: 'POST' }, 'Token revoked')}>Revoke</button>{/if}</td>
                      </tr>
                    {/each}
                  </tbody>
                </table>
              </div>
              <div class="ng-panel-body" style="border-top:1px solid var(--ng-border-soft)">
                <form class="ng-inline-form" onsubmit={createToken}>
                  <input class="ng-input" style="flex:1;min-width:200px" placeholder="e.g. GPO Fleet — Desktops" bind:value={tokLabel} required />
                  <button type="submit" class="ng-btn primary"><Plus size={12} /> Create Token</button>
                </form>
              </div>
            </div>

          {:else if section === 'admins'}
            <div class="ng-panel">
              <div class="ng-panel-hdr"><span>Admin Access Allowlist</span></div>
              <div class="ng-table-wrap">
                <table class="ng-grid">
                  <thead><tr><th>Email</th><th>Added By</th><th></th></tr></thead>
                  <tbody>
                    {#each data.admins as a (a.id)}
                      <tr>
                        <td>{a.email}</td><td class="muted">{a.addedBy}</td>
                        <td style="text-align:right"><button type="button" class="ng-btn danger sm" onclick={() => mutate(`/api/ui/settings/admins/${a.id}`, { method: 'DELETE' }, 'Admin removed')}>Remove</button></td>
                      </tr>
                    {/each}
                  </tbody>
                </table>
              </div>
              <div class="ng-panel-body" style="border-top:1px solid var(--ng-border-soft)">
                <form class="ng-inline-form" onsubmit={(e) => { e.preventDefault(); mutate('/api/ui/settings/admins', { method: 'POST', body: JSON.stringify({ email: adminEmail }) }, 'Admin added'); adminEmail = ''; }}>
                  <input class="ng-input" style="flex:1;min-width:200px" placeholder="admin@example.org" bind:value={adminEmail} required />
                  <button type="submit" class="ng-btn primary"><Plus size={12} /> Add Admin</button>
                </form>
              </div>
            </div>

          {:else if section === 'lifecycle'}
            <div class="ng-panel">
              <div class="ng-panel-hdr"><span>OS Lifecycle / EOL Rules</span></div>
              <div class="ng-table-wrap">
                <table class="ng-grid">
                  <thead><tr><th>Platform</th><th>OS Match</th><th>Build</th><th>Status</th><th>Note</th><th></th></tr></thead>
                  <tbody>
                    {#each data.eolRules as e (e.id)}
                      <tr>
                        <td>{platLabel(e.platform)}</td><td>{e.osMatch}</td><td class="mono">{e.build}</td>
                        <td>{#if e.isEol}<span class="pill bad">EOL</span>{:else}<span class="pill ok">Supported</span>{/if}</td>
                        <td class="muted">{e.note}</td>
                        <td style="text-align:right">
                          <div class="ng-inline-form" style="justify-content:flex-end">
                            <button type="button" class="ng-btn sm" onclick={() => mutate(`/api/ui/settings/eol-rules/${e.id}/toggle`, { method: 'POST' }, 'Rule toggled')}>Toggle</button>
                            <button type="button" class="ng-btn danger sm" onclick={() => mutate(`/api/ui/settings/eol-rules/${e.id}`, { method: 'DELETE' }, 'Rule removed')}>Remove</button>
                          </div>
                        </td>
                      </tr>
                    {/each}
                  </tbody>
                </table>
              </div>
              <div class="ng-panel-body" style="border-top:1px solid var(--ng-border-soft)">
                <form class="ng-inline-form" onsubmit={(e) => { e.preventDefault(); mutate('/api/ui/settings/eol-rules', { method: 'POST', body: JSON.stringify(eolF) }, 'EOL rule saved'); eolF = { platform: 'windows', osMatch: '', build: '', note: '' }; }}>
                  <select class="ng-select" bind:value={eolF.platform}><option value="windows">Windows</option><option value="linux">Linux</option><option value="macos">macOS</option></select>
                  <input class="ng-input" style="width:130px" placeholder="windows 11" bind:value={eolF.osMatch} required />
                  <input class="ng-input mono" style="width:85px" placeholder="22621" bind:value={eolF.build} required />
                  <input class="ng-input" style="flex:1;min-width:120px" placeholder="Note" bind:value={eolF.note} />
                  <button type="submit" class="ng-btn primary"><Plus size={12} /> Add Rule</button>
                </form>
              </div>
            </div>

          {:else if section === 'aliases'}
            <div class="ng-panel">
              <div class="ng-panel-hdr"><span>User Aliases / Realm Normalization</span></div>
              <div class="ng-table-wrap">
                <table class="ng-grid">
                  <thead><tr><th>Kind</th><th>Pattern</th><th>Target</th><th>Note</th><th></th></tr></thead>
                  <tbody>
                    {#each data.userAliases as a (a.id)}
                      <tr>
                        <td><span class="pill">{a.kind}</span></td><td class="mono">{a.pattern}</td><td>{a.target || 'strip'}</td><td class="muted">{a.note}</td>
                        <td style="text-align:right"><button type="button" class="ng-btn danger sm" onclick={() => mutate(`/api/ui/settings/user-aliases/${a.id}`, { method: 'DELETE' }, 'Alias removed')}>Remove</button></td>
                      </tr>
                    {/each}
                  </tbody>
                </table>
              </div>
              <div class="ng-panel-body" style="border-top:1px solid var(--ng-border-soft)">
                <form class="ng-inline-form" onsubmit={(e) => { e.preventDefault(); mutate('/api/ui/settings/user-aliases', { method: 'POST', body: JSON.stringify(aliasF) }, 'Alias rule added'); aliasF = { kind: 'strip_prefix', pattern: '', target: '', note: '' }; }}>
                  <select class="ng-select" bind:value={aliasF.kind}><option value="strip_prefix">Strip prefix</option><option value="strip_suffix">Strip suffix</option><option value="exact">Exact map</option></select>
                  <input class="ng-input mono" style="width:170px" placeholder="CORP\ or @example.org" bind:value={aliasF.pattern} required />
                  <input class="ng-input" style="width:120px" placeholder="Target" bind:value={aliasF.target} />
                  <input class="ng-input" style="flex:1;min-width:110px" placeholder="Note" bind:value={aliasF.note} />
                  <button type="submit" class="ng-btn primary"><Plus size={12} /> Add Alias</button>
                </form>
              </div>
            </div>

          {:else}
            <div class="ng-panel">
              <div class="ng-panel-hdr"><span>Ignored Accounts &amp; Retention</span></div>
              <table class="ng-kv">
                <tbody>
                  <tr><th>Past {data.retentionAll} days</th><td>Keep all check-ins</td></tr>
                  <tr><th>{data.retentionAll}–{data.retentionDay} days</th><td>1 snapshot / day / device</td></tr>
                  <tr><th>{data.retentionDay}–{data.retentionWk} days</th><td>1 snapshot / week / device</td></tr>
                </tbody>
              </table>
              <div class="ng-panel-body" style="border-top:1px solid var(--ng-border-soft)">
                <div style="display:flex;gap:6px;flex-wrap:wrap;margin-bottom:10px">
                  {#each data.ignoredUsers as ig (ig.id)}
                    <button type="button" class="pill" title="Remove {ig.pattern} ({ig.reason})" onclick={() => mutate(`/api/ui/settings/ignored-users/${ig.id}`, { method: 'DELETE' }, `Removed ${ig.pattern}`)}>
                      {ig.pattern} ×
                    </button>
                  {/each}
                </div>
                <form class="ng-inline-form" onsubmit={(e) => { e.preventDefault(); mutate('/api/ui/settings/ignored-users', { method: 'POST', body: JSON.stringify(igF) }, 'Ignored pattern added'); igF = { pattern: '', reason: '' }; }}>
                  <input class="ng-input" style="width:150px" placeholder="Pattern (e.g. lab*)" bind:value={igF.pattern} required />
                  <input class="ng-input" style="flex:1;min-width:150px" placeholder="Reason" bind:value={igF.reason} />
                  <button type="submit" class="ng-btn primary"><Plus size={12} /> Add Pattern</button>
                </form>
              </div>
            </div>
          {/if}
        {/if}
      </div>
    </div>
  </main>
</div>
