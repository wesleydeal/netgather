<script lang="ts">
  import { ArrowRight, AlertTriangle, Network } from '@lucide/svelte';
  import type { BootstrapData } from '../types';
  import { FLAG_META, relTime } from '../lib/format';
  import CopyText from '../components/CopyText.svelte';

  let {
    data,
    navigate,
  }: {
    data: BootstrapData;
    navigate: (to: string) => void;
  } = $props();

  const counts = $derived(data.counts);
  const devices = $derived(data.devices);
  const networkDevices = $derived(data.networkDevices);

  const osBars = $derived.by(() => {
    const map = new Map<string, number>();
    for (const d of devices) map.set(d.osLabel, (map.get(d.osLabel) || 0) + 1);
    return Array.from(map.entries())
      .map(([label, count]) => ({ label, count, pct: devices.length ? Math.round((count * 100) / devices.length) : 0 }))
      .sort((a, b) => (b.count === a.count ? a.label.localeCompare(b.label) : b.count - a.count));
  });

  const recent = $derived([...devices].sort((a, b) => b.lastSeenAt.localeCompare(a.lastSeenAt)).slice(0, 10));

  const issues = $derived.by(() => {
    const list = [
      { key: 'eol', count: counts.eol },
      { key: 'sb', count: counts.noSb },
      { key: 'kb', count: counts.staleKb },
      { key: 'disk', count: counts.lowDisk },
      { key: 'clock', count: counts.clockDrift },
    ];
    if (counts.retiredReporting > 0) list.push({ key: 'retired_reporting', count: counts.retiredReporting });
    return list.sort((a, b) => b.count - a.count);
  });

  const maxBldg = $derived(Math.max(1, ...counts.buildings.map((b) => b.count)));
  const total = $derived(Math.max(1, counts.total));
  const pct = (n: number) => `${(n * 100) / total}%`;
</script>

<header class="ng-topbar">
  <div class="ng-crumb">Fleet overview</div>
  <div class="ng-toolbar-actions">
    <button type="button" class="ng-btn" onclick={() => navigate('/devices?col=att:any')}>
      <AlertTriangle size={13} /> Needs attention ({counts.attention})
    </button>
    <button type="button" class="ng-btn primary" onclick={() => navigate('/devices?sort=seen&dir=desc')}>
      View inventory <ArrowRight size={13} />
    </button>
  </div>
</header>

<div class="ng-content">
  <div class="ng-pad">
    {#if counts.quarantine > 0}
      <div class="ng-alert warn" style="justify-content:space-between">
        <span>
          <AlertTriangle size={14} style="vertical-align:-2px;margin-right:6px" />
          <strong>Quarantine:</strong> {counts.quarantine} conflicting check-in{counts.quarantine !== 1 ? 's' : ''} pending review
        </span>
        <button type="button" class="ng-btn sm" onclick={() => navigate('/quarantine')}>
          Review <ArrowRight size={12} />
        </button>
      </div>
    {/if}

    {#if counts.netErrors > 0}
      <div class="ng-alert bad" style="justify-content:space-between">
        <span>
          <Network size={14} style="vertical-align:-2px;margin-right:6px" />
          <strong>Network polling:</strong> {counts.netErrors} switch{counts.netErrors !== 1 ? 'es' : ''} reporting poll errors
        </span>
        <button type="button" class="ng-btn sm danger" onclick={() => navigate('/network')}>
          Inspect <ArrowRight size={12} />
        </button>
      </div>
    {/if}

    <div class="ng-kpi-grid">
      <button type="button" class="ng-kpi" onclick={() => navigate('/devices?col=all')}>
        <span>All devices</span><strong>{counts.total}</strong><small>Includes {counts.retired} retired</small>
      </button>
      <button type="button" class="ng-kpi" onclick={() => navigate('/devices?col=active')}>
        <span><i class="dot active"></i>Active</span><strong style="color:var(--ng-ok)">{counts.active}</strong><small>Within 7 days</small>
      </button>
      <button type="button" class="ng-kpi" onclick={() => navigate('/devices?col=stale&sort=seen')}>
        <span><i class="dot stale"></i>Stale</span><strong style={counts.stale ? 'color:var(--ng-warn)' : ''}>{counts.stale}</strong><small>7–30 days silent</small>
      </button>
      <button type="button" class="ng-kpi" onclick={() => navigate('/devices?col=missing&sort=seen')}>
        <span><i class="dot missing"></i>Missing</span><strong style={counts.missing ? 'color:var(--ng-bad)' : ''}>{counts.missing}</strong><small>Over 30 days</small>
      </button>
    </div>

    <div class="health-bar-wrap">
      <div class="health-bar-head">
        <strong>Fleet check-in health</strong>
        <span class="muted">
          {Math.round((counts.active * 100) / total)}% active · {networkDevices.length} network nodes · {counts.platforms.map((p) => `${p.count} ${p.label}`).join(' · ')}
        </span>
      </div>
      <div class="health-track" aria-label="Fleet status distribution">
        {#if counts.active > 0}<button type="button" class="health-seg active" style="width:{pct(counts.active)}" title="{counts.active} active" onclick={() => navigate('/devices?col=active')}></button>{/if}
        {#if counts.stale > 0}<button type="button" class="health-seg stale" style="width:{pct(counts.stale)}" title="{counts.stale} stale" onclick={() => navigate('/devices?col=stale')}></button>{/if}
        {#if counts.missing > 0}<button type="button" class="health-seg missing" style="width:{pct(counts.missing)}" title="{counts.missing} missing" onclick={() => navigate('/devices?col=missing')}></button>{/if}
        {#if counts.retired > 0}<button type="button" class="health-seg retired" style="width:{pct(counts.retired)}" title="{counts.retired} retired" onclick={() => navigate('/devices?col=retired')}></button>{/if}
      </div>
      <div class="health-legend">
        <button type="button" onclick={() => navigate('/devices?col=active')}><i class="dot active"></i>Active {counts.active}</button>
        <button type="button" onclick={() => navigate('/devices?col=stale')}><i class="dot stale"></i>Stale {counts.stale}</button>
        <button type="button" onclick={() => navigate('/devices?col=missing')}><i class="dot missing"></i>Missing {counts.missing}</button>
        <button type="button" onclick={() => navigate('/devices?col=retired')}><i class="dot retired"></i>Retired {counts.retired}</button>
      </div>
    </div>

    <div class="ng-three-col" style="margin-bottom:12px">
      <section class="ng-panel" style="margin-bottom:0">
        <div class="ng-panel-hdr">
          <span>Needs attention</span>
          <button type="button" class="host-link" style="font-size:12px" onclick={() => navigate('/devices?col=att:any')}>
            {counts.attention} affected <ArrowRight size={12} />
          </button>
        </div>
        {#each issues as it (it.key)}
          {const m = $derived(FLAG_META[it.key])}
          <button type="button" class="list-row" onclick={() => navigate(`/devices?col=att:${it.key}${it.key === 'disk' ? '&sort=disk' : ''}`)}>
            <span>{m.label}</span>
            <span class="muted">{m.hint}</span>
            <b class="pill {it.count ? m.sev : ''}" style="min-width:28px;justify-content:center">{it.count}</b>
          </button>
        {/each}
      </section>

      <section class="ng-panel" style="margin-bottom:0">
        <div class="ng-panel-hdr">
          <span>Operating systems</span>
          <span class="ng-panel-hdr-sub">{osBars.length} versions</span>
        </div>
        <div style="max-height:205px;overflow-y:auto">
          {#each osBars as b (b.label)}
            <button type="button" class="list-row" title={b.label} onclick={() => navigate(`/devices?col=${encodeURIComponent('os:' + b.label)}`)}>
              <span class="bar-lbl">{b.label}</span>
              <span class="bar-track"><span class="bar-fill" style="width:{b.pct}%"></span></span>
              <span class="bar-num">{b.count}</span>
            </button>
          {/each}
        </div>
      </section>

      <section class="ng-panel" style="margin-bottom:0">
        <div class="ng-panel-hdr">
          <span>Buildings</span>
          <span class="ng-panel-hdr-sub">{counts.buildings.length} sites</span>
        </div>
        <div style="max-height:205px;overflow-y:auto">
          {#each counts.buildings as b (b.key)}
            <button type="button" class="list-row" onclick={() => navigate(`/devices?col=${encodeURIComponent('bldg:' + b.key)}`)}>
              <span class="bar-lbl">{b.label}</span>
              <span class="bar-track"><span class="bar-fill" style="width:{Math.round((b.count * 100) / maxBldg)}%"></span></span>
              <span class="bar-num">{b.count}</span>
            </button>
          {/each}
        </div>
      </section>
    </div>

    <section class="ng-panel" style="margin-bottom:0">
      <div class="ng-panel-hdr">
        <span>Latest check-ins</span>
        <button type="button" class="host-link" style="font-size:12px" onclick={() => navigate('/devices?sort=seen&dir=desc')}>
          All devices <ArrowRight size={12} />
        </button>
      </div>
      <div class="ng-table-wrap">
        <table class="ng-grid">
          <thead>
            <tr><th>Hostname</th><th>Last seen</th><th>Status</th><th>Primary user</th><th>Location</th><th>IP address</th><th>Flags</th></tr>
          </thead>
          <tbody>
            {#each recent as d (d.id)}
              <tr class="row-clickable" onclick={() => navigate(`/devices/${d.id}`)}>
                <td>
                  <button type="button" class="host-link" onclick={(e) => { e.stopPropagation(); navigate(`/devices/${d.id}`); }}>{d.hostname}</button>
                </td>
                <td title={d.lastSeenAt}>{relTime(d.lastSeenAt)}</td>
                <td><span class="dot {d.status}"></span>{d.status}</td>
                <td>{d.primaryUserShort || d.currentUserShort || '—'}</td>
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
                <td><CopyText value={d.primaryIp} mono /></td>
                <td>
                  <div class="flags-cell">
                    {#each d.flags || [] as fk (fk)}
                      {const m = $derived(FLAG_META[fk])}
                      {#if m}<span class="pill {m.sev}" title={m.label}>{m.short}</span>{/if}
                    {/each}
                  </div>
                </td>
              </tr>
            {:else}
              <tr><td colspan="7" class="ng-empty">Waiting for the first check-in.</td></tr>
            {/each}
          </tbody>
        </table>
      </div>
    </section>
  </div>
</div>
