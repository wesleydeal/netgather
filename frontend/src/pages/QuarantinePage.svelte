<script lang="ts">
  import { Check, Trash2, Link2 } from '@lucide/svelte';
  import type { DeviceSummary, QuarantineItem } from '../types';
  import { apiJSON } from '../lib/api';
  import { relTime } from '../lib/format';
  import CopyText from '../components/CopyText.svelte';

  let {
    devices,
    navigate,
    onChanged,
    notify,
  }: {
    devices: DeviceSummary[];
    navigate: (to: string) => void;
    onChanged: () => void;
    notify: (text: string, kind?: 'ok' | 'bad' | 'info') => void;
  } = $props();

  let items = $state<QuarantineItem[]>([]);
  let loading = $state(true);
  let assignTarget = $state<Record<number, string>>({});

  function load() {
    return apiJSON<{ items: QuarantineItem[] }>('/api/ui/quarantine')
      .then((res) => { items = res.items || []; })
      .finally(() => { loading = false; });
  }

  $effect(() => { load(); });

  async function acceptNew(it: QuarantineItem) {
    try {
      const res = await apiJSON<{ deviceId: string }>(`/api/ui/quarantine/${it.id}/accept-new`, { method: 'POST' });
      notify(`Accepted ${it.hostname} as new device`, 'ok');
      await load();
      onChanged();
      if (res.deviceId) navigate(`/devices/${res.deviceId}`);
    } catch (e: any) { notify(e.message || 'Could not accept report', 'bad'); }
  }

  async function assign(it: QuarantineItem) {
    const devId = assignTarget[it.id];
    if (!devId) return;
    try {
      await apiJSON(`/api/ui/quarantine/${it.id}/assign`, { method: 'POST', body: JSON.stringify({ deviceId: devId }) });
      notify('Assigned report to existing device', 'ok');
      await load();
      onChanged();
    } catch (e: any) { notify(e.message || 'Could not assign report', 'bad'); }
  }

  async function dismiss(it: QuarantineItem) {
    try {
      await apiJSON(`/api/ui/quarantine/${it.id}/dismiss`, { method: 'POST' });
      notify(`Dismissed ${it.hostname}`, 'info');
      await load();
      onChanged();
    } catch (e: any) { notify(e.message || 'Could not dismiss report', 'bad'); }
  }
</script>

<header class="ng-topbar">
  <div class="ng-crumb"><span>Quarantine</span><span class="ng-crumb-badge">{items.length}</span></div>
</header>

<div class="ng-content">
  <div class="ng-pad">
    <div class="ng-panel" style="margin-bottom:0">
      <div class="ng-panel-hdr"><span>Conflicting Check-ins</span><span class="ng-panel-hdr-sub">Pending admin review</span></div>
      <div class="ng-table-wrap">
        {#if loading}
          <div class="ng-empty">Loading quarantine queue…</div>
        {:else}
          <table class="ng-grid">
            <thead><tr><th>Received</th><th>Hostname</th><th>UUID</th><th>Serial</th><th>Conflict Reason</th><th>Resolution</th></tr></thead>
            <tbody>
              {#each items as it (it.id)}
                <tr>
                  <td>{relTime(it.receivedAt)}</td>
                  <td><strong>{it.hostname}</strong></td>
                  <td><CopyText value={it.uuid} mono /></td>
                  <td><CopyText value={it.serial} mono /></td>
                  <td class="wrap" style="max-width:280px">{it.reason}</td>
                  <td>
                    <div class="ng-inline-form">
                      <button type="button" class="ng-btn primary sm" onclick={() => acceptNew(it)}><Check size={12} /> Accept New</button>
                      <select class="ng-select" style="height:23px;font-size:11.5px;max-width:155px" bind:value={assignTarget[it.id]}>
                        <option value="">Assign to…</option>
                        {#each devices as d (d.id)}<option value={d.id}>{d.hostname}</option>{/each}
                      </select>
                      <button type="button" class="ng-btn sm" disabled={!assignTarget[it.id]} onclick={() => assign(it)}><Link2 size={11} /> Assign</button>
                      <button type="button" class="ng-btn danger sm" onclick={() => dismiss(it)}><Trash2 size={11} /> Dismiss</button>
                    </div>
                  </td>
                </tr>
              {:else}
                <tr><td colspan="6" class="ng-empty">All clear — no conflicting reports pending review.</td></tr>
              {/each}
            </tbody>
          </table>
        {/if}
      </div>
    </div>
  </div>
</div>
