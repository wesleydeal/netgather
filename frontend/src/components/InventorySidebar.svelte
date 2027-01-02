<script lang="ts">
  import {
    ChevronDown, ChevronRight, Flag, AlertTriangle, ShieldOff, RefreshCw,
    HardDrive, Clock, History, Monitor, Bookmark, X,
  } from '@lucide/svelte';
  import type { FleetCounts } from '../types';
  import type { SavedView } from '../lib/tokens';

  let {
    counts,
    activeCol,
    onSelectCol,
    open,
    onCloseMobile,
    savedViews = [],
    savedViewCounts = {},
    onApplySavedView,
    onDeleteSavedView,
  }: {
    counts: FleetCounts;
    activeCol: string;
    onSelectCol: (col: string) => void;
    open: boolean;
    onCloseMobile: () => void;
    savedViews?: SavedView[];
    savedViewCounts?: Record<string, number>;
    onApplySavedView?: (sv: SavedView) => void;
    onDeleteSavedView?: (id: string) => void;
  } = $props();

  let collapsed = $state<Record<string, boolean>>({});
  const toggle = (k: string) => { collapsed[k] = !collapsed[k]; };
  const pick = (col: string) => {
    onSelectCol(col);
    onCloseMobile();
  };
</script>

<aside class="ng-sidebar {open ? 'open' : ''}" id="navigation" aria-label="Collections">
  <div class="ng-tree-group">
    <div class="ng-tree-hdr">Devices</div>
    <button type="button" class="ng-tree-item {activeCol === 'all' ? 'active' : ''}" onclick={() => pick('all')}>
      <Monitor size={13} /><span class="ng-tree-label">All Devices</span><span class="ng-tree-count">{counts.total}</span>
    </button>
    <button type="button" class="ng-tree-item {activeCol === 'active' ? 'active' : ''}" onclick={() => pick('active')}>
      <span class="dot active"></span><span class="ng-tree-label">Active</span><span class="ng-tree-count">{counts.active}</span>
    </button>
    <button type="button" class="ng-tree-item {activeCol === 'stale' ? 'active' : ''}" onclick={() => pick('stale')}>
      <span class="dot stale"></span><span class="ng-tree-label">Stale (&gt;7d)</span><span class="ng-tree-count {counts.stale ? 'warn' : ''}">{counts.stale}</span>
    </button>
    <button type="button" class="ng-tree-item {activeCol === 'missing' ? 'active' : ''}" onclick={() => pick('missing')}>
      <span class="dot missing"></span><span class="ng-tree-label">Missing (&gt;30d)</span><span class="ng-tree-count {counts.missing ? 'bad' : ''}">{counts.missing}</span>
    </button>
    <button type="button" class="ng-tree-item {activeCol === 'retired' ? 'active' : ''}" onclick={() => pick('retired')}>
      <span class="dot retired"></span><span class="ng-tree-label">Retired</span><span class="ng-tree-count">{counts.retired}</span>
    </button>
  </div>

  <div class="ng-tree-group">
    <button type="button" class="ng-tree-hdr" onclick={() => toggle('att')}>
      {#if collapsed.att}<ChevronRight size={12} />{:else}<ChevronDown size={12} />{/if}
      <span>Attention</span>
    </button>
    {#if !collapsed.att}
      <div>
        <button type="button" class="ng-tree-item indent {activeCol === 'att:any' ? 'active' : ''}" onclick={() => pick('att:any')}>
          <Flag size={13} /><span class="ng-tree-label">All flags</span><span class="ng-tree-count">{counts.attention}</span>
        </button>
        <button type="button" class="ng-tree-item indent {activeCol === 'att:eol' ? 'active' : ''}" onclick={() => pick('att:eol')}>
          <AlertTriangle size={13} /><span class="ng-tree-label">EOL OS Build</span><span class="ng-tree-count {counts.eol ? 'bad' : ''}">{counts.eol}</span>
        </button>
        <button type="button" class="ng-tree-item indent {activeCol === 'att:sb' ? 'active' : ''}" onclick={() => pick('att:sb')}>
          <ShieldOff size={13} /><span class="ng-tree-label">Secure Boot Off</span><span class="ng-tree-count {counts.noSb ? 'warn' : ''}">{counts.noSb}</span>
        </button>
        <button type="button" class="ng-tree-item indent {activeCol === 'att:kb' ? 'active' : ''}" onclick={() => pick('att:kb')}>
          <RefreshCw size={13} /><span class="ng-tree-label">Stale Updates</span><span class="ng-tree-count {counts.staleKb ? 'warn' : ''}">{counts.staleKb}</span>
        </button>
        <button type="button" class="ng-tree-item indent {activeCol === 'att:disk' ? 'active' : ''}" onclick={() => pick('att:disk')}>
          <HardDrive size={13} /><span class="ng-tree-label">Low Disk (&lt;15%)</span><span class="ng-tree-count {counts.lowDisk ? 'warn' : ''}">{counts.lowDisk}</span>
        </button>
        <button type="button" class="ng-tree-item indent {activeCol === 'att:clock' ? 'active' : ''}" onclick={() => pick('att:clock')}>
          <Clock size={13} /><span class="ng-tree-label">Clock Drift</span><span class="ng-tree-count {counts.clockDrift ? 'warn' : ''}">{counts.clockDrift}</span>
        </button>
        {#if counts.retiredReporting > 0}
          <button type="button" class="ng-tree-item indent {activeCol === 'att:retired_reporting' ? 'active' : ''}" onclick={() => pick('att:retired_reporting')}>
            <History size={13} /><span class="ng-tree-label">Retired Reporting</span><span class="ng-tree-count warn">{counts.retiredReporting}</span>
          </button>
        {/if}
      </div>
    {/if}
  </div>

  <div class="ng-tree-group">
    <button type="button" class="ng-tree-hdr" onclick={() => toggle('roles')}>
      {#if collapsed.roles}<ChevronRight size={12} />{:else}<ChevronDown size={12} />{/if}
      <span>Roles</span>
    </button>
    {#if !collapsed.roles}
      <div>
        {#each [['role:desktop', 'Desktops', counts.desktops], ['role:server', 'Servers', counts.servers], ['role:lab', 'Labs', counts.labs], ['role:appliance', 'Appliances', counts.appliances]] as [key, label, n] (key)}
          <button type="button" class="ng-tree-item indent {activeCol === key ? 'active' : ''}" onclick={() => pick(key as string)}>
            <span class="ng-tree-label">{label}</span><span class="ng-tree-count">{n}</span>
          </button>
        {/each}
      </div>
    {/if}
  </div>

  {#if counts.platforms.length > 0}
    <div class="ng-tree-group">
      <button type="button" class="ng-tree-hdr" onclick={() => toggle('plat')}>
        {#if collapsed.plat}<ChevronRight size={12} />{:else}<ChevronDown size={12} />{/if}
        <span>Platforms</span>
      </button>
      {#if !collapsed.plat}
        <div>
          {#each counts.platforms as p (p.key)}
            <button type="button" class="ng-tree-item indent {activeCol === `plat:${p.key}` ? 'active' : ''}" onclick={() => pick(`plat:${p.key}`)}>
              <span class="ng-tree-label">{p.label}</span><span class="ng-tree-count">{p.count}</span>
            </button>
          {/each}
        </div>
      {/if}
    </div>
  {/if}

  {#if savedViews.length > 0}
    <div class="ng-tree-group">
      <div class="ng-tree-hdr">Saved views</div>
      {#each savedViews as sv (sv.id)}
        <div class="saved-view-row">
          <button
            type="button"
            class="ng-tree-item indent"
            onclick={() => { onApplySavedView?.(sv); onCloseMobile(); }}
            title={sv.tokens.map((t) => `${t.key}:${t.value}`).join(' ')}
          >
            <Bookmark size={12} />
            <span class="ng-tree-label">{sv.name}</span>
            <span class="ng-tree-count">{savedViewCounts[sv.id] ?? 0}</span>
          </button>
          <button
            type="button"
            class="saved-view-del"
            aria-label={`Delete saved view ${sv.name}`}
            onclick={() => onDeleteSavedView?.(sv.id)}
          >
            <X size={11} />
          </button>
        </div>
      {/each}
    </div>
  {/if}

  {#if counts.buildings.length > 0}
    <div class="ng-tree-group">
      <button type="button" class="ng-tree-hdr" onclick={() => toggle('bldg')}>
        {#if collapsed.bldg}<ChevronRight size={12} />{:else}<ChevronDown size={12} />{/if}
        <span>Buildings</span>
      </button>
      {#if !collapsed.bldg}
        <div>
          {#each counts.buildings as b (b.key)}
            <button type="button" class="ng-tree-item indent {activeCol === `bldg:${b.key}` ? 'active' : ''}" title={b.label} onclick={() => pick(`bldg:${b.key}`)}>
              <span class="ng-tree-label">{b.label}</span><span class="ng-tree-count">{b.count}</span>
            </button>
          {/each}
        </div>
      {/if}
    </div>
  {/if}
</aside>
