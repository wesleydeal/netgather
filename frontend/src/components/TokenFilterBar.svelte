<script lang="ts">
  import { Search, Plus, X, Bookmark, RotateCcw, Check } from '@lucide/svelte';
  import type { DeviceSummary } from '../types';
  import {
    KEY_ALIASES, KEY_LABELS, formatTokenValue, compileFilter, matchToken,
    parseRawToken, type FilterToken,
  } from '../lib/tokens';

  let {
    devices,
    tokens,
    query = $bindable(''),
    onTokensChange,
    onReset,
    onSaveView,
    showReset,
  }: {
    devices: DeviceSummary[];
    tokens: FilterToken[];
    query: string;
    onTokensChange: (next: FilterToken[], clearQuery?: boolean) => void;
    onReset: () => void;
    onSaveView: (name: string) => void;
    showReset: boolean;
  } = $props();

  let popOpen = $state(false);
  let focusKey = $state<string | null>(null);
  let savingView = $state(false);
  let viewName = $state('');
  let wrapEl = $state<HTMLDivElement | null>(null);
  let inputEl = $state<HTMLInputElement | null>(null);

  $effect(() => {
    const onDoc = (e: MouseEvent) => {
      if (wrapEl && !wrapEl.contains(e.target as Node)) {
        popOpen = false;
        focusKey = null;
        savingView = false;
      }
    };
    document.addEventListener('mousedown', onDoc);
    return () => document.removeEventListener('mousedown', onDoc);
  });

  function countWith(key: string, value: string): number {
    const matches = compileFilter(tokens.filter((t) => t.key !== key));
    let n = 0;
    for (const d of devices) {
      if (matches(d) && matchToken(d, { key, value })) n++;
    }
    return n;
  }

  function isSelected(key: string, value: string): boolean {
    return tokens.some((t) => t.key === key && t.value.toLowerCase() === value.toLowerCase());
  }

  function toggleToken(key: string, value: string, clearQuery = false) {
    if (isSelected(key, value)) {
      onTokensChange(
        tokens.filter((t) => !(t.key === key && t.value.toLowerCase() === value.toLowerCase())),
        clearQuery,
      );
    } else {
      onTokensChange([...tokens, { key, value }], clearQuery);
    }
  }

  function removeToken(idx: number) {
    onTokensChange(tokens.filter((_, i) => i !== idx));
  }

  const facetGroups = $derived.by(() => {
    const osSet = Array.from(new Set(devices.map((d) => d.osLabel).filter(Boolean))).sort();
    const bldgSet = Array.from(new Set(devices.map((d) => d.building).filter(Boolean))).sort();
    const mfgSet = Array.from(new Set(devices.map((d) => d.manufacturer).filter(Boolean))).sort();

    return [
      {
        title: 'Intune & Encryption',
        options: [
          { key: 'intune', value: 'enrolled', label: 'Enrolled', count: countWith('intune', 'enrolled') },
          { key: 'intune', value: 'not_enrolled', label: 'Not enrolled', count: countWith('intune', 'not_enrolled') },
          { key: 'intune', value: 'compliant', label: 'Compliant', count: countWith('intune', 'compliant') },
          { key: 'intune', value: 'noncompliant', label: 'Noncompliant', count: countWith('intune', 'noncompliant') },
          { key: 'encrypted', value: 'yes', label: 'Encrypted: Yes', count: countWith('encrypted', 'yes') },
          { key: 'encrypted', value: 'no', label: 'Encrypted: No', count: countWith('encrypted', 'no') },
        ],
      },
      {
        title: 'Operating System',
        options: [
          { key: 'platform', value: 'windows', label: 'Platform: Windows', count: countWith('platform', 'windows') },
          { key: 'platform', value: 'linux', label: 'Platform: Linux', count: countWith('platform', 'linux') },
          { key: 'platform', value: 'macos', label: 'Platform: macOS', count: countWith('platform', 'macos') },
          ...osSet.map((o) => ({ key: 'os', value: o, label: o, count: countWith('os', o) })),
        ],
      },
      {
        title: 'Health & Flags',
        options: [
          { key: 'flag', value: 'any', label: 'Any flag', count: countWith('flag', 'any') },
          { key: 'flag', value: 'eol', label: 'EOL OS', count: countWith('flag', 'eol') },
          { key: 'flag', value: 'sb', label: 'Secure Boot off', count: countWith('flag', 'sb') },
          { key: 'flag', value: 'kb', label: 'Stale updates', count: countWith('flag', 'kb') },
          { key: 'flag', value: 'disk', label: 'Low disk (<15%)', count: countWith('flag', 'disk') },
          { key: 'flag', value: 'clock', label: 'Clock drift', count: countWith('flag', 'clock') },
          { key: 'flag', value: 'retired_reporting', label: 'Retired reporting', count: countWith('flag', 'retired_reporting') },
        ],
      },
      {
        title: 'Status & Role',
        options: [
          { key: 'status', value: 'active', label: 'Status: Active', count: countWith('status', 'active') },
          { key: 'status', value: 'stale', label: 'Status: Stale', count: countWith('status', 'stale') },
          { key: 'status', value: 'missing', label: 'Status: Missing', count: countWith('status', 'missing') },
          { key: 'status', value: 'retired', label: 'Status: Retired', count: countWith('status', 'retired') },
          { key: 'role', value: 'desktop', label: 'Role: Desktop', count: countWith('role', 'desktop') },
          { key: 'role', value: 'server', label: 'Role: Server', count: countWith('role', 'server') },
          { key: 'role', value: 'lab', label: 'Role: Lab', count: countWith('role', 'lab') },
          { key: 'role', value: 'appliance', label: 'Role: Appliance', count: countWith('role', 'appliance') },
        ],
      },
      {
        title: 'Building',
        options: bldgSet.map((b) => ({ key: 'building', value: b, label: b, count: countWith('building', b) })),
      },
      {
        title: 'Hardware & Storage',
        options: [
          { key: 'type', value: 'physical', label: 'Physical', count: countWith('type', 'physical') },
          { key: 'type', value: 'virtual', label: 'Virtual (VM)', count: countWith('type', 'virtual') },
          { key: 'disk', value: '15', label: 'Disk free < 15%', count: countWith('disk', '15') },
          { key: 'disk', value: '25', label: 'Disk free < 25%', count: countWith('disk', '25') },
          { key: 'ram', value: 'le8', label: 'RAM ≤ 8 GB', count: countWith('ram', 'le8') },
          { key: 'ram', value: 'ge16', label: 'RAM ≥ 16 GB', count: countWith('ram', 'ge16') },
          { key: 'ram', value: 'ge32', label: 'RAM ≥ 32 GB', count: countWith('ram', 'ge32') },
          ...mfgSet.slice(0, 3).map((m) => ({ key: 'mfg', value: m, label: `Vendor: ${m}`, count: countWith('mfg', m) })),
        ],
      },
    ];
  });

  const focusedGroup = $derived.by(() => {
    if (!focusKey) return null;
    const allOpts = facetGroups.flatMap((g) => g.options).filter((o) => o.key === focusKey);
    return allOpts.length ? { title: KEY_LABELS[focusKey] || focusKey, options: allOpts } : null;
  });

  function handleKeyDown(e: KeyboardEvent) {
    if (e.key === 'Backspace' && !query && tokens.length > 0) {
      e.preventDefault();
      removeToken(tokens.length - 1);
      return;
    }
    if (e.key === 'Escape') {
      popOpen = false;
      focusKey = null;
      inputEl?.blur();
      return;
    }
    if (e.key === 'Enter' || e.key === ' ') {
      const parsed = parseRawToken(query);
      if (parsed) {
        e.preventDefault();
        toggleToken(parsed.key, parsed.value, true);
        query = '';
        focusKey = null;
      } else if (e.key === 'Enter' && query.trim().endsWith(':')) {
        const k = KEY_ALIASES[query.trim().slice(0, -1).toLowerCase()];
        if (k) {
          e.preventDefault();
          focusKey = k;
          popOpen = true;
        }
      }
    }
  }

  function handleInput() {
    const m = query.match(/^([a-zA-Z]+):$/);
    if (m) {
      const k = KEY_ALIASES[m[1].toLowerCase()];
      if (k) {
        focusKey = k;
        popOpen = true;
        return;
      }
    }
    if (focusKey && !query.includes(':')) {
      focusKey = null;
    }
  }

  function commitSaveView(e: SubmitEvent) {
    e.preventDefault();
    const nm = viewName.trim();
    if (!nm) return;
    onSaveView(nm);
    viewName = '';
    savingView = false;
  }
</script>

<div class="tokbar-wrap" bind:this={wrapEl}>
  <!-- svelte-ignore a11y_click_events_have_key_events, a11y_no_static_element_interactions -->
  <div class="tokbar" onclick={() => inputEl?.focus()}>
    <Search size={13} class="muted" style="flex-shrink:0" />
    {#each tokens as t, i (`${t.key}-${t.value}-${i}`)}
      <span class="ftok">
        <span class="ftok-k">{KEY_LABELS[t.key] || t.key}:</span>
        <button
          type="button"
          class="ftok-v"
          title="Click to change value"
          onclick={(e) => { e.stopPropagation(); focusKey = t.key; popOpen = true; }}
        >
          {formatTokenValue(t.key, t.value)}
        </button>
        <button
          type="button"
          class="ftok-x"
          aria-label={`Remove ${t.key}:${t.value}`}
          onclick={(e) => { e.stopPropagation(); removeToken(i); }}
        >
          <X size={11} />
        </button>
      </span>
    {/each}
    <input
      bind:this={inputEl}
      class="tokbar-input"
      bind:value={query}
      oninput={handleInput}
      onkeydown={handleKeyDown}
      placeholder={tokens.length ? 'Add filter or search… (try intune:yes)' : 'Search hostname, IP, user… or type intune:no, os:win11, disk:<15'}
      aria-label="Search or filter devices with tokens"
    />
    <!-- svelte-ignore a11y_click_events_have_key_events, a11y_no_static_element_interactions -->
    <div class="tokbar-actions" onclick={(e) => e.stopPropagation()}>
      <button
        type="button"
        class="ng-btn sm {popOpen && !focusKey ? 'active' : ''}"
        onclick={() => { focusKey = null; popOpen = !popOpen; savingView = false; }}
      >
        <Plus size={12} /> Filter
      </button>
      {#if tokens.length > 0 || query.trim()}
        <button
          type="button"
          class="ng-btn sm {savingView ? 'active' : ''}"
          onclick={() => { savingView = !savingView; popOpen = false; }}
          title="Pin this filter as a saved view in the sidebar"
        >
          <Bookmark size={12} /> Save view
        </button>
      {/if}
      {#if showReset}
        <button type="button" class="ng-btn sm" onclick={() => { popOpen = false; focusKey = null; onReset(); }}>
          <RotateCcw size={11} /> Reset
        </button>
      {/if}
    </div>
  </div>

  {#if savingView}
    <form class="tokbar-savepop" onsubmit={commitSaveView}>
      <input
        class="ng-input"
        placeholder="View name (e.g. Unencrypted Intune Win11)"
        bind:value={viewName}
        style="width:250px"
      />
      <button type="submit" class="ng-btn primary sm" disabled={!viewName.trim()}>
        <Check size={12} /> Pin to sidebar
      </button>
      <button type="button" class="ng-btn sm" onclick={() => { savingView = false; }}>Cancel</button>
    </form>
  {/if}

  {#if popOpen}
    <div class="tokbar-popover" role="listbox" aria-label="Filter options">
      {#if focusedGroup}
        <div class="tokpop-single">
          <div class="tokpop-single-hdr">
            <span>Filter by <strong>{focusedGroup.title}</strong></span>
            <button type="button" class="host-link" style="font-size:11.5px" onclick={() => { focusKey = null; }}>
              All attributes →
            </button>
          </div>
          <div class="tokpop-opts-grid">
            {#each focusedGroup.options as opt (`${opt.key}-${opt.value}`)}
              {const active = $derived(isSelected(opt.key, opt.value))}
              <button
                type="button"
                class="tokpop-opt {active ? 'on' : ''}"
                onclick={() => {
                  const clearQ = query.endsWith(':');
                  toggleToken(opt.key, opt.value, clearQ);
                  if (clearQ) query = '';
                }}
              >
                <span class="tokpop-opt-lbl">
                  <span class="tokpop-chk {active ? 'on' : ''}">{active ? '✓' : ''}</span>
                  {opt.label}
                </span>
                <span class="tokpop-cnt">{opt.count}</span>
              </button>
            {/each}
          </div>
        </div>
      {:else}
        <div class="tokpop-grid">
          {#each facetGroups as g (g.title)}
            <div class="tokpop-col">
              <div class="tokpop-col-lbl">{g.title}</div>
              {#each g.options as opt (`${opt.key}-${opt.value}`)}
                {const active = $derived(isSelected(opt.key, opt.value))}
                <button
                  type="button"
                  class="tokpop-opt {active ? 'on' : ''} {opt.count === 0 && !active ? 'zero' : ''}"
                  onclick={() => toggleToken(opt.key, opt.value, false)}
                >
                  <span class="tokpop-opt-lbl">
                    <span class="tokpop-chk {active ? 'on' : ''}">{active ? '✓' : ''}</span>
                    <span class="tokpop-opt-txt">{opt.label}</span>
                  </span>
                  <span class="tokpop-cnt">{opt.count}</span>
                </button>
              {/each}
            </div>
          {/each}
        </div>
      {/if}
      <div class="tokpop-foot">
        <span>Tip: type <code>intune:enrolled</code>, <code>encrypted:no</code>, <code>os:win11</code>, <code>disk:&lt;15</code>, <code>ram:16+</code>, or <code>vm:yes</code> + Enter</span>
        <button type="button" class="ng-btn sm" onclick={() => { popOpen = false; focusKey = null; }}>Done</button>
      </div>
    </div>
  {/if}
</div>
