<script lang="ts">
  import {
    LayoutDashboard, Monitor, Box, Users, Network, AlertTriangle, Settings,
    Search, RefreshCw, Moon, Sun, Rows3,
  } from '@lucide/svelte';
  import type { BootstrapData } from './types';
  import { apiJSON, setCSRFToken } from './lib/api';
  import { router } from './lib/router.svelte';
  import { relTime } from './lib/format';
  import OverviewPage from './pages/OverviewPage.svelte';
  import InventoryPage from './pages/InventoryPage.svelte';
  import DeviceDetailPage from './pages/DeviceDetailPage.svelte';
  import SoftwarePage from './pages/SoftwarePage.svelte';
  import UsersPage from './pages/UsersPage.svelte';
  import NetworkPage from './pages/NetworkPage.svelte';
  import QuarantinePage from './pages/QuarantinePage.svelte';
  import SettingsPage from './pages/SettingsPage.svelte';
  import CommandPalette from './components/CommandPalette.svelte';
  import ToastStack, { type ToastItem } from './components/ToastStack.svelte';

  let data = $state<BootstrapData | null>(null);
  let error = $state('');
  let refreshing = $state(false);
  let cmdOpen = $state(false);
  let toasts = $state<ToastItem[]>([]);
  let theme = $state<'light' | 'dark'>(
    document.documentElement.dataset.theme === 'dark' ? 'dark' : 'light',
  );
  let density = $state<'compact' | 'comfortable'>(
    document.documentElement.dataset.density === 'comfortable' ? 'comfortable' : 'compact',
  );

  function notify(text: string, kind: 'info' | 'ok' | 'bad' = 'info') {
    const id = Date.now() + Math.random();
    toasts = [...toasts, { id, text, kind }];
    setTimeout(() => {
      toasts = toasts.filter((t) => t.id !== id);
    }, 3000);
  }

  async function loadBootstrap(quiet = false) {
    if (!quiet) refreshing = true;
    try {
      const res = await apiJSON<BootstrapData>('/api/ui/bootstrap');
      setCSRFToken(res.csrfToken);
      data = res;
      error = '';
    } catch (e: any) {
      error = e.message || 'Failed to load fleet data';
    } finally {
      refreshing = false;
    }
  }

  function toggleTheme() {
    theme = theme === 'dark' ? 'light' : 'dark';
    document.documentElement.dataset.theme = theme;
    try { localStorage.setItem('ng-theme', theme); } catch {}
  }

  function toggleDensity() {
    density = density === 'compact' ? 'comfortable' : 'compact';
    document.documentElement.dataset.density = density;
    try { localStorage.setItem('ng-density', density); } catch {}
    notify(`Density: ${density}`, 'info');
  }

  $effect(() => {
    loadBootstrap();
  });

  $effect(() => {
    const onKey = (e: KeyboardEvent) => {
      const target = e.target as HTMLElement;
      const inField = target?.matches('input,select,textarea') || target?.isContentEditable;
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        cmdOpen = !cmdOpen;
        return;
      }
      if (!inField && !e.metaKey && !e.ctrlKey && !e.altKey) {
        if (e.key === '/') {
          e.preventDefault();
          cmdOpen = true;
        } else if (e.key === 'd' && !cmdOpen) {
          toggleTheme();
        }
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  });

  const p = $derived(router.route.pathname);
  const deviceDetailMatch = $derived(p.match(/^\/devices\/([^/]+)$/));
  const pageKey = $derived(
    p === '/' ? 'overview'
      : p === '/devices' || deviceDetailMatch ? 'devices'
        : p === '/software' ? 'software'
          : p === '/users' ? 'users'
            : p.startsWith('/network') ? 'network'
              : p === '/quarantine' ? 'quarantine'
                : p === '/settings' ? 'settings'
                  : 'overview',
  );
  const usesOwnBody = $derived((pageKey === 'devices' && !deviceDetailMatch) || pageKey === 'settings');

  const navItems = $derived([
    { key: 'overview', label: 'Overview', href: '/', icon: LayoutDashboard, badge: undefined, badgeBad: false },
    { key: 'devices', label: 'Inventory', href: '/devices', icon: Monitor, badge: undefined, badgeBad: false },
    { key: 'software', label: 'Software', href: '/software', icon: Box, badge: undefined, badgeBad: false },
    { key: 'users', label: 'Users', href: '/users', icon: Users, badge: undefined, badgeBad: false },
    { key: 'network', label: 'Network', href: '/network', icon: Network, badge: data?.counts.netErrors || undefined, badgeBad: true },
    { key: 'quarantine', label: 'Quarantine', href: '/quarantine', icon: AlertTriangle, badge: data?.counts.quarantine || undefined, badgeBad: false },
    { key: 'settings', label: 'Settings', href: '/settings', icon: Settings, badge: undefined, badgeBad: false },
  ]);
</script>

<div class="ng-shell">
  <header class="masthead">
    <a class="ng-brand" href="/" onclick={(e) => { e.preventDefault(); router.navigate('/'); }}>
      <span class="ng-brand-mark" aria-hidden="true">
        <svg width="18" height="18" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6">
          <rect x="2" y="2.5" width="12" height="8" rx="1" />
          <path d="M5.5 13.5h5M8 10.5v3" />
          <circle cx="8" cy="6.5" r="1.4" fill="currentColor" stroke="none" />
        </svg>
      </span>
      <span>NetGather</span>
    </a>

    <nav aria-label="Main">
      {#each navItems as it (it.key)}
        {const Icon = $derived(it.icon)}
        <a
          href={it.href}
          class="nav-link {pageKey === it.key ? 'active' : ''}"
          onclick={(e) => { e.preventDefault(); router.navigate(it.href); }}
        >
          <Icon size={15} />
          <span>{it.label}</span>
          {#if it.badge}
            <span class="nav-badge {it.badgeBad ? 'bad' : ''}">{it.badge}</span>
          {/if}
        </a>
      {/each}
    </nav>

    <div class="mast-actions">
      <button type="button" class="cmd-trigger" onclick={() => { cmdOpen = true; }} title="Command palette (⌘K or /)">
        <Search size={14} />
        <span>Jump to anything…</span>
        <kbd class="kbd">⌘K</kbd>
      </button>
      <button type="button" class="mast-icon-btn" onclick={() => loadBootstrap()} title="Refresh data" aria-label="Refresh data">
        <RefreshCw size={14} class={refreshing ? 'spin' : ''} />
      </button>
    </div>
  </header>

  <div class="ng-body" style="flex:1;min-height:0;{usesOwnBody ? 'display:flex;flex-direction:column' : ''}">
    {#if usesOwnBody}
      {#if error && !data}
        <div class="ng-content"><div class="ng-pad"><div class="ng-alert bad">{error}</div><button type="button" class="ng-btn primary" onclick={() => loadBootstrap()}>Retry</button></div></div>
      {:else if !data}
        <div class="ng-content"><div class="ng-empty">Loading NetGather…</div></div>
      {:else if pageKey === 'devices'}
        <InventoryPage {data} search={router.route.search} navigate={router.navigate} onDeviceUpdated={() => loadBootstrap(true)} {notify} />
      {:else if pageKey === 'settings'}
        <SettingsPage onChanged={() => loadBootstrap(true)} {notify} />
      {/if}
    {:else}
      <main class="ng-workspace">
        {#if error && !data}
          <div class="ng-content"><div class="ng-pad"><div class="ng-alert bad">{error}</div><button type="button" class="ng-btn primary" onclick={() => loadBootstrap()}>Retry</button></div></div>
        {:else if !data}
          <div class="ng-content"><div class="ng-empty">Loading NetGather…</div></div>
        {:else if deviceDetailMatch}
          <DeviceDetailPage id={decodeURIComponent(deviceDetailMatch[1])} search={router.route.search} navigate={router.navigate} onDeviceUpdated={() => loadBootstrap(true)} {notify} />
        {:else if pageKey === 'overview'}
          <OverviewPage {data} navigate={router.navigate} />
        {:else if pageKey === 'software'}
          <SoftwarePage navigate={router.navigate} />
        {:else if pageKey === 'users'}
          <UsersPage search={router.route.search} navigate={router.navigate} />
        {:else if pageKey === 'network'}
          <NetworkPage pathname={p} search={router.route.search} navigate={router.navigate} {notify} />
        {:else if pageKey === 'quarantine'}
          <QuarantinePage devices={data.devices} navigate={router.navigate} onChanged={() => loadBootstrap(true)} {notify} />
        {:else}
          <OverviewPage {data} navigate={router.navigate} />
        {/if}
      </main>
    {/if}
  </div>

  <footer class="ng-statusbar">
    <div class="status-left">
      <span>
        {data ? `${data.counts.total} devices · ${data.counts.active} active · ${data.counts.stale} stale · ${data.counts.missing} missing` : 'Connecting…'}
      </span>
    </div>
    <span class="status-hint muted">
      {#if pageKey === 'devices' && !deviceDetailMatch}
        ↑↓ Select · Enter Open · I Inspector · / Search · D Theme
      {:else}
        ⌘K Command palette · / Search · D Theme
      {/if}
    </span>
    <div class="status-right">
      {#if data?.counts.lastIngest}
        <span class="muted">Last check-in · {relTime(data.counts.lastIngest)}</span>
      {/if}
      <button type="button" class="ng-btn sm" style="height:22px" onclick={toggleDensity}>
        <Rows3 size={12} /> {density === 'compact' ? 'Compact' : 'Comfy'}
      </button>
      <button type="button" class="ng-btn sm" style="height:22px" onclick={toggleTheme} title="Toggle dark mode (D)">
        {#if theme === 'dark'}<Sun size={12} /> Light{:else}<Moon size={12} /> Dark{/if}
      </button>
      {#if data?.userEmail}
        <span class="status-user" title={data.userEmail}>{data.userEmail}</span>
      {/if}
    </div>
  </footer>

  <CommandPalette open={cmdOpen} onClose={() => { cmdOpen = false; }} {data} navigate={router.navigate} {theme} {toggleTheme} {toggleDensity} />
  <ToastStack items={toasts} />
</div>
