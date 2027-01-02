<script lang="ts">
  import { Check, Copy } from '@lucide/svelte';

  let {
    value,
    display,
    mono = false,
    className = '',
  }: {
    value: string;
    display?: string;
    mono?: boolean;
    className?: string;
  } = $props();

  let copied = $state(false);

  function copy(e: MouseEvent) {
    e.stopPropagation();
    e.preventDefault();
    navigator.clipboard?.writeText(value).then(() => {
      copied = true;
      setTimeout(() => { copied = false; }, 1200);
    }).catch(() => {});
  }
</script>

{#if !value}
  <span class="muted">—</span>
{:else}
  <span class="copyable {mono ? 'mono' : ''} {className}">
    <span>{display ?? value}</span>
    <button
      type="button"
      class="copy-btn {copied ? 'copied' : ''}"
      onclick={copy}
      title={copied ? 'Copied!' : `Copy ${value}`}
      aria-label={`Copy ${value}`}
    >
      {#if copied}
        <Check size={12} />
      {:else}
        <Copy size={11} />
      {/if}
    </button>
  </span>
{/if}
