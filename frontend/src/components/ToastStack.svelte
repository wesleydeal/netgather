<script lang="ts">
  export interface ToastItem {
    id: number;
    text: string;
    kind: 'info' | 'ok' | 'bad';
  }

  let { items }: { items: ToastItem[] } = $props();
</script>

{#if items.length > 0}
  <div class="toast-stack" role="status" aria-live="polite">
    {#each items as t (t.id)}
      <div class="toast {t.kind}">{t.text}</div>
    {/each}
  </div>
{/if}
