<script lang="ts">
  import { api, failureText } from "../lib/ipc";
  import type { AppState } from "../lib/types";

  let { info, done }: { info: AppState; done: () => void } = $props();

  let busy = $state(false);
  let error = $state<string | null>(null);
  let field: HTMLInputElement;

  // Екран не розрізняє normal, duress і nuke: будь-яка відмова — той самий текст (ADR-0072).
  async function submit(event: SubmitEvent) {
    event.preventDefault();
    const pin = field.value;
    field.value = "";
    error = null;
    busy = true;
    try {
      await api.unlock(pin);
      done();
    } catch (failure) {
      error = failureText(failure);
      field.focus();
    } finally {
      busy = false;
    }
  }
</script>

<div class="narrow">
  <h1>Qrier</h1>
  <form class="panel" onsubmit={submit}>
    <label>
      <span>PIN</span>
      <!-- svelte-ignore a11y_autofocus -->
      <input type="password" autocomplete="off" bind:this={field} disabled={busy} autofocus />
    </label>
    {#if error}<p class="error">{error}</p>{/if}
    <button class="primary" type="submit" disabled={busy}>
      {busy ? "Відкриваємо…" : "Відкрити"}
    </button>
    <p class="muted">Найменша довжина PIN — {info.minPinLen} символів.</p>
  </form>
</div>
