<script lang="ts">
  import { onDestroy, onMount } from "svelte";
  import { api, failureText, onCoreEvent } from "./lib/ipc";
  import type { AppState, CoreEvent } from "./lib/types";
  import Create from "./screens/Create.svelte";
  import Unlock from "./screens/Unlock.svelte";
  import Contacts from "./screens/Contacts.svelte";
  import Conversation from "./screens/Conversation.svelte";
  import Nearby from "./screens/Nearby.svelte";
  import Settings from "./screens/Settings.svelte";

  type Tab = "contacts" | "nearby" | "settings";

  let appState = $state<AppState | null>(null);
  let tab = $state<Tab>("contacts");
  let open = $state<string | null>(null);
  let banner = $state<string | null>(null);
  let loadError = $state<string | null>(null);
  // Лічильник подій: екрани перечитують дані, коли він змінюється.
  let lastEvent = $state<CoreEvent | null>(null);
  let unlisten: (() => void) | null = null;
  // Автоблокування (відповідь власника 8): типово вимкнене; діє на будь-якій вкладці, доки профіль відкритий.
  // У профілі не зберігається, а сховища браузера заборонені, тож після блокування знову вимкнене.
  let autolock = $state(0);
  let idle: ReturnType<typeof setTimeout> | null = null;
  const ACTIVITY = ["pointerdown", "keydown", "wheel"];

  function rearm() {
    if (idle !== null) clearTimeout(idle);
    idle =
      autolock > 0 && appState?.phase === "Unlocked"
        ? setTimeout(() => void api.lock().catch(() => undefined).then(refresh), autolock * 60_000)
        : null;
  }

  function setAutolock(minutes: number) {
    autolock = minutes;
    rearm();
  }

  async function refresh() {
    try {
      appState = await api.state();
      loadError = null;
      if (appState.phase !== "Unlocked") {
        open = null;
        tab = "contacts";
        autolock = 0;
      }
      rearm();
    } catch (error) {
      loadError = failureText(error);
    }
  }

  function onEvent(event: CoreEvent) {
    lastEvent = event;
    if (event.kind === "storageWarning") {
      banner = `Файл профілю заповнено на ${event.percent} %: скоро надсилання зупиниться.`;
    } else if (event.kind === "stopped") {
      banner = event.message;
      void api.lock().catch(() => undefined).then(refresh);
    }
  }

  onMount(async () => {
    ACTIVITY.forEach((name) => window.addEventListener(name, rearm));
    unlisten = await onCoreEvent(onEvent);
    await refresh();
  });

  onDestroy(() => {
    unlisten?.();
    ACTIVITY.forEach((name) => window.removeEventListener(name, rearm));
    if (idle !== null) clearTimeout(idle);
  });
</script>

{#if loadError}
  <div class="narrow panel"><p class="error">{loadError}</p></div>
{:else if appState === null}
  <div class="narrow"><p class="muted">Завантаження…</p></div>
{:else if appState.phase === "NoProfile"}
  <Create info={appState} done={refresh} />
{:else if appState.phase === "Locked"}
  <Unlock info={appState} done={refresh} />
{:else}
  <div class="shell">
    <nav>
      <h1>Qrier</h1>
      <button class:current={tab === "contacts"} onclick={() => ((tab = "contacts"), (open = null))}>
        Контакти
      </button>
      <button class:current={tab === "nearby"} onclick={() => ((tab = "nearby"), (open = null))}>
        Вузли поруч
      </button>
      <button class:current={tab === "settings"} onclick={() => ((tab = "settings"), (open = null))}>
        Налаштування
      </button>
    </nav>
    <main>
      {#if banner}
        <div class="warning row">
          <span>{banner}</span>
          <button onclick={() => (banner = null)}>Закрити</button>
        </div>
      {/if}
      {#if open !== null}
        <Conversation node={open} info={appState} event={lastEvent} back={() => (open = null)} />
      {:else if tab === "contacts"}
        <Contacts info={appState} event={lastEvent} select={(node) => (open = node)} />
      {:else if tab === "nearby"}
        <Nearby event={lastEvent} />
      {:else}
        <Settings info={appState} changed={refresh} {autolock} {setAutolock} />
      {/if}
    </main>
  </div>
{/if}

<style>
  .shell {
    display: grid;
    grid-template-columns: 13rem 1fr;
    min-height: 100vh;
  }

  nav {
    border-right: 1px solid var(--line);
    padding: 1rem;
    display: flex;
    flex-direction: column;
    gap: 0.4rem;
    background: var(--panel);
  }

  nav button {
    text-align: left;
    border-color: transparent;
  }

  nav button.current {
    border-color: var(--accent);
  }

  main {
    padding: 1.2rem 1.5rem;
    max-width: 60rem;
  }
</style>
