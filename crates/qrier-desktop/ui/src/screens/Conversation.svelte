<script lang="ts">
  import { onMount, untrack } from "svelte";
  import { api, failureText } from "../lib/ipc";
  import {
    contactName,
    formatTime,
    laterStatus,
    STATUS_HINT,
    STATUS_TEXT,
    utf8Length,
  } from "../lib/status";
  import type { AppState, Contact, CoreEvent, HistoryEntry } from "../lib/types";

  let {
    node,
    info,
    event,
    back,
  }: { node: string; info: AppState; event: CoreEvent | null; back: () => void } = $props();

  let contact = $state<Contact | null>(null);
  let history = $state<HistoryEntry[]>([]);
  let text = $state("");
  let sending = $state(false);
  let error = $state<string | null>(null);
  const length = $derived(utf8Length(text));

  async function load() {
    try {
      history = await api.conversation(node);
    } catch (failure) {
      error = failureText(failure);
    }
  }

  onMount(async () => {
    contact = (await api.contacts().catch(() => [])).find((c) => c.nodeId === node) ?? null;
    await load();
  });

  // Подія, що вже була до відкриття екрана, не обробляється вдруге. Ефект залежить лише від `event`:
  // читання й запис `history` — поза відстеженням, інакше ефект перезапускав би сам себе.
  const initial = untrack(() => event);
  $effect(() => {
    const current = event;
    if (current === null || current === initial) return;
    untrack(() => {
      if (current.kind === "messageReceived" && current.from === node) {
        void load();
      } else if (current.kind === "statusChanged") {
        const ids = new Set(current.bundleIds);
        history = history.map((entry) =>
          entry.kind === "sent" && ids.has(entry.bundleId)
            ? { ...entry, status: laterStatus(entry.status, current.status) }
            : entry,
        );
      }
    });
  });

  async function send(event: SubmitEvent) {
    event.preventDefault();
    if (text.trim() === "" || length > info.maxTextBytes) return;
    error = null;
    sending = true;
    try {
      await api.send(node, text);
      text = "";
      await load();
    } catch (failure) {
      error = failureText(failure);
    } finally {
      sending = false;
    }
  }
</script>

<div class="row head">
  <button onclick={back}>← Контакти</button>
  {#if contact}
    <h2 class="untrusted" dir="auto">{contactName(contact)}</h2>
    {#if !contact.verified}<span class="badge">відбиток не звірено</span>{/if}
  {/if}
</div>

<section class="panel history">
  {#if history.length === 0}
    <p class="muted">Повідомлень ще немає.</p>
  {/if}
  {#each history as entry (entry.kind === "waiting" ? `w${entry.first}` : `${entry.kind}${entry.lamport}${entry.kind === "sent" ? entry.bundleId : ""}`)}
    {#if entry.kind === "waiting"}
      <p class="gap muted">
        Очікуємо {entry.first === entry.last ? "повідомлення" : `${entry.last - entry.first + 1} повідомлень`}, надісланих
        раніше: вони ще в дорозі.
      </p>
    {:else}
      <div class="message" class:own={entry.kind === "sent"}>
        <div class="untrusted" dir="auto">{entry.text}</div>
        <div class="meta muted">
          {#if entry.kind === "sent"}
            {formatTime(entry.sentAt)} ·
            <span class="status" title={STATUS_HINT[entry.status]}>{STATUS_TEXT[entry.status]}</span>
          {:else}
            надіслано {formatTime(entry.sentAt)} (за годинником відправника)
          {/if}
        </div>
      </div>
    {/if}
  {/each}
</section>

<form class="panel" onsubmit={send}>
  <textarea rows="3" bind:value={text} disabled={sending} placeholder="Повідомлення"></textarea>
  <div class="row">
    <button class="primary" type="submit" disabled={sending || text.trim() === "" || length > info.maxTextBytes}>
      Надіслати
    </button>
    <span class:error={length > info.maxTextBytes} class="muted">{length} / {info.maxTextBytes} байтів</span>
  </div>
  {#if error}<p class="error">{error}</p>{/if}
</form>

<style>
  .head {
    margin-bottom: 0.8rem;
  }

  .head h2 {
    margin: 0;
  }

  .history {
    display: flex;
    flex-direction: column;
    gap: 0.6rem;
  }

  .message {
    max-width: 75%;
    padding: 0.5rem 0.7rem;
    border-radius: var(--radius);
    border: 1px solid var(--line);
    align-self: flex-start;
  }

  .message.own {
    align-self: flex-end;
    border-color: var(--accent);
  }

  .meta {
    font-size: 0.8rem;
    margin-top: 0.25rem;
  }

  .status {
    text-decoration: underline dotted;
    cursor: help;
  }

  .gap {
    text-align: center;
    font-style: italic;
  }
</style>
