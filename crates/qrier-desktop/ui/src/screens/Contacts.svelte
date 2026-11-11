<script lang="ts">
  import { onMount, untrack } from "svelte";
  import { api, failureText } from "../lib/ipc";
  import { contactName, fingerprintLines, formatTime } from "../lib/status";
  import type { AppState, CardPreview, Contact, CoreEvent } from "../lib/types";

  let {
    info,
    event,
    select,
  }: { info: AppState; event: CoreEvent | null; select: (node: string) => void } = $props();

  let contacts = $state<Contact[]>([]);
  let mine = $state<string[]>([]);
  let days = $state(30);
  let preview = $state<CardPreview | null>(null);
  let label = $state("");
  let mutual = $state(false);
  let verified = $state(false);
  let editing = $state<string | null>(null);
  let editLabel = $state("");
  let notice = $state<string | null>(null);
  let error = $state<string | null>(null);

  async function load() {
    try {
      contacts = await api.contacts();
    } catch (failure) {
      error = failureText(failure);
    }
  }

  onMount(async () => {
    mine = await api.myFingerprint().catch(() => []);
    await load();
  });

  // Нове повідомлення змінює позначку «писав».
  const initial = untrack(() => event);
  $effect(() => {
    const current = event;
    if (current !== initial && current?.kind === "messageReceived") untrack(() => void load());
  });

  async function exportCard() {
    error = null;
    notice = null;
    try {
      if (await api.exportMyCard(days)) notice = `Картку збережено, строк дії — ${days} діб.`;
    } catch (failure) {
      error = failureText(failure);
    }
  }

  async function importCard() {
    error = null;
    notice = null;
    try {
      preview = await api.inspectCard();
      label = "";
      mutual = false;
      verified = false;
    } catch (failure) {
      error = failureText(failure);
    }
  }

  async function addContact() {
    if (preview === null) return;
    error = null;
    try {
      await api.addContact(preview.token, mutual, verified, label);
      preview = null;
      await load();
    } catch (failure) {
      error = failureText(failure);
    }
  }

  async function saveLabel(node: string) {
    error = null;
    try {
      await api.setLabel(node, editLabel);
      editing = null;
      await load();
    } catch (failure) {
      error = failureText(failure);
    }
  }

  async function markVerified(node: string) {
    error = null;
    try {
      await api.verify(node);
      await load();
    } catch (failure) {
      error = failureText(failure);
    }
  }
</script>

<h2>Контакти</h2>

<section class="panel">
  <h3>Мій відбиток</h3>
  <p class="muted">Прочитайте його вголос співрозмовнику, коли він додає вашу картку.</p>
  <div class="fingerprint">
    {#each fingerprintLines(mine) as line, index (index)}<div>{line}</div>{/each}
  </div>
  <div class="row">
    <label class="inline">
      <span>Строк дії картки</span>
      <select bind:value={days}>
        <option value={7}>7 діб</option>
        <option value={30}>30 діб</option>
        <option value={90}>90 діб</option>
      </select>
    </label>
    <button onclick={exportCard}>Зберегти мою картку у файл…</button>
    <button class="primary" onclick={importCard}>Додати контакт із файлу…</button>
  </div>
  {#if notice}<p>{notice}</p>{/if}
  {#if error}<p class="error">{error}</p>{/if}
</section>

{#if preview}
  <section class="panel">
    <h3>Нова картка</h3>
    {#if preview.known}<p class="warning">Цей контакт уже є: картку буде оновлено.</p>{/if}
    {#if preview.expired}
      <p class="error">Строк дії картки минув {formatTime(preview.expiresAt)}: попросіть нову.</p>
    {:else}
      <p class="muted">Діє до {formatTime(preview.expiresAt)}.</p>
    {/if}
    <p>Звірте відбиток із тим, що співрозмовник бачить у себе:</p>
    <div class="fingerprint">
      {#each fingerprintLines(preview.fingerprint) as line, index (index)}<div>{line}</div>{/each}
    </div>
    <label>
      <span>Мітка (лише на цьому пристрої, до {info.maxLabelChars} символів)</span>
      <input bind:value={label} maxlength={info.maxLabelChars} />
    </label>
    <label class="check">
      <input type="checkbox" bind:checked={verified} />
      <span>Відбиток звірено вголос — слова збігаються</span>
    </label>
    <label class="check">
      <input type="checkbox" bind:checked={mutual} />
      <span>Ми обмінялися картками взаємно (тоді перше повідомлення коротше)</span>
    </label>
    <div class="row">
      <button class="primary" onclick={addContact} disabled={preview.expired}>Додати</button>
      <button onclick={() => (preview = null)}>Скасувати</button>
    </div>
  </section>
{/if}

<section class="panel">
  {#if contacts.length === 0}
    <p class="muted">Контактів ще немає. Обміняйтеся файлами карток і звірте відбитки.</p>
  {/if}
  <ul>
    {#each contacts as contact (contact.nodeId)}
      <li>
        <div class="row">
          <button class="name untrusted" dir="auto" onclick={() => select(contact.nodeId)}>
            {contactName(contact)}
          </button>
          {#if contact.verified}<span class="badge ok">звірено</span>{:else}<span class="badge">не звірено</span>{/if}
          {#if contact.mutual}<span class="badge">взаємно</span>{/if}
          {#if contact.heard}<span class="badge">писав</span>{/if}
        </div>
        <div class="fingerprint muted">{contact.fingerprint.join(" ")}</div>
        {#if editing === contact.nodeId}
          <div class="row">
            <input bind:value={editLabel} maxlength={info.maxLabelChars} />
            <button onclick={() => saveLabel(contact.nodeId)}>Зберегти</button>
            <button onclick={() => (editing = null)}>Скасувати</button>
          </div>
        {:else}
          <div class="row">
            <button onclick={() => ((editing = contact.nodeId), (editLabel = contact.label ?? ""))}>
              Мітка
            </button>
            {#if !contact.verified}
              <button onclick={() => markVerified(contact.nodeId)}>Відбиток звірено</button>
            {/if}
          </div>
        {/if}
      </li>
    {/each}
  </ul>
</section>

<style>
  ul {
    list-style: none;
    padding: 0;
    margin: 0;
  }

  li {
    padding: 0.6rem 0;
    border-bottom: 1px solid var(--line);
  }

  li:last-child {
    border-bottom: none;
  }

  .name {
    font-weight: 600;
    border: none;
    padding: 0;
    background: none;
    color: var(--accent);
  }

  .inline {
    margin: 0;
  }
</style>
