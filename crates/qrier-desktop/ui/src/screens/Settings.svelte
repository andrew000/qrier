<script lang="ts">
  import { onDestroy, onMount } from "svelte";
  import { Hold } from "../lib/hold";
  import { api, failureText } from "../lib/ipc";
  import { formatBytes } from "../lib/status";
  import type { AppState, Status } from "../lib/types";

  let { info, changed }: { info: AppState; changed: () => void } = $props();

  let status = $state<Status | null>(null);
  let error = $state<string | null>(null);
  let notice = $state<string | null>(null);
  let pinKind = $state<"duress" | "nuke">("duress");
  let busy = $state(false);
  let normalField: HTMLInputElement;
  let newField: HTMLInputElement;
  let repeatField: HTMLInputElement;
  // Автоблокування вимкнене типово (відповідь власника 8). Налаштування діє до блокування: у профілі
  // його не зберігаємо, а сховища браузера заборонені.
  let autolock = $state(0);
  let idle: ReturnType<typeof setTimeout> | null = null;

  const KEYSTORE_TEXT = {
    Dpapi: "Windows DPAPI",
    SecretService: "Secret Service (keyring)",
    InsecureFile: "звичайний файл — захищений лише PIN і Argon2id",
    Unavailable: "недоступний",
  } as const;

  async function load() {
    try {
      status = await api.status();
    } catch (failure) {
      error = failureText(failure);
    }
  }

  onMount(load);

  async function setPassive(passive: boolean) {
    error = null;
    try {
      await api.setPresence(passive);
      await load();
    } catch (failure) {
      error = failureText(failure);
    }
  }

  async function lock() {
    try {
      await api.lock();
    } finally {
      changed();
    }
  }

  function rearm() {
    if (idle !== null) clearTimeout(idle);
    idle = autolock > 0 ? setTimeout(lock, autolock * 60_000) : null;
  }

  const activity = ["pointerdown", "keydown", "wheel"];
  onMount(() => activity.forEach((name) => window.addEventListener(name, rearm)));
  onDestroy(() => {
    activity.forEach((name) => window.removeEventListener(name, rearm));
    if (idle !== null) clearTimeout(idle);
  });
  $effect(() => {
    void autolock;
    rearm();
  });

  async function addPin(event: SubmitEvent) {
    event.preventDefault();
    const normal = normalField.value;
    const fresh = newField.value;
    const repeat = repeatField.value;
    normalField.value = "";
    newField.value = "";
    repeatField.value = "";
    error = null;
    notice = null;
    if (fresh !== repeat) {
      error = "Нові PIN не збігаються";
      return;
    }
    busy = true;
    try {
      await api.addPin(pinKind, normal, fresh);
      notice = pinKind === "duress" ? "PIN примусу додано." : "PIN стирання додано.";
    } catch (failure) {
      error = failureText(failure);
    } finally {
      busy = false;
    }
  }

  // Знищення: утримання 2 с без додаткового підтвердження.
  let holdProgress = $state(0);
  let frame: number | null = null;
  const hold = new Hold(async () => {
    try {
      await api.nuke();
    } catch (failure) {
      error = failureText(failure);
    } finally {
      changed();
    }
  });

  function step() {
    holdProgress = hold.progress();
    if (!hold.tick() && holdProgress > 0) {
      frame = requestAnimationFrame(step);
    }
  }

  function press() {
    hold.start();
    frame = requestAnimationFrame(step);
  }

  function release() {
    hold.cancel();
    holdProgress = hold.progress();
    if (frame !== null) cancelAnimationFrame(frame);
  }

  onDestroy(() => {
    if (frame !== null) cancelAnimationFrame(frame);
  });
</script>

<h2>Налаштування</h2>

<section class="panel">
  <h3>Присутність</h3>
  {#if status}
    <label class="check">
      <input type="checkbox" checked={status.passive} onchange={(e) => setPassive(e.currentTarget.checked)} />
      <span>
        Пасивний режим: вузол не оголошує себе в мережі, а сам кличе тих, кого бачить. Режим зберігається в
        профілі.
      </span>
    </label>
  {/if}
</section>

<section class="panel">
  <h3>Блокування</h3>
  <p>
    Блокування зупиняє вузол і закриває профіль: ключі зникають із пам'яті, і відкрити профіль знову можна
    лише PIN. Заблокований вузол не переносить нічиїх повідомлень.
  </p>
  <div class="row">
    <button class="primary" onclick={lock}>Заблокувати зараз</button>
    <label class="inline">
      <span>Автоблокування без дій</span>
      <select bind:value={autolock}>
        <option value={0}>вимкнено</option>
        <option value={5}>5 хв</option>
        <option value={15}>15 хв</option>
        <option value={60}>60 хв</option>
      </select>
    </label>
  </div>
  <p class="muted">Типово вимкнене: поки профіль відкритий, вузол працює кур'єром для інших.</p>
</section>

<section class="panel">
  <h3>Додатковий PIN</h3>
  <form onsubmit={addPin}>
    <label>
      <span>Вид</span>
      <select bind:value={pinKind} disabled={busy}>
        <option value="duress">PIN примусу — відкриває окремий порожній профіль</option>
        <option value="nuke">PIN стирання — знищує профіль і відкриває новий порожній</option>
      </select>
    </label>
    {#if pinKind === "duress"}
      <p class="warning">
        Порожній профіль примусу може виглядати підозріло, якщо від вас очікують листування. Новий PIN примусу
        знищує попередній профіль примусу.
      </p>
    {/if}
    <label>
      <span>Ваш PIN</span>
      <input type="password" autocomplete="off" bind:this={normalField} disabled={busy} />
    </label>
    <label>
      <span>Новий PIN (щонайменше {info.minPinLen} символів)</span>
      <input type="password" autocomplete="off" bind:this={newField} disabled={busy} />
    </label>
    <label>
      <span>Новий PIN ще раз</span>
      <input type="password" autocomplete="off" bind:this={repeatField} disabled={busy} />
    </label>
    <button type="submit" disabled={busy}>Додати PIN</button>
  </form>
  {#if notice}<p>{notice}</p>{/if}
</section>

{#if status}
  <section class="panel">
    <h3>Сховище</h3>
    <p>Профіль: {formatBytes(status.profileBytes)} на файл, двічі.</p>
    <p>Заповнено: {formatBytes(status.usedBytes)} з {formatBytes(status.capacityBytes)} ({status.percent} %).</p>
    <progress value={status.usedBytes} max={status.capacityBytes}></progress>
    <p>Секрети профілю: {KEYSTORE_TEXT[status.keystore]}.</p>
  </section>
{/if}

<section class="panel">
  <h3>Знищити профіль</h3>
  <p>
    Спершу знищуються секрети, потім файли профілю. Повідомлення й контакти відновити буде неможливо. Утримуйте
    кнопку 2 секунди.
  </p>
  <button
    class="danger"
    onpointerdown={press}
    onpointerup={release}
    onpointerleave={release}
    onkeydown={(e) => (e.key === " " || e.key === "Enter") && !e.repeat && press()}
    onkeyup={release}
  >
    Утримуйте, щоб знищити
  </button>
  <progress value={holdProgress} max="1"></progress>
</section>

{#if error}<p class="error">{error}</p>{/if}

<style>
  .inline {
    margin: 0;
  }
</style>
