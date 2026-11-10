<script lang="ts">
  import { onDestroy } from "svelte";
  import { api, failureText, onCreateProgress } from "../lib/ipc";
  import { formatBytes } from "../lib/status";
  import type { AppState } from "../lib/types";

  let { info, done }: { info: AppState; done: () => void } = $props();

  const SIZES = [256, 512, 1024, 2048, 4096];
  let sizeMib = $state(2048);
  let insecure = $state(false);
  let busy = $state(false);
  let error = $state<string | null>(null);
  let progress = $state<{ done: number; total: number } | null>(null);
  // Поля PIN не прив'язані до стану: значення читається лише під час надсилання й одразу стирається
  // (docs/plan-ui.md, «Модель загроз WebView»).
  let first: HTMLInputElement;
  let second: HTMLInputElement;
  let unlisten: (() => void) | null = null;

  const needsFile = $derived(info.keystore === "Unavailable");

  onDestroy(() => unlisten?.());

  async function submit(event: SubmitEvent) {
    event.preventDefault();
    const pin = first.value;
    const repeat = second.value;
    first.value = "";
    second.value = "";
    error = null;
    if (pin !== repeat) {
      error = "PIN не збігаються";
      return;
    }
    if (pin.length < info.minPinLen) {
      error = `PIN має містити щонайменше ${info.minPinLen} символів`;
      return;
    }
    if (needsFile && !insecure) {
      error = "Без keystore ОС профіль можна створити лише з явною згодою на файл секретів";
      return;
    }
    busy = true;
    progress = null;
    unlisten = await onCreateProgress((value) => (progress = value));
    try {
      await api.createProfile(pin, sizeMib, needsFile && insecure);
      done();
    } catch (failure) {
      error = failureText(failure);
    } finally {
      busy = false;
      unlisten?.();
      unlisten = null;
    }
  }
</script>

<div class="narrow">
  <h1>Новий профіль</h1>
  <form class="panel" onsubmit={submit}>
    <label>
      <span>PIN (щонайменше {info.minPinLen} символів)</span>
      <input type="password" autocomplete="off" bind:this={first} disabled={busy} />
    </label>
    <label>
      <span>PIN ще раз</span>
      <input type="password" autocomplete="off" bind:this={second} disabled={busy} />
    </label>
    <label>
      <span>Розмір профілю</span>
      <select bind:value={sizeMib} disabled={busy}>
        {#each SIZES as size (size)}
          <option value={size}>{formatBytes(size * 1024 * 1024)}</option>
        {/each}
      </select>
    </label>
    <p class="muted">
      На диску профіль займе {formatBytes(2 * sizeMib * 1024 * 1024)} одразу: два файли однакового розміру, щоб
      зовні не було видно, чи є профіль примусу. Розмір потім не змінюється.
    </p>

    {#if info.keystore === "Dpapi"}
      <div class="warning">
        Секрети профілю зберігає Windows (DPAPI) і прив'язує до цього облікового запису. Будь-яка програма,
        запущена під цим користувачем, може попросити Windows їх розшифрувати. Після перевстановлення Windows
        чи в іншому обліковому записі профіль не відкриється; резервної копії немає.
      </div>
    {:else if info.keystore === "SecretService"}
      <div class="warning">
        Секрети профілю зберігає служба Secret Service (наприклад, GNOME Keyring). Поки keyring розблоковано,
        він віддає секрети будь-якій програмі цього користувача. Без keyring профіль не відкриється.
      </div>
    {:else}
      <div class="warning">
        <p>Keystore ОС недоступний{info.keystoreNote ? `: ${info.keystoreNote}` : ""}.</p>
        <p>
          Секрети можна зберегти лише у звичайному файлі поруч із профілем. Хто скопіює цей файл разом із профілем,
          зможе перебирати PIN на іншому комп'ютері; стримує його лише повільний Argon2id.
        </p>
        <label class="check">
          <input type="checkbox" bind:checked={insecure} disabled={busy} />
          <span>Я розумію ризик і зберігаю секрети у файлі</span>
        </label>
      </div>
    {/if}

    {#if busy}
      {#if progress}
        <progress value={progress.done} max={progress.total}></progress>
        <p class="muted">Запис файлів: {formatBytes(progress.done)} з {formatBytes(progress.total)}</p>
      {:else}
        <progress></progress>
        <p class="muted">Обчислення ключа з PIN…</p>
      {/if}
    {/if}
    {#if error}<p class="error">{error}</p>{/if}
    <button class="primary" type="submit" disabled={busy || (needsFile && !insecure)}>Створити профіль</button>
  </form>
</div>
