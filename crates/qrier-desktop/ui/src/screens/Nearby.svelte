<script lang="ts">
  import { onMount, untrack } from "svelte";
  import { api } from "../lib/ipc";
  import { formatTime } from "../lib/status";
  import type { CoreEvent, Meeting, Nearby } from "../lib/types";

  let { event }: { event: CoreEvent | null } = $props();

  let nearby = $state<Nearby | null>(null);
  // Транспорт етапу 1 — лише LAN (ідентифікатор транспорту з qrier-transport-lan).
  const TRANSPORTS: Record<number, string> = { 1: "LAN" };

  async function load() {
    nearby = await api.nearby();
  }

  onMount(load);

  const initial = untrack(() => event);
  $effect(() => {
    const current = event;
    if (current !== initial && current?.kind === "nearbyChanged") untrack(() => void load());
  });

  function transportName(id: number): string {
    return TRANSPORTS[id] ?? `транспорт ${id}`;
  }

  function summary(meeting: Meeting): string {
    const who = meeting.initiator ? "кликав цей вузол" : "кликали цей вузол";
    const end = meeting.completed ? "завершена" : "обірвана";
    return `${formatTime(meeting.at)}: ${end}, ${who}; отримано ${meeting.received}, підтверджено ${meeting.acked}`;
  }

  const counts = $derived(
    nearby === null
      ? []
      : Object.entries(
          nearby.peers.reduce<Record<number, number>>((acc, peer) => {
            acc[peer.transportId] = (acc[peer.transportId] ?? 0) + 1;
            return acc;
          }, {}),
        ),
  );
</script>

<h2>Вузли поруч</h2>
<p class="muted">
  Вузли знають одне одного лише за випадковими мітками, що змінюються кожні 15 хвилин: тут не видно, хто саме
  поруч. Будь-який із них може бути кур'єром для ваших повідомлень.
</p>

{#if nearby}
  <section class="panel">
    {#if nearby.peers.length === 0}
      <p>Зараз нікого не видно.</p>
    {:else}
      {#each counts as [transport, count] (transport)}
        <p><strong>{transportName(Number(transport))}</strong>: {count}</p>
      {/each}
      <ul>
        {#each nearby.peers as peer, index (index)}
          <li>
            {transportName(peer.transportId)}, знайдено {formatTime(peer.since)}
            {#if peer.lastMeeting}<div class="muted">{summary(peer.lastMeeting)}</div>{/if}
          </li>
        {/each}
      </ul>
    {/if}
    {#if nearby.connectFailures > 0}
      <p class="warning">Не вдалося з'єднатися: {nearby.connectFailures} разів.</p>
    {/if}
    {#if nearby.largeDeferred > 0}
      <p class="warning">
        {nearby.largeDeferred} великих повідомлень чекають кращого з'єднання.
      </p>
    {/if}
  </section>
  {#if nearby.recent.length > 0}
    <section class="panel">
      <h3>Нещодавні зустрічі</h3>
      <ul>
        {#each [...nearby.recent].reverse() as meeting, index (index)}
          <li class="muted">{summary(meeting)}</li>
        {/each}
      </ul>
    </section>
  {/if}
{/if}

<style>
  ul {
    padding-left: 1.2rem;
    margin: 0.4rem 0 0;
  }

  li {
    margin-bottom: 0.4rem;
  }
</style>
