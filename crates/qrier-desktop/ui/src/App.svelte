<script lang="ts">
  import { invoke } from "@tauri-apps/api/core";

  let state = $state("…");
  invoke<string>("profile_state").then((value) => (state = value));
</script>

<main>
  <h1>Qrier</h1>
  <p>Стан профілю: {state}</p>
</main>

<style>
  main {
    font-family: system-ui, sans-serif;
    padding: 2rem;
  }
</style>
