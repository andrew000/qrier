import { svelte } from "@sveltejs/vite-plugin-svelte";
import { defineConfig } from "vite";

// Статичний ui/dist для вбудовування в бінарник; без dev-сервера в release (docs/plan-ui.md).
export default defineConfig({
  plugins: [svelte()],
  clearScreen: false,
  build: {
    outDir: "dist",
    emptyOutDir: true,
    target: "es2022",
    // Без inline-ресурсів: CSP забороняє data:-скрипти, а шрифтів і картинок немає.
    assetsInlineLimit: 0,
    modulePreload: { polyfill: false },
    sourcemap: false,
  },
  test: {
    include: ["src/**/*.test.ts"],
  },
});
