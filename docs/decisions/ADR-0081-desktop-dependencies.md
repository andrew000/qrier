# ADR-0081: Залежності десктопа — дерево Tauri, винятки `cargo deny`, JS лише для збирання

**Статус:** **замінено [ADR-0084](ADR-0084-native-ui-iced.md)** (рішення власника 2026-11-11: Tauri і WebView прибрано, інтерфейс на iced). Було: REQUEST схвалено власником 2026-11-10; відповідь 3 до `docs/plan-ui.md`; гілка `ui`.

## Контекст

Tauri тягне велике дерево: WebKitGTK і GTK3 (`gtk-rs` 0.18) під Linux, WebView2 під Windows, а для графа залежностей `deny.toml` ще й мобільні платформи. Фронтенду потрібні Svelte і Vite. Аналога `cargo deny` і `cargo vendor` для npm у проєкті немає.

## Рішення

**Rust, точні версії, кожна зі своїм обґрунтуванням у коміті:**
- `tauri` =2.12.5 без типових фіч: `wry`, `custom-protocol`, `common-controls-v6`, `x11`. Без `devtools`, `dynamic-acl`, `compression`, `dbus`, `isolation`. `custom-protocol` потрібна тому, що бінарник збирає звичайний `cargo build` без `tauri-cli`, і він має брати вбудований `ui/dist`, а не адресу dev-сервера (перевірено запуском під Windows).
- `tauri-build` =2.7.4 з `config-json`.
- `tauri-plugin-dialog` =2.8.4 з бекендом GTK3 (без `xdg-portal`, бо той тягне ще один клієнт D-Bus).
- `serde` =1.0.229 з `derive`.
- `getrandom` переїхав у `qrier-core` (та сама версія, що в `qrier-cli`): десктоп не залежить від нього напряму.

**`cargo deny`** на дереві Tauri (відповідь 3: винятки зі строком, кожен окремим рядком із причиною; зупинитися, якщо знайдеться advisory з відомою вразливістю — таких немає):

| Виняток | Що | Причина | Перегляд |
| --- | --- | --- | --- |
| RUSTSEC-2024-0370 | `proc-macro-error`, unmaintained | лише процедурний макрос `glib-macros` у прив'язках GTK3; заміни без переходу Tauri на GTK4 немає | 2027-05-31 |
| MPL-2.0 | `option-ext` | **у бінарнику** (`dirs-sys` ← `dirs` ← `tauri`). MPL-2.0 — copyleft на рівні файлу; код не змінюється, джерело на crates.io | 2027-05-31 |
| MPL-2.0 | `cssparser`, `cssparser-macros`, `dtoa-short`, `selectors` | під Linux і Windows — лише під час збирання (`dom_query` ← `tauri-utils` ← `tauri-codegen`, процедурний макрос); у бінарнику лише під Android (`wry`), поза етапом 1 | 2027-05-31 |
| Zlib | `foldhash` | дозвільна ліцензія; лише під час збирання | 2027-05-31 |

Де крейт потрапляє в бінарник, перевірено `cargo tree -e normal --target …` для обох платформ. `just deny` тепер вимагає рядка `review-by` і для винятків ліцензій.

**JavaScript:**
- лише `devDependencies`: `svelte`, `vite`, `@sveltejs/vite-plugin-svelte`, `@tauri-apps/api`, `typescript`, `svelte-check`, `vitest` (точні версії в `package.json`);
- `package-lock.json` у репозиторії;
- `npm ci --ignore-scripts`, тож скрипти встановлення пакетів не виконуються.

У бінарник іде лише зібраний `ui/dist`. Компонентних тестів із DOM немає, як і `@testing-library/svelte`, `jsdom`, `tauri-cli`, `tauri-driver`: власник погодив лише перелік вище.

**Node.js 24.22.2 LTS** в образі — з офіційного архіву з перевіркою SHA-256. На Windows-хост Node не ставиться: `ui/dist` збирає контейнер (ADR-0082).

## Наслідки

- `npm audit` офлайн неможливий. Аудит JS — перелік залежностей із версіями в PR-описі.
- Строки переглядів у `deny.toml` червонять `just deny`, коли минуть.
