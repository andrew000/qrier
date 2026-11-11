# ADR-0080: Безпека WebView — CSP, capabilities, плагіни, дані WebView, PIN через WebView

**Статус:** **замінено [ADR-0084](ADR-0084-native-ui-iced.md)** (рішення власника 2026-11-11: Tauri і WebView прибрано, інтерфейс на iced). Було: відповіді власника 9 і 10 до `docs/plan-ui.md` (2026-11-10); гілка `ui`. Перевірено з `tauri` 2.12.5.

## Контекст

Фронтенд — Svelte у WebView (WebView2 під Windows, WebKitGTK під Linux). Він показує недовірений текст від контактів. Скомпрометований фронтенд (XSS або шкідлива npm-залежність) може робити все, що дозволяють команди. Ізоляційний шаблон Tauri [Ref 78] перехоплює IPC у пісочниці. Власник вирішив його не вмикати, але задав обов'язкові вимоги (відповідь 9).

## Рішення

**Вимоги власника (відповідь 9)** і як вони перевіряються:

| Вимога | Як зроблено | Перевірка |
| --- | --- | --- |
| Суворий CSP: без віддалених адрес, inline-скриптів, `eval` | `default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src ipc: http://ipc.localhost; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'` [Ref 74]. Svelte 5 збирає стилі в окремий CSS-файл, тож `unsafe-inline` не потрібен (перевірено збіркою й запуском) | `tools/ui-config-check.sh` у `just check`: немає `unsafe-*`, `*`, віддалених адрес, крім `http://ipc.localhost` (IPC під Windows) |
| Жодних плагінів `shell`/`http`/`fs` | Зареєстровано лише `tauri-plugin-dialog`; діалоги кличе Rust | grep: `.plugin(` лише `tauri_plugin_dialog::init`; немає `shell`/`http`/`opener`/`updater`/`process` у `Cargo.lock`; немає реєстрації `tauri_plugin_fs` |
| Мінімальні capabilities лише для наших команд | `capabilities/main.json`: `core:event:allow-listen`, `allow-unlisten` і `allow-<команда>` для 18 команд (`AppManifest::commands` у `build.rs` [Ref 75]); без `remote` | grep по capabilities; тест IPC: невідома команда й `plugin:dialog\|open`, `plugin:fs\|read_file`, `plugin:shell\|open`, `plugin:http\|fetch` відхиляються, діалог — саме ACL («not allowed») |
| `withGlobalTauri` вимкнено | `"withGlobalTauri": false`; фронтенд бере `@tauri-apps/api` | grep по `tauri.conf.json` і `ui/src` (немає `__TAURI__`) |

**Додатково:**

- **`tauri-plugin-fs` у дереві.** Цей крейт тягне `tauri-plugin-dialog` 2.8.4: тип `FilePath` і необов'язкова перевірка `try_fs_scope`. Плагін `fs` не реєструється, дозволів не має, і його команди відхиляються (тест). Вимогу «жодних плагінів fs» виконано в сенсі IPC, але сам крейт у `Cargo.lock` є. Це записано в PR-описі.
- **Фронтенд:** лише текст, ні `{@html}`, ні `innerHTML`. Недовірений текст і мітки мають `dir="auto"` і `unicode-bidi: isolate`. Без `localStorage`, `sessionStorage`, `indexedDB`, `document.cookie`. Без віддалених URL. Усе це перевіряє grep.
- **Вікно створюється в Rust:**
  - `incognito(true)`, `devtools(false)` (фічі `devtools` немає);
  - `on_navigation` пускає лише власну адресу (`tauri://localhost`, `http(s)://tauri.localhost`; модульний тест);
  - `on_new_window` відхиляє все [Ref 76].
- **Дані WebView.** Перевірка на Windows: WebView2 навіть в incognito створив у `%LOCALAPPDATA%\org.qrier.desktop\EBWebView` повний профіль браузера (131 файл, 6,2 МБ: `History`, `Cache`, `Local Storage`, кеші шейдерів). Час його файлів видавав би останнє використання, а це проти ADR-0077. Тому:
  - каталог даних — тимчасовий каталог процесу `%TEMP%\qrier-webview-<pid>` (`data_directory` [Ref 76]);
  - після виходу він видаляється з повторами до 5 с, бо процес WebView2 закривається пізніше за вікно;
  - лишки прибирає наступний запуск.

  Перевірено на Windows: після штатного закриття каталогу немає, а `%LOCALAPPDATA%\org.qrier.desktop` не створюється взагалі. Поведінку WebKitGTK перевіряє протокол приймання (`docs/acceptance-stage1.md`).
- **Вихід:** застосунок блокує профіль (`Core::close`): журнал застосовано, час файлів заморожено.

**PIN через WebView (відповідь 10: прийнято).**
- PIN проходить шлях: поле вводу → JS-рядок → IPC → Rust.
- **У Rust** PIN одразу загортається в `Zeroizing` і ніколи не повертається.
- **У фронтенді** поля PIN не прив'язані до стану Svelte: значення читається під час надсилання, і поле одразу очищується. `autocomplete="off"`.
- **Обмеження:** JS-рядки незмінні й живуть у пам'яті процесу WebView до збирання сміття. Тому «фронтенд не зберігає PIN» — так, а «PIN ніколи не буває у WebView» — ні. Рядок про це є в моделі загроз `ARCHITECTURE.md`.

## Відхилено

- **Ізоляційний шаблон** (відповідь 9). Вхід перевіряється в Rust, команд мало, залежностей фронтенду мінімум (ADR-0081). Переглянути разом із вкладеннями.
- **Нативне поле PIN поза WebView** (відповідь 10). Це нова залежність і окреме вікно ОС.

## Наслідки

Утримання кнопки «знищити» 2 с — захист від випадкового натискання, а не межа безпеки: скомпрометований фронтенд може викликати `nuke` напряму. Так і записано в моделі загроз.
