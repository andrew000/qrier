# PR: `windows-hardening` — асемблерний AES у Windows-збірці, тести на Windows, ревізія SQLCipher

**Гілка:** `windows-hardening` від `master` `a422cd5`, незалежно від `ui-requests`. Завдання власника 2026-11-13, частина Б. Зупинка одна — на PR, без злиття.

## Б0. ADR-0024: рішення власника від 2026-11-11

Записано в [ADR-0024](decisions/ADR-0024-sqlcipher-openssl.md#запланована-ревізія):
- **libtomcrypt — не переходимо** (підстави — [research/sqlcipher-libtomcrypt.md](research/sqlcipher-libtomcrypt.md));
- **`rusqlite` 0.41+ / `sqlcipher-src` — перегляд 2027-02-01**, умови без змін.

## Б1. RUSTSEC-2026-0459: виняток продовжено до 2027-02-01

`deny.toml`: `review-by: 2027-02-01`, нове `reason`. [ADR-0066](decisions/ADR-0066-rustsec-2026-0459-ignore.md), розділ «Продовження».
- **Причина:** для шляху SQLCipher виправлення є лише в `libsqlite3-sys` 0.40.0 через `sqlcipher-src =420.0.0`, а перехід відкладено рішенням власника до ревізії 2027-02-01.
- **Неточність advisory:** `[versions] patched = [">= 0.39.0"]`, хоча за його ж текстом `bundled-sqlcipher` у 0.39.x бере `sqlcipher-src =419.0.6` на SQLite 3.53.4 і вразливий. Тобто `cargo deny` замовк би на 0.39.x, а вразливість лишилася б.
- **Чи зачеплено наш WAL — перевірено конкретно, умови не виконуються.**
  - Умова advisory: відкрити базу разом із `-wal`, розмір сторінки якого відрізняється від розміру сторінки бази, і цей `-wal` записав хтось менш довірений.
  - У `qrier-store` — `journal_mode = WAL`, `locking_mode = EXCLUSIVE`, сторінка 4096 (перевіряється на кожному відкритті). `-wal` пише лише процес вузла, тож власний `-wal` завжди має той самий розмір сторінки.
  - Чужих баз застосунок не відкриває.
  - Підкласти `-wal` може лише той, хто має право запису в каталог профілю, а це поза моделлю загроз.
- **Залишок:**
  - чи зупинив би підкладений `-wal` HMAC кадрів SQLCipher — не перевірялося експериментом;
  - каталог профілю, куди можуть писати інші (його обирає сам користувач), робить вектор реальним — записано в ADR-0066.

## Б2. AES у Windows-збірці — з асемблером

**Було.** `openssl-src` без NASM у `PATH` збирав OpenSSL `no-asm`. Перевірено на `a422cd5`: у `libcrypto.lib` немає `aesni_`/`vpaes_`, у `qrier-desktop.exe` немає AESENC, тобто табличний AES без constant-time.

**Стало** — `just build-windows` → [`tools/build-windows.ps1`](../tools/build-windows.ps1), [ADR-0086](decisions/ADR-0086-no-asm-openssl-forbidden.md):
- знаходить NASM у `PATH` або поряд зі Strawberry Perl (`C:\Strawberry\c\bin\nasm.exe`, 2.16.01; REQUEST не знадобився) і додає його в `PATH` лише цього процесу разом з `OPENSSL_RUST_USE_NASM=1`;
- **NASM не знайдено — помилка** з поясненням. Перевірено з `PATH` без NASM і Perl: код 1;
- після збірки перевіряє `aesni_` і `vpaes_` у `libcrypto.lib`, з якою зібрано бінарники, і AESENC у `qrier-desktop.exe`. Відсутність — помилка;
- `openssl-src` не перезбирає OpenSSL, коли з'являється NASM. Тому збірку `no-asm` у кеші рецепт виявляє перевіркою й один раз перезбирає OpenSSL. Так і сталося на цьому хості: 529 с.

**Аудит інших примітивів** — [research/windows-constant-time.md](research/windows-constant-time.md): компонент, бекенд Linux, бекенд Windows, constant-time, джерело.
- BLAKE3, curve25519-dalek, ChaCha20-Poly1305 мають однакові бекенди на обох платформах і портативні запасні реалізації з тією самою властивістю.
- `ml-kem`, `ml-dsa` — без заяви авторів про constant-time; `ml-dsa` змінний за часом за задумом (FIPS 204).
- Argon2id — залежний від даних доступ за задумом (RFC 9106).
- Тихий відкат лишається лише всередині OpenSSL на процесорах без SSSE3. Він залежить від машини користувача, не від збірки; записано в ADR-0086.

**`bench_reconcile` на Windows до й після** (два прогони кожного):
- розшифрування сторінок з диска удвічі швидше: холодний обхід, читання тіла, теплий обхід 50 000 — 0,44–0,55;
- запис — на 6–22 % швидше;
- те, що в кеші, однакове;
- увесь прогін — 270 с → 201–206 с.

**Вимоги до хоста** (`overview.md`): NASM обов'язковий. Записано й `just test-windows`.

## Б3. 9 тестів аварійного відновлення `qrier-store` на Windows

**Класифікація.** Усі дев'ять — **клас (1): тест спирався на поведінку Unix**. Справжньої різниці в довговічності чи відновленні не знайдено. Після виправлення тестів ті самі перевірки атомарності проходять на Windows.

| Тест | Точна причина | Виправлення |
| --- | --- | --- |
| `crash`: `every_point_keeps_the_transaction_atomic`, `delivery_interrupted_before_commit_succeeds_on_retry`, `send_interrupted_after_commit_does_not_reuse_the_message_key` | `assert_eq!(status.code(), None)`. На Unix `abort` — сигнал `SIGABRT` без коду. На Windows `std::process::abort` іде через `__fastfail` і дає код `-1073740791` (`0xC0000409`, `STATUS_STACK_BUFFER_OVERRUN`). Перевірка падала ще до перевірки стану | `common::aborted(&status)`: Unix — сигнал 6, Windows — код `0xC0000409`. Властивість та сама: процес обірвано в точці падіння без розгортання стеку |
| `deniable`: `opening_one_profile_does_not_touch_the_crashed_file_of_the_other` | те саме | те саме |
| `migrate`: `crash_during_migration_leaves_the_old_version` | те саме | те саме |
| `model`: `store_follows_the_model`, `store_follows_the_model_with_tight_row_limits`, `model_covers_the_whole_way_from_acceptance_to_acknowledgement` | `let aborted = status.code().is_none()`. На Windows падіння вважалося звичайним виходом із помилкою, і `assert!(status.success())` падав | `common::aborted(&status)` |
| `deniable`: `crash_while_preparing_the_second_file_is_safe_and_repeatable` | після виправлення вище: `TempDir::new("duress:after_head")` — назва каталогу з `:`. На Windows `os error 267` «The directory name is invalid» | `TempDir::new` замінює `<>:"/\|?*` на `-` |

`cfg(not(windows))` не знадобився: кожна властивість перевіряється на Windows так само.

**Рецепт `just test-windows`** — `cargo test` на хості для `qrier-store` (з `test-support`), `qrier-keystore`, `qrier-transport-lan`, `qrier-core`, `qrier-desktop`. Записано в `AGENTS.md`:
- §5 — серед рецептів;
- §7 — перед злиттям змін у цих крейтах потрібен зелений `just test-windows`.

О 10:50 на хості більше нічого не падало: усі набори зелені, 105 с. Пізніше LAN-тести впали через середовище (див. «Для власника»).
- Тести `qrier-transport-lan` проходять за дозволу брандмауера (довірена мережа, як в `overview.md`, «Брандмауери»).
- Раніше один тест LAN раз падав у повному прогоні (`pr-ui-iced.md`). Цього разу — ні.

## Перевірки

| Перевірка | Результат |
| --- | --- |
| `just check` | зелений на `b2a0e3d`, 73 набори тестів (як на `master`) |
| `just ci` (act) | зелений з першого прогону на `b2a0e3d`, 73 набори тестів |
| `just build-windows` (з перевіркою символів) | зелений на `b2a0e3d`. NASM 2.16.01 зі Strawberry Perl; `aesni_*`, `vpaes_*` у `libcrypto.lib`, AESENC у `qrier-desktop.exe`. `qrier-desktop.exe` SHA-256 `0bc455ed1183374c843109640afcae12422710d3354900d69bb797f43a509637`, `qrier-cli.exe` — `4568da98eea42fdb92f0b5ac32389f5f426961251a9371d9bed01b0f315a3e85`. Без NASM — код 1 з поясненням |
| `just test-windows` | **зелений о 10:50** на коді, тотожному `b2a0e3d` (відрізнявся лише форматуванням тесту `deniable.rs`): усі набори п'яти крейтів, 105 с. **О 11:13 на `b2a0e3d` — червоний лише через `qrier-transport-lan/tests/lan.rs`**, той самий тестовий бінарник `lan-35452647…`. Див. «Для власника» |
| Запуск на Windows | `qrier-desktop.exe` (типовий рендерер і `tiny-skia`) — код 0. `qrier-cli.exe init` створює профіль на асемблерному OpenSSL; `fingerprint` відкриває його правильним PIN і відмовляє з неправильним |
| Мутації | робочого коду крейтів гілка не змінює: лише тести, рецепти, `deny.toml` і документи. Мутацій немає. Рецепт перевірено двома шляхами: без NASM — помилка; кеш `no-asm` — виявлено й перезібрано |

## Для власника

- **`just test-windows` зараз червоний через середовище, не через код — потрібен ваш погляд.**
  - Той самий тестовий бінарник `qrier-transport-lan` (`lan-35452647…`) о 10:50 пройшов усі 14 тестів, а о 11:13 упали 4 (виявлення mDNS).
  - Два окремі повтори без іншого навантаження: 7 і 6 падінь, щоразу інший набір. Здебільшого це TCP-тести до адрес мережевого інтерфейсу.
  - Код `qrier-transport-lan` гілка не змінює.
  - Мережевий профіль хоста зараз **Public** (інтерфейси `Ethernet` і VPN-адаптер). Правил Windows Firewall для тестових exe немає.
  - Класифікація: **ні (1), ні (2) — середовище**. Вхідні з'єднання до тестових бінарників блокуються в поточній мережі, як описано в `overview.md`, «Брандмауери». Налаштувань брандмауера я не змінював.
  - Перевірте, будь ласка, мережу або брандмауер і повторіть `just test-windows`. Якщо в довіреній мережі LAN-тести знову падатимуть, це вже окрема знахідка.

- **Звіт `build-windows` попереджає «УВАГА» про MSVC 18.12.0.** Виправлення (перевірені версії 18.11.3 і 18.12.0, інша дрібна версія — лише примітка) зроблено на гілці `ui-requests` (частина А, п. 5). Після злиття обох гілок попередження зникне. Конфлікт злиття можливий у `justfile` поряд із рецептом `build-windows`, а в `overview.md` — у таблиці «Збірка під Windows».
- **Номер ADR-0086** обрано, щоб не збігтися з ADR-0085 на `ui-requests`. `references.md` — Ref 96–99; на `ui-requests` нових посилань немає.
- **Після злиття** перша `just build-windows` на машині з кешем `no-asm` перезбере OpenSSL (≈ 8 хв). SHA-256 Windows-бінарників змінюються, бо змінилася збірка OpenSSL.

## Що лишилось

- **Тихий відкат OpenSSL на табличний AES** на процесорах без SSSE3 (до 2006–2008 років) лишається: рецепт його не бачить. Можна відмовлятися запускатися без AES-NI чи SSSE3, але це окреме рішення.
- **Constant-time реалізацій не вимірювався** (наприклад, dudect). Твердження — за джерелами й за відсутністю таблиць, індексованих секретами.
- **Відтворюваність Windows-збірки** не перевіряється, як і раніше.
- **Підкладений `-wal` експериментом не перевірявся** (ADR-0066).
