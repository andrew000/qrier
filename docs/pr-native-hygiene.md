# PR: `native-hygiene` — `windows-sys` і `libc`: вікно, буфер, WER, core dump

**Гілка** `native-hygiene` від `owner-answers-1125`. Завдання власника 2026-11-25, розділ А, п. 3. Обидва REQUEST з ADR-0100 схвалено. Рішення й подробиці — [ADR-0100](decisions/ADR-0100-system-hygiene.md), ревізія 2026-11-25. Зливається в `master` разом із ланцюжком (розділ В).

## Відповідь власника 2026-11-25

- Вікно ховається від знімків екрана й Recall **лише у випускній збірці**, без перемикача. У debug — ні, щоб працювали тести зі знімками. Записати в ADR-0100 і перевірити тестом або аудитом, що випускна збірка вмикає захист.
- Буфер поза історією Win+V і хмарою, автоочищення, вимкнений звіт WER, `PR_SET_DUMPABLE=0` і `RLIMIT_CORE=0` — у всіх збірках.
- Довідку «Чого застосунок не може в системі» й модель загроз оновити: прибрати те, що тепер зроблено.

## Що зроблено

- **Залежності** (нових крейтів немає; у `Cargo.lock` — два ребра):
  - `windows-sys =0.61.2` → `qrier-desktop`, лише Windows, функції з запиту;
  - `libc =0.2.191` → `qrier-core`, лише Linux і Android. Опубліковано 2026-10-16, тож правило 14 днів дотримано; запис `cargo:libc` у `versions.toml`;
  - iced `advanced` — порожня функція для власного віджета.
- **Вікно (Windows, випускна збірка).** Відкривається прихованим, отримує `WDA_EXCLUDEFROMCAPTURE` і лише тоді показується. **Віддалений доступ і демонстрація екрана бачать вікно випускної збірки чорним.** Віддалено перевіряти вигляд можна лише debug-збіркою.
- **Буфер (усі збірки).** Віджет `hygiene::Private` над коренем інтерфейсу. Кожен запис віджетів у буфер іде нашим шляхом:
  - Windows — з позначками поза історією Win+V, хмарою й моніторами буфера;
  - очищення через 60 с, якщо в буфері досі наш запис, і під час закриття застосунку на Windows.
- **WER (Windows, усі збірки).** `SetErrorMode(SEM_NOGPFAULTERRORBOX | SEM_FAILCRITICALERRORS)`. `abort()` C-бібліотек (`__fastfail`) це не покриває — записано в ADR.
- **Core dump (Linux, Android, усі збірки).** `qrier_core::crash::harden_process()`: обробник паніки, `PR_SET_DUMPABLE = 0`, `RLIMIT_CORE = 0`. Кличуть десктоп, CLI й місток.
- **Довідка** (десктоп, `overview.md`):
  - пункт «Знімки екрана й Recall» прибрано;
  - «Буфер обміну» переписано: лишились сторонні менеджери буфера й Linux;
  - в `overview.md` — що застосунок робить сам.
  - В Android довідка не змінилася: її пункти не стосуються зробленого тут.
- **Модель загроз** (`ARCHITECTURE.md`), ADR-0100, протокол етапу 1, розділ 11, пп. 4–7, `crates/qrier-core.md`, `crates/qrier-desktop.md`, знімки `8b-responsibility`.

## Тести й аудит

- `qrier-core/tests/crash.rs`: після `harden_process` процес не `dumpable`, межа core dump 0 (до виклику — `dumpable`).
- `qrier-desktop/tests/hygiene.rs`: Ctrl+A, Ctrl+C у полі під `Private` → наш запис і прибирання рівно після строку, один раз. Без `Private` тест падає (перевірено). `PROTECT_WINDOW` лише для випускної збірки під Windows. На Windows тест буфера — лише з `QRIER_CLIPBOARD_TEST=1`, бо буфер хоста синхронізує віддалений доступ; без неї — видимий пропуск.
- `hygiene::windows` (Windows): тестове вікно отримує `WDA_EXCLUDEFROMCAPTURE`; формати буфера реєструються; режим помилок.
- **Аудит:** `just build-windows` вимагає в `qrier-desktop.exe` імпорти `SetWindowDisplayAffinity`, `SetClipboardData`, `SetErrorMode`.
- **Мутації:** `core/crash` (3 нові), `desktop/hygiene/mod` (5 нових).

## Перевірки

| Перевірка | Результат |
| --- | --- |
| `just check` | зелений; «Пропущено тестів: 1» — fe80 у контейнері (знахідка №23) |
| `just test-windows` | зелений; «Пропущено тестів: 1» — тест буфера без `QRIER_CLIPBOARD_TEST=1`; fe80 пройшов (1 пара на `vEthernet (WSL)`) |
| clippy і тести на Windows-хості | clippy `qrier-desktop`, `qrier-core` (`--all-targets`, `-D warnings`) — чисто; тести `hygiene::windows` (3), `tests/hygiene.rs` (2), `tests/crash.rs` (4) — зелені |
| Мутації | `core/crash` і `desktop/hygiene/mod`: 9, виявлено 8; вижила «межа core dump лишається» — тест дивився на м'яку межу, яку Docker уже ставить 0. Тест виправлено (жорстка межа), повтор `core/crash` — 4 з 4 (`mutation-testing.md`, розділ «Гілка `native-hygiene`») |

## Що лишилось

- Ручні перевірки на ПК: протокол етапу 1, розділ 11, пп. 4–7 (Win+Shift+S, Recall, Win+V, `/proc/<pid>`).
- Android: на телефоні — лише те, що процес не `dumpable`. Без root чи `adb` цього не видно; поведінку не змінено.
