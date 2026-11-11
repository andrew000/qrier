# Qrier: вступ

Цей документ призначений для читача, який бачить проєкт уперше. Він пояснює, що таке Qrier, як організовано репозиторій, з чого почати читання і як зібрати проєкт. Незнайомі терміни пояснено в [глосарії](glossary.md).

## Що таке Qrier

Qrier — децентралізований месенджер для обміну текстом і малими файлами там, де немає інтернету або мережа розпалася на окремі острови. Він не використовує серверів, номерів телефонів та реєстрації: ідентичністю людини є пара криптографічних ключів.

Принцип роботи зручно уявити як пошту без поштових відділень. Припустімо, Аліна хоче написати Богдану, який перебуває за 10 км, і між ними немає зв'язку.

1. Застосунок Аліни шифрує повідомлення так, що прочитати його може лише Богдан, і запечатує його в «конверт» стандартного розміру: **bundle** (пакет).
2. Телефон Аліни зберігає bundle і передає його копії пристроям, які опиняються поруч. Власники цих пристроїв стають **кур'єрами**, зазвичай навіть не помічаючи цього.
3. Кур'єр не може прочитати вміст, а на конверті немає імені адресата: є лише тег, зрозумілий Богдану, який щодоби змінюється.
4. При кожній зустрічі двох пристроїв вони обмінюються компактними фільтрами, бачать, яких пакетів бракує кожному, і передають їх, починаючи з найважливіших.
5. Коли один із кур'єрів зустрічає пристрій Богдана, той упізнає свій тег, забирає bundle і розшифровує його.
6. Назад мережею йде підтвердження, яке дозволяє кур'єрам видалити вже доставлену копію.

```mermaid
sequenceDiagram
    participant A as Аліна
    participant K1 as Кур'єр 1
    participant K2 as Кур'єр 2
    participant B as Богдан

    A->>K1: bundle при зустрічі
    K1->>K2: bundle при зустрічі (через години)
    K2->>B: bundle при зустрічі
    Note over B: Тег упізнано, повідомлення розшифровано
    B-->>K2: підтвердження доставки (ACK)
    K2-->>K1: ACK
    K1-->>A: ACK: статус «доставлено»
```

Такий підхід називають DTN (Delay-Tolerant Networking, мережа, стійка до затримок) [Ref 1]. Доставка може тривати години й дні, а не секунди, і не гарантована за фіксований час. Кількість копій кожного пакета обмежує схема spray-and-wait [Ref 2], а вибір кур'єрів уточнює оцінка ймовірності зустрічі PRoPHET [Ref 3].

Шифрування поєднує класичні алгоритми (X25519, Ed25519) зі стандартизованими постквантовими (ML-KEM [Ref 5], ML-DSA [Ref 6]). За задумом, у сценарії «запиши зараз, розшифруй потім» зловмиснику довелося б зламати обидва класи алгоритмів. Механізм реалізовано в `qrier-crypto` і на лінку між вузлами, незалежного аудиту ще не було.

Qrier не обіцяє анонімності від глобального спостерігача мережі, голосових викликів у реальному часі та гарантованого часу доставки. Той, хто стоїть поруч зі сканером, може виявити сам факт використання застосунку. Повний перелік загроз і нецілей наведено на початку [архітектури](ARCHITECTURE.md).

## Поточний стан

Етап 0 (ядро без радіо) закрито 2026-11-10, тег `v0.1.0-stage0` ([підсумок](research/stage0-summary.md)). Зараз іде **етап 1**: два комп'ютери в одній LAN без інтернету обмінюються повідомленнями через десктоп-застосунок (`AGENTS.md` §1). Зроблено прискорення симулятора (`perf-sim`), LAN-транспорт (`transport-lan`) і `qrier-core` (гілка `core`); далі UI.

> **Ще не для реального використання.** Секрети профілю (pepper і ключ тегів першого контакту) лежать у keystore ОС: DPAPI під Windows, служба Secret Service під Linux (gnome-keyring, KeePassXC, KWallet). Без сеансу D-Bus, зокрема в контейнері, `qrier-cli` працює лише з прапорцем `--insecure-secrets-file`, тобто зі звичайним файлом із правами 0600, і щоразу друкує попередження. Хто скопіює такий файл разом із профілем, може перебирати PIN офлайн ([ADR-0072](decisions/ADR-0072-keystore-and-profiles.md)). Незалежного аудиту не було.

| Складова | Стан |
| --- | --- |
| Образ, `docker compose`, `justfile`, CI | готово |
| `qrier-crypto` | готово: KDF, AEAD, гібридні KEM і підпис, ідентичність, контактна картка, сесії, PQ Double Ratchet, теги, Sender Keys, PoW, PIN-слоти, Noise ([опис](crates/qrier-crypto.md)) |
| `qrier-bundle` | готово: заголовок, класи розміру, padding, конверт, ACK, фрагменти файлів із деревом Меркла, транспортний кадр ([опис](crates/qrier-bundle.md), [формат](protocol/bundle.md)) |
| `qrier-store` | готово: файли профілів однакового розміру, шифрована база SQLCipher, квоти, витіснення, ACK, сесії, pre-key, `inbox`, оцінки PRoPHET, доставка, надсилання ([опис](crates/qrier-store.md)) |
| `qrier-sync` | готово: уся зустріч двох вузлів як стан-машина без вводу-виводу ([опис](crates/qrier-sync.md), [протокол](protocol/sync.md)) |
| `qrier-router` | готово: spray-and-wait, PRoPHET, порядок передачі, вибір лінка, планування очищення, ACK-статистика ([опис](crates/qrier-router.md)) |
| `qrier-cli` | готово: оболонка над `qrier-core`, команди `init`, `card`, `add-contact`, `verify`, `send`, `inbox`, `pin`, `wipe`, `run`, `meet` ([опис](crates/qrier-cli.md)) |
| `qrier-core` (етап 1) | готово: вузол (перенесено з `qrier-cli`), `Message` v1, профілі з PIN normal, duress і nuke, файл картки `.qrier-card`, цикл над кількома транспортами, API команд і подій для UI ([опис](crates/qrier-core.md)) |
| `qrier-keystore` (етап 1) | готово: DPAPI (Windows), Secret Service (Linux, власний клієнт поверх `zbus`), запасний файл за явним прапорцем ([опис](crates/qrier-keystore.md)) |
| `qrier-transport` (етап 1) | готово: трейти `Transport` і `LinkIo`, правило «хто кличе», сигнал рукостискання ([опис](crates/qrier-transport.md)) |
| `qrier-transport-lan` (етап 1) | готово: mDNS `_qrier._tcp` і TCP, ліміт незавершених рукостискань, пасивний режим ([опис](crates/qrier-transport-lan.md), [протокол](protocol/lan.md), [ADR-0069](decisions/ADR-0069-lan-over-tcp.md)) |
| `qrier-desktop` (етап 1) | код готовий, приймання на двох машинах — за протоколом [acceptance-stage1.md](acceptance-stage1.md): Tauri 2 + Svelte, шість екранів (створення, розблокування, контакти, розмова, вузли поруч, налаштування), статуси «у черзі», «у кур'єрів», «доставлено», «строк минув» ([опис](crates/qrier-desktop.md)) |
| Симулятор `tests/sim` | критерій етапу 0 досягнуто: медіана доставки 93,3 % за 10 зернами S1 ([stage0-criterion.md](research/stage0-criterion.md)); зупинка С-В: S3–S9 (щільність, острови, Sybil, параметри, могильники, падіння) ([опис](crates/qrier-sim.md), [результати](research/simulation.md)); підсумок етапу — [stage0-summary.md](research/stage0-summary.md) |

Десктоп-застосунок `qrier-desktop` (Tauri 2 + Svelte) — остання гілка етапу 1; BLE, групи й Android належать до наступних етапів. Застосунок збирається для Linux у контейнері й для Windows на хості; критерій етапу 1 перевіряє власник за ручним протоколом [acceptance-stage1.md](acceptance-stage1.md).

## Як влаштований репозиторій

```text
qrier/
├── AGENTS.md            правила роботи в репозиторії
├── Cargo.toml           workspace і release-профіль
├── rust-toolchain.toml  точна версія Rust
├── Dockerfile           єдиний образ для compose, act і CI
├── docker-compose.yml   сервіси dev, ci, repro
├── justfile             усі команди проєкту
├── deny.toml            правила перевірки залежностей
├── .github/workflows/   CI: job check
├── crates/              код: qrier-crypto, qrier-bundle, qrier-store, qrier-sync, qrier-router, qrier-transport, qrier-transport-lan, qrier-keystore, qrier-core, qrier-cli, qrier-desktop (з фронтендом у ui/)
├── tests/sim/           симулятор qrier-sim і файли сценаріїв TOML
├── fuzz/                цілі фаззингу, окремо від workspace
├── tools/               звіт Windows-збірки, запобіжник місця, перевірка конфігурації UI
└── docs/
    ├── overview.md      цей документ
    ├── ARCHITECTURE.md  джерело істини щодо архітектури
    ├── crates/          опис кожного крейта
    ├── protocol/        специфікації форматів і протоколів
    ├── decisions/       ADR (Architecture Decision Records, записи архітектурних рішень)
    ├── research/        методики й дані, що можуть лягти в статтю
    ├── glossary.md      терміни
    └── references.md    список літератури
```

Залежності спрямовані зверху вниз, що показано на [схемі шарів](ARCHITECTURE.md#загальна-схема-шарів). `qrier-crypto` і `qrier-bundle` не залежать від асинхронного рантайму та сховища, тому їх можна тестувати і фаззити окремо. `qrier-store` також синхронний і не містить годинника: час передає викликач. `qrier-sync` не містить вводу-виводу, годинника й потоків: це стан-машина, яку ганяють і транспорти, і симулятор. Ядро нічого не знає про радіо.

## З чого почати читання

1. Цей документ і [глосарій](glossary.md).
2. [ARCHITECTURE.md](ARCHITECTURE.md): спершу «Цілі, загрози, нецілі» та «Загальна схема шарів», далі «Формат пакета», «Протокол зустрічі вузлів» і «Маршрутизація DTN і сховище». У тексті цього документа префікс `mm-` слід читати як `qrier-`.
3. [AGENTS.md](../AGENTS.md), якщо плануєте змінювати код: етапи, жорсткі правила, процес роботи.
4. [protocol/crypto.md](protocol/crypto.md), [protocol/bundle.md](protocol/bundle.md) і [protocol/sync.md](protocol/sync.md) — специфікації криптографії, формату bundle і зустрічі, байт-у-байт.
5. [crates/qrier-store.md](crates/qrier-store.md) і [plan-store.md](plan-store.md) — сховище: що воно гарантує і чому.
6. [crates/qrier-sync.md](crates/qrier-sync.md) і [research/sync-budget.md](research/sync-budget.md) — зустріч: її межі й вимір того, скільки тексту проходить за контакт. Рішення з обґрунтуванням лежать у [decisions/](decisions/).
7. [crates/qrier-router.md](crates/qrier-router.md) — маршрутизація: кому віддати bundle, скільки копій і в якому порядку.
8. [crates/qrier-core.md](crates/qrier-core.md) — вузол: як сховище, зустріч і маршрутизація працюють разом, профілі й цикл над транспортами; [crates/qrier-cli.md](crates/qrier-cli.md) — команди.
9. [crates/qrier-sim.md](crates/qrier-sim.md) — симулятор: файл сценарію, що він вимірює і що перевіряє.

## Як прочитати формат bundle

Bundle є конвертом сталого розміру 1, 4, 16 або 64 KiB із відкритим заголовком 106 байтів: його читає кур'єр, не знаючи ні відправника, ні адресата. [protocol/bundle.md](protocol/bundle.md) наводить кожне поле зі зміщенням і приклади hex; ті самі приклади перевіряються тестами KAT у `crates/qrier-bundle/tests`.

## Що відбувається під час зустрічі

Коли два пристрої опиняються поруч, `qrier-sync` веде таку послідовність. Сама стан-машина радіо не знає: вона отримує байти й віддає байти.

1. **Захист лінка.** Рукостискання Noise [Ref 14], а далі постквантове оновлення ключів лінка. Після нього все шифрується гібридним ключем.
2. **`Hello`.** Кожна сторона надсилає зведення про сховище і фільтр своїх тегів фіксованого розміру. Кур'єр бачить, які bundle пасують цьому адресату, але не бачить, хто він.
3. **`Reveal`.** Контакти взаємно впізнають один одного, не називаючись. Хто знає лише `node_id`, цього не перевірить.
4. **Докази й звіряння.** Докази доставки дозволяють видалити вже доставлене, а фільтр звіряння показує, чого не бракує співрозмовнику.
5. **Передача.** Спершу bundle, що пасують фільтру адресата, далі ретрансляція, усередині за пріоритетом. Отримувач пише квитанцію лише після запису на диск, тому розрив у будь-який момент не втрачає підтвердженого.
6. **`Done`.** Кожен напрямок повідомляє, що закінчив.

Bundle 64 KiB на коротких контактах BLE не починається взагалі: файли через меш чекають кращого лінка, а текст і перше повідомлення нової розмови йдуть без такого правила ([ADR-0048](decisions/ADR-0048-large-bundle-class.md)).

Модельний вимір на двох справжніх сховищах дає за контакт 12,5 КБ/с × 5 с близько 27,9 КБ тексту на обидва боки або 38,5 КБ від кур'єра в один бік ([таблиця й методика](research/sync-budget.md)). Це байти за заданою швидкістю: на справжньому радіо нічого ще не вимірювалося. Відтворити таблицю без радіо:

```bash
docker compose run --rm dev just sync-budget
```

Рецепт перезаписує `docs/research/data/sync-budget.txt`, а таблицю з кодом звіряє тест `published_table_is_current`.

## Збірка і запуск

Збірка виконується лише в контейнері, тому Rust та інші інструменти на комп'ютер встановлювати не потрібно. Вимога одна: **Docker** із плагіном Compose. На Windows потрібен Docker Desktop.

### Перший запуск

Клонуйте репозиторій, перейдіть до його кореня і зберіть образ. Перша збірка триває кілька хвилин, бо компілюються інструменти; образ займає близько 3,5 ГБ.

```bash
docker compose build dev
```

Запустіть повну перевірку:

```bash
docker compose run --rm dev just check
```

Перелік усіх рецептів і відкрита оболонка в контейнері:

```bash
docker compose run --rm dev just --list
```

```bash
docker compose run --rm dev bash
```

### Доставка без радіо

`just demo` створює два профілі в `dist/demo`, обмінює картки, надсилає повідомлення, проводить зустріч двох вузлів в одному процесі й показує вхідні адресата. Кожен профіль займає два файли по 256 МіБ, PIN демонстрації сталі, картки передаються файлами `.qrier-card`, а секрети лежать у файлі поруч (`--insecure-secrets-file`, див. попередження вище). Перший запуск збирає release і триває кілька хвилин. Повторний запуск вимагає порожнього `dist/demo`: `just clean` видаляє весь `dist/`.

```bash
docker compose run --rm dev just demo
```

Ті самі кроки окремими командами описано в [crates/qrier-cli.md](crates/qrier-cli.md#команди). PIN читається зі стандартного вводу, а не з аргументів.

### Десктоп-застосунок

Фронтенд (`crates/qrier-desktop/ui`, Svelte) збирається в контейнері; `just check` робить це сам. Бінарник вбудовує зібраний `ui/dist`.

**Linux** (збірка в контейнері, запуск на машині з графічним сеансом):

```bash
docker compose run --rm dev bash -c "just ui-dist && cargo build --release --locked -p qrier-desktop"
```

Бінарник лежить у томі `cargo-target`. Найпростіше скопіювати його в `dist`:

```bash
docker compose run --rm dev cp /cargo-target/release/qrier-desktop dist/
```

На машині запуску потрібні:
- бібліотеки WebKitGTK 4.1 (`libwebkit2gtk-4.1-0` у Debian і Ubuntu);
- для keystore — служба Secret Service, наприклад GNOME Keyring у сеансі.

Без служби застосунок запропонує запасний файл секретів, але лише за явною згодою й із попередженням.

**Windows** (на хості, вимоги — нижче, «Збірка під Windows»):

```bash
docker compose run --rm dev just ui-dist
```

```powershell
just build-windows
```

Результат — `target\release\qrier-desktop.exe`, без інсталятора (ADR-0082). WebView2 у Windows 11 уже є.

**Дані.** Профіль лежить у локальному каталозі застосунку ОС (`%LOCALAPPDATA%\org.qrier.desktop` чи `~/.local/share/org.qrier.desktop`) або в каталозі зі змінної `QRIER_DESKTOP_DIR`. Нею зручно запустити два профілі на одній машині. Дані WebView живуть у тимчасовому каталозі процесу й видаляються після виходу (ADR-0080).

**Перший запуск:**
1. Створити профіль: PIN і розмір; на диску займе 2·`S` одразу.
2. Зберегти свою картку у файл і передати співрозмовнику (флешка, спільна тека).
3. Додати його картку й звірити відбиток із шести слів уголос.

Повний сценарій двох машин і кур'єра — [acceptance-stage1.md](acceptance-stage1.md).

### Симулятор

Симулятор запускає справжні вузли (`qrier-core`, сховище, зустріч) у одному процесі за слідом контактів, побудованим з моделі мобільності. Усі параметри лежать у файлі сценарію TOML; результати пишуться в окремий каталог разом із копією сценарію, commit і хешем сліду. Найкоротший сценарій — 10 вузлів на 1 добу, близько хвилини після збірки:

```bash
docker compose run --rm dev just sim
```

Результати лежать у `dist/sim/sa-10x1/run-<commit>-<час>/`: `manifest.txt` (параметри, хеші), `summary-<зерно>.txt` (лічильники й перевірки V2–V7), `messages-<зерно>.csv` і `meetings-<зерно>.csv` (сирі дані), `criterion.md` (таблиця за зернами, якщо сценарій має пари критерію). Критерій етапу 0 — сценарій S1, 100 вузлів, 7 діб, 10 зерен; з `--workers 10` на 16 ядрах і 50 ГіБ `/dev/shm` близько 4–5 хв (за типового `workers = 2` — довше):

```bash
docker compose run --rm dev just sim tests/sim/scenarios/s1-100x7.toml dist/sim --workers 10
```

Що означає кожен ключ сценарію і кожен файл результату, описано в [crates/qrier-sim.md](crates/qrier-sim.md); методику, таблиці й графіки — у [research/simulation.md](research/simulation.md).

### Збірка під Windows

Єдиний виняток із правила «усе в контейнері» (`AGENTS.md` §4, рішення власника 2026-11-10): Windows-версія збирається на Windows-хості: крос-збірку OpenSSL і SQLCipher для MSVC у Linux-контейнері не налаштовано, і її вартість оцінено як 2–4 дні без гарантії ([plan-core.md](plan-core.md#питання-для-гілки-ui-як-збирається-windows-версія)).

| Що потрібно на хості | Перевірено 2026-11-10 |
| --- | --- |
| `rustup`: тулчейн із `rust-toolchain.toml` (`1.99.1-x86_64-pc-windows-msvc`) ставиться сам під час першої збірки | `rustc` 1.99.1 |
| Visual Studio 2026 або Build Tools із компонентами MSVC x64 (`VC.Tools.x86.x64`) і Windows 11 SDK | Visual Studio Community 2026, 18.11.3 (набір інструментів 14.51.36231); Windows SDK 10.0.26100.0 |
| Perl для `Configure` OpenSSL (`openssl-src`), у `PATH` | Strawberry Perl 5.42.3 (`C:\Strawberry\perl\bin`) |
| `just` | 1.59.0 |
| NASM | не потрібен: без нього збірка проходить |

```powershell
just build-windows
```

Рецепт збирає `qrier-cli` і `qrier-desktop` у release (`--locked`); фронтенд `ui/dist` спершу збирає контейнер (`docker compose run --rm dev just ui-dist`), Node на хост не ставиться, а `tools/build-windows-report.ps1` друкує SHA-256 бінарника (`certutil`) і версії Visual Studio, Windows SDK, Perl і `rustc`. Якщо версія відрізняється від записаної в цій таблиці, друкується попередження «УВАГА», але збірка не зупиняється (рішення власника 2026-11-10). Значення в скрипті й у таблиці змінюються разом. Перша збірка триває близько 6 хв. Попередження лінкера LNK4099 (немає `ossl_static.pdb` для об'єктів статичного OpenSSL, близько 800 рядків) приглушує `.cargo/config.toml` лише для цілі `x86_64-pc-windows-msvc`. Якщо задати змінну `RUSTFLAGS`, вона замінює цей рядок, і попередження повертаються. Відтворюваність Windows-збірки не перевірялася: `just build-repro` охоплює лише Linux.

### Місце на диску

Docker Desktop на WSL2 не має межі диска: його віртуальний диск (`docker_data.vhdx`) росте до 1 ТБ, доки не скінчиться місце на диску хоста. Тоді рушій Docker падає посеред прогону. Так 2026-11-10 зламався мутаційний прогін, коли диск C: заповнився до нуля. Тому важкі рецепти перевіряють вільне місце самі (рішення власника 2026-11-10): `tools/disk-guard.sh`, поріг 30 ГіБ.

- **Де перевіряється.** Усередині контейнера `df /` показує віртуальний диск Docker, а не диск хоста. Тож сервіси `dev`, `profile`, `repro` монтують лише для читання в `/host-disk` каталог із диска хоста, де Docker тримає свій диск. Шлях задає `QRIER_DISK_PROBE` у локальному `.env` (не комітиться; зразок — `.env.example`). Для Docker Desktop це `%LOCALAPPDATA%\Docker`, тобто, наприклад, `QRIER_DISK_PROBE=C:/Users/<користувач>/AppData/Local/Docker`. Без змінної перевіряється лише диск робочого каталогу, і кожна перевірка про це попереджає.
- **Коли:**
  - `just mutation` — перед стартом, перед прогрівом кожного процесу й далі кожні 5 власних мутацій процесу (`MUTATION_DISK_CHECK_EVERY`). Якщо місця менше за поріг, процеси зупиняються перед наступною мутацією, решта мутацій дістає стан `stopped`, файл результату позначається «ЗУПИНЕНО», а прогін завершується з кодом 2;
  - `just sim`, `just sim-profile`, `just fuzz`, `just measure` і кожна збірка `just build-repro` — перед стартом, із кодом 1.
- **Повідомлення** називає диск, вільне місце, поріг і що робити: наприклад, `just mutation-clean` видаляє том мутаційних збірок.
- **Віртуальний диск Docker сам не зменшується.** Місце, звільнене всередині (`just mutation-clean`, `docker volume rm`), Docker використовує знову, але на диску хоста його не видно. Тож запобіжник рахує обережно: зупинить, навіть якщо всередині Docker місце ще є. Повертає місце хосту лише стискання віртуального диска засобами Docker Desktop чи WSL — це рішення власника машини.

```bash
docker compose run --rm dev bash tools/disk-guard.sh "перевірка"
```

### Рецепти

| Команда | Призначення | Стан |
| --- | --- | --- |
| `docker compose run --rm dev just fmt` | перевірка форматування | працює |
| `docker compose run --rm dev just clippy` | лінтер, попередження є помилками | працює |
| `docker compose run --rm dev just test` | тести | працює |
| `docker compose run --rm dev just deny` | ліцензії, вразливості, джерела залежностей | працює |
| `docker compose run --rm dev just doc` | документація, попередження є помилками | працює |
| `docker compose run --rm dev just check` | усе перелічене вище; `clippy` двома проходами, плюс збірка fuzz-цілей | працює |
| `docker compose run --rm ci just ci` | локальний прогін GitHub Actions через `act` | працює |
| `just lan-test` | два контейнери без виходу назовні (маршрут за замовчуванням видалено, зовнішня адреса недосяжна): mDNS, зустріч TCP, повідомлення в обидва боки, ACK; потім те саме з пасивним вузлом; потім кур'єр: `alice` і `bob` у різних мережах Docker, `carol` в обох переносить повідомлення й ACK; пари лише з 169.254/16 і лише з fe80::/10; час доставки з типовим remeet 900 с — «доставлено» не пізніше 60 с в обидва боки й за одночасного надсилання (ADR-0083; запуск на хості) | працює |
| `docker compose run --rm dev just windows` | `cargo check` і `clippy` транспортних крейтів і `qrier-keystore` (DPAPI) під `x86_64-pc-windows-msvc` без лінкування; входить до `just check` | працює |
| `just build-repro` | дві чисті збірки і порівняння sha256, результат у `dist/` | працює, запускається на хості |
| `docker compose run --rm dev just ui-dist` | фронтенд десктопа: `npm ci --ignore-scripts` і `vite build` у `crates/qrier-desktop/ui/dist` | працює |
| `docker compose run --rm dev just ui-test` | `svelte-check` і `vitest` фронтенду | працює |
| `docker compose run --rm dev just ui-config` | вимоги безпеки UI grep'ом по конфігурації (CSP, capabilities, плагіни, фронтенд; ADR-0080) | працює |
| `docker compose run --rm dev just disk` | перевірка місця на диску даних Docker вручну | працює |
| `docker compose run --rm dev just s1-check <прогін>` | S1 побайтово як базова таблиця етапу 1 | працює |
| `just build-windows` | release-збірка `qrier-cli` і `qrier-desktop` під Windows (MSVC) і їхні SHA-256; лише на Windows-хості, див. «Збірка під Windows» | працює, запускається на Windows-хості |
| `docker compose run --rm dev just fuzz <ціль> [секунд]` | фаззинг на окремому nightly-компіляторі, типово 1 година; цілі лежать у `fuzz/fuzz_targets` | працює |
| `docker compose run --rm dev just mutation` | мутаційна перевірка всіх крейтів або частини через `MUTATION_ONLY`; стан у `dist/mutation-progress.txt`, файли кожного прогону лишаються в `docs/research/data`, [методика і результати](research/mutation-testing.md) | працює; весь список на всіх крейтах у цьому режимі не вимірювався |
| `just mutation-clean` | видаляє том мутаційних збірок | працює, запускається на хості |
| `docker compose run --rm dev just bench-store` | бенчмарк звіряння сховища, дані в `docs/research/data`, [результати](research/store-reconcile.md) | працює |
| `docker compose run --rm dev just measure` | усі виміри: байти на рядок `seen` і `acked` за довгого обороту таблиць ([результати](research/store-reconcile.md#байти-на-рядок-с10)) і бенчмарк звіряння; до `check` і `mutation` не входять | працює, близько пів години |
| `docker compose run --rm dev just sync-budget` | побайтовий бюджет контакту, [результати](research/sync-budget.md) | працює |
| `docker compose run --rm dev just store-coverage` | покриття `qrier-store` власними тестами, дані в `docs/research/data/coverage-qrier-store*.txt` | працює |
| `docker compose run --rm dev just sync-coverage` | покриття `qrier-sync` власними тестами, дані в `docs/research/data/coverage-qrier-sync*.txt` | працює |
| `docker compose run --rm dev just router-coverage` | покриття `qrier-router` власними тестами, дані в `docs/research/data/coverage-qrier-router*.txt` | працює |
| `docker compose run --rm dev just demo` | два профілі, картки `.qrier-card`, повідомлення й зустріч через `qrier-cli`, файли в `dist/demo` | працює |
| `docker compose run --rm dev just clean` | видаляє `dist/`: журнали, результати прогонів, файли демонстрації й відтворюваної збірки; дані в `docs/research/data` не чіпає | працює |
| `docker compose run --rm dev just cli-coverage` | покриття `qrier-cli` власними тестами, дані в `docs/research/data/coverage-qrier-cli*.txt` | працює |
| `docker compose run --rm dev just boundaries` | перевірка меж: крейти ядра етапу 0 не тягнуть `tokio`, а транспорти й `qrier-keystore` — ядра, сховища й C-коду; входить до `just check` | працює |
| `docker compose run --rm dev just fuzz-coverage <крейт>` | покриття fuzz-цілями `qrier-crypto`, `qrier-bundle` або `qrier-sync` | працює |
| `docker compose run --rm dev just sim [сценарій] [каталог] [--trace-only] [--workers N]` | симулятор: типово `tests/sim/scenarios/sa-10x1.toml` (10 вузлів, 1 доба, близько хвилини), результати в `dist/sim`; `--trace-only` лише слід контактів ([опис](crates/qrier-sim.md)) | працює; сценарії критерію й С-В лежать у `tests/sim/scenarios` |
| `docker compose run --rm profile just sim-profile [сценарій] [каталог]` | один прогін симулятора під perf: звіти за функціями `perf-self.txt` і `perf-children.txt` | працює, потрібен сервіс `profile` із CAP_SYS_ADMIN |
| `just sim-plots <timing.csv>` | графік вартості зустрічі від розміру сховищ, PDF і SVG поряд із CSV | працює, запускається на хості: сервіс `plots` із python3 і matplotlib |

Сервіс `ci` отримує доступ до сокета Docker, оскільки `act` запускає job у сусідньому контейнері. Сервіс `dev` такого доступу не має.

`just build-repro` і `just mutation-clean` самі керують Docker, тому запускаються на хості й потребують встановленого `just`. Кроки `build-repro` можна виконати й вручну:

```bash
docker compose run --rm repro just _repro-clean
```

```bash
docker compose run --rm repro just _repro-once a
```

```bash
docker compose run --rm repro just _repro-once b
```

```bash
docker compose run --rm repro just _repro-compare
```

### Розв'язання типових проблем

- **`Cannot connect to the Docker daemon`**: Docker не запущено.
- **Помилки через символи кінця рядка на Windows**: файл `.gitattributes` задає LF для всіх текстових файлів; якщо репозиторій клоновано до його появи, виконайте `git add --renormalize .`.
- **Після зміни `Dockerfile` або `rust-toolchain.toml`** образ слід зібрати повторно: `docker compose build dev`.
- **Очищення кешів Cargo** (томи `cargo-registry`, `cargo-git`, `cargo-target`, `mutation-target`): `docker compose down -v`.
