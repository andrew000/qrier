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

Етап 0 (ядро без радіо) закрито 2026-11-10, тег `v0.1.0-stage0` ([підсумок](research/stage0-summary.md)). Зараз іде **етап 1**: два комп'ютери в одній LAN без інтернету обмінюються повідомленнями через десктоп-застосунок (`AGENTS.md` §1). Зроблено прискорення симулятора (`perf-sim`) і LAN-транспорт (`transport-lan`); далі `qrier-core` і UI.

> **Етап 0 — не для реального використання, pepper у файлі.** `qrier-cli` зберігає pepper і ключ тегів першого контакту у звичайному файлі з правами 0600, а не в сховищі ключів ОС (keystore). Хто скопіює цей файл разом із профілем, може перебирати PIN офлайн. Duress і nuke CLI не створює, радіо немає. Не встановлюйте етап 0 для справжнього листування ([ADR-0061](decisions/ADR-0061-cli-secrets-file.md)).

| Складова етапу 0 | Стан |
| --- | --- |
| Образ, `docker compose`, `justfile`, CI | готово |
| `qrier-crypto` | готово: KDF, AEAD, гібридні KEM і підпис, ідентичність, контактна картка, сесії, PQ Double Ratchet, теги, Sender Keys, PoW, PIN-слоти, Noise ([опис](crates/qrier-crypto.md)) |
| `qrier-bundle` | готово: заголовок, класи розміру, padding, конверт, ACK, фрагменти файлів із деревом Меркла, транспортний кадр ([опис](crates/qrier-bundle.md), [формат](protocol/bundle.md)) |
| `qrier-store` | готово: файли профілів однакового розміру, шифрована база SQLCipher, квоти, витіснення, ACK, сесії, pre-key, `inbox`, оцінки PRoPHET, доставка, надсилання ([опис](crates/qrier-store.md)) |
| `qrier-sync` | готово: уся зустріч двох вузлів як стан-машина без вводу-виводу ([опис](crates/qrier-sync.md), [протокол](protocol/sync.md)) |
| `qrier-router` | готово: spray-and-wait, PRoPHET, порядок передачі, вибір лінка, планування очищення, ACK-статистика ([опис](crates/qrier-router.md)) |
| `qrier-cli` | готово: `Node` над сховищем, зустріччю й маршрутизацією, зустріч через потік `tokio`, команди `init`, `card`, `add-contact`, `send`, `inbox`, `meet`, `lan` ([опис](crates/qrier-cli.md)) |
| `qrier-transport` (етап 1) | готово: трейти `Transport` і `LinkIo`, правило «хто кличе», сигнал рукостискання ([опис](crates/qrier-transport.md)) |
| `qrier-transport-lan` (етап 1) | готово: mDNS `_qrier._tcp` і TCP, ліміт незавершених рукостискань, пасивний режим ([опис](crates/qrier-transport-lan.md), [протокол](protocol/lan.md), [ADR-0069](decisions/ADR-0069-lan-over-tcp.md)) |
| Симулятор `tests/sim` | критерій етапу 0 досягнуто: медіана доставки 93,3 % за 10 зернами S1 ([stage0-criterion.md](research/stage0-criterion.md)); зупинка С-В: S3–S9 (щільність, острови, Sybil, параметри, могильники, падіння) ([опис](crates/qrier-sim.md), [результати](research/simulation.md)); підсумок етапу — [stage0-summary.md](research/stage0-summary.md) |

Транспорти (LAN, BLE тощо), групи, інтерфейс користувача й Android належать до наступних етапів. Наразі можна зібрати проєкт і запустити тести; застосунку ще немає.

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
├── crates/              код: qrier-crypto, qrier-bundle, qrier-store, qrier-sync, qrier-router, qrier-cli
├── tests/sim/           симулятор qrier-sim і файли сценаріїв TOML
├── fuzz/                цілі фаззингу, окремо від workspace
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
8. [crates/qrier-cli.md](crates/qrier-cli.md) — вузол: як сховище, зустріч і маршрутизація працюють разом.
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

`just demo` створює два профілі в `dist/demo`, обмінює картки, надсилає повідомлення, проводить зустріч двох вузлів в одному процесі й показує вхідні адресата. Кожен профіль займає два файли по 256 МіБ, PIN демонстрації сталі, а pepper лежить у файлі поруч (див. попередження вище). Перший запуск збирає release і триває кілька хвилин. Повторний запуск вимагає порожнього `dist/demo`: `just clean` видаляє весь `dist/`.

```bash
docker compose run --rm dev just demo
```

Ті самі кроки окремими командами описано в [crates/qrier-cli.md](crates/qrier-cli.md#команди). PIN читається зі стандартного вводу, а не з аргументів.

### Симулятор

Симулятор запускає справжні вузли (`qrier-cli`, сховище, зустріч) у одному процесі за слідом контактів, побудованим з моделі мобільності. Усі параметри лежать у файлі сценарію TOML; результати пишуться в окремий каталог разом із копією сценарію, commit і хешем сліду. Найкоротший сценарій — 10 вузлів на 1 добу, близько хвилини після збірки:

```bash
docker compose run --rm dev just sim
```

Результати лежать у `dist/sim/sa-10x1/run-<commit>-<час>/`: `manifest.txt` (параметри, хеші), `summary-<зерно>.txt` (лічильники й перевірки V2–V7), `messages-<зерно>.csv` і `meetings-<зерно>.csv` (сирі дані), `criterion.md` (таблиця за зернами, якщо сценарій має пари критерію). Критерій етапу 0 — сценарій S1, 100 вузлів, 7 діб, 10 зерен; з `--workers 10` на 16 ядрах і 50 ГіБ `/dev/shm` близько 4–5 хв (за типового `workers = 2` — довше):

```bash
docker compose run --rm dev just sim tests/sim/scenarios/s1-100x7.toml dist/sim --workers 10
```

Що означає кожен ключ сценарію і кожен файл результату, описано в [crates/qrier-sim.md](crates/qrier-sim.md); методику, таблиці й графіки — у [research/simulation.md](research/simulation.md).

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
| `just lan-test` | два контейнери в окремій docker-мережі: mDNS, зустріч TCP, повідомлення в обидва боки, ACK; потім те саме з пасивним вузлом (запуск на хості) | працює |
| `docker compose run --rm dev just windows` | `cargo check` і `clippy` транспортних крейтів під `x86_64-pc-windows-msvc` без лінкування; входить до `just check` | працює |
| `just build-repro` | дві чисті збірки і порівняння sha256, результат у `dist/` | працює, запускається на хості |
| `docker compose run --rm dev just fuzz <ціль> [секунд]` | фаззинг на окремому nightly-компіляторі, типово 1 година; цілі лежать у `fuzz/fuzz_targets` | працює |
| `docker compose run --rm dev just mutation` | мутаційна перевірка всіх крейтів або частини через `MUTATION_ONLY`; стан у `dist/mutation-progress.txt`, файли кожного прогону лишаються в `docs/research/data`, [методика і результати](research/mutation-testing.md) | працює; весь список на всіх крейтах у цьому режимі не вимірювався |
| `just mutation-clean` | видаляє том мутаційних збірок | працює, запускається на хості |
| `docker compose run --rm dev just bench-store` | бенчмарк звіряння сховища, дані в `docs/research/data`, [результати](research/store-reconcile.md) | працює |
| `docker compose run --rm dev just measure` | усі виміри: байти на рядок `seen` і `acked` за довгого обороту таблиць ([результати](research/store-reconcile.md#байти-на-рядок-с10)) і бенчмарк звіряння; до `check` і `mutation` не входять | працює, близько пів години |
| `docker compose run --rm dev just sync-budget` | побайтовий бюджет контакту, [результати](research/sync-budget.md) | працює |
| `docker compose run --rm dev just store-coverage` | покриття `qrier-store` власними тестами, дані в `docs/research/data/coverage-qrier-store*.txt` | працює |
| `docker compose run --rm dev just sync-coverage` | покриття `qrier-sync` власними тестами, дані в `docs/research/data/coverage-qrier-sync*.txt` | працює |
| `docker compose run --rm dev just router-coverage` | покриття `qrier-router` власними тестами, дані в `docs/research/data/coverage-qrier-router*.txt` | працює |
| `docker compose run --rm dev just demo` | два профілі, повідомлення й зустріч через `qrier-cli`, файли в `dist/demo` | працює |
| `docker compose run --rm dev just clean` | видаляє `dist/`: журнали, результати прогонів, файли демонстрації й відтворюваної збірки; дані в `docs/research/data` не чіпає | працює |
| `docker compose run --rm dev just cli-coverage` | покриття `qrier-cli` власними тестами, дані в `docs/research/data/coverage-qrier-cli*.txt` | працює |
| `docker compose run --rm dev just boundaries` | перевірка, що `tokio` є лише в `qrier-cli`; входить до `just check` | працює |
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
