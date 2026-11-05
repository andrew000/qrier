# План крейта `qrier-store`

**Статус:** подано власнику на рев'ю 2026-11-05. Коду немає, залежності не додано. Реалізація починається після рішень §1 і відповіді на запит §2 (`AGENTS.md` §8).

Цитування `[Ref N]` ведуть до [references.md](references.md). Числа отримано спайком на коміті `91f1dc7`: код, умови й застереження наведено в [research/store-spike/](research/store-spike/README.md), сирі дані в `research/data/store-spike-a.txt` і `store-spike-b.txt`. **Числа часу показують порядок величин у контейнері на настільному хості; на телефоні нічого не вимірювалося.**

## 1. Рішення, потрібні від власника

Рекомендація в кожному рядку є моїм припущенням, доки ви її не підтвердите. Схема §6 і API §10 написані під ці рекомендації. Запит на залежності, зокрема OpenSSL, винесено в §2.

| № | Питання | Варіанти | Рекомендація і чому |
| --- | --- | --- | --- |
| **С1** | Як забезпечити однаковий розмір обох файлів | **(а)** сталий розмір, випадковий хвіст. **(б)** (а) плюс ручне збільшення. **(в)** автоматичне зростання кроками. **(г)** виділення через вільний список. **(д)** спільний контейнер | **(а).** Розбір із числами наведено в §7: сталий розмір не залежить від використання, тому єдиний не видає нічого |
| **С2** | Значення сталого розміру `S` | **(а)** 512 МіБ телефон, 2,5 ГіБ десктоп. **(б)** 320 МіБ і 2,4 ГіБ. **(в)** задає користувач під час створення | **(а).** Дає власним даним близько 260 МіБ (§7.3). Ціна: 1 ГіБ і 5 ГіБ диска одразу після встановлення. За (б) на телефоні власним даним лишається близько 70 МіБ |
| **С3** | Як знайти файл профілю за ключем | **(а)** ім'я файлу виводиться з ключа. **(б)** спробувати ключ на обох файлах | **(а).** Спроба чужим ключем на файлі після падіння **змінює цей файл** і прибирає його `-journal` або `-wal`: SQLite відновлює базу до перевірки ключа. Дані в цьому прогоні вціліли, але профіль під примусом змінював би файл справжнього профілю. На цілому файлі спроба нічого не змінює і займає 0,34 мс, тому (б) шкодить саме після падіння |
| **С4** | Вміст другого файлу, поки duress-PIN немає | **(а)** випадкові байти, база записується на початок файлу під час `add_slot`. **(б)** база під випадковим ключем, який відразу забувається, заміна під час `add_slot` | **(а).** Зовні те саме, а запис менший: перевірено, що база працює на файлі, який спочатку був випадковим, заголовок 12 КіБ записується за 75 мс. `sqlite3_rekey` не допоміг би в обох випадках, бо старого ключа немає |
| **С5** | **Конфлікт вимог.** Ваш порядок витіснення `(priority desc, copies_left asc, size desc, age desc)` і прийнята вимога «витіснення не дає варіантам переваги над копіями від інших peer» | **(а)** порядок на все сховище, квота на peer лише під час прийому. **(б)** спершу обрати peer із найбільшим обсягом, а всередині нього застосувати ваш порядок. **(в)** порядок на все сховище і квота з обмеженням внеску peer | **(б).** Поля порядку задає кур'єр: 1 KiB, `copies_left` на максимумі. За (а) варіанти такого вигляду витісняються останніми, а чесні копії раніше. Ціна (б): `priority 0` найбільшого peer витісняється раніше за `priority 3` інших, тобто порядок діє лише всередині peer. Проти Sybil із ротацією `ephemeral_id` це обмежує шкоду, але не усуває її. Ефект вимірює симулятор (ADR-0019) |
| **С6** | Стовпець `priority`: із заголовка чи локальний | **(а)** локальний, задає викликач. **(б)** із заголовка | **(а).** Заголовок дорадчий і підробляється кур'єром; архітектура прямо каже, що пріоритет визначається локальною довірою. Кількість копій теж обмежується: `copies_left ≤ 16` |
| **С7** | **Нова знахідка:** TTL від «вперше побачив» не обмежує життя bundle в меші. Вузол, який бачить пакет уперше, рахує TTL заново, тому ланцюг нових вузлів підтримує копію як завгодно довго | **(а)** лишити як є. **(б)** додати стелю: не приймати, якщо `now > created_at + ttl + 30 діб` | **(б).** Стеля узгоджена з тривалістю `seen` у 30 діб: хто бачив пакет, ще пам'ятає його до настання стелі, а новий вузол відмовить за стелею. Збитий годинник лишається допустимим у межах 30 діб. TTL від «вперше побачив» лишається основним правилом. Варіант зі зміненим `created_at` стелю обходить, проти нього діє квота |
| **С8** | Журнал | **(а)** `WAL`, `synchronous=FULL`, `EXCLUSIVE`. **(б)** `DELETE`, `FULL`. **(в)** `WAL`, `NORMAL` | **(а).** 191 проти 44 bundle/с за транзакції на bundle; 4041 проти 1484 за пакетів по 64. Обидва режими пережили падіння посеред транзакції. **(в) відхиляю:** `NORMAL` може втратити зафіксовану транзакцію за втрати живлення [Ref 50], а відкат стану ratchet після надсилання означає повторне використання ключа повідомлення. Ціна (а): файл `-wal` існує весь час роботи |
| **С9** | Таблиці поза переліком `AGENTS.md` §1 | **(а)** додати `identity`, `contacts`, `inbox`. **(б)** лише перелічені | **(а).** Без `inbox` стан ratchet і отриманий текст не можна зафіксувати в одній транзакції: падіння між ними втрачає повідомлення назавжди. `identity` і `contacts` потрібні `qrier-cli`. Це мінімальні форми, `qrier-core` розширить їх міграцією |
| **С10** | Межа записів `seen` і `acked` | **(а)** 500 000 і 100 000 рядків, найстаріші видаляються. **(б)** без межі | **(а).** Кожен варіант bundle лишає рядок `seen` на 30 діб, а кожен вигаданий `AckProof` рядок `acked`. Без межі квота на байти не обмежує метадані: сталий файл заповнився б ними. Ціна: після витіснення рядка варіант знову приймається. Числа є оцінкою; бенчмарк виміряє байти на рядок |
| **С11** | `cipher_memory_security` | **(а)** `ON`. **(б)** `OFF`, типове значення | **(а).** Вимога `zeroize` на всіх ключах: SQL-текст із ключем і параметри BLOB проходять через алокатор SQLite, а цей режим очищає всю його пам'ять [Ref 51]. Ціна: вставка без fsync на 64 % повільніша (6,85 проти 4,17 с на 20 000), сканування без змін, за `FULL` різниці не видно (49 проти 48 транзакцій/с) |
| **С12** | Пакети `sqlcipher` і `libsqlcipher-dev` 3.4.1 в образі | **(а)** лишити. **(б)** прибрати | **(а) до вашого рішення:** крейт їх не використовує, а версія 3.4.1 не відкриває файлів формату 4. `AGENTS.md` §4 називає sqlcipher серед інструментів контейнера, тому зміна образу належить вам |

### Рішення автора

Це менші рішення, які я вважаю прийнятими, якщо ви не заперечите. Кожне отримає рядок в ADR.

| Рішення | Чому |
| --- | --- |
| Тіло bundle в окремій таблиці | Покривні індекси спайк читає однаково (1,9 мс за обох схем), тож вигоди в основному запиті немає. Перевага лише захисна: запит, який не потрапив в індекс, не проходить по тілах. На оновлення `copies_left` це майже не впливає: 14,2 і 15,3 мс із тілом у рядку, а fsync дає основну частину часу |
| `rusqlite` без фічі `cache` | Прибирає `hashlink`, `hashbrown`, `foldhash` і виняток для ліцензії Zlib. Ціна `prepare` на кожен виклик не вимірювалася; бенчмарк покаже. Якщо вона помітна, буде окремий запит |
| `#![forbid(unsafe_code)]`, ключ через `PRAGMA key` | `sqlite3_key` у `libsqlite3-sys` є, але потребує `unsafe`. Копії тексту покриває `cipher_memory_security` (С11); перевірити очищення тестом я не можу, це обмеження §15 |
| Сирий ключ `x'…'`, без PBKDF2 | `ProfileKey` уже випадковий ключ із файлу слотів (ADR-0012), а для сирого ключа SQLCipher пропускає виведення [Ref 51]. Цілий файл відкривається за 1,9 мс разом із першим запитом |
| Параметри формату закріплено: `cipher_compatibility = 4` | Оновлення SQLCipher не змінить формату непомітно, а фікстура §12 це перевіряє |
| Сирий SQL без `sea-query` | Архітектура дозволяє обидва варіанти; менше залежностей, схема видна байт-у-байт |
| `first_seen` округлено вниз до години | Час зустрічей не лишається в базі точно, а TTL коротшає не більше ніж на годину |
| `ack_secret` зберігається в `acked`, а для власних bundle ні | Секрет уже опублікований ACK і потрібен фазі обміну ACK (ADR-0021). Власний ACK упізнається за `ack_commit`, тому нерозкритий секрет не зберігається |
| Ніколи не викликати `VACUUM`, `auto_vacuum = NONE` | Обидва змінюють довжину файлу. Тест перевіряє незмінність довжини після кожної операції |

## 2. Запит на залежності

```text
REQUEST: OpenSSL 3.6.3, що компілюється з вихідного коду і лінкується статично
         (openssl-src =300.6.1+3.6.3, openssl-sys =0.9.118)
WHY: SQLCipher потребує криптопровайдера. Це друга криптографічна реалізація в проєкті й
     найбільша залежність на C, а AGENTS.md §3 такої не передбачає. libsqlite3-sys 0.39.1
     пропонує нативно лише OpenSSL або CommonCrypto (лише Apple); libtomcrypt лежить у
     sqlcipher-src, але під'єднаний лише для wasm. Системний libcrypto із bookworm (3.0.22,
     динамічний) працює лише на Linux і не дає спільного шляху для Windows та Android.
IF DENIED: чистого запасного варіанта немає. Або системний libcrypto лише для етапу 0, що
     відкладає проблему до етапу Android, або шифрування на рівні застосунку над звичайним
     SQLite, що відхиляється від архітектури й потребує вашого рішення. Без вашої відповіді
     крейт не починаю.
```

```text
REQUEST: rusqlite =0.41.1, без типових фіч, feature bundled-sqlcipher-vendored-openssl
WHY: синхронний API над SQLCipher 4.19.0 / SQLite 3.53.4 (qrier-store, AGENTS.md §1).
     Пакет bookworm 3.4.1 не годиться: формат 3 і SQLite 3.15.2.
IF DENIED: без обгортки лишається власний FFI над libsqlite3-sys, тобто unsafe у крейті.
```

```text
REQUEST: виняток у deny.toml лише для sqlcipher-src: ліцензії blessing і WTFPL
WHY: ліцензія крейта "MIT AND BSD-3-Clause AND blessing AND WTFPL" (SQLite і libtomcrypt);
     cargo deny її відхиляє. Обидві дозвільні. З цим винятком cargo deny проходить у спайку:
     advisories ok, bans ok, licenses ok, sources ok.
IF DENIED: збірка неможлива: цей крейт є build-залежністю libsqlite3-sys.
```

**Збірочних залежностей в образі додавати не потрібно.** `libclang` не потрібен, бо прив'язки згенеровано наперед, а `clang` в образі немає й збірка проходить. `perl`, `make`, `gcc` уже є. Dockerfile не змінюється.

**Дерево:** `rusqlite`, `libsqlite3-sys`, `sqlcipher-src`, `openssl-sys`, `openssl-src`, `bitflags`, `fallible-iterator`, `fallible-streaming-iterator`, `smallvec`, `libc`, а також збірочні `cc`, `find-msvc-tools`, `pkg-config`, `shlex`, `vcpkg`. Крейт `qrier-store` додатково використовує `qrier-crypto`, `qrier-bundle`, `rand_core`, `zeroize`.

**Що варто зважити:**

- **`sqlcipher-src`** є пакуванням SQLCipher стороннім мейнтейнером (`LucaCappelletti94/sqlcipher-src`), а не випуском Zetetic. Його README стверджує, що джерела згенеровано з підписаних випусків; я цього не перевіряв. Крейт займає 14 МіБ, із них `sqlcipher.c` 9,8 МБ: цей код C збирається в процес із ключами. `openssl-src` займає ще 39 МіБ і теж потрапить у `cargo vendor`.
- **Збірка:** 1 хв 17 с на чисту збірку C у контейнері; це відчують `just ci` і обидва проходи `just build-repro`. Бінарний файл спайка з профілем release займає 6,9 МБ.
- **Відтворюваність (`AGENTS.md` §6):** дві чисті збірки в одному шляху дали однаковий `sha256` (`5731e67a…`), OpenSSL бере дату із `SOURCE_DATE_EPOCH`. **Але** `ENGINESDIR` і `MODULESDIR` записують у бінарний файл абсолютний шлях до `CARGO_TARGET_DIR`, а `--remap-path-prefix` не діє на рядки C. Збірка відтворювана лише тому, що `_repro-once` фіксує шлях `/tmp/repro-target`. Збірки в різних шляхах не порівнювались, і `just build-repro` із цими залежностями ще не запускався.
- **Windows і Android не збиралися.** `cargo deny` перевіряє граф для всіх цілей, але сама збірка OpenSSL для MSVC чи NDK не перевірена. Це питання етапів поза етапом 0.

## 3. Межі

**Входить:** файли профілів, схема й міграції, прийом, квоти, витіснення, `seen`, `acked`, таблиця PRoPHET, збереження сесій і пула pre-key, власні вихідні, доставка, очищення за часом.

**Не входить:** формула PRoPHET (`qrier-router`), вибір кур'єра і spray, протокол зустрічі, Bloom і negentropy (`qrier-sync`), PoW, обмеження `dest_tag` за годину (`qrier-sync`), обчислення пріоритету (викликач), `Message` (`qrier-core`), `qrier-group`, транспорти.

**Інваріанти крейта:**

- `#![forbid(unsafe_code)]`, `#![deny(missing_docs)]`. Без tokio (`AGENTS.md` §2): синхронний API, `Store` є `Send`, але не `Sync`. Одне з'єднання, викликач серіалізує доступ.
- Без годинника: кожна операція, що залежить від часу, приймає `now: u64`. Зворотний стрибок годинника не спричиняє паніки.
- Випадковість лише через параметр `rng`.
- Секрети повертаються в `Zeroizing`. Ключ профілю форматується лише в `Zeroizing<String>`.
- Тіло bundle читається через `Bundle::from_bytes`: об'єкта з неправильним `bundle_id` немає навіть за пошкодженої бази.

## 4. Структура модулів

```text
crates/qrier-store/
├── src/
│   ├── lib.rs        реекспорт, правила крейта
│   ├── error.rs      StoreError
│   ├── profile.rs    ProfileDir: два файли, імена, хвіст, час зміни, файл слотів, стирання
│   ├── conn.rs       відкриття, порядок PRAGMA, перевірка значень
│   ├── schema.rs     SQL версії 1, міграції
│   ├── accept.rs     прийом, квота, витіснення, стеля TTL
│   ├── ack.rs        застосування AckProof, записи acked
│   ├── session.rs    сесії, пул pre-key, identity, contacts, inbox, доставка, надсилання
│   ├── relay.rs      сканування для звіряння і тегів, читання тіла, copies_left
│   ├── prophet.rs    збереження оцінок
│   ├── peers.rs      мітки peer, 24 години
│   └── sweep.rs      прострочені записи
├── tests/
│   ├── fixtures/     schema-v1.sql, profile-v1.qdb
│   ├── migrate.rs    міграції та фікстура
│   ├── crash.rs      падіння в кожній точці
│   ├── evict.rs      витіснення під квотою, модель на proptest
│   ├── deniable.rs   однаковий розмір, вигляд файлів, мовчання в лог
│   └── flow.rs       сесія, bundle, сховище наскрізно
└── examples/
    └── bench_reconcile.rs
```

## 5. Файл бази

Формат SQLCipher 4 [Ref 28], [Ref 51] без відкритого заголовка: перші 16 байтів є випадковою сіллю, сторінка займає 4096 байтів, HMAC-SHA512. У спайку `SQLite format` у файлі відсутній, а цілий файл дав χ² = 266 на 255 степенях вільності, тобто в межах смуги 99,9 %.

Порядок на кожному відкритті; значення з позначкою «перевіряється» зчитуються назад, а розбіжність дає помилку:

```sql
PRAGMA cipher_log_level = NONE;       -- до першого ключа; діє на процес
PRAGMA cipher_memory_security = ON;   -- до ключа (С11); перевіряється
PRAGMA key = "x'<64 hex>'";           -- рядок лише в Zeroizing
PRAGMA cipher_compatibility = 4;
PRAGMA locking_mode = EXCLUSIVE;      -- до першого читання
SELECT count(*) FROM sqlite_schema;   -- перша перевірка ключа
PRAGMA journal_mode = WAL;            -- (С8); перевіряється
PRAGMA synchronous = FULL;            -- перевіряється
PRAGMA secure_delete = ON;            -- перевіряється
PRAGMA temp_store = MEMORY;
PRAGMA foreign_keys = ON;             -- перевіряється
PRAGMA trusted_schema = OFF;
PRAGMA cell_size_check = ON;
PRAGMA journal_size_limit = 8388608;
PRAGMA max_page_count = <довжина файлу / 4096>;   -- на кожному відкритті
```

Обґрунтування окремих рядків:

- **`cipher_log_level = NONE` є вимогою безпеки.** Типовий рівень у збірці `WARN`, і за чужого ключа SQLCipher виводить `hmac check failed for pgno=1` у вивід процесу. На Android той самий механізм веде в `logcat` [Ref 51]. Це той клас сторонніх слідів, що описано в [Ref 35]. Після `NONE` у спайку виводу немає, а значення зберігається на нових з'єднаннях.
- **`secure_delete = ON`** перезаписує видалене нулями [Ref 50]. Режим `FAST` лишає сліди на сторінках вільного списку [Ref 50], тому не підходить. У цій збірці `ON` уже типове значення, але воно встановлюється явно. Ціна на цьому хості: 15,5 проти 12,6 мс на видалення 64 КіБ.
- **`EXCLUSIVE` до входу у `WAL`** дозволяє працювати без спільної пам'яті [Ref 50], [Ref 49]. На щойно створеній базі файлу `-shm` у спайку не було. У процесі, який повторно відкрив наявну базу, він був: спайк виконував інші PRAGMA раніше за `EXCLUSIVE`. Тому тут `EXCLUSIVE` стоїть перед першим читанням, а `tests/deniable.rs` перевіряє відсутність `-shm` і після повторного відкриття. Причину я не встановлював, тож це поки припущення.
- **`temp_store = MEMORY`:** збірка вже задає `SQLITE_TEMP_STORE=2`, а значення встановлюється явно на випадок зміни збірки.

**Чого немає свідомо:** `VACUUM`, `auto_vacuum`, `mmap`, `ATTACH`.

## 6. Схема версії 1: байт-у-байт

`tests/fixtures/schema-v1.sql` містить цей текст. Тест порівнює його оператори `CREATE` із `sqlite_schema` побайтово, тому зміна схеми без міграції не проходить. Усі таблиці `STRICT`, час у секундах.

Текст нижче виконано в `sqlite3` 3.40.1 образу: 27 об'єктів створюються, а димовий тест підтвердив лічильники, перехід bundle в анонімний кошик, каскад тіла й обмеження `CHECK`. Під SQLCipher 4.19.0 цей текст запускає тест крейта.

```sql
PRAGMA application_id = 1364347218;   -- 0x51524952, "QRIR"
PRAGMA user_version = 1;

-- Мітки peer. Рядок pid = 0 є анонімним кошиком: сюди переходять bundle після очищення за 24 години.
CREATE TABLE peers (
    pid          INTEGER PRIMARY KEY,
    ephemeral_id BLOB UNIQUE CHECK (ephemeral_id IS NULL OR length(ephemeral_id) = 16),
    last_seen    INTEGER NOT NULL,
    cursor       BLOB CHECK (cursor IS NULL OR length(cursor) <= 256),
    held_bytes   INTEGER NOT NULL DEFAULT 0 CHECK (held_bytes >= 0),
    CHECK ((pid = 0) = (ephemeral_id IS NULL))
) STRICT;
INSERT INTO peers (pid, ephemeral_id, last_seen) VALUES (0, NULL, 0);

CREATE TABLE bundles (
    rid         INTEGER PRIMARY KEY,
    id          BLOB    NOT NULL UNIQUE CHECK (length(id) = 32),
    origin      INTEGER NOT NULL CHECK (origin IN (0, 1)),          -- 0 чужий, 1 власний
    kind        INTEGER NOT NULL CHECK (kind BETWEEN 0 AND 5),
    no_relay    INTEGER NOT NULL CHECK (no_relay IN (0, 1)),
    dest_tag    BLOB    NOT NULL CHECK (length(dest_tag) = 16),
    route_hint  BLOB    NOT NULL CHECK (length(route_hint) = 16),
    ack_commit  BLOB    NOT NULL CHECK (length(ack_commit) = 16),
    created_at  INTEGER NOT NULL,                                    -- із заголовка, незмінне
    first_seen  INTEGER NOT NULL,                                    -- округлено вниз до години
    expires_at  INTEGER NOT NULL,                                    -- first_seen + ttl
    priority    INTEGER NOT NULL CHECK (priority BETWEEN 0 AND 3),   -- локальний (С6)
    copies_left INTEGER NOT NULL CHECK (copies_left BETWEEN 1 AND 16),
    size        INTEGER NOT NULL CHECK (size IN (1024, 4096, 16384, 65536)),
    source      INTEGER NOT NULL DEFAULT 0 REFERENCES peers (pid) ON DELETE SET DEFAULT
) STRICT;

-- Точні байти Bundle::to_bytes. Лічильник hops збільшується на копії під час передачі.
CREATE TABLE bundle_bodies (
    rid   INTEGER PRIMARY KEY REFERENCES bundles (rid) ON DELETE CASCADE,
    bytes BLOB NOT NULL CHECK (length(bytes) IN (1024, 4096, 16384, 65536))
) STRICT;

-- Звіряння: відсортовані (created_at, id) серед no_relay = 0. Покривний лише без умови WHERE в індексі:
-- частковий індекс змушував би читати рядок таблиці на кожен запис.
CREATE INDEX bundles_reconcile ON bundles (no_relay, created_at, id);
-- Пошук за тегами: збіги віддаються в порядку пріоритету.
CREATE INDEX bundles_tags ON bundles (priority, dest_tag, size, rid);
-- ACK: неунікальний, бо варіант ділить ack_commit з оригіналом.
CREATE INDEX bundles_ack ON bundles (ack_commit);
CREATE INDEX bundles_expiry ON bundles (expires_at);
CREATE INDEX bundles_route ON bundles (route_hint);
-- Витіснення всередині peer (С5). Власні bundle не входять до індексу.
CREATE INDEX bundles_evict ON bundles (source, priority DESC, copies_left ASC, size DESC, first_seen ASC)
    WHERE origin = 0;

-- Дедуплікація. until = expires_at + 30 діб; рядок переживає видалення тіла.
CREATE TABLE seen (
    id    BLOB PRIMARY KEY CHECK (length(id) = 32),
    until INTEGER NOT NULL
) STRICT, WITHOUT ROWID;
CREATE INDEX seen_until ON seen (until);

-- Підтверджене, за ack_commit: релей, який отримав ACK раніше за bundle, не знає його id (ADR-0021).
CREATE TABLE acked (
    ack_commit BLOB PRIMARY KEY CHECK (length(ack_commit) = 16),
    ack_secret BLOB NOT NULL CHECK (length(ack_secret) = 32),
    until      INTEGER NOT NULL
) STRICT, WITHOUT ROWID;
CREATE INDEX acked_until ON acked (until);

CREATE TABLE prophet (
    contact_node_id BLOB PRIMARY KEY CHECK (length(contact_node_id) = 32),
    p               REAL NOT NULL CHECK (p >= 0.0 AND p <= 1.0),
    updated_at      INTEGER NOT NULL
) STRICT, WITHOUT ROWID;

-- Лічильники: origin 0 чужі, 1 власні. Оновлюються лише тригерами.
CREATE TABLE usage (
    origin INTEGER PRIMARY KEY CHECK (origin IN (0, 1)),
    bytes  INTEGER NOT NULL CHECK (bytes >= 0),
    count  INTEGER NOT NULL CHECK (count >= 0)
) STRICT, WITHOUT ROWID;
INSERT INTO usage VALUES (0, 0, 0), (1, 0, 0);

CREATE TRIGGER bundles_ai AFTER INSERT ON bundles BEGIN
    UPDATE usage SET bytes = bytes + NEW.size, count = count + 1 WHERE origin = NEW.origin;
    UPDATE peers SET held_bytes = held_bytes + NEW.size WHERE pid = NEW.source AND NEW.origin = 0;
END;
CREATE TRIGGER bundles_ad AFTER DELETE ON bundles BEGIN
    UPDATE usage SET bytes = bytes - OLD.size, count = count - 1 WHERE origin = OLD.origin;
    UPDATE peers SET held_bytes = held_bytes - OLD.size WHERE pid = OLD.source AND OLD.origin = 0;
END;
CREATE TRIGGER peers_bd BEFORE DELETE ON peers BEGIN
    SELECT RAISE(ABORT, 'anonymous bucket') WHERE OLD.pid = 0;
    UPDATE peers SET held_bytes = held_bytes + OLD.held_bytes WHERE pid = 0;
END;

-- Пошук за init_id на весь час життя сесії (ADR-0007). peer не унікальний: одночасний початок дає дві сесії.
CREATE TABLE sessions (
    sid        INTEGER PRIMARY KEY,
    init_id    BLOB NOT NULL UNIQUE CHECK (length(init_id) = 32),
    peer       BLOB NOT NULL CHECK (length(peer) = 32),
    state      BLOB NOT NULL,                                        -- Session::to_bytes
    updated_at INTEGER NOT NULL
) STRICT;
CREATE INDEX sessions_peer ON sessions (peer);

CREATE TABLE prekey_pool (
    id    INTEGER PRIMARY KEY CHECK (id = 1),
    state BLOB NOT NULL                                              -- PreKeyPool::to_bytes
) STRICT;

CREATE TABLE identity (
    id   INTEGER PRIMARY KEY CHECK (id = 1),
    seed BLOB NOT NULL CHECK (length(seed) = 160)                    -- IdentityKeys::to_seed
) STRICT;

CREATE TABLE contacts (
    node_id  BLOB PRIMARY KEY CHECK (length(node_id) = 32),
    card     BLOB NOT NULL,                                          -- PreKeyBundle::to_bytes
    added_at INTEGER NOT NULL
) STRICT, WITHOUT ROWID;

-- Отримане й ще не забране вищим рівнем.
CREATE TABLE inbox (
    mid         INTEGER PRIMARY KEY,
    sid         INTEGER NOT NULL REFERENCES sessions (sid),
    received_at INTEGER NOT NULL,
    body        BLOB NOT NULL
) STRICT;
```

**Відхилення від архітектури** (запис в `ARCHITECTURE.md` лише після вашого рішення):

| Архітектура | План | Чому |
| --- | --- | --- |
| `bundles.state` | `origin` | Інших станів немає: доставлене видаляється |
| `bundles.body` | `bundle_bodies` | §1, рішення автора |
| `acked(id, until)` | `acked(ack_commit, ack_secret, until)` | ADR-0021 |
| `peers.transport` | немає | Транспорти поза етапом 0; додасть міграція |
| індекс `seen` лише за `id` | ще й за `until` | Очищення без повного сканування |

### Де виконано накопичені вимоги

| Вимога | Джерело | Де |
| --- | --- | --- |
| Пул і сесія в одній транзакції | ADR-0007 | §9, `deliver` |
| Спочатку пошук сесії за `init_id`, індекс на весь час життя | ADR-0007 | `sessions.init_id UNIQUE`, `session_by_init_id` |
| Квота на peer, витіснення без переваги варіантам | ADR-0019 | `bundles.source`, `peers.held_bytes`, §8, С5 |
| Неунікальний індекс `ack_commit`, ACK видаляє всі знайдені | ADR-0021 | `bundles_ack`, `apply_ack` |
| Підтверджене за `ack_commit` | ADR-0021 | `acked`; прийом перевіряє її |
| Відправник упізнає ACK за `ack_commit`; секрет унікальний | ADR-0021 | `origin = 1`; унікальність забезпечує `AckSecret` від `rng` викликача, а тест `flow` перевіряє, що спільний секрет видаляє обидва bundle |
| `copies_left` як стовпець, а не поле bundle | Б13 | `bundles.copies_left` |
| `prophet` за `contact_node_id` | Архітектура | `prophet`; формула в `qrier-router` |
| Файл другої бази існує завжди, однаковий розмір | `plan-crypto.md` §8.5, [Ref 35] | §7, `ProfileDir` |
| Історія peer не довше 24 годин | Архітектура | `peers`, `sweep`, анонімний кошик |
| `secure_delete` | `AGENTS.md` §1 | §5 |

## 7. Однаковий розмір основної і duress-бази (питання С1)

### 7.1. Що дає SQLite

Заголовок бази зберігає власну кількість сторінок [Ref 47], а байти за цією межею не використовуються. У спайку випадковий хвіст за межею бази **зберігся** після зростання, видалення, великого `ROLLBACK`, закриття й падіння з відновленням за режимів `DELETE`, `TRUNCATE`, `WAL`; `integrity_check` завжди дав `ok`. Нові сторінки просто перезаписують хвіст. Отже, файл може бути сталої довжини, а записувати в нього можна без ключа другого профілю, якщо писати лише за його кінцем. Розширення зовні не потребує ключа, і це визначає варіанти нижче. Поведінка не задокументована як гарантія, тому її закріплює тест на кожному оновленні SQLCipher (§12).

### 7.2. Варіанти

| | **(а) Сталий `S`, хвіст** | **(б) (а) + ручне збільшення** | **(в) Автозростання кроками** | **(г) Вільний список** | **(д) Спільний контейнер** |
| --- | --- | --- | --- | --- | --- |
| Як | Обидва файли одразу мають довжину `S`, решта випадкова. `max_page_count` забороняє вихід за неї | Те саме; дія користувача додає крок до обох файлів без ключа другого | Обидва файли ростуть разом, щойно активний упирається в межу | Заповнити базу, видалити, сторінки лишаються у вільному списку | Обидві бази на сторінках одного файлу, власний VFS |
| Що за **зростання основної** | Нічого не росте. Чужі витісняються, бо їхня квота менша за `S`. Власні дані за повного файлу дають `StoreError::Full`, і надсилання відмовляє | Як (а), доки користувач не збільшить | Обидва файли +крок | Як (а) | Спільний пул |
| Що видно з розміру | Нічого: однаковий для всіх установок класу | Те саме, поки не збільшено. Після збільшення видно, що один із профілів потребував більше | **Пік використання.** Під примусом: `page_count` duress-бази малий у великому файлі, отже, місце зайняв хтось інший. **Суперечить меті вимоги** | Те саме, що (а) | Нічого |
| Місце на диску | 2·`S` одразу | 2·`S` і далі | Мале спочатку | 2·`S` одразу | `S` |
| Ключ другого файлу наперед | Не потрібен | Не потрібен | Не потрібен | **Потрібен**, бо база мусить існувати | Потрібен власний розподіл |
| Час на 256 МіБ у спайку | 0,47 с запис і fsync, плюс генерація випадкових байтів (окремо не вимірювана) | те саме | менше | 3,5 с, або 2,0 с без `secure_delete` | не вимірювалось |
| Складність | Мала | Мала + інтерфейс і попередження | Мала | Мала, але ключ наперед змінює API слотів | `unsafe`, власний VFS: відхиляю |

**Рекомендую (а).** Лише сталий розмір робить довжину файлу незалежною від використання. Для (б) потрібен лише окремий виклик, тому його можна додати пізніше без зміни формату, якщо реальні вимірювання покажуть, що `S` замало.

### 7.3. Розмір

Накладні витрати сторінок та індексів у спайку становлять близько 10 %: 40,6 МіБ байтів класів зайняли 44–45 МіБ.

| | Квота чужих | Із накладними | `seen` + `acked` (оцінка) | Власні дані | `S` |
| --- | --- | --- | --- | --- | --- |
| Телефон | 200 МіБ | 220 МіБ | 32 МіБ | 260 МіБ | **512 МіБ** |
| Десктоп | 2048 МіБ | 2253 МіБ | 32 МіБ | 275 МіБ | **2560 МіБ** |

Квота налаштовується лише вниз від цих значень: збільшення понад них потребує варіанта (б).

### 7.4. Життєвий цикл

```text
Перший запуск     файл Normal: заголовок бази + випадковий хвіст, ім'я з ключа
                  другий файл: випадкові байти довжини S, випадкове ім'я
add_slot(Duress)  1. заголовок нової бази під ключем Duress пишеться на початок другого файлу, fsync
                  2. перейменування на ім'я з ключа, fsync каталогу
                  3. запис файлу слотів (тимчасовий файл, fsync, перейменування)
Падіння між 1 і 3 другий файл є базою під втраченим ключем; зовні те саме, що випадкові байти;
                  наступний add_slot переписує заголовок
Відкриття         ім'я := hex(BLAKE3-derive_key("qrier 2026-11-05 profile-file v1", key)[0..16]) ‖ ".qdb"
                  немає такого файлу: StoreError::NoProfile, інші файли не торкаємось
                  рівно два файли *.qdb; коротший добирається випадковими байтами до довшого
Закриття          wal_checkpoint(TRUNCATE), обом файлам встановлюється однаковий час зміни
```

Перевірено спайком: база працює на файлі, що спочатку був випадковим (2000 вставок, 1000 видалень, `integrity_check` `ok`, довжина незмінна).

### 7.5. Чого це не закриває

- **Кілька знімків у часі** [Ref 35]: змінюються лише блоки активного файлу. Записувати в другий файл без ключа можна лише за його кінцем, тому на активній базі знімків цей варіант не допомагає. Це те саме обмеження, що вже прийнято для файлу слотів.
- **Час зміни.** `set_times` вирівнює `mtime`, але не `ctime` на Linux чи `$FILE_NAME` на NTFS.
- **Журнал після падіння.** `-wal` лишається поруч із файлом активного профілю, поки цей профіль не відкриють знову, тому показує, який файл використовувався останнім. Спроба чужим ключем прибрала б його, але на цій незадокументованій поведінці я будувати нічого не пропоную.
- **Малий `page_count` у duress-базі.** Він не видає нічого лише тому, що так виглядає база в усіх установках. Наповнення decoy належить `qrier-core`.
- **Флеш-пам'ять і журнали ОС** лежать поза крейтом [Ref 35].

## 8. Квоти, витіснення, TTL

**Прийом одного bundle** (`accept`), порядок перевірок:

1. Рядок у `seen` → `Duplicate`.
2. `ack_commit` є в `acked` → `AlreadyAcked`; ACK не повторюється в обміні.
3. `now > created_at + ttl + 30 діб` → `TooOld` (С7).
4. `kind = ack` → `AckProof::from_bundle`; помилка → `Invalid`; застосування за §9.
5. Обмеження: `copies_left := min(запитане, 16)`; `first_seen := now` вниз до години; `expires_at := first_seen + ttl`.
6. `held_bytes(peer) + size > peer_bytes`: витіснення лише bundle цього самого peer; не вистачає → `PeerQuota`.
7. `usage[0].bytes + size > foreign_bytes`: спершу всі прострочені, потім цикл витіснення:
   - обрати peer із найбільшим `held_bytes`, анонімний кошик враховується як peer (С5);
   - серед його `origin = 0` узяти перший за `(priority DESC, copies_left ASC, size DESC, first_seen ASC)`;
   - **якщо новий bundle сам мав би витіснитися раніше за цього кандидата, відмовити новому** (`NoRoom`), нічого не витісняючи.
8. Вставка `bundles`, `bundle_bodies`, `seen`.

Шкала `priority`: 0 найвищий, отже, `DESC` витісняє `3` першим, а `first_seen ASC` означає спершу найстаріші.

**Власні вихідні** (`origin = 1`) не входять до індексу витіснення і не враховуються у квоті чужих. Вони зникають лише за ACK або TTL, і `sweep` повертає такі `id` викликачу, щоб той показав статус. За повного файлу `send` дає `Full`.

**`SQLITE_FULL` на чужому bundle** не повинен траплятися, бо квота менша за `S`; якщо все ж трапився, витіснення виконується, поки вставка не вдасться, або дає `NoRoom`. Видалення в повному файлі перевірено спайком в обох режимах журналу.

**Значення за замовчуванням:** `peer_bytes = foreign_bytes / 8`, остаточно після симулятора. `seen_rows = 500 000`, `acked_rows = 100 000` (С10). Перевищення видаляє найменші `until`.

**`sweep(now, budget)`** видаляє прострочене порціями до `budget` рядків, щоб не займати весь контакт: bundle із `expires_at ≤ now`, `seen` і `acked` із `until ≤ now`, peer із `last_seen < now − 24 год` (bundle переходять в анонімний кошик, `cursor` зникає).

## 9. Атомарність

Кожен рядок є однією транзакцією `BEGIN IMMEDIATE`; прийом кількох bundle в одному пакеті є однією транзакцією, а кожен елемент має власний `SAVEPOINT`, тож відмова одного не скасовує інших.

| Операція | Усередині транзакції | Після падіння до коміту |
| --- | --- | --- |
| **Прийом** `accept`, `accept_batch` | витіснення, `bundles`, `bundle_bodies`, `seen`, лічильники (тригери) | нічого не прийнято; кур'єр передасть знову |
| **ACK** `apply_ack` | пошук за `ack_commit`, перевірка `AckProof::matches` за сталий час для кожного рядка, видалення **всіх** збігів (варіантів теж), `acked` | ACK не застосовано; надійде знову |
| **Доставка** `deliver` | стан сесії, для нової сесії ще й пул; `inbox`; `acked`; видалення bundle і тіла; власний ACK-bundle | стан ratchet, текст і bundle лишаються узгодженими: розшифрування повторюється після запуску |
| **Надсилання** `send` | стан сесії, власний bundle | **Обов'язково разом:** без цього після падіння той самий ключ повідомлення використався б вдруге |
| **Ротація pre-key** `rotate_prekeys` | пул, `identity` не змінюється | лишається старий пул |
| **Передача копій** `set_copies` | один `UPDATE` | кур'єр отримав копії, а лічильник лишився більшим: копій стає більше, дані не страждають |
| **Міграція** | DDL, дані, `user_version` | лишається стара версія |
| **Створення duress-бази** | поза SQLite: порядок §7.4 | файл із втраченим ключем, повтор безпечний |

`deliver` викликається лише після успішного розшифрування, на копії стану `Session`: операції ratchet атомарні в пам'яті (`qrier-crypto`), а тут вони стають атомарними на диску. Спроба `respond` для вже відомого `init_id` не доходить до пула: спершу `session_by_init_id`, як вимагає ADR-0007. **`synchronous=FULL` тут є вимогою безпеки, а не лише надійності:** FULL робить зафіксовану у `WAL` транзакцію стійкою [Ref 50], тоді як відкат `send` після втрати живлення означав би повторний ключ повідомлення.

Таблиць для стану груп (`qrier-group`) немає: їх додасть міграція разом із цим крейтом.

## 10. API

```rust
pub const PAGE_LEN: u64 = 4096;
pub const SEEN_RETENTION_SECONDS: u64 = 30 * 86_400;
pub const PEER_RETENTION_SECONDS: u64 = 24 * 3_600;
pub const MAX_COPIES: u8 = 16;

pub struct Limits { pub foreign_bytes: u64, pub peer_bytes: u64, pub seen_rows: u64, pub acked_rows: u64 }
impl Limits { pub const PHONE: Self; pub const DESKTOP: Self; }
pub const FILE_LEN_PHONE: u64;      // 512 МіБ
pub const FILE_LEN_DESKTOP: u64;    // 2560 МіБ

/// Каталог профілів: рівно два файли *.qdb і файл слотів.
pub struct ProfileDir;
impl ProfileDir {
    pub fn create<R: CryptoRng + ?Sized>(
        path: &Path, normal: &ProfileKey, file_len: u64, slots: &SlotFile, rng: &mut R,
    ) -> Result<Self, StoreError>;
    /// Перевіряє склад каталогу й вирівнює довжини. Ключів не потребує.
    pub fn open<R: CryptoRng + ?Sized>(path: &Path, rng: &mut R) -> Result<Self, StoreError>;
    pub fn read_slots(&self) -> Result<SlotFile, StoreError>;
    /// Тимчасовий файл, fsync, перейменування, fsync каталогу.
    pub fn write_slots(&self, slots: &SlotFile) -> Result<(), StoreError>;
    /// Форматує другий файл під ключем `Duress`. `active` визначає файл, якого торкатися не можна.
    pub fn prepare_duress<R: CryptoRng + ?Sized>(
        &self, active: &ProfileKey, duress: &ProfileKey, rng: &mut R,
    ) -> Result<(), StoreError>;
    pub fn open_store(&self, key: &ProfileKey, limits: Limits, now: u64) -> Result<Store, StoreError>;
    /// Перезапис і видалення. Порядок із pepper належить `qrier-core` (ADR-0013).
    pub fn wipe<R: CryptoRng + ?Sized>(self, rng: &mut R) -> Result<(), StoreError>;
}

/// `Send`, але не `Sync`. Закриття виконує контрольну точку і вирівнює час зміни.
pub struct Store;
pub struct PeerLabel(pub [u8; 16]);
pub struct Incoming<'a> { pub bundle: &'a Bundle, pub priority: u8, pub copies: u8, pub source: PeerLabel }
pub enum Accepted {
    Stored { evicted: u32 }, Duplicate, AlreadyAcked, TooOld, Invalid, PeerQuota, NoRoom,
    Ack { own_acked: Vec<[u8; 32]>, removed: u32 },
}
pub struct AckResult { pub own_acked: Vec<[u8; 32]>, pub removed: u32 }
pub struct StoreSummary { pub count: u64, pub oldest_created_at: Option<u64>, pub newest_created_at: Option<u64> }
pub struct RelayEntry { pub created_at: u64, pub id: [u8; 32] }
pub struct TagEntry { pub rid: i64, pub priority: u8, pub dest_tag: DestTag, pub size: u32 }
pub struct SweepResult { pub own_expired: Vec<[u8; 32]>, pub removed: u32, pub more: bool }
pub enum SessionUpdate<'a> {
    Existing { sid: i64, state: &'a Session },
    New { state: &'a Session, pool: &'a PreKeyPool },
}
pub struct Delivery<'a> {
    pub bundle_id: &'a [u8; 32],
    pub session: SessionUpdate<'a>,
    pub body: &'a [u8],
    pub ack: Option<(&'a AckProof, &'a Bundle)>,
}
impl Store {
    // Прийом
    pub fn accept(&mut self, item: &Incoming<'_>, now: u64) -> Result<Accepted, StoreError>;
    pub fn accept_batch(&mut self, items: &[Incoming<'_>], now: u64) -> Result<Vec<Accepted>, StoreError>;
    /// Попередня перевірка для `qrier-sync`: квота йде до дорогої перевірки PoW.
    pub fn peer_has_room(&self, source: &PeerLabel, size: u32) -> Result<bool, StoreError>;
    pub fn has_seen(&self, id: &[u8; 32]) -> Result<bool, StoreError>;

    // ACK
    pub fn apply_ack(&mut self, proof: &AckProof, now: u64) -> Result<AckResult, StoreError>;
    pub fn acked_proofs(&self, limit: u32) -> Result<Vec<AckProof>, StoreError>;

    // Для qrier-sync
    pub fn summary(&self) -> Result<StoreSummary, StoreError>;
    /// Відсортовано за `(created_at, id)`; лише `no_relay = 0`. Викликач обмежує пам'ять через `visit`.
    pub fn for_each_relay(&self, visit: impl FnMut(RelayEntry) -> ControlFlow<()>) -> Result<(), StoreError>;
    /// У порядку `priority`.
    pub fn for_each_tag(&self, visit: impl FnMut(TagEntry) -> ControlFlow<()>) -> Result<(), StoreError>;
    pub fn bundle(&self, id: &[u8; 32]) -> Result<Option<Bundle>, StoreError>;
    pub fn bundle_by_rid(&self, rid: i64) -> Result<Option<Bundle>, StoreError>;
    pub fn copies_left(&self, id: &[u8; 32]) -> Result<Option<u8>, StoreError>;
    pub fn set_copies(&mut self, id: &[u8; 32], copies: u8) -> Result<(), StoreError>;

    // Сесії
    pub fn session_by_init_id(&self, init_id: &[u8; 32]) -> Result<Option<(i64, Session)>, StoreError>;
    pub fn sessions(&self) -> Result<Vec<(i64, Session)>, StoreError>;
    pub fn prekey_pool(&self) -> Result<Option<PreKeyPool>, StoreError>;
    pub fn rotate_prekeys(&mut self, pool: &PreKeyPool, now: u64) -> Result<(), StoreError>;
    pub fn deliver(&mut self, delivery: &Delivery<'_>, now: u64) -> Result<(), StoreError>;
    pub fn send(&mut self, session: &SessionUpdate<'_>, bundle: &Bundle, copies: u8, now: u64) -> Result<(), StoreError>;
    pub fn inbox(&self, limit: u32) -> Result<Vec<InboxEntry>, StoreError>;
    pub fn take_inbox(&mut self, mid: i64) -> Result<(), StoreError>;
    pub fn identity(&self) -> Result<Option<IdentityKeys>, StoreError>;
    pub fn set_identity(&mut self, keys: &IdentityKeys) -> Result<(), StoreError>;
    pub fn contacts(&self) -> Result<Vec<(NodeId, Vec<u8>)>, StoreError>;
    pub fn add_contact(&mut self, node: NodeId, card: &[u8], now: u64) -> Result<(), StoreError>;

    // PRoPHET: лише зберігання, згасання обчислює qrier-router
    pub fn prophet(&self, contact: &NodeId) -> Result<Option<(f64, u64)>, StoreError>;
    pub fn set_prophet(&mut self, contact: &NodeId, p: f64, now: u64) -> Result<(), StoreError>;

    // Peer
    pub fn touch_peer(&mut self, label: &PeerLabel, now: u64) -> Result<(), StoreError>;
    pub fn peer_cursor(&self, label: &PeerLabel) -> Result<Option<Vec<u8>>, StoreError>;
    pub fn set_peer_cursor(&mut self, label: &PeerLabel, cursor: &[u8]) -> Result<(), StoreError>;

    pub fn sweep(&mut self, now: u64, budget: u32) -> Result<SweepResult, StoreError>;
    pub fn close(self) -> Result<(), StoreError>;
}

pub enum StoreError {
    NoProfile, BadDirectory, Full, SchemaTooNew { found: u32, known: u32 },
    Pragma(&'static str), Corrupt, Sql(rusqlite::Error), Io(std::io::Error),
    Crypto(CryptoError), Bundle(BundleError),
}
```

`rusqlite::Error` у публічному типі відкриває залежність навмисно: крейт внутрішній, а `publish = false`.

## 11. Міграції

- Версія лежить у `PRAGMA user_version`; `const MIGRATIONS: &[Migration]` є списком кроків `n → n + 1`.
- Кожен крок разом із `user_version` виконується однією транзакцією. Атомарність кроку перевіряє тест падіння посеред міграції (§12).
- `user_version` більша за відому коду → `SchemaTooNew`, файл не змінюється. `application_id` інший → `Corrupt`.
- Тексти наявних кроків не змінюються ніколи, що перевіряється тестом на `schema-v1.sql`.

## 12. Тести

Кожен вид працює через `just test`, без нових залежностей, крім `proptest`, який уже є у `dev-dependencies` інших крейтів.

| Вид | Файл | Що перевіряється |
| --- | --- | --- |
| **Міграції** | `tests/migrate.rs` | закомічена фікстура `profile-v1.qdb` із тестовим ключем відкривається (це заразом сигнал про несумісне оновлення SQLCipher); `sqlite_schema` збігається із `schema-v1.sql` побайтово; тестовий крок v1 → v2 зберігає дані; падіння посеред міграції лишає v1; версія з майбутнього дає `SchemaTooNew` без зміни файлу |
| **Crash-consistency** | `tests/crash.rs` | тест перезапускає власний бінарний файл (`current_exe()`) зі змінною середовища. Фіча `failpoints` (лише через `dev-dependencies`) викликає `abort()` у кожній названій точці кожної операції §9; цикл проходить усі точки зі списку. Після повторного відкриття: `integrity_check`, усі інваріанти, старий стан цілком або новий цілком. Другий режим: 200 випадкових `kill -9` у фіксованих seed; кожна операція, про яку дочірній процес повідомив у пайп після коміту, має бути на диску |
| **Витіснення під квотою** | `tests/evict.rs` | модель на `proptest`: випадкові послідовності `accept`, `apply_ack`, `sweep`, зміна часу проти моделі в пам'яті. Порядок витіснення збігається з моделлю; власні не витісняються до ACK чи TTL; квоти ніколи не перевищені; `usage` і `held_bytes` дорівнюють `SUM`; варіанти одного peer не витісняють копії іншого, поки той не найбільший (С5); новий bundle із гіршим рангом відхиляється; `SQLITE_FULL` на межі сторінок |
| **Заперечуваність** | `tests/deniable.rs` | після кожної операції обидва файли мають однакову довжину; довжина ніколи не змінюється; жодна операція не змінює другий файл байт-у-байт; **падіння й відкриття профілю не торкається файлу другого профілю**; вивід процесу порожній (дочірній процес із перехопленням потоків); контрольний рядок не знаходиться у файлі й `-wal`; χ² усього файлу і з поправкою Бонферроні за 4096 позиціями сторінки в межах допустимого; випадковий хвіст виживає за зростання, `ROLLBACK`, відновлення; `prepare_duress` після падіння на кожному кроці |
| **Значення PRAGMA** | `src/conn.rs` | зчитування назад кожного значення з позначкою; за розбіжності відкриття дає помилку |
| **ACK** | `src/ack.rs` | ACK раніше за bundle; ACK видаляє варіант зі спільним `ack_commit`; варіант зі своїм зобов'язанням лишається; чужий секрет нічого не видаляє; нульове зобов'язання bundle `kind = ack` ніколи не збігається |
| **Час** | `src/sweep.rs` | TTL від `first_seen`, стеля С7, зворотний стрибок `now`, `sweep` за малого бюджету, 24 години peer |
| **Наскрізні** | `tests/flow.rs` | сесія + bundle + сховище: відповідач зі спільним збереженням пула й сесії, повторний `Initiation`, доставка з ACK, надсилання після повторного відкриття, спільний `ack_secret` |

**Чого не перевіряє тест падіння.** `abort` і `kill -9` не моделюють втрати живлення: те, що записано в кеш ОС, лишається. Стійкість до втрати живлення спирається на fsync і гарантії SQLite [Ref 48]; для симуляції потрібен власний VFS, тобто `unsafe` і окрема робота. Я її не пропоную, а в документації буде записано, що це не перевірено.

**`secure_delete` не перевіряється прямо:** без ключа файл не читається, а логічний експорт не містить вільних сторінок. Тест звіряє лише значення PRAGMA, і це обмеження буде записано.

**Бенчмарк** `examples/bench_reconcile.rs`, запуск `just bench-store`, лише `std::time::Instant`. Дані й методика в `research/store-reconcile.md` і `research/data/store-reconcile-*.tsv`:

- параметри: 1 000, 10 000 і 50 000 bundle; класи 70/20/8/2 % для 1/4/16/64 KiB, як у спайку; seed, коміт, образ і хост у файлі даних;
- вимірювання (медіана, p95; 100 повторів, де придатно): обхід `for_each_relay`, холодний і теплий; обхід `for_each_tag`; `summary`; `accept` одного та пакетів 16 і 64 під квотою, щоб витіснення працювало; `apply_ack`; відкриття; `sweep`; байти на рядок `seen` і `acked` для С10;
- база порівняння зі спайка на 10 000 рядків: відсортований обхід 1,9 мс холодний разом із відкриттям, 0,7 мс теплий, вибір для витіснення 0,013 мс, пошук `ack_commit` 0,02 мс;
- телефон не вимірюється; це буде записано в документі.

**Мутації.** `research/mutation/run.sh` отримує крейт: порядок витіснення, кожна межа квоти, стеля TTL, пропуск кожного кроку транзакції, `origin` в індексі, значення PRAGMA.

**Fuzz-цілі не пропоную.** Крейт не містить нового парсера недовірених даних: файл бази автентифікований HMAC, а `from_bytes` усього, що читається, уже фаззовані в `qrier-crypto` і `qrier-bundle`. Кожна нова ціль ще й додала б повну збірку C до `just fuzz-build`. Якщо ви бачите це інакше, додам ціль на послідовності операцій.

## 13. Порядок реалізації

Кожен пункт є окремими комітами зі зміною документації, після зеленого `just check`.

1. `deny.toml`, `rusqlite` окремим комітом з обґрунтуванням, каркас крейта, `error`.
2. `conn`, `schema`, міграції, фікстури, `tests/migrate.rs`.
3. `profile`: два файли, імена, хвіст, `prepare_duress`, `wipe`, `tests/deniable.rs`. **Зупинка: формат файлу й заперечуваність.**
4. `accept`, витіснення, `peers`, `sweep`, `tests/evict.rs`.
5. `ack`, `session`, `relay`, `prophet`, `tests/flow.rs`.
6. `tests/crash.rs`, фіча `failpoints`. **Зупинка: атомарність.**
7. Бенчмарк, `research/store-reconcile.md`, мутації, покриття, `docs/crates/qrier-store.md`, ADR, оновлення `ARCHITECTURE.md`, `overview.md`, `glossary.md`, `docs/pr-qrier-store.md`. **Зупинка: фінальний рев'ю.**

Вимоги до інших планів, що з'являться після рішень: `plan-sync.md` (`peer_has_room` до PoW, `PeerLabel`, обмеження `dest_tag`), `plan-core.md` (порядок `wipe` і pepper, наповнення decoy, попередження про повний файл).

## 14. ADR, що виникнуть

ADR-0024: SQLCipher, OpenSSL і параметри файлу. ADR-0025: однаковий розмір файлів профілів (С1, С2, С4). ADR-0026: ім'я файлу з ключа (С3). ADR-0027: квоти й витіснення за peer (С5, С6, С10). ADR-0028: стеля життя bundle (С7). ADR-0029: журнал і стійкість (С8, С11). ADR-0030: склад схеми версії 1 і таблиці поза етапом (С9).

## 15. Відомі обмеження після завершення

- Заперечуваність файлів обмежена загрозами §7.5, насамперед порівнянням знімків.
- Пряма секретність ratchet на рівні сховища неповна: попередній стан сесії лишається у `-wal` до контрольної точки, а на флеш-пам'яті й після неї. Читання потребує ключа профілю, тобто він має значення лише після примусу або компрометації ключа. Те саме стосується старого пула pre-key.
- Очищення пам'яті SQLCipher (`cipher_memory_security`) і `secure_delete` не перевірено прямо, а прийнято за документацією [Ref 50], [Ref 51].
- Втрату живлення не змодельовано (§12).
- Захист від варіантів bundle обмежує шкоду, але не усуває її, а ротація `ephemeral_id` кожні 15 хвилин дозволяє обійти облік за peer (ADR-0019). Ефективність виміряє симулятор.
- Стеля С7 залежить від годинника вузла: вузол, що поспішає понад 30 діб, відхилятиме чесні bundle.
- Власні дані обмежені `S`, а `Full` відмовляє в надсиланні. Вимірювань реального обсягу власних даних поки немає.
- Числа є настільними, поведінку на телефоні не вимірювали.
- `sqlcipher-src` і OpenSSL не проходили перевірки в межах проєкту; відтворюваність збірки залежить від фіксованого шляху (§2).
