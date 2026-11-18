# План крейта `qrier-store`

**Статус:** схвалено власником 2026-11-05 із рішеннями §1. Реалізація ведеться в гілці `store`, опис PR у `docs/pr-qrier-store.md` (`AGENTS.md` §8).

Цитування `[Ref N]` ведуть до [references.md](references.md). Числа отримано спайками на коміті `91f1dc7`: код, умови й застереження наведено в [research/store-spike/](research/store-spike/README.md), сирі дані в `research/data/store-spike-*.txt`. **Числа часу показують порядок величин у контейнері на настільному хості; на телефоні нічого не вимірювалося.**

## 1. Рішення власника

| № | Питання | Рішення і чому |
| --- | --- | --- |
| **С1** | Як забезпечити однаковий розмір обох файлів | **Сталий `S`, випадковий хвіст** (§7). Сталий розмір не залежить від використання |
| **С2** | Значення `S` | **Обирається під час створення профілю з переліку 256 МіБ, 512 МіБ, 1 ГіБ, 2 ГіБ, 4 ГіБ. Типово 256 МіБ на телефоні і 2 ГіБ на десктопі.** Обидва файли завжди мають однаковий `S`. Зміна `S` означає перестворення обох файлів. Початкова пропозиція автора 512 МіБ і 2,5 ГіБ відхилена: 1 ГіБ одразу на телефоні забагато |
| **С2а** | Квота чужих пакетів | **Частка `S`, типово 50 %,** а не абсолютне значення. Це замінює 200 МБ і 2 ГБ з архітектури |
| **С3** | Як знайти файл профілю | **Ім'я файлу виводиться з ключа.** Спроба чужим ключем на файлі після падіння змінює цей файл і прибирає його `-journal` або `-wal`: SQLite відновлює базу до перевірки ключа. Дані в прогоні вціліли, але профіль під примусом змінював би файл справжнього профілю |
| **С4** | Другий файл, поки duress-PIN немає | **Випадкові байти,** база записується на початок файлу під час `add_slot`. Перевірено: база працює на файлі, який спочатку був випадковим |
| **С5** | Порядок витіснення і вимога «варіанти не мають переваги» | **Спершу peer із найбільшим обсягом, усередині нього порядок власника** `(priority desc, copies_left asc, size desc, age desc)`. Поля порядку задає кур'єр, тому без цього варіанти витіснялись би останніми. Ціна: `priority` діє лише всередині peer |
| **С6** | Стовпець `priority` | **Локальний, задає викликач.** Заголовок дорадчий. Також `copies_left ≤ 16` |
| **С7** | Життя bundle в меші | **Стеля: не приймати, якщо `now > created_at + ttl + 30 діб`.** Вона узгоджена з тривалістю `seen`. TTL від «вперше побачив» лишається основним правилом |
| **С8** | Журнал | **`WAL`, `synchronous=FULL`, `EXCLUSIVE`.** 191 проти 44 bundle/с за транзакції на bundle. `NORMAL` відхилено: втрата живлення може скасувати зафіксовану транзакцію [Ref 50], а відкат стану ratchet після надсилання означає повторний ключ повідомлення |
| **С9** | Таблиці поза `AGENTS.md` §1 | **`identity`, `contacts`, `inbox`.** Без `inbox` стан ratchet і текст не фіксуються разом, і падіння між ними втрачає повідомлення |
| **С10** | Межа `seen` і `acked` | **Спільна межа 10 % `S`,** записи з найближчим `until` видаляються першими (рішення власника, ADR-0033). Початкові 500 000 і 100 000 рядків займали 21,7 % файлу 256 МіБ |
| **С11** | `cipher_memory_security` | **`ON`.** Вставка без fsync повільніша на 64 %, за `FULL` різниці не видно |
| **С12** | Apt-пакети `sqlcipher` | **Прибрати з образу.** Крейт їх не використовує |
| | `cipher_log_level = NONE` | **Вимога безпеки** (§5) |
| | Fuzz-цілі | **Не потрібні.** Замість них обов'язковий модельний тест §12 |
| | `wipe` | **Файл слотів і перший 1 МіБ кожного файлу.** Основне — знищення ключа (ADR-0025) |
| | `tombstones`, запас 32 сторінки, перевірка місця наперед | **Прийнято** на зупинці 1 (ADR-0030) |
| | Порядок `inbox` | **За `lamport`, потім за часом;** дірки показуються як «очікуємо» (ADR-0031) |
| | Сесія і pre-key | **В одній транзакції, спершу пошук за `init_id`** (ADR-0031) |
| | PRoPHET | **Згасання за `now` у сховищі; обмін лише за переданим списком спільних контактів** (ADR-0032) |

### Рішення автора

| Рішення | Чому |
| --- | --- |
| Тіло bundle в окремій таблиці | Покривні індекси спайк читає однаково (1,9 мс за обох схем), тож вигоди в основному запиті немає. Перевага лише захисна: запит, який не потрапив в індекс, не проходить по тілах |
| `rusqlite` без фічі `cache` | Прибирає `hashlink`, `hashbrown`, `foldhash` і ліцензію Zlib. Ціна `prepare` на кожен виклик покаже бенчмарк |
| `#![forbid(unsafe_code)]`, ключ через `PRAGMA key` | `sqlite3_key` потребує `unsafe`. Копії тексту покриває `cipher_memory_security`; перевірити очищення тестом неможливо (§15) |
| Сирий ключ `x'…'`, без PBKDF2 | `ProfileKey` уже випадковий ключ із файлу слотів (ADR-0012), а для сирого ключа SQLCipher пропускає виведення [Ref 51] |
| Параметри формату закріплено: `cipher_compatibility = 4` | Оновлення SQLCipher не змінить формату непомітно, а фікстура §12 це перевіряє |
| Сирий SQL без `sea-query` | Менше залежностей, схема видна байт-у-байт |
| `first_seen` округлено вниз до години | Час зустрічей не лишається в базі точно, а TTL коротшає не більше ніж на годину |
| `ack_secret` зберігається в `acked`, а для власних bundle ні | Секрет уже опублікований ACK і потрібен фазі обміну ACK (ADR-0021). Власний ACK упізнається за `ack_commit` |
| Ніколи не викликати `VACUUM`, `auto_vacuum = NONE` | Обидва змінюють довжину файлу. Тест перевіряє незмінність довжини |

## 2. Залежності

Схвалено власником з умовами. Обґрунтування й підстави довіри записано в [ADR-0024](decisions/ADR-0024-sqlcipher-openssl.md).

```toml
rusqlite = { version = "=0.40.2", default-features = false, features = ["bundled-sqlcipher-vendored-openssl"] }
libsqlite3-sys = { version = "=0.38.2", default-features = false }
```

Транзитивні `openssl-sys 0.9.118` та `openssl-src 300.6.1+3.6.3` закріплює `Cargo.lock`, а збірка завжди йде з `--locked`.

**Відхилення від запиту: `rusqlite 0.40.2`, а не 0.41.1.** Власник схвалив OpenSSL за умови, що SQLCipher вендориться самим `libsqlite3-sys`. Перевірка показала: це так лише до `libsqlite3-sys 0.38.2`, а від 0.39.0 SQLCipher надходить зі стороннього крейта `sqlcipher-src` одного мейнтейнера. Тому взято найновішу версію, яка виконує умову. Ціна: SQLCipher 4.14.0 і SQLite 3.51.3 замість 4.19.0 і 3.53.4. Усі результати спайка повторено на цій версії, а виняток у `deny.toml` для ліцензій не потрібен.

**Умова власника щодо дерева виконується не буквально.** `openssl` у дереві немає. `openssl-sys` є і прибрати його неможливо: `openssl-src` досяжний лише через нього. Наміри власника закріплено механічно в `deny.toml`:

| Крейт | Правило `cargo deny` |
| --- | --- |
| `openssl` | заборонено |
| `openssl-sys` | дозволено лише як залежність `libsqlite3-sys` (`wrappers`) |
| `openssl-src` | дозволено лише як залежність `openssl-sys` (`wrappers`) |
| `sqlcipher-src` | заборонено: оновлення `rusqlite` не принесе його непомітно |

**Збірка:** нових пакетів образу не потрібно, `libclang` теж. Чиста збірка C займає близько 1 хв 20 с.

**Відтворюваність (`AGENTS.md` §6):** дві чисті збірки в одному шляху дали однаковий `sha256`. `ENGINESDIR` і `MODULESDIR` записують у бінарний файл абсолютний шлях до `CARGO_TARGET_DIR`, а `--remap-path-prefix` не діє на рядки C. Шлях у контейнері сталий, тому це прийнятно. **`just build-repro` поза контейнером не відтворюється** (ADR-0024).

**Windows і Android не збиралися.** `cargo deny` перевіряє граф для всіх цілей, але збірка OpenSSL для MSVC чи NDK не перевірена. Це питання етапів поза етапом 0.

## 3. Межі

**Входить:** файли профілів, схема й міграції, прийом, квоти, витіснення, `seen`, `acked`, таблиця PRoPHET, збереження сесій і пула pre-key, власні вихідні, доставка, очищення за часом.

**Не входить:** оновлення оцінки PRoPHET за зустрічі й транзитивність (`qrier-router`; згасання за часом належить сховищу, ADR-0032), вибір кур'єра і spray, протокол зустрічі, Bloom і negentropy (`qrier-sync`), PoW, обмеження `dest_tag` за годину (`qrier-sync`), обчислення пріоритету (викликач), `Message` (`qrier-core`), `qrier-group`, транспорти.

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
│   ├── session.rs    сесії, пул pre-key, identity, contacts, доставка, надсилання
│   ├── inbox.rs      отримане, порядок за lamport, лічильник розмови, дірки
│   ├── relay.rs      сканування для звіряння і тегів, читання тіла, copies_left
│   ├── prophet.rs    збереження оцінок, згасання, обмін за спільними контактами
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

Версію `PRAGMA user_version` встановлює засіб міграцій. Перший варіант схеми виконано в `sqlite3` 3.40.1 образу, а чинний текст під SQLCipher 4.14.0 запускає тест крейта.

```sql
PRAGMA application_id = 1364347218;   -- 0x51524952, "QRIR"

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

-- Лічильники рядків для межі С10: count(*) на кожен прийом коштував би обходу таблиці.
CREATE TABLE tombstones (
    id   INTEGER PRIMARY KEY CHECK (id IN (0, 1)),                   -- 0 seen, 1 acked
    rows INTEGER NOT NULL CHECK (rows >= 0)
) STRICT, WITHOUT ROWID;
INSERT INTO tombstones VALUES (0, 0), (1, 0);

CREATE TRIGGER seen_ai AFTER INSERT ON seen BEGIN
    UPDATE tombstones SET rows = rows + 1 WHERE id = 0;
END;
CREATE TRIGGER seen_ad AFTER DELETE ON seen BEGIN
    UPDATE tombstones SET rows = rows - 1 WHERE id = 0;
END;
CREATE TRIGGER acked_ai AFTER INSERT ON acked BEGIN
    UPDATE tombstones SET rows = rows + 1 WHERE id = 1;
END;
CREATE TRIGGER acked_ad AFTER DELETE ON acked BEGIN
    UPDATE tombstones SET rows = rows - 1 WHERE id = 1;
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

-- Отримане й ще не забране вищим рівнем. Порядок читання: lamport, потім час у повідомленні.
CREATE TABLE inbox (
    mid         INTEGER PRIMARY KEY,
    peer        BLOB    NOT NULL CHECK (length(peer) = 32),
    lamport     INTEGER NOT NULL CHECK (lamport >= 1),
    sent_at     INTEGER NOT NULL,                                    -- із відкритого тексту
    received_at INTEGER NOT NULL,
    body        BLOB    NOT NULL
) STRICT;
CREATE INDEX inbox_order ON inbox (peer, lamport, sent_at, mid);

-- Лічильник Лемпорта розмови: найбільше значення серед надісланих і отриманих. Спільний для сесій пари.
CREATE TABLE conversations (
    peer  BLOB PRIMARY KEY CHECK (length(peer) = 32),
    clock INTEGER NOT NULL CHECK (clock >= 1)
) STRICT, WITHOUT ROWID;

-- Дірки: проміжки lamport, які використав співрозмовник і які ще не отримано («очікуємо»).
-- Проміжками, а не рядком на значення: стрибок лічильника коштує один рядок, а отримане ділить проміжок.
CREATE TABLE inbox_gaps (
    peer          BLOB    NOT NULL CHECK (length(peer) = 32),
    first_lamport INTEGER NOT NULL CHECK (first_lamport >= 1),
    last_lamport  INTEGER NOT NULL,
    until         INTEGER NOT NULL,                                  -- далі bundle прийти вже не може
    PRIMARY KEY (peer, first_lamport),
    CHECK (first_lamport <= last_lamport)
) STRICT, WITHOUT ROWID;
CREATE INDEX inbox_gaps_until ON inbox_gaps (until);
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

### Крок до версії 2

Гілка `router` додала ACK-статистику ([ADR-0058](decisions/ADR-0058-ack-statistics.md)). Текст кроку лежить у `src/schema_v2.sql`, чинний результат у `tests/fixtures/schema-v2.sql`. Текст версії 1 не змінився.

```sql
-- Передачі контактам, ще без ACK. Рядок живе не довше 24 годин, далі лишаються лише суми (ADR-0058).
-- Ключ за ack_commit: передача останньої копії видаляє bundle, а ACK має знайти запис і після цього.
CREATE TABLE handoffs (
    ack_commit      BLOB    NOT NULL CHECK (length(ack_commit) = 16),
    contact_node_id BLOB    NOT NULL CHECK (length(contact_node_id) = 32),
    at              INTEGER NOT NULL,                                -- округлено вниз до години
    PRIMARY KEY (ack_commit, contact_node_id)
) STRICT, WITHOUT ROWID;
CREATE INDEX handoffs_at ON handoffs (at);

-- Лише суми на контакт. Відкритих записів рівно handed - confirmed - expired.
CREATE TABLE contact_stats (
    contact_node_id BLOB PRIMARY KEY CHECK (length(contact_node_id) = 32),
    handed          INTEGER NOT NULL CHECK (handed >= 0),
    confirmed       INTEGER NOT NULL CHECK (confirmed >= 0),
    expired         INTEGER NOT NULL CHECK (expired >= 0)
) STRICT, WITHOUT ROWID;
```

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

**Власник обрав (а).** Лише сталий розмір робить довжину файлу незалежною від використання. Варіант (б) не реалізується: зміна `S` означає перестворення обох файлів (§7.5).

### 7.3. Розмір

`S` обирається під час створення профілю з переліку. Квота чужих пакетів є часткою `S`, типово 50 %, допустимо від 1 до 75 %. Накладні витрати сторінок та індексів у спайку становлять близько 10 %: 40,6 МіБ байтів класів зайняли 44–45 МіБ.

| `S` | Квота 50 % | Із накладними | `seen` + `acked` (оцінка) | Власні дані |
| --- | --- | --- | --- | --- |
| **256 МіБ** (типово, телефон) | 128 МіБ | 141 МіБ | 32 МіБ | 83 МіБ |
| 512 МіБ | 256 МіБ | 282 МіБ | 32 МіБ | 198 МіБ |
| 1 ГіБ | 512 МіБ | 563 МіБ | 32 МіБ | 429 МіБ |
| **2 ГіБ** (типово, десктоп) | 1 ГіБ | 1126 МіБ | 32 МіБ | 890 МіБ |
| 4 ГіБ | 2 ГіБ | 2253 МіБ | 32 МіБ | 1811 МіБ |

Ціна на диску дорівнює 2·`S` одразу після створення: 512 МіБ на телефоні і 4 ГіБ на десктопі. `S` записано лише в самих файлах: він дорівнює їхній довжині.

### 7.4. Життєвий цикл

```text
Перший запуск     файл Normal: заголовок бази + випадковий хвіст, ім'я з ключа
                  другий файл: випадкові байти довжини S, випадкове ім'я
set_slot(Duress)  (ADR-0096, 2026-11-18; раніше — заголовок, перейменування, файл слотів останнім)
                  1. запис файлу слотів (тимчасовий файл, fsync, перейменування) — точка фіксації
                  2. take_spare: 1 МіБ випадкових байтів, заголовок нової бази, fsync, перейменування
                  3. у decoy створюється особа
Падіння до 1      діє старий PIN примусу зі старим decoy; новий нічого не відкриває
Падіння після 1   діє лише новий; кроки 2–3 доробляє перше відкриття PIN примусу (запис Duress
                  зберігає ім'я запасного файлу)
Відкриття         ім'я := hex(BLAKE3-derive_key("qrier 2026-11-05 profile-file v1", key)[0..16]) ‖ ".qdb"
                  немає такого файлу: StoreError::NoProfile, інші файли не торкаємось
                  рівно два файли *.qdb; коротший добирається випадковими байтами до довшого
Закриття          контрольна точка і вилучення -wal; обом файлам і файлу слотів — заморожений момент
                  створення профілю (ADR-0077), а не поточний час
Зміна S           перестворення обох файлів: wipe, create, новий add_slot; дані не переносяться
```

Перевірено спайком: база працює на файлі, що спочатку був випадковим (2000 вставок, 1000 видалень, `integrity_check` `ok`, довжина незмінна).

### 7.5. Зміна `S`

API зміни розміру немає. Зміна `S` означає `wipe` і `create`: обидва файли створюються заново, вміст профілів втрачається, а duress-PIN потрібно додати знову. Перенести дані обох профілів неможливо, бо сесія `Normal` не знає ключа `Duress` (ADR-0012). Експорт власних даних перед цим належить `qrier-core`.

### 7.6. Чого це не закриває

*Доповнення 2026-11-18 (ADR-0096).* Додавання PIN примусу (перше чи заміна) зовні однакове: два записи файлу слотів, переписаний початок другого файлу, нове ім'я другого файлу; розміри й мітки часу незмінні. Додавання PIN стирання змінює лише файл слотів. Хто порівнює знімки в часі, бачить вид доданого PIN, але не те, чи був PIN примусу раніше.

- **Кілька знімків у часі** [Ref 35]: змінюються лише блоки активного файлу. Записувати в другий файл без ключа можна лише за його кінцем, тому на активній базі знімків цей варіант не допомагає. Це те саме обмеження, що вже прийнято для файлу слотів.
- **Час зміни.** `set_times` ставить обом файлам і файлу слотів заморожений момент створення профілю (ADR-0077), але не змінює `ctime` на Linux, `$FILE_NAME` і журналу USN на NTFS, часу каталогу. Від розбору диска це не захищає, лише від погляду на властивості файлів.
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
7. `usage[0].bytes + size > foreign_bytes(S)`: спершу всі прострочені, потім цикл витіснення:
   - обрати peer із найбільшим `held_bytes`, анонімний кошик враховується як peer (С5);
   - серед його `origin = 0` узяти перший за `(priority DESC, copies_left ASC, size DESC, first_seen ASC)`;
   - **якщо новий bundle сам мав би витіснитися раніше за цього кандидата, відмовити новому** (`NoRoom`), нічого не витісняючи.
8. Вставка `bundles`, `bundle_bodies`, `seen`.

Шкала `priority`: 0 найвищий, отже, `DESC` витісняє `3` першим, а `first_seen ASC` означає спершу найстаріші.

**Власні вихідні** (`origin = 1`) не входять до індексу витіснення і не враховуються у квоті чужих. Вони зникають лише за ACK або TTL, і `sweep` повертає такі `id` викликачу, щоб той показав статус. За повного файлу `send` дає `Full`.

**`SQLITE_FULL` на чужому bundle** виникає лише тоді, коли файл заповнили власні дані, бо квота чужих становить не більше 75 % `S`. Місце перевіряється наперед із запасом 32 сторінки, і за нестачі відмова `NoRoom` без витіснення: квоту дотримано, а додаткове витіснення не дало б місця надсиланню. Наперед, бо `SQLITE_FULL` скасовує всю транзакцію, а не лише оператор: це показав тест (ADR-0030). Якщо він усе ж стається, операція дає `StoreError::Full`, а пакет `accept_batch` скасовується цілком. Видалення в повному файлі перевірено тестом `tail_survives_growth_rollback_and_a_full_file`.

**Значення за замовчуванням:** `foreign_percent = 50`, `peer_bytes = foreign_bytes / 8`, остаточно після симулятора. `tombstone_rows`: типово 10 % `S` на обидві таблиці разом, із розрахунку 115 байтів на рядок (С10, ADR-0033). Перевищення видаляє найменші `until`, за рівності спершу `seen`.

**`sweep(now, budget)`** видаляє прострочене порціями до `budget` рядків, щоб не займати весь контакт: bundle із `expires_at ≤ now`, `seen` і `acked` із `until ≤ now`, peer із `last_seen < now − 24 год` (bundle переходять в анонімний кошик, `cursor` зникає).

## 9. Атомарність

Кожен рядок є однією транзакцією `BEGIN IMMEDIATE`; прийом кількох bundle в одному пакеті є однією транзакцією, а кожен елемент має власний `SAVEPOINT`, тож відмова одного не скасовує інших.

| Операція | Усередині транзакції | Після падіння до коміту |
| --- | --- | --- |
| **Прийом** `accept`, `accept_batch` | витіснення, `bundles`, `bundle_bodies`, `seen`, лічильники (тригери) | нічого не прийнято; кур'єр передасть знову |
| **ACK** `apply_ack` | пошук за `ack_commit`, перевірка `AckProof::matches` за сталий час для кожного рядка, видалення **всіх** збігів (варіантів теж), `acked` | ACK не застосовано; надійде знову |
| **Доставка** `deliver`, `deliver_first` | стан сесії, для нової сесії ще й пул; `inbox`, лічильник, дірки; `acked`; видалення bundle і тіла; власний ACK-bundle; `seen` | стан ratchet, текст і bundle лишаються узгодженими: розшифрування повторюється після запуску |
| **Надсилання** `send` | стан сесії, лічильник, власний bundle | **Обов'язково разом:** без цього після падіння той самий ключ повідомлення використався б вдруге |
| **Зміна pre-key** `update_prekeys` | пул, `identity` не змінюється | лишається старий пул |
| **Передача копій** `set_copies` | один `UPDATE` | кур'єр отримав копії, а лічильник лишився більшим: копій стає більше, дані не страждають |
| **Міграція** | DDL, дані, `user_version` | лишається стара версія |
| **Створення duress-бази** | поза SQLite: порядок §7.4 | файл із втраченим ключем, повтор безпечний |

Сесія і пул читаються всередині транзакції, а розшифрування і шифрування виконуються там само (ADR-0031): операції ratchet атомарні в пам'яті (`qrier-crypto`), а тут вони стають атомарними на диску, і застарілої копії стану немає. Спроба `respond` для вже відомого `init_id` не доходить до пула: спершу пошук за `init_id`, як вимагає ADR-0007. **`synchronous=FULL` тут є вимогою безпеки, а не лише надійності:** FULL робить зафіксовану у `WAL` транзакцію стійкою [Ref 50], тоді як відкат `send` після втрати живлення означав би повторний ключ повідомлення.

Таблиць для стану груп (`qrier-group`) немає: їх додасть міграція разом із цим крейтом.

## 10. API

```rust
pub const PAGE_LEN: u64 = 4096;
pub const SEEN_RETENTION_SECONDS: u64 = 30 * 86_400;
pub const PEER_RETENTION_SECONDS: u64 = 24 * 3_600;
pub const MAX_COPIES: u8 = 16;

/// Допустимі значення `S` (С2).
pub enum ProfileSize { M256, M512, G1, G2, G4 }
impl ProfileSize {
    pub const PHONE: Self = Self::M256;
    pub const DESKTOP: Self = Self::G2;
    pub const fn file_len(self) -> u64;
}

/// Межі сховища. Обсяги виводяться з `S` під час відкриття.
pub struct Limits { pub foreign_percent: u8, pub peer_divisor: u32, pub tombstone_rows: Option<u64> }
impl Default for Limits { /* 50 %, 8, None: 10 % S */ }

/// Каталог профілів: рівно два файли *.qdb і файл слотів.
pub struct ProfileDir;
impl ProfileDir {
    pub fn create<R: CryptoRng + ?Sized>(
        path: &Path, normal: &ProfileKey, size: ProfileSize, slots: &SlotFile, rng: &mut R,
    ) -> Result<Self, StoreError>;
    /// Перевіряє склад каталогу й вирівнює довжини. Ключів не потребує.
    pub fn open<R: CryptoRng + ?Sized>(path: &Path, rng: &mut R) -> Result<Self, StoreError>;
    pub fn read_slots(&self) -> Result<SlotFile, StoreError>;
    /// Тимчасовий файл, fsync, перейменування, fsync каталогу.
    pub fn write_slots<R: CryptoRng + ?Sized>(&self, slots: &SlotFile, rng: &mut R) -> Result<(), StoreError>;
    /// Форматує другий файл під ключем `Duress`. `active` визначає файл, якого торкатися не можна.
    pub fn prepare_duress<R: CryptoRng + ?Sized>(
        &self, active: &ProfileKey, duress: &ProfileKey, rng: &mut R,
    ) -> Result<(), StoreError>;
    pub fn open_store(&self, key: &ProfileKey, limits: Limits, now: u64) -> Result<Store, StoreError>;
    /// Перезапис і видалення. Порядок із pepper належить `qrier-core` (ADR-0013).
    pub fn wipe(self) -> Result<(), StoreError>;
}

/// `Send`, але не `Sync`. Закриття виконує контрольну точку і вирівнює час зміни.
pub struct Store;
pub struct PeerLabel(pub [u8; 16]);
pub struct Incoming<'a> { pub bundle: &'a Bundle, pub priority: u8, pub copies: u8, pub source: PeerLabel }
pub enum Accepted {
    Stored { evicted: u32 }, Duplicate, AlreadyAcked, TooOld, Invalid, PeerQuota, NoRoom,
    Ack { result: AckResult, stored: bool },
}
pub struct AckResult { pub own_acked: Vec<[u8; 32]>, pub removed: u32 }
pub struct StoreSummary { pub count: u64, pub oldest_created_at: Option<u64>, pub newest_created_at: Option<u64> }
pub struct RelayEntry { pub created_at: u64, pub id: [u8; 32] }
pub struct TagEntry { pub rid: i64, pub priority: u8, pub dest_tag: DestTag, pub size: u32 }
pub struct SweepResult { pub own_expired: Vec<[u8; 32]>, pub removed: u32, pub more: bool }
pub struct OwnAck { pub proof: AckProof, pub bundle: Bundle, pub copies: u8 }
/// Що записати про розшифроване повідомлення; розбір тексту належить викликачу.
pub struct Delivered { pub lamport: u64, pub sent_at: u64, pub body: Zeroizing<Vec<u8>>, pub ack: Option<OwnAck> }
pub struct Delivery { pub sid: i64, pub peer: NodeId, pub mid: i64, pub new_session: Option<PreKeyKind> }
pub struct Outgoing { pub bundle: Bundle, pub copies: u8 }
pub struct Sent { pub lamport: u64, pub bundle_id: [u8; 32] }
pub struct InboxEntry { pub mid: i64, pub peer: NodeId, pub lamport: u64, pub sent_at: u64, pub received_at: u64, pub body: Zeroizing<Vec<u8>> }
pub enum InboxItem { Message(InboxEntry), Waiting { first: u64, last: u64 } }
pub const MAX_LAMPORT: u64 = 1 << 53;
pub const PROPHET_GAMMA_PER_HOUR: f64 = 0.98;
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
    pub fn sessions_with(&self, peer: &NodeId) -> Result<Vec<(i64, Session)>, StoreError>;
    pub fn create_session(&mut self, session: &Session, now: u64) -> Result<i64, StoreError>;
    pub fn prekey_pool(&self) -> Result<Option<PreKeyPool>, StoreError>;
    pub fn set_prekey_pool(&mut self, pool: &PreKeyPool) -> Result<(), StoreError>;
    pub fn update_prekeys<T, E: From<StoreError>>(&mut self, update: impl FnOnce(&mut PreKeyPool) -> Result<T, E>) -> Result<T, E>;
    /// Стан читається і записується всередині транзакції; помилка замикання скасовує все (ADR-0031).
    pub fn deliver<E: From<StoreError>>(&mut self, bundle: &Bundle, sid: i64, now: u64,
        open: impl FnOnce(&Session, &[u8]) -> Result<Delivered, E>) -> Result<Delivery, E>;
    /// Спершу пошук за `init_id`, потім пул.
    pub fn deliver_first<E: From<StoreError>>(&mut self, bundle: &Bundle, first: &FirstMessage, config: SessionConfig, now: u64,
        open: impl FnOnce(&Session, &[u8]) -> Result<Delivered, E>) -> Result<Delivery, E>;
    pub fn send<E: From<StoreError>>(&mut self, sid: i64, now: u64,
        seal: impl FnOnce(&mut Session, u64) -> Result<Outgoing, E>) -> Result<Sent, E>;
    /// Власний bundle без зміни сесії. `false`, якщо вже відомий або підтверджений.
    pub fn queue_own(&mut self, bundle: &Bundle, copies: u8, now: u64) -> Result<bool, StoreError>;
    pub fn inbox(&self, limit: u32) -> Result<Vec<InboxEntry>, StoreError>;
    /// Повідомлення за `lamport` і часом, а між ними дірки.
    pub fn conversation(&self, peer: &NodeId, limit: u32) -> Result<Vec<InboxItem>, StoreError>;
    pub fn take_inbox(&mut self, mid: i64) -> Result<bool, StoreError>;
    pub fn identity(&self) -> Result<Option<IdentityKeys>, StoreError>;
    pub fn set_identity(&mut self, keys: &IdentityKeys) -> Result<(), StoreError>;
    pub fn contacts(&self) -> Result<Vec<PreKeyBundle>, StoreError>;
    pub fn add_contact(&mut self, card: &PreKeyBundle, now: u64) -> Result<(), StoreError>;

    // PRoPHET: згасання за `now`; оновлення за зустрічі обчислює qrier-router (ADR-0032)
    pub fn prophet(&self, contact: &NodeId, gamma: f64, now: u64) -> Result<Option<f64>, StoreError>;
    /// Лише контакти зі списку спільних, вибірки всіх рядків немає.
    pub fn prophet_shared(&self, common: &[NodeId], gamma: f64, now: u64) -> Result<Vec<(NodeId, f64)>, StoreError>;
    pub fn set_prophet(&mut self, contact: &NodeId, p: f64, now: u64) -> Result<(), StoreError>;

    // Peer
    pub fn touch_peer(&mut self, label: &PeerLabel, now: u64) -> Result<(), StoreError>;
    pub fn peer_cursor(&self, label: &PeerLabel) -> Result<Option<Vec<u8>>, StoreError>;
    pub fn set_peer_cursor(&mut self, label: &PeerLabel, cursor: &[u8]) -> Result<(), StoreError>;

    pub fn sweep(&mut self, now: u64, budget: u32) -> Result<SweepResult, StoreError>;
    pub fn close(self, now: u64) -> Result<(), StoreError>;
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
| **Значення PRAGMA** | `tests/deniable.rs` | кожне значення §5 на відкритому сховищі, зокрема версії SQLCipher і OpenSSL; під час відкриття значення з позначкою теж читаються назад |
| **ACK** | `src/ack.rs` | ACK раніше за bundle; ACK видаляє варіант зі спільним `ack_commit`; варіант зі своїм зобов'язанням лишається; чужий секрет нічого не видаляє; нульове зобов'язання bundle `kind = ack` ніколи не збігається |
| **Час** | `src/sweep.rs` | TTL від `first_seen`, стеля С7, зворотний стрибок `now`, `sweep` за малого бюджету, 24 години peer |
| **Наскрізні** | `tests/flow.rs` | сесія + bundle + сховище: два `FirstMessage` на один pre-key, запасний ключ, повторний `Initiation` до пула, доставка з ACK і варіантами, надсилання після повторного відкриття, спільний `ack_secret`; порядок `inbox`, старіше після новішого, дірки, рівні лічильники; згасання PRoPHET і обмін лише за списком |

**Модельний тест (обов'язковий, рішення власника)** `tests/model.rs` замінює fuzz-ціль. `proptest` породжує послідовність операцій, а кожна операція виконується і в сховищі, і в еталонній моделі в пам'яті:

| Операція | Модель |
| --- | --- |
| прийом чужого bundle від одного з кількох peer, зокрема варіант зі спільним `ack_commit` | `HashMap`, той самий порядок витіснення |
| повідомлення співрозмовника у довільному порядку: прийом, доставка, повтор | видалення всіх збігів, `acked`, власний ACK, `seen`, `inbox`, лічильник, дірки по одному значенню, а чи вдасться розшифрування передбачає модель |
| власне надсилання через сесію, забирання з `inbox`, запис оцінки PRoPHET | лічильник, власний bundle; порядок показу; згасання |
| ACK, зокрема раніше за bundle | видалення всіх збігів |
| власне надсилання | `origin = 1` |
| витіснення заповненням до межі | наслідок прийому |
| просування часу, `sweep` | прострочені |
| **падіння посеред транзакції:** дочірній процес виконує випадкову операцію й викликає `abort` у випадковій точці; далі повторне відкриття | модель не змінюється |
| закриття й повторне відкриття | модель не змінюється |

Інваріанти перевіряються після кожного кроку:

- квота чужих і квота peer ніколи не перевищені;
- власні невидані не витіснені до ACK або TTL;
- після `acked` тіла немає і bundle не приймається знову; після доставки запис за `ack_commit` є, поки не сплив;
- порядок розмови й дірки збігаються з моделлю; обмін оцінками не віддає контактів поза списком;
- `seen` не забуває в межах 30 діб, якщо не досягнуто межі рядків;
- стан після `abort` дорівнює стану до транзакції;
- `usage` і `held_bytes` дорівнюють `SUM`, `integrity_check` дає `ok`, довжина файлу незмінна.

**Чого не перевіряє тест падіння.** `abort` і `kill -9` не моделюють втрати живлення: те, що записано в кеш ОС, лишається. Стійкість до втрати живлення спирається на fsync і гарантії SQLite [Ref 48]; для симуляції потрібен власний VFS, тобто `unsafe` і окрема робота. Я її не пропоную, а в документації буде записано, що це не перевірено.

**`secure_delete` не перевіряється прямо:** без ключа файл не читається, а логічний експорт не містить вільних сторінок. Тест звіряє лише значення PRAGMA, і це обмеження буде записано.

**Бенчмарк** `examples/bench_reconcile.rs`, запуск `just bench-store`, лише `std::time::Instant`. Дані й методика в `research/store-reconcile.md` і `research/data/store-reconcile-*.tsv`:

- параметри: 1 000, 10 000 і 50 000 bundle; класи 70/20/8/2 % для 1/4/16/64 KiB, як у спайку; seed, коміт, образ і хост у файлі даних;
- вимірювання (медіана, p95; 100 повторів, де придатно): обхід `for_each_relay`, холодний і теплий; обхід `for_each_tag`; `summary`; `accept` одного та пакетів 16 і 64 під квотою, щоб витіснення працювало; `apply_ack`; відкриття; `sweep`; байти на рядок `seen` і `acked` для С10;
- база порівняння зі спайка на 10 000 рядків: відсортований обхід 1,9 мс холодний разом із відкриттям, 0,7 мс теплий, вибір для витіснення 0,013 мс, пошук `ack_commit` 0,02 мс;
- телефон не вимірюється; це буде записано в документі.

**Мутації.** `research/mutation/run.sh` отримує крейт: порядок витіснення, кожна межа квоти, стеля TTL, пропуск кожного кроку транзакції, `origin` в індексі, значення PRAGMA. Виконано: 109 мутацій, усі виявлено, відповідність цьому переліку наведено в [mutation-testing.md](research/mutation-testing.md#qrier-store). Умова `origin = 0` мутується в запитах, а не в самому індексі: текст схеми звіряється побайтово.

**Fuzz-цілей немає за рішенням власника.** Крейт не містить нового парсера недовірених даних: файл бази автентифікований HMAC, а `from_bytes` усього, що читається, уже фаззовані в `qrier-crypto` і `qrier-bundle`. Їхню роль виконує модельний тест.

## 13. Порядок реалізації

Кожен пункт є окремими комітами зі зміною документації, після зеленого `just check`. Зупинки визначив власник.

1. `deny.toml`, образ, `rusqlite` окремим комітом з обґрунтуванням, каркас крейта, `error`.
2. `conn`, `schema`, міграції, фікстури, `tests/migrate.rs`.
3. `profile`: два файли, імена, хвіст, `prepare_duress`, `wipe`, `tests/deniable.rs`.
4. `accept`, витіснення, `peers`, `ack`, `sweep`, `relay`, `tests/evict.rs`, `tests/crash.rs` і `tests/model.rs` для цих операцій. **Зупинка 1: схема, міграції, таблиці bundle із квотою і витісненням.**
5. `session`, pre-key, `inbox`, `identity`, `contacts`, `prophet`, доставка, надсилання, розширення `tests/crash.rs` і `tests/model.rs`, `tests/flow.rs`, бенчмарк, `research/store-reconcile.md`, `just ci`, `just build-repro` (рішення власника: до зупинки 2, а не перед PR). **Зупинка 2: сесії, pre-key, inbox, prophet.**
6. Мутації в наборі `research/mutation`, покриття, `overview.md`, `glossary.md`, `docs/pr-qrier-store.md`. **Зупинка 3: перед PR.** Виконано, опис у [pr-qrier-store.md](pr-qrier-store.md).

Вимоги до інших планів, що з'являться після рішень: `plan-sync.md` (`peer_has_room` до PoW, `PeerLabel`, обмеження `dest_tag`), `plan-core.md` (порядок `wipe` і pepper, наповнення decoy, попередження про повний файл).

## 14. ADR, що виникнуть

ADR-0024: SQLCipher, OpenSSL, підстави довіри і параметри файлу. ADR-0025: однаковий розмір файлів профілів (С1, С2, С4). ADR-0026: ім'я файлу з ключа (С3). ADR-0027: квоти й витіснення за peer (С5, С6, С10). ADR-0028: стеля життя bundle (С7). ADR-0029: журнал і стійкість (С8, С11). ADR-0030: склад схеми версії 1 і таблиці поза етапом (С9). ADR-0031: транзакції сесій і порядок `inbox`. ADR-0032: оцінки PRoPHET у сховищі. ADR-0033: спільна межа `seen` і `acked`. ADR-0034: десять хеш-функцій у фільтрі адресата (стосується `plan-sync.md`, виникло з бенчмарка цього крейта).

## 15. Відомі обмеження після завершення

- Заперечуваність файлів обмежена загрозами §7.6, насамперед порівнянням знімків.
- Пряма секретність ratchet на рівні сховища неповна: попередній стан сесії лишається у `-wal` до контрольної точки, а на флеш-пам'яті й після неї. Читання потребує ключа профілю, тобто він має значення лише після примусу або компрометації ключа. Те саме стосується старого пула pre-key.
- Очищення пам'яті SQLCipher (`cipher_memory_security`) і `secure_delete` не перевірено прямо, а прийнято за документацією [Ref 50], [Ref 51].
- Втрату живлення не змодельовано (§12).
- Захист від варіантів bundle обмежує шкоду, але не усуває її, а ротація `ephemeral_id` кожні 15 хвилин дозволяє обійти облік за peer (ADR-0019). Ефективність виміряє симулятор.
- Стеля С7 залежить від годинника вузла: вузол, що поспішає понад 30 діб, відхилятиме чесні bundle.
- Власні дані обмежені `S`, а `Full` відмовляє в надсиланні. Вимірювань реального обсягу власних даних поки немає.
- Числа є настільними, поведінку на телефоні не вимірювали.
- Значення `lamport` і час задає співрозмовник. Він може показати фальшиву дірку чи зупинити надсилання лише у власній розмові (ADR-0031).
- SQLCipher і OpenSSL не проходили перевірки в межах проєкту, підписи Zetetic не перевіряються, а `rusqlite` закріплено на версії зі старішим SQLCipher (ADR-0024). Відтворюваність збірки залежить від сталого шляху (§2).

## 16. Пріоритет етапу 1: повторне застосування доказів ACK

Знахідка симулятора на зупинці С-Б ([simulation.md](research/simulation.md#с-б-що-росте-зі-сховищем), [integration-findings.md](research/integration-findings.md), №5): `apply_in` займає близько 83 % вартості зустрічі на 7-й добі прогону 10 вузлів, бо `apply_acks` застосовує кожен отриманий доказ заново, навіть уже відомий. Вартість зустрічі росте з кількістю рядків `acked` до межі лінка (255 на BLE, 4 080 на `High`), а не з кількістю bundle. Причина не має вигляду O(bundle × сесій), але власник підтвердив виправлення пріоритетом етапу 1 (2026-11-08). На етапі 0 код не змінюється.

**Стан (2026-11-10, гілка `perf-sim`):** п. 1 зроблено ([ADR-0067](decisions/ADR-0067-known-ack-proofs.md)), обрізання лишилося на кожен доказ — раз на пакет воно змінювало б стан за межі рядків (п. 3 відхилено з цієї причини); п. 2 не зроблено — `prepare_cached` потребує нової залежності `hashlink` (фіча `cache` у `rusqlite`); п. 4 для симулятора — [ADR-0068](decisions/ADR-0068-simulator-memory-security-and-workers.md), для продукту не змінювалось.

Що зробити (кожен пункт окремо вимірюється тим самим профільним прогоном):

1. **Відомий доказ не застосовується (очевидний кандидат, вказівка власника).** Перед SQL пакет доказів звіряється з `acked` одним індексованим запитом на весь пакет (`ack_commit IN (…)` за первинним ключем); відомі відсікаються, і для них хіба що продовжується `until`, без пошуку bundle, закриття передач і `trim_tombstones`. Інваріант «стан після `apply_acks` той самий, що після застосування по одному» (тест `apply_acks_ends_in_the_same_state_as_applying_one_by_one`) лишається.
2. **Підготовлені запити.** `prepare_cached` для запитів `apply_in` і `handoff::confirm_in`: зараз 16 % часу профілю йде на розбір SQL.
3. **`trim_tombstones` один раз на пакет**, а не на кожен доказ.
4. **Вартість `cipher_memory_security`.** `mlock` і `munlock` на кожне виділення дають близько двох третин часу `apply_in`. Це властивість безпеки (ADR-0029), тому рішення за власником: виміряти на телефоні, порівняти з `PRAGMA cipher_memory_security = OFF` лише як вимір, без зміни типового значення.

Відповідний пункт протоколу (не надсилати докази, які співрозмовник уже має) — у [plan-sync.md](plan-sync.md) §20.

**Термін перегляду RUSTSEC-2026-0459: 2027-02-01** (запис за вказівкою власника, 2026-11-09; продовжено з 2026-12-31 рішенням власника 2026-11-13, ADR-0066). Виняток у `deny.toml` тимчасовий ([ADR-0066](decisions/ADR-0066-rustsec-2026-0459-ignore.md)): SQLCipher у збірці містить SQLite < 3.54, а виправленої збірки SQLCipher немає. Після цієї дати `just deny` червоніє сам (рядок `review-by` у `deny.toml`). До терміну перевірити, чи `libsqlite3-sys` або `sqlcipher-src` уже містять SQLCipher на SQLite ≥ 3.54; якщо так — оновлення окремим рішенням за ADR-0024 і зняття винятку тим самим комітом; якщо ні — новий термін лише за рішенням власника.
