-- Базова схема версії 8 (заміна криптографії, рішення власника 2026-11-25): профілі попередніх версій не
-- відкриваються, тож кроки 1–7 зведено в один крок без зміни тексту. База з `user_version` від 1 до 7 — помилка
-- (`StoreError::Corrupt`): до неї й так не дійти, бо файл PIN-слотів старої версії не відкривається жодним PIN.
-- ---- колишній крок 1 ----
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
    seed BLOB NOT NULL CHECK (length(seed) = 128)                    -- IdentityKeys::to_seed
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

-- ---- колишній крок 2 ----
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

-- ---- колишній крок 3 ----
-- Історія власних повідомлень (ADR-0071, рішення власника 2026-11-10). Власний текст сховище в bundle не
-- тримає (вимога 14 docs/plan-core.md), тому qrier-core просить записати його тут у тій самій транзакції,
-- що й надсилання. Частка S обмежена (OUTBOX_PERCENT): понад неї видаляються найстаріші, спершу доставлені.
CREATE TABLE outbox (
    oid          INTEGER PRIMARY KEY,
    peer         BLOB    NOT NULL CHECK (length(peer) = 32),
    bundle_id    BLOB    NOT NULL UNIQUE CHECK (length(bundle_id) = 32),
    lamport      INTEGER NOT NULL CHECK (lamport >= 1),
    sent_at      INTEGER NOT NULL,
    body         BLOB    NOT NULL,
    delivered_at INTEGER                                                 -- NULL до ACK
) STRICT;
CREATE INDEX outbox_order ON outbox (peer, lamport, oid);

-- Позначки контакта (ADR-0071): картками обмінялися взаємно, відбиток звірено, від контакта вже
-- прийшло повідомлення. Від них залежить форма першого повідомлення (вимога 24 docs/plan-core.md).
CREATE TABLE contact_marks (
    node_id  BLOB    PRIMARY KEY CHECK (length(node_id) = 32),
    mutual   INTEGER NOT NULL CHECK (mutual IN (0, 1)),
    verified INTEGER NOT NULL CHECK (verified IN (0, 1)),
    heard    INTEGER NOT NULL CHECK (heard IN (0, 1))
) STRICT, WITHOUT ROWID;

-- ---- колишній крок 4 ----
-- Момент створення профілю (рішення власника 2026-11-10, ADR-0077). Обом файлам профілю й файлу слотів
-- ставиться цей час, а не поточний: поточний видавав би момент останнього використання. Рядок пише
-- перше відкриття після міграції: час зміни файлу до відкриття, тобто момент створення для нового
-- профілю й час останнього закриття для старого. Далі значення не змінюється.
CREATE TABLE profile_meta (
    id         INTEGER PRIMARY KEY CHECK (id = 1),
    created_at INTEGER NOT NULL
) STRICT;

-- ---- колишній крок 5 ----
-- Локальна мітка контакта й налаштування профілю (гілка ui, відповіді власника 4 і 7 до docs/plan-ui.md,
-- ADR-0078). Мітку дає сам користувач; вона лежить лише в зашифрованій базі, як усе інше про контакт, тож
-- decoy має власні мітки. Пасивний режим теж тут: сам факт пасивного режиму чутливий.
CREATE TABLE contact_labels (
    node_id BLOB PRIMARY KEY CHECK (length(node_id) = 32),
    label   TEXT NOT NULL CHECK (length(label) BETWEEN 1 AND 64)
) STRICT, WITHOUT ROWID;

CREATE TABLE profile_settings (
    id      INTEGER PRIMARY KEY CHECK (id = 1),
    passive INTEGER NOT NULL CHECK (passive IN (0, 1))
) STRICT;

-- ---- колишній крок 6 ----
-- Запити від незнайомих (рішення власника 2026-11-12, ADR-0085). Окремої таблиці запитів немає: запит — це
-- співрозмовник з отриманими повідомленнями, якого немає ні в contacts, ні в accepted. Тому профілі, створені до
-- цієї схеми, теж показують свої запити.
-- Прийнятий запит — контакт без картки: відправник надіслав лише ідентичність у першому повідомленні.
CREATE TABLE accepted (
    node_id     BLOB PRIMARY KEY CHECK (length(node_id) = 32),
    accepted_at INTEGER NOT NULL
) STRICT, WITHOUT ROWID;

-- Відхилені відправники: їхні наступні повідомлення не зберігаються й не підтверджуються ACK. Рядків не більше
-- DECLINED_MAX; понад межу витісняється найдавніше відхилення. Картка, додана вручну, знімає відхилення.
CREATE TABLE declined (
    node_id     BLOB PRIMARY KEY CHECK (length(node_id) = 32),
    declined_at INTEGER NOT NULL
) STRICT, WITHOUT ROWID;
CREATE INDEX declined_order ON declined (declined_at, node_id);

-- ---- колишній крок 7 ----
-- Одноразові картки (рішення власника 2026-11-15 і 2026-11-25, ADR-0102). Кожна видана картка має свій номер, з
-- якого вузол виводить її ключ першого контакту, і свій одноразовий pre-key. Самих ключів тут немає: їх виводять
-- із секрету карток профілю, що живе поза сховищем.
-- `peer` — хто вже написав за цією карткою (її pre-key витрачено), `sid` — сесія, яку створило його перше
-- повідомлення: картку тримають, доки за тегами саме цієї сесії не прийде повідомлення або не мине строк.
-- Сесія, а не відправник: за одночасного початку (ADR-0007) у співрозмовника дві сесії, і відповідь в одній
-- не означає, що в другій він уже перейшов на теги сесії. Непогашених (без `peer`) — не більше межі вузла;
-- понад неї витісняється найдавніша.
-- Одна таблиця без індексу: файл профілю сталої довжини, і кожна таблиця чи індекс бере свою сторінку; карток
-- десятки, тож перегляд таблиці дешевший за сторінку індексу.
CREATE TABLE own_cards (
    idx        INTEGER PRIMARY KEY CHECK (idx >= 0),
    prekey_id  BLOB NOT NULL CHECK (length(prekey_id) = 8),
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    peer       BLOB CHECK (peer IS NULL OR length(peer) = 32),
    sid        INTEGER CHECK ((sid IS NULL) = (peer IS NULL))
) STRICT;

-- Наступний номер картки. Номер ніколи не повторюється, навіть після витіснення чи прибирання: інакше нова картка
-- отримала б ключ уже виданої. Стовпець, а не таблиця: нової сторінки не потрібно.
ALTER TABLE profile_meta ADD COLUMN next_card INTEGER NOT NULL DEFAULT 0 CHECK (next_card >= 0);

-- ---- 2026-11-25: відбитки (рішення власника, ADR-0075) ----
-- Відбиток із дванадцяти слів — Argon2id від `node_id` (64 МіБ, близько 0,1 с), тому рахується раз і лежить тут:
-- свій — при створенні профілю, контакта — коли картку прочитано й додано, запиту — коли людина його відкрила.
-- 132 біти в 17 байтах. Значення — функція лише `node_id`, тож повторно не перевіряється. Рядок відхиленого
-- запиту видаляється разом із ним.
CREATE TABLE fingerprints (
    node_id BLOB PRIMARY KEY CHECK (length(node_id) = 32),
    bits    BLOB NOT NULL CHECK (length(bits) = 17)
) STRICT, WITHOUT ROWID;
