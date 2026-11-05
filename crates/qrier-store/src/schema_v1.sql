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
