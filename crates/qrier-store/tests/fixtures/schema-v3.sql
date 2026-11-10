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
