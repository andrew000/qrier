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
