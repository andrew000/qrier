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
