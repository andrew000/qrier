-- ---- 2026-11-26: знахідка №25, повторне використання картки (рішення власника, ADR-0102 ревізія 2, ADR-0104) ----
-- Повторно надіслані власні повідомлення. Коли картку контакта оновлено, а сесії з ним лишились без відповіді
-- на іншій картці, qrier-core починає нову сесію й надсилає в ній заново ще не доставлені записи історії: запис
-- `outbox` отримує новий `bundle_id`, а попередній лягає сюди. ACK будь-якого з них позначає запис доставленим:
-- перший лист міг просто запізнитися й дійти.
CREATE TABLE outbox_resent (
    bundle_id BLOB    PRIMARY KEY CHECK (length(bundle_id) = 32),
    oid       INTEGER NOT NULL REFERENCES outbox (oid) ON DELETE CASCADE
) STRICT, WITHOUT ROWID;

-- Хтось інший написав за вже погашеною карткою, і розшифрувати нічим: вузол сповіщає про це один раз на картку,
-- скільки б таких листів не прийшло.
ALTER TABLE own_cards ADD COLUMN reuse_noticed INTEGER NOT NULL DEFAULT 0 CHECK (reuse_noticed IN (0, 1));
