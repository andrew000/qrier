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
