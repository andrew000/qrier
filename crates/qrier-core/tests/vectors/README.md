# Вектори `qrier-core`

`fingerprint-v1.tsv` — відбиток `node_id` (ADR-0075): `node_id`, вихід Argon2id із чинними параметрами (64 МіБ, t = 3, p = 1, 17 байтів, сіль `qrier 2026-11-25 fingerprint v1`) і дванадцять слів BIP-39. Створює [`examples/gen_fingerprint_kats.rs`](../../examples/gen_fingerprint_kats.rs) (`cargo run --release -p qrier-core --example gen_fingerprint_kats`).

- **Слова** звірено незалежно від коду крейта (2026-11-25): окремий скрипт на Python брав біти з файла й список `data/bip39-english.txt` і рахував 12 індексів по 11 бітів від старшого — усі чотири рядки збіглися.
- **Біти Argon2id** незалежно не перераховано: на хості немає іншої реалізації Argon2. Саму залежність `argon2` перевіряє вектор RFC 9106 §5.3 у `qrier-crypto` (`tests/kat_argon2.rs`); ці вектори фіксують параметри й сіль.

Перевіряє `tests/fingerprint.rs`. Правило змін — як для KAT `qrier-crypto`: інша сіль чи параметри — новий файл і запис в ADR-0075.
