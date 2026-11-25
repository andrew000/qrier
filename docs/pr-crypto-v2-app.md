# PR: crypto-v2-app — відбиток із дванадцяти слів

Четверта гілка заміни криптографії (рішення власника 2026-11-25, питання 4 і 10 дослідження; [research/crypto-v2.md](research/crypto-v2.md) §3). Початок: вершина `crypto-v2-wire`.

## Залежності

Нових немає.

## Що змінено

- **Відбиток** (`qrier-core::fingerprint`, ADR-0075):
  - 12 слів BIP-39 = перші 132 біти `Argon2id(node_id, "qrier 2026-11-25 fingerprint v1", 64 МіБ, t = 3, p = 1)`; параметри — одна стала `FINGERPRINT_PARAMS`, остаточні за виміром власника (127 мс S21 Ultra, 110 мс S25 Ultra);
  - `Fingerprint::from_bits`, `to_bits`, `parse`, `words`; `compute` — одне обчислення за раз на процес і пам'ять останнього; `compute_latest` — для запитів, без черги;
  - `Fingerprint::of` і `matches` прибрано: дешевого відбитка більше немає.
- **Збережені відбитки** (`qrier-store`): таблиця `fingerprints` (`node_id` → 17 байтів) у базовій схемі 8, `Store::fingerprint`, `set_fingerprint`; відхилення запиту видаляє рядок.
- **Де рахується:**
  - свій — `profile::create` (і заміна другого профілю), разом з ідентичністю; `Core::my_fingerprint` бере зі сховища, а профіль без нього (тестовий) отримує його при першому виклику;
  - контакта — `Core::fingerprint(NodeId)` (окремий потік) для екрана звірки; `add_verified_contact` записує той самий відбиток без повторного Argon2id;
  - запиту — лише `Core::request_fingerprint` при відкритті; при прийнятті переходить до контакта.
- **CLI:** `fingerprint <node_id>` рахує; `fingerprint <профіль> <секрети>` — свій зі сховища; `add-contact` записує відбиток; `requests` показує лише збережений (або `-`).
- **FFI:** `inspectCard` повертає відбиток уже порахованим; `contacts`/`requests` — збережений (порожній список — ще немає); новий `requestFingerprint(node)`.
- **Десктоп:** відбиток трьома рядками по чотири слова; відкриття запиту без відбитка просить його (`Effect::LoadRequestFingerprint`), до того «Рахуємо відбиток…», у переліку — «Невідомий відправник».
- **Android:** `FingerprintCard` — сітка 4 × 3; екран запиту рахує відбиток під час читання даних екрана; заглушка з «Рахуємо відбиток…»; у переліку — «Невідомий відправник»; тексти «дванадцять слів».
- **Вектори:** `qrier-core/tests/vectors/fingerprint-v1.tsv` (4 `node_id`, вихід Argon2id, слова; слова звірено незалежно Python-скриптом); `qrier-crypto/tests/vectors/qrier-tagged-hash-v1.json` (9 випадків, пораховано Python `hashlib`). README векторів `qrier-crypto` оновлено (зовнішні X-Wing, RFC 5869, RFC 4231, cacophony SHA256; без BLAKE3 і PoW).
- **Макети** `03`, `08`, `09`, `21` замінено з архіву `qrier-design-12words.zip` (SHA-256 `d56d6996…c7179` збігся); знімки десктопа й Android перезнято.

## Документи

ADR-0075 (переписано: рішення, де рахується, таблиця вартості 2^132 / 2^66 Argon2id, BLAKE2b всередині Argon2id, посилання на дані телефонів; редакція 2026-11-10 — історія), ADR-0085 (рядок `RequestInfo`), `protocol/crypto.md` (формула й вектор відбитка; розділ PoW — «прибрано»), `ARCHITECTURE.md` (Node ID, звірка, таблиця загроз: підміна картки, запити як навантаження), `product.md` («дванадцять слів»), `plan-qr-cards.md` (картка 7 926 / файл 7 937 байтів, k = 13; маска фонтанного коду — HMAC-SHA-256, п. 1.6; ідентифікатор серії — тегований SHA-256), `research/crypto-v2.md` §4.2 (рішення 7: без повідомлень про попередню версію), `design/README.md`, `glossary.md`, `overview.md`, `android-app.md`, `acceptance-stage2.md`, `ui/README.md`, `crates/qrier-{core,store,ffi,cli,desktop}.md`.

## Тести

- `qrier-core`: розташування бітів, межі, `to_bits` ↔ `from_bits`, розбір; `compute` = Argon2id; KAT `tests/fingerprint.rs`; `api.rs` (свій зі сховища, контакт зі збереженим відбитком), `requests.rs` (запит без відбитка до відкриття, відкриття рахує й записує, прийнятий контакт бере той самий).
- `qrier-store`: збереження й заміна, відхилення видаляє рядок.
- `qrier-crypto`: `kat_hash.rs`.
- `qrier-desktop`: `opening_a_request_without_a_fingerprint_asks_for_it`, назви без відбитка, три рядки по чотири.
- Android: `opening a request asks for its fingerprint and the list does not`; прив'язки — 12 слів.

`just check`, `just ffi-test`, `just android-check` — зелені.

## Що лишилось

- `crypto-v2-sim`: `qrier-sim` без BLAKE3, S1.
- Перевірки перед злиттям (повні мутації, fuzz, `test-windows`, відтворюваність).
