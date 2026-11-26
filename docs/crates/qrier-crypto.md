# `qrier-crypto`

## Призначення

Криптографічне ядро: гібридні постквантові примітиви, з яких будуються сесії, групи й захист профілів. Специфікація конструкцій міститься в [protocol/crypto.md](../protocol/crypto.md), повний дизайн у [plan-crypto.md](../plan-crypto.md).

**Стан:** реалізовано `kdf`, `hash`, `aead`, `xwing`, `kem`, `sig`, `identity`, `prekey`, `session`, `ratchet`, `tags`, `sender_keys`, `pow`, `pin_slots`, `noise`, `fingerprint`. З 2026-11-25 (рішення власника) — X-Wing замість власного комбайнера, SHA-256/HKDF/HMAC замість BLAKE3, Noise на SHA-256 з власним резолвером, окремі ключі X25519 автентифікації; формати попередніх версій не читаються ([research/crypto-v2.md](../research/crypto-v2.md)).

## Межі

- Без файлового вводу-виводу, годинника, мережі, async і сховища. Час передає викликач, випадковість надходить через параметр `rng`, а збереження стану виконує викликач.
- Не залежить від tokio і `qrier-store` (`AGENTS.md` §2).
- Не залежить від формату bundle: `qrier-bundle` використовує цей крейт, а не навпаки.

## Публічний API

| Модуль | Типи і функції |
| --- | --- |
| `xwing` | X-Wing: `HybridKemSecretKey` (зерно 32), `HybridKemPublicKey` (1216), `HybridCiphertext` (1120), `SharedSecret`; `check_x25519_public` — канонічність і малий порядок чужого ключа X25519; декапсуляція лише `DecapsulationKeyRejectNonContrib` |
| `kem` | `AuthKemPublicKey` (1248: X-Wing ‖ ключ X25519 автентифікації), `AuthKemSecretKey` (зерно 64) — ключі ідентичності й pre-key |
| `sig` | `HybridSignature`, `HybridVerifyingKey`, `SigDomain` |
| `identity` | `IdentityKeys`, `IdentityPublic`, `NodeId` |
| `prekey` | `PreKeyPool` (`generate_one_time`, `has_one_time`, `discard_one_time`; одноразові секрети — у `Box`, щоб вузли `BTreeMap` не тримали байтів ключа, знахідка №24), `PreKeyBundle` (версія 3: `create` з ключем першого контакту й ключем `route_hint`, `LEN` = 7926, `VERSION`; картки версій 1 і 2 не розбираються; ADR-0102), `VerifiedPreKeyBundle` (`first_contact_tag_key`, `route_hint_key`, `prekey_kind`), `ContactCommitment`, `PreKeyPublic`, `PreKeyId` (`from_bytes`), `PreKeyKind`. `SigDomain::PreKeyBundle` — домен підпису картки версії 3 (значення 5) |
| `session` | `Session`, `FirstMessage`, `Responded`, `SenderForm` |
| `ratchet` | `SessionConfig`, `MAX_KEM_EVERY_K`, `SKIPPED_KEY_TTL_SECONDS` |
| `sender_keys` | `SenderKeyChain`, `SenderKeyDistribution`, `SenderKeyReceiver`, `chain_id_of` |
| `tags` | `TagKey`, `Epoch`, `DestTag`, `RouteHint`, `AckSecret`, `AckCommit` |
| `pow` | `PowParams`, `pow_solve`, `pow_verify` |
| `pin_slots` | `SlotFile` (`create`, `from_bytes`, `unlock`, `replace_peer`, `set_nuke`, `change_pin`), `SlotParams`, `SlotKind` (`Profile`, `Nuke`), `Unlocked` (`kind`, `slot`, `profile_key`, `claim`), `ProfileKey`, `CLAIM_LEN`; версія файлу 2 (ADR-0098) |
| `noise` | `NoiseHandshake`, `NoiseTransport`, `LinkKey`, `NoisePrologue`, `InitiatorPattern`, `ResponderPattern` |
| `kdf` | `derive_key` |
| `hash` | `tagged(tag, parts)` — SHA-256 із міткою в стилі BIP-340: `SHA-256(SHA-256(tag) ‖ SHA-256(tag) ‖ m)` (`sha2` 0.11.1, рішення власника 2026-11-25) |
| `fingerprint` | `fingerprint_bits`, `fingerprint_bits_with`, `FingerprintParams`, `FINGERPRINT_PARAMS` (64 МіБ, t = 3, p = 1 — остаточні за виміром власника на S21 і S25, `research/data/fingerprint-bench-phones-20261125.txt`), `FINGERPRINT_BITS` (132), `FINGERPRINT_LEN` (17), `FINGERPRINT_SALT`: Argon2id від `node_id` для відбитка з дванадцяти слів (`research/crypto-v2.md`, розділ 3) |
| `aead` | `seal`, `open`, `xseal`, `xopen` |
| корінь | `CryptoError` і реекспорт основних типів |

Повні сигнатури наведено в rustdoc: `docker compose run --rm dev just doc`.

## Інваріанти

- `#![forbid(unsafe_code)]`, `#![deny(missing_docs)]`.
- Секретні типи не реалізують `Clone`, що перевіряють `compile_fail`-доктести. `Debug` не виводить вмісту. Секрети зберігаються лише у формі зерна і очищаються при знищенні (`zeroize`).
- У гібридному KEM обидва компоненти обчислюються завжди, а перевірка нульового секрету виконується після них. Запасного шляху на рівні типів немає.
- У гібридному підписі обидва компоненти перевіряються завжди, успіх лише за обох.
- Під час розбору немає виділення пам'яті за довжиною з недовірених даних: довжини перевіряються до виділення.
- Операції ratchet атомарні: стан змінюється лише після успішного AEAD.
- `Session::respond` не змінює пул до успішного AEAD і не витрачає другий pre-key на той самий `init_id`; `K` понад політику відповідача дає `Policy` без змін.
- Приватний ключ X25519 ratchet є в стані лише від кроку надсилання до наступного кроку отримання.
- Необов'язкові ключі ratchet (`send_header`, `recv_header`, `send_chain`, `recv_chain`, `dh_secret`), зерно X-Wing PQ-кроку і `Session::pending` — `Option<Box<…>>`, а не `Option<Zeroizing<…>>`: у `None` без `Box` 32 неініційовані байти, куди переміщення `Session` копіює рештки стека, і вони потрапляли в буфери купи без затирання (ADR-0093).
- Файл PIN-слотів має сталий розмір 874 байти; кожна спроба виконує одне обчислення Argon2id і рівно 8 спроб AEAD. Параметри Argon2id поза межами відхиляються до будь-якого обчислення. Pepper обов'язковий на рівні типів.
- Обидва профільні записи мають вид `Profile` і ті самі поля; позиції трьох записів задаються під час створення й не змінюються. `replace_peer` і `set_nuke` змінюють рівно один запис і роблять ту саму роботу з будь-якого профілю; `change_pin` переписує лише власний запис. Сесія `Nuke`, застаріла чи з іншого файлу — `SlotDenied` (ADR-0098).
- Файл іншої версії розбирається, розблокування робить ту саму роботу, але відповідь завжди `WrongPin`.

## Формати даних

Описано в [protocol/crypto.md](../protocol/crypto.md).

## Тести

```bash
docker compose run --rm dev just test
```

| Вид | Файли | Що перевіряється |
| --- | --- | --- |
| Зовнішні вектори | `tests/kat_mlkem.rs` | ACVP ML-KEM-768 [Ref 39]: генерація, інкапсуляція, декапсуляція, зокрема неявне відхилення, перевірки ключів (80 випадків) |
| | `tests/kat_mldsa.rs` | ACVP ML-DSA-65 [Ref 39]: генерація, підпис, перевірка, режим pure (115 випадків) |
| | `tests/kat_ed25519.rs`, `tests/kat_x25519.rs` | RFC 8032 §7.1 [Ref 7], RFC 7748 §5.2, §6.1 [Ref 8], точки малого порядку |
| | `tests/kat_aead.rs` | RFC 8439 [Ref 9], XChaCha [Ref 42] |
| | `tests/kat_xwing.rs` | X-Wing: 16 векторів (draft-11 [Ref 127] — 3, concrete-hybrid-kems-04 [Ref 128] — 10, крейт — 3); 14 кодувань X25519 малого порядку з обох боків, неканонічні кодування, перевірка модуля ML-KEM |
| | `tests/kat_hmac_hkdf.rs` | HMAC-SHA-256 — RFC 4231 [Ref 131] (7), HKDF-SHA-256 — RFC 5869 [Ref 129] (3) |
| | `tests/kat_argon2.rs` | RFC 9106 §5.3 [Ref 10] |
| | `src/noise.rs` | cacophony [Ref 40]: `Noise_XX_…_SHA256` та `Noise_IK_…_SHA256` на власному резолвері, усі повідомлення рукостискання і транспорту, хеш рукостискання |
| Власні KAT | `tests/kat_qrier.rs` | фіксація формату комбайнера, підпису, Node ID, картки, зобов'язання, початку сесії, перших кроків ratchet, тегів, `ack_commit`, Sender Keys, PoW і файлу PIN-слотів |
| DTN-сценарії | `tests/scenarios.rs` | переставлення, дублікати, втрати перших повідомлень, довгі розриви, одночасне надсилання, ліміти, збереження стану, копія стану, теги за фазами сесії, модель на `proptest` для K = 1, 2, 4, 8 |
| Модульні | `src/*.rs` | кругові тести, підміна кожного компонента, перенесення компонентів підпису між ключами, вплив кожного входу комбайнера, неявне відхилення до AEAD, підробка учасником групи з ключем ланцюга, межі складності PoW, лічильники спроб AEAD і викликів Argon2 у файлі слотів, вигляд файлів з 1 і 8 записами, розбір без паніки (`proptest`) |

Джерела векторів описано в [`tests/vectors/README.md`](../../crates/qrier-crypto/tests/vectors/README.md).

### Фаззинг

Цілі лежать у [`fuzz/`](../../fuzz), запуск: `docker compose run --rm dev just fuzz <ціль> <секунд>`. Результати прогонів наведено в [pr-qrier-crypto.md](../pr-qrier-crypto.md).

| Ціль | Вхід | Інваріант |
| --- | --- | --- |
| `crypto_kem_parse` | ключі й ciphertext KEM, декапсуляція, інкапсуляція | без паніки, кругове кодування |
| `crypto_identity_parse` | ідентичність і гібридний підпис | перевірку проходять лише незмінені ключ і підпис |
| `crypto_prekey_parse` | картка, зобов'язання, пул | перевірку проходить лише незмінена картка |
| `crypto_session_state` | стан сесії, `FirstMessage::open`, `Session::respond` | без паніки, кругове кодування, невдача не змінює пул |
| `crypto_ratchet_decrypt` | довільний пакет і заголовок зловмисного співрозмовника | без паніки, помилка не змінює стану |
| `crypto_ratchet_model` | дії двох сторін: надсилання, доставка, підміна, збереження | усе доставлене збігається, помилка не змінює стану |
| `crypto_sender_key` | розсилка, стан, пакет, зловмисний власник ланцюга | без паніки, помилка не змінює стану |
| `crypto_slot_file` | файл PIN-слотів, `unlock`, `set_slot`, `change_pin` | змінений власний запис не відкривається, незмінений відкривається завжди |
| `crypto_noise_read` | кожен крок рукостискання XX та IK, транспорт, rekey | без паніки, змінене транспортне повідомлення не приймається |

`cfg(fuzzing)` знижує межі Argon2 і додає `Session::fuzz_seal_header`, щоб ціль могла діяти як зловмисний співрозмовник. Криптографічні перевірки не вимикаються.

`just check` збирає всі цілі. Мінімізований корпус лежить у `fuzz/corpus/`, а покриття вимірює `just fuzz-coverage`: результати наведено в [pr-qrier-crypto.md](../pr-qrier-crypto.md#покриття-за-рядками).

### Входи `SK`, які не перевіряє наскрізний тест

Мутаційна перевірка показала, що видалення будь-якого з цих шести входів `SK` не можна виявити наскрізним тестом між сторонами, а лише зафіксованим KAT або тестом самої функції:

| Вхід `SK` | Чому наскрізний тест неможливий | Що ще його прив'язує |
| --- | --- | --- |
| `K` | Обидві сторони беруть те саме значення із `sender_box`, а підмінити його без ключа цього запису неможливо | автентифікований `sender_box` |
| `node_id_A` | Обидві сторони обчислюють те саме значення, а чужий `node_id` без секрету A не дає `dh_a` | `dh_a` і `ad` ratchet |
| `node_id_B` | Обидві сторони обчислюють те саме значення | `ss_1` на identity-ключ B і `ad` ratchet |
| `prekey_id` | Значення однозначно визначається використаним pre-key | `ss_2` на цей pre-key |
| `ct_1` | Зміна ciphertext одразу змінює `ss_1` або ламає `sender_box` ще до `SK` | `sender_box` з `aad = init_id` |
| `ct_2` | Те саме для `ss_2` | `sender_box` з `aad = init_id` |

Властивість у цих випадках полягає в прив'язці транскрипту: вона має значення для доказів стійкості й проти майбутніх вад, але між чесними сторонами нічого не змінює. Тому її перевіряють два незалежні тести: `session_init_and_first_ratchet_step` (зафіксований KAT) і `every_input_changes_the_session_keys` (вплив кожного входу на результат функції).

Лише KAT ловить ще шість мутацій констант домену, бо перевірити можна лише їхнє значення. Повний перелік, методику й сирі дані наведено в [research/mutation-testing.md](../research/mutation-testing.md).

## Відомі обмеження

- `ml-kem`, `ml-dsa` і `x-wing` не проходили незалежного аудиту [Ref 43]. Власні початок сесії й ratchet теж не проходили.
- Автентичність ініціатора нової сесії — лише класична (X25519): нападник із квантовим комп'ютером може почати сесію від імені контакту ([protocol/crypto.md](../protocol/crypto.md), «Автентичність проти квантового нападника»). Питання власникові.
- Автентифікація ініціатора лише класична [Ref 17].
- У Sender Keys `chain_id` і `counter` відкриті: кур'єр зв'язує повідомлення одного відправника в групі між добами. Виправлення потребує ключа групи й належить `qrier-group`, до заморожування формату ([protocol/crypto.md](../protocol/crypto.md#sender-keys)).
- Клас розміру bundle показує, що ланцюг несе PQ-поля; маска довжини приховує лише те, чого клас не видає (ADR-0016).
- Автентифікація відправника в групі лише класична: квантовий зловмисник серед учасників може видати себе за іншого учасника, поки діє ланцюг (ADR-0010).
- Одночасний початок сесії двома сторонами дає дві сесії; вибір між ними належить вищому рівню.
- Заперечуваність профілів обмежена загрозами, наведеними в [protocol/crypto.md](../protocol/crypto.md#від-чого-це-не-захищає): порівняння знімків файлу видає кількість активних записів, а сторонні сліди лежать поза цим крейтом.
- Типові параметри Argon2id для PIN і межі у файлі ще не перевірено вимірюваннями на телефоні (ADR-0013).
- Fuzz-цілі не досягають 80 % рядків у `kem`, `identity`, `prekey`, `sender_keys` і `noise`. Зокрема `SenderKeyReceiver::decrypt_skipped` не виконується зовсім (див. [pr-qrier-crypto.md](../pr-qrier-crypto.md#покриття-за-рядками)).
- `snow` 0.10 без вбудованого резолвера: усі примітиви Noise — з крейтів цього дерева (власний резолвер). Другі копії `curve25519-dalek` і `chacha20poly1305` лишаються лише в dev-залежностях `qrier-sync`, де вбудований резолвер `snow` — незалежний співрозмовник у тестах.
- Noise-лінк стійкий лише проти класичного зловмисника до PQ-rekey, який виконує `qrier-sync` (ADR-0015).
- Сталий час гарантується лише в межах можливостей крейтів і компілятора; автоматичної перевірки немає.
- `zeroize` очищає поточне місце зберігання, але не копії, зроблені компілятором під час переміщення, чи сторінки у swap.
