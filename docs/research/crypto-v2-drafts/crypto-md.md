# `protocol/crypto.md`: чернетка змінених розділів

Формули — з [crypto-v2.md](../crypto-v2.md), розділи 1–3. Тут вони у формі, в якій підуть у специфікацію. Розділи, яких тут немає (AEAD, гібридний підпис, Sender Keys крім KDF, формат PIN-слотів), лишаються без змін, лише з новими мітками.

## Вибір примітивів

| Призначення | Примітив | Стандарт | Крейт |
| --- | --- | --- | --- |
| Гібридний KEM | X-Wing (ML-KEM-768 + X25519, комбайнер SHA3-256) | draft-connolly-cfrg-xwing-kem-11 [Ref 127]; FIPS 203 [Ref 5]; RFC 7748 [Ref 8] | `x-wing` 0.1.1 (`ml-kem` 0.3.4, `x25519-dalek` 3.0.0) |
| Підпис, класичний компонент | Ed25519 | RFC 8032 [Ref 7] | `ed25519-dalek` 3.0.0 |
| Підпис, постквантовий компонент | ML-DSA-65 | FIPS 204 [Ref 6] | `ml-dsa` 0.1.2 |
| AEAD | ChaCha20-Poly1305, XChaCha20-Poly1305 | RFC 8439 [Ref 9]; [Ref 42] | `chacha20poly1305` 0.11.0 |
| Хеш | SHA-256 | FIPS 180-4 [Ref 132] | `sha2` 0.11.1 |
| KDF | HKDF-SHA-256 | RFC 5869 [Ref 129] | `hkdf` 0.13.0 |
| PRF, MAC | HMAC-SHA-256 | RFC 2104 [Ref 130] | `hmac` 0.13.0 |
| Ключ від PIN, відбиток | Argon2id | RFC 9106 [Ref 10] | `argon2` 0.6.0 |
| Шифрування лінка | Noise XX, IK на SHA-256 | ревізія 34 [Ref 14] | `snow` 0.10.0 |

## Виведення ключів і хеші (замість «BLAKE3 як PRF»)

```text
HKDF(salt, ikm, info, L)  — RFC 5869 на SHA-256; salt за замовчуванням 0^32
HMAC(k, m)                — HMAC-SHA-256
H_tag(label, m)           := SHA-256(len(label) (1) ‖ label ‖ 0^(63 − len(label)) ‖ m)
«x»                       — мітка "qrier <дата> x v1"
```

**Правила:**
- **Таємне** — лише через HKDF або HMAC.
- **`H_tag`** — лише над відкритими даними (і над `ack_secret`, що є зобов'язанням).
- **Мітки** глобально унікальні.
- **Входи змінної довжини** — з довжиною або хешем.

Таблиця міток:

| Мітка | Функція | Призначення |
| --- | --- | --- |
| `session-sender` | HKDF | ключ запису про відправника в `Initiation` |
| `session-keys` | HKDF-Expand | розгортання секрету сесії |
| `session-transcript` | `H_tag` | прозапис початку сесії |
| `init-id` | `H_tag` | ідентифікатор `Initiation` |
| `init-wrap` | HKDF | зовнішній шар `Initiation` |
| `ratchet-root` | HKDF (KDF_RK) | кореневий крок ratchet |
| `length-mask` | HMAC | маска поля довжини |
| `dest-tag`, `route-hint` | HMAC | теги |
| `ack-commit` | `H_tag` | зобов'язання ACK |
| `sender-key-body`, `aad` | HKDF, `H_tag` | ключ тіла Sender Keys |
| `pin-slot` | HKDF | ключ запису у файлі PIN-слотів версії 3 |
| `profile-file` | HKDF | ім'я файла профілю |
| `first-contact tag key`, `card secret`, `route-hint key`, `one-time card first-contact key` | HKDF | ключі профілю й одноразових карток |
| `node-id`, `prekey-id`, `card` | `H_tag` | ідентичність, pre-key, зобов'язання QR |
| `bundle-id`, `cid`, `merkle-leaf`, `merkle-node` | `H_tag` | bundle і файли (`protocol/bundle.md`) |
| `link-i2r`, `link-r2i`, `link-binding`, `reveal`, `contact`, `filter` | HKDF, HMAC, `H_tag` | лінк (`protocol/sync.md`) |
| `fingerprint` | сіль Argon2id | відбиток |

## Гібридний KEM

X-Wing [Ref 127]:

```text
dk  = seed (32)
ek  = pk_M (1184) ‖ pk_X (32)                 // 1216
ct  = ct_M (1088) ‖ ct_X (32)                 // 1120
ss  = SHA3-256(ss_M ‖ ss_X ‖ ct_X ‖ pk_X ‖ "\.//^\")
```

**Обробка збоїв:**
- **`pk_M`:** перевірка модуля FIPS 203 §7.2 під час розбору.
- **`pk_X`** (будь-який чужий ключ X25519): одне канонічне кодування й не точка малого порядку, інакше `InvalidKey`. Перелік 14 кодувань малого порядку — в тестах.
- **Декапсуляція** лише `DecapsulationKeyRejectNonContrib`: нульовий `ss_X` → `KemFailure`.
- **Підмінений `ct_M`** не дає помилки KEM (неявне відхилення FIPS 203); помилку дає AEAD на виведеному ключі.

## Ідентичність

```text
IdentityPublic = verifying_key (1984) ‖ xwing_ek (1216) [‖ auth_x25519 (32), питання 1]
NodeId         = H_tag(«node-id», IdentityPublic)                                    // 32 байти
IdentitySeed   = signing_seed (64) ‖ xwing_seed (32) [‖ auth_x25519_seed (32)]
Fingerprint    = 8 слів BIP-39 з Argon2id(NodeId, «fingerprint», 64 МіБ, t = 3, p = 1, T = 11)   // ADR-0075
```

## Контактна картка і зобов'язання

```text
Card       = identity ‖ prekey (1216 [+ 32]) ‖ … (поля cards-v2) ‖ signature (3373)
prekey_id  = H_tag(«prekey-id», prekey)[0..8]
Commitment = node_id (32) ‖ first_contact_tag_key (32) ‖ expires_at (8, LE) ‖ H_tag(«card», Card)[0..16]
```

Домен підпису картки — нове значення (стара картка не перевіряється новим кодом).

## Початок сесії

```text
(ct_1, ss_1) := XWing.Encaps(IK_B)          (ct_2, ss_2) := XWing.Encaps(PK_B)
dh_a         := X25519(auth_A, auth_PK_B)                        // [питання 1]; нульовий результат = помилка
init_id      := H_tag(«init-id», ct_1 ‖ ct_2)
transcript   := H_tag(«session-transcript», node_id_A ‖ node_id_B ‖ prekey_id ‖ K (4, LE) ‖ ct_1 ‖ ct_2)
box_key      := HKDF(0, ss_1 ‖ ss_2, «session-sender» ‖ node_id_B ‖ prekey_id ‖ init_id, 32)
PRK          := HKDF-Extract(0, ss_1 ‖ ss_2 ‖ dh_a)
keys         := HKDF-Expand(PRK, «session-keys» ‖ transcript, 160) = root ‖ header_A ‖ header_B ‖ tag_A→B ‖ tag_B→A
wrap_key     := HKDF(0, first_contact_tag_key, «init-wrap», 32)
```

## PQ Double Ratchet: виведення

```text
KDF_RK(rk, x) := HKDF(salt = rk, ikm = x, info = «ratchet-root», 96) = rk' ‖ ck ‖ nhk
x             := dh            або   dh ‖ ss_xwing   на PQ-кроці                     // [питання 2]
KDF_CK(ck)    := (ck', mk) = (HMAC(ck, 0x02), HMAC(ck, 0x01))
LengthMask(hk, nonce) := HMAC(hk, «length-mask» ‖ nonce)[0..2]                       // u16, LE
```

За [питанням 2], варіант X-Wing, у заголовку `ek` — 1216 байтів, `ct` — 1120. Накладні витрати ланцюгів з PQ-полями +32 байти.

## Теги

```text
dest_tag(key, epoch)   = HMAC(key, «dest-tag»   ‖ epoch (8, LE))[0..16]
route_hint(key, epoch) = HMAC(key, «route-hint» ‖ epoch (8, LE))[0..16]
ack_commit             = H_tag(«ack-commit», ack_secret (32))[0..16]
```

## Доказ роботи

Розділ прибрано. Заготовку (`pow_solve`, `pow_verify`, поле `pow` bundle) видалено 2026-…; функцію PoW не обрано. SHA-256 для неї не годиться: ASIC SHA-256 дають спамеру перевагу в багато порядків над телефоном.

## Noise

`Noise_XX_25519_ChaChaPoly_SHA256` для невідомого співрозмовника, `Noise_IK_25519_ChaChaPoly_SHA256` для відомого. `protocol_version` у `prologue` — 2. Вектори cacophony для обох патернів на SHA256.

## Рівень стійкості (новий розділ)

**Мета — 128 бітів класичної стійкості.** Звідки ця межа:
- X25519 і Ed25519 — близько 128 бітів [Ref 8], [Ref 7].
- SHA-256 — 128 бітів стійкості до колізій і 256 до передобразу [Ref 136, табл. 1].
- HMAC- і HKDF-SHA-256 з 256-бітовими ключами як PRF — не слабші.
- ChaCha20 — 256-бітовий ключ; тег Poly1305 — 16 байтів [Ref 9]. Його межа підробки залежить від довжини повідомлення і тут окремо не оцінюється.

**Категорія 3 NIST** (ML-KEM-768 [Ref 5], ML-DSA-65 [Ref 6]) стосується постквантового компонента:
- **конфіденційність сесій** проти квантового нападника, який записує трафік зараз. X-Wing стійкий, доки стійкий ML-KEM-768 або X25519 [Ref 127, §6];
- **неможливість підробити підпис картки**, доки стійкий ML-DSA-65 або Ed25519.

Вище 128 бітів категорія 3 систему не піднімає: решта ланок класичні.

**256-бітові ідентифікатори** (`node_id`, `bundle_id`, корінь Меркла) обмежують стійкість до колізій 128 бітами. Це прийнято, бо колізія дає нападнику два **власні** об'єкти з одним ідентифікатором. Видати себе за чужий — друга передобраз, 256 бітів.

**Обрізані значення:**
- **128-бітові теги й зобов'язання** — 128 бітів до передобразу.
- **`prekey_id`** (64 біти) — покажчик серед власних ключів, не автентифікація.
- **Відбиток (88 бітів через Argon2id)** — свідомо найслабша ланка автентифікації (ADR-0075):
  - друга передобраз — 2^88 спроб Argon2id;
  - колізія двох власних ідентичностей — 2^44.
