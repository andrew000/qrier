# Криптографія Qrier

Специфікація конструкцій `qrier-crypto`. Цитування `[Ref N]` ведуть до [списку літератури](../references.md), рішення описано в [ADR](../decisions/). Документ доповнюється разом із кодом: нижче наведено лише реалізоване.

**Реалізовано:** примітиви, KDF, AEAD, гібридний KEM, гібридний підпис, ідентичність, контактна картка, початок сесії, PQ Double Ratchet, теги, `ack_commit`, Sender Keys, PoW.
**Ще не реалізовано:** PIN-слоти, обгортка Noise. Їхній дизайн наведено в [plan-crypto.md](../plan-crypto.md).

## Вибір примітивів

| Призначення | Примітив | Стандарт | Крейт |
| --- | --- | --- | --- |
| KEM, класичний компонент | X25519 | RFC 7748 [Ref 8] | `x25519-dalek` 3.0.0 |
| KEM, постквантовий компонент | ML-KEM-768 | FIPS 203 [Ref 5] | `ml-kem` 0.3.4 |
| Підпис, класичний компонент | Ed25519 | RFC 8032 [Ref 7] | `ed25519-dalek` 3.0.0 |
| Підпис, постквантовий компонент | ML-DSA-65 | FIPS 204 [Ref 6] | `ml-dsa` 0.1.2 |
| AEAD | ChaCha20-Poly1305 | RFC 8439 [Ref 9] | `chacha20poly1305` 0.11.0 |
| AEAD із випадковим nonce | XChaCha20-Poly1305 | draft-irtf-cfrg-xchacha-03 [Ref 42] | `chacha20poly1305` 0.11.0 |
| KDF, PRF, MAC, Node ID | BLAKE3 | специфікація [Ref 11] | `blake3` 1.8.7 |
| Доказ роботи | Argon2id | RFC 9106 [Ref 10] | `argon2` 0.6.0 |

`ml-kem` і `ml-dsa`, за їхньою документацією, не проходили незалежного аудиту [Ref 43]. У `ml-dsa` у 2026 році виправлено три вади, усі до закріпленої версії [Ref 36], [Ref 37], [Ref 38]. Версії закріплено знаком `=`, вектори ACVP [Ref 39] проганяються на кожному оновленні.

## BLAKE3 як PRF

Усі KDF, PRF і MAC поза AEAD побудовано на режимах `derive_key` і `keyed_hash` BLAKE3 (ADR-0001). Конструкції Qrier **припускають**, що ці режими поводяться як PRF за секретним входом. Специфікація BLAKE3 заявляє 128-бітний рівень стійкості [Ref 11], тому рівень гібридних конструкцій обмежений цим значенням, хоча ML-KEM-768 належить до вищої категорії [Ref 5]. Доказ стійкості X-Wing [Ref 30] стосується SHA3-256 і не переноситься на нашу конструкцію автоматично, а сам BLAKE3 не схвалено NIST [Ref 29]. Це припущення має перевірити незалежний аудит, запланований на фазу v1.

Контексти `derive_key` є глобально унікальними рядками формату `qrier <дата> <призначення> v<версія>`:

| Контекст | Призначення |
| --- | --- |
| `qrier 2026-11-04 hybrid-kem v1` | комбайнер гібридного KEM |
| `qrier 2026-11-04 session-sender v1` | ключ запису про відправника в `Initiation` |
| `qrier 2026-11-04 session-init v1` | спільний секрет початку сесії |
| `qrier 2026-11-04 session-keys v1` | розгортання секрету в ключі сесії |
| `qrier 2026-11-04 init-wrap v1` | зовнішній шар `Initiation` |
| `qrier 2026-11-04 ratchet-root v1` | кореневий крок ratchet |
| `qrier 2026-11-04 sender-key-body v1` | ключ тіла повідомлення Sender Keys |

## Гібридний KEM

### Розміри

| Об'єкт | Формат | Байтів |
| --- | --- | --- |
| Публічний ключ | `pk_x (32) ‖ ek_m (1184)` | 1216 |
| Ciphertext | `ct_x (32) ‖ ct_m (1088)` | 1120 |
| Зерно секретного ключа | `x25519 (32) ‖ ml-kem d‖z (64)` | 96 |
| Спільний секрет | | 32 |

### Алгоритми

Секретний ключ зберігається лише як зерно. Ключ ML-KEM генерується із зерна за FIPS 203 (`d ‖ z`).

Encapsulate(`pk_x`, `ek_m`):

```text
(sk_e, ct_x) := X25519.KeyGen()
ss_x         := X25519(sk_e, pk_x)
(ct_m, ss_m) := ML-KEM-768.Encaps(ek_m)
if ss_x є нульовим: повернути KemFailure
ss := Combine(ss_m, ss_x, ct_m, ct_x, ek_m, pk_x)
```

Decapsulate(`sk_x`, `dk_m`, `ct_x`, `ct_m`):

```text
ss_x := X25519(sk_x, ct_x)
ss_m := ML-KEM-768.Decaps(dk_m, ct_m)
if ss_x є нульовим: повернути KemFailure
ss := Combine(ss_m, ss_x, ct_m, ct_x, ek_m, pk_x)
```

Комбайнер:

```text
Combine = BLAKE3-derive_key("qrier 2026-11-04 hybrid-kem v1",
             ss_m ‖ ss_x ‖ ct_m ‖ ct_x ‖ ek_m ‖ pk_x)
```

Усі поля мають фіксовану довжину, тому конкатенація ін'єктивна. Секретність ґрунтується на стійкості хоча б одного компонента [Ref 31], [Ref 32] за припущення про BLAKE3, наведеного вище. Схема відрізняється від X-Wing [Ref 30] прив'язкою `ct_m` і `ek_m`, чого вимагає `AGENTS.md` §3 (ADR-0002).

### Обробка збоїв

| Збій | Результат |
| --- | --- |
| Неправильна довжина | `InvalidEncoding` |
| `ek_m` не проходить перевірку модуля FIPS 203 §7.2 | `InvalidKey` |
| Нульовий спільний секрет X25519 (точка малого порядку, RFC 7748 §6.1) | `KemFailure` |
| Підмінений `ct_m` | **Немає помилки на цьому рівні:** неявне відхилення FIPS 203 дає інший ключ |

Останній випадок виявляється на наступному кроці, бо AEAD на виведеному ключі дає `Aead`. Успіх `decapsulate` тому не доводить автентичності ciphertext. Запасного шляху немає: `Combine` приймає обидва секрети як обов'язкові масиви.

### Приклад

Випадок 0 у [`qrier-hybrid-kem-v1.json`](../../crates/qrier-crypto/tests/vectors/qrier-hybrid-kem-v1.json) дає спільний секрет:

```text
ec055834623550cfe6c17d9b07b4d7d2ff0d83453cb416b947b89c4727ff727c
```

Повні значення зерна, ключа й ciphertext наведено у файлі. Цей вектор фіксує формат і не є незалежною перевіркою правильності.

## Гібридний підпис

### Формат

| Об'єкт | Формат | Байтів |
| --- | --- | --- |
| Публічний ключ | `ed25519 (32) ‖ ml-dsa (1952)` | 1984 |
| Підпис | `ed25519 (64) ‖ ml-dsa (3309)` | 3373 |
| Зерно секретного ключа | `ed25519 (32) ‖ ml-dsa (32)` | 64 |

### Алгоритм

```text
M' = "qrier hybrid-sig v1" ‖ domain (1 байт) ‖ node_id (32) ‖ msg

Sign:   sig_e := Ed25519.Sign(sk_e, M')
        sig_m := ML-DSA-65.Sign(sk_m, M', ctx = "qrier-hybrid-v1")    // hedged
Verify: ok_e  := Ed25519.VerifyStrict(pk_e, M', sig_e)
        ok_m  := ML-DSA-65.Verify(pk_m, M', sig_m, ctx = "qrier-hybrid-v1")
        успіх лише за ok_e ∧ ok_m; обидві перевірки виконуються завжди
```

| `domain` | Значення |
| --- | --- |
| 1 | `PreKeyBundle` |
| 2 | `GroupOp` |
| 3 | `ChannelPost` |

Домени задано переліком, тож підписати цим ключем повідомлення API не дозволяє на рівні типів. Це зберігає deniability: повідомлення автентифікуються MAC-ом на сесійному ключі [Ref 20]. Обґрунтування наведено в ADR-0003.

## Ідентичність

```text
IdentityPublic = verifying_key (1984) ‖ kem_public_key (1216)      // 3200 байтів
NodeId         = BLAKE3(IdentityPublic)                            // 32 байти
IdentitySeed   = signing_seed (64) ‖ kem_seed (96)                 // 160 байтів
```

Випадок 0 у [`qrier-hybrid-sig-v1.json`](../../crates/qrier-crypto/tests/vectors/qrier-hybrid-sig-v1.json) має такий Node ID:

```text
d0ae7b515ab2e1b2920826ef352365c86500a1a0090bbc75c60d248fbcc2ce56
```

## Контактна картка і зобов'язання

Контактна картка (`PreKeyBundle`) містить усе потрібне для початку сесії й підписана identity-ключем у домені `PreKeyBundle`:

```text
Card = identity (3200) ‖ prekey (1216) ‖ kind (1) ‖ first_contact_tag_key (32) ‖ expires_at (8, LE) ‖ signature (3373)
                                                                                                    // 7830 байтів
prekey_id = BLAKE3(prekey)[0..8]
```

`kind`: 0 для одноразового ключа, 1 для запасного. Картка не вміщується в один QR-код, тому QR містить зобов'язання, а картку передають окремо і звіряють із ним:

```text
Commitment = node_id (32) ‖ first_contact_tag_key (32) ‖ expires_at (8, LE) ‖ BLAKE3(Card)[0..16]   // 88 байтів
```

Обґрунтування наведено в ADR-0009. Випадок 1 у [`qrier-session-init-v1.json`](../../crates/qrier-crypto/tests/vectors/qrier-session-init-v1.json):

```text
Commitment = 1f2d0adf1208df6593bae226ea95e7ab4b3f7c0edd78ef83185514fde664e689
             d200a6a513b5dc66cca25437d9a61f559682d17cba95ea60532058b1c5d822f3
             00b33f7100000000
             f5ed2a9815f38dc102cc9aa8ab588f2d
```

## Початок сесії

Схема аналогічна X3DH і PQXDH [Ref 16], [Ref 17], але всі кроки до адресата гібридні. Ініціатор A має перевірену картку адресата B:

```text
(ct_1, ss_1) := HybridEncaps(IK_B.kem)
(ct_2, ss_2) := HybridEncaps(PK_B)
dh_a         := X25519(ik_A.x, PK_B.x)                  // нульовий результат = помилка
init_id      := BLAKE3(ct_1 ‖ ct_2)

box_key := BLAKE3-derive_key("qrier 2026-11-04 session-sender v1",
              ss_1 ‖ ss_2 ‖ node_id_B ‖ prekey_id ‖ ct_1 ‖ ct_2)
sender_box := ChaCha20-Poly1305(box_key, nonce = 0, aad = init_id, K (4, LE) ‖ flag (1) ‖ sender)

SK := BLAKE3-derive_key("qrier 2026-11-04 session-init v1",
              ss_1 ‖ ss_2 ‖ dh_a ‖ node_id_A ‖ node_id_B ‖ prekey_id ‖ K (4, LE) ‖ ct_1 ‖ ct_2)
keys := BLAKE3-XOF("qrier 2026-11-04 session-keys v1", SK)[0..160]
     =  root ‖ header_A ‖ header_B ‖ tag_A→B ‖ tag_B→A
```

`sender` залежить від `flag`: 0 означає лише `node_id_A` (32 байти), 1 означає всю `IdentityPublic` (3200 байтів). Значення `K` обирає ініціатор. Воно входить до `SK`, тому розбіжність неможлива. Відповідач відхиляє `K` понад власну політику `max_kem_every_k` (типово 8, абсолютна межа 64) помилкою `Policy` без жодних змін (ADR-0007).

### Формат повідомлення до першої відповіді

Усі повідомлення A до першої відповіді повторюють `Initiation`, бо будь-яке з них може загубитися:

```text
wrap_key := BLAKE3-derive_key("qrier 2026-11-04 init-wrap v1", first_contact_tag_key)
inner    := prekey_id (8) ‖ ct_1 (1120) ‖ ct_2 (1120) ‖ sender_box
wire     := len (2, LE) ‖ nonce (24, випадковий) ‖ XChaCha20-Poly1305(wrap_key, nonce, "qrier init v1", inner) ‖ ratchet_message
```

Зовнішній шар зашифрований новим nonce щоразу, тому кур'єр без картки B не може прочитати `Initiation` чи пов'язати повторні надсилання. Відправника приховано ще й від власників картки: `sender_box` зашифровано ключем із KEM (ADR-0007).

Випадок 1 у тому самому файлі (`K = 4`, форма `NodeIdOnly`):

```text
init_id    = b11daef94e2d503e3b4b97adf2ff2b1f409236010d0df0d1260000e1c70fd282
first_wire = 0d09 a54d2a4eb881017dfcb9f1302cfecd87ec5f5fdf8e5f c23185eb0ad773f7…     // 2479 байтів, len = 2317
```

### Властивості відповідача

`Session::respond` не потребує випадковості, детермінований і не змінює пул до успішного AEAD. Одноразовий pre-key видаляється лише разом із поверненням сесії. Повторний `Initiation` після успіху дає `AlreadyResponded` без змін, а викликач передає `ratchet_message` до наявної сесії за `init_id`. Пул і сесію слід зберігати в одній транзакції.

**Відомі обмеження.** Автентифікація ініціатора лише класична: постквантовий підпис зламав би deniability, а постквантова deniable-автентифікація є відкритою задачею [Ref 17]. Одночасний початок сесії двома сторонами дає дві сесії; вибір між ними належить вищому рівню.

## PQ Double Ratchet

Основа: Double Ratchet із шифруванням заголовків [Ref 15], модель безпеки [Ref 33], ідея рідкісних PQ-кроків [Ref 34].

```text
Ланцюг:   ck' = BLAKE3-keyed_hash(ck, 0x01),  mk = BLAKE3-keyed_hash(ck, 0x02)
Корінь:   root' ‖ ck ‖ next_header_key = BLAKE3-XOF("qrier 2026-11-04 ratchet-root v1", root ‖ input)[0..96]
```

### Розклад PQ-кроків

Ланцюги нумеруються лічильником `g` від нуля; напрямки чергуються, тому обидві сторони лічать однаково.

```text
Ланцюг g публікує ek:   (g + 1) mod K = 0
Ланцюг g несе ct:       g ≥ 1 і g mod K = 0

Без ct:   input = X25519(dhs, dhr)
З ct:     input = Combine(ss_m, X25519(dhs, dhr), ct, dhs_pub, ek, dhr)     // комбайнер гібридного KEM
```

| K | Ланцюги з `ek` | Ланцюги з `ct` | Частка ланцюгів без PQ-полів |
| --- | --- | --- | --- |
| 1 | усі | усі, крім нульового | 0 |
| 2 | 1, 3, 5, … | 2, 4, 6, … | 0 |
| 4 | 3, 7, 11, … | 4, 8, 12, … | 1/2 |
| 8 | 7, 15, 23, … | 8, 16, 24, … | 3/4 |

Частки виміряно тестом `overhead_by_k` на 24 ланцюгах. Наявність `ek` і `ct` звіряється з розкладом: відсутній `ct` на PQ-кроці є помилкою, запасного режиму немає.

K **не впливає на захист записаного трафіку**: корінь від початку містить ML-KEM-секрет, тому зловмисник, який лише записує, отримає результати X25519, але не корінь. K визначає, як швидко сесія відновиться проти квантового зловмисника після компрометації пристрою (ADR-0006). Формального доказу для цієї конструкції немає.

### Формат повідомлення

```text
header := dh (32) ‖ previous (4, LE) ‖ number (4, LE) ‖ flags (1) ‖ [ek (1184)] ‖ [ct (1088)]       // flags: 1 = ek, 2 = ct
wire   := header_len (2, LE) ‖ nonce (24) ‖ XChaCha20-Poly1305(header_key, nonce, ad, header) ‖ body
body   := ChaCha20-Poly1305(mk, nonce = 0, ad ‖ len(aad) (8, LE) ‖ aad ‖ sealed_header, plaintext)
ad     := node_id_A ‖ node_id_B                                                                     // ініціатор ‖ відповідач
```

`ek` і `ct` повторюються в кожному повідомленні ланцюга, бо перше може загубитися (ADR-0008). Заголовок зашифровано, бо ключ ratchet є сталим значенням ланцюга: за ним кур'єр зв'язав би bundle різних діб.

| Випадок | Байтів понад відкритий текст |
| --- | --- |
| Ланцюг без PQ-полів | 99 |
| Ланцюг із `ct` | 1187 |
| Ланцюг із `ek` | 1283 |
| Ланцюг з `ek` і `ct` (лише K = 1) | 2371 |
| Перше повідомлення, форма `NodeIdOnly`, K ≠ 1 | 2442 |
| Перше повідомлення, форма `FullIdentity`, K ≠ 1 | 5610 |

Випадок 1 у [`qrier-ratchet-v1.json`](../../crates/qrier-crypto/tests/vectors/qrier-ratchet-v1.json), перший крок ratchet (`K = 4`, без PQ-полів):

```text
reply_wire  = 3900 83accc712d9005eeb40d3c45662b2e267ac391226412e0bb b9c3057bcda8…    // 119 байтів, header_len = 57
second_wire = 3900 af4ef7cc4469b5cfeb7e2a3b2674304dd7e46a0be7c0d0d1 23a7f0a98014…    // 122 байти
```

Випадок 2 (`K = 1`) має `reply_wire` 2391 байт, бо несе `ek` і `ct`. Ці вектори фіксують формат і не є незалежною перевіркою правильності.

### Властивості стану

- **Атомарність.** Операції працюють над копією стану, що замінює поточний лише після успіху. Підроблений пакет не змінює серіалізованого стану, зокрема на новому ланцюзі, де крок ratchet уже обчислено.
- **Лінивий крок надсилання.** Новий ключ X25519 і крок надсилання виконуються в першому `encrypt` після отримання нового ланцюга. Тому `decrypt` не потребує випадковості. Використаний секрет стирається в кроці отримання, тож до наступного надсилання в стані немає приватного ключа X25519. Порівняння зі специфікацією [Ref 15] наведено в ADR-0008.
- **Пропущені ключі.** До `max_skip` (1000) на ланцюг і `max_skipped_total` (2000) усього, найстаріші витісняються; термін зберігання 30 діб.

### Семантика повтору

Повтор уже прочитаного повідомлення дає `Replay`, доки збережено ключ заголовка його ланцюга: заголовок розшифровується, а номер показує повтор. Якщо ключ заголовка вже стерто заради forward secrecy, заголовок неможливо прочитати, і той самий пакет дає `Aead`, як будь-який чужий. В обох випадках стан не змінюється.

## Теги

```text
dest_tag(key, epoch)   = BLAKE3-keyed_hash(key, "qrier dest-tag v1"   ‖ epoch (8, LE))[0..16]
route_hint(key, epoch) = BLAKE3-keyed_hash(key, "qrier route-hint v1" ‖ epoch (8, LE))[0..16]
epoch                  = floor(unix_seconds / 86400)
ack_commit             = BLAKE3(ack_secret (32))[0..16]
```

Довжина повідомлення визначає мітку, а `epoch` має фіксовану довжину, тому кодування ін'єктивне. Значення не пов'язані між собою за припущення про BLAKE3 як PRF (ADR-0001).

| Значення | Ключ | Застосування |
| --- | --- | --- |
| `dest_tag`, pairwise | `tag_A→B` або `tag_B→A` з розгортання `SK` | усі повідомлення після першої відповіді; не змінюється кроками ratchet |
| `dest_tag`, перший контакт (`first_contact_tag`) | `first_contact_tag_key` із картки адресата | повідомлення ініціатора, доки `Session::awaiting_reply()` |
| `route_hint` | `first_contact_tag_key` із картки адресата | опційна підказка для контактів адресата |

Адресат перевіряє вікно ±2 доби: `TagKey::window` повертає 5 тегів, `TagKey::route_hint_window` 5 підказок. Мітки `dest_tag` і `route_hint` різні, тому значення одного ключа в одній епосі не збігаються, і кур'єр не може зіставити `route_hint` із тегом першого повідомлення (ADR-0009). `AckSecret::verify` порівнює зобов'язання за сталий час і не потребує ключів.

Випадок 0 у [`qrier-tags-v1.json`](../../crates/qrier-crypto/tests/vectors/qrier-tags-v1.json):

```text
key        = 6133da1a34b1c3cdfd9c52e676784028e190b8e615cee125d7eb78cad1eb6e79
epoch      = 20833                                                                // unix_seconds = 1800000000
dest_tag   = a4d43fc4f9de6f4772491da7cfc45cc4
route_hint = 8570d4b2aff1a7783bc2422134afe5ee
ack_secret = 36e2fb5adfcb29726bd8829fd154e6b33ee81ce4094c8049891899b167238649
ack_commit = c8d0efe64179c09b8e9fdd8646f942e6
```

## Sender Keys

Кожен відправник групи має власний симетричний ланцюг [Ref 18] і власний ефемерний ключ Ed25519 [Ref 7], не прив'язаний до identity. Обидва передаються учасникам через 1:1-сесії.

```text
Distribution := version (1) ‖ chain_id (16) ‖ counter (4, LE) ‖ chain_key (32) ‖ verifying_key (32)    // 85 байтів, секрет

ck'        := BLAKE3-keyed_hash(ck, 0x01)
mk         := BLAKE3-keyed_hash(ck, 0x02)
body_key   := BLAKE3-derive_key("qrier 2026-11-04 sender-key-body v1",
                  mk ‖ chain_id ‖ counter (4, LE) ‖ BLAKE3(aad))
ciphertext := ChaCha20-Poly1305(body_key, nonce = 0, aad = "", plaintext)
signature  := Ed25519(sk_chain, chain_id ‖ counter (4, LE) ‖ ciphertext)
wire       := chain_id ‖ counter (4, LE) ‖ ciphertext ‖ signature (64)                                 // +100 байтів
```

Обробка отримувачем виконується в такому порядку; у разі будь-якої помилки стан не змінюється:

1. Довжина не менша за 100 байтів, інакше `InvalidEncoding`.
2. `chain_id` збігається і підпис проходить `verify_strict`, інакше `Signature`. Учасник із ключем ланцюга, але без ключа підпису, зупиняється тут.
3. `counter` менший за очікуваний: використовується збережений ключ пропущеного повідомлення, а за його відсутності `Replay`. Більший: виводяться ключі до `counter`, але не більше `MAX_SKIP` (1000), інакше `TooManySkipped`.
4. AEAD, інакше `Aead`. Лише після цього оновлюється стан.

Значення `aad` входить до `body_key`, а не до додаткових даних AEAD: учасник знає `mk` і міг би підібрати інший `aad` із тим самим тегом Poly1305 (ADR-0010).

**Ліміти і властивості.** Найбільше 2000 ключів пропущених повідомлень, найстаріші витісняються; термін зберігання 30 діб. Новий учасник не читає повідомлень, надісланих до його розсилки. Forward secrecy діє всередині ланцюга, відновлення після компрометації дає лише новий ланцюг. Підпис не має постквантового компонента: чому це прийнятно, наведено в ADR-0010.

Випадок 0 у [`qrier-sender-key-v1.json`](../../crates/qrier-crypto/tests/vectors/qrier-sender-key-v1.json), перше повідомлення (27 байтів відкритого тексту, `aad` = `group 0`):

```text
chain_id   = b371eeea5c8cbef4fde9ce9a6b30ee83
counter    = 00000000
ciphertext = e57c92144136c84b74c481bfee7d8131c965dc629c97ce96a965adebd43281772b2947e39c4e3cabfffd99     // 27 + тег 16
signature  = 33456b3532a5ee3b573ce90859ff5c8dbd61c0548303a46781d372a17ac8796c
             0477d2da5e016c4510ca70836c7f76dffe9063faac743baa22df105cd457bb0b
```

## Доказ роботи

```text
hash := Argon2id(password = nonce (8), salt = challenge (32), m = mem_kib, t = iterations, p = 1, версія 0x13, вихід 32 байти)
успіх: leading_zero_bits(hash) ≥ difficulty_bits
```

Нульові біти лічаться від старшого біта першого байта. Значення `mem_kib`, `iterations` і `difficulty_bits` не зафіксовано: їх оберуть вимірюванням на цільовому обладнанні (ADR-0011). Викликач бере їх із локальних сталих, а не з пакета. Перевірка коштує одне обчислення Argon2, тому в протоколі йде після квот на peer.

Випадок 0 у [`qrier-pow-v1.json`](../../crates/qrier-crypto/tests/vectors/qrier-pow-v1.json). Параметри в цих векторах малі й фіксують лише формат:

```text
challenge = 2ef3587e98b33c44a6b7ec3c06c71d17096798229e2a0b20d10ab948585c2f8b
m = 8 КіБ, t = 1, d = 4
nonce     = 1200000000000000
```

Ці вектори фіксують формат і не є незалежною перевіркою правильності. Сам Argon2id перевірено вектором RFC 9106 §5.3 [Ref 10].
