# `qrier-crypto`

## Призначення

Криптографічне ядро: гібридні постквантові примітиви, з яких будуються сесії, групи й захист профілів. Специфікація конструкцій міститься в [protocol/crypto.md](../protocol/crypto.md), повний дизайн у [plan-crypto.md](../plan-crypto.md).

**Стан:** реалізовано `kdf`, `aead`, `kem`, `sig`, `identity`, `prekey`, `session`, `ratchet`, `tags`, `sender_keys`, `pow`. У роботі: `pin_slots`, `noise`.

## Межі

- Без файлового вводу-виводу, годинника, мережі, async і сховища. Час передає викликач, випадковість надходить через параметр `rng`, а збереження стану виконує викликач.
- Не залежить від tokio і `qrier-store` (`AGENTS.md` §2).
- Не залежить від формату bundle: `qrier-bundle` використовує цей крейт, а не навпаки.

## Публічний API

| Модуль | Типи і функції |
| --- | --- |
| `kem` | `HybridKemSecretKey`, `HybridKemPublicKey`, `HybridCiphertext`, `SharedSecret` |
| `sig` | `HybridSignature`, `HybridVerifyingKey`, `SigDomain` |
| `identity` | `IdentityKeys`, `IdentityPublic`, `NodeId` |
| `prekey` | `PreKeyPool`, `PreKeyBundle`, `VerifiedPreKeyBundle`, `ContactCommitment`, `PreKeyPublic`, `PreKeyId`, `PreKeyKind` |
| `session` | `Session`, `FirstMessage`, `Responded`, `SenderForm` |
| `ratchet` | `SessionConfig`, `MAX_KEM_EVERY_K`, `SKIPPED_KEY_TTL_SECONDS` |
| `sender_keys` | `SenderKeyChain`, `SenderKeyDistribution`, `SenderKeyReceiver`, `chain_id_of` |
| `tags` | `TagKey`, `Epoch`, `DestTag`, `RouteHint`, `AckSecret`, `AckCommit` |
| `pow` | `PowParams`, `pow_solve`, `pow_verify` |
| `kdf` | `derive_key` |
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
- Між кроком отримання ratchet і наступним надсиланням у стані немає приватного ключа X25519.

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
| | `tests/kat_aead.rs`, `tests/kat_blake3.rs` | RFC 8439 [Ref 9], XChaCha [Ref 42], офіційні вектори BLAKE3 [Ref 41] |
| | `tests/kat_argon2.rs` | RFC 9106 §5.3 [Ref 10] |
| Власні KAT | `tests/kat_qrier.rs` | фіксація формату комбайнера, підпису, Node ID, картки, зобов'язання, початку сесії та перших кроків ratchet |
| DTN-сценарії | `tests/scenarios.rs` | переставлення, дублікати, втрати перших повідомлень, довгі розриви, одночасне надсилання, ліміти, збереження стану, копія стану, модель на `proptest` для K = 1, 2, 4, 8 |
| Модульні | `src/*.rs` | кругові тести, підміна кожного компонента, перенесення компонентів підпису між ключами, вплив кожного входу комбайнера, неявне відхилення до AEAD, розбір без паніки (`proptest`) |

Джерела векторів описано в [`tests/vectors/README.md`](../../crates/qrier-crypto/tests/vectors/README.md). Fuzz-цілі з'являться на завершальному кроці роботи над крейтом.

## Відомі обмеження

- `ml-kem` і `ml-dsa` не проходили незалежного аудиту [Ref 43]. Власні комбайнер, початок сесії й ratchet теж не проходили.
- Автентифікація ініціатора лише класична [Ref 17].
- Автентифікація відправника в групі лише класична: квантовий зловмисник серед учасників може видати себе за іншого учасника, поки діє ланцюг (ADR-0010).
- Одночасний початок сесії двома сторонами дає дві сесії; вибір між ними належить вищому рівню.
- Припущення про BLAKE3 як PRF описано в ADR-0001, формального доказу для наших конструкцій немає.
- `snow` (буде додано разом із Noise) тягне другі копії `curve25519-dalek` і `chacha20poly1305`; `cargo deny` показує це попередженням.
- Сталий час гарантується лише в межах можливостей крейтів і компілятора; автоматичної перевірки немає.
- `zeroize` очищає поточне місце зберігання, але не копії, зроблені компілятором під час переміщення, чи сторінки у swap.
