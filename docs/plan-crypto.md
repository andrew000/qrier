# План крейта `qrier-crypto`

**Статус:** схвалено власником 2026-11-04 із рішеннями, наведеними в §1. Усі пункти §10 реалізовано в гілці `crypto`, відхилення від плану перелічено в [pr-qrier-crypto.md](pr-qrier-crypto.md) (`AGENTS.md` §8).

Цитування `[Ref N]` ведуть до [references.md](references.md). Розміри примітивів, поведінку та сигнатури крейтів перевірено 2026-11-04 на закріплених версіях у тимчасовому спайку поза репозиторієм.

## 1. Рішення власника

| № | Питання | Рішення |
| --- | --- | --- |
| **П1** | Частота ML-KEM у ratchet | `kem_every_k` = 4 за замовчуванням. Параметр лишається, значення уточнює симулятор. Аргумент щодо «запиши зараз, зламай потім» (§6.3) оформлюється в ADR. |
| **П2** | KDF, PRF і MAC | Усі на BLAKE3 (`derive_key`, `keyed_hash`) [Ref 11]. `hmac` і `hkdf` не додаються. Припущення про BLAKE3 як PRF оформлюється окремим ADR і абзацом у `protocol/crypto.md`. |
| **П3** | Перше повідомлення і `dest_tag` | `first_contact_tag_key` у контактній картці. Цей самий ключ є `hint_key` для `route_hint` (§7.2). |
| **П4** | Автентифікація в Sender Keys | Ефемерний Ed25519 на кожен ланцюг, публічний ключ у `SenderKeyDistribution`, підпис 64 байти на повідомлення, без ML-DSA. `SigDomain` не потрібен, бо це не identity-ключ. ADR: чому Ed25519 без PQ тут прийнятний. |
| **П5** | Noise | `Noise_XX/IK_25519_ChaChaPoly_BLAKE2s`, класичний. PQ-властивість лінка забезпечує `qrier-sync` (§7.4). У `qrier-crypto` додається лише доступ до rekey і handshake hash. |
| **П6** | Pepper і довжина PIN | Pepper обов'язковий: `pepper: &[u8; 32]` без `Option`. Мінімальну довжину PIN крейт не перевіряє, це робить `qrier-core` (≥ 6). |
| **П7** | Вікно `dest_tag` | ±2 доби, 5 тегів на контакт. |
| **П8** | Контактна картка і QR | Крейт дає лише байти. Формат зобов'язання: `node_id (32) ‖ first_contact_tag_key (32) ‖ expires_at (8) ‖ BLAKE3(повна картка)[0..16]`, разом 88 байтів. Повна картка йде по лінку або серією QR (етап 1). |

Схвалено запити: `nightly-2026-11-01` (minimal) в образі лише для `cargo fuzz`; `subtle`, `getrandom`, `rand_core`; dev: `proptest`, `serde_json`, `hex`; fuzz: `libfuzzer-sys`, `arbitrary`. Рішення щодо суперечностей внесено в [ARCHITECTURE.md](ARCHITECTURE.md).

## 2. Межі

**Входить:** гібридні ключі та підписи, комбайнер KEM, початок сесії, PQ Double Ratchet, Sender Keys, `dest_tag`, `ack_commit`, PoW, PIN-слоти, обгортка Noise.

**Не входить:** файловий ввід-вивід, годинник, мережа, async, SQL, формат bundle, CRDT, keystore ОС, base32 та 6-слівний fingerprint (потрібні лише інтерфейсу, з'являться пізніше).

**Інваріанти крейта:**

- `#![forbid(unsafe_code)]`, `#![deny(missing_docs)]`; жодних залежностей від tokio або сховища.
- Чисті функції: час передається як `now`, випадковість як `rng`, збереження стану виконує викликач через `to_bytes` і `from_bytes`.
- Секретні типи не реалізують `Clone`, `Copy` і `PartialEq`; `Debug` виводить `[REDACTED]`; при знищенні виконується `zeroize`.
- Порівняння секретів лише за сталий час. Помилка не розрізняє причин, які мали б лишитися прихованими: збій декапсуляції та підроблений тег обидва дають `CryptoError::Aead`.
- Під час розбору немає виділення пам'яті за довжиною з недовірених даних; усі ліміти перевіряються до розбору.

## 3. Структура модулів

```text
crates/qrier-crypto/
├── Cargo.toml
├── src/
│   ├── lib.rs           реекспорт, правила крейта
│   ├── error.rs         CryptoError
│   ├── kdf.rs           контексти derive_key, KDF ланцюгів
│   ├── test_rng.rs      детермінований RNG лише для тестів (`cfg(test)`, `#[path]`)
│   ├── aead.rs          ChaCha20-Poly1305, XChaCha20-Poly1305
│   ├── sig.rs           гібридний підпис Ed25519 + ML-DSA-65
│   ├── kem.rs           гібридний KEM X25519 + ML-KEM-768, комбайнер
│   ├── identity.rs      IdentityKeys, NodeId
│   ├── prekey.rs        PreKeyBundle (контактна картка), зобов'язання для QR, last-resort ключі
│   ├── session.rs       асинхронний початок сесії (аналог X3DH/PQXDH)
│   ├── ratchet.rs       PQ Double Ratchet із шифруванням заголовків
│   ├── sender_keys.rs   групові ланцюги
│   ├── tags.rs          TagKey, DestTag, Epoch, AckSecret
│   ├── pow.rs           PoW на Argon2id
│   ├── pin_slots.rs     файл PIN-слотів
│   └── noise.rs         обгортка snow без I/O
└── tests/
    ├── vectors/         зовнішні вектори, README із джерелами та sha256
    ├── kat_*.rs         перевірка на векторах
    └── scenarios.rs     сценарії DTN для ratchet
fuzz/                    спільний для workspace, поза members
```

Документація в тому самому PR: `docs/crates/qrier-crypto.md`, `docs/protocol/crypto.md`, ADR (§11).

## 4. Залежності

Кожна залежність додається окремим комітом з обґрунтуванням у момент першого використання. Версії закріплюються знаком `=`, що фіксує точку перевірки.

| Крейт | Версія | Фічі | Навіщо |
| --- | --- | --- | --- |
| `ml-kem` | 0.3.4 | `zeroize`; у dev також `hazmat` | ML-KEM-768 [Ref 5] |
| `ml-dsa` | 0.1.2 | `zeroize`, `alloc`, `rand_core` | ML-DSA-65 [Ref 6] |
| `ed25519-dalek` | 3.0.0 | `zeroize` | Ed25519 [Ref 7] |
| `x25519-dalek` | 3.0.0 | `zeroize`, `static_secrets` | X25519 [Ref 8] |
| `chacha20poly1305` | 0.11.0 | `zeroize` | AEAD [Ref 9] |
| `blake3` | 1.8.7 | `zeroize` | KDF, PRF, Node ID [Ref 11] |
| `argon2` | 0.6.0 | `alloc`, `zeroize` | PIN і PoW [Ref 10] |
| `snow` | 0.10.0 | без `default`, `use-chacha20poly1305`, `use-blake2`, `use-curve25519`, `use-getrandom` | Noise [Ref 14] |
| `zeroize` | 1.9.1 | `derive` | стирання секретів |
| `subtle` | 2.6.1 | | сталий час |
| `getrandom` | 0.4.3 | `sys_rng` | наразі лише dev: `SysRng` у доктестах; застосунок передає RNG через параметр |
| `rand_core` | 0.10.1 | | трейт `CryptoRng` в API |

Детермінованість симулятора забезпечує сам симулятор через свій RNG у параметрі `rng`; у крейті немає окремої фічі для цього. Лише для тестів: `serde_json`, `hex`, `proptest`. Лише у `fuzz/`: `libfuzzer-sys`, `arbitrary`.

**Перевірка спайком.** `cargo deny` для цього набору: `advisories ok`, `bans ok`, `sources ok`, ліцензії проходять із `deny.toml` у репозиторії. Властивості, які вплинули на план:

- Фіча `std` у `snow` активує `ring`, тобто другий криптобекенд (`std = [... ring/std ...]`). Тому `std` не вмикається; без неї `ring` у дереві відсутній.
- `snow` 0.10 тягне старіші `curve25519-dalek` 4.1.3 і `chacha20poly1305` 0.10.1 поруч із 5.0.0 та 0.11.0 у решті дерева. Це дві копії коду, чутливого до безпеки, у бінарнику. Альтернативи: перейти всім на старіші версії (тоді `rand_core` розійдеться з `ml-kem`) або написати власний `CryptoResolver` (код-склейка в крипто-шарі). Приймаю дублікат як менше зло, `multiple-versions = "warn"` лишає його видимим, рішення оформлюється ADR.
- `ml-kem` і `ml-dsa`, за їхньою документацією, ніколи не проходили незалежного аудиту [Ref 43]. У `ml-dsa` за останній рік опубліковано три вади, усі виправлені до 0.1.2: витік часу в Decompose [Ref 36], прийняття підписів із повторними індексами підказок [Ref 37], помилка в UseHint [Ref 38]. Отже: версії закріплено, повні вектори NIST проганяються на кожному оновленні, а `cargo deny` стежить за новими адвайзорі.

## 5. Гібридний KEM і комбайнер

### 5.1. Розміри

Значення виміряно на закріплених версіях і збігаються з FIPS 203/204.

| Об'єкт | Складники | Байтів |
| --- | --- | --- |
| Публічний ключ KEM | X25519 32 + ML-KEM `ek` 1184 | 1216 |
| Ciphertext KEM | X25519 32 + ML-KEM `ct` 1088 | 1120 |
| Секрет KEM (зерно) | X25519 32 + ML-KEM 64 | 96 |
| Публічний ключ підпису | Ed25519 32 + ML-DSA 1952 | 1984 |
| Підпис | Ed25519 64 + ML-DSA 3309 | 3373 |
| Секрет підпису (зерно) | Ed25519 32 + ML-DSA 32 | 64 |

### 5.2. Конструкція

Encapsulate `(pk_x, ek_m)`:

```text
(sk_e, ct_x) := X25519.KeyGen()                   // ct_x є ефемерним публічним ключем
ss_x         := X25519(sk_e, pk_x)
(ct_m, ss_m) := ML-KEM-768.Encaps(ek_m)
ss := Combine(ss_m, ss_x, ct_m, ct_x, ek_m, pk_x)
```

Decapsulate `(sk_x, dk_m, ct_x, ct_m)`:

```text
ss_x := X25519(sk_x, ct_x)
ss_m := ML-KEM-768.Decaps(dk_m, ct_m)             // виконується завжди, незалежно від ss_x
if ss_x є нульовим: повернути помилку              // перевірка після обох обчислень
ss := Combine(ss_m, ss_x, ct_m, ct_x, ek_m, pk_x)
```

Комбайнер:

```text
Combine = BLAKE3-derive_key(
    context = "qrier 2026-11-04 hybrid-kem v1",
    material = ss_m (32) ‖ ss_x (32) ‖ ct_m (1088) ‖ ct_x (32) ‖ ek_m (1184) ‖ pk_x (32)
)
```

Усі поля мають фіксовану довжину, тому конкатенація ін'єктивна і префікси довжини не потрібні. Контекст дає доменне розділення від решти KDF проєкту.

### 5.3. Обґрунтування

- **Секретність за умови стійкості хоча б одного компонента.** Схема належить до родини комбайнерів, для яких цю властивість доведено [Ref 31], [Ref 32], [Ref 30]. Обидва секрети входять до KDF, що вимагає `AGENTS.md` §3.
- **Відмінність від X-Wing.** X-Wing [Ref 30] не хешує `ct_m` і `ek_m`, спираючись на властивості саме ML-KEM. Ми додаємо обидва, бо `AGENTS.md` §3 вимагає обидва ciphertext і комбайнер тоді не залежить від тонких властивостей конкретного KEM. Ціна: хешування близько 2,3 КіБ на операцію.
- **BLAKE3 замість SHA3-256.** Доказ X-Wing спирається на SHA3-256 як PRF; для BLAKE3 окремого доказу цієї конструкції немає, і ми робимо припущення, що `derive_key` є PRF за секретним входом [Ref 11]. BLAKE3 також не належить до функцій, які схвалює NIST для такого комбайнера [Ref 29]. Це зазначається окремим ADR, абзацом у `protocol/crypto.md` і в майбутній статті (П2).

### 5.4. Обробка збоїв: де правило «без fallback» має нюанс

| Збій | Поведінка |
| --- | --- |
| Неправильна довжина ключа або ciphertext | `InvalidEncoding` |
| `ek_m` не проходить перевірку модуля FIPS 203 §7.2 (`EncapsulationKey::new`, перевірено спайком) | `InvalidKey` |
| Нульовий спільний секрет X25519 (RFC 7748 §6.1 [Ref 8], `was_contributory()`, перевірено спайком) | `KemFailure` |
| **Підмінений `ct_m`** | **ML-KEM не повертає помилки**: неявне відхилення FIPS 203 дає псевдовипадковий ключ (перевірено спайком). |

Останній рядок важливий: на рівні KEM такий збій неможливо виявити. Вимога «будь-який збій = помилка» виконується на наступному кроці, бо відмінний ключ дає `CryptoError::Aead` при розшифруванні. Rustdoc `decapsulate` прямо зазначає, що успіх виклику не доводить автентичності ciphertext, а наскрізний тест перевіряє, що підмінений `ct_m` завершується помилкою AEAD.

Запасного шляху немає на рівні типів: `Combine` приймає обидва секрети як обов'язкові масиви, тип `Option` не використовується.

### 5.5. API

```rust
pub struct HybridKemSecretKey;  // ZeroizeOnDrop, у пам'яті й у сховищі лише зерно
pub struct HybridKemPublicKey;
pub struct HybridCiphertext;
pub struct SharedSecret;        // 32 байти, ZeroizeOnDrop, без Clone

impl HybridKemSecretKey {
    pub fn generate<R: CryptoRng + ?Sized>(rng: &mut R) -> Self;
    pub fn from_seed(seed: &[u8; 96]) -> Self;
    pub fn to_seed(&self) -> Zeroizing<[u8; 96]>;
    pub fn public_key(&self) -> &HybridKemPublicKey;
    pub fn decapsulate(&self, ct: &HybridCiphertext) -> Result<SharedSecret, CryptoError>;
}

impl HybridKemPublicKey {
    pub const LEN: usize = 1216;
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError>;
    pub fn to_bytes(&self) -> [u8; Self::LEN];
    pub fn encapsulate<R: CryptoRng + ?Sized>(
        &self,
        rng: &mut R,
    ) -> Result<(HybridCiphertext, SharedSecret), CryptoError>;
}

impl HybridCiphertext {
    pub const LEN: usize = 1120;
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError>;
    pub fn to_bytes(&self) -> [u8; Self::LEN];
}
```

## 6. Ідентичність, сесії, ratchet

### 6.1. Гібридний підпис

Підписується `M' = "qrier hybrid-sig v1" ‖ domain (1 байт) ‖ node_id (32) ‖ msg`. Ed25519 підписує `M'`; ML-DSA підписує `M'` із контекстом `"qrier-hybrid-v1"`. Прив'язка до `node_id` об'єднує два публічні ключі: підпис не можна перенести на чужу комбінацію ключів чи видалити один компонент.

- Перевірка виконує обидва алгоритми незалежно від результату першого; успіх лише за обох. Ed25519 перевіряється через `verify_strict`.
- ML-DSA: `Signer` у крейті детермінований (перевірено спайком), тому використовується `sign_randomized` (hedged-режим FIPS 204). Детерміноване підписання доступне лише векторам у тестах.
- Домени задані переліком `SigDomain { PreKeyBundle, GroupOp, ChannelPost }`, тому підписати повідомлення API не дозволяє на рівні типів (deniability, `AGENTS.md` §3). «Я знаю A» в web-of-trust та introductions поза етапом 0; новий домен лише за рішенням власника.

```rust
pub enum SigDomain { PreKeyBundle, GroupOp, ChannelPost }

impl IdentityKeys {
    pub fn generate<R: CryptoRng + ?Sized>(rng: &mut R) -> Self;
    pub fn from_seed(seed: &[u8; 160]) -> Self; // підпис 64 + KEM 96
    pub fn to_seed(&self) -> Zeroizing<[u8; 160]>;
    pub fn public(&self) -> &IdentityPublic;
    pub fn node_id(&self) -> NodeId;
    pub fn sign<R: CryptoRng + ?Sized>(
        &self, domain: SigDomain, msg: &[u8], rng: &mut R,
    ) -> Result<HybridSignature, CryptoError>;
}

impl IdentityPublic {
    pub const LEN: usize = 3200; // 1984 + 1216
    pub fn node_id(&self) -> NodeId; // BLAKE3(identity pub keys)
    pub fn verify(
        &self, domain: SigDomain, msg: &[u8], sig: &HybridSignature,
    ) -> Result<(), CryptoError>;
}
```

### 6.2. Початок сесії

Вибрано «одразу Double Ratchet»: варіант Noise XX з архітектури потребує інтерактивності, якої в DTN немає. Схема аналогічна X3DH/PQXDH [Ref 16], [Ref 17], але всі кроки до адресата є гібридними:

```text
A знає: IdentityPublic_B, PK_B (одноразовий або last-resort), перевірений підпис bundle.

(ct_1, ss_1) := Encaps(IK_B.kem)                  // прив'язка до identity B
(ct_2, ss_2) := Encaps(PK_B)                       // forward secrecy
dh_a         := X25519(ik_A.x, PK_B.x)             // deniable-автентифікація A, нульовий результат = помилка
SK := BLAKE3-derive_key("qrier 2026-11-04 session-init v1",
        ss_1 ‖ ss_2 ‖ dh_a ‖ node_id_A ‖ node_id_B ‖ prekey_id ‖ ct_1 ‖ ct_2)
```

**Відоме обмеження.** Автентифікація ініціатора в цій схемі лише класична. Те саме визнає PQXDH: постквантова deniable-автентифікація залишається відкритою задачею [Ref 17]. Постквантовий підпис A зламав би deniability, тому його свідомо немає. Квантовий зловмисник у майбутньому не зможе розшифрувати записане, але під час активної атаки зможе видати себе за A для B.

Для стійкості до втрат усі повідомлення A до першої відповіді повторюють `Initiation`. Обробка в B ідемпотентна за `init_id = BLAKE3(ct_1 ‖ ct_2)`, одноразовий ключ видаляється після першого успішного розшифрування.

```rust
impl PreKeyBundle {
    pub fn create<R: CryptoRng + ?Sized>(
        identity: &IdentityKeys, prekey: &PreKeyPublic, first_contact_tag_key: &TagKey,
        expires_at: u64, rng: &mut R,
    ) -> Result<Self, CryptoError>;
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError>;
    pub fn to_bytes(&self) -> Vec<u8>;
    /// Перевіряє підпис і термін дії; лише результат можна передати до `Session::initiate`.
    pub fn verify(self, now: u64) -> Result<VerifiedPreKeyBundle, CryptoError>;
    /// Зобов'язання для QR: 88 байтів (П8).
    pub fn commitment(&self) -> ContactCommitment;
}

impl ContactCommitment {
    pub const LEN: usize = 88;
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError>;
    pub fn to_bytes(&self) -> [u8; Self::LEN];
    /// Звіряє повну картку зі зобов'язанням за сталий час: `node_id`, ключ тега, термін і хеш.
    pub fn matches(&self, card: &PreKeyBundle) -> bool;
}

impl Session {
    pub fn initiate<R: CryptoRng + ?Sized>(
        me: &IdentityKeys, peer: &VerifiedPreKeyBundle, config: SessionConfig,
        sender: SenderForm, rng: &mut R,
    ) -> Result<Self, CryptoError>;
    /// Детермінований; змінює пул лише після успішного AEAD. Ідемпотентний за `init_id`.
    pub fn respond(
        me: &IdentityKeys, pool: &mut PreKeyPool, first: &FirstMessage,
        known_peer: impl FnOnce(&NodeId) -> Option<IdentityPublic>,
        aad: &[u8], config: SessionConfig, now: u64,
    ) -> Result<Responded, CryptoError>;
}
```

### 6.3. PQ Double Ratchet і ціна в DTN

Основа: Double Ratchet [Ref 15], модульна модель безпеки [Ref 33], ідея рідкісних PQ-кроків [Ref 34]. Симетричні ланцюги незмінні: `ck' = keyed_hash(ck, 0x01)`, `mk = keyed_hash(ck, 0x02)`.

```text
На кроці DH:      RK', CK, NHK := KDF_RK(RK, X25519(DHs, DHr))
На кроці з KEM:   RK', CK, NHK := KDF_RK(RK, Combine(ss_m, ss_x, ct_m, ct_x, ek_m, pk_x))
```

Рішення, яких немає в архітектурі, але без яких вона не працює:

1. **Шифрування заголовків є обов'язковим** (варіант зі специфікації [Ref 15]). Відкритий ключ ratchet у заголовку є сталим значенням на весь ланцюг. Кур'єр міг би зв'язати за ним bundle різних діб, і добова ротація `dest_tag` втратила б сенс.
2. **`ek` і `ct` повторюються в кожному повідомленні ланцюга.** В DTN перше повідомлення ланцюга може загубитися або прийти останнім, а без `ct` неможливо вивести наступний корінь.

Розміри з п. 2 визначають вартість:

| Випадок | Накладні витрати ratchet | Мінімальний клас bundle |
| --- | --- | --- |
| Ланцюг без KEM | 99 байтів | 1 KiB |
| Ланцюг із `ct` або `ek` | 1187 або 1283 байти | **4 KiB** |
| Ланцюг з `ek` і `ct` (лише K = 1) | 2371 байт | **4 KiB** |
| Перше повідомлення, B знає A | 2442 байти | 4 KiB |
| Перше повідомлення, B не знає A (додається `IdentityPublic`) | 5610 байтів | **16 KiB** |

Заголовок bundle додає близько 89 байтів до postcard-кодування. За бюджету архітектури 190 КБ на контакт BLE: K = 1 зробив би кожне direct-повідомлення пакетом 4 KiB, тобто близько 46 на контакт замість приблизно 185 для класу 1 KiB. Тому за замовчуванням K = 4 (П1).

**Чому K не впливає на «запиши зараз, зламай потім».** Корінь `RK` від початку містить ML-KEM-секрет, а кожен наступний крок лише додає ентропію. Зловмисник, який лише записує трафік, отримає результати X25519, але не `RK`. K визначає лише, як швидко сесія відновиться проти квантового зловмисника **після компрометації пристрою**. Це аналіз на основі [Ref 33] та [Ref 34], формального доказу для нашої конструкції немає.

При K > 1 PQ-крок розподіляється на два напрямки: один бік публікує `ek` (+1184 байти), інший відповідає `ct` (+1088 байтів), обидва в межах 4 KiB; проміжні ланцюги вкладаються в 1 KiB.

### 6.4. Параметри та API

| Параметр | Значення | Обґрунтування |
| --- | --- | --- |
| `kem_every_k` | 4 (П1) | рішення власника; значення уточнює симулятор |
| `max_kem_every_k` | 8, абсолютна межа 64 | рішення власника: відповідач відхиляє більший K ініціатора (ADR-0007) |
| `max_skip` на ланцюг | 1000 | специфікація [Ref 15] вимагає межу; значення перевіряється симулятором |
| `max_skipped_total` | 2000 | межа пам'яті стану проти підроблених номерів |
| Термін життя пропущених ключів | 30 діб | максимальний TTL bundle |

Стан змінюється **лише після успішного AEAD**: підроблений bundle не повинен просувати ratchet. Обмеження: крейт веде одну сесію на об'єкт. Одночасний початок сесії двома сторонами вирішує рівень вище, правило фіксується в `protocol/crypto.md`.

```rust
pub struct SessionConfig {
    pub kem_every_k: u32,
    pub max_kem_every_k: u32,
    pub max_skip: u32,
    pub max_skipped_total: u32,
}

impl Session {
    pub fn encrypt<R: CryptoRng + ?Sized>(
        &mut self, plaintext: &[u8], aad: &[u8], rng: &mut R,
    ) -> Result<Vec<u8>, CryptoError>;
    pub fn decrypt(
        &mut self, wire: &[u8], aad: &[u8], now: u64,
    ) -> Result<Zeroizing<Vec<u8>>, CryptoError>;
    pub fn send_tag_key(&self) -> &TagKey;
    pub fn recv_tag_key(&self) -> &TagKey;
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>>;
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError>;
}
```

## 7. Sender Keys, теги, PoW, Noise

### 7.1. Sender Keys

Симетричний ланцюг кожного відправника розсилається через 1:1-сесії [Ref 18]; ротація при виключенні учасника виконується викликачем (`qrier-group` поза етапом 0). Властивості: forward secrecy всередині ланцюга, без post-compromise security.

Автентифікація відправника всередині групи (П4): кожен ланцюг має власний ефемерний ключ Ed25519, публічна частина йде в `SenderKeyDistribution`. Кожне повідомлення містить підпис (64 байти) над `chain_id ‖ counter ‖ ciphertext` (рішення власника), перевірка виконується до розшифрування. Це не identity-ключ, тому `SigDomain` не застосовується; `AGENTS.md` §3 забороняє саме identity-підпис на повідомленнях, а deniability зберігається, бо ключ розходиться лише через deniable 1:1-сесії. Обґрунтування наведено в ADR-0010.

```rust
impl SenderKeyChain {
    pub fn generate<R: CryptoRng + ?Sized>(rng: &mut R) -> Self;
    pub fn distribution(&self) -> SenderKeyDistribution;
    /// Шифрує і підписує повідомлення ефемерним ключем ланцюга.
    pub fn encrypt(&mut self, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, CryptoError>;
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>>;
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError>;
}
impl SenderKeyReceiver {
    pub fn from_distribution(d: &SenderKeyDistribution) -> Self;
    pub fn decrypt(
        &mut self, wire: &[u8], aad: &[u8], now: u64,
    ) -> Result<Zeroizing<Vec<u8>>, CryptoError>;
    pub fn expire_skipped(&mut self, now: u64);
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>>;
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError>;
}
pub fn chain_id_of(wire: &[u8]) -> Result<[u8; 16], CryptoError>;
```

### 7.2. `dest_tag`, `route_hint` і `ack_commit`

```text
dest_tag(key, epoch)   = BLAKE3-keyed_hash(key, "qrier dest-tag v1" ‖ epoch_le)[0..16]
route_hint(key, epoch) = BLAKE3-keyed_hash(key, "qrier route-hint v1" ‖ epoch_le)[0..16]
epoch                  = floor(unix_seconds / 86400)
ack_commit             = BLAKE3(ack_secret)[0..16]
```

Ключі напрямків `A→B` і `B→A` різні та виводяться з `SK`; вони не змінюються кроками ratchet, щоб обидві сторони завжди обчислювали однаковий тег, а втрата повідомлень не ламала розпізнавання. Порівняння `ack_commit` виконується за сталий час.

`first_contact_tag_key` випадковий, входить до контактної картки й використовується для двох тегів: `dest_tag` першого повідомлення і `route_hint` усіх повідомлень цьому контакту. Мітки різні, щоб значення не збігалися: інакше кур'єр міг би зіставити `route_hint` одних пакетів із першим повідомленням у тій самій епосі.

```rust
impl TagKey {
    pub fn generate<R: CryptoRng + ?Sized>(rng: &mut R) -> Self;
    pub fn dest_tag(&self, epoch: Epoch) -> DestTag;
    pub fn route_hint(&self, epoch: Epoch) -> RouteHint;
    /// `dest_tag` повідомлень до першої відповіді від `first_contact_tag_key`.
    pub fn first_contact_tag(&self, epoch: Epoch) -> DestTag;
    /// Теги вікна ±2 доби (П7).
    pub fn window(&self, now: Epoch) -> [DestTag; 5];
    pub fn route_hint_window(&self, now: Epoch) -> [RouteHint; 5];
}
impl Epoch  { pub fn from_unix(seconds: u64) -> Self; pub fn index(self) -> u64; }
impl AckSecret {
    pub fn generate<R: CryptoRng + ?Sized>(rng: &mut R) -> Self;
    pub fn commit(&self) -> AckCommit;
    pub fn verify(revealed: &[u8; 32], commit: &AckCommit) -> bool;
}
```

### 7.3. PoW

Перевіряється умова: `leading_zero_bits(Argon2id(nonce, salt = challenge)) ≥ d`. Крейт приймає лише 32-байтовий `challenge`; що саме до нього входить (передусім `dest_tag` для прив'язки до адресата), визначає `qrier-bundle`.

Перевірка коштує одне обчислення Argon2. Це ціна memory-hard-підходу: кур'єр витрачає час на кожен сторонній пакет, тож під час затоплення перевірка сама стає навантаженням. Тому PoW має йти після квот на peer (`qrier-sync`). Параметри (`m`, `t`, `d` за класом розміру) не зафіксовано (рішення власника, ADR-0011): вони вибираються вимірюванням на цільовому обладнанні з результатом у `research/`. Орієнтир архітектури: 64 КіБ приблизно за 10 с CPU телефону.

```rust
pub struct PowParams { pub mem_kib: u32, pub iterations: u32, pub difficulty_bits: u8 }
pub fn pow_solve(
    challenge: &[u8; 32], params: PowParams, start: u64, max_attempts: u64,
) -> Result<[u8; 8], CryptoError>;
pub fn pow_verify(challenge: &[u8; 32], nonce: &[u8; 8], params: PowParams) -> Result<(), CryptoError>;
```

### 7.4. Noise

Обгортка без I/O над `snow`, яку використає `qrier-sync`. `prologue` = версія протоколу ‖ transport id (рішення власника), тому зміна будь-якого з них призведе до збою рукостискання.

`snow` дає `get_handshake_hash()` лише на стані рукостискання, тому обгортка зберігає hash під час `into_transport` і надає його разом із ручним rekey (`TransportState::rekey_manually`).

**План для `qrier-sync` (П5).** Сам Noise класичний. Після рукостискання вузли обмінюються гібридними KEM ciphertext на ефемерні ключі й виконують rekey обох напрямків ключем, виведеним із `handshake_hash ‖ hybrid_ss`, після чого лінк стійкий і до квантового зловмисника. Кроки будуть описані в плані `qrier-sync`; `qrier-crypto` дає лише `HybridKemSecretKey`, `handshake_hash`, `rekey` і KDF.

```rust
pub enum InitiatorPattern<'a> { Xx, Ik { remote_static: &'a [u8; 32] } }
pub enum ResponderPattern { Xx, Ik }
pub struct NoisePrologue { pub protocol_version: u16, pub transport_id: u16 }

impl NoiseTransport {
    pub fn handshake_hash(&self) -> &[u8; 32];
    pub fn rekey(&mut self, initiator_key: &[u8; 32], responder_key: &[u8; 32]);
    pub fn write_message(&mut self, payload: &[u8], out: &mut [u8]) -> Result<usize, CryptoError>;
    pub fn read_message(&mut self, msg: &[u8], out: &mut [u8]) -> Result<usize, CryptoError>;
}

impl NoiseHandshake {
    pub fn initiator(p: InitiatorPattern<'_>, local: &LinkKey, prologue: NoisePrologue) -> Result<Self, CryptoError>;
    pub fn responder(p: ResponderPattern, local: &LinkKey, prologue: NoisePrologue) -> Result<Self, CryptoError>;
    pub fn write_message(&mut self, payload: &[u8], out: &mut [u8]) -> Result<usize, CryptoError>;
    pub fn read_message(&mut self, msg: &[u8], out: &mut [u8]) -> Result<usize, CryptoError>;
    pub fn is_finished(&self) -> bool;
    pub fn into_transport(self) -> Result<NoiseTransport, CryptoError>;
}
```

## 8. PIN-слоти з decoy

### 8.1. Вимоги

З архітектури: без «трьох слотів», що видавали б наявність duress; файл із N записами, частина яких випадкові; кожен PIN перевіряється спробою розшифрування. Термінологія: **decoy-запис** є випадковими байтами у файлі, **duress-профіль** є окремою базою, яку відкриває duress-PIN.

### 8.2. Формат файлу

Файл має фіксований розмір 874 байти незалежно від кількості PIN.

| Поле | Байтів | Зміст |
| --- | --- | --- |
| `version` | 1 | версія формату |
| `m_kib` | 4 | Argon2id, пам'ять (LE) |
| `t` | 4 | Argon2id, ітерації (LE) |
| `p` | 1 | Argon2id, лінії |
| `salt` | 32 | випадкова сіль, єдина на файл |
| `slots[8]` | 8 × 104 | усі записи однакові за форматом |

Запис має вигляд `nonce (24) ‖ ciphertext (64) ‖ tag (16)` для XChaCha20-Poly1305 [Ref 42]. Decoy-запис є 104 випадковими байтами; шифротекст AEAD зовні не має відрізнятися від них.

Вміст справжнього запису (64 байти): `kind` (`Normal`, `Duress`, `Nuke`), `occupied_mask`, 30 байтів резерву, `profile_key` (32 байти, ключ бази; у nuke-запису випадковий).

**Параметри за замовчуванням:** `t = 3`, `m = 64 МіБ`, `p = 1`. Це другий рекомендований набір RFC 9106 §4 [Ref 10] зі зменшенням `p` з 4 до 1, бо паралельне виконання потребує додаткової залежності. Час на телефоні ще має бути виміряний, можлива зміна через ADR. `from_bytes` відхиляє параметри поза межами (`m` від 16 384 до 262 144 КіБ, `t` від 1 до 8, `p` від 1 до 4; ADR-0013), щоб підроблений файл не міг запросити гігабайти пам'яті.

### 8.3. Розблокування

```mermaid
flowchart TD
    PIN["PIN"] --> A["master = Argon2id(PIN, salt, secret = pepper)<br/>рівно одне обчислення"]
    A --> B["Для кожного i від 0 до 7:<br/>key_i = derive_key(master, i)<br/>спроба AEAD з AAD = заголовок, i"]
    B --> C["Цикл ніколи не переривається достроково;<br/>результат вибирається через subtle"]
    C --> D{"Є запис, що розшифрувався?"}
    D -->|Ні| E["WrongPin"]
    D -->|Так| F["Unlocked { kind, slot, profile_key }"]
```

Властивості:

- **Один виклик Argon2 на спробу.** Час не залежить від кількості реальних записів.
- **Перевіряються завжди всі записи.** Дострокове завершення видало б індекс запису через час. Позиції справжніх записів випадкові. Тест підраховує кількість спроб AEAD через лічильник `cfg(test)`.
- **Запис прив'язаний до заголовка й індексу** через AAD, тому записи не можна переставляти, а параметри Argon2 непомітно занижувати.
- **Крейт не виконує дій.** Він повертає `kind`, а nuke виконує викликач. На рівні `qrier-core` порядок такий: спочатку знищити pepper у keystore (crypto-erase), потім перезаписати файли. Перезапис на флеш-пам'яті не гарантує стирання, тому основним є видалення ключа, що вже зазначено в архітектурі.

### 8.4. Запис, не руйнуючи чужих слотів

Існує проблема, відома з прихованих томів. Сесія, відкрита одним PIN, **за задумом не бачить**, які інші записи є справжніми, тому може випадково перезаписати чужий слот.

Рішення: лише запис `Normal` містить `occupied_mask`. Додавати записи може лише сесія `Normal`; у записах `Duress` маска містить лише власний індекс, тому відкрита під примусом сесія не може нічого дізнатися й нічого затерти. Зміна PIN переписує лише власний запис, зі збереженням єдиної солі. При цьому збіг нового PIN з наявним перевіряється спробою розблокування.

### 8.5. Від чого це не захищає

Це найслабше місце схеми, і про нього слід говорити прямо.

| Загроза | Наслідок | Міра |
| --- | --- | --- |
| **Офлайн-перебір PIN.** Є копія файлу, 6 цифр = 10⁶ варіантів, Argon2 уповільнює лише лінійно. | За знання pepper зловмисник знаходить **усі** PIN, зокрема duress і nuke, і заперечення втрачає сенс. Лічильник спроб у файлі не допомагає: файл можна скопіювати. | Обов'язковий `pepper` із keystore через параметр `secret` в Argon2id (П6). Перебір тоді можливий лише на пристрої. Без апаратного keystore pepper можна витягти, і захист тримається лише на довжині PIN, про що попереджає інтерфейс. |
| **Кілька знімків у часі.** Порівняння двох копій показує, які записи змінювалися [Ref 35]. | Виявляється кількість активних слотів. | Частково. Повне вирішення потребує перешифрування всіх записів, що неможливо без знання всіх PIN. Обмеження документується. |
| **Сторонні сліди.** Журнали ОС, розмір і час зміни баз, кеші застосунків [Ref 35]. | Основна база зростає, а duress-база ні. Сама кількість файлів може видати наявність другого профілю. | Поза цим крейтом. Вимога до `qrier-store` і `qrier-core`: файл другої бази існує завжди й однакового розміру. Записано в [plan-store.md](plan-store.md). |
| **Примус видати справжній PIN** | Розшифрований запис `Normal` містить `occupied_mask`, тож зловмисник дізнається про наявність інших слотів. | Прийнято: на цей момент він уже має доступ до справжніх даних. |

### 8.6. API

Крейт не працює з файлами: лише байти. Мінімальну довжину PIN перевіряє `qrier-core` (≥ 6).

```rust
pub enum SlotKind { Normal, Duress, Nuke }
pub struct ProfileKey;   // 32 байти, ZeroizeOnDrop
pub struct Unlocked { /* kind, slot, profile_key, ключ запису */ }

impl Unlocked {
    pub fn kind(&self) -> SlotKind;
    pub fn slot(&self) -> u8;
    pub fn profile_key(&self) -> &ProfileKey;
}

impl SlotFile {
    pub const LEN: usize = 874;
    pub fn create<R: CryptoRng + ?Sized>(
        pin: &[u8], pepper: &[u8; 32], params: SlotParams, rng: &mut R,
    ) -> Result<(Self, Unlocked), CryptoError>;
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError>;
    pub fn to_bytes(&self) -> [u8; Self::LEN];
    pub fn unlock(&self, pin: &[u8], pepper: &[u8; 32]) -> Result<Unlocked, CryptoError>;
    /// Лише для сесії `Normal`; інакше повертає помилку.
    pub fn add_slot<R: CryptoRng + ?Sized>(
        &mut self, session: &Unlocked, pin: &[u8], pepper: &[u8; 32],
        kind: SlotKind, rng: &mut R,
    ) -> Result<ProfileKey, CryptoError>;
    pub fn change_pin<R: CryptoRng + ?Sized>(
        &mut self, session: &mut Unlocked, new_pin: &[u8], pepper: &[u8; 32], rng: &mut R,
    ) -> Result<(), CryptoError>;
}
```

## 9. Тести

### 9.1. Зовнішні вектори

Вектори зберігаються в `tests/vectors/` без завантаження під час тестів: збірка офлайн і відтворювана. У `tests/vectors/README.md` — джерело, commit, sha256 і спосіб фільтрації кожного файлу.

| Примітив | Джерело | Що перевіряється |
| --- | --- | --- |
| ML-KEM-768 | NIST ACVP [Ref 39]: `gen-val/json-files/ML-KEM-keyGen-FIPS203`, `ML-KEM-encapDecap-FIPS203` (`internalProjection.json`) | генерація із зерна; інкапсуляція (`encapsulate_deterministic`, фіча `hazmat` лише в dev); декапсуляція, зокрема неявне відхилення |
| ML-DSA-65 | NIST ACVP [Ref 39]: `ML-DSA-keyGen-FIPS204`, `ML-DSA-sigGen-FIPS204`, `ML-DSA-sigVer-FIPS204` | генерація із зерна; підпис (`sign_internal`); перевірка, зокрема негативні випадки |
| Ed25519 | RFC 8032 §7.1 [Ref 7] | TEST 1–3, SHA(abc) |
| X25519 | RFC 7748 §5.2, §6.1 [Ref 8] | функція X25519, ітерації, обмін DH, відхилення точок малого порядку |
| ChaCha20-Poly1305 | RFC 8439 §2.8.2 [Ref 9] | приклад AEAD |
| XChaCha20-Poly1305 | draft-irtf-cfrg-xchacha-03, A.3.1 [Ref 42] | приклад AEAD |
| BLAKE3 | офіційний `test_vectors.json` [Ref 41] | `hash`, `keyed_hash`, `derive_key` |
| Argon2id | RFC 9106 §5.3 [Ref 10] | тестовий вектор із секретом і AD |
| Noise | `tests/vectors/cacophony.txt` із репозиторію `snow` [Ref 40] (наявність `Noise_XX_25519_ChaChaPoly_BLAKE2s` та `Noise_IK_...` перевірено) | обгортка відтворює повідомлення за зафіксованих ефемерних ключів |

Файли ACVP охоплюють усі набори параметрів і важать від 0,6 до 9 МБ. До репозиторію потрапляють лише групи ML-KEM-768 та ML-DSA-65, фільтрує їх `examples/filter_acvp.rs`. Ці вектори перевіряють залежності й захищають від регресій при їх оновленні.

**Власних конструкцій зовнішні вектори не покривають.** Для комбайнера, гібридного підпису, ratchet і слотів будуть зафіксовані власні KAT у `tests/vectors/qrier-*.json`. Вони ловлять лише випадкову зміну формату й не є незалежною перевіркою правильності; їх буде наведено в `protocol/crypto.md` як приклади у hex.

### 9.2. Властивості та сценарії

| Модуль | Перевірки |
| --- | --- |
| `kem` | кругові тести; зміна будь-якого байта `ct_x` або `ct_m` дає інший секрет; `ek` поза модулем та нульовий X25519 дають помилку; `ek_m` і `pk_x` входять до KDF |
| `sig` | кругові тести; підробка будь-якого з двох підписів дає помилку; заміна домену, `node_id` або компонента дає помилку |
| `prekey` | зобов'язання займає 88 байтів; підмінена картка чи будь-яке поле зобов'язання не проходить `matches` |
| `session` | прострочений bundle не проходить; непідписаний тип неможливо передати в `initiate` (`compile_fail`-доктест); повторний `Initiation` ідемпотентний |
| `ratchet` | **DTN-сценарії:** довільне переставлення, дублікати, втрата першого повідомлення ланцюга, одночасне надсилання, розрив на кілька кроків; `max_skip`; пропущені ключі зникають за терміном |
| `ratchet` | підроблений пакет не змінює стан (порівняння `to_bytes` до й після); круговий тест стану між будь-якими двома повідомленнями; у серіалізованому стані немає старих ключів повідомлень (forward secrecy) |
| `ratchet` | копія стану, узята в момент t, перестає розшифровувати через K кроків із KEM (post-compromise security); `kem_every_k` = 1, 2, 8 дають однаковий результат для прикладної логіки |
| `ratchet` | модель на `proptest`: випадкові послідовності дій двох сторін; усе надіслане й доставлене збігається, жодної паніки |
| `sender_keys` | порядок, пропуски, дублікати, підміна; forward secrecy; повідомлення, зашифроване іншим учасником із чужим ключем ланцюга без чужого ключа Ed25519, відхиляється |
| `tags` | теги різні між епохами та напрямками; вікно ±2 дає 5 тегів; `dest_tag` і `route_hint` одного ключа та епохи різні |
| `noise` | handshake hash збігається в обох сторін; після `rekey` однаковими ключами трафік проходить, за різними дає помилку |
| `pow` | правильний розв'язок проходить, зміна `challenge` або `nonce` дає помилку; вичерпання `max_attempts` |
| `pin_slots` | незмінний розмір файлу за 1–8 записів; `Normal`, `Duress`, `Nuke`, неправильний PIN; завжди 8 спроб AEAD; перестановка записів та зміна заголовка дають помилку; інший pepper дає `WrongPin`; `Duress` не може додавати записи; зміна PIN не торкається чужих записів; грубі параметри Argon2 у файлі відхиляються |
| Секрети | `compile_fail`-доктести на `Clone`; `Debug` не містить байтів; `zeroize` очищає поля власних типів |

Сталий час не перевіряється автоматично: для статистичного виміру на кшталт dudect потрібен окремий запит.

### 9.3. Fuzz-цілі

Спільний каталог `fuzz/` поза workspace, щоб `just fuzz <t>` працював незмінно для всіх крейтів. На stable `cargo fuzz` не працює (перевірено), тому образ містить `nightly-2026-11-01` лише для цього рецепта.

| Ціль | Вхід | Інваріант |
| --- | --- | --- |
| `crypto_kem_parse` | байти ключів і ciphertext, виклик `decapsulate` | без паніки |
| `crypto_identity_parse` | `IdentityPublic`, `HybridSignature`, `verify` | без паніки |
| `crypto_prekey_parse` | `PreKeyBundle::from_bytes`, `verify` | без паніки, прийнято лише валідний підпис |
| `crypto_session_state` | `Session::from_bytes` | без паніки, ліміти пам'яті |
| `crypto_ratchet_decrypt` | фіксована сесія + довільний пакет | без паніки, стан не змінюється при помилці |
| `crypto_ratchet_model` | `arbitrary`-послідовність дій двох сторін | усе доставлене збігається з надісланим |
| `crypto_sender_key` | `SenderKeyDistribution`, пакет | без паніки |
| `crypto_slot_file` | `SlotFile::from_bytes`, `unlock` | без паніки, Argon2 не виходить за межі пам'яті |
| `crypto_noise_read` | `read_message` на кожному кроці рукостискання | без паніки |

`cfg(fuzzing)` знижує параметри Argon2 і додає `Session::fuzz_seal_header`: без нього випадкові байти не проходять AEAD заголовка, а цей метод дає цілі можливості зловмисного співрозмовника, який має ключ заголовка. Криптографічні перевірки не вимикаються.

## 10. Порядок реалізації

Кожен пункт є окремими комітами зі зміною документації. Перед PR: зелений `just check`, `just ci`, короткий прогін усіх fuzz-цілей.

1. `nightly-2026-11-01` в образі, `just fuzz` через нього. Підключення крейта; видалення запобіжника порожнього workspace з `justfile`; видалення запису про порожнечу в `overview.md`.
2. `error`, `kdf`, `aead`, вектори RFC 8439, XChaCha, BLAKE3.
3. `kem` із векторами ACVP і RFC 7748.
4. `sig`, `identity` із векторами ACVP і RFC 8032.
5. `prekey`, `session`.
6. `ratchet`, сценарії DTN.
7. `sender_keys`, `tags`, `pow`.
8. `pin_slots`.
9. `noise` із векторами Noise.
10. Fuzz-цілі; `docs/crates/qrier-crypto.md`, `docs/protocol/crypto.md`; `docs/pr-qrier-crypto.md`.

## 11. ADR, що виникнуть

BLAKE3 як KDF і PRF (припущення про PRF); конструкція комбайнера та відмінність від X-Wing; гібридний підпис і hedged ML-DSA; nightly для фаззингу і `fuzz/` поза workspace; початок сесії без PQ-автентифікації ініціатора; K = 4 і чому K не впливає на «запиши зараз, зламай потім»; шифрування заголовків ratchet; повторення `ek` і `ct` у ланцюзі; `first_contact_tag_key`, зобов'язання для QR і `route_hint`; Sender Keys: чому Ed25519 без PQ прийнятний; `snow` без `std` і дублікати залежностей; PQ-rekey лінка; PIN-слоти (N = 8, єдина сіль, `occupied_mask`); параметри Argon2; обов'язковий pepper; параметри PoW.

## 12. Відомі обмеження після завершення

- Немає незалежного аудиту ні залежностей [Ref 43], ні власного ratchet та комбайнера. Архітектура відносить зовнішній аудит до v1.
- Сталий час гарантується лише в межах можливостей крейтів і компілятора; автоматичної перевірки немає.
- `zeroize` стирає поточне місце зберігання, але не копії, зроблені компілятором під час переміщення, чи сторінки у swap.
- Автентифікація ініціатора стійка лише проти класичного зловмисника. Те саме стосується Noise-лінка до PQ-rekey, що виконує `qrier-sync`, та підписів Sender Keys.
- Заперечуваність профілів обмежена загрозами §8.5.
