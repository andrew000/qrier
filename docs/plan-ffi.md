# План гілки `ffi` — місток Rust ↔ Kotlin (етап 2, гілка 3)

**Статус:** план на рішення власника, коду немає. Гілка `ffi` від `master` після злиття `core-session` (`1204684`): `qrier_core::session`, на якому стоїть план, уже в `master`. Ця гілка має зупинку на план і на PR ([plan-stage2.md](plan-stage2.md), відповідь 16), бо з'являється новий API.

**Що робить гілка.** Новий крейт `qrier-ffi` (`cdylib` + `lib`) експортує через UniFFI [Ref 104] API, з яким працюватиме Android-застосунок. Основа API:
- життєвий цикл профілю з `qrier_core::session` (гілка `core-session`);
- команди відкритого вузла, як у десктопа;
- події.

Kotlin-прив'язки генеруються в образі `android`, а тести без телефона йдуть у контейнері. Застосунку в цій гілці ще немає: він з'являється на гілці `android-app`.

**Чого гілка не робить:**
- LAN на телефоні — це гілка `android-lan`: там MulticastLock, прив'язка до Wi-Fi, фонова служба. У `qrier-ffi` закладено лише місце для транспортів;
- QR — гілка `cards-v2`;
- BLE — гілка `android-ble`.

## 1. Що бачить Kotlin

Прив'язки UniFFI, proc-макроси, пін `uniffi =0.32.2` (окремий коміт із обґрунтуванням, `AGENTS.md` §4). Ідентифікатори Kotlin — camelCase, згенеровані з Rust.

### Об'єкт `QrierNode`

Один на процес, живе в об'єкті рівня `Application`. Конструктор: `QrierNode(config: NodeConfig, vault: SecretVault, events: EventSink)`.

| Функція Kotlin | Rust | Що робить | Поверх чого |
| --- | --- | --- | --- |
| `suspend fun state(): NodeState` | `state` | фаза, сховище секретів, межі вводу | `Session::state` |
| `suspend fun create(pin: ByteArray, size: ProfileSizeChoice, progress: CreateProgress)` | `create` | створює й відкриває профіль. Запасного файла на Android немає: завжди Android Keystore | `Session::create` |
| `suspend fun unlock(pin: ByteArray)` | `unlock` | розблокування; decoy і nuke зовні однакові | `Session::unlock` |
| `suspend fun lock()` | `lock` | справжнє блокування | `Session::lock` |
| `suspend fun nuke()` | `nuke` | знищення: файли, загорнуті секрети, ключ Keystore | `Session::nuke` |
| `suspend fun addPin(kind: PinKind, normalPin: ByteArray, newPin: ByteArray)` | `add_pin` | PIN примусу чи стирання | `Session::add_pin` |
| `suspend fun exportCard(days: UInt): ByteArray` | `export_card` | файл `.qrier-card` на 7, 30 чи 90 діб | `Core::my_card`, `card::encode` |
| `suspend fun inspectCard(bytes: ByteArray): CardPreview` | `inspect_card` | розбір файла картки, картка під одноразовим токеном | `card::decode` |
| `suspend fun addContact(token: ULong, mutual: Boolean, verified: Boolean, label: String): String` | `add_contact` | контакт із картки під токеном | `Core::add_contact`, `verify`, `set_label` |
| `suspend fun contacts(): List<Contact>` | `contacts` | контакти з мітками, відбитками, позначками | `Core::contacts` |
| `suspend fun setLabel(node: String, label: String)` | `set_label` | | `Core::set_label` |
| `suspend fun verify(node: String)` | `verify` | «відбиток звірено» | `Core::verify` |
| `suspend fun myFingerprint(): List<String>` | `my_fingerprint` | шість слів | `Core::my_fingerprint` |
| `suspend fun conversation(node: String): List<HistoryEntry>` | `conversation` | | `Core::conversation` |
| `suspend fun requests(): List<Request>` | `requests` | запити від незнайомих (ADR-0085) | `Core::requests` |
| `suspend fun requestConversation(node: String): List<HistoryEntry>` | `request_conversation` | | `Core::request_conversation` |
| `suspend fun acceptRequest(node: String)` / `declineRequest(node: String)` | | | `Core::accept_request` / `decline_request` |
| `suspend fun send(node: String, text: String): Sent` | `send` | межа `MAX_TEXT_BYTES` | `Core::send` |
| `suspend fun setPresence(passive: Boolean)` | `set_presence` | пасивний режим, зберігається в профілі | `Core::set_presence` |
| `suspend fun status(): Status` | `status` | заповнення, розмір, режим, сховище секретів і його рівень | `Core::status` |
| `fun nearby(): Nearby` | `nearby` | «вузли поруч» | проєкція подій, як у десктопа |
| `fun discovery(): Boolean?` | `discovery` | чи чув транспорт mDNS | `Session::discovery` |
| `fun diagnostics(): List<DiagnosticEntry>` | `diagnostics` | журнал подій вузла без секретів для екрана «Діагностика» (відповідь 14) | кільце в пам'яті, див. п. 4 |

### Типи (записи UniFFI)

Вони повторюють DTO десктопа (`qrier-desktop/src/dto.rs`), тож вікно й телефон показують те саме:
- `NodeState { phase: Phase, vault: VaultInfo, minPinLen, maxTextBytes, maxLabelChars }`;
- `Phase { NoProfile, Locked, Unlocked }`;
- `VaultInfo { level: VaultLevel, note: String? }`; `VaultLevel { StrongBox, Tee, Software, Unavailable }`;
- `ProfileSizeChoice { M256, M512, G1 }` (відповідь 10);
- `PinKind { Duress, Nuke }`;
- `CardPreview { token, nodeId, fingerprint: List<String>, expiresAt, expired, known }`;
- `Contact { nodeId, label?, fingerprint, verified, mutual, heard }`;
- `Request { nodeId, fingerprint, messages, firstAt, lastAt }`;
- `HistoryEntry` (sealed): `Received { lamport, sentAt, text }`, `Sent { lamport, sentAt, text, bundleId, status, deliveredAt? }`, `Waiting { first, last }`;
- `SentStatus { Queued, WithCouriers, Delivered, Expired }`;
- `Sent { lamport, bundleId }`;
- `Status { usedBytes, capacityBytes, percent, profileBytes, passive, vault: VaultInfo }`;
- `Nearby { peers, recent, connectFailures, largeDeferred }`, `Peer`, `Meeting` — як у десктопа;
- `DiagnosticEntry { at, kind, detail }`;
- `NodeConfig { dataDir: String, sizeOverrideForTests: ULong? }`. Параметри Argon2 й PoW задає Rust; Kotlin їх не бачить.

`nodeId` і `bundleId` — hex-рядки, як у десктопа (питання 2).

**Типи ядра UniFFI не анотуються.** `qrier-core` не залежить від UniFFI, а `qrier-ffi` має власні записи й перетворення. Так ядро лишається вільним від містка (`AGENTS.md` §2), а десктоп не тягне UniFFI.

## 2. Модель помилок

`QrierException` (Kotlin, з `#[derive(uniffi::Error)]`) — ті самі коди, що `Failure` десктопа:
- `WrongPin`, `ShortPin`, `State`;
- `Vault(message)` — Keystore недоступний або ключ знищено;
- `NoCard`, `BadCard(message)`, `Days`, `TextLength`, `Label`;
- `Other(message)`.

Будь-яка відмова PIN, зокрема «додати PIN» у decoy, — `WrongPin` (ADR-0072). Тексти для людини формує Kotlin за кодом. `message` у `Vault`, `BadCard` й `Other` — лише діагностика: вона не містить ні PIN, ні тексту повідомлень, ні ключів.

**Паніки.** `panic = "abort"` лишається й для `cdylib` (відповідь 3). Паніка в Rust завершує процес застосунку. Сховище стійке до падіння (`crash.rs`), тож стан не псується, але вікно не встигає нічого показати. Наслідок для коду: у `qrier-ffi` немає `unwrap` на шляху від Kotlin; кожна помилка — `QrierException`.

## 3. Сховище секретів через foreign trait

Kotlin реалізує трейт Rust (foreign trait UniFFI):

```rust
#[uniffi::export(with_foreign)]
pub trait SecretVault: Send + Sync {
    /// Рівень ключа: StrongBox, TEE чи програмний (KeyInfo.getSecurityLevel / isInsideSecureHardware).
    fn level(&self) -> VaultLevel;
    /// Створює ключ AES-256-GCM в AndroidKeyStore (StrongBox, де є), не прив'язаний до блокування екрана.
    fn create_key(&self) -> Result<(), VaultError>;
    /// Шифрує байти ключем Keystore; IV генерує Keystore.
    fn wrap(&self, plain: Vec<u8>) -> Result<Vec<u8>, VaultError>;
    /// Розшифровує.
    fn unwrap(&self, wrapped: Vec<u8>) -> Result<Vec<u8>, VaultError>;
    /// Знищує ключ Keystore.
    fn destroy_key(&self) -> Result<(), VaultError>;
}
```

**Адаптер у Rust** (`qrier-ffi`) реалізує `qrier_keystore::SecretStore` поверх `SecretVault`. Він підставляється в `SessionConfig::system_secrets` (шов уже є, тест `the_os_keystore_is_injected_through_the_config`):

| Операція `SecretStore` | Як виконується |
| --- | --- |
| `save` | `create_key`, далі `wrap(секрети)`, далі файл `secrets.wrapped` у `noBackupFilesDir` (атомарний запис) |
| `load` | файл, далі `unwrap`, далі `Secrets` у `Zeroizing` |
| `destroy` | видалити файл, далі `destroy_key`. Без ключа загорнутого не розшифрувати, навіть якщо флеш-пам'ять зберегла старі блоки |
| `kind` | новий `Kind::AndroidKeystore` у `qrier-keystore` (зміна цього крейта в гілці `ffi`); рівень — окремо, з `level()` |

**Рівень `Software`** — жирне попередження у вікні (`AGENTS.md` §3 «Android»), але не відмова.

**Помилки `VaultError`:**
- ключ недоступний чи знищено — `KeyPermanentlyInvalidatedException`. Через відповідь 8 такого бути не має, але прошивки бувають різні;
- StrongBox зайнятий.

Обидві відображаються в `KeystoreError`. На розблокуванні це, як і досі, `WrongPin`: без секретів профіль не відкривається, і назовні це не має відрізнятися.

## 4. Події й діагностика

Kotlin реалізує `EventSink { fun onEvent(event: NodeEvent) }`. `NodeEvent` (sealed), як `dto::Event` десктопа:
- `MessageReceived { from, lamport }` — **без тексту**: текст Kotlin читає `conversation`, коли показує екран;
- `StatusChanged { bundleIds, status }`;
- `StorageWarning { percent }`;
- `NearbyChanged`;
- `Stopped { message }` — цикл вузла закінчився сам.

Rust кличе `onEvent` зі свого потоку. Реалізація Kotlin кладе подію в `MutableSharedFlow` (`tryEmit`, буфер) і не блокує.

**Діагностика** (відповідь 14) — кільце останніх 500 записів у пам'яті Rust. Записи:
- зустріч почалася чи закінчилася: транспорт, роль, наслідок, скільки отримано й підтверджено;
- з'єднання не вдалося;
- попередження про заповнення;
- помилки транспорту й сховища — текстом без даних;
- відкриття й блокування профілю.

**Ніяких `node_id`, `ephemeral_id`, адрес, текстів, імен файлів.** Кільце очищається на `lock` і `nuke`. «Зберегти у файл» робить Kotlin через системний діалог (SAF); Rust віддає лише записи.

## 5. Потоки й скасування

- **Рантайм.** Об'єкт `QrierNode` тримає власний рантайм tokio: багатопотоковий, 2 робочі потоки, плюс пул блокувальних для Argon2 і запису профілю. Експортовані `async fn` запускають роботу в ньому й чекають на `JoinHandle`. Так future, який бачить UniFFI, не залежить від того, який рантайм опитує його з Kotlin. Альтернатива — `async_runtime = "tokio"` UniFFI; за звітом дослідження її майбутнє в UniFFI не визначене (питання 6).
- **Скасування.** У UniFFI його немає [Ref 104]: скасована корутина Kotlin не зупиняє future Rust, результат просто відкидається.
  - Короткі команди (усе, крім життєвого циклу) — мілісекунди; доробити їх до кінця безпечно.
  - **`create`** — секунди: запис 2·S і Argon2. Пропозиція — без скасування. Вікно показує поступ, а кнопки «Скасувати» немає, як і на десктопі (питання 5).
  - `unlock` і `addPin` — Argon2, ≈ секунда (виміряти на телефоні); скасування не потрібне.
- **Виклики Kotlin з Rust:**
  - `SecretVault` — з блокувального потоку tokio, синхронно: виклики Keystore блокувальні, а на головному потоці Android вони заборонені;
  - `EventSink` — з робочого потоку; реалізація не блокує;
  - `CreateProgress.onProgress(done, total)` — з блокувального потоку.

  Усі реалізації Kotlin мають бути потокобезпечними: UniFFI цього не перевіряє.
- **Цикли посилань** Rust ↔ Kotlin (foreign trait тримає `QrierNode`) течуть. Правило: реалізації `SecretVault` і `EventSink` не тримають посилання на `QrierNode`.

## 6. Секрети на межі Rust ↔ Kotlin і як довго вони живуть у пам'яті JVM

| Що | Напрямок | Де живе на боці Kotlin | Як звести до мінімуму |
| --- | --- | --- | --- |
| **PIN** | Kotlin → Rust | поле вводу | **Власна панель цифр** (питання 3), а не `TextField`: `TextField` Compose тримає `String`, а рядки JVM незмінні й не занулюються. Цифри йдуть у `ByteArray`, яким керує застосунок. Після виклику Kotlin затирає його (`fill(0)`). UniFFI копіює байти в `RustBuffer` поза купою JVM; Rust одразу кладе їх у `Zeroizing`, і буфер затирається, коли його звільнено. У купі JVM лишається лише затертий `ByteArray` |
| **Розгорнуті секрети профілю** (pepper і ключ першого контакту, 64 байти) | Kotlin (`SecretVault.unwrap`) → Rust | `ByteArray` результату `Cipher.doFinal` | Kotlin затирає масив одразу після повернення в Rust. Внутрішні буфери провайдера Keystore (Conscrypt) поза нашим контролем — записати як обмеження. Ключі ратчета, сесій, ідентичності межі **не перетинають ніколи** |
| **Тексти повідомлень** | Rust → Kotlin (`conversation`) і Kotlin → Rust (`send`) | `String` у стані екрана, `TextField` чернетки | Уникнути не можна: Compose показує й редагує `String`. Звести до мінімуму: <br>• розмову тримає лише ViewModel відкритого екрана, без кешу поза ним; <br>• на `lock` стан очищається, а ViewModel знищуються; <br>• чернетка не зберігається ні на диск, ні в `SavedStateHandle`; <br>• жодного журналу з текстом; <br>• сповіщення без тексту й без імені (питання 4). <br>Скільки рядок проживе до збирання сміття й перезапису купи, передбачити не можна. Записати чесно |
| `nodeId`, відбитки, мітки | обидва | рядки | Не секрет у сенсі ключа, але розкривають граф контактів. Ті самі правила: без кешу поза екраном, очищення на `lock` |
| Файл картки | обидва | `ByteArray` | Публічні дані |

**Чого не перетинає межу:**
- приватні ключі ідентичності, pre-key, сесій, тегів;
- ключ профілю SQLCipher;
- паролі.

Також:
- відкриття профілю й Argon2 цілком у Rust;
- розшифровані сторінки бази в Kotlin не потрапляють.

## 7. Як тестується без телефона

| Рівень | Що | Де |
| --- | --- | --- |
| Rust | тести `qrier-ffi` викликають експортовані функції як звичайний Rust: повний цикл профілю з фальшивим `SecretVault` (у файлі), команди, події, діагностика без секретів, межі вводу | контейнер `dev`, `just check`; мутації — наявним `run.sh` |
| Kotlin ↔ Rust | **JVM-тести прив'язок**: невеликий Gradle-модуль Kotlin/JVM (`android/bindings-test`). Він вантажить `libqrier_ffi.so`, зібрану під linux-x86_64, через JNA і проганяє з Kotlin те саме: створення, розблокування, блокування, події через `EventSink`, `SecretVault` на Kotlin. Перевіряє й перетворення типів, і помилки | образ `android`, новий рецепт `just ffi-test`; Gradle з `verification-metadata.xml` і блокуванням версій уже тут, а не на `android-app` (питання 8) |
| Збірка | `libqrier_ffi.so` під arm64-v8a і x86_64: перевірка ELF (16 KB, без системних бібліотек, OpenSSL з асемблером) і **двічі відтворювана `.so`** — те, що гілка `android-toolchain` перевірила лише на виконуваних файлах | `just android-native`, `just android-repro` |
| Прив'язки | генеруються з бібліотеки (library mode) збірки linux-x86_64 без `strip`, а не з Android-`.so`. Згенерований Kotlin не комітиться, а генерується в збірці; детермінований для тієї самої версії UniFFI | образ `android` |

## 8. Нові залежності й файли

- **Rust:** `uniffi =0.32.2` (у `qrier-ffi`) і крейт `uniffi-bindgen` у workspace (фіча `cli`), окремим комітом з обґрунтуванням; `cargo-deny` має пройти. Ліцензії — перевірити `cargo deny`.
- **Gradle** (для `android/bindings-test`): Kotlin JVM, JNA 5.19.1, JUnit, kotlinx-coroutines; схвалено (відповідь 12).
- **`qrier-keystore`:** `Kind::AndroidKeystore`.
- **Документи:** `docs/crates/qrier-ffi.md`, ADR про місток (UniFFI, власні типи, рантайм, секрети на межі), оновлення `qrier-keystore.md` і моделі загроз (п. 6).

## 9. Питання до власника

1. **Типи містка — власні в `qrier-ffi`, а не анотації в `qrier-core`.** Рекомендація: так. Ядро без UniFFI, десктоп без змін; ціна — перетворення, що повторюють DTO десктопа.
2. **`nodeId` і `bundleId` — hex-рядки**, як у десктопа. Рекомендація: так. Альтернатива — `ByteArray` (32 байти): не стає секретом і незручний у навігації Compose.
3. **PIN — власна панель цифр**, без `TextField` і системної клавіатури. Рекомендація: так. Ціна:
   - PIN на Android — лише цифри (на десктопі будь-які символи; профілі між пристроями не переносяться, тож конфлікту немає);
   - доступність — панель має підтримувати TalkBack;
   - сторонні клавіатури не бачать PIN (плюс).
4. **Сповіщення про нове повідомлення — без тексту й без імені**: «Нове повідомлення в Qrier». Рекомендація: так. Альтернатива — ім'я контакта без тексту.
5. **Скасування `create`** — без нього, як на десктопі. Рекомендація: так. Альтернатива — переривання в поступі з прибиранням недописаного профілю; потрібна зміна `profile::create_with_progress`.
6. **Рантайм** — власний tokio в `QrierNode`, а не `async_runtime = "tokio"` UniFFI. Рекомендація: власний.
7. **Діагностика:** 500 останніх записів, без ідентифікаторів, адрес і текстів, очищення на блокуванні. Рекомендація: так. Альтернатива — зберігати між блокуваннями; тоді журнал лишається, коли профіль закрито, а цього краще уникнути.
8. **JVM-тести прив'язок і Gradle — уже в гілці `ffi`.** Рекомендація: так, бо перевіряють межу, де найімовірніші помилки (типи, потоки, foreign traits), ще до застосунку.
9. **Рівень `Software` (без TEE й StrongBox)** — дозволити з жирним попередженням, як записано в `AGENTS.md` §3. Рекомендація: так. Підтвердіть, що не відмова.

## 10. Відповіді власника (2026-11-17)

1. Типи містка — власні в `qrier-ffi`: **так**.
2. `nodeId` і `bundleId` — hex-рядки: **так**.
3. PIN — власна панель цифр: **так**, але:
   - довжину PIN не обмежувати зверху шістьма цифрами: мінімум 6, максимум — як у ядрі;
   - панель підтримує TalkBack;
   - порядок цифр сталий.
4. Сповіщення — **без тексту й без імені**.
5. `create` — **без скасування**.
6. **Власний рантайм** tokio в `QrierNode`.
7. Діагностика: **так**, 500 записів без ідентифікаторів, адрес і текстів, очищення на блокуванні. Доповнення:
   - у **debug-збірці** — вимикач «Зберігати журнал діагностики між запусками», типово вимкнений;
   - файл — у приватному каталозі застосунку, з тими самими правилами вмісту;
   - файл видаляється, коли вимикач вимкнено, і коли профіль знищено;
   - у **release-збірці** цього коду немає взагалі; це перевіряє тест або lint;
   - причина: власник не користується adb, а без цього вбивство процесу прошивкою не діагностувати.
8. JVM-тести прив'язок і Gradle — уже в гілці `ffi`: **так**.
9. Рівень `Software` дозволено з жирним попередженням; це **не відмова**.

Підтверджено й тлумачення з гілки `core-session`:
- петлеві адреси в робочому коді заборонено;
- фраза «гарантію дає код, а не ОС» — у документації й у вікні Android; десктопне вікно не змінюється.

Додаткові перевірки гілки (вказівка власника):
- тест, що PIN і розгорнуті секрети затираються на боці Rust після виклику;
- тест, що жодна подія й жоден запис діагностики не містить тексту повідомлення, `node_id` чи адреси;
- `build-repro` — разом із `.so` під обидва ABI: відтворюваність і вирівнювання 16 KB;
- push **без злиття**: власник дивиться код містка.

## 11. Що змінилося під час реалізації

Звіт гілки — [pr-ffi.md](pr-ffi.md).

1. **`NodeEvent.MessageReceived` — без `from`.** Власник вимагає тесту, що жодна подія не містить `node_id`, тож відправника в події немає. Kotlin перечитує відкриту розмову й перелік контактів.
2. **Kotlin не може затерти масив, який повертає `unwrapSecrets`.** UniFFI копіює його вже після повернення з функції, тож рядок таблиці п. 6 («затирає масив одразу після повернення в Rust») не здійсненний. Масив лишається в купі JVM до збирання сміття; записано як обмеження (ADR-0090).
3. **Глобальний аллокатор, що затирає звільнені блоки.** Перетворення UniFFI `Vec<u8>` ↔ `RustBuffer` копіюють байти й звільняють буфери без затирання (`uniffi_core`). Тому `Zeroizing` у коді містка недостатньо, і бібліотека ставить `ZeroizingAlloc` (ADR-0090).
4. **Журнал між запусками** — фіча Rust `debug-diagnostics`. Вимикач — наявність файлу `diagnostics.log`. PIN стирання файлу не видаляє: зовні він не відрізняється від звичайного розблокування (ADR-0072). Видаляє лише явне знищення.
5. **Найбільшої довжини PIN ядро не має:** `NodeState` віддає лише `minPinLen`, і панель цифр зверху не обмежує (відповідь 3).
6. **Ліцензія UniFFI — MPL-2.0**, а не дозвільна. Винятки в `deny.toml` — на рішення власника. `basic-toml` (RUSTSEC-2026-0374, unmaintained) — лише в генераторі прив'язок.
7. **Пакет Kotlin** — типовий `uniffi.qrier_ffi`: назви пакета застосунку ще немає (питання плану `android-app`). *Рішення власника 2026-11-17: `io.github.qrier_dev.qrier.ffi`.*
