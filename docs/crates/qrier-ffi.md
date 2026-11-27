# `qrier-ffi`

Місток Rust ↔ Kotlin для Android-застосунку: UniFFI 0.32.2 над `qrier-core`. Рішення — [ADR-0090](../decisions/ADR-0090-ffi-bridge.md), план — [plan-ffi.md](../plan-ffi.md).

## Межі

- Залежить від `qrier-core` і `qrier-keystore` (без Secret Service), `qrier-transport` і `qrier-transport-lan` (Wi-Fi, ADR-0097), `tokio`, `uniffi`, `zeroize`. Ядро, десктоп і CLI від UniFFI не залежать (`just boundaries`).
- `crate-type = ["cdylib", "lib"]`: `libqrier_ffi.so` для застосунку й JVM-тестів, `lib` — для тестів Rust.
- Генератор прив'язок — окремий крейт `qrier-ffi-bindgen` (бінарник `uniffi-bindgen`); у бібліотеку під Android він не потрапляє (`just boundaries`).
- Транспорт застосунку — LAN за воротами (`lan.rs`, ADR-0097): `QrierNode(…)` будує `Gated` над `LanTransport` на кожне розблокування; ворота відчиняє Kotlin (`setNetwork`). Тести Rust дають свої транспорти через `QrierNode::with_transports`.

## Фічі

| Фіча | Що | Хто вмикає |
| --- | --- | --- |
| `debug-diagnostics` | журнал діагностики між запусками (`diagnosticsPersistent`, `setDiagnosticsPersistent`) | лише debug-збірка застосунку; у release символів немає (`tools/android-check-elf.sh`) |
| `test-support` | `QrierNode.forTests`: малий профіль, найменший Argon2id | тести Rust і JVM-тести прив'язок |
| `witness` | вимикає глобальний аллокатор містка: тест затирання ставить свій | лише тести Rust |

## Що бачить Kotlin

Пакет `io.github.qrier_dev.qrier.ffi` (`uniffi.toml` крейта). Об'єкт `QrierNode(config, vault, events)` — один на процес.

| Функція Kotlin | Що |
| --- | --- |
| `suspend state()` | фаза, сховище секретів (`VaultInfo`: рівень і примітка), межі вводу |
| `suspend create(pin: ByteArray, size, progress)` | створює й відкриває профіль; секрети — завжди в Android Keystore |
| `suspend unlock(pin)`, `lock()`, `nuke()`, `setPin(kind, current, new)` (`PinKind.OWN` — змінити PIN відкритого профілю, ADR-0101; `SECOND_PROFILE` чи `NUKE`, ADR-0098) | життєвий цикл (`qrier_core::session`) |
| `suspend exportCard(days)`, `inspectCard(bytes)`, `addContact(token, mutual, verified, label)` | картки під одноразовим токеном |
| `suspend contacts()`, `setLabel`, `verify`, `myFingerprint()` | контакти; відбиток контакта — збережений (порожній список — прийнятий запит, якого не відкривали), свій — зі сховища (ADR-0075) |
| `suspend conversation(node)`, `requests()`, `requestConversation`, `requestFingerprint`, `acceptRequest`, `declineRequest`, `send(node, text)` | розмови й запити (ADR-0085); відбиток запиту — порожній, доки його не відкрили, `requestFingerprint` рахує й записує (ADR-0075); `inspectCard` повертає відбиток уже порахованим |
| `suspend setPresence(passive)`, `status()` | режим і стан профілю |
| `nearby()`, `discovery()`, `diagnostics()` | знімки без очікування |
| `suspend benchFingerprint(progress)` | «Діагностика → Виміряти відбиток» без профілю: `FingerprintBench` (рядки `BenchRow`, SHA-256 на 64 КіБ, `text` — таблиця для файла діагностики); `qrier_core::bench` у блокувальному потоці |
| `setNetwork(ready)` | ворота Wi-Fi-транспорту (ADR-0097): `true` — є Wi-Fi і дозвіл, транспорт будується заново; `false` — зупиняється, профіль працює як «блокнот» |
| `setLocalNetworks(addresses)` | адреси інтерфейсу Wi-Fi з префіксами (`LocalAddress`, з `LinkProperties`) для правила «лише своя підмережа» (ADR-0088, ревізія 2); на кожну зміну мережі; порожньо — лише link-local. У журнал — лише кількість |
| `notePlatform(event)` | подія платформи (`PlatformEvent`: Wi-Fi, дозвіл, MulticastLock, служба, обмеження у фоні) у журнал діагностики, вид `platform` |

**Foreign traits** (реалізує Kotlin; реалізації не тримають посилання на `QrierNode`):

| Трейт | Що |
| --- | --- |
| `SecretVault` | `level()`, `createKey()`, `wrapSecrets(plain)`, `unwrapSecrets(wrapped)`, `destroyKey()`; помилки — `VaultException` |
| `EventSink` | `onEvent(NodeEvent)` з робочого потоку Rust; не блокує |
| `CreateProgress` | `onProgress(done, total)` з блокувального потоку |
| `BenchProgress` | `onProgress(done, total)` виміру відбитка, з блокувального потоку |

**Помилки** — `QrierException`:
- `WrongPin`, `ShortPin`, `State`, `NoCard`, `Days`, `TextLength`, `Label`;
- `Vault`, `BadCard`, `Other` — з полем `detail`: лише діагностика, без PIN, текстів і ключів.

**«Вузли поруч»** (`nearby()`): у записі сусіда `outside` — видно, але поза своєю підмережею; `connectFailures` і `lastFailure: FailureReason?` (`TIMED_OUT`, `REFUSED`, `OUTSIDE_SUBNET`, `NO_ADDRESS`, `OTHER`) — причина останньої невдачі без адрес. Журнал діагностики пише причину словами й подію `peerOutside`.

**Події** — `NodeEvent`: `MessageReceived`, `StatusChanged(bundleIds, status)`, `StorageWarning(percent)`, `NearbyChanged`, `Stopped`.

## Інваріанти

- PIN приходить `ByteArray` → `Zeroizing<String>` без копії й назад не повертається; недопустимий UTF-8 — `WrongPin`, буфер затирається.
- Будь-яка відмова PIN і будь-яка помилка Keystore на розблокуванні — `WrongPin` (ADR-0072).
- Кожен звільнений блок купи Rust затирається глобальним аллокатором `ZeroizingAlloc`, зокрема буфери UniFFI.
- Жодна подія, запис діагностики чи знімок «вузлів поруч» не містить тексту повідомлення, `node_id`, `ephemeral_id` чи адреси.
- Помилка Wi-Fi-транспорту не зупиняє вузол: транспорт знищується, журнал (`wifi`) отримує лише код — `ErrorKind` вводу-виводу чи назву виду, без тексту `mdns-sd` і адрес.
- Кільце діагностики — 500 записів; очищається на `lock` і `nuke`. Файл debug-журналу видаляється вимкненням і `nuke`.
- Сусід у журналі — номером у межах запуску («сусід 3», `diagnostics::Neighbours`), не `node_id` і не `ephemeral_id`: у `peerSeen`, `peerGone`, `meetingFinished` і `peerWaiting` (причина очікування словами; знахідка №26, ADR-0106). Номери скидаються разом із кільцем.
- `lock` і `nuke` забувають картки під токенами.
- Загорнуті секрети — файл `secrets` у каталозі даних (права 0600, без перезапису); `nuke` видаляє файл і знищує ключ Keystore.

## Тести

| Файл | Що |
| --- | --- |
| модульні (`src/`) | затирання перед звільненням (`release`), hex і PIN, статуси, події без відправника, кільце й рядки журналу, «вузли поруч»; **ворота Wi-Fi** (`lan.rs`): зачинено — нічого не будується; відчинення будує з поточною міткою й режимом; повторне — заново; зникнення співрозмовників; помилки транспорту без зупинки вузла; коди без тексту |
| `tests/node.rs` | життєвий цикл через фальшивий Keystore; недоступний, програмний і втрачений ключ; межі вводу; картки між двома вузлами; **приватність**: справжня зустріч через транспорт пари в пам'яті — у подіях, журналі й «вузлах поруч» немає тексту, `node_id` (hex і байтами), ефемерної мітки й адреси; очищення кільця; `Stopped`, коли цикл вузла закінчився сам |
| `tests/zeroize.rs` | **затирання**: аллокатор-свідок шукає PIN і розгорнуті секрети в живій купі Rust після кожного кроку й перевіряє, що кожен звільнений блок нульовий; перетворення UniFFI `Vec<u8>` ↔ `RustBuffer` |
| `tests/journal.rs` (фіча `debug-diagnostics`) | журнал між запусками: вимикач, перезапуск, межа файлу, видалення вимкненням і `nuke` |
| `android/bindings-test` | JVM-тести Kotlin-прив'язок через JNA (`just ffi-test`): життєвий цикл, винятки Kotlin у `SecretVault`, записи й sealed-класи, паралельні корутини, діагностика, відсутність debug-журналу |

Мутації — 33, усі виявлено ([гілка `ffi`](../research/mutation-testing.md#гілка-ffi-етап-2)).

## Відомі обмеження

- Масив, який повертає `unwrapSecrets` на Kotlin, лишається в купі JVM до збирання сміття: UniFFI копіює його вже після повернення з функції. Внутрішні буфери `Cipher` — теж поза контролем.
- Стек, регістри, пам'ять C (SQLCipher) і купа JVM поза аллокатором містка.
- Скасування корутини не зупиняє роботу Rust (UniFFI).
- Ключ першого контакту ядро звільняє без затирання (знахідка `tests/zeroize.rs`); на Android це закриває аллокатор, на десктопі — ні.
