# Звіт: `ffi` — місток Rust ↔ Kotlin на UniFFI (етап 2, гілка 3)

**Гілка:** `ffi` від `master` після `core-session`; злито `master` з `image-pins` (`9966253`). План — [plan-ffi.md](plan-ffi.md) з відповідями власника (розділ 10) і змінами під час реалізації (розділ 11). Рішення — [ADR-0090](decisions/ADR-0090-ffi-bridge.md). **Без злиття:** власник переглядає код містка.

## Що зроблено

- **`qrier-ffi`** (`cdylib` + `lib`) — [crates/qrier-ffi.md](crates/qrier-ffi.md):
  - `QrierNode`: життєвий цикл через `qrier_core::session`, команди відкритого вузла, як у десктопа, власний рантайм tokio;
  - `SecretVault` (foreign trait) і адаптер `VaultStore` над `SecretStore` ядра;
  - `EventSink` і `NodeEvent` — без тексту, `node_id` і адрес;
  - журнал діагностики: кільце 500 записів; журнал між запусками — лише з фічею `debug-diagnostics`;
  - `ZeroizingAlloc`: кожен звільнений блок купи Rust затирається, бо UniFFI звільняє свої буфери без затирання.
- **`qrier-ffi-bindgen`** — `uniffi-bindgen` тієї самої версії, лише інструмент збірки.
- **`qrier-keystore`:** `Kind::AndroidKeystore`. **Десктоп:** одна гілка `match`, якої на десктопі не буває; поведінка й знімки вікна ті самі (`tests/shots.rs` зелений і в контейнері, і на Windows).
- **`android/bindings-test`** — JVM-тести Kotlin-прив'язок через JNA:
  - `just ffi-test` — Gradle `--offline`, суми SHA-256 у `verification-metadata.xml`, блокування версій;
  - `just ffi-deps` — оновлення залежностей і сум;
  - том `android-gradle` — кеш.
- **Android-збірка:** `libqrier_ffi.so` під arm64-v8a і x86_64 у `android-native` і `android-repro`. `tools/android-check-elf.sh` перевіряє символи містка й відсутність debug- і тестового коду в release.
- **`just boundaries`:**
  - ядро, десктоп і CLI не тягнуть UniFFI;
  - бібліотека під Android не тягне генератора прив'язок.
- **`just build-repro`:** `qrier-ffi-bindgen` виключено зі збірки, як і симулятор. Без цього фіча `cli` UniFFI потрапляла б у `qrier-ffi` через об'єднання фіч, і `libqrier_ffi.rlib` та генератор між двома збірками різнилися (перший прогін).

**Нові залежності:**
- Rust (окремий коміт `092c640`):
  - `uniffi =0.32.2`, у `qrier-ffi` без типових фіч;
  - `uniffi =0.32.2` з фічею `cli` у `qrier-ffi-bindgen`.
- Gradle (лише JVM-тести): Kotlin 2.4.21, JNA 5.19.1, kotlinx-coroutines 1.11.0, JUnit Jupiter 6.1.3.

**Що відрізняється від плану** — [plan-ffi.md](plan-ffi.md), розділ 11:
- `MessageReceived` без відправника;
- Kotlin не може затерти масив, який повертає `unwrapSecrets`;
- глобальний аллокатор;
- вимикач журналу — наявність файлу;
- PIN без найбільшої довжини;
- ліцензія MPL-2.0;
- типовий пакет `uniffi.qrier_ffi`.

## Тести на вимогу власника

- **PIN і розгорнуті секрети затираються на боці Rust після виклику** — `tests/zeroize.rs`. Аллокатор-свідок веде реєстр живих блоків і після кожного кроку шукає PIN і секрети в усій живій купі Rust. Кроки:
  - перетворення UniFFI `Vec<u8>` ↔ `RustBuffer`;
  - `create`, `lock`, `unlock`, `addPin`;
  - відмови: неправильний PIN і не UTF-8.

  Кожен звільнений блок свідок перевіряє на нулі тією самою функцією `wipe`, що й аллокатор містка. Контроль: свідок знаходить ключ першого контакту у відкритому вузлі.
- **Жодна подія й жоден запис діагностики не містить тексту повідомлення, `node_id` чи адреси** — `tests/node.rs`, `no_event_and_no_diagnostic_entry_carries_text_node_ids_or_addresses`:
  - справжня зустріч двох вузлів через транспорт пари в пам'яті, повідомлення доставлено;
  - у подіях обох вузлів, у їхніх журналах і в «вузлах поруч» шукаються текст, обидва `node_id` (hex і байтами), ефемерна мітка й адреса сусіда — жодного збігу.

**Що показав тест затирання:**
- усі незатерті копії PIN — від перетворень UniFFI; ядро PIN не лишає;
- **ключ першого контакту ядро двічі звільняє без затирання**. На Android це закриває аллокатор містка, а на десктопі — ні. Пропоную окремо: `Zeroizing` у місцях ядра, де цей ключ копіюється (знахідка, не в цій гілці).

## Перевірки

| Перевірка | Результат |
| --- | --- |
| `just check` | зелений (зокрема `qrier-ffi` і тести журналу з фічею `debug-diagnostics`) |
| `just ci` (`act`) | `Job succeeded` |
| `just test-windows` | зелений: 29 тестових бінарників, зокрема `qrier-keystore`, `qrier-core` (`tests/session.rs`), `qrier-desktop` (`tests/shots.rs`) |
| S1 | побайтово як базова (`run-9966253-20261117T101503Z`) |
| `just build-repro` | збірки ідентичні, 19 артефактів; `qrier-cli` `ae06a79b…10`, `qrier-desktop` `733d514d…120a`, `libqrier_ffi.so` (linux-x86_64) `bfc8b78d…b287`. Хеші десктопа й CLI відрізняються від `master`, бо змінився `qrier-keystore` (`Kind`) |
| `just android-repro` | збірки ідентичні, 6 артефактів; `libqrier_ffi.so`: arm64-v8a `57e74dfe…9d19`, x86_64 `bd5e2d8e…1b15` |
| ELF `.so` | обидва ABI: LOAD 0x4000 (16 KB); `NEEDED` — лише `libdl`, `liblog`, `libm`, `libc`; OpenSSL 3.6.3 з асемблером; 43 експортовані функції містка; ні `diagnostics_persistent`, ні `for_tests` |
| `just ffi-test` | 7 JVM-тестів зелені (`--offline`, суми перевірено) |
| мутації `qrier-ffi` | 33, **виявлено всі** ([розділ](research/mutation-testing.md#гілка-ffi-етап-2)) |

## На рішення власника

1. **Ліцензія UniFFI — MPL-2.0** (слабкий copyleft на рівні файлу), а `deny.toml` дозволяє лише дозвільні. Винятки додано для восьми крейтів `uniffi*` з терміном перегляду. Альтернатива — ручний JNI. Чи лишаємо UniFFI з цими винятками?
2. **RUSTSEC-2026-0374** (`basic-toml`, unmaintained) — лише в генераторі прив'язок під час компіляції. Виняток із терміном перегляду.
3. **Ключ першого контакту в ядрі без затирання** (знахідка тесту) — виправити окремою гілкою чи в межах `android-app`?
4. **`chrono` — RUSTSEC-2026-0543 (unmaintained), опубліковано 2026-11-17**, у дереві лише `qrier-desktop` (місцевий час на екрані). Через нього `just deny` червоний і на `master`. На цій гілці — виняток із терміном перегляду 2027-02-28 за ADR-0066, як для `ttf-parser`. Замінити `chrono` на `jiff` чи `time` (ADR-0084 обирав `chrono`), і чи перенести виняток на `master` окремо, до злиття `ffi`?
5. **Модель загроз** (`ARCHITECTURE.md`, змінюється лише рішенням власника): додати межу Rust ↔ Kotlin — що з секретів і як довго живе в купі JVM (ADR-0090, таблиця «Межа секретів»)?

## Що далі

План гілки `android-app` — [plan-android-app.md](plan-android-app.md) (на гілці `android-app`).
