# Android-застосунок Qrier

Kotlin + Jetpack Compose (Material 3) над містком `qrier-ffi` (UniFFI, ADR-0090). Етап 2, гілка `android-app`, план — [plan-android-app.md](plan-android-app.md) з відповідями власника (розділ 16). Мережі в цій гілці немає: застосунок працює як «блокнот» із профілем, картками й чергою повідомлень. LAN — гілка `android-lan`, BLE — `android-ble`.

- **Ідентифікатор:** `io.github.qrier_dev.qrier`.
- **Мінімальний API:** 29 (Android 10).
- **`targetSdk`:** 37.
- **ABI:** `arm64-v8a`, `x86_64`.

## Структура

| Шлях | Що |
| --- | --- |
| `android/settings.gradle.kts`, `build.gradle.kts`, `gradle.properties` | Gradle 9.9.1 з образу `android`, без wrapper; лише `google()` і `mavenCentral()` |
| `android/gradle/verification-metadata.xml`, `android/*/gradle.lockfile` | SHA-256 кожного артефакту й блокування версій; збірка `--offline`; оновлення — лише `just android-deps` |
| `android/app/src/main/kotlin/…/QrierApplication.kt` | один `QrierNode` на процес; каталог даних — `noBackupFilesDir`, щоразу абсолютним шляхом |
| `…/MainActivity.kt` | одна активність, `FLAG_SECURE` до першого кадру, `filterTouchesWhenObscured`, SAF для карток і журналу, блокування з екраном і автоблокування |
| `…/vault/KeystoreVault.kt` | `SecretVault` над Android Keystore: AES-256-GCM, StrongBox → TEE → програмний (жирне попередження) |
| `…/bridge/Bridge.kt` | інтерфейс над містком; справжній — `NodeBridge`, у тестах і знімках — `FakeBridge` |
| `…/ui/AppModel.kt`, `Screen.kt` | стан і логіка екранів, власний стек без `navigation-compose`; на блокуванні стек — лише розблокування, дані профілю скидаються |
| `…/ui/Screens.kt`, `PinPad.kt`, `HoldButton.kt`, `Common.kt` | екрани, панель PIN, утримання 2 с, тема, `Modifier.sensitive()`, безпечні діалоги |
| `…/LocalSettings.kt` | два вимикачі блокування у файлі `noBackupFilesDir/local-settings`; `SharedPreferences` немає |
| `android/app/src/debug`, `src/release` | вимикач журналу між запусками — лише debug; у release немає ні коду, ні методів містка |
| `android/lint-rules` | власні правила lint: `QrierLogging`, `QrierSaveable`, `QrierSecureDialog`, `QrierPinString` |
| `tools/android-licenses.py` | перелік ліцензій для екрана «Ліцензії» (Rust + Java/Kotlin), генерується під час збірки |
| `tools/android-audit.sh` | гігієна APK (К5) |

## Як зібрати

У контейнері `android`; на хост нічого не ставиться.

```bash
just android-check
```

lint обох варіантів (з власними правилами), JVM- і Robolectric-тести, тести правил lint.

```bash
just android-apk
```

`dist/android/qrier-<коміт>-debug.apk` (сталий debug-ключ на томі `android-keys`), `…-release-unsigned.apk` і `SHA256SUMS`.

```bash
just android-audit
```

```bash
just android-shots
```

```bash
just android-apk-repro
```

Під час збірки рецепт:
1. збирає `libqrier_ffi.so` під обидва ABI — release без фіч, debug з `debug-diagnostics`. Збирає `tools/android-cargo.sh`: середовище з `cargo ndk-env`, шляхи з JSON-повідомлень Cargo;
2. генерує прив'язки Kotlin з нестрипнутої бібліотеки під хост із тими самими фічами;
3. складає перелік ліцензій.

Усе це лягає в `android/app/build/qrier`, у репозиторій не потрапляє.

## Безпека

- **PIN.** Власна панель цифр без `TextField` і клавіатури; порядок сталий; мінімум — `minPinLen` ядра, зверху межі немає. Буфер `PinBuffer` — `ByteArray` поза станом Compose: затирається, коли росте, після кожного виклику містка (`AppModel`) і на `onStop`. `String` для PIN немає ніде (lint `QrierPinString`).
- **Служби спеціальних можливостей** (ADR-0094). Екрани PIN не мають семантики (`clearAndSetSemantics`); тексти, імена, мітки, відбитки, вміст картки — `isSensitiveData`. На Android 10–13 позначка не діє. Застосунок свідомо недоступний для екранних читачів.
- **`FLAG_SECURE`** на вікні активності й на кожному діалозі (`SecureFlagPolicy.SecureOn`, lint `QrierSecureDialog`).
- **Резервне копіювання** вимкнено чотирма заходами: `allowBackup="false"`, `dataExtractionRules`, `fullBackupContent`, усі файли в `noBackupFilesDir`.
- **Компоненти.** Експортована лише активність-лаунчер:
  - приймач `androidx.profileinstaller` прибрано злиттям маніфестів;
  - тестову `ComponentActivity` (`ui-test-manifest`) у debug зроблено неекспортованою.
- **Дозволи.** Жодного, крім `<ідентифікатор>.DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION` від `androidx.core`.
- **Журнал.** Застосунок не пише в logcat (lint `QrierLogging`); R8 у release вирізає `android.util.Log`.
- **Прив'язки UniFFI на Android 10–12.** `android_cleaner = true` у `crates/qrier-ffi/uniffi.toml`: генератор бере власний чистильник замість `java.lang.ref.Cleaner`, якого до API 33 немає. Інакше застосунок падав би на Android 10–12; знайшов lint `NewApi`. JVM-тести прив'язок генеруються з `android_cleaner = false` (`android/bindings-test/uniffi-jvm.toml`).

## Тести

| Тест | Що |
| --- | --- |
| `AppModelTest` (JVM) | стек екранів; перший екран за фазою; блокування лишає лише розблокування й скидає дані; будь-яка відмова PIN — один текст; **кожен масив PIN затерто після виклику** (створення, розблокування, додатковий PIN); прийняття запиту; знищення; `PinBuffer` |
| `AccessibilityTest` (Robolectric, SDK 34) | екран розблокування: у дереві доступності немає жодного вузла з текстом, описом, роллю чи дією; екрани створення й додаткового PIN: жодної цифри панелі; текст повідомлення — `IsSensitiveData` |
| `ShotsTest` (Robolectric NATIVE + Roborazzi) | 17 екранів × світла й темна теми → `docs/ui/android/` |
| `QrierDetectorsTest` (lint) | кожне власне правило ловить порушення й мовчить на дозволеному |

**Robolectric — SDK 34** (Android 14). Образи Android 15–17 для Robolectric 4.18, наскільки відомо виконавцю, потребують Java 21, а образ `android` має JDK 17. `isSensitiveData` на SDK 34 уже діє, рендер Compose той самий. Образ `android-all-instrumented` — з перевіреної конфігурації Gradle, тести йдуть `robolectric.offline=true`.

## Відомі обмеження

- **Рядки JVM не затираються.** Тексти, мітки й відбитки на екрані, а також масив `unwrapSecrets` живуть у купі JVM до збирання сміття (`ARCHITECTURE.md`, «Межа Rust ↔ Kotlin (Android)»).
- **Знімки екранів малює Robolectric зі своїм шрифтом:** вигляд близький, але не піксельний відповідник One UI.
- **Argon2id** поки з параметрами десктопа (64 МіБ, t = 3). Виміри на телефонах — через «Діагностику» в протоколі приймання; параметри для телефона — окремий ADR.
- **Значок тимчасовий.**
- **Інструментальних тестів на телефоні немає.** Keystore на пристрої перевіряє протокол приймання ([acceptance-stage2.md](acceptance-stage2.md)).
