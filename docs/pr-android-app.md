# PR: `android-app` — Android-застосунок без мережі

Гілка від `ffi`, потім злито `master` (`cb78768`: `ffi`, `jiff`, Rust 1.100, `core-zeroize`). План — [plan-android-app.md](plan-android-app.md), відповіді власника 2026-11-17 — там само, розділ 16. Опис застосунку — [android-app.md](android-app.md). **Push без злиття**, зупинка зі звітом (рішення власника).

## Що зроблено

- **Застосунок** (`android/app`) над містком `qrier-ffi`. Екрани:
  - вступ, створення профілю (розмір 256/512/1024 МіБ з вільним місцем, рівень Keystore до вводу PIN, PIN двічі, поступ запису);
  - розблокування з «Діагностикою» внизу;
  - розмови, розмова, мітка контакта;
  - моя картка й додавання контакта (SAF);
  - запити й запит (прийняти чи відхилити з підтвердженням);
  - налаштування: сховище, Keystore, пасивний режим, блокування, автоблокування, «блокувати, коли гасне екран», PIN примусу й стирання, знищення з утриманням 2 с;
  - діагностика, ліцензії, про застосунок.
- **Навігація** — власний стек, без `navigation-compose`. **Знімки** — Roborazzi.
- **Android Keystore** — `KeystoreVault`: StrongBox → TEE → програмний із жирним попередженням.
- **Служби спеціальних можливостей** — рішення власника 7, зміна проти плану; ADR-0094:
  - екрани PIN без жодного вузла семантики;
  - тексти, імена, мітки, відбитки, вміст картки — `isSensitiveData`;
  - на Android 10–13 позначка не діє;
  - у документації й на вступі прямо сказано, що застосунок свідомо недоступний для екранних читачів.
- **Екран «Ліцензії»** генерується під час збірки (`tools/android-licenses.py`): 208 пакетів, 84 різні тексти, разом із вбудованими OpenSSL і SQLCipher.
  - **Rust:** нормальні залежності `qrier-ffi` під Android і `openssl-src`; тексти — з пакетів, для крейтів `uniffi*` (MPL-2.0, без файлу в пакеті) — канонічний текст з `/usr/share/common-licenses` базового образу.
  - **Java/Kotlin:** усе з `releaseRuntimeClasspath`, ліцензії — з POM (з батьківськими); тексти — канонічні Apache-2.0.
- **Власні правила lint:** `QrierLogging`, `QrierSaveable`, `QrierSecureDialog`, `QrierPinString` — із тестами.
- **Рецепти `just`:** `android-check`, `android-shots`, `android-apk`, `android-apk-repro`, `android-audit`, `android-deps`; том `android-keys` для сталого debug-ключа.
- **`AGENTS.md` §4** уточнено про `adb` (відповідь 9).
- **Чернетка `docs/acceptance-stage2.md`** (частина без мережі):
  - встановлення на S21 через `adb` і на S25 файлом;
  - перший запуск, створення профілю, довгий PIN, PIN примусу;
  - блокування, знищення, оновлення поверх;
  - `FLAG_SECURE` і резервне копіювання;
  - logcat на S21, TalkBack на екрані PIN, діагностика.

## Знахідки під час роботи

1. **Прив'язки UniFFI падали б на Android 10–12.** Генератор використовує `java.lang.ref.Cleaner`, а він є лише з API 33; знайшов lint `NewApi`.
   - Виправлення — `android_cleaner = true` у `crates/qrier-ffi/uniffi.toml`.
   - JVM-тести прив'язок генеруються з `android/bindings-test/uniffi-jvm.toml` (`android_cleaner = false`), бо на JVM немає `android.os.Build`.
   - **Це зміна в крейті `qrier-ffi`**, який уже злито в `master`. Вона дійде туди разом з цією гілкою.
2. **Експортовані компоненти бібліотек.**
   - `androidx.profileinstaller` додавав експортований приймач — прибрано злиттям маніфестів.
   - `ui-test-manifest` додавав у debug-APK експортовану `ComponentActivity` — зроблено неекспортованою.
   - Тепер експортований лише лаунчер (`just android-audit`).
3. **Release-бібліотека стрипнута, метаданих UniFFI в ній немає.** Тож прив'язки генеруються з нестрипнутої бібліотеки під хост із тими самими фічами.

## Залежності (Gradle; версії за планом, п. 13)

AGP 9.5.1, Kotlin 2.4.21 (і плагін Compose), Compose BOM 2026.09.00, `activity-compose` 1.13.0, `lifecycle-*` 2.11.0, `core-ktx` 1.19.1, `kotlinx-coroutines-android` 1.11.0, JNA 5.19.1 (`@aar`).

Тестові: JUnit 4.13.2, Robolectric 4.18 (+ образ `android-all-instrumented` 14-robolectric-10818077-i7), `ui-test-junit4` і `ui-test-manifest` з BOM, `androidx.test:core` 1.7.0, Roborazzi 1.79.0, `kotlinx-coroutines-test` 1.11.0, `lint-api`/`lint-checks`/`lint-tests` 32.5.1.

Усі з `google()` і `mavenCentral()`, суми SHA-256 у `android/gradle/verification-metadata.xml`, версії заблоковано. Збірка `--offline`.

**Від плану відрізняється:**
- **JUnit 4 замість JUnit Jupiter:** Robolectric працює з JUnit 4.
- **Тести Robolectric — на SDK 34:** образи 35–37 потребують Java 21 (наскільки відомо), а в образі JDK 17.
- **Додано `kotlinx-coroutines-test`** — для тестів `AppModel`.

У дереві APK немає `com.google.android.gms`, `firebase` і мережевих клієнтів (перевіряє `android-audit`).

## Перевірки

| Перевірка | Результат |
| --- | --- |
| `just android-check` (`--offline`) | зелений: lint debug і release з власними правилами, 9 тестів `AppModelTest`, 4 `AccessibilityTest`, 4 тести правил lint (знімки без `qrier.shots.dir` пропускаються) |
| `just android-shots` | 34 знімки (17 екранів × 2 теми) у `docs/ui/android/` |
| `just android-apk` | debug-APK і unsigned release-APK у `dist/android/` із `SHA256SUMS` (хеші — у звіті власнику, на кінцевому коміті) |
| `just android-audit` | обидва APK: єдиний `uses-permission` — `io.github.qrier_dev.qrier.DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION`; `allowBackup=false`, `dataExtractionRules`, `fullBackupContent`; експортований лише лаунчер; `zipalign -P 16` і LOAD 0x4000 на всіх `.so` (`libqrier_ffi`, `libjnidispatch`, `libandroidx.graphics.path`); журнал між запусками — у debug є, у release немає |
| `just android-apk-repro` | unsigned release-APK двох збірок (`--rerun-tasks`) побайтово однаковий |
| `just ffi-test` | зелений з новим конфігом генератора |
| `just check` | див. звіт власнику |

## Чого перевірки не покривають

- **Keystore на пристрої, StrongBox і TEE, справжні SAF-діалоги, блокування з екраном** — лише протокол приймання на телефонах.
- **`android-apk-repro`** порівнює дві збірки в одному контейнері над тими самими `.so`. Самі `.so` двічі відтворювані окремо (`just android-repro`). Повний ланцюг із двох чистих контейнерів, як `build-repro`, — пізніше.
- **Інструментальних тестів на телефоні немає:** їх можна запускати лише через `adb`.

## Питання до власника

1. **Robolectric на SDK 34** (а не 37) — прийнятно, чи додати JDK 21 в образ `android` (REQUEST) для тестів на SDK 37?
2. **Значок застосунку** тимчасовий — чи є бажаний?
3. **Параметри Argon2id для телефона** — після вимірів створення й відкриття на S25 і S21 (протокол, п. 3) окремий ADR?
