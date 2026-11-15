# Звіт: `android-toolchain` — образ Android і нативна збірка ядра (етап 2, гілка 1)

**Гілка:** `android-toolchain` від `master` `e94f586`. Одна зупинка зі звітом (план етапу 2, відповідь 16). Нових крейтів і Rust-залежностей немає.

## Що зроблено

| Що | Де |
| --- | --- |
| Окремий образ `qrier-android:local`: та сама база Rust; JDK Temurin 17.0.21+9 (архів із SHA-256, без apt), Android SDK (cmdline-tools 23.0, `platforms;android-37.0` r2, `build-tools;36.0.0`), NDK r30, Gradle 9.9.1, цілі Rust `aarch64-linux-android` і `x86_64-linux-android`, `cargo-ndk` 4.1.2, `just`. Ліцензію SDK прийнято в кроці збірки (рішення власника) | `android/Dockerfile` |
| Служби compose `android` (робоча, том `android-target`) і `android-repro` (чиста, код лише для читання) | `docker-compose.yml` |
| Рецепти `android-image`, `android-native`, `android-repro`, `android-clean`; запобіжник місця — у кожному | `justfile` |
| Перевірка ELF: вирівнювання LOAD на 16 KB; без системних `libssl`, `libcrypto`, `libsqlite` у `NEEDED`; версія OpenSSL; асемблер OpenSSL у `libcrypto.a` (ADR-0086) | `tools/android-check-elf.sh` |
| ADR про інструменти, пінування й ліцензію SDK | [ADR-0087](decisions/ADR-0087-android-toolchain.md) |
| Розділ «Збірка під Android» | [overview.md](overview.md#збірка-під-android) |

Пінування — у ADR-0087:
- cmdline-tools і Gradle перевіряються за SHA-256 (cmdline-tools — ще й за SHA-1 з маніфесту Google);
- пакети `sdkmanager` — за SHA-1 маніфесту, плюс звірка ревізій у Dockerfile;
- JDK — архів Temurin за SHA-256 (ревізія 2026-11-16; спершу був пін apt, див. нижче).

## Результати

**`just android-native`** — зелений. `qrier-core`, `qrier-store` і `qrier-cli` (з ним — `qrier-transport-lan`, `qrier-keystore`, `qrier-sync`, `qrier-router`, `qrier-crypto`) та приклад `bench_reconcile` зібрано під обидва ABI, API 29, release (fat LTO, `panic = "abort"`). Кожна ціль збирається ≈ 40 с з нуля.

| ABI | Артефакт | Розмір | LOAD align | `NEEDED` | OpenSSL | Асемблер у `libcrypto.a` |
| --- | --- | --- | --- | --- | --- | --- |
| arm64-v8a | `qrier-cli` | 7 261 648 Б | 0x4000 | `libdl`, `liblog`, `libm`, `libc` | 3.6.3 (9 Jun 2026) | `aes_v8_` — 10, `vpaes_` — 8 |
| arm64-v8a | `bench_reconcile` | 5 756 864 Б | 0x4000 | те саме | 3.6.3 | — |
| x86_64 | `qrier-cli` | 8 140 256 Б | 0x4000 | те саме | 3.6.3 | `aesni_` — 108, `vpaes_` — 5 |
| x86_64 | `bench_reconcile` | 6 272 912 Б | 0x4000 | те саме | 3.6.3 | — |

**OpenSSL** — той самий пінований із вихідників, що на десктопі:
- `openssl-src` 300.6.1+3.6.3 із `Cargo.lock`;
- злінковано статично: системної бібліотеки в `NEEDED` немає;
- з асемблером: ARMv8 Crypto Extensions і NEON на arm64, AES-NI на x86_64.

**`just android-repro`** — **збірки ідентичні**, 4 артефакти:

```text
4429d13fd4d0cf18f731482d65212bf6c00500495d702b3693c251a0fd1a15da  ./aarch64-linux-android/bench_reconcile
6e189106e85899c3fc29c5fa0c5cb99aafb12763cb7ae003324b7b1aa28b9556  ./aarch64-linux-android/qrier-cli
2b2982a3a7056087a19ce48e35eba4cb92cd7c25fd949db7a6f6b0a7d5ed675a  ./x86_64-linux-android/bench_reconcile
148c49dab1d02c29302883ff79fa4645dbcdc0ddd57f78fc4937e1ddb9fea616  ./x86_64-linux-android/qrier-cli
```

**Розміри на диску** (2026-11-16):

| Що | Розмір |
| --- | --- |
| образ `qrier-android:local` | 7,4 ГБ: 2,21 ГБ спільних із `qrier-dev:local` шарів бази + **5,19 ГБ власних** (з JDK з apt було 5,09) |
| NDK r30 | 2,3 ГБ |
| `platforms;android-37.0` / `build-tools;36.0.0` / cmdline-tools | 164 / 147 / 174 МБ |
| Gradle 9.9.1 / JDK Temurin 17 | 147 / 319 МБ |
| стандартна бібліотека Rust, кожна ціль Android | ≈ 145 МБ |
| том `android-target` (обидва ABI) | 580 МБ |
| для порівняння: `qrier-dev:local` | 3,65 ГБ (1,44 ГБ власних) |

Вільно на диску даних Docker після всього — 338 ГіБ (поріг 30).

**Мережа:** усі завантаження пройшли з першої спроби: apt Debian, `dl.google.com`, `services.gradle.org`, crates.io. Брандмауер нічого не заблокував.

**`just check`** — зелений: див. «Перевірки».

## Що відхилилося від плану

1. **Відтворюваність перевірено на виконуваних файлах, а не на `.so`.** `cdylib` з'явиться лише з `qrier-ffi` (гілка 3). Тож порівнюються `qrier-cli` і `bench_reconcile` під обидва ABI: вони лінкують те саме ядро, SQLCipher і OpenSSL. Відтворюваність `.so` перевіряється на гілці `ffi` тим самим рецептом.
2. **Образ більший за оцінку:** 5,09 ГБ власних шарів проти 3,5–4,5 ГБ. Здебільшого це повторне встановлення toolchain Rust (1.99.1 з clippy і rustfmt) в окремому образі. Том збірки, навпаки, менший: 580 МБ на обидва ABI проти оціночних 1–2 ГБ на кожен.
3. **Назва платформи.** Пакет API 37 у новій схемі SDK зветься `platforms;android-37.0`, а не `android-37`.
4. **Gradle, платформа й build-tools уже в образі,** хоч гілка 1 їх не використовує. Так розміри образу виміряно повністю, а кеш Gradle виміряю на гілці `android-app`.
5. **JDK — уже не з apt** (ревізія 2026-11-16, рішення власника). Спершу JDK ставився пінованою версією bookworm-security, і наступне оновлення Debian зламало б збірку образу. Тепер це архів Temurin 17.0.21+9 за SHA-256, а apt в образі немає зовсім. Обґрунтування й аудит пінів apt в інших образах — ADR-0087, пп. 2а–2б. Після заміни образ перезібрано, `just android-native` і `just android-repro` пройшли знову, і SHA-256 артефактів ті самі.
6. **Спільний шар Rust з основним образом не зроблено** (ADR-0087, п. 2в): він потребує зміни основного `Dockerfile` або `FROM` локального тегу без дайджесту.

Рішень поза планом не знадобилося.

## Перевірки

| Перевірка | Результат |
| --- | --- |
| `just android-image` | зібрано; ревізії NDK, платформи й build-tools звірено |
| `just android-native` | зелений; перевірка ELF пройдена для обох ABI |
| `just android-repro` | збірки ідентичні, 4 артефакти |
| `just check` (основний образ) | зелений, 75 наборів тестів: нові рецепти й служби compose його не зачіпають |

Мутацій і S1 гілка не потребує: код Rust не змінювався.

## Що далі

Гілка 2 `core-session` (одна зупинка зі звітом), потім гілка 3 `ffi` (план, PR).
