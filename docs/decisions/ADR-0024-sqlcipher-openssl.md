# ADR-0024: SQLCipher, OpenSSL і підстави довіри

**Статус:** прийнято власником, 2026-11-05. Вибір `rusqlite 0.40.2` замість запитаної 0.41.1 запропоновано автором, щоб виконати умову власника про джерело SQLCipher, і подано на рев'ю.

## Контекст

Архітектура вимагає шифрованого сховища на SQLCipher. Пакет bookworm має версію 3.4.1 із SQLite 3.15.2 і не годиться. SQLCipher потребує криптопровайдера, а `libsqlite3-sys` нативно пропонує лише OpenSSL або CommonCrypto (лише Apple); `libtomcrypt` у новіших версіях під'єднано лише для wasm. Отже, OpenSSL стає другою криптографічною реалізацією в проєкті, якої немає в переліку `AGENTS.md` §3.

## Рішення

1. **OpenSSL лише всередині SQLCipher.** Прямі виклики заборонені (`AGENTS.md` §3). Він компілюється з вихідного коду й лінкується статично: системний `libcrypto` працює лише на Linux і не дає спільного шляху для Windows та Android.
2. **`rusqlite =0.40.2`, `libsqlite3-sys =0.38.2`.** Це найновіша версія, де SQLCipher лежить у самому `libsqlite3-sys`, що є умовою власника. SQLCipher 4.14.0, SQLite 3.51.3, OpenSSL 3.6.3. Без фічі `cache`: вона додала б `hashlink`, `hashbrown`, `foldhash`.
3. **`deny.toml` закріплює межу механічно:**

   | Крейт | Правило |
   | --- | --- |
   | `openssl` | заборонено |
   | `openssl-sys` | лише як залежність `libsqlite3-sys` |
   | `openssl-src` | лише як залежність `openssl-sys` |
   | `sqlcipher-src` | заборонено |

   Виняток для ліцензій не потрібен: цей граф складається лише з уже дозволених.
4. **Параметри файлу:** формат SQLCipher 4 із `cipher_compatibility = 4`, сторінка 4096 байтів, AES-256 і HMAC-SHA512 [Ref 28], без відкритого заголовка, сирий ключ `x'…'` без PBKDF2 [Ref 51]: `ProfileKey` уже є випадковим ключем із файлу слотів (ADR-0012).
5. **`cipher_log_level = NONE` є вимогою безпеки.** За типового рівня невдала перевірка ключа дає у вивід процесу рядок `hmac check failed` (`research/data/store-spike-a.txt`), а на Android той самий механізм веде в `logcat` [Ref 51]. Це сторонній слід [Ref 35].

## Підстави довіри

Перевірено 2026-11-05 за маніфестами крейтів і crates.io.

| Компонент | Хто публікує | Репозиторій |
| --- | --- | --- |
| SQLCipher усередині `libsqlite3-sys 0.38.2` | `thomcc`, `gwenn` | `rusqlite/rusqlite` |
| `rusqlite` | `thomcc`, `gwenn` | `rusqlite/rusqlite` |
| `openssl-sys` | `alexcrichton`, `sfackler`, `alex` | `rust-openssl/rust-openssl` |
| `openssl-src` | `alexcrichton`, `sfackler`, `amousset` | `alexcrichton/openssl-src-rs` |

`openssl-src` лежить в окремому репозиторії, а не в `rust-openssl`, але його публікують ті самі мейнтейнери.

**Обмеження.**

- Підписи Zetetic на випуски SQLCipher не перевіряються: довіра спирається на пакувальника.
- Вихідний код SQLCipher, SQLite і OpenSSL у межах проєкту не перевірявся.

**Використання в Signal** (перевірено 2026-11-05 за репозиторіями). Клієнт Signal для Android залежить від `net.zetetic:sqlcipher-android:4.17.0` [Ref 53]. Організація `signalapp` також має репозиторій `sqlcipher-android`, який у своєму описі названо легким форком (a light fork) проєкту `sqlcipher/sqlcipher-android`, а його README описує збірку з бібліотекою `libcrypto` з OpenSSL [Ref 54]. Координати залежності належать Zetetic, тому зі знайденого не випливає, що клієнт збирається саме з цього форка, а вміст опублікованого артефакту автор не перевіряв. Отже, підтверджено використання SQLCipher, а не саму збірку з OpenSSL у застосунку. Це лише свідчення про поширене застосування, а не перевірка безпеки.

**Аудит OpenSSL тут не наводиться.** Власник назвав аудит NCC Group за підтримки OSTIF (2016, звіт на ostif.org). За первинними джерелами це не підтвердилося, тому за рішенням власника не записано.

## Умова власника щодо дерева

Власник вимагав, щоб у дереві не було `openssl` і `openssl-sys`, а лише `openssl-src` через `libsqlite3-sys`. Перевірка показала, що цього досягти неможливо: фіча `bundled-sqlcipher-vendored-openssl` вмикає `openssl-sys/vendored`, а `openssl-src` є збірочною залежністю самого `openssl-sys`.

```text
openssl-src  ← (build) openssl-sys ← libsqlite3-sys ← rusqlite ← qrier-store
```

`openssl` у дереві немає. `openssl-sys` не використовується ніяким кодом, окрім збірки `libsqlite3-sys`, і правило `wrappers` у пункті 3 цього тримається.

## Розглянуті альтернативи

- **`rusqlite 0.41.1`, `libsqlite3-sys 0.39.x`, SQLCipher 4.19.0, SQLite 3.53.4.** Новіше, але від 0.39.0 SQLCipher надходить зі стороннього `sqlcipher-src` одного мейнтейнера (`LucaCappelletti94`), що порушує умову власника. Також потрібен був би виняток для ліцензій `blessing` і `WTFPL`.
- **Системний `libcrypto`.** Лише Linux; проблема лише відкладається до Android.
- **Шифрування на рівні застосунку над звичайним SQLite.** Відхиляється від архітектури й вимагало б власної схеми для всіх сторінок.

## Наслідки

**Старіша версія.** Журнал змін SQLCipher [Ref 52] для версій 4.15–4.20 згадує виправлення: `sqlcipher_export` (4.15, 4.19), `LibTomCrypt` (4.17), лог на Windows за `cipher_memory_security = ON` (4.18), витік контексту за помилки ініціалізації та звіт про помилки `rekey` (4.19). Крейт не викликає `sqlcipher_export` і `rekey`, не використовує `LibTomCrypt`, а рівень логу вимкнено. Журнал не описує ваги цих виправлень. **Зміни базового SQLite між 3.51.3 і 3.53.4 автор не оцінював.** `cargo deny` повідомляє лише про записи RustSec.

**Оновлення.** Перехід на `libsqlite3-sys ≥ 0.39` заблокує `deny.toml` і потребує рішення власника. Варто стежити, чи не повернеться SQLCipher у сам крейт.

**Збірка.** Чиста збірка C займає близько 1 хв 20 с, що відчутно для `just ci` і обох проходів `just build-repro`.

**Відтворюваність (`AGENTS.md` §6).** Дві чисті збірки в одному шляху дали однаковий `sha256` (`research/data/store-spike-b.txt`). OpenSSL бере дату із `SOURCE_DATE_EPOCH`, але `ENGINESDIR` і `MODULESDIR` записують у бінарний файл абсолютний шлях до `CARGO_TARGET_DIR`, а `--remap-path-prefix` не діє на рядки C. Шлях у контейнері сталий (`/tmp/repro-target`), тому це прийнятно за рішенням власника. **`just build-repro` поза контейнером не відтворюється** через абсолютний шлях в OpenSSL. `just build-repro` порівнює `rlib` крейтів `qrier-*` і зібраний приклад `bench_reconcile`, що лінкує SQLCipher і OpenSSL: сам workspace має лише бібліотеки, а порожнє порівняння тепер є помилкою.

**Windows і Android не збиралися.** Граф `cargo deny` перевірено для всіх цілей, а збірка OpenSSL для MSVC чи NDK належить пізнішим етапам.

**Образ.** Пакети `sqlcipher` і `libsqlcipher-dev` 3.4.1 прибрано з образу за рішенням власника: вони не читають формат 4.
