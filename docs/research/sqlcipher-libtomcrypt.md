# SQLCipher із провайдером libtomcrypt замість OpenSSL

**Спайк гілки `research-sqlcipher`, 2026-11-11.** Робочий код, `Cargo.toml` воркспейсу, `Cargo.lock` і `deny.toml` не змінено. Усе — в `spikes/sqlcipher-ltc/` (окремі робочі простори Cargo, основний воркспейс їх не бачить). Сирі дані — `research/data/sqlcipher-ltc/`. Commit основного дерева — `439b282` (`master`).

**Питання власника:** чи можна повністю прибрати OpenSSL із дерева збірки і скільки це коштує.

## Відповідь коротко

- **Технічно — так, і без патчів `libsqlite3-sys`.**
  - На Linux x86_64 дерево `qrier-store` не має ні `openssl-sys`, ні `openssl-src`.
  - Усі 161 тест `qrier-store` проходять.
  - Файли профілю сумісні в обидва боки.
  - Під Windows MSVC C-частина збирається без Perl і NASM, а тести поводяться так само, як з OpenSSL.
- **Ціна:**
  - читання сторінок з диска в 2,2–2,7 раза повільніше;
  - запис — до 1,5 раза повільніше;
  - AES не constant-time (вимога `AGENTS.md` §3); на Linux це втрата, бо OpenSSL там має AES-NI і `vpaes`;
  - останній випуск libtomcrypt — 2018 року.
- **Рекомендація — не переходити** (ні зараз, ні разом із `rusqlite` 0.41+). Обґрунтування — в кінці.
- **Знахідка про поточну збірку під Windows.** `just build-windows` збирає OpenSSL з `no-asm`, бо NASM не в `PATH`. Тож AES у Windows-бінарнику вже зараз табличний, того самого класу, що в libtomcrypt. Виправлення — увімкнути NASM для OpenSSL, а не міняти провайдера (розділ «Безпека»).

## Методика

**Вихідники** (`spikes/sqlcipher-ltc/fetch.sh`, у контейнері):
- **SQLCipher 4.14.0 (SQLite 3.51.3)** — та сама амальгама, що в `libsqlite3-sys` 0.38.2 основної збірки:
  - `sqlite3.c` SHA-256 `ea0bf0b08f688ca5d9312b2e33e7f81b3f4ae54b5016fb062ae1f2632a30a1b9`;
  - `sqlite3.h` — `91190701218669c31d2f56835c98882074ad051f2d38afee9f5b9c35d8406149`.

  Амальгама вже містить провайдер `crypto_libtomcrypt.c` під `SQLCIPHER_CRYPTO_LIBTOMCRYPT`.
- **libtomcrypt 1.18.2** — `crypt-1.18.2.tar.xz` з GitHub-релізу, SHA-256 `96ad4c3b8336050993c5bc2cf6c057484f2b0f9f763448151567fbab5e767b84`. Він збігається з хешем, який закріплює `sqlcipher-src` у `tools/releases.sh` [Ref 88].

**Як зібрати.** `libsqlite3-sys` 0.38.2 сам libtomcrypt не вміє: у режимі `bundled-sqlcipher` він або лінкує OpenSSL, або, якщо OpenSSL не задано, все одно додає `-lcrypto`. Тож прапорець `-DSQLCIPHER_CRYPTO_LIBTOMCRYPT` через `LIBSQLITE3_FLAGS` не допомагає. Зате він має режим зовнішньої бібліотеки, і цього досить без патчів:
1. `build-lib.sh` збирає libtomcrypt його власним makefile (лише `-fPIC`).
2. Той самий скрипт збирає амальгаму з тими самими `-D`, що ставить `libsqlite3-sys` для `bundled-sqlcipher`, плюс `-DSQLCIPHER_CRYPTO_LIBTOMCRYPT` і `-I` до заголовків libtomcrypt.
3. Обидва складаються в одну статичну `libsqlcipher.a`.
4. `rusqlite` з фічею `sqlcipher`, `libsqlite3-sys` з фічами `sqlcipher` і `bundled_bindings`. Змінні: `SQLCIPHER_LIB_DIR`, `SQLCIPHER_INCLUDE_DIR`, `SQLCIPHER_STATIC=1`.

У справжній інтеграції ці кроки стали б `build.rs` власного `-sys`-крейта з `cc`. Список файлів libtomcrypt «по файлу на одиницю трансляції» вже веде `sqlcipher-src` (`LIBTOMCRYPT_SOURCES`), але сам `libsqlite3-sys` навіть у 0.40.0 для нативних цілей libtomcrypt не під'єднує: там лише OpenSSL або CommonCrypto [Ref 92].

**Тести.** `setup-store.sh` копіює `crates/qrier-store` у `spikes/sqlcipher-ltc/ltc/qrier-store`. Код без змін; у маніфесті інший шлях до SQLCipher. Змінено лише два очікування в тестах, бо вони свідомо закріплюють провайдера (ADR-0024):
- `tests/deniable.rs`: `cipher_provider` — `libtomcrypt`, `cipher_provider_version` — `1.18.2`;
- `tests/migrate.rs`: `cipher_provider` — `libtomcrypt`.

**Сумісність файлів** (`compat.sh`, `probe.rs`). Та сама проба збирається двічі:
- проти `crates/qrier-store` (OpenSSL 3.6.3);
- проти копії (libtomcrypt).

Профіль — справжній `ProfileDir`: 64 МіБ, ті самі PRAGMA, що ставить `qrier-store`. Проба створює, дописує й читає bundle, друкує PRAGMA шифру й BLAKE3 над усіма bundle.

**Продуктивність** (`bench.sh`):
- `bench_reconcile` (`just bench-store`, зерно 1): прийом bundle (вставка), відкриття, проходи читання, вибірка за фільтром, ACK, квота, очищення — на 1 000, 10 000 і 50 000 bundle;
- по черзі: OpenSSL, libtomcrypt, OpenSSL, libtomcrypt, у тому самому контейнері;
- однаковий профіль release (`lto = "fat"`, `codegen-units = 1`), C-код в обох — `-O3`;
- машина: AMD Ryzen 9 9950X3D, 16 ядер, AES-NI є; Docker Desktop (WSL2).

## Результати

### Linux x86_64

- **Збірка й дерево.** `cargo tree -p qrier-store -e normal,build`: немає `openssl-sys`, `openssl-src`; лишаються `libsqlite3-sys`, `rusqlite`, `cc`, `pkg-config`. В архіві `libsqlcipher.a` немає жодного невизначеного символу OpenSSL.
- **Попередження компілятора.** gcc 12 видає `-Wstringop-overflow` у `src/encauth/ccm/ccm_add_nonce.c` libtomcrypt 1.18.2. CCM SQLCipher не використовує, але це ознака застарілого коду.
- **Тести `qrier-store`:** **161 пройдено, 0 падінь** (`lib` 4, `crash` 7, `deniable` 23, `evict` 57, `flow` 40, `handoff` 15, `memory` 1, `migrate` 7, `model` 6, doctest 1); дебаг-збірка, 50 с. Серед них `fixture_of_version_one_opens_and_reads` — профіль версії 1, створений колись збіркою з OpenSSL, відкривається збіркою libtomcrypt.

### Сумісність файлів (Linux, `research/data/sqlcipher-ltc/compat.log`)

| Крок | Хто пише | Хто читає | `page_count` | bundle | BLAKE3 усіх bundle |
| --- | --- | --- | --- | --- | --- |
| A створено | OpenSSL | OpenSSL, libtomcrypt | 355 | 500 | `2923f087…173c` в обох |
| A дописано 200 | libtomcrypt | OpenSSL, libtomcrypt | 479 | 700 | `08bf5bd5…5fd2` в обох |
| B створено | libtomcrypt | libtomcrypt, OpenSSL | 355 | 500 | `2923f087…173c` в обох |
| B дописано 200 | OpenSSL | libtomcrypt, OpenSSL | 479 | 700 | `08bf5bd5…5fd2` в обох |

- **PRAGMA в обох збірок однакові**, крім назви й версії провайдера: `cipher_version` 4.14.0 community, `cipher_page_size` 4096, `cipher_hmac_algorithm` HMAC_SHA512, `cipher_kdf_algorithm` PBKDF2_HMAC_SHA512, `cipher_plaintext_header_size` 0, `page_size` 4096. Отже, перехід не потребує міграції файлів.
- **`cipher_integrity_check`** в обох збірок однаково повідомляє про першу сторінку після кінця бази (`page_count + 1`). Це випадковий «хвіст» файлу фіксованої довжини (ADR-0077), а не помилка.

### Продуктивність

Медіани в мікросекундах, два прогони кожного провайдера (через скісну риску), зерно 1. Повні таблиці (усі виміри, p95, кількість вибірок) — `research/data/sqlcipher-ltc/bench-{openssl,libtomcrypt}-{1,2}.tsv`.

| bundle | Вимір | OpenSSL, мкс | libtomcrypt, мкс | libtomcrypt / OpenSSL |
| --- | --- | --- | --- | --- |
| 1 000 | `accept_batch64_per_bundle` | 730,7 / 777,9 | 765,7 / 803,0 | 1,05 / 1,03 |
| 1 000 | `open` | 1 892,6 / 1 892,4 | 1 958,4 / 1 933,2 | 1,03 / 1,02 |
| 1 000 | `for_each_relay_cold` | 164,5 / 162,9 | 358,1 / 352,0 | **2,18 / 2,16** |
| 1 000 | `for_each_relay_warm` | 48,5 / 48,6 | 50,5 / 49,0 | 1,04 / 1,01 |
| 1 000 | `fetch_matched_body` | 10,1 / 10,3 | 23,8 / 23,9 | **2,36 / 2,32** |
| 1 000 | `select_by_recipient_filter` | 158,7 / 159,2 | 162,1 / 160,2 | 1,02 / 1,01 |
| 1 000 | `accept_under_quota_batch64` | 55 572 / 58 676 | 56 802 / 59 045 | 1,02 / 1,01 |
| 1 000 | `sweep_budget_1000` | 1 100 / 1 054 | 757 / 722 | 0,69 / 0,69 |
| 50 000 | `accept_batch64_per_bundle` | 1 157,9 / 1 226,0 | 1 368,4 / 1 370,4 | 1,18 / 1,12 |
| 50 000 | `open` | 1 950,4 / 1 992,1 | 2 219,1 / 2 014,3 | 1,14 / 1,01 |
| 50 000 | `for_each_relay_cold` | 6 774 / 6 789 | 18 537 / 15 464 | **2,74 / 2,28** |
| 50 000 | `for_each_relay_warm` | 5 721 / 5 741 | 14 908 / 14 349 | **2,61 / 2,50** |
| 50 000 | `fetch_matched_body` | 8,4 / 8,3 | 21,7 / 22,1 | **2,58 / 2,66** |
| 50 000 | `select_by_recipient_filter` | 8 016 / 8 008 | 8 195 / 8 053 | 1,02 / 1,01 |
| 50 000 | `accept_under_quota_batch64` | 122 120 / 136 322 | 176 618 / 160 189 | 1,45 / 1,18 |
| 50 000 | `sweep_budget_1000` | 480 909 / 485 339 | 705 070 / 693 877 | 1,47 / 1,43 |

**Що видно.**
- **Розшифрування сторінок з диска.** Холодний обхід і читання тіла bundle в 2,2–2,7 раза повільніші: тут кожна сторінка проходить AES-256-CBC і перевірку HMAC-SHA512. У збірці OpenSSL на Linux є AES-NI (див. «Безпека»), у libtomcrypt — ні; внесок AES і HMAC окремо не вимірювався. Теплий обхід на 50 000 bundle не вміщується в кеш сторінок SQLite, тож теж розшифровує, — 2,5–2,6 раза.
- **Що в кеші сторінок, однакове.** Вибірка за фільтром, зведення, Bloom — 1,00–1,03.
- **Запис** повільніший на 1–20 % на малих базах і до 1,5 раза на 50 000 bundle. Розкид між прогонами тут більший (1,45 і 1,18 для `accept_under_quota_batch64`).
- **Аномалія.** `sweep_budget_1000` на 1 000 bundle з libtomcrypt *швидший* (0,69 в обох прогонах). Причину не з'ясовано.
- **Абсолютні числа** для месенджера ще прийнятні: холодний обхід 50 000 bundle — 15–19 мс замість 7 мс; тіло одного bundle — 22 мкс замість 8 мкс.

### Збірка, розмір, відтворюваність

| | OpenSSL | libtomcrypt |
| --- | --- | --- |
| Збірка з нуля `qrier-store` release, Linux, 16 ядер (`build-time.tsv`) | 38 с (OpenSSL, SQLCipher і Rust паралельно в одному `cargo build`) | 33 с: 28 с `build-lib.sh` (libtomcrypt 8 с, амальгама ~24 с, послідовно) + 5 с Rust |
| Збірка C-частини, Windows MSVC (хост) | потребує Perl для `Configure` OpenSSL | 40 с, без Perl і NASM |
| Розмір бінарника `probe` (той самий код; release, `lto = "fat"`, `strip`; `size.tsv`) | 7 025 648 байтів | **2 594 824 байти** (−4,4 МБ, −63 %) |
| Статичний архів провайдера + SQLCipher | — | `libsqlcipher.a` 5,1 МБ; `sqlcipher.lib` (MSVC) 7,1 МБ |

**Відтворюваність** (`repro.txt`):
- дві чисті збірки `build-lib.sh` у тому самому каталозі дали побайтово однакові `libtomcrypt.a`, `sqlite3.o` і `libsqlcipher.a`. `ar` у Debian типово детермінований;
- **застереження:** перевірки аргументів libtomcrypt (`LTC_ARGCHK`) вбудовують `__FILE__`, тож для `just build-repro` у різних каталогах потрібен `-ffile-prefix-map` — аналог `--remap-path-prefix`, який рецепт уже ставить для Rust;
- повний `just build-repro` зі спайком не запускався: робочий код не змінено.

### Windows MSVC (Windows-хост, без нових інструментів)

`build-lib-msvc.ps1`:
- Perl (Strawberry) і NASM прибрано з `PATH` на час збірки, і скрипт перевіряє, що `perl` недоступний;
- libtomcrypt — `nmake -f makefile.msvc` з `CFLAGS=/Ox /MD`; за типових прапорців makefile вимагає libtommath, якого SQLCipher не потрібен;
- амальгама — `cl` з тими самими `/D`.

Результати:
- **C-частина збирається без Perl і NASM за 40 с** (libtomcrypt — 33 с). Сьогодні Perl потрібен лише для `Configure` OpenSSL (`overview.md`, «Збірка під Windows»), тож ця потреба зникає.
- **Лінкування з Rust** потребує `advapi32`: libtomcrypt бере випадковість через `CryptAcquireContextA` / `CryptGenRandom` / `CryptReleaseContext`, а стандартна бібліотека Rust цієї бібліотеки не підтягує. У спайку це `RUSTFLAGS=-ladvapi32`; в інтеграції — рядок `cargo:rustc-link-lib=advapi32` у `build.rs`.
- **Типовий makefile libtomcrypt будує зі статичним CRT** (`LIBCMT`), а Rust — з `/MD`. Звідси `/MD` у `CFLAGS`.
- **Тести `qrier-store` під Windows** (`--no-fail-fast`): **набір проходжень і падінь в обох збірок однаковий.** В обох падають ті самі 9 тестів, що імітують падіння процесу: `crash` 3, `deniable` 2, `migrate` 1, `model` 3. Усі інші проходять в обох (`research/data/sqlcipher-ltc/test-openssl-msvc.txt`, `test-ltc-msvc.txt`). Отже, ці 9 тестів під Windows не працюють незалежно від провайдера. Головна перевірка проєкту йде в Linux-контейнері (`just check`), тож це окрема знахідка, а не наслідок спайку.

### Android (aarch64, NDK) — лише оцінка, без збірки

- **Збірка.** libtomcrypt — переносний C без асемблера й без генерації коду Perl'ом. NDK clang зібрав би його тим самим `cc`, що й амальгаму. Для OpenSSL під Android потрібні `Configure` (Perl) і змінні NDK, тож шлях libtomcrypt тут простіший.
- **Тимчасові файли.** `libsqlite3-sys` для Android додає `-DSQLITE_TEMP_STORE=3`; це треба перенести у власний `build.rs`.
- **Випадковість:** `rng_get_bytes` читає `/dev/urandom`, доступний застосункам Android.
- **Швидкість.** Розрив, найімовірніше, більший, ніж на x86_64. OpenSSL на ARMv8 використовує апаратні інструкції AES, а AES у libtomcrypt 1.18.2 — таблична реалізація без них. Не виміряно.
- **Не перевірено:** збирання, запуск і тести на пристрої.

## Безпека

| | OpenSSL 3.6.3 (зараз) | libtomcrypt 1.18.2 |
| --- | --- | --- |
| Версія в збірці і випуски | 3.6.3 від 2026-06-09 (з `openssl-src` 300.6.1); новіших випусків для цього звіту не перевіряли | **1.18.2, 2018-07-02, — останній випуск** [Ref 90]. Гілка `develop` жива (останній commit 2026-09-01, 63 відкриті issue й PR), але випусків вісім років немає |
| Відомі CVE для використаної версії | див. ADR-0024 (аудит 3.1.2) | NVD за «libtomcrypt» — 8 записів [Ref 91]. Для 1.18.2 — **CVE-2019-17362** (`der_decode_utf8_string`, CVSS 9.1). Issue `libtom/libtomcrypt#507` закрито 2019-10-08, але виправлення не входить у жоден випуск. SQLCipher DER не викликає, тож вектор недосяжний. Інші записи — ECDSA, RSA, El Gamal (не використовуються) і обгортки в Perl |
| RUSTSEC | лише через `libsqlite3-sys` | немає: це C-бібліотека поза екосистемою crates.io; `cargo deny` її не бачить |
| AES, **Linux** (контейнер) | `libcrypto.a` має `aesni_cbc_encrypt` і `vpaes_cbc_encrypt` (`nm`): AES-NI, а без нього — `vpaes` на SSSE3; таблиць AES у пам'яті вони не читають | **табличний AES** (`Te0…Te3`, `aes_tab.c`) на всіх платформах. Таблична реалізація не constant-time щодо атак через кеш процесора |
| AES, **Windows** (`just build-windows`) | **теж табличний.** `openssl-src` під MSVC вмикає асемблер, лише якщо `where nasm` знаходить `nasm.exe`, інакше передає `no-asm` (`openssl-src` 300.6.1, `src/lib.rs`). На хості NASM є лише в `C:\Strawberry\c\bin`, якого немає в `PATH`. У release-`libcrypto.lib` немає жодного символу `aesni_*` (`dumpbin`), лишається C-реалізація `aes_core.c` на таблицях `Te0…Te3`. Її constant-time варіант (`OPENSSL_AES_CONST_TIME`) вмикається лише окремим прапорцем, якого збірка не ставить | так само табличний |
| AES у `develop` libtomcrypt (не випущено) | — | `aes_desc` сам обирає AES-NI під час виконання (`s_aesni_is_supported()` в `src/ciphers/aes/aes_desc.c`), тож SQLCipher, який реєструє `aes_desc`, отримав би AES-NI без змін. Програмний запасний шлях — так само табличний `rijndael` |
| HMAC / PBKDF2 | EVP | `hmac_*`, `pkcs_5_alg2`. Порівняння HMAC сторінки робить ядро SQLCipher (`sqlcipher_memcmp`), незалежно від провайдера |
| Випадковість (сіль бази, IV кожної сторінки) | за документацією OpenSSL — DRBG із зерном від джерела ОС і перезасіванням [Ref 95]; у цьому спайку не перевірялося | **Fortuna libtomcrypt.** Засівається 32 байтами `rng_get_bytes` при кожній активації контексту, тобто при відкритті бази. `rng_get_bytes` бере `/dev/urandom` або `CryptGenRandom`. **Якщо ОС не дала байтів, мовчки переходить на `_rng_ansic`** — дрижання годинника, слабке джерело. Провайдер SQLCipher не перевіряє, скільки байтів отримав (`sqlcipher_ltc_activate`), і не перевіряє результат `fortuna_read`. Між активаціями Fortuna не перезасівається: пул 0 має набрати 64 байти, а провайдер додає 32 |
| Місце в SQLCipher | типовий провайдер: амальгама вмикає `SQLCIPHER_CRYPTO_OPENSSL`, якщо інший не задано | запасний провайдер; у журналі змін SQLCipher 4.17 є окреме виправлення для LibTomCrypt (ADR-0024, «Наслідки») |

**У моделі загроз Qrier** (`ARCHITECTURE.md`, ADR-0072):
- **Constant-time.** `AGENTS.md` §3 вимагає «Constant-time там, де є секрети». Табличний AES у 1.18.2 цій вимозі не відповідає. Поточна Windows-збірка OpenSSL (`no-asm`) — **теж ні**. Програма під тим самим користувачем ОС і так поза моделлю, але програма іншого користувача на тій самій машині чи сусідня віртуальна машина на тому самому процесорі — ні. Для них таблиці AES — описаний у рецензованих працях канал витоку ключа через кеш [Ref 93], [Ref 94].
- **Випадковість.** Для файлу із сирим випадковим ключем (ADR-0024, п. 4) слабкий IV сторінки шкодить мало: CBC з повтореним IV на тому самому ключі видає лише рівність префіксів однієї сторінки між записами. Але мовчазний запасний генератор на годиннику — небезпечна поведінка за замовчуванням.
- **Перевага libtomcrypt** — менше коду й менше залежностей збірки. Вона не переважує двох пунктів вище.

## Рекомендація: не переходити

Ні зараз, ні разом із переходом на `rusqlite` 0.41+.

1. **Вимога constant-time** (`AGENTS.md` §3).
   - **Linux:** перехід її порушив би. Зараз там AES-NI і `vpaes`, а в libtomcrypt 1.18.2 AES табличний.
   - **Windows:** не виконується вже зараз — OpenSSL збирається з `no-asm`. Перехід цього не погіршив би, але й не виправив би. Правильне виправлення — дати `openssl-src` знайти NASM; він уже є на хості в `C:\Strawberry\c\bin`. Це зміна рецепта `build-windows` або `PATH` хоста, тож потрібне окреме рішення власника.
   - **`develop` libtomcrypt** вибирає AES-NI сам, але не випущений.
2. **Супровід.** Останній випуск — 2018 року. Виправлення відомої CVE є лише в гілці розробки. RustSec бібліотеку не відстежує. Ми б узяли на себе стеження за C-бібліотекою без випусків — гірше, ніж стан OpenSSL.
3. **Продуктивність.** Читання сторінок з диска — у 2,2–2,7 раза повільніше, запис — до 1,5 раза. Для месенджера абсолютні числа ще прийнятні (див. таблицю), але на телефонах розрив, найімовірніше, більший.
4. **Що виграємо:** без Perl на Windows-хості, бінарник на 4,4 МБ менший, у дереві немає `openssl-sys`/`openssl-src`. Вимог проєкту це не закриває: OpenSSL уже обмежено `deny.toml` (ADR-0024).

**Коли варто повернутися:**
- libtomcrypt випустить версію, де AES за замовчуванням constant-time (AES-NI чи bitsliced), а SQLCipher її під'єднає;
- або окреме дослідження провайдера `SQLCIPHER_CRYPTO_CUSTOM` на Rust: AES, HMAC-SHA512, PBKDF2 і випадковість з `getrandom`. Це прибрало б C-криптографію повністю, але `aes`, `hmac`, `sha2` і `pbkdf2` немає в переліку `AGENTS.md` §3 (окремий REQUEST), а провайдер SQLCipher — C-інтерфейс, тож довелося б писати FFI.

**Побічний результат, корисний незалежно від провайдера.** Режим зовнішньої бібліотеки `libsqlite3-sys` 0.38.2 працює без патчів. Тож можна самим зібрати новішу SQLCipher (наприклад 4.20.0 на SQLite 3.54.1, де виправлено RUSTSEC-2026-0459) з перевірених вихідників — і з тим самим OpenSSL, без переходу на `sqlcipher-src`. Це варіант для строку винятку 2026-12-31 (ADR-0024, «Запланована ревізія»). **Не перевірено:**
- амальгаму 4.20.0 треба або згенерувати з тегу SQLCipher (потрібен `tclsh` — REQUEST), або взяти з `sqlcipher-src`, з тими самими питаннями довіри;
- шлях «зовнішня бібліотека + OpenSSL» у цьому спайку не збирався.

## Відтворення

У контейнері `dev`, з кореня репозиторію. Спершу — реєстр cargo: `fetch.sh` бере амальгаму з `libsqlite3-sys` 0.38.2 у реєстрі.

```bash
cargo fetch --locked
```

```bash
bash spikes/sqlcipher-ltc/fetch.sh
```

```bash
bash spikes/sqlcipher-ltc/build-lib.sh
```

```bash
bash spikes/sqlcipher-ltc/setup-store.sh
```

```bash
bash spikes/sqlcipher-ltc/compat.sh
```

```bash
bash spikes/sqlcipher-ltc/bench.sh
```

Тести копії (з `spikes/sqlcipher-ltc/ltc`): `cargo test -p qrier-store` зі змінними `CARGO_TARGET_DIR=/cargo-target/spike-ltc`, `SQLCIPHER_LIB_DIR`, `SQLCIPHER_INCLUDE_DIR` (каталоги `out/lib`, `out/include`) і `SQLCIPHER_STATIC=1`.

Windows-хост: `pwsh -File spikes\sqlcipher-ltc\build-lib-msvc.ps1`.

Відтворюваність архіву (`repro.txt`): двічі поспіль виконати `make -s -C spikes/sqlcipher-ltc/src/libtomcrypt-1.18.2 clean`, `rm -rf spikes/sqlcipher-ltc/out` і `bash spikes/sqlcipher-ltc/build-lib.sh`. Потім `sha256sum` трьох файлів: `out/lib/libsqlcipher.a`, `out/obj/sqlite3.o`, `src/libtomcrypt-1.18.2/libtomcrypt.a`.

Каталоги `src/`, `out/`, `out-msvc/`, `ltc/qrier-store/` і журнали тестів створюються скриптами й не комітяться.
