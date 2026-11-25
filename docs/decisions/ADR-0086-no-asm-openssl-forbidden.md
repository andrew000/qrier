# ADR-0086: OpenSSL без асемблера в Windows-збірці заборонено

**Статус:** рішення власника 2026-11-13, гілка `windows-hardening`. Привід — знахідка гілки `research-sqlcipher` ([research/sqlcipher-libtomcrypt.md](../research/sqlcipher-libtomcrypt.md), `docs/pr-research-sqlcipher.md`, «Знахідки поза завданням»).

## Контекст

SQLCipher шифрує сторінки профілю AES-256-CBC через OpenSSL (ADR-0024).
- `openssl-src` під MSVC вмикає асемблер OpenSSL, лише якщо `where nasm` знаходить `nasm.exe` або задано `OPENSSL_RUST_USE_NASM=1`. Інакше він передає `Configure` параметр `no-asm`.
- На хості NASM є лише в Strawberry Perl (`C:\Strawberry\c\bin`), а цього каталогу немає в `PATH`. Тому `just build-windows` збирав OpenSSL `no-asm`.
- У `libcrypto.lib` такої збірки немає ні `aesni_*`, ні `vpaes_*`, а в `qrier-desktop.exe` немає інструкції AESENC (перевірено на `a422cd5`, [windows-constant-time.md](../research/windows-constant-time.md)). AES іде C-реалізацією `aes_core.c` на таблицях `Te0`…`Te3`; її варіант `OPENSSL_AES_CONST_TIME` не ввімкнено.
- Табличний AES з індексами, залежними від ключа й даних, вразливий до атак за часом кешу [Ref 93], [Ref 94].

Отже, Windows-бінарники порушували вимогу `AGENTS.md` §3 «constant-time там, де є секрети». Linux-збірка з контейнера має `aesni_*` і `vpaes_*`.

## Варіанти

| Варіант | Плюси | Мінуси |
| --- | --- | --- |
| **NASM обов'язковий; рецепт знаходить його сам, без NASM падає, після збірки перевіряє символи й інструкції** | асемблерний AES: AES-NI [Ref 97] або `vpaes` [Ref 96], обидва без таблиць у пам'яті; перевірка ловить і тиху збірку `no-asm`, і збірку з кешу | NASM — ще один інструмент хоста (уже є в Strawberry Perl, який і так потрібен) |
| Лише `OPENSSL_RUST_USE_NASM=1` у рецепті | одна змінна | без NASM збірка не почнеться з незрозумілою помилкою `Configure`, а кешовану збірку `no-asm` не помітить |
| `no-asm` + `OPENSSL_AES_CONST_TIME` | без NASM | інша, повільніша C-реалізація; не перевіряли; конфігурація OpenSSL поза `openssl-src` |
| Лише попередження, як для версій інструментів | збірка не падає | саме так `no-asm` і пройшов непоміченим |

## Рішення

1. **`just build-windows` → `tools/build-windows.ps1`.**
   - Шукає NASM у `PATH`, далі поряд зі Strawberry Perl (`<корінь>\c\bin\nasm.exe` від `perl.exe`).
   - Додає його каталог у `PATH` **лише цього процесу** й задає `OPENSSL_RUST_USE_NASM=1`.
   - NASM не знайдено — рецепт падає з поясненням. Тихої збірки `no-asm` бути не може.
2. **Перевірка після збірки — частина рецепта.**
   - У `libcrypto.lib` тієї збірки `openssl-sys`, з якою зібрано бінарники (найновіша в `target\release\build`), мають бути рядки символів `aesni_` і `vpaes_`.
   - У `qrier-desktop.exe` має бути інструкція AESENC (`66 0F 38 DC`). Символів у release-exe немає, тож exe перевіряється за машинним кодом.
   - Чого бракує — помилка рецепта.
3. **Кеш.** `openssl-src` не реєструє `OPENSSL_RUST_USE_NASM` як причину перезбірки, тож OpenSSL, раніше зібраний `no-asm`, лишився б у кеші. Перевірка це виявляє. Тоді рецепт один раз чистить `openssl-sys` (`cargo clean --release -p openssl-sys`), збирає знову й перевіряє ще раз. Друга невдача — помилка.

## Наслідки

- **Вимоги до хоста** (`overview.md`, «Збірка під Windows»): NASM обов'язковий; перевірено NASM 2.16.01 зі Strawberry Perl.
- **Вибір під час виконання лишається за OpenSSL** (`OPENSSL_ia32cap`):
  - AES-NI, якщо процесор має AES;
  - інакше `vpaes` (SSSE3);
  - на процесорах без SSSE3 (до 2006–2008 років) — знову табличний `aes_core`.

  Цей відкат усередині OpenSSL рецепт не забороняє: він залежить від процесора машини користувача, а не від збірки. Записано в [windows-constant-time.md](../research/windows-constant-time.md). Змінна середовища `OPENSSL_ia32cap` може вимкнути AES-NI, але хто керує середовищем процесу, той уже керує й процесом.
- **Продуктивність:** `bench_reconcile` на Windows до й після — у [windows-constant-time.md](../research/windows-constant-time.md).
- **Відтворюваність** Windows-збірки, як і раніше, не перевіряється (`just build-repro` — лише Linux). SHA-256 Windows-бінарників змінюються разом зі збіркою OpenSSL.
- **Аудит інших примітивів** (BLAKE3, curve25519-dalek, chacha20poly1305, ml-kem, ml-dsa, argon2) — у тому самому документі.

## Ревізія 2026-11-25: без BLAKE3

Заміна криптографії (рішення власника 2026-11-25, ADR-0001, [research/crypto-v2.md](../research/crypto-v2.md)). BLAKE3 з дерева прибрано; SHA-256 дає `sha2` 0.11 (на телефонах — апаратна гілка Armv8, перевірено власником). Рішення в іншому не змінюється; текст вище лишається як історія.
