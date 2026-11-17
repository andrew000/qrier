# PR: `deps-jiff` — `jiff` замість `chrono`, каталог даних `io.github.qrier_dev.qrier`

Гілка від `master` (`303e32a`). Рішення власника 2026-11-17, частина А.

## Що зроблено

- **`chrono` → `jiff`.** Зсув місцевого часу в `qrier-desktop` (`ui/format.rs`, `local_offset`) тепер бере `jiff` 0.2.39 з мінімальними фічами `std`, `tz-system`, `tzdb-zoneinfo` і `tzdb-bundle-platform`.
  - `chrono` і `iana-time-zone` зникли з дерева.
  - Винятку RUSTSEC-2026-0543 у `deny.toml` немає, а на `master` його й не було.
  - Подробиці й таблиці — ревізія 2026-11-17 в ADR-0084.
- **Каталог даних десктопа** — `io.github.qrier_dev.qrier` (`qrier_desktop::IDENTIFIER`):
  - Windows: `%LOCALAPPDATA%\io.github.qrier_dev.qrier`;
  - Linux: `~/.local/share/io.github.qrier_dev.qrier` або `$XDG_DATA_HOME/io.github.qrier_dev.qrier`.

  Міграції немає. Атрибут `application` у Secret Service — `qrier`, старої назви не містив і не змінювався.
- **Документи:**
  - ADR-0084 (ревізія) і `overview.md`;
  - `crates/qrier-desktop.md`;
  - `acceptance-stage1.md` (шляхи протоколу) і `acceptance-stage1-results.md` (шляхи в таблиці відповідності з приміткою, що під час приймання був `org.qrier.desktop`);
  - таблиця ризиків ADR-0066;
  - [Ref 107], [Ref 108].
- **Не змінено:** історичні документи — ADR-0080 (спостереження за WebView2) і `pr-ui-iced.md`. Адресу репозиторію не змінено, за рішенням власника.

## Залежності

| Крейт | Версія | Ліцензія | Ціль | Навіщо |
| --- | --- | --- | --- | --- |
| `jiff` | 0.2.39 (2026-11-02) | Unlicense OR MIT | усі | часовий пояс ОС |
| `jiff-core` | 0.1.2 (2026-11-02) | Unlicense OR MIT | усі | залежність `jiff` |
| `jiff-tzdb-platform` | 0.1.3 | Unlicense OR MIT | Windows | вибирає вбудовану базу поясів |
| `jiff-tzdb` | 0.1.9 (2026-10-06), база IANA 2026e | Unlicense OR MIT | Windows | вбудована база поясів, 206 788 Б |

**Вибір версій.**
- Новіші версії (`jiff` 1.0.0 і 0.2.40–0.2.46, `jiff-core` 0.1.3–1.0.0, `jiff-tzdb` 0.1.10) вийшли менш ніж за 14 днів до рішення. Тому взято найновіші старші за 14 днів — за правилом мінімального віку з частини Б.
- `jiff-core` і `jiff-tzdb` зафіксовано через `cargo update --precise`.
- Перевірено:
  - скриптів збірки немає (`build = false` у маніфестах);
  - C-коду й мережевого коду немає;
  - `jiff-static` і `portable-atomic` у `Cargo.lock` є, але для наших цілей не збираються (`cargo tree --target` для Linux і Windows).

## Розмір `qrier-desktop`

| ОС | `chrono` (`master`) | `jiff` | Приріст |
| --- | --- | --- | --- |
| Linux x86_64 | 20 701 320 Б | 20 781 576 Б | +80 256 Б |
| Windows x86_64 | 16 612 352 Б | 16 967 168 Б | +354 816 Б (з них база поясів 206 788 Б) |

Межа власника — 1,5 МБ.

## Перевірки

| Перевірка | Результат |
| --- | --- |
| `just check` | зелений (`cargo deny`: advisories, bans, licenses, sources — ok, без винятку `chrono`) |
| `just ci` (`act`) | `Job succeeded` |
| `just test-windows` | зелений |
| знімки вікна (`just ui-shots`) | 18 знімків `docs/ui` побайтово ті самі (`git status` чистий) |
| `just build-repro` | збірки ідентичні, 17 артефактів; `qrier-cli` `9ea16ce1…80fc` — той самий, що на `master`; `qrier-desktop` `a23acc9b…2c7c` (на `master` `79e5f171…3c9e`: змінились `jiff` і каталог даних) |
| `just build-windows` | зелений: `aesni_*`, `vpaes_*` у `libcrypto.lib`, AESENC у `qrier-desktop.exe`; `qrier-desktop.exe` `eab153ea51a7f5911de43ba72e0aeabd97f41d141106c3151f9fdc7f86a12a78`, `qrier-cli.exe` `631de3ede3e1a0e0ded126472f45fb0fdf709a579b63346a4b96704a5819364b` |

## Перенесення наявного профілю вручну

Спершу закрийте застосунок: закриття блокує профіль. Переміщення зберігає час файлів, тож час створення профілю (ADR-0077) лишається.

**Windows** (PowerShell). DPAPI від шляху не залежить, тож досить перемістити каталог:

```powershell
Move-Item -LiteralPath "$env:LOCALAPPDATA\org.qrier.desktop" -Destination "$env:LOCALAPPDATA\io.github.qrier_dev.qrier"
```

**Linux, секрети у файлі** (`secrets.insecure`):

```bash
mv ~/.local/share/org.qrier.desktop ~/.local/share/io.github.qrier_dev.qrier
```

**Linux, секрети в Secret Service.** Елемент keyring знаходиться за атрибутом `qrier-secrets`: це абсолютний шлях до файлу `secrets`. Після переміщення каталогу атрибут треба переписати. Порядок такий:

1. Перемістіть каталог.

   ```bash
   mv ~/.local/share/org.qrier.desktop ~/.local/share/io.github.qrier_dev.qrier
   ```

2. Знайдіть елемент за старим шляхом. Відповідь — два масиви шляхів D-Bus, `ao ao`: розблоковані й замкнені елементи. Потрібен один шлях вигляду `/org/freedesktop/secrets/collection/login/<N>`. Якщо він у другому масиві, розблокуйте keyring (наприклад, вийдіть із сеансу й увійдіть знову) і повторіть цей крок.

   ```bash
   busctl --user call org.freedesktop.secrets /org/freedesktop/secrets org.freedesktop.Secret.Service SearchItems "a{ss}" 2 application qrier qrier-secrets "$HOME/.local/share/org.qrier.desktop/secrets"
   ```

3. Перепишіть атрибут, підставивши шлях із кроку 2.

   ```bash
   busctl --user set-property org.freedesktop.secrets <шлях-із-кроку-2> org.freedesktop.Secret.Item Attributes "a{ss}" 2 application qrier qrier-secrets "$HOME/.local/share/io.github.qrier_dev.qrier/secrets"
   ```

4. Перевірте: атрибут `qrier-secrets` має містити новий шлях.

   ```bash
   secret-tool search --all application qrier
   ```

Якщо задано `XDG_DATA_HOME`, замініть `~/.local/share` і `$HOME/.local/share` на його значення.

Команди `busctl` виконавець на живому keyring **не перевіряв**: у контейнері Secret Service немає. Властивість `Attributes` елемента за специфікацією Secret Service доступна для запису, але служба (наприклад, KeePassXC) може її не дозволити. Тоді профіль на L простіше створити заново.

## Що лишилось

- Перевірка шляху каталогу на справжніх W і L — у протоколі приймання (`acceptance-stage1.md`, п. 3 розділу 7); тесту, як і раніше, немає.
