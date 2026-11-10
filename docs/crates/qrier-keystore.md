# `qrier-keystore`

Сховище секретів профілю: pepper PIN-слотів і власний ключ тегів першого контакту, 64 байти. Рішення — [ADR-0072](../decisions/ADR-0072-keystore-and-profiles.md).

## Межі

Залежить лише від `zeroize`; під Windows ще від `windows-sys` (DPAPI). Сховища, ядра й C-коду не тягне (`just boundaries`), тож `just windows` перевіряє його під `x86_64-pc-windows-msvc` разом із кодом DPAPI.

## Публічний API

| Елемент | Що |
| --- | --- |
| `SecretStore` | `kind`, `load`, `save` (без перезапису), `destroy` |
| `Secrets` | `new(pepper, first_contact)`, `from_bytes`, `pepper`, `first_contact`; `Debug` байтів не показує |
| `system(path)` | keystore ОС: DPAPI під Windows; на інших платформах — `KeystoreError::Unavailable` з текстом про `--insecure-secrets-file` |
| `insecure_file(path)` → `FileStore` | запасний файл: 64 байти, права 0600, без перезапису |
| `Kind` | `Dpapi`, `InsecureFile`; `is_insecure()` |
| `KeystoreError` | `Io`, `Unavailable`, `Corrupt`, `Exists`, `Missing` |

## Інваріанти

- `save` ніколи не перезаписує наявні секрети.
- `destroy` перезаписує файл нулями й видаляє його; відсутній файл — не помилка.
- Тихого переходу з keystore ОС на файл немає: файл — лише через `insecure_file`.

## Тести

`src/lib.rs`: файл туди й назад, без перезапису, видалення й повторне видалення, пошкоджена довжина, права 0600 (Unix), відмова `system` без тихого переходу, `Debug` без байтів. DPAPI (`src/dpapi.rs`) у `just check` лише компілюється й проходить `clippy` під Windows; під час виконання перевірено вручну release-бінарником `qrier-cli` на Windows-хості 2026-11-10: блоб 294 байти, повторне відкриття тим самим PIN, відмова чужому, `wipe` видаляє файл ([pr-core.md](../pr-core.md)). Автоматичного тесту під Windows немає. Мутації — `keystore/lib`.

## Відомі обмеження

- **Linux secret-service не підключено.** Стабільна `secret-service` 5.2.0 тягне `zbus` 5 з advisory «unmaintained», а `6.0.0-rc.1` — попередній випуск; рішення за власником (ADR-0072).
- **Android Keystore** — поза етапом 1.
