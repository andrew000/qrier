# `qrier-keystore`

Сховище секретів профілю: pepper PIN-слотів і власний ключ тегів першого контакту, 64 байти. Рішення — [ADR-0072](../decisions/ADR-0072-keystore-and-profiles.md).

## Межі

- Без залежності від сховища, ядра й C-коду (`just boundaries`).
- Під Windows — `windows-sys` (DPAPI); `just windows` перевіряє крейт під `x86_64-pc-windows-msvc` разом із кодом DPAPI.
- Під Linux — `zbus` =6.2.1 (власний клієнт Secret Service), `tokio` (однопотоковий рантайм для кожного виклику) і `futures-core` (потік сигналів), за фічею `secret-service` (типово ввімкнена; `qrier-core` передає її як `system-keystore`). Вимикає її лише fuzz-робочий простір: nightly-компілятор fuzz (`nightly-2026-11-01`) не збирає `zbus` 6.2.1 — помилка E0391, цикл у визначенні async drop. Без фічі `system` на Linux відмовляє, як на інших платформах.
- Залежить від `zeroize`.

## Механізми

| Платформа | `Kind` | Що |
| --- | --- | --- |
| Windows | `Dpapi` | `CryptProtectData` в області користувача з ентропією `qrier keystore v1`; блоб у файлі за шляхом поза профілем. Буфер, який повертає DPAPI, занулюється перед `LocalFree` |
| Linux | `SecretService` | служба Secret Service [Ref 72] через D-Bus сеансу (gnome-keyring, KeePassXC, KWallet). Сеанс `plain`, без криптокрейтів. Один елемент з атрибутами `application = qrier` і `qrier-secrets = <абсолютний шлях>`, у типовій колекції. Файла за шляхом немає |
| будь-яка | `InsecureFile` | запасний файл: 64 байти, права 0600, без перезапису; лише явно, з попередженням |
| Android | `AndroidKeystore` | секрети загорнуті ключем AES-256-GCM в Android Keystore (StrongBox, де є). Реалізація — не в цьому крейті: адаптер `VaultStore` у `qrier-ffi` над `SecretVault`, який реалізує Kotlin ([ADR-0090](../decisions/ADR-0090-ffi-bridge.md)). Тут лише значення `Kind`; `system` на Android, як і раніше, відмовляє |

**Secret Service.**
- Замкнену колекцію чи елемент відмикає `Unlock`. Якщо служба повертає запит, викликається `Prompt` і чекається сигнал `Completed` (підписка — раніше за виклик), до 120 с.
- Кожен виклик методу обмежено 25 с, тож служба, що мовчить, не вішає відкриття профілю.
- Немає сеансу D-Bus, служби чи типової колекції, або запит відхилено — `KeystoreError::Unavailable` з поясненням, без тихого переходу на файл.
- `zbus` 6 лише асинхронний, тож кожен виклик `SecretStore` іде в окремому потоці з власним рантаймом `tokio`; його можна кликати й зсередини чужого рантайму.

## Публічний API

| Елемент | Що |
| --- | --- |
| `SecretStore` | `kind`, `load`, `save` (без перезапису), `destroy` |
| `Secrets` | `new(pepper, first_contact)`, `from_bytes`, `pepper`, `first_contact`; `Debug` байтів не показує |
| `system(path)` | keystore ОС: DPAPI під Windows, Secret Service під Linux; інакше чи без служби — `KeystoreError::Unavailable` з текстом про `--insecure-secrets-file` |
| `insecure_file(path)` → `FileStore` | запасний файл |
| `Kind` | `Dpapi`, `SecretService`, `AndroidKeystore` (гілка `ffi`), `InsecureFile`; `is_insecure()` |
| `KeystoreError` | `Io`, `Unavailable`, `Corrupt`, `Exists`, `Missing` |

## Інваріанти

- `save` ніколи не перезаписує наявні секрети.
- `destroy` знищує секрети (файл — перезапис нулями й видалення; Secret Service — `Delete` елемента); відсутні — не помилка.
- Тихого переходу з keystore ОС на файл немає: файл — лише через `insecure_file`.

## Тести

- `src/lib.rs`:
  - файл туди й назад, без перезапису;
  - видалення й повторне видалення;
  - пошкоджена довжина, права 0600 (Unix);
  - відмова `system` без тихого переходу (у контейнері немає сеансу D-Bus);
  - `Debug` без байтів.
- `src/secret_service/tests.rs` — клієнт проти підставної служби в тому самому процесі (з'єднання `zbus` точка-точка через пару сокетів, без демона D-Bus і пакетів ОС):
  - туди й назад, без перезапису, чужий профіль, знищення;
  - замкнений елемент і запит, погоджений і відхилений;
  - замкнена колекція перед записом;
  - немає служби, служба мовчить (межа часу), немає типової колекції;
  - пошкоджена довжина.
- DPAPI (`src/dpapi.rs`) у `just check` лише компілюється й проходить `clippy` під Windows. Під час виконання його перевірено вручну release-бінарником `qrier-cli` на Windows-хості 2026-11-10: блоб 294 байти, повторне відкриття тим самим PIN, відмова чужому, `wipe` видаляє файл ([pr-core.md](../pr-core.md)). Автоматичного тесту під Windows немає.
- Мутації — `keystore/lib`, `keystore/secret_service`.

## Відомі обмеження

- **Secret Service зі справжньою службою (gnome-keyring) не перевірявся** — лише підставна служба за специфікацією.
- **Байти секрету проходять через буфери повідомлень `zbus`**, які не занулюються. Під Windows — через буфер DPAPI, який занулюється.
- **Межа часу виклику** (25 с) на справжній шині тестом не перевіряється: тести задають власну межу.
- **Android Keystore** — поза етапом 1.
