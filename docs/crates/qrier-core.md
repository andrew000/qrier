# `qrier-core`

Застосунок Qrier без інтерфейсу: вузол, профілі, файл картки, цикл над транспортами й API, яке десктоп-UI ([`qrier-desktop`](qrier-desktop.md), нативний на iced, ADR-0084) викликає як команди й слухає як події. План — [plan-core.md](../plan-core.md), рішення — [ADR-0070](../decisions/ADR-0070-message-v1.md)…[ADR-0074](../decisions/ADR-0074-core-boundary-and-run-loop.md).

## Межі

- UI бачить лише API `qrier-core` (`AGENTS.md` §2): ні `Node`, ні сховища.
- Ядро не знає конкретного радіо: лише трейт [`qrier-transport`](qrier-transport.md). Список транспортів (`Vec<Box<dyn DynTransport>>`) дає викликач, наприклад `qrier-cli` з [`qrier-transport-lan`](qrier-transport-lan.md).
- Секрети профілю — через [`qrier-keystore`](qrier-keystore.md).
- Тягне `qrier-store` із SQLCipher і OpenSSL (C), тож `just windows` у контейнері його не перевіряє. Windows-версія збирається на Windows-хості (`just build-windows`, [overview.md](../overview.md#збірка-під-windows)).

## Модулі й публічний API

| Модуль | Що |
| --- | --- |
| `node` | `Node`, `Meeting`, `NodeParams`, `MeetingReport`, `provision`; перенесено з `qrier-cli` без зміни поведінки. Нове: `Node::send_recorded` пише текст в історію в тій самій транзакції, що й надсилання (ADR-0071) |
| `message` | `Message` v1: `версія ‖ вид ‖ lamport ‖ sent_at ‖ тіло` (ADR-0070) |
| `pipe` | `run_meeting`, `run_meeting_watched`, `PipeConfig` |
| `run` | `serve` — цикл над `DynTransport` і каналом команд; `Command`, `CoreEvent`, `HistoryItem`, `SentState` (у черзі, у кур'єрів, доставлено, строк минув — ADR-0079), `ContactInfo` (з міткою), `Status`, `RunConfig`, `REMEET`, `MIN_REMEET`, `MAX_TEXT_BYTES`, `STORAGE_WARNING_PERCENT`, `link_caps`, `SyncRole`. Події для UI: `HandedOver`, `Expired`, `StorageWarning`; `MessageReceived` несе `lamport` і `sent_at` |
| `api` | `Core::spawn`, команди `send`, `add_contact`, `my_card`, `verify`, `contacts`, `conversation`, `set_presence` (зберігається в профілі), `set_label`, `status`, `stop`, `join`, `close` (блокування: сховище закривається з замороженим часом файлів), `wipe` (знищення: закриття, секрети, файли) — гілка `ui`, ADR-0078; `commands()` — канал для іншого потоку; без завдання вузла — `node_id`, `my_fingerprint`, `fingerprint(&NodeId)` (ADR-0075) |
| `profile` | `create`, `create_with_progress` (поступ запису 2·`S`), `exists`, `open` (normal, duress, nuke), `add_pin` (і поки вузол працює), `wipe`, `Size`, `CoreError`, `MIN_PIN_LEN` (ADR-0072) |
| `rng` | `system_rng()` — генератор ОС для застосунків над ядром |
| корінь крейта | перевідкриті для UI типи: `NodeId`, `PreKeyBundle`, `SlotKind`, `SlotParams`, `ProfileSize`, `ContactMarks`, `Usage`, `StoreError`, `normalize_label`, `LABEL_MAX_CHARS`, `Presence`, `DynTransport`, `Zeroizing`; модуль `keystore` (`system`, `insecure_file`, `Kind`); `node::APP_POW` — спільні для CLI й десктопа параметри |
| `card` | файл `.qrier-card`: `encode`, `decode`, `CardFileError` (ADR-0073) |
| `fingerprint` | відбиток `node_id` із шести слів BIP-39 [Ref 73]: `Fingerprint::of`, `parse` (регістр не важить, досить чотирьох літер), `matches`, `words`, `Display`; словник — `data/bip39-english.txt` (ADR-0075) |

## Цикл вузла

Одне завдання володіє вузлом і сховищем (ADR-0074):
- події всіх транспортів зливаються; співрозмовник — пара (транспорт, `ephemeral_id`);
- кличе той, хто `dials_first`; одна зустріч за раз;
- повторна зустріч — не частіше ніж раз на `remeet` (900 с);
- **нове власне вихідне кличе саме** (ADR-0083): після власного повідомлення або зустрічі, що принесла повідомлення (новий ACK), вузол кличе всіх знайдених незалежно від `dials_first`, але не раніше ніж через `min_remeet` після попередньої зустрічі (`MIN_REMEET_HIGH` = 10 с, `MIN_REMEET_LOW` = 30 с);
- **одночасний виклик:** лишається лінк від меншого `ephemeral_id`; хто кличе всупереч правилу, до кінця рукостискання віддає власний лінк вхідному від того самого співрозмовника (`pipe::run_meeting_abortable`), а без упізнаного лінка — поступається до наступної завершеної зустрічі;
- ротація `ephemeral_id` — на всіх транспортах;
- після зустрічі: позначка `heard` для відправників, статус «доставлено» за ACK, події.

| Подія | Коли |
| --- | --- |
| `PeerSeen`, `PeerGone` | транспорт знайшов або втратив співрозмовника |
| `MeetingFinished` | зустріч закінчилася: роль, результат, отримано, підтверджено |
| `MessageReceived` | доставлено вхідне |
| `Delivered` | власне повідомлення підтверджено ACK |
| `ConnectFailed` | з'єднання з одним співрозмовником не вдалося; цикл триває |
| `LargeDeferred` | великий bundle чекає кращого лінка |

## Інваріанти

- Текст в історії й надіслане з'являються однією транзакцією (`Store::send_recorded`).
- Форма першого повідомлення: `NodeIdOnly` лише за позначки `mutual` або `heard`.
- Будь-яка відмова відкриття профілю — `CoreError::WrongPin`; `Nuke` зовні виглядає як звичайне відкриття.
- Секрети знищуються раніше за файли (`wipe`, `Nuke`).

## Тести

| Файл | Що |
| --- | --- |
| `tests/node.rs`, `tests/pipe.rs` | перенесено з `qrier-cli` без зміни перевірок |
| `tests/api.rs` | два `Core`, з'єднані транспортом у пам'яті: доставка й ACK через команди й події, історія, позначки `heard`, `mutual`, `verified`; правило «раніше при новому повідомленні» (за `remeet` 900 с повідомлення доходить лише завдяки йому); форма першого повідомлення; кур'єр із двома транспортами, які повідомляють той самий `ephemeral_id`, переносить повідомлення й ACK |
| `tests/profile.rs` | створення й відкриття за PIN, короткий і чужий PIN; duress відкриває окремий decoy і не чіпає справжній; nuke стирає й відкриває новий; wipe знищує секрети першими; файл картки туди й назад |
| `src/card.rs`, `src/message.rs`, `src/run.rs`, `src/fingerprint.rs` | формат, черговість, «раніше при новому повідомленні», `link_caps`; властивості словника BIP-39, розташування бітів відбитка, розбір і відмови |

Наскрізно ядро перевіряють тест двох процесів `qrier-cli run` і `just lan-test` (два контейнери; кур'єр у двох мережах). Fuzz — `core_card_file`. Мутації — 128, усі виявлено (розділи `core/` у [mutation-testing.md](../research/mutation-testing.md#гілка-lan-fixes-етап-1)).

## Відомі обмеження

- У контейнері немає сеансу D-Bus, тож там лише запасний файл (ADR-0072).
- Відбиток лише англійським словником; український — окремим рішенням (ADR-0075).
- Вкладення (вимоги 1, 2), групи й канали — поза гілкою.
- Decoy порожній (питання 8 плану).
