# PR: fix-peer-return — сусід, що повернувся в Wi-Fi

Знахідка №26 власника (збірка `a67b356`; S21 Ultra, S25 Ultra, ПК) — [research/integration-findings.md](research/integration-findings.md), розділ 26; рішення — [ADR-0106](decisions/ADR-0106-peer-return.md). Гілка від нового `master` (пачка `check-tiers` + `fix-card-reuse`). У `master` не зливається до слова власника.

## Причина

Перевірено за кодом і журналами `dist/diag-2026-11-26/`; тест `a_neighbour_back_with_the_same_id_is_met_within_seconds` падає на `master`.
- **Ядро пам'ятало час зустрічі й після зникнення сусіда.** `Peers::gone` знімав поспіх, але не `met`. Сусід повертається з тим самим `ephemeral_id`, тож зустріч чекала `remeet` = 900 с. Поспіх від листа, написаного, поки сусіда не видно, губився.
- **Кур'єрські bundle кликати не змушували.** Якщо повернення бачить лише один бік, а кликати за правилом мав інший, зустрічі не було зовсім.
- **Гіпотези архітектора:**
  - (а) — анонс із тим самим ім'ям відкидається — **не підтвердилась**;
  - (б) — **підтвердилась**.
- **Ворота Android.** Цього разу транспорт стартував уже з двома підмережами: «запущено» в журналі S21 після «підмереж: 2». Але порядок не гарантовано: ворота відчинялись на `onAvailable`.
- **Шість зустрічей S25 за 1–2 хв** — задуманий ритм поспіху ADR-0083: усі `Completed`, після листів і ACK S21 та ПК. Ціна й пояснення — в ADR-0106.

## Що зроблено

1. **Ядро** (`qrier-core/src/run.rs`):
   - сусіда, що повернувся, кличуть через `min_remeet` (10 с), доки зустріч не завершиться;
   - вузол, що тримає хоч один bundle (`Store::holds_bundles`), кличе його й усупереч `dials_first`; захист від зустрічних викликів — той самий;
   - нова подія `CoreEvent::PeerWaiting` з причиною (`PeerWait`).
2. **LAN-транспорт:** новий сусід — повтор власного анонсу тим самим іменем і портом, не частіше за `REANNOUNCE_MIN` = 5 с. Формат анонсу й рукостискання не змінено.
3. **Android:** `NetworkGate` відчиняє нову мережу лише з її першими `LinkProperties`.
4. **Діагностика:**
   - номер сусіда в межах запуску в PEER_SEEN, PEER_GONE, MEETING_FINISHED і PEER_WAITING;
   - причина очікування словами;
   - час на екрані журналу й у копії — із секундами;
   - `qrier-cli` друкує `waiting <ephemeral> <причина>`.
5. **Документи:** ADR-0106; знахідка №26; `acceptance-stage2.md`, розділ 20 (покрокова перевірка на S21, S25 і ПК); `crates/qrier-core.md`, `qrier-transport-lan.md`, `qrier-store.md`, `qrier-ffi.md`; `android-app.md`; список мутацій.

## Формат і сховище

Формат на дроті, анонс mDNS і схема сховища не змінились. Профілі `master` відкриваються як є.

## Залежності

Нових немає.

## Тести

- **`qrier-core/tests/api.rs`** (обидва падають на `master`):
  - `a_neighbour_back_with_the_same_id_is_met_within_seconds` — обидва зникають і повертаються з тими самими `ephemeral_id`; лист, написаний за відсутності, — «доставлено» за секунди. Перевіряє й PEER_WAITING «за правилом»;
  - `the_side_with_something_to_give_calls_a_returned_neighbour_itself` — повернення бачить лише A, і A, що тримає лист, кличе сам.
- **`qrier-core/src/run.rs`:** `a_returned_peer_is_due_after_the_short_interval_and_the_holder_calls_it_itself`, `the_wait_of_a_visible_peer_names_its_reason`.
- **`qrier-transport-lan/tests/lan.rs`:** `a_new_neighbour_makes_the_transport_announce_again_at_most_every_few_seconds`. Тести файла йдуть паралельно й чують анонси одне одного, тож лічильник перевіряється властивостями, а не точним числом.
- **`qrier-store/tests/evict.rs`:** `holds_bundles_tells_an_empty_store_from_a_carrying_one`.
- **`qrier-ffi`:** `neighbours_are_numbered_and_waiting_is_explained`.
- **Android:** `NetworkGateTest` — `a new network opens only with its first link properties`, наявні тести відчиняють мережу разом із `LinkProperties`.

## Перевірки

| Перевірка | Результат |
| --- | --- |
| `just tier-fast` | зелений, 55 хв: `check` 23 хв, мутації нового коду 13 хв, `test-windows` 12,5 хв, `android-check` 4 хв, `ffi-test` 1 хв (`dist/tier/fast-c76edb0-20261127T134259Z.txt`) |
| мутації нового коду | 19: виявлено 12, `notapplied` 4 (давні мутації зміненого коду — шаблони переписано), вижили 3 (тести скидання номерів і проміжку повернення додано, мутацію очищення кільця прив'язано до кільця); повтор семи — виявлено 6, одна ще `notapplied` (rustfmt розбив `format!` інакше); її шаблон виправлено — виявлено. Нового коду, що не виявляється, немає ([research/mutation-testing.md](research/mutation-testing.md), «Гілка `fix-peer-return`») |
| тести відтворення на коді без виправлення | обидва тести `api.rs` падають, коли вимкнено обидві половини виправлення ядра (повернення й поспіх того, хто тримає bundle) |

Повний рівень — перед злиттям (зміна правил мережі, AGENTS.md §8).
