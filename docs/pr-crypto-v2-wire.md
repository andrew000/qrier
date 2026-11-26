# PR: crypto-v2-wire — bundle без PoW, тегований SHA-256

Третя гілка заміни криптографії (рішення власника 2026-11-25, [research/crypto-v2.md](research/crypto-v2.md) §2.3, §2.8, §4.6). Початок: вершина `crypto-v2`.

## Залежності

Нових пакетів немає. `sha2` 0.11.1 (уже в дереві, схвалено) — dev-залежність `qrier-bundle` замість `blake3` і залежність фаззингу (незалежний перерахунок `bundle_id`). `blake3` прибрано з `qrier-bundle`, `qrier-store`, `qrier-router`, `qrier-core`, `qrier-cli`, `qrier-ffi` (усе dev). Лишився лише в `qrier-sim` — його прибирає гілка `crypto-v2-sim`.

## Що змінено

- **Формат bundle версії 2** (`qrier-bundle`):
  - поле `pow` (8 байтів) прибрано, заголовок — 98 байтів, ємності класів +8 (926 / 3 998 / 16 286 / 65 438);
  - `bundle_id = H_tag("qrier 2026-11-25 bundle-id v1", immutable ‖ payload)`;
  - дерево Меркла — `merkle-leaf v1` і `merkle-node v1`, `cid v1`, усі на тегованому SHA-256 з окремими мітками листка й вузла (рішення 8);
  - bundle версії 1 — `UnsupportedVersion`;
  - `PreparedBundle::seal(payload)` без `rng`: випадковість потрібна була лише для поля `pow`; `seal_with_pow`, `verify_pow`, `challenge` прибрано.
- **Заготовку PoW прибрано звідусіль** («Заготовку bundle-pow прибери»):
  - `qrier-crypto`: модуль `pow`, `CryptoError::Pow`, `PowExhausted`, вектори `qrier-pow-v1.json`;
  - `qrier-sync`: `Command::VerifyPow`, `Reply::Pow`, `Policy::pow_params`, `POW_CHECKS_LOW/HIGH`; чужий `Channel` іде в пакет сховища, як і решта; `EvenSpray` — порожня структура;
  - `qrier-router`: `MeetingPolicy::new` без параметрів PoW;
  - `qrier-core`: `NodeParams::pow`, `APP_POW`; `NodeParams::new()` без аргументів (і `Default`);
  - CLI, приклад `qrier-ffi`, симулятор (таблиця `[node.pow]` у 36 сценаріях).
- **Сталі зміщення** заголовка в `qrier-sync` (`transfer.rs`: `size_class` = `HEADER_LEN − 1`) і тестах.
- **Фаззинг:** `bundle_parse` рахує `bundle_id` незалежно крейтом `sha2` за описом у `protocol/bundle.md`.
- **KAT:** `qrier-bundle-v1.json`, `qrier-merkle-v1.json`, `qrier-sync-v1.json` перегенеровано (мітки з датою 2026-11-25).

## Документи

- `protocol/bundle.md` — таблиця заголовка, похідні значення, ACK, Меркл, приклади hex із нових векторів;
- `protocol/sync.md` — схема прийому без `VerifyPow`, заголовок 98 байтів;
- ADR-0011, ADR-0018 — ревізії «заготовку прибрано, функцію не обрано; SHA-256 для PoW не годиться (ASIC)»; ADR-0017, ADR-0021 — примітки;
- `ARCHITECTURE.md` — формат bundle, таблиця загроз (PoW), рішення по крипто, крейти; рядки про відбиток — у гілці `crypto-v2-app`;
- `crates/qrier-bundle.md`, `qrier-sync.md`, `qrier-crypto.md`, `qrier-store.md`, `qrier-sim.md`, `glossary.md`, `overview.md`.

## Тести, що змінилися не через формули

- Тести перевірки PoW прибрано разом із кодом; замість `channel_bundle_goes_through_proof_of_work` — `channel_bundle_goes_straight_to_the_batch`.
- Тест версії заголовка перевіряє тепер і 1, і 3.

## Що лишилось

- `crypto-v2-app`: відбиток із 12 слів, тексти, макети, ADR-0075, рядки `ARCHITECTURE.md` про Node ID і відбиток.
- `crypto-v2-sim`: `qrier-sim` без BLAKE3, S1.
