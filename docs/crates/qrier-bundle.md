# `qrier-bundle`

## Призначення

Формат bundle: незмінної самодостатньої одиниці передачі в меші. Крейт збирає й перевіряє пакети, але не шифрує їх і нічого не зберігає. Байт-у-байт формат описано в [protocol/bundle.md](../protocol/bundle.md), повний дизайн у [plan-bundle.md](../plan-bundle.md).

**Стан:** реалізовано `class`, `header`, `bundle`, `padding`, `envelope`, `ack`. У роботі: `merkle`, `chunk`, `frame`; разом із ними `Body` отримає варіант фрагмента файлу.

## Межі

- Без вводу-виводу, годинника, мережі, async і сховища. Час передає викликач, випадковість надходить через параметр `rng`.
- Залежить лише від `qrier-crypto`, `blake3`, `postcard`, `serde`, `rand_core`, `zeroize`; не залежить від tokio (`AGENTS.md` §2).
- Не шифрує: payload дає `Session::encrypt` або `SenderKeyChain::encrypt`, а крейт дає для них AAD.
- Не знає про TTL від «вперше побачив», квоти, пріоритет вузла, spray і структуру повідомлення.

## Як зібрати bundle

```text
1. overhead := session.next_overhead()
2. class    := SizeClass::smallest_for(envelope.len() + PADDING_OVERHEAD, overhead)
3. prepared := BundleParams { … }.prepare(rng)
4. padded   := pad(envelope, class.plaintext_capacity(overhead))
5. payload  := session.encrypt(padded, prepared.aad(), rng)
6. bundle   := prepared.seal(payload, rng)
```

Читання: `Bundle::from_bytes`, `session.decrypt(bundle.payload(), bundle.aad(), now)`, `unpad`, `Envelope::from_bytes`. Повний приклад наведено в `tests/flow.rs`.

## Публічний API

| Модуль | Типи і функції |
| --- | --- |
| `bundle` | `Bundle`, `BundleParams`, `PreparedBundle` |
| `class` | `SizeClass` |
| `header` | `Kind`, `Flags`, `HEADER_LEN`, `AAD_LEN`, `VERSION`, `MAX_TTL_SECONDS`, `MAX_PRIORITY`, `CREATED_AT_PRECISION` |
| `padding` | `pad`, `unpad`, `PADDING_OVERHEAD` |
| `envelope` | `Envelope`, `Body` |
| `ack` | `AckProof` |
| корінь | `BundleError` |

## Інваріанти

- `#![forbid(unsafe_code)]`, `#![deny(missing_docs)]`.
- Об'єкта `Bundle` із неправильним `bundle_id` не існує: `from_bytes` перевіряє його завжди.
- Заголовок завжди має 106 байтів, неканонічних кодувань не існує.
- `from_bytes` приймає лише точні розміри класів, тому довжини перевіряються до виділення пам'яті.
- Без зміни `bundle_id` можна змінити лише `hops` і `route_hint`, і це не змінює довжини.
- `route_hint`, `pow` і `ack_commit` за відсутності значень містять випадкові байти, а не сталу позначку.

## Формати даних

Описано в [protocol/bundle.md](../protocol/bundle.md).

## Тести

```bash
docker compose run --rm dev just test
```

| Вид | Файли | Що перевіряється |
| --- | --- | --- |
| Модульні | `src/*.rs` | зміщення полів, кругове кодування, вплив кожного поля на `bundle_id` і AAD, підміна кожного байта, кожна причина відмови, межі класів, padding, конверт, ACK, розбір без паніки (`proptest`) |
| Власні KAT | `tests/kat_bundle.rs` | фіксація формату для `direct`, `group`, `channel`, `ack`, конверта й padding; **не є незалежною перевіркою правильності** |
| Наскрізні | `tests/flow.rs` | сесія і Sender Keys через bundle для K = 1, 2, 4, 8 і всіх фаз, вибір класу, варіанти bundle, ACK |

Мутаційна перевірка: [research/mutation-testing.md](../research/mutation-testing.md).

## Відомі обмеження

- Кур'єр може безкоштовно мінтити варіанти bundle зі зміненими полями. Захист становлять лише квоти на peer у `qrier-store` і `qrier-sync` (ADR-0019).
- `kind`, `flags`, `priority`, `ttl`, `size_class` і `created_at` з точністю до години видно кур'єру.
- Клас натякає на вміст: ланцюг з `ek` чи `ct` не вміщується в 1 KiB (ADR-0016). Sender Keys показують кур'єру `chain_id` і `counter` до появи `qrier-group`.
- Вузол, який тримає bundle або пам'ятає його `ack_commit`, за ACK дізнається про доставку й про те, що теги двох напрямків належать одній парі. Вузол без bundle не дізнається нічого (ADR-0021).
- Формат не проходив незалежного аудиту.
