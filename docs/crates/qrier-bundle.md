# `qrier-bundle`

## Призначення

Формат bundle: незмінної самодостатньої одиниці передачі в меші. Крейт збирає й перевіряє пакети, але не шифрує їх і нічого не зберігає. Байт-у-байт формат описано в [protocol/bundle.md](../protocol/bundle.md), повний дизайн у [plan-bundle.md](../plan-bundle.md).

**Стан:** реалізовано всі модулі плану й fuzz-цілі; числа наведено в [pr-qrier-bundle.md](../pr-qrier-bundle.md).

## Межі

- Без вводу-виводу, годинника, мережі, async і сховища. Час передає викликач, випадковість надходить через параметр `rng`.
- Залежить лише від `qrier-crypto`, `postcard`, `serde`, `rand_core`, `zeroize`; не залежить від tokio (`AGENTS.md` §2).
- Не шифрує: payload дає `Session::encrypt` або `SenderKeyChain::encrypt`, а крейт дає для них AAD.
- Не знає про TTL від «вперше побачив», квоти, пріоритет вузла, spray і структуру повідомлення.

## Як зібрати bundle

```text
1. overhead := session.next_overhead()
2. class    := SizeClass::smallest_for(envelope.len() + PADDING_OVERHEAD, overhead)
3. prepared := BundleParams { … }.prepare(rng)
4. padded   := pad(envelope, class.plaintext_capacity(overhead))
5. payload  := session.encrypt(padded, prepared.aad(), rng)
6. bundle   := prepared.seal(payload)
```

Читання: `Bundle::from_bytes`, `session.decrypt(bundle.payload(), bundle.aad(), now)`, `unpad`, `Envelope::from_bytes`. Повний приклад наведено в `tests/flow.rs`.

## Як передати файл

```text
1. tree := FileTree::new(file)                                   // відмова за самою довжиною
2. для кожного index: (info, data) := tree.chunk(index)
3.     Envelope::chunk(ack_secret, info, data), далі як звичайний bundle:
       flags = FilePolicy::for_len(len).flags(), priority = FILE_PRIORITY
4. адресат: assembler.begin(cid, file_len)                       // cid із повідомлення вищого рівня
5.     assembler.push(&info, &data) для кожного фрагмента, у будь-якому порядку
```

`AssembledFile` віддає фрагменти по порядку, а `to_bytes` копіює їх в один буфер.

`begin` потребує і `cid`, і `file_len`, а `push` відхиляє фрагмент іншої довжини. Тому вищий рівень передає обидва значення разом: `attachments: [(cid, file_len)]` (рішення власника, [plan-core.md](../plan-core.md)).

## Публічний API

| Модуль | Типи і функції |
| --- | --- |
| `bundle` | `Bundle`, `BundleParams`, `PreparedBundle` |
| `class` | `SizeClass` |
| `header` | `Kind`, `Flags`, `HEADER_LEN`, `AAD_LEN`, `VERSION`, `MAX_TTL_SECONDS`, `MAX_PRIORITY`, `CREATED_AT_PRECISION` |
| `padding` | `pad`, `unpad`, `PADDING_OVERHEAD` |
| `envelope` | `Envelope`, `Body` |
| `ack` | `AckProof` |
| `merkle` (публічний модуль) | `Hash`, `leaf_hash`, `node_hash`, `root`, `proof_len`, `proof`, `root_from_proof` |
| `chunk` | `Cid`, `ChunkInfo`, `FileTree`, `FilePolicy`, `FileAssembler`, `AssemblyLimits`, `AssembledFile`, `CHUNK_LEN`, `MAX_MESH_FILE`, `MAX_DIRECT_FILE`, `FILE_PRIORITY` |
| `frame` | `Frame`, `split_frames`, `FrameAssembler`, `FrameLimits`, `MAX_STREAM_LEN` |
| корінь | `BundleError` |

## Інваріанти

- `#![forbid(unsafe_code)]`, `#![deny(missing_docs)]`. Виняток лише в окремому тестовому крейті `tests/alloc.rs`: `GlobalAlloc` не реалізувати без `unsafe`.
- Об'єкта `Bundle` із неправильним `bundle_id` не існує: `from_bytes` перевіряє його завжди.
- Заголовок завжди має 98 байтів (версія 2: без поля `pow`, 2026-11-25), неканонічних кодувань не існує.
- `from_bytes` приймає лише точні розміри класів, тому довжини перевіряються до виділення пам'яті.
- Без зміни `bundle_id` можна змінити лише `hops` і `route_hint`, і це не змінює довжини.
- `route_hint` і `ack_commit` за відсутності значень містять випадкові байти, а не сталу позначку.
- Форма фрагмента перевіряється до виділення пам'яті: файл понад 50 МіБ або доказ не тієї довжини не виділяють нічого.
- Межі стану збирання файлів і потоків задає викликач, а помилка `push` не змінює стану.
- У стані збирання файлів лежать лише перевірені фрагменти.

## Формати даних

Описано в [protocol/bundle.md](../protocol/bundle.md).

## Тести

```bash
docker compose run --rm dev just test
```

| Вид | Файли | Що перевіряється |
| --- | --- | --- |
| Модульні | `src/*.rs` | зміщення полів, кругове кодування, вплив кожного поля на `bundle_id` і AAD, підміна кожного байта, кожна причина відмови, межі класів, padding, конверт, ACK, форма дерева за RFC 6962, другий прообраз, збирання файлу й потоку в довільному порядку з дублікатами, пізні дублікати завершеного потоку, межі викликача, розбір без паніки (`proptest`) |
| Виділення пам'яті | `tests/alloc.rs` | лічильник на глобальному алокаторі: доказ не тієї довжини і файл понад 50 МіБ не виділяють нічого, `begin` не виділяє на файл, `reset` повертає пам'ять |
| Власні KAT | `tests/kat_bundle.rs` | фіксація формату для `direct`, `group`, `channel`, `ack`, конверта, padding, кадру, дерева й `cid`; **не є незалежною перевіркою правильності** |
| Наскрізні | `tests/flow.rs` | сесія і Sender Keys через bundle для K = 1, 2, 4, 8 і всіх фаз, вибір класу, варіанти bundle, ACK, файл на 35 фрагментів у довільному порядку, фрагмент у першому повідомленні |

Мутаційна перевірка: [research/mutation-testing.md](../research/mutation-testing.md).

### Фаззинг

```bash
docker compose run --rm dev just fuzz bundle_parse
```

| Ціль | Вхід | Що перевіряється |
| --- | --- | --- |
| `bundle_parse` | довільні байти, латки до чинного bundle кожного класу, варіант кур'єра з перерахованим `bundle_id` | без паніки; `bundle_id` збігається з обчисленим у цілі незалежно за байтами заголовка; `to_bytes` повертає вхід; без перерахунку приймається лише зміна `hops` і `route_hint` |
| `bundle_envelope` | довільні байти, латки до чинних конвертів, `unpad`, `AckProof` | без паніки; виділено не більше за довжину входу плюс сталу (лічильник на алокаторі); повторний розбір дає той самий конверт; `ack_commit` дорівнює `H_tag("qrier 2026-11-25 ack-commit v1", ack_secret)[0..16]` |
| `bundle_chunk` | `push` із довільними `ChunkInfo` проти заданого `begin`, зокрема з неправильним `file_len` | прийнято лише справжній фрагмент; зібраний файл дорівнює початковому; за неправильного `begin` не прийнято нічого; помилка не змінює стану; межі викликача |
| `bundle_frame` | кадри чинних потоків у довільному порядку з дублікатами, довільні кадри, `reset`, випадкові `FrameLimits` | кількість потоків, байти і зібране збігаються з моделлю в цілі; завершений номер не змінює стану; помилка не змінює стану; межі викликача |

Чутливість цілей перевіряє [`research/fuzz/sensitivity.sh`](../research/fuzz/sensitivity.sh): вносить ваду в копію коду й очікує падіння відповідної цілі.

## Відомі обмеження

- Кур'єр може безкоштовно мінтити варіанти bundle зі зміненими полями. Захист становлять лише квоти на peer у `qrier-store` і `qrier-sync` (ADR-0019).
- `kind`, `flags`, `priority`, `ttl`, `size_class` і `created_at` з точністю до години видно кур'єру.
- Клас натякає на вміст: ланцюг з `ek` чи `ct` не вміщується в 1 KiB (ADR-0016). Sender Keys показують кур'єру `chain_id` і `counter` до появи `qrier-group`.
- Вузол, який тримає bundle або пам'ятає його `ack_commit`, за ACK дізнається про доставку й про те, що теги двох напрямків належать одній парі. Вузол без bundle не дізнається нічого (ADR-0021).
- Клас 64 KiB, `priority = 3`, `no_relay` і кількість пакетів натякають кур'єру на передачу файлу та його розмір.
- `cid` не залежить від адресата заради дедуплікації сховища: учасники різних розмов можуть порівняти його й дізнатися, що мають той самий файл. Це свідомий компроміс (ADR-0022).
- Фрагмент файлу не вміщується в перше повідомлення `FullIdentity`: помилка `TooLarge`.
- Часу в крейті немає: застарілі збирання файлів і потоків скидає викликач через `reset`. Заявлена в `begin` довжина займає резерв, навіть якщо фрагменти не надійдуть.
- `FileTree` і `FileAssembler` тримають дані в пам'яті; збереження незавершеного файлу між запусками належить вищим рівням.
- Кадр лежить нижче Noise і захищає лише від помилок формату, а не від зловмисника: сторонній передавач на радіолінку може зайняти слоти потоків, надіслати суперечливий кадр або завчасно завершити чужий номер потоку. Слоти потоків `qrier-sync` обмежує на кожен лінк окремо (ADR-0023).
- Список завершених потоків зберігає лише номери: дублікат не відрізнити від нового потоку з тим самим номером, а після витіснення номера дублікат знову відкриває незавершений потік.
- Формат не проходив незалежного аудиту.
