# План крейта `qrier-bundle`

**Статус:** схвалено власником 2026-11-04 із рішеннями, наведеними в §1. Реалізація ведеться в гілці `bundle`, опис PR у `docs/pr-qrier-bundle.md` (`AGENTS.md` §8).

Цитування `[Ref N]` ведуть до [references.md](references.md). Поведінку `postcard` перевірено 2026-11-04 спайком поза репозиторієм на закріплених версіях.

## 1. Рішення власника

Усі рекомендації цієї таблиці прийнято, запит на залежності схвалено. Уточнення власника: кур'єр може лише прибрати `route_hint` (`strip_route_hint`), а задає підказку тільки відправник; атаку з варіантами bundle описано окремо (§4); `dest_tag` ACK є pairwise-тегом до оригінального відправника (§7). Б7, Б8 і Б14 виконано окремою гілкою `crypto-lenmask`.

| № | Питання | Варіанти | Рішення і чому |
| --- | --- | --- | --- |
| **Б1** | Кодування заголовка | **(а)** `postcard` із `u32`/`u64`: змінна довжина, потрібна перевірка канонічності. **(б)** `postcard` лише з полями `u8` і `[u8; N]`: фіксована довжина. **(в)** власне кодування без `postcard` | **(б).** Спайк показав, що `postcard` приймає неканонічні varint: `0x80 0x00` читається як 0. За (а) кур'єр міг би змінити байти без зміни значень. За (б) таких кодувань немає, заголовок завжди має 106 байтів, а `hops` змінюється на місці. Захист дають типи полів, а не бібліотека: за цих типів `postcard` зводиться до конкатенації, тож `AGENTS.md` §1 виконано радше за формою. Для `Envelope` він працює повноцінно |
| **Б2** | `route_hint` | **(а)** `Option<[u8; 16]>`, як в архітектурі. **(б)** завжди 16 байтів, а за відсутності підказки випадкові | **(б), відхилення від архітектури.** За (а) кур'єр, який прибирає підказку, змінює довжину пакета на 17 байтів, тож той більше не збігається з класом розміру, а прапорець показує, що відправник вимкнув hint. За (б) обидві проблеми зникають, а в API поле лишається `Option` |
| **Б3** | Поле `pow` і `bundle_id` | **(а)** `pow` у `bundle_id`, `challenge` окремо обчислюється без нього. **(б)** `pow` поза `bundle_id`, `challenge = bundle_id` | **(а).** За (б) кур'єр міг би зіпсувати nonce, не змінивши ідентифікатора, і дедуплікація відкинула б справну копію. Поле присутнє завжди; без потреби в PoW воно випадкове, щоб кур'єр не бачив, чи є PoW у direct |
| **Б4** | Де зберігається `no_relay` | Архітектура згадує прапорець, але заголовок його не має | **Додати байт `flags`,** біт 0 = `no_relay`, інші біти мають бути нульовими. Кур'єр мусить його бачити, щоб не брати файл на 2–50 МБ |
| **Б5** | `priority` і `bundle_id`; напрямок шкали | **(а)** у `bundle_id`. **(б)** поза ним, як `hops` | **(а):** дорадче значення не потребує зміни в дорозі, а незмінність дає одну копію на один вміст. Шкала: 0 найвищий, 3 найнижчий, бо архітектура дає файлам `priority 3`. Прошу підтвердити |
| **Б6** | Огрублення `created_at` | Архітектура: «грубо, ±годин» | **Округлення вниз до години** у конструкторі. Випадковий зсув нічого не додає, бо TTL рахується від «вперше побачив» |
| **Б7** | Де padding | **(а)** у відкритому тексті до шифрування. **(б)** після ciphertext | **(а).** За (б) довжину ciphertext довелося б указати відкрито, що скасувало б сенс padding. Потрібна зміна в `qrier-crypto`: `Session::next_overhead()`, бо накладні витрати залежать від кроку ratchet |
| **Б8** | **Нова знахідка:** поля довжини в `qrier-crypto` відкриті | Перші 2 байти payload показують кур'єру `header_len` або `sealed_len`, тобто чи є в ланцюгу `ek`/`ct` і чи це перше повідомлення сесії. **Клас розміру вже видає частину цього:** ланцюг без PQ-полів вміщується в 1 KiB, а `ek` чи `ct` потребують 4 KiB. Поле додає те, чого клас не показує: відрізняє `ek` від `ct`, а перше повідомлення від звичайного довгого тексту в тому самому класі. **(а)** маскувати довжину PRF від ключа заголовка і nonce. **(б)** прийняти витік і записати в security | **(а), окремою зміною в `qrier-crypto` до заморожування формату,** але виграш обмежений: фазу PQ-кроку частково видно за класом і далі. Головне, що зникає, це явна позначка першого повідомлення сесії. Отримувач і так перебирає ключі заголовка, тож маска додає одне обчислення на ключ. KAT перегенеруються за правилом до v0.1.0. Формату `bundle` це не змінює |
| **Б9** | Одиниці лімітів | МБ = 10⁶ чи 2²⁰ байтів | **2²⁰:** 2 МіБ і 50 МіБ, узгоджено з `chunk 60 KiB` і класами KiB. Це 35 і 854 фрагменти |
| **Б10** | Merkle-доказ | **(а)** у кожному фрагменті, до 320 байтів. **(б)** окремий маніфест зі всіма листками, до 27 КіБ | **(а):** кур'єри переносять фрагменти незалежно, тому кожен має перевірятись одразу, а не після приходу маніфесту, який теж може загубитися |
| **Б11** | ACK | Архітектура: `msg_id`, але релей має перевірити секрет без ключів | **Payload ACK відкритий: `ack_secret (32) ‖ нулі`; `ack_commit` і `pow` теж нульові.** Перша редакція мала ще відкритий `bundle_id`; власник прибрав його (ADR-0021): релей обчислює `ack_commit` і шукає bundle за індексом. Вміст однаковий, тож повторні ACK у межах години мають той самий `bundle_id` і дедуплікуються. Для груп і каналів ACK немає: кілька адресатів, а один не повинен стирати копію для решти; `ack_commit` там випадковий |
| **Б12** | Де живе `Message` | Архітектура описує `Message { msg_id, thread, ts, body… }` | **У `qrier-core`, пізніше.** Тут лише `Envelope { ack_secret, body }`, де тіло є або непрозорими байтами, або фрагментом файлу. Інакше в `qrier-bundle` потрапили б групи й реакції |
| **Б13** | Spray-лічильник `copies` | Архітектура: половина копій передається кур'єру, але в заголовку поля немає | **Поза bundle:** це метадані передачі в `qrier-sync` і стовпець `copies_left` у `qrier-store`. Вміст у `bundle_id` не змінюється, а лічильник лишається дорадчим |
| **Б14** | **Нова знахідка:** `chain_id` і `counter` у Sender Keys відкриті | Кур'єр за `chain_id` зв'яже всі повідомлення одного відправника в групі між добами й побачить їхню кількість, тобто те, чого заголовки ratchet не дозволяють (ADR-0008). **(а)** шифрувати їх ключем групи. **(б)** прийняти до появи `qrier-group` | **(б), записати як відоме обмеження.** Ключ групи належить `qrier-group`, що поза етапом 0, а `dest_tag` групи й так видає належність до групи. Виправити разом із `qrier-group` до заморожування формату |

### Запит на залежності

```text
REQUEST: postcard =1.1.3 (без типових фіч, `alloc`), serde =1.0.229 (без типових фіч, `derive`)
WHY: формат bundle за AGENTS.md §1; похідні типи для заголовка й Envelope
IF DENIED: власне кодування заголовка (Б1, варіант в) і Envelope, бо інших серіалізаторів не закладено
```

Дерево: `postcard` → `cobs` → `thiserror`, `serde` → `serde_derive` → `syn`, `quote`. Похідні макроси працюють лише під час збірки. `cargo deny` із `deny.toml` проєкту проходить у спайку: `advisories ok, bans ok, licenses ok, sources ok`.

## 2. Межі

**Входить:** заголовок, `bundle_id`, класи розміру, padding, `Envelope`, `AckProof`, `challenge` для PoW, chunking і Merkle, `Frame`.

**Не входить:** шифрування (викликач бере `qrier-crypto`), сховище, квоти, пріоритет вузла, spray, TTL від «вперше побачив», `Message`, групові операції, вибір ключа тегів для групи.

**Інваріанти крейта:**

- `#![forbid(unsafe_code)]`, `#![deny(missing_docs)]`; залежить лише від `qrier-crypto`, `blake3`, `postcard`, `serde`, без tokio і сховища (`AGENTS.md` §2).
- Чисті функції: час передається як `now`, випадковість як `rng`.
- Довжини перевіряються до виділення пам'яті: `from_bytes` приймає лише точні розміри класів.
- `bundle_id` завжди перевіряється під час розбору. Об'єкта `Bundle` із неправильним ідентифікатором не існує.

## 3. Структура модулів

```text
crates/qrier-bundle/
├── src/
│   ├── lib.rs        реекспорт, правила крейта
│   ├── error.rs      BundleError
│   ├── class.rs      SizeClass, ємність
│   ├── header.rs     Header, Kind, Flags, кодування
│   ├── bundle.rs     Bundle: збирання, розбір, bundle_id, AAD, challenge
│   ├── padding.rs    pad, unpad
│   ├── envelope.rs   Envelope, Body
│   ├── ack.rs        AckProof
│   ├── merkle.rs     дерево, доказ, cid
│   ├── chunk.rs      FilePolicy, ChunkInfo, поділ, перевірка, стан збирання
│   └── frame.rs      Frame, поділ, збирання
└── tests/
    ├── vectors/      qrier-bundle-v1.json, qrier-merkle-v1.json
    ├── kat_bundle.rs
    ├── alloc.rs      межі пам'яті: лічильник на глобальному алокаторі
    └── flow.rs       наскрізно: сесія + bundle + padding + ACK, файл через сесію
fuzz/fuzz_targets/    bundle_parse, bundle_envelope, bundle_chunk, bundle_frame
```

## 4. Заголовок: байт-у-байт

Bundle є `Header ‖ payload` без префікса довжини: довжину визначає клас. Кодування `postcard` за Б1: `u8` і `[u8; N]` записуються без довжин (перевірено спайком), тому заголовок завжди має 106 байтів.

| Зміщення | Байтів | Поле | Значення | У `bundle_id` | В AAD |
| --- | --- | --- | --- | --- | --- |
| 0 | 1 | `version` | 1; інше значення відхиляється | так | так |
| 1 | 32 | `bundle_id` | див. §5 | | |
| 33 | 1 | `kind` | 0 `direct`, 1 `group`, 2 `channel`, 3 `ack`, 4 `prekey_bundle`, 5 `control` | так | так |
| 34 | 1 | `flags` | біт 0 `no_relay`, решта нулі (Б4) | так | так |
| 35 | 16 | `dest_tag` | pairwise, ключ першого контакту або групи | так | так |
| 51 | 16 | `route_hint` | підказка або випадкові байти (Б2) | **ні** | **ні** |
| 67 | 16 | `ack_commit` | `BLAKE3(ack_secret)[0..16]`; випадкові байти для груп і каналів, нулі для `ack` (Б11) | так | так |
| 83 | 8 | `created_at` | LE, секунди, округлено вниз до години (Б6) | так | так |
| 91 | 4 | `ttl` | LE, секунди, від 1 до 2 592 000 (30 діб) | так | так |
| 95 | 1 | `hops` | лише статистика | **ні** | **ні** |
| 96 | 1 | `priority` | від 0 до 3 (Б5) | так | так |
| 97 | 8 | `pow` | nonce або випадкові байти (Б3); нулі для `ack` (Б11) | так | **ні** |
| 105 | 1 | `size_class` | 0 = 1 KiB, 1 = 4 KiB, 2 = 16 KiB, 3 = 64 KiB | так | так |
| 106 | решта | `payload` | ciphertext: заповнює клас до кінця | так | |

Підпису заголовка немає (рішення власника): автентичність дає AEAD на сесійному ключі з AAD.

**Що може кур'єр без зміни `bundle_id`.** Змінити `hops` і замінити `route_hint`. Наслідок стосується лише статистики й маршрутизації: це не впливає на доставку через spray-and-wait.

**Атака: кур'єр мінтить варіанти одного bundle.** `bundle_id` є незв'язаним хешем без ключа, тому кур'єр може змінити будь-яке інше поле (`ttl`, `priority`, `ack_commit`, `created_at`) і перерахувати ідентифікатор. Кожен варіант виглядає для інших кур'єрів як новий чинний bundle того самого класу:

- для `direct` без PoW це **безкоштовно**: потрібне лише одне хешування;
- кожен варіант займає місце в сховищах і бюджет контактів, а дедуплікація не допомагає, бо ідентифікатори різні;
- адресат варіант відкине, бо не зійдеться AAD, але лише після того, як варіант до нього дійшов;
- підміна `ack_commit` дозволяє підтвердити лише власний варіант: оригінал не зачеплено, бо його зобов'язання інше. Варіант зі збереженим `ack_commit` зникає разом з оригіналом після справжнього ACK.

**Єдиний захист на цьому рівні відсутній:** підпису заголовка немає за рішенням власника, бо він зламав би deniability. Атаку обмежують лише квоти на peer у `qrier-store` і `qrier-sync`; це обов'язкова вимога до їхніх планів.

| Клас | Байтів | Ємність payload |
| --- | --- | --- |
| 1 KiB | 1 024 | 918 |
| 4 KiB | 4 096 | 3 990 |
| 16 KiB | 16 384 | 16 278 |
| 64 KiB | 65 536 | 65 430 |

`from_bytes` відхиляє: довжину, що не дорівнює класу; інший `version`; невідомі `kind`, `flags`; `priority` > 3; `ttl` поза межами; розбіжність `size_class` і довжини; неправильний `bundle_id`.

## 5. Похідні значення

Поля фіксованої довжини, тому конкатенація ін'єктивна.

```text
immutable := version ‖ kind ‖ flags ‖ dest_tag ‖ ack_commit ‖ created_at ‖ ttl ‖ priority ‖ size_class        // 49 байтів

aad       := immutable
challenge := BLAKE3-derive_key("qrier 2026-11-04 bundle-pow v1", immutable ‖ payload)                         // до qrier_crypto::pow
bundle_id := BLAKE3-derive_key("qrier 2026-11-04 bundle-id v1", immutable ‖ pow ‖ payload)
```

Порядок збирання: `aad` → шифрування → `challenge` → `pow_solve` → `bundle_id`. Прив'язка до `dest_tag` через `challenge` робить PoW прив'язаним до адресата, як вимагає ADR-0011. Параметри PoW передає викликач із локальних сталих. Стійкість `bundle_id` до колізій обмежена 128 бітами BLAKE3 [Ref 11].

## 6. Padding і `Envelope`

Padding лежить усередині AEAD (Б7), тому кур'єр бачить лише клас:

```text
plaintext := len (4, LE) ‖ postcard(Envelope) ‖ нулі
Envelope  := { ack_secret: [u8; 32], body: Body }
Body      := Opaque(bytes) | Chunk(ChunkInfo, bytes)
```

Викликач обирає найменший клас, у який вміщується повідомлення:

```text
capacity(class, overhead) = class.payload_capacity() − overhead
```

| Випадок | Накладні витрати `qrier-crypto` | Клас | Ємність `plaintext` |
| --- | --- | --- | --- |
| Ланцюг без PQ-полів | 99 | 1 KiB | 819 |
| Sender Keys | 100 | 1 KiB | 818 |
| Ланцюг із `ct` | 1 187 | 4 KiB | 2 803 |
| Ланцюг із `ek` | 1 283 | 4 KiB | 2 707 |
| Ланцюг з `ek` і `ct` (K = 1) | 2 371 | 4 KiB | 1 619 |
| Перше повідомлення, `NodeIdOnly` | 2 442 | 4 KiB | 1 548 |
| Перше повідомлення, `FullIdentity` | 5 610 | 16 KiB | 10 668 |

**Зміна в `qrier-crypto`** (Б7): `Session::next_overhead(&self) -> usize` повертає накладні витрати наступного `encrypt`, враховуючи `Initiation`. Детермінована, стану не змінює; тест звіряє її з фактичною довжиною для всіх K і фаз. Для Sender Keys є `sender_keys::OVERHEAD`.

## 7. ACK (Б11)

```text
AckProof := ack_secret (32)
```

`kind = ack`, payload = `AckProof ‖ нулі` до класу 1 KiB, без AEAD; `ack_commit` і `pow` нульові, тому повторні ACK дедуплікуються. Релей обчислює `BLAKE3(ack_secret)[0..16]`, шукає bundle за індексом `ack_commit` (`plan-store.md`) і перевіряє `AckSecret::verify(secret, commit)`; ключі не потрібні. Посилання на bundle в ACK немає: вузол без bundle не дізнається нічого, а вузол із bundle зв'язує теги напрямків, бо йому треба видалити копію (ADR-0021). Той самий `AckProof` використовує фаза обміну ACK у `qrier-sync`: список лише `bundle_id` без секретів можна було б підробити.

**Куди йде ACK.** ACK не повертається шляхом оригіналу: у DTN такого шляху немає. Це новий самостійний bundle, який доставляється як звичайний. Його `dest_tag` є pairwise-тегом напрямку від адресата до оригінального відправника: `session.send_tag_key().dest_tag(epoch)` на сесії адресата. Оригінальний відправник упізнає його у вікні `session.recv_tag_key()`. Кур'єри дізнаються про доставку й без адресата: їм достатньо побачити ACK під час зустрічі.

## 8. Файли: chunking і Merkle

| Розмір файлу | Політика |
| --- | --- |
| 0 | відмова |
| ≤ 2 МіБ | `Mesh`: ретрансляція, `priority = 3` |
| ≤ 50 МіБ | `DirectOnly`: `flags.no_relay = 1` |
| > 50 МіБ | відмова; поріг задано сталою, яку можна змінити пізніше |

Фрагмент займає рівно 60 KiB (61 440 байтів), останній менше. Дерево за схемою RFC 6962 [Ref 46] з доменним розділенням листків і вузлів, що виключає атаку другого прообразу на дерево Меркла [Ref 12]:

```text
leaf_i  := BLAKE3-derive_key("qrier 2026-11-04 merkle-leaf v1", chunk_i)
node    := BLAKE3-derive_key("qrier 2026-11-04 merkle-node v1", left ‖ right)
split   := найбільший степінь двійки, менший за кількість листків (RFC 6962 §2.1)
cid     := BLAKE3-derive_key("qrier 2026-11-04 cid v1", root ‖ file_len (8, LE))
```

Прив'язка `file_len` не дає видати префікс за цілий файл. `cid` не залежить від адресата, тому той самий файл зберігається один раз. Він лежить усередині AEAD, тому кур'єр його не бачить.

```text
ChunkInfo := { cid: [u8; 32], index: u32, file_len: u64, proof: Vec<[u8; 32]> }
```

Кількість фрагментів виводиться з `file_len`, а довжина доказу з `file_len` та індексу: у незбалансованому дереві вона різна для різних листків. `proof` неправильної довжини відхиляється до виділення пам'яті, бо на дроті це запозичений плоский масив. За 50 МіБ це 854 фрагменти і до 10 хешів, тобто 320 байтів.

**Чи вміщується фрагмент.** Ємність 64 KiB становить 65 430 байтів, із них фрагмент із метаданими і префіксом padding займає не більше 61 840. Лишається 3 590 байтів, чого вистачає на 2 442 байти першого повідомлення `NodeIdOnly`, але не на 5 610 `FullIdentity`. Тому фрагмент файлу не можна надсилати першим повідомленням форми `FullIdentity`: помилка `TooLarge`.

Кожен фрагмент добирає найменший клас, у який вміщується; усі, крім останнього, займають 64 KiB.

**Стан збирання.** За рішенням власника межі пам'яті задає викликач (`max_files`, `max_buffered_bytes`), тому стан тримає перевірені фрагменти, а не лише облік, як передбачав початковий план. Збирання починає явний `begin(cid, file_len)`, який резервує довжину файлу, але не виділяє на неї пам'яті (ADR-0022).

## 9. Frame

Транспортний кадр для лінків без потоків (BLE, LoRa, серійний порт). Кодування власне, бо на вузькому каналі важлива стала довжина заголовка:

```text
Frame := stream_id (2, LE) ‖ seq (2, LE) ‖ flags (1) ‖ len (2, LE) ‖ data          // 7 байтів + data
flags: біт 0 = перший кадр потоку, біт 1 = останній; решта нулі
```

`FrameAssembler` збирає потік із кадрів будь-якого порядку. Межі: потік до 65 536 байтів; кількість одночасних потоків, вікно і довжину списку завершених потоків задає викликач (`FrameLimits`); кадр поза вікном відхиляється, а чинний кадр завершеного потоку ігнорується (ADR-0023). Повторна передача належить вищому рівню: незавершений потік викликач скидає через `reset`.

**Вимога до `qrier-sync`.** Повідомлення Noise обмежено 65 535 байтами [Ref 14], а bundle 64 KiB займає 65 536. Тому один bundle не вміщується в одне повідомлення Noise, і `qrier-sync` має ділити передачу незалежно від транспорту. Записано в `plan-sync.md`.

## 10. API

```rust
pub enum SizeClass { K1, K4, K16, K64 }
impl SizeClass {
    pub const fn bytes(self) -> usize;
    pub const fn payload_capacity(self) -> usize;
    pub const fn plaintext_capacity(self, overhead: usize) -> Result<usize, BundleError>;
    /// Найменший клас, у який вміщується plaintext за цих накладних витрат.
    pub fn smallest_for(plaintext_len: usize, overhead: usize) -> Result<Self, BundleError>;
}

pub enum Kind { Direct, Group, Channel, Ack, PreKeyBundle, Control }
pub struct Flags(u8);
impl Flags {
    pub const NONE: Self;
    pub const NO_RELAY: Self;
    pub const fn no_relay(self) -> bool;
}

/// Незмінні поля до шифрування.
pub struct BundleParams {
    pub kind: Kind,
    pub flags: Flags,
    pub dest_tag: DestTag,
    pub route_hint: Option<RouteHint>,
    pub ack_commit: Option<AckCommit>,
    pub created_at: u64,
    pub ttl: u32,
    pub priority: u8,
    pub size_class: SizeClass,
}

/// Перевірені незмінні поля: випадкові значення для відсутніх полів уже обрано.
pub struct PreparedBundle;
impl BundleParams {
    pub fn prepare<R: CryptoRng + ?Sized>(self, rng: &mut R) -> Result<PreparedBundle, BundleError>;
}
impl PreparedBundle {
    /// AAD для `Session::encrypt` або `SenderKeyChain::encrypt`.
    pub fn aad(&self) -> [u8; AAD_LEN];
    pub const fn payload_capacity(&self) -> usize;
    /// Збирає bundle без PoW: `pow` випадковий. Довжина `payload` має дорівнювати ємності класу.
    pub fn seal<R: CryptoRng + ?Sized>(self, payload: Vec<u8>, rng: &mut R) -> Result<Bundle, BundleError>;
    /// Збирає bundle із PoW.
    pub fn seal_with_pow(self, payload: Vec<u8>, params: PowParams, start: u64, max_attempts: u64)
        -> Result<Bundle, BundleError>;
}

pub struct Bundle;
impl Bundle {
    pub const MAX_LEN: usize = 65_536;
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, BundleError>;
    pub fn to_bytes(&self) -> Vec<u8>;
    pub const fn id(&self) -> &[u8; 32];
    pub const fn kind(&self) -> Kind;
    pub const fn flags(&self) -> Flags;
    pub const fn dest_tag(&self) -> DestTag;
    pub const fn route_hint(&self) -> RouteHint;
    pub const fn ack_commit(&self) -> AckCommit;
    pub const fn created_at(&self) -> u64;
    pub const fn ttl(&self) -> u32;
    pub const fn hops(&self) -> u8;
    pub const fn priority(&self) -> u8;
    pub const fn size_class(&self) -> SizeClass;
    pub fn payload(&self) -> &[u8];
    pub fn aad(&self) -> [u8; AAD_LEN];
    /// Перевірка PoW; параметри лише з локальних сталих (ADR-0011).
    pub fn verify_pow(&self, params: PowParams) -> Result<(), BundleError>;
    /// Без переповнення: на 255 лічильник лишається.
    pub fn increment_hops(&mut self);
    /// Прибирає підказку: записує випадкові байти. Задає підказку лише відправник у `BundleParams`.
    pub fn strip_route_hint<R: CryptoRng + ?Sized>(&mut self, rng: &mut R);
}

pub fn pad(data: &[u8], capacity: usize) -> Result<Zeroizing<Vec<u8>>, BundleError>;
pub fn unpad(plaintext: &[u8]) -> Result<&[u8], BundleError>;

pub struct Envelope { pub ack_secret: AckSecret, pub body: Body }
pub enum Body { Opaque(Zeroizing<Vec<u8>>), Chunk(ChunkInfo, Zeroizing<Vec<u8>>) }
impl Envelope {
    pub const MAX_OVERHEAD: usize;
    pub const MAX_CHUNK_OVERHEAD: usize;
    pub fn opaque(ack_secret: AckSecret, body: &[u8]) -> Self;
    pub fn chunk(ack_secret: AckSecret, info: ChunkInfo, data: &[u8]) -> Self;
    pub fn to_bytes(&self) -> Result<Zeroizing<Vec<u8>>, BundleError>;
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, BundleError>;
}

pub struct AckProof;
impl AckProof {
    pub const LEN: usize = 32;
    pub fn from_secret(secret: &AckSecret) -> Self;
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, BundleError>;
    pub fn to_bytes(&self) -> [u8; Self::LEN];
    /// Зобов'язання для пошуку за індексом `ack_commit`.
    pub fn commit(&self) -> AckCommit;
    /// Чи підтверджує цей доказ цей bundle.
    pub fn matches(&self, bundle: &Bundle) -> bool;
    /// `dest_tag` є pairwise-тегом напрямку до оригінального відправника (§7).
    pub fn to_bundle<R: CryptoRng + ?Sized>(
        &self, dest_tag: DestTag, created_at: u64, ttl: u32, rng: &mut R,
    ) -> Result<Bundle, BundleError>;
    pub fn from_bundle(bundle: &Bundle) -> Result<Self, BundleError>;
}

pub const CHUNK_LEN: usize = 61_440;
pub const MAX_MESH_FILE: u64 = 2 * 1024 * 1024;
pub const MAX_DIRECT_FILE: u64 = 50 * 1024 * 1024;
pub enum FilePolicy { Mesh, DirectOnly }
impl FilePolicy {
    pub const fn for_len(file_len: u64) -> Result<Self, BundleError>;
    pub const fn flags(self) -> Flags;
}
pub const FILE_PRIORITY: u8 = 3;

pub struct Cid(pub [u8; 32]);
pub struct ChunkInfo { pub cid: Cid, pub index: u32, pub file_len: u64, pub proof: Vec<[u8; 32]> }
impl ChunkInfo {
    /// Перевіряє доказ, індекс і точну довжину фрагмента.
    pub fn verify(&self, data: &[u8]) -> Result<(), BundleError>;
}
/// Дерево файлу в пам'яті; файл не більший за `MAX_DIRECT_FILE`.
pub struct FileTree<'a>;
impl<'a> FileTree<'a> {
    pub fn new(file: &'a [u8]) -> Result<Self, BundleError>;
    pub const fn cid(&self) -> &Cid;
    pub const fn file_len(&self) -> u64;
    pub fn chunk_count(&self) -> u32;
    pub fn chunk(&self, index: u32) -> Result<(ChunkInfo, &'a [u8]), BundleError>;
}
/// Межі задає викликач.
pub struct AssemblyLimits { pub max_files: usize, pub max_buffered_bytes: u64 }
pub struct FileAssembler;
impl FileAssembler {
    pub const fn new(limits: AssemblyLimits) -> Self;
    /// Резервує довжину файлу в межі, пам'ять не виділяє.
    pub fn begin(&mut self, cid: Cid, file_len: u64) -> Result<(), BundleError>;
    /// Перевіряє фрагмент; повертає файл, коли прийнято всі. Помилка не змінює стану.
    pub fn push(&mut self, info: &ChunkInfo, data: &[u8]) -> Result<Option<AssembledFile>, BundleError>;
    pub fn reset(&mut self, cid: &Cid);
    pub fn missing(&self, cid: &Cid) -> Option<Vec<u32>>;
    pub fn file_count(&self) -> usize;
    pub fn buffered_bytes(&self) -> u64;
    pub fn reserved_bytes(&self) -> u64;
}
pub struct AssembledFile;
impl AssembledFile {
    pub const fn cid(&self) -> &Cid;
    pub const fn file_len(&self) -> u64;
    pub fn chunks(&self) -> impl Iterator<Item = &[u8]>;
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>>;
}

/// Публічний модуль `merkle`.
pub type Hash = [u8; 32];
pub fn leaf_hash(data: &[u8]) -> Hash;
pub fn node_hash(left: &Hash, right: &Hash) -> Hash;
pub fn root(leaves: &[Hash]) -> Option<Hash>;
pub fn proof_len(index: usize, count: usize) -> Option<usize>;
pub fn proof(leaves: &[Hash], index: usize) -> Option<Vec<Hash>>;
pub fn root_from_proof(leaf: &Hash, index: usize, count: usize, proof: &[Hash]) -> Option<Hash>;

pub struct Frame<'a> { pub stream_id: u16, pub seq: u16, pub flags: u8, pub data: &'a [u8] }
impl<'a> Frame<'a> {
    pub const HEADER_LEN: usize = 7;
    /// Повертає кадр і решту вхідних байтів.
    pub fn decode(bytes: &'a [u8]) -> Result<(Self, &'a [u8]), BundleError>;
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), BundleError>;
}
pub fn split_frames(bytes: &[u8], stream_id: u16, mtu: usize) -> Result<Vec<Vec<u8>>, BundleError>;
pub struct FrameLimits { pub max_streams: usize, pub window: u32, pub recent_streams: usize }
impl FrameLimits {
    pub const DEFAULT_RECENT_STREAMS: usize = 16;
    pub const fn new(max_streams: usize, window: u32) -> Self;
}
pub struct FrameAssembler;
impl FrameAssembler {
    pub const fn new(limits: FrameLimits) -> Self;
    /// Повертає зібрані байти, коли надійшов увесь потік.
    pub fn push(&mut self, frame: &Frame<'_>) -> Result<Option<Vec<u8>>, BundleError>;
    pub fn reset(&mut self, stream_id: u16);
    pub fn stream_count(&self) -> usize;
    pub fn buffered_bytes(&self) -> usize;
}
```

## 11. Тести

**Зовнішніх векторів немає:** формат власний. Власні KAT `qrier-bundle-v1.json` і `qrier-merkle-v1.json` фіксують формат; їх наведено в `protocol/bundle.md` у hex. Вони не є незалежною перевіркою правильності. Значення з `qrier-crypto` перевіряються своїми векторами.

| Модуль | Перевірки |
| --- | --- |
| `header`, `bundle` | заголовок завжди 106 байтів, зміщення полів точні; круговий тест; кожне поле змінює `bundle_id`, крім `hops` і `route_hint`; кожне поле AAD змінює AAD, крім `pow`, `hops`, `route_hint` і `bundle_id`; підміна кожного байта виявляється, крім цих двох полів; кожна причина відмови `from_bytes`; неканонічних кодувань не існує |
| `bundle` | `route_hint = None` дає випадкові, різні значення; `pow` без потреби випадковий; `created_at` округлено; `increment_hops` і `strip_route_hint` не змінюють `bundle_id` і довжини; `hops` не переповнюється; варіант зі зміненим полем і перерахованим `bundle_id` проходить розбір, але не проходить AEAD адресата |
| PoW | `challenge` залежить від `dest_tag` і payload; змінений nonce не проходить |
| `padding` | довжина завжди дорівнює ємності; `unpad` після `pad`; порожні дані; `len` поза межами; завеликі дані |
| `class` | `smallest_for` на кожній межі; понад 64 KiB дає помилку |
| `envelope` | круговий тест; довжини перевіряються до виділення пам'яті |
| `ack` | доказ збігається лише з bundle свого зобов'язання, зокрема з варіантом; чужий секрет не проходить; bundle ACK займає 1 KiB і не містить посилання на оригінал; для групи доказ не проходить, бо `ack_commit` випадковий |
| `merkle`, `chunk` | вектор RFC 6962-подібної форми для 1, 2, 3, 4, 5, 7, 8 листків; переставлені фрагменти, чужий доказ, інший `file_len`, префікс файлу дають помилку; лист, що виглядає як вузол, відхиляється; доказ неправильної глибини відхиляється до виділення пам'яті; межі 2 МіБ, 50 МіБ, 0; 50 МіБ + 1 байт без виділення на файл; збирання в довільному порядку з дублікатами; чужий `cid` не потрапляє у стан; межі викликача; усі розміри навколо межі фрагмента |
| `frame` | круговий тест; будь-який порядок кадрів; дублікати; без середнього кадру потік не завершується; `reset` звільняє пам'ять; кадр поза вікном відхиляється; понад 65 536 байтів; перевищення кількості потоків; MTU від найменшого допустимого; пізній дублікат завершеного потоку ігнорується, найстаріший номер витісняється, `reset` забуває номер |
| `flow.rs` | сесія 1:1 і Sender Keys наскрізно через bundle: padding, AAD, підміна будь-якого поля дає `Aead`; `next_overhead` дає точний клас для K = 1, 2, 4, 8 і всіх фаз; файл на 35 фрагментів через сесію в довільному порядку; фрагмент у формі `FullIdentity` дає `TooLarge` |

Модель на `proptest`: випадкові поля заголовка і payload, круговий тест, випадкове розбиття й перестановка кадрів. Мутаційна перевірка розширює `docs/research/mutation/run.sh` новим крейтом.

### Fuzz-цілі

Критерій здачі етапу 0 вимагає годинного прогону цілі `bundle_parse` без падінь.

| Ціль | Вхід | Інваріант |
| --- | --- | --- |
| `bundle_parse` | довільні байти і латки до чинного bundle всіх класів | без паніки; прийнято лише чинний `bundle_id`; `to_bytes` повертає вхід |
| `bundle_envelope` | `Envelope::from_bytes`, `unpad`, `AckProof` | без паніки, без виділення за довжиною з даних |
| `bundle_chunk` | `push` із довільними `ChunkInfo` і даними проти заданого `begin`, зокрема з неправильним `file_len` | без паніки; прийнято лише чинні фрагменти; зібраний файл дорівнює початковому; помилка не змінює стану |
| `bundle_frame` | послідовність кадрів у довільному порядку з дублікатами проти `FrameLimits` | без паніки, межі пам'яті, зібране збігається з поданим |

## 12. Порядок реалізації

Кожен пункт є окремими комітами зі зміною документації, після зеленого `just check`.

1. Якщо схвалено Б8: маска довжин у `qrier-crypto`, перегенерація KAT, ADR. Окрема гілка, злиття до `bundle`.
2. `Session::next_overhead` у `qrier-crypto` (Б7).
3. Каркас крейта, `error`, `class`, `header`, `postcard` і `serde` окремим комітом.
4. `bundle`: `bundle_id`, AAD, `challenge`, збирання, розбір.
5. `padding`, `envelope`, `ack`.
6. `merkle`, `chunk`.
7. `frame`.
8. `flow.rs`, KAT, `protocol/bundle.md`, `crates/qrier-bundle.md`.
9. Fuzz-цілі, мутаційна перевірка, `docs/pr-qrier-bundle.md`.

Зупинки за рішенням власника: після збирання, розбору, padding і ACK з KAT (пункти 3–5); після `chunk`, `merkle` і `frame` (пункти 6–7); перед PR. Мутації й fuzz-цілі обов'язкові, а годинний прогін `bundle_parse` є критерієм здачі етапу 0. Пункти 1–2 виконано в гілці `crypto-lenmask`.

## 13. ADR, що виникнуть

ADR-0016…ADR-0021: заголовок, `bundle_id`, варіанти, padding, маска довжин, ACK. ADR-0022: дерево Меркла, доказ у кожному фрагменті, `cid` із довжиною, стан збирання (Б10). ADR-0023: транспортний кадр.

## 14. Відомі обмеження після завершення

- Кур'єр може безкоштовно створювати варіанти bundle зі зміненими полями й перерахованим `bundle_id` (§4). Обмежують це лише квоти на peer.
- `kind`, `flags`, `priority`, `ttl`, `size_class` видно кур'єру. Це потрібно для маршрутизації, але є метаданими. `no_relay` показує, що йдеться про файл, а клас 64 KiB натякає на фрагмент.
- Без Б8 перші байти payload видають фазу ratchet і перше повідомлення.
- Sender Keys до появи `qrier-group` показують кур'єру `chain_id` і `counter` (Б14).
- Вузол, який тримає bundle або пам'ятає його `ack_commit`, за ACK зв'язує теги двох напрямків пари (ADR-0021).
- `FileTree` тримає файл у пам'яті: файл до 50 МіБ це дозволяє, а потокове читання належить пізнішому етапу.
