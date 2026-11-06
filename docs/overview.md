# Qrier: вступ

Цей документ призначений для читача, який бачить проєкт уперше. Він пояснює, що таке Qrier, як організовано репозиторій, з чого почати читання і як зібрати проєкт. Незнайомі терміни пояснено в [глосарії](glossary.md).

## Що таке Qrier

Qrier — децентралізований месенджер для обміну текстом і малими файлами там, де немає інтернету або мережа розпалася на окремі острови. Він не використовує серверів, номерів телефонів та реєстрації: ідентичністю людини є пара криптографічних ключів.

Принцип роботи зручно уявити як пошту без поштових відділень. Припустімо, Аліна хоче написати Богдану, який перебуває за 10 км, і між ними немає зв'язку.

1. Застосунок Аліни шифрує повідомлення так, що прочитати його може лише Богдан, і запечатує його в «конверт» стандартного розміру: **bundle** (пакет).
2. Телефон Аліни зберігає bundle і передає його копії пристроям, які опиняються поруч. Власники цих пристроїв стають **кур'єрами**, зазвичай навіть не помічаючи цього.
3. Кур'єр не може прочитати вміст, а на конверті немає імені адресата: є лише тег, зрозумілий Богдану, який щодоби змінюється.
4. При кожній зустрічі двох пристроїв вони за кілька раундів з'ясовують, яких пакетів бракує кожному, і обмінюються ними, починаючи з найважливіших.
5. Коли один із кур'єрів зустрічає пристрій Богдана, той упізнає свій тег, забирає bundle і розшифровує його.
6. Назад мережею йде підтвердження, яке дозволяє кур'єрам видалити вже доставлену копію.

```mermaid
sequenceDiagram
    participant A as Аліна
    participant K1 as Кур'єр 1
    participant K2 as Кур'єр 2
    participant B as Богдан

    A->>K1: bundle при зустрічі
    K1->>K2: bundle при зустрічі (через години)
    K2->>B: bundle при зустрічі
    Note over B: Тег упізнано, повідомлення розшифровано
    B-->>K2: підтвердження доставки (ACK)
    K2-->>K1: ACK
    K1-->>A: ACK: статус «доставлено»
```

Такий підхід називають DTN (Delay-Tolerant Networking, мережа, стійка до затримок) [Ref 1]. Доставка може тривати години й дні, а не секунди, і не гарантована за фіксований час. Кількість копій кожного пакета обмежує схема spray-and-wait [Ref 2], а вибір кур'єрів уточнює оцінка ймовірності зустрічі PRoPHET [Ref 3].

Шифрування поєднує класичні алгоритми (X25519, Ed25519) зі стандартизованими постквантовими (ML-KEM [Ref 5], ML-DSA [Ref 6]). За задумом, у сценарії «запиши зараз, розшифруй потім» зловмиснику довелося б зламати обидва класи алгоритмів; реалізація цього механізму ще попереду.

Qrier не обіцяє анонімності від глобального спостерігача мережі, голосових викликів у реальному часі та гарантованого часу доставки. Той, хто стоїть поруч зі сканером, може виявити сам факт використання застосунку. Повний перелік загроз і нецілей наведено на початку [архітектури](ARCHITECTURE.md).

## Поточний стан

Проєкт перебуває на **етапі 0: ядро без радіо**.

| Складова етапу 0 | Стан |
| --- | --- |
| Образ, `docker compose`, `justfile`, CI | готово |
| `qrier-crypto` | готово: KDF, AEAD, гібридні KEM і підпис, ідентичність, контактна картка, сесії, PQ Double Ratchet, теги, Sender Keys, PoW, PIN-слоти, Noise ([опис](crates/qrier-crypto.md)) |
| `qrier-bundle` | готово: заголовок, класи розміру, padding, конверт, ACK, фрагменти файлів із деревом Меркла, транспортний кадр ([опис](crates/qrier-bundle.md), [формат](protocol/bundle.md)) |
| `qrier-store` | очікує рев'ю: файли профілів однакового розміру, шифрована база SQLCipher, квоти, витіснення, ACK, сесії, pre-key, `inbox`, оцінки PRoPHET, доставка, надсилання ([опис](crates/qrier-store.md)) |
| `qrier-sync`, `qrier-router`, `qrier-cli` | ще не написано |
| Симулятор `tests/sim` | ще не написано |

Транспорти (LAN, BLE тощо), групи, інтерфейс користувача й Android належать до наступних етапів. Наразі можна зібрати проєкт і запустити тести; застосунку ще немає.

## Як влаштований репозиторій

```text
qrier/
├── AGENTS.md            правила роботи в репозиторії
├── Cargo.toml           workspace і release-профіль
├── rust-toolchain.toml  точна версія Rust
├── Dockerfile           єдиний образ для compose, act і CI
├── docker-compose.yml   сервіси dev, ci, repro
├── justfile             усі команди проєкту
├── deny.toml            правила перевірки залежностей
├── .github/workflows/   CI: job check
├── crates/              код: qrier-crypto, qrier-bundle, qrier-store
├── fuzz/                цілі фаззингу, окремо від workspace
└── docs/
    ├── overview.md      цей документ
    ├── ARCHITECTURE.md  джерело істини щодо архітектури
    ├── crates/          опис кожного крейта
    ├── protocol/        специфікації форматів і протоколів
    ├── decisions/       ADR (Architecture Decision Records, записи архітектурних рішень)
    ├── research/        методики й дані, що можуть лягти в статтю
    ├── glossary.md      терміни
    └── references.md    список літератури
```

З'являться в ході етапу 0: `crates/qrier-*/` для `qrier-sync`, `qrier-router`, `qrier-cli`, а також `tests/sim/` (симулятор).

Залежності спрямовані зверху вниз, що показано на [схемі шарів](ARCHITECTURE.md#загальна-схема-шарів). `qrier-crypto` і `qrier-bundle` не залежать від асинхронного рантайму та сховища, тому їх можна тестувати і фаззити окремо. `qrier-store` також синхронний і не містить годинника: час передає викликач. Ядро нічого не знає про радіо.

## З чого почати читання

1. Цей документ і [глосарій](glossary.md).
2. [ARCHITECTURE.md](ARCHITECTURE.md): спершу «Цілі, загрози, нецілі» та «Загальна схема шарів», далі «Формат пакета», «Протокол зустрічі вузлів» і «Маршрутизація DTN і сховище». У тексті цього документа префікс `mm-` слід читати як `qrier-`.
3. [AGENTS.md](../AGENTS.md), якщо плануєте змінювати код: етапи, жорсткі правила, процес роботи.
4. [protocol/crypto.md](protocol/crypto.md) і [protocol/bundle.md](protocol/bundle.md) — специфікації криптографії та формату bundle, байт-у-байт. `protocol/sync.md` з'явиться разом із `qrier-sync`.
5. [crates/qrier-store.md](crates/qrier-store.md) і [plan-store.md](plan-store.md) — сховище: що воно гарантує і чому. Рішення з обґрунтуванням лежать у [decisions/](decisions/).

## Як прочитати формат bundle

Bundle є конвертом сталого розміру 1, 4, 16 або 64 KiB із відкритим заголовком 106 байтів: його читає кур'єр, не знаючи ні відправника, ні адресата. [protocol/bundle.md](protocol/bundle.md) наводить кожне поле зі зміщенням і приклади hex; ті самі приклади перевіряються тестами KAT у `crates/qrier-bundle/tests`.

## Збірка і запуск

Збірка виконується лише в контейнері, тому Rust та інші інструменти на комп'ютер встановлювати не потрібно. Вимога одна: **Docker** із плагіном Compose. На Windows потрібен Docker Desktop.

### Перший запуск

Клонуйте репозиторій, перейдіть до його кореня і зберіть образ. Перша збірка триває кілька хвилин, бо компілюються інструменти; образ займає близько 3,5 ГБ.

```bash
docker compose build dev
```

Запустіть повну перевірку:

```bash
docker compose run --rm dev just check
```

Перелік усіх рецептів і відкрита оболонка в контейнері:

```bash
docker compose run --rm dev just --list
```

```bash
docker compose run --rm dev bash
```

### Рецепти

| Команда | Призначення | Стан |
| --- | --- | --- |
| `docker compose run --rm dev just fmt` | перевірка форматування | працює |
| `docker compose run --rm dev just clippy` | лінтер, попередження є помилками | працює |
| `docker compose run --rm dev just test` | тести | працює |
| `docker compose run --rm dev just deny` | ліцензії, вразливості, джерела залежностей | працює |
| `docker compose run --rm dev just doc` | документація, попередження є помилками | працює |
| `docker compose run --rm dev just check` | усе перелічене вище | працює |
| `docker compose run --rm ci just ci` | локальний прогін GitHub Actions через `act` | працює |
| `just build-repro` | дві чисті збірки і порівняння sha256, результат у `dist/` | працює, запускається на хості |
| `docker compose run --rm dev just fuzz <ціль>` | фаззинг на окремому nightly-компіляторі; цілі лежать у `fuzz/fuzz_targets` | працює |
| `docker compose run --rm dev just mutation` | мутаційна перевірка всіх крейтів; стан у `dist/mutation-progress.txt`, [методика і результати](research/mutation-testing.md) | працює, близько 100 хвилин на 12 ядрах |
| `just mutation-clean` | видаляє том мутаційних збірок; `just mutation-clean all` ще й кеш компілятора | працює, запускається на хості |
| `docker compose run --rm dev just bench-store` | бенчмарк звіряння сховища, дані в `docs/research/data`, [результати](research/store-reconcile.md) | працює |
| `docker compose run --rm dev just store-row-churn` | байти на рядок `seen` і `acked` за довгого обороту таблиць, [результати](research/store-reconcile.md#байти-на-рядок-с10) | працює, близько пів години |
| `docker compose run --rm dev just store-coverage` | покриття `qrier-store` власними тестами, дані в `docs/research/data/coverage-qrier-store*.txt` | працює |
| `docker compose run --rm dev just fuzz-coverage <крейт>` | покриття fuzz-цілями `qrier-crypto` або `qrier-bundle` | працює |
| `docker compose run --rm dev just sim` | симулятор | недоступно: `tests/sim` ще немає |

Сервіс `ci` отримує доступ до сокета Docker, оскільки `act` запускає job у сусідньому контейнері. Сервіс `dev` такого доступу не має.

`just build-repro` і `just mutation-clean` самі керують Docker, тому запускаються на хості й потребують встановленого `just`. Кроки `build-repro` можна виконати й вручну:

```bash
docker compose run --rm repro just _repro-clean
```

```bash
docker compose run --rm repro just _repro-once a
```

```bash
docker compose run --rm repro just _repro-once b
```

```bash
docker compose run --rm repro just _repro-compare
```

### Розв'язання типових проблем

- **`Cannot connect to the Docker daemon`**: Docker не запущено.
- **Помилки через символи кінця рядка на Windows**: файл `.gitattributes` задає LF для всіх текстових файлів; якщо репозиторій клоновано до його появи, виконайте `git add --renormalize .`.
- **Після зміни `Dockerfile` або `rust-toolchain.toml`** образ слід зібрати повторно: `docker compose build dev`.
- **Очищення кешів Cargo** (томи `cargo-registry`, `cargo-git`, `cargo-target`, `mutation-target`, `sccache`): `docker compose down -v`.
