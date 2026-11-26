//! Усі рядки інтерфейсу українською — в одному модулі (ADR-0084). Інші модулі не містять тексту для людини,
//! лише посилаються сюди.

use crate::dto::{Keystore, SentStatus};

/// Назва застосунку й заголовок вікна.
pub const APP: &str = "Qrier";

// Створення профілю.
/// Заголовок екрана створення.
pub const CREATE_TITLE: &str = "Новий профіль";
/// Поле PIN.
pub fn create_pin(min: usize) -> String {
    format!("PIN (щонайменше {min} символів)")
}
/// Повтор PIN.
pub const CREATE_REPEAT: &str = "PIN ще раз";
/// Розмір профілю.
pub const CREATE_SIZE: &str = "Розмір профілю";
/// Пояснення про два файли.
pub fn create_size_note(both: &str) -> String {
    format!(
        "На диску профіль займе {both} одразу: два файли однакового розміру, щоб зовні не було видно, чи є \
         другий профіль. Розмір потім не змінюється."
    )
}
/// Попередження про DPAPI.
pub const KEYSTORE_DPAPI: &str = "Секрети профілю зберігає Windows (DPAPI) і прив'язує до цього облікового запису. \
     Будь-яка програма, запущена під цим користувачем, може попросити Windows їх розшифрувати. Після \
     перевстановлення Windows чи в іншому обліковому записі профіль не відкриється; резервної копії немає.";
/// Попередження про Secret Service.
pub const KEYSTORE_SECRET_SERVICE: &str = "Секрети профілю зберігає служба Secret Service (наприклад, GNOME Keyring). \
     Поки keyring розблоковано, він віддає секрети будь-якій програмі цього користувача. Без keyring профіль не \
     відкриється.";
/// Keystore ОС недоступний.
pub fn keystore_unavailable(note: Option<&str>) -> String {
    match note {
        Some(note) => format!("Keystore ОС недоступний: {note}."),
        None => "Keystore ОС недоступний.".to_owned(),
    }
}
/// Ризик запасного файлу.
pub const KEYSTORE_FILE_RISK: &str = "Секрети можна зберегти лише у звичайному файлі поруч із профілем. Хто скопіює \
     цей файл разом із профілем, зможе перебирати PIN на іншому комп'ютері; стримує його лише повільний Argon2id.";
/// Згода на запасний файл.
pub const KEYSTORE_FILE_CONSENT: &str = "Я розумію ризик і зберігаю секрети у файлі";
/// Кнопка створення.
pub const CREATE_BUTTON: &str = "Створити профіль";
/// Поки обчислюється ключ.
pub const CREATE_DERIVING: &str = "Обчислення ключа з PIN…";
/// Поступ запису.
pub fn create_progress(done: &str, total: &str) -> String {
    format!("Запис файлів: {done} з {total}")
}
/// PIN не збігаються.
pub const PINS_DIFFER: &str = "PIN не збігаються";
/// Без згоди на файл.
pub const NEEDS_CONSENT: &str =
    "Без keystore ОС профіль можна створити лише з явною згодою на файл секретів";

// Розблокування.
/// Поле PIN.
pub const UNLOCK_PIN: &str = "PIN";
/// Кнопка.
pub const UNLOCK_BUTTON: &str = "Відкрити";
/// Поки відкривається.
pub const UNLOCK_BUSY: &str = "Відкриваємо…";
/// Найменша довжина.
pub fn unlock_min(min: usize) -> String {
    format!("Найменша довжина PIN — {min} символів.")
}
/// Поки читається стан.
pub const LOADING: &str = "Завантаження…";

// Головне вікно.
/// Пошуку немає, тож порожній список пояснює, що робити.
pub const NO_CONTACTS: &str =
    "Контактів ще немає. Обміняйтеся файлами карток і звірте відбитки — кнопка «Моя картка».";
/// Позначка звіреного відбитка.
pub const VERIFIED: &str = "✓ звірено";
/// Не звірено.
pub const NOT_VERIFIED: &str = "не звірено";
/// Картками обмінялися взаємно.
pub const MUTUAL: &str = "взаємно";
/// Від контакта вже приходило повідомлення.
pub const HEARD: &str = "писав";
/// Рядок «вузли поруч».
pub fn nearby_row(count: usize) -> String {
    format!("Вузли поруч: {count}")
}
/// Кнопка власної картки.
pub const MY_CARD: &str = "Моя картка";
/// Налаштування.
pub const SETTINGS: &str = "Налаштування";
/// Заблокувати.
pub const LOCK: &str = "Заблокувати";
/// Порожня права панель.
pub const PICK_CONTACT: &str = "Оберіть контакт ліворуч або додайте новий через «Моя картка».";

// Запити від незнайомих (ADR-0085).
/// Розділ над контактами.
pub const REQUESTS: &str = "Запити";
/// Заголовок переліку запитів.
pub const REQUESTS_TITLE: &str = "Запити від незнайомих";
/// Пояснення над переліком.
pub const REQUESTS_EXPLAIN: &str = "Ці люди написали вам, але їх немає у ваших контактах. Відкрийте запит, щоб прочитати й вирішити.";
/// Повернутися до переліку запитів.
pub const BACK_TO_REQUESTS: &str = "← Запити";
/// Рядок запиту: кількість повідомлень і час останнього.
#[must_use]
pub fn request_row(messages: u64, time: &str) -> String {
    format!("{} · {time}", messages_count(messages))
}
/// «N повідомлень» з українською формою множини.
#[must_use]
pub fn messages_count(count: u64) -> String {
    let word = match (count % 10, count % 100) {
        (1, 11) | (2..=4, 12..=14) | (0 | 5..=9, _) => "повідомлень",
        _ => "повідомлення",
    };
    format!("{count} {word}")
}
/// Заголовок екрана запиту.
pub const REQUEST_TITLE: &str = "Запит від незнайомого";
/// Пояснення одним рядком.
pub const REQUEST_EXPLAIN: &str =
    "Цієї людини немає у ваших контактах: звірте відбиток, перш ніж прийняти.";
/// Підпис відбитка.
pub const REQUEST_FINGERPRINT: &str = "Відбиток відправника";
/// Назва запиту в переліку: відбиток запиту рахується лише після відкриття (ADR-0075).
pub const REQUEST_UNKNOWN: &str = "Невідомий відправник";
/// Відбиток ще рахується (Argon2id, частка секунди).
pub const FINGERPRINT_COMPUTING: &str = "Рахуємо відбиток…";
/// Прийняти запит.
pub const ACCEPT: &str = "Прийняти";
/// Відхилити запит.
pub const DECLINE: &str = "Відхилити";
/// Підтвердження відхилення.
pub const DECLINE_CONFIRM: &str = "Відхилити запит? Повідомлення буде видалено, а наступні від цього вузла не прийматимуться. Дію не можна скасувати; зняти відхилення можна, лише додавши картку цього вузла.";
/// Кнопка підтвердження.
pub const DECLINE_FOREVER: &str = "Відхилити назавжди";
/// Закрити банер.
pub const CLOSE: &str = "Закрити";

// Розмова.
/// Повідомлень ще немає.
pub const NO_MESSAGES: &str = "Повідомлень ще немає.";
/// Поле вводу.
pub const MESSAGE_PLACEHOLDER: &str = "Повідомлення";
/// Надіслати.
pub const SEND: &str = "Надіслати";
/// Лічильник байтів.
pub fn bytes_counter(used: usize, max: usize) -> String {
    format!("{used} / {max} байтів")
}
/// Пропуск у розмові.
pub fn waiting(first: u64, last: u64) -> String {
    if first == last {
        "Очікуємо повідомлення, надісланого раніше: воно ще в дорозі.".to_owned()
    } else {
        format!(
            "Очікуємо {} повідомлень, надісланих раніше: вони ще в дорозі.",
            last - first + 1
        )
    }
}
/// Час отриманого: за годинником відправника.
pub fn received_at(time: &str) -> String {
    format!("{time} (годинник відправника)")
}
/// Відбиток не звірено — у заголовку розмови.
pub const HEADER_NOT_VERIFIED: &str = "відбиток не звірено";
/// Мітка.
pub const LABEL: &str = "Мітка";
/// Зберегти.
pub const SAVE: &str = "Зберегти";
/// Скасувати.
pub const CANCEL: &str = "Скасувати";
/// Поставити позначку звірення.
pub const MARK_VERIFIED: &str = "Відбиток звірено";

/// Значок статусу власного повідомлення (ADR-0079): лише гліфи, що є у вбудованому шрифті.
#[must_use]
pub const fn status_icon(status: SentStatus) -> &'static str {
    match status {
        SentStatus::Queued => "○",
        SentStatus::WithCouriers => "✓",
        SentStatus::Delivered => "✓✓",
        SentStatus::Expired => "⊘",
    }
}

/// Назва статусу.
#[must_use]
pub const fn status_text(status: SentStatus) -> &'static str {
    match status {
        SentStatus::Queued => "у черзі",
        SentStatus::WithCouriers => "у кур'єрів",
        SentStatus::Delivered => "доставлено",
        SentStatus::Expired => "строк минув",
    }
}

/// Пояснення статусу (підказка над значком).
#[must_use]
pub const fn status_hint(status: SentStatus) -> &'static str {
    match status {
        SentStatus::Queued => "У черзі: жодної копії ще не передано іншому вузлу.",
        SentStatus::WithCouriers => {
            "У кур'єрів: копія залишила пристрій, її прийняв інший вузол. Це не означає, що вона вже ближче до \
             адресата."
        }
        SentStatus::Delivered => "Доставлено: адресат підтвердив отримання.",
        SentStatus::Expired => {
            "Строк минув: за 7 діб підтвердження не прийшло; повідомлення більше не передається."
        }
    }
}

// Картка.
/// Мій відбиток.
pub const MY_FINGERPRINT: &str = "Мій відбиток";
/// Пояснення.
pub const MY_FINGERPRINT_NOTE: &str =
    "Прочитайте його вголос співрозмовнику, коли він додає вашу картку.";
/// Строк дії картки.
pub const CARD_DAYS: &str = "Строк дії картки";
/// Діб.
pub fn days(n: u64) -> String {
    format!("{n} діб")
}
/// Зберегти картку.
pub const EXPORT_CARD: &str = "Зберегти мою картку у файл…";
/// Додати контакт.
pub const IMPORT_CARD: &str = "Додати контакт із файлу…";
/// Картку збережено.
pub fn card_saved(days: u64) -> String {
    format!("Картку збережено, строк дії — {days} діб.")
}
/// Нова картка.
pub const NEW_CARD: &str = "Нова картка";
/// Вже є.
pub const CARD_KNOWN: &str = "Цей контакт уже є: картку буде оновлено.";
/// Прострочена.
pub fn card_expired(at: &str) -> String {
    format!("Строк дії картки минув {at}: попросіть нову.")
}
/// Діє до.
pub fn card_valid(until: &str) -> String {
    format!("Діє до {until}.")
}
/// Звірте.
pub const CARD_COMPARE: &str = "Звірте відбиток із тим, що співрозмовник бачить у себе:";
/// Мітка.
pub fn label_field(max: usize) -> String {
    format!("Мітка (лише на цьому пристрої, до {max} символів)")
}
/// Звірено вголос.
pub const CARD_VERIFIED: &str = "Відбиток звірено вголос — слова збігаються";
/// Взаємно.
pub const CARD_MUTUAL: &str = "Ми обмінялися картками взаємно (тоді перше повідомлення коротше)";
/// Додати.
pub const ADD: &str = "Додати";

// Вузли поруч.
/// Заголовок.
pub const NEARBY_TITLE: &str = "Вузли поруч";
/// Пояснення.
pub const NEARBY_NOTE: &str = "Вузли знають одне одного лише за випадковими мітками, що змінюються кожні 15 хвилин: \
     тут не видно, хто саме поруч. Будь-який із них може бути кур'єром для ваших повідомлень.";
/// Нікого.
pub const NEARBY_NONE: &str = "Зараз нікого не видно.";
/// Назва транспорту.
pub fn transport(id: u16) -> String {
    match id {
        1 => "LAN".to_owned(),
        other => format!("транспорт {other}"),
    }
}
/// Знайдено.
pub fn found_at(transport: &str, time: &str) -> String {
    format!("{transport}, знайдено {time}")
}
/// Видно, але поза своєю підмережею (ADR-0088).
pub fn outside_at(transport: &str, time: &str) -> String {
    format!(
        "{transport}, видно з {time}, але з'єднання не дозволене: пристрій не у вашій підмережі. Qrier з'єднується \
         лише з пристроями у вашій підмережі, без маршрутизатора між вами."
    )
}
/// Відмінювання «раз» за числом: 1, 21 — раз; 2–4, 22–24 — рази; решта — разів.
#[must_use]
pub fn times(n: u32) -> &'static str {
    match (n % 10, n % 100) {
        (1, rem) if rem != 11 => "раз",
        (2..=4, rem) if !(12..=14).contains(&rem) => "рази",
        _ => "разів",
    }
}
/// Причина невдалого з'єднання, без адрес.
#[must_use]
pub fn failure(reason: qrier_core::run::ConnectFailure) -> &'static str {
    use qrier_core::run::ConnectFailure;
    match reason {
        ConnectFailure::TimedOut => "тайм-аут",
        ConnectFailure::Refused => "відмова",
        ConnectFailure::OutsideSubnet => "відкинуто правилом підмережі",
        ConnectFailure::NoAddress => "немає придатної адреси",
        ConnectFailure::Other => "інша причина",
    }
}
/// Підсумок зустрічі.
pub fn meeting(
    time: &str,
    completed: bool,
    initiator: bool,
    received: usize,
    acked: usize,
) -> String {
    let end = if completed {
        "завершена"
    } else {
        "обірвана"
    };
    let who = if initiator {
        "кликав цей вузол"
    } else {
        "кликали цей вузол"
    };
    format!("{time}: {end}, {who}; отримано {received}, підтверджено {acked}")
}
/// Невдалі з'єднання й причина останньої.
pub fn connect_failures(n: u32, last: Option<qrier_core::run::ConnectFailure>) -> String {
    match last {
        Some(reason) => format!(
            "Не вдалося з'єднатися: {n} {}. Остання причина: {}.",
            times(n),
            failure(reason)
        ),
        None => format!("Не вдалося з'єднатися: {n} {}.", times(n)),
    }
}
/// Що обіцяє мережа (ADR-0088, ревізія 2).
pub const LOCAL_ONLY: &str = "Мережа — лише ваша підмережа: Qrier з'єднується тільки з пристроями у вашій \
     підмережі (і через адреси link-local), а кожен його пакет має межу в один крок, тож не проходить через \
     маршрутизатор. Цю гарантію дає код застосунку, а не система.";
/// Великі bundle.
pub fn large_deferred(n: u32) -> String {
    format!("{n} великих повідомлень чекають кращого з'єднання.")
}
/// Нещодавні.
pub const RECENT: &str = "Нещодавні зустрічі";

// Налаштування.
/// Присутність.
pub const PRESENCE: &str = "Присутність";
/// Пасивний режим.
pub const PASSIVE: &str = "Пасивний режим: вузол не оголошує себе в мережі, а сам кличе тих, кого бачить. Режим \
     зберігається в профілі.";
/// Тема.
pub const THEME: &str = "Тема";
/// Світла.
pub const THEME_LIGHT: &str = "Світла";
/// Темна.
pub const THEME_DARK: &str = "Темна";
/// Блокування.
pub const LOCKING: &str = "Блокування";
/// Пояснення.
pub const LOCKING_NOTE: &str = "Блокування зупиняє вузол і закриває профіль: ключі зникають із пам'яті, і відкрити \
     профіль знову можна лише PIN. Заблокований вузол не переносить нічиїх повідомлень.";
/// Кнопка.
pub const LOCK_NOW: &str = "Заблокувати зараз";
/// Автоблокування.
pub const AUTOLOCK: &str = "Автоблокування без дій";
/// Варіант автоблокування.
pub fn autolock(minutes: u32) -> String {
    if minutes == 0 {
        "вимкнено".to_owned()
    } else {
        format!("{minutes} хв")
    }
}
/// Чому вимкнене.
pub const AUTOLOCK_NOTE: &str =
    "Типово вимкнене: поки профіль відкритий, вузол працює кур'єром для інших.";
/// Дії з PIN відкритого профілю (ADR-0098): однакові в обох профілях.
pub const EXTRA_PIN: &str = "Другий профіль і PIN стирання";
/// Другий профіль.
pub const PIN_SECOND: &str = "Другий профіль";
/// Стирання.
pub const PIN_NUKE: &str = "PIN стирання";
/// Пояснення: однакове завжди, чи є другий профіль, чи ні.
pub const SECOND_NOTE: &str = "На цьому пристрої може бути другий профіль зі своїм PIN, контактами й \
     повідомленнями. Він відкривається своїм PIN на тому самому екрані блокування. Застосунок ніде не \
     показує, чи він є.";
/// Попередження перед заміною: однакове в обох профілях.
pub const SECOND_WARNING: &str = "Другий профіль буде знищено безповоротно. На його місці з'явиться новий \
     порожній профіль із новим PIN. Цей профіль і його PIN не зміняться.";
/// Пояснення PIN стирання; заміна — той самий текст завжди (ADR-0096).
pub const NUKE_PIN_NOTE: &str = "Знищує обидва профілі й ключ на цьому пристрої і відкриває новий порожній \
     профіль. Якщо PIN стирання вже є, його буде замінено.";
/// Поточний PIN.
pub const CURRENT_PIN: &str = "Поточний PIN";
/// Новий PIN другого профілю.
pub fn second_pin(min: usize) -> String {
    format!("PIN другого профілю (щонайменше {min} символів)")
}
/// Новий PIN стирання.
pub fn nuke_pin(min: usize) -> String {
    format!("PIN стирання (щонайменше {min} символів)")
}
/// Повтор.
pub const NEW_PIN_REPEAT: &str = "Ще раз";
/// Утримання для заміни.
pub const REPLACE_SECOND_HOLD: &str = "Утримуйте 2 с, щоб замінити другий профіль";
/// Кнопка PIN стирання.
pub const SET_NUKE: &str = "Записати PIN стирання";
/// Нові PIN не збігаються.
pub const NEW_PINS_DIFFER: &str = "Нові PIN не збігаються";
/// Другий профіль замінено.
pub const SECOND_READY: &str =
    "Другий профіль готовий. Він відкривається своїм PIN на екрані блокування.";
/// PIN стирання записано.
pub const NUKE_SET: &str = "PIN стирання записано.";
/// Змінити PIN відкритого профілю (ADR-0101).
pub const CHANGE_PIN: &str = "Змінити PIN";
/// Пояснення зміни PIN.
pub const CHANGE_PIN_NOTE: &str =
    "Новий PIN відкриватиме цей профіль замість поточного. Решта не зміниться.";
/// PIN змінено.
pub const PIN_CHANGED: &str = "PIN змінено.";
/// Підпис поля нового PIN профілю.
pub fn new_own_pin(min: usize) -> String {
    format!("Новий PIN (щонайменше {min} символів)")
}
/// Довідка.
pub const RESPONSIBILITY: &str = "Відповідальність людини";
/// Вступ довідки.
pub const RESPONSIBILITY_INTRO: &str = "Застосунок робить обидва профілі однаковими за будовою. Чого він \
     зробити не може, лишається на вас.";
/// Пункти довідки: заголовок і текст (план `twin-profiles`, розділ 6; однакові в обох профілях).
pub const RESPONSIBILITY_ITEMS: [(&str, &str); 4] = [
    (
        "Наповнення",
        "Обидва профілі мають виглядати живими: кілька контактів, листування, використання. Порожній чи \
         давно не відкритий профіль сам по собі підозрілий.",
    ),
    (
        "Сліди використання",
        "Порядок створення двох файлів профілю випадковий і нічого не каже. Але той, хто має копію диска, \
         може побачити, у котрий файл і коли писали: коли з'явився другий профіль і котрий використовують \
         частіше. Не вважайте, що це приховано.",
    ),
    (
        "Знищення",
        "Будь-хто, хто відкрив будь-який профіль, може знищити другий: досить поточного PIN і утримання \
         кнопки. Захисту від цього немає — він відрізняв би профілі.",
    ),
    (
        "Мережа",
        "Не відкривайте обидва профілі в одній мережі, де є людина, що знає обидві особи: вона пов'яже їх за \
         адресою пристрою й часом появи.",
    ),
];
/// Розділ довідки про систему (ADR-0100).
pub const RESPONSIBILITY_SYSTEM: &str = "Чого застосунок не може в системі";
/// Вступ розділу про систему.
pub const RESPONSIBILITY_SYSTEM_INTRO: &str = "Деякі сліди збирає сама система, і застосунок їх не вимикає. \
     Знати про них досить, щоб вирішити, що з цього вимкнути.";
/// Пункти розділу про систему: заголовок і текст (ADR-0100; однакові в обох профілях).
pub const RESPONSIBILITY_SYSTEM_ITEMS: [(&str, &str); 5] = [
    (
        "Буфер обміну",
        "Скопійоване з Qrier прибирається з буфера через хвилину, а на Windows не потрапляє в історію \
         (Win+V) і хмарну синхронізацію. Але сторонній менеджер буфера, а на Linux — будь-який, може встигнути \
         зберегти його. Не копіюйте того, чого не має бути в історії.",
    ),
    (
        "Резервні й тіньові копії",
        "Резервне копіювання системи й тіньові копії Windows можуть зберегти каталог профілю. Вміст \
         зашифровано, але копія показує, що Qrier був на пристрої.",
    ),
    (
        "Пошук і нещодавні файли",
        "Індексування й списки нещодавніх файлів запам'ятовують імена файлів і тек. Діалоги відкриття й \
         збереження Windows пам'ятають ім'я файлу картки й теку, навіть коли «Нещодавні» вимкнено.",
    ),
    (
        "Linux: інші програми",
        "У сеансі X11 будь-яка програма може бачити вікно Qrier і натискання клавіш. Wayland для цього просить \
         дозволу.",
    ),
    (
        "VPN",
        "Вузли в підмережі VPN Qrier вважає сусідами, як у Wi-Fi, і з'єднується з ними. Тунелі з однією чи \
         двома адресами (віддалений доступ) Qrier не використовує: не анонсує себе, не слухає й не з'єднується \
         через них.",
    ),
];
/// Назад до налаштувань.
pub const BACK_TO_SETTINGS: &str = "До налаштувань";
/// Сховище.
pub const STORAGE: &str = "Сховище";
/// Розмір файлу.
pub fn profile_size(size: &str) -> String {
    format!("Профіль: {size} на файл, двічі.")
}
/// Заповнено.
pub fn filled(used: &str, capacity: &str, percent: u8) -> String {
    format!("Заповнено: {used} з {capacity} ({percent} %).")
}
/// Механізм секретів.
pub fn secrets(keystore: Keystore) -> String {
    let name = match keystore {
        Keystore::Dpapi => "Windows DPAPI",
        Keystore::SecretService => "Secret Service (keyring)",
        Keystore::InsecureFile => "звичайний файл — захищений лише PIN і Argon2id",
        Keystore::Unavailable => "недоступний",
    };
    format!("Секрети профілю: {name}.")
}
/// Знищення.
pub const NUKE_TITLE: &str = "Знищити все на пристрої";
/// Пояснення.
pub const NUKE_NOTE: &str = "Знищуються ключ і обидва профілі: спершу секрети, потім файли. Повідомлення й \
     контакти відновити буде неможливо. Утримуйте кнопку 2 секунди.";
/// Кнопка.
pub const NUKE_HOLD: &str = "Утримуйте, щоб знищити все";

// Банери.
/// Заповнення.
pub fn storage_warning(percent: u8) -> String {
    format!("Файл профілю заповнено на {percent} %: скоро надсилання зупиниться.")
}
/// Вузол зупинився.
pub const STOPPED: &str = "Вузол зупинився; розблокуйте профіль знову.";
/// Брандмауер (ADR-0084).
pub const FIREWALL: &str = "Схоже, брандмауер блокує пошук у локальній мережі: вузол не чує навіть власного \
     анонсу, тож інші вузли його не знайдуть.";
/// Розгорнути кроки.
pub const FIREWALL_MORE: &str = "Докладніше";
/// Згорнути кроки.
pub const FIREWALL_LESS: &str = "Згорнути";
/// Кроки, що розгортаються в банері (рішення власника 2026-11-11): обидва шляхи перевірено на його машині.
pub const FIREWALL_STEPS: [&str; 4] = [
    "Рекомендовано: дозвольте саме qrier-desktop — вхідний і вихідний UDP 5353 (mDNS) і вхідні TCP-з'єднання. \
     Мережу можна лишити публічною: дозвіл стосується лише цієї програми.",
    "Простіше: позначте мережу як приватну (довірену). Тоді брандмауер пропускає пошук у цій мережі для всіх \
     програм.",
    "Якщо брандмауер стоїть окремо від Windows (у складі антивірусу), зробіть те саме в його налаштуваннях: \
     розблокуйте qrier-desktop або на його запит оберіть «дозволити» й «запам'ятати».",
    "Після зміни заблокуйте й відкрийте профіль знову: підказка зникне, щойно вузол почує себе.",
];

// Помилки.
/// PIN не підходить: однаково для будь-якої причини (ADR-0072).
pub const WRONG_PIN: &str = "PIN не підходить";
/// Закороткий PIN.
pub fn short_pin(min: usize) -> String {
    format!("PIN має містити щонайменше {min} символів")
}
/// Дія недоступна.
pub const STATE: &str = "дія зараз недоступна";
/// Немає картки.
pub const NO_CARD: &str = "картку не знайдено: відкрийте файл ще раз";
/// Файл картки не прочитано.
pub fn bad_card(reason: &str) -> String {
    format!("файл картки не прочитано: {reason}")
}
/// Завеликий файл.
pub const CARD_TOO_LARGE: &str = "файл завеликий";
/// Строк картки.
pub const DAYS: &str = "строк дії картки: 7, 30 або 90 діб";
/// Довжина тексту.
pub fn text_length(max: usize) -> String {
    format!("текст має бути від 1 до {max} байтів")
}
/// Мітка.
pub fn label(max: usize) -> String {
    format!("мітка — до {max} символів, без керівних символів")
}
/// Розмір профілю.
pub const BAD_SIZE: &str = "розмір профілю: 256, 512, 1024, 2048 або 4096 МіБ";
/// Неправильний `node_id`.
pub const BAD_NODE: &str = "неправильний node_id";
/// LAN-транспорт.
pub fn lan(error: &str) -> String {
    format!("LAN-транспорт: {error}")
}

/// Одиниці розміру.
pub const UNITS: [&str; 4] = ["Б", "КіБ", "МіБ", "ГіБ"];

#[cfg(test)]
mod tests {
    use super::*;

    /// «Не вдалося з'єднатися: 1 разів» (власник, 2026-11-19): відмінювання за числом.
    #[test]
    fn times_agrees_with_the_number() {
        for (n, word) in [
            (1, "раз"),
            (2, "рази"),
            (4, "рази"),
            (5, "разів"),
            (11, "разів"),
            (12, "разів"),
            (14, "разів"),
            (21, "раз"),
            (22, "рази"),
            (25, "разів"),
            (101, "раз"),
            (111, "разів"),
            (112, "разів"),
            (0, "разів"),
        ] {
            assert_eq!(times(n), word, "{n}");
        }
        assert_eq!(connect_failures(1, None), "Не вдалося з'єднатися: 1 раз.");
        assert_eq!(
            connect_failures(3, Some(qrier_core::run::ConnectFailure::OutsideSubnet)),
            "Не вдалося з'єднатися: 3 рази. Остання причина: відкинуто правилом підмережі."
        );
    }
}
