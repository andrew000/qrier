//! Типи, якими логіка команд ([`crate::app`]) відповідає інтерфейсу. Жоден не містить ключового матеріалу: лише
//! публічні `node_id` і `bundle_id` (hex), відбитки, тексти розмови й лічильники. Інтерфейс і ядро — в одному
//! процесі (ADR-0084), тож межі серіалізації тут немає.

/// Стан застосунку для вибору екрана.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    /// Профілю немає: екран створення.
    NoProfile,
    /// Профіль є, вузол не запущено: екран розблокування.
    Locked,
    /// Вузол працює.
    Unlocked,
}

/// Механізм сховища секретів, який буде або вже використано.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Keystore {
    /// Windows DPAPI.
    Dpapi,
    /// Secret Service (Linux).
    SecretService,
    /// Запасний файл: явний вибір користувача з попередженням.
    InsecureFile,
    /// Keystore ОС недоступний: створення лише із запасним файлом.
    Unavailable,
}

/// Стан застосунку для вибору екрана й межі вводу.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct State {
    /// Екран.
    pub phase: Phase,
    /// Механізм секретів.
    pub keystore: Keystore,
    /// Пояснення недоступності keystore, якщо воно є.
    pub keystore_note: Option<String>,
    /// Найменша довжина PIN.
    pub min_pin_len: usize,
    /// Найбільший текст повідомлення, байтів UTF-8.
    pub max_text_bytes: usize,
    /// Найбільша довжина мітки контакта, символів.
    pub max_label_chars: usize,
}

/// Попередній перегляд файлу картки перед додаванням.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CardPreview {
    /// Під цим токеном картка лежить у застосунку до `add_contact`: файл не перечитується.
    pub token: u64,
    /// `node_id`, hex.
    pub node_id: String,
    /// Відбиток із дванадцяти слів; порожній — ще не порахований (ADR-0075).
    pub fingerprint: Vec<String>,
    /// Коли картка перестає діяти, секунди Unix.
    pub expires_at: u64,
    /// Чи вже прострочена.
    pub expired: bool,
    /// Чи це вже контакт.
    pub known: bool,
}

/// Контакт.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Contact {
    /// `node_id`, hex.
    pub node_id: String,
    /// Мітка, яку дав користувач.
    pub label: Option<String>,
    /// Відбиток.
    pub fingerprint: Vec<String>,
    /// Відбиток звірено.
    pub verified: bool,
    /// Картками обмінялися взаємно.
    pub mutual: bool,
    /// Від контакта вже приходило повідомлення.
    pub heard: bool,
}

/// Запит від незнайомого (ADR-0085): відправник, якого немає в контактах.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    /// `node_id`, hex.
    pub node_id: String,
    /// Відбиток.
    pub fingerprint: Vec<String>,
    /// Скільки повідомлень.
    pub messages: u64,
    /// Коли отримано перше, секунди Unix.
    pub first_at: u64,
    /// Коли отримано останнє.
    pub last_at: u64,
}

/// Статус власного повідомлення (ADR-0079).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SentStatus {
    /// У черзі: жодної копії ще не передано.
    Queued,
    /// У кур'єрів: копію прийняв інший вузол.
    WithCouriers,
    /// Доставлено: прийшов ACK.
    Delivered,
    /// Строк минув без ACK.
    Expired,
}

/// Запис розмови.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HistoryEntry {
    /// Отримане.
    Received {
        /// Лічильник розмови.
        lamport: u64,
        /// Час надсилання за годинником відправника.
        sent_at: u64,
        /// Текст (недопустимі послідовності UTF-8 замінено).
        text: String,
    },
    /// Надіслане.
    Sent {
        /// Лічильник розмови.
        lamport: u64,
        /// Час надсилання.
        sent_at: u64,
        /// Текст.
        text: String,
        /// `bundle_id`, hex.
        bundle_id: String,
        /// Статус.
        status: SentStatus,
        /// Коли прийшов ACK.
        delivered_at: Option<u64>,
    },
    /// Повідомлення з лічильниками `first..=last` ще не отримано.
    Waiting {
        /// Перше.
        first: u64,
        /// Останнє.
        last: u64,
    },
    /// Відповіді на перші повідомлення немає довше за поріг: підказка попросити нову картку (ADR-0104).
    NoReply {
        /// Коли надіслано найдавніший лист без підтвердження.
        since: u64,
    },
}

/// Відповідь `send`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sent {
    /// Лічильник розмови.
    pub lamport: u64,
    /// `bundle_id`, hex.
    pub bundle_id: String,
}

/// Відповідь `status`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Status {
    /// Зайнято, байтів.
    pub used_bytes: u64,
    /// Межа бази, байтів.
    pub capacity_bytes: u64,
    /// Заповнення, відсотки.
    pub percent: u8,
    /// Довжина файлу профілю `S`, байтів.
    pub profile_bytes: u64,
    /// Пасивний режим.
    pub passive: bool,
    /// Механізм секретів.
    pub keystore: Keystore,
}

/// Співрозмовник поруч, без ідентичності: `ephemeral_id` змінюється раз на 15 хв і нікого не називає.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Peer {
    /// Транспорт.
    pub transport_id: u16,
    /// Коли знайдено, секунди Unix.
    pub since: u64,
    /// Підсумок останньої зустрічі з ним.
    pub last_meeting: Option<Meeting>,
    /// Видно, але правило «лише своя підмережа» не дозволяє з'єднання з жодною його адресою (ADR-0088).
    pub outside: bool,
}

/// Підсумок зустрічі.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Meeting {
    /// Коли закінчилася, секунди Unix.
    pub at: u64,
    /// Хто почав: `true` — цей вузол.
    pub initiator: bool,
    /// Чи сесія закрилася штатно.
    pub completed: bool,
    /// Скільки повідомлень отримано.
    pub received: usize,
    /// Скільки власних підтверджено.
    pub acked: usize,
}

/// Відповідь `nearby`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Nearby {
    /// Знайдені співрозмовники.
    pub peers: Vec<Peer>,
    /// Останні зустрічі з тими, хто вже зник (до 20).
    pub recent: Vec<Meeting>,
    /// Скільки з'єднань не вдалося.
    pub connect_failures: u32,
    /// Причина останньої невдачі, без адрес.
    pub last_failure: Option<qrier_core::run::ConnectFailure>,
    /// Скільки великих bundle чекають кращого лінка (останнє значення).
    pub large_deferred: u32,
}

/// Подія для інтерфейсу.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// Нове повідомлення від контакта.
    MessageReceived {
        /// Від кого, hex.
        from: String,
        /// Лічильник розмови.
        lamport: u64,
    },
    /// Змінився статус власних повідомлень.
    StatusChanged {
        /// `bundle_id`, hex.
        bundle_ids: Vec<String>,
        /// Новий статус.
        status: SentStatus,
    },
    /// Змінилася проєкція «вузлів поруч»: інтерфейс перечитує знімок.
    NearbyChanged,
    /// Файл бази майже заповнено.
    StorageWarning {
        /// Відсотки.
        percent: u8,
    },
    /// Хтось написав за вже використаною карткою цього вузла (ADR-0102, ревізія 2): один раз на картку.
    SpentCardTried,
    /// Вузол зупинився сам (помилка циклу): застосунок переходить до розблокування.
    Stopped {
        /// Пояснення.
        message: String,
    },
}

/// Поступ створення профілю.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Progress {
    /// Записано, байтів.
    pub done: u64,
    /// Усього, байтів.
    pub total: u64,
}

/// Помилка команди для інтерфейсу: код для логіки й текст для людини.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Failure {
    /// Код.
    pub code: &'static str,
    /// Текст українською.
    pub message: String,
}
