//! Записи й перелічення, які бачить Kotlin. Вони повторюють DTO десктопа (`qrier-desktop/src/dto.rs`), тож
//! вікно й телефон показують те саме. Жоден не містить ключового матеріалу: лише публічні `node_id` і
//! `bundle_id` (hex), відбитки, тексти розмови й лічильники.

/// Фаза профілю: який екран показати.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum Phase {
    /// Профілю немає: екран створення.
    NoProfile,
    /// Профіль є, вузол не відкрито: екран розблокування.
    Locked,
    /// Вузол працює.
    Unlocked,
}

/// Рівень захисту ключа Android Keystore, яким загорнуто секрети профілю.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum VaultLevel {
    /// Окремий захищений чип (StrongBox).
    StrongBox,
    /// Довірене середовище процесора (TEE).
    Tee,
    /// Лише програмний keystore: вікно показує жирне попередження, але це не відмова (відповідь власника 9).
    Software,
    /// Keystore недоступний: профіль не створити й не відкрити.
    Unavailable,
}

/// Сховище секретів для інтерфейсу.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct VaultInfo {
    /// Рівень.
    pub level: VaultLevel,
    /// Пояснення недоступності, якщо воно є; без PIN, ключів і текстів.
    pub note: Option<String>,
}

/// Стан для вибору екрана й межі вводу.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct NodeState {
    /// Фаза.
    pub phase: Phase,
    /// Сховище секретів.
    pub vault: VaultInfo,
    /// Найменша довжина PIN; найбільшої ядро не має, тож панель цифр її не обмежує (відповідь власника 3).
    pub min_pin_len: u32,
    /// Найбільший текст повідомлення, байтів UTF-8.
    pub max_text_bytes: u32,
    /// Найбільша довжина мітки контакта, символів.
    pub max_label_chars: u32,
}

/// Розмір нового профілю на телефоні (рішення власника 2026-11-15, відповідь 10).
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum ProfileSizeChoice {
    /// 256 МіБ.
    M256,
    /// 512 МіБ.
    M512,
    /// 1 ГіБ.
    G1,
}

/// Що записує дія з PIN відкритого профілю (ADR-0098, ADR-0101).
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum PinKind {
    /// Новий PIN самого відкритого профілю: старий більше нічого не відкриває.
    Own,
    /// Новий другий профіль зі своїм PIN: старий другий профіль знищується.
    SecondProfile,
    /// PIN стирання: знищує обидва профілі й відкриває новий.
    Nuke,
}

/// Попередній перегляд файлу картки перед додаванням.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct CardPreview {
    /// Під цим токеном картка лежить у містку до `addContact`: файл не передається вдруге.
    pub token: u64,
    /// `node_id`, hex.
    pub node_id: String,
    /// Відбиток із дванадцяти слів, порахований до показу (ADR-0075).
    pub fingerprint: Vec<String>,
    /// Коли картка перестає діяти, секунди Unix.
    pub expires_at: u64,
    /// Чи вже прострочена.
    pub expired: bool,
    /// Чи це вже контакт.
    pub known: bool,
}

/// Контакт.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct Contact {
    /// `node_id`, hex.
    pub node_id: String,
    /// Мітка, яку дав користувач.
    pub label: Option<String>,
    /// Збережений відбиток; порожній — прийнятий запит, якого так і не відкрили.
    pub fingerprint: Vec<String>,
    /// Відбиток звірено.
    pub verified: bool,
    /// Картками обмінялися взаємно.
    pub mutual: bool,
    /// Від контакта вже приходило повідомлення.
    pub heard: bool,
}

/// Запит від незнайомого (ADR-0085).
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct Request {
    /// `node_id` відправника, hex.
    pub node_id: String,
    /// Збережений відбиток відправника; порожній, доки запит не відкрили (`request_fingerprint`).
    pub fingerprint: Vec<String>,
    /// Скільки повідомлень.
    pub messages: u64,
    /// Перше повідомлення, секунди Unix.
    pub first_at: u64,
    /// Останнє повідомлення, секунди Unix.
    pub last_at: u64,
}

/// Статус власного повідомлення.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum SentStatus {
    /// У черзі на цьому пристрої.
    Queued,
    /// Копії в кур'єрів.
    WithCouriers,
    /// Доставлено.
    Delivered,
    /// TTL минув без ACK.
    Expired,
}

/// Запис розмови.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum HistoryEntry {
    /// Отримане повідомлення.
    Received {
        /// Лічильник розмови.
        lamport: u64,
        /// Час надсилання за годинником відправника.
        sent_at: u64,
        /// Текст; недопустимі послідовності UTF-8 замінено.
        text: String,
    },
    /// Власне повідомлення.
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
        /// Коли доставлено.
        delivered_at: Option<u64>,
    },
    /// Пропуск у лічильнику: повідомлення ще в дорозі.
    Waiting {
        /// Перший пропущений лічильник.
        first: u64,
        /// Останній пропущений лічильник.
        last: u64,
    },
    /// Відповіді на перші повідомлення немає довше за поріг: підказка попросити нову картку (ADR-0104).
    /// Завжди останній запис.
    NoReply {
        /// Коли надіслано найдавніший лист без підтвердження.
        since: u64,
    },
}

/// Надіслане повідомлення.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct Sent {
    /// Лічильник розмови.
    pub lamport: u64,
    /// `bundle_id`, hex.
    pub bundle_id: String,
}

/// Стан вузла для налаштувань.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct Status {
    /// Зайнято у файлі бази, байтів.
    pub used_bytes: u64,
    /// Місткість, байтів.
    pub capacity_bytes: u64,
    /// Заповнення, відсотки.
    pub percent: u8,
    /// Довжина файлу профілю, байтів.
    pub profile_bytes: u64,
    /// Пасивний режим.
    pub passive: bool,
    /// Сховище секретів відкритого профілю.
    pub vault: VaultInfo,
}

/// Зустріч.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct Meeting {
    /// Коли закінчилася, секунди Unix.
    pub at: u64,
    /// Цей вузол почав зустріч.
    pub initiator: bool,
    /// Обмін завершено повністю.
    pub completed: bool,
    /// Скільки повідомлень отримано.
    pub received: u64,
    /// Скільки власних підтверджено ACK.
    pub acked: u64,
}

/// Співрозмовник, якого зараз бачить транспорт; без `ephemeral_id` і адрес.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct Peer {
    /// Транспорт.
    pub transport_id: u16,
    /// Відколи видно, секунди Unix.
    pub since: u64,
    /// Остання зустріч.
    pub last_meeting: Option<Meeting>,
    /// Видно, але правило «лише своя підмережа» не дозволяє з'єднання з жодною його адресою (ADR-0088).
    pub outside: bool,
}

/// Чому не вдалося з'єднатися: для діагностики, без адрес.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum FailureReason {
    /// Жодна адреса не відповіла вчасно.
    TimedOut,
    /// Співрозмовник чи мережа відмовили.
    Refused,
    /// Відкинуто правилом «лише своя підмережа».
    OutsideSubnet,
    /// Немає придатної адреси.
    NoAddress,
    /// Інша причина.
    Other,
}

impl From<qrier_core::run::ConnectFailure> for FailureReason {
    fn from(reason: qrier_core::run::ConnectFailure) -> Self {
        use qrier_core::run::ConnectFailure;
        match reason {
            ConnectFailure::TimedOut => Self::TimedOut,
            ConnectFailure::Refused => Self::Refused,
            ConnectFailure::OutsideSubnet => Self::OutsideSubnet,
            ConnectFailure::NoAddress => Self::NoAddress,
            ConnectFailure::Other => Self::Other,
        }
    }
}

/// Адреса інтерфейсу Wi-Fi з довжиною префікса — з `LinkProperties.linkAddresses` (ADR-0088, ревізія 2).
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct LocalAddress {
    /// Адреса текстом (`LinkAddress.address.hostAddress`); суфікс `%інтерфейс` дозволено.
    pub address: String,
    /// Довжина префікса.
    pub prefix_length: u8,
}

/// «Вузли поруч».
#[derive(Clone, Debug, Default, PartialEq, Eq, uniffi::Record)]
pub struct Nearby {
    /// Ті, кого видно зараз.
    pub peers: Vec<Peer>,
    /// Нещодавні зустрічі з тими, хто вже зник.
    pub recent: Vec<Meeting>,
    /// Скільки з'єднань не вдалося.
    pub connect_failures: u32,
    /// Причина останньої невдачі.
    pub last_failure: Option<FailureReason>,
    /// Скільки великих bundle чекає кращого лінка.
    pub large_deferred: u32,
}
