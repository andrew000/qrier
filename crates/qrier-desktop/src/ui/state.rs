//! Стан інтерфейсу, повідомлення й `update` (ADR-0084). Функція чиста: не знає вікна, `iced::Task` і
//! годинника. Час приходить повідомленнями [`Message::Tick`] і [`Message::Activity`], а побічні дії
//! повертаються переліком [`Effect`], який виконує тонкий адаптер (`crate::ui::run`). Тож уся поведінка
//! екранів перевіряється звичайними тестами без вікна.

use std::time::{Duration, Instant};

use qrier_core::{ProfileSize, SlotKind, Zeroizing};

use crate::dto;
use crate::strings;
use crate::ui::format;

/// Скільки утримувати кнопку знищення (захист від випадкового натискання, не межа безпеки).
pub const HOLD: Duration = Duration::from_secs(2);
/// Скільки чекати після відкриття профілю, перш ніж вважати, що mDNS заблоковано: власний анонс у пробі
/// на Windows-хості приходив за 0,8–7,7 с (`docs/pr-ui-iced.md`), тож із запасом.
pub const DISCOVERY_GRACE: Duration = Duration::from_secs(20);
/// Варіанти автоблокування, хвилин; 0 — вимкнено (відповідь власника 8).
pub const AUTOLOCK_MINUTES: [u32; 4] = [0, 5, 15, 60];
/// Розміри профілю з переліку ADR-0025.
pub const SIZES: [ProfileSize; 5] = [
    ProfileSize::M256,
    ProfileSize::M512,
    ProfileSize::G1,
    ProfileSize::G2,
    ProfileSize::G4,
];

/// Розмір профілю, МіБ.
#[must_use]
pub const fn size_mib(size: ProfileSize) -> u64 {
    match size {
        ProfileSize::M256 => 256,
        ProfileSize::M512 => 512,
        ProfileSize::G1 => 1024,
        ProfileSize::G2 => 2048,
        ProfileSize::G4 => 4096,
    }
}

/// PIN на шляху до ядра. `Debug` не показує вмісту; пам'ять занулюється при знищенні.
pub struct Pin(Zeroizing<String>);

impl Pin {
    /// Рядок у [`Zeroizing`] для `crate::app`.
    #[must_use]
    pub fn into_inner(self) -> Zeroizing<String> {
        self.0
    }
}

impl core::fmt::Debug for Pin {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Pin(…)")
    }
}

// Порівнюються два щойно введені PIN між собою (створення, новий PIN), а не з секретом профілю.
impl PartialEq for Pin {
    fn eq(&self, other: &Self) -> bool {
        *self.0 == *other.0
    }
}

/// Бере PIN із поля й лишає поле порожнім.
fn take(field: &mut Zeroizing<String>) -> Pin {
    Pin(core::mem::take(field))
}

/// Тема.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ThemeChoice {
    /// Світла.
    Light,
    /// Темна.
    Dark,
}

/// Що показує права панель головного вікна.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pane {
    /// Розмова з вибраним контактом (або запрошення вибрати).
    Chat,
    /// Власна картка й додавання контакта.
    Card,
    /// Налаштування.
    Settings,
    /// Вузли поруч.
    Nearby,
    /// Перелік запитів від незнайомих (ADR-0085).
    Requests,
    /// Один запит від незнайомого.
    Request,
    /// Довідка «Відповідальність людини» (ADR-0098).
    Responsibility,
}

/// Що підтверджує утримання кнопки 2 с.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HoldTarget {
    /// Знищити все на пристрої.
    Wipe,
    /// Замінити другий профіль (ADR-0098).
    ReplaceSecond,
    /// Видалити вибраний контакт (ADR-0105).
    DeleteContact,
}

/// Поле PIN.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PinField {
    /// Створення: PIN.
    CreatePin,
    /// Створення: повтор.
    CreateRepeat,
    /// Розблокування.
    Unlock,
    /// Додатковий PIN: ваш PIN.
    Normal,
    /// Додатковий PIN: новий.
    New,
    /// Додатковий PIN: повтор нового.
    Repeat,
    /// Змінити PIN: поточний (ADR-0101).
    ChangeCurrent,
    /// Змінити PIN: новий.
    ChangeNew,
    /// Змінити PIN: повтор нового.
    ChangeRepeat,
}

/// Повідомлення інтерфейсу. `Debug` навмисно немає: [`Message::Pin`] несе введений PIN.
#[derive(Clone)]
pub enum Message {
    /// Такт годинника: автоблокування, утримання, поступ.
    Tick(Instant),
    /// Дія користувача (миша, клавіатура): скидає відлік автоблокування.
    Activity(Instant),
    /// Користувач закриває вікно.
    CloseRequested,
    /// Подія ядра.
    Core(dto::Event),
    /// Чи чув транспорт mDNS (`None` — профіль не відкрито або ознаки немає).
    Discovery(Option<bool>),
    /// Поступ створення профілю: записано, усього.
    CreateProgress(u64, u64),
    /// Ввід у поле PIN.
    Pin(PinField, String),
    /// Розмір нового профілю.
    CreateSize(ProfileSize),
    /// Згода на запасний файл секретів.
    CreateConsent(bool),
    /// Створити профіль.
    SubmitCreate,
    /// Розблокувати.
    SubmitUnlock,
    /// Відкрити розмову.
    Select(String),
    /// Відкрити запит від незнайомого.
    SelectRequest(String),
    /// Прийняти відкритий запит.
    AcceptRequest,
    /// Відхилити відкритий запит: спершу підтвердження.
    DeclineRequest,
    /// Підтвердити відхилення.
    ConfirmDecline,
    /// Не відхиляти.
    CancelDecline,
    /// Відкрити панель.
    Open(Pane),
    /// Текст повідомлення.
    Draft(String),
    /// Надіслати текст.
    SendDraft,
    /// Строк дії картки.
    CardDays(u64),
    /// Зберегти власну картку.
    ExportCard,
    /// Відкрити файл картки.
    ImportCard,
    /// Мітка нового контакта.
    PreviewLabel(String),
    /// Відбиток звірено.
    PreviewVerified(bool),
    /// Обмін взаємний.
    PreviewMutual(bool),
    /// Додати контакт із картки.
    ConfirmAdd,
    /// Не додавати.
    CancelAdd,
    /// Почати редагування мітки вибраного контакта.
    EditLabel,
    /// Текст мітки.
    LabelInput(String),
    /// Зберегти мітку.
    SaveLabel,
    /// Скасувати редагування.
    CancelLabel,
    /// Позначка «відбиток звірено» для вибраного контакта.
    MarkVerified,
    /// Відкрити підтвердження видалення вибраного контакта (ADR-0105).
    AskDeleteContact,
    /// Не видаляти.
    CancelDeleteContact,
    /// Пасивний режим.
    SetPassive(bool),
    /// Заблокувати зараз.
    LockNow,
    /// Автоблокування, хвилин.
    Autolock(u32),
    /// Вид додаткового PIN.
    PinKind(SlotKind),
    /// Додати PIN.
    SubmitAddPin,
    /// Кнопку з утриманням натиснуто.
    HoldPress(HoldTarget),
    /// Кнопку з утриманням відпущено або курсор вийшов.
    HoldRelease,
    /// Тема.
    Theme(ThemeChoice),
    /// Закрити банер.
    DismissBanner,
    /// Закрити підказку про брандмауер.
    DismissFirewall,
    /// Розгорнути чи згорнути кроки підказки про брандмауер.
    ToggleFirewallDetails,
    /// Відповідь: стан застосунку.
    StateLoaded(dto::State),
    /// Відповідь: створення або розблокування.
    Opened(Result<(), dto::Failure>),
    /// Відповідь: блокування.
    Locked(Result<(), dto::Failure>),
    /// Відповідь: знищення.
    Nuked(Result<(), dto::Failure>),
    /// Відповідь: додатковий PIN.
    PinAdded(SlotKind, Result<(), dto::Failure>),
    /// Змінити PIN відкритого профілю (ADR-0101).
    SubmitChangePin,
    /// PIN змінено.
    PinChanged(Result<(), dto::Failure>),
    /// Відповідь: контакти.
    Contacts(Result<Vec<dto::Contact>, dto::Failure>),
    /// Відповідь: запити від незнайомих.
    Requests(Result<Vec<dto::Request>, dto::Failure>),
    /// Відповідь: запит прийнято.
    RequestAccepted(String, Result<(), dto::Failure>),
    /// Відповідь: запит відхилено.
    RequestDeclined(String, Result<(), dto::Failure>),
    /// Відповідь: контакт видалено.
    ContactDeleted(String, Result<(), dto::Failure>),
    /// Відповідь: власний відбиток.
    Mine(Result<Vec<String>, dto::Failure>),
    /// Відповідь: відбиток відкритого запиту (порожній — людина відкрила інший).
    RequestFingerprint(String, Result<Vec<String>, dto::Failure>),
    /// Відповідь: розмова з контактом.
    Conversation(String, Result<Vec<dto::HistoryEntry>, dto::Failure>),
    /// Відповідь: надіслано контакту.
    Sent(String, Result<dto::Sent, dto::Failure>),
    /// Відповідь: картку збережено (`false` — діалог скасовано).
    CardSaved(u64, Result<bool, dto::Failure>),
    /// Відповідь: картку відкрито (`None` — діалог скасовано).
    CardPicked(Result<Option<dto::CardPreview>, dto::Failure>),
    /// Відповідь: контакт додано.
    ContactAdded(Result<String, dto::Failure>),
    /// Відповідь: мітку, позначку або режим змінено.
    Updated(Result<(), dto::Failure>),
    /// Відповідь: заповнення й налаштування.
    Status(Result<dto::Status, dto::Failure>),
    /// Відповідь: знімок «вузлів поруч».
    Nearby(dto::Nearby),
}

/// Побічна дія для адаптера.
#[derive(Debug)]
#[cfg_attr(test, derive(PartialEq))]
pub enum Effect {
    /// Перечитати стан застосунку.
    LoadState,
    /// Створити профіль.
    Create {
        /// PIN.
        pin: Pin,
        /// Розмір.
        size: ProfileSize,
        /// Згода на запасний файл секретів.
        insecure: bool,
    },
    /// Розблокувати.
    Unlock(Pin),
    /// Заблокувати.
    Lock,
    /// Знищити профіль.
    Nuke,
    /// Додати PIN примусу чи стирання.
    AddPin {
        /// Вид.
        kind: SlotKind,
        /// Звичайний PIN.
        normal: Pin,
        /// Новий.
        new: Pin,
    },
    /// Змінити PIN відкритого профілю (ADR-0101).
    ChangePin {
        /// Поточний PIN.
        current: Pin,
        /// Новий.
        new: Pin,
    },
    /// Зберегти власну картку у файл (діалог ОС).
    ExportCard(u64),
    /// Відкрити файл картки (діалог ОС).
    PickCard,
    /// Додати контакт.
    AddContact {
        /// Токен картки.
        token: u64,
        /// Взаємно.
        mutual: bool,
        /// Мітка.
        label: String,
    },
    /// Перечитати контакти.
    LoadContacts,
    /// Перечитати запити.
    LoadRequests,
    /// Прочитати повідомлення запиту.
    LoadRequestConversation(String),
    /// Відбиток відкритого запиту: зі сховища або порахувати (ADR-0075).
    LoadRequestFingerprint(String),
    /// Прийняти запит.
    AcceptRequest(String),
    /// Відхилити запит.
    DeclineRequest(String),
    /// Видалити контакт (ADR-0105).
    DeleteContact(String),
    /// Прочитати власний відбиток.
    LoadMine,
    /// Перечитати розмову.
    LoadConversation(String),
    /// Надіслати.
    Send {
        /// Кому, hex.
        node: String,
        /// Текст.
        text: String,
    },
    /// Мітка контакта.
    SetLabel {
        /// Кому, hex.
        node: String,
        /// Мітка.
        label: String,
    },
    /// Позначка «звірено».
    Verify(String),
    /// Пасивний режим.
    SetPresence(bool),
    /// Перечитати заповнення й налаштування.
    LoadStatus,
    /// Перечитати «вузли поруч».
    LoadNearby,
    /// Заблокувати профіль і закрити застосунок.
    Exit,
    /// Перевести фокус клавіатури в поле PIN (екран створення чи розблокування, відмова PIN).
    Focus(PinField),
}

/// Екран створення профілю.
#[derive(Debug)]
pub struct Create {
    /// PIN.
    pub pin: Zeroizing<String>,
    /// Повтор.
    pub repeat: Zeroizing<String>,
    /// Розмір.
    pub size: ProfileSize,
    /// Згода на запасний файл.
    pub consent: bool,
    /// Іде створення.
    pub busy: bool,
    /// Поступ запису: записано, усього.
    pub progress: Option<(u64, u64)>,
    /// Помилка.
    pub error: Option<String>,
}

impl Default for Create {
    fn default() -> Self {
        Self {
            pin: Zeroizing::default(),
            repeat: Zeroizing::default(),
            size: ProfileSize::G2,
            consent: false,
            busy: false,
            progress: None,
            error: None,
        }
    }
}

/// Екран розблокування.
#[derive(Debug, Default)]
pub struct Unlock {
    /// PIN.
    pub pin: Zeroizing<String>,
    /// Іде відкриття.
    pub busy: bool,
    /// Помилка.
    pub error: Option<String>,
}

/// Нова картка перед додаванням.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Preview {
    /// Що прочитано з файлу.
    pub card: dto::CardPreview,
    /// Мітка.
    pub label: String,
    /// Звірено вголос.
    pub verified: bool,
    /// Обмін взаємний.
    pub mutual: bool,
}

/// Головне вікно відкритого профілю.
#[derive(Debug)]
pub struct Main {
    /// Контакти.
    pub contacts: Vec<dto::Contact>,
    /// Запити від незнайомих.
    pub requests: Vec<dto::Request>,
    /// Відкрито підтвердження відхилення запиту.
    pub declining: bool,
    /// Прийняття чи відхилення запиту триває.
    pub deciding: bool,
    /// Власний відбиток.
    pub mine: Vec<String>,
    /// Вибраний контакт, hex.
    pub selected: Option<String>,
    /// Права панель.
    pub pane: Pane,
    /// Розмова з вибраним.
    pub history: Vec<dto::HistoryEntry>,
    /// Текст, що набирається.
    pub draft: String,
    /// Надсилання триває.
    pub sending: bool,
    /// Строк дії власної картки.
    pub card_days: u64,
    /// Нова картка.
    pub preview: Option<Preview>,
    /// Редагована мітка вибраного контакта.
    pub editing_label: Option<String>,
    /// Відкрито підтвердження видалення вибраного контакта.
    pub deleting: bool,
    /// Заповнення й налаштування.
    pub status: Option<dto::Status>,
    /// «Вузли поруч».
    pub nearby: dto::Nearby,
    /// Вид додаткового PIN.
    pub pin_kind: SlotKind,
    /// Звичайний PIN для додавання.
    pub normal_pin: Zeroizing<String>,
    /// Новий PIN.
    pub new_pin: Zeroizing<String>,
    /// Повтор нового.
    pub repeat_pin: Zeroizing<String>,
    /// Додавання PIN триває.
    pub adding_pin: bool,
    /// Змінити PIN: поточний (ADR-0101).
    pub change_current: Zeroizing<String>,
    /// Змінити PIN: новий.
    pub change_new: Zeroizing<String>,
    /// Змінити PIN: повтор нового.
    pub change_repeat: Zeroizing<String>,
    /// Зміна PIN триває.
    pub changing_pin: bool,
    /// Повідомлення про успіх.
    pub notice: Option<String>,
    /// Помилка.
    pub error: Option<String>,
}

impl Default for Main {
    fn default() -> Self {
        Self {
            contacts: Vec::new(),
            requests: Vec::new(),
            declining: false,
            deciding: false,
            mine: Vec::new(),
            selected: None,
            pane: Pane::Chat,
            history: Vec::new(),
            draft: String::new(),
            sending: false,
            card_days: 30,
            preview: None,
            editing_label: None,
            deleting: false,
            status: None,
            nearby: dto::Nearby::default(),
            pin_kind: SlotKind::Profile,
            normal_pin: Zeroizing::default(),
            new_pin: Zeroizing::default(),
            repeat_pin: Zeroizing::default(),
            adding_pin: false,
            change_current: Zeroizing::default(),
            change_new: Zeroizing::default(),
            change_repeat: Zeroizing::default(),
            changing_pin: false,
            notice: None,
            error: None,
        }
    }
}

/// Увесь стан інтерфейсу.
#[derive(Debug)]
pub struct Ui {
    now: Instant,
    /// Тема.
    pub theme: ThemeChoice,
    /// Стан застосунку; `None` — ще читається.
    pub info: Option<dto::State>,
    /// Екран створення.
    pub create: Create,
    /// Екран розблокування.
    pub unlock: Unlock,
    /// Головне вікно.
    pub main: Main,
    /// Автоблокування, хвилин; 0 — вимкнено. Не зберігається: після блокування знову вимкнене.
    pub autolock: u32,
    last_activity: Instant,
    /// Блокування вже запитано (автоблокування, зупинка вузла, вихід): не повторювати.
    locking: bool,
    /// Початок утримання: перший такт після натискання. Час натискання не береться з `now`: між тактами
    /// він застарілий аж на секунду, і утримання вийшло б коротшим за 2 с.
    hold: Option<Instant>,
    /// Кнопку натиснуто, відлік почнеться з наступного такту.
    hold_pending: bool,
    hold_fired: bool,
    /// Яку кнопку утримують.
    hold_target: HoldTarget,
    unlocked_at: Option<Instant>,
    /// Банер: заповнення або зупинка вузла.
    pub banner: Option<String>,
    /// Підказка «брандмауер блокує пошук».
    pub firewall: bool,
    /// Кроки підказки розгорнуто.
    pub firewall_details: bool,
    firewall_dismissed: bool,
}

impl Ui {
    /// Початковий стан і перша дія: прочитати стан застосунку.
    #[must_use]
    pub fn new(now: Instant, theme: ThemeChoice) -> (Self, Vec<Effect>) {
        let ui = Self {
            now,
            theme,
            info: None,
            create: Create::default(),
            unlock: Unlock::default(),
            main: Main::default(),
            autolock: 0,
            last_activity: now,
            locking: false,
            hold: None,
            hold_pending: false,
            hold_fired: false,
            hold_target: HoldTarget::Wipe,
            unlocked_at: None,
            banner: None,
            firewall: false,
            firewall_details: false,
            firewall_dismissed: false,
        };
        (ui, vec![Effect::LoadState])
    }

    /// Профіль відкрито.
    #[must_use]
    pub fn unlocked(&self) -> bool {
        self.info
            .as_ref()
            .is_some_and(|info| info.phase == dto::Phase::Unlocked)
    }

    /// Найбільший текст, байтів.
    #[must_use]
    pub fn max_text_bytes(&self) -> usize {
        self.info.as_ref().map_or(0, |info| info.max_text_bytes)
    }

    /// Текст можна надіслати: не порожній, у межі, вибрано контакт (не запит), надсилання не триває.
    #[must_use]
    pub fn can_send(&self) -> bool {
        let draft = &self.main.draft;
        self.main.pane == Pane::Chat
            && self.selected_contact().is_some()
            && !self.main.sending
            && !draft.trim().is_empty()
            && draft.len() <= self.max_text_bytes()
    }

    /// Частка утримання кнопки `target` від 0 до 1.
    #[must_use]
    pub fn hold_progress(&self, target: HoldTarget) -> f32 {
        if self.hold_target != target {
            return 0.0;
        }
        if self.hold_fired {
            return 1.0;
        }
        self.hold.map_or(0.0, |started| {
            (self.now.saturating_duration_since(started).as_secs_f32() / HOLD.as_secs_f32())
                .min(1.0)
        })
    }

    /// Як часто потрібен такт: часто, коли щось рухається на екрані.
    #[must_use]
    pub fn tick_every(&self) -> Duration {
        if self.hold.is_some() || self.hold_pending || self.create.busy {
            Duration::from_millis(50)
        } else {
            Duration::from_secs(1)
        }
    }

    /// Вибраний контакт.
    #[must_use]
    pub fn selected_contact(&self) -> Option<&dto::Contact> {
        let selected = self.main.selected.as_ref()?;
        self.main.contacts.iter().find(|c| &c.node_id == selected)
    }

    /// Відкритий запит (панель «Запит»).
    #[must_use]
    pub fn selected_request(&self) -> Option<&dto::Request> {
        if self.main.pane != Pane::Request {
            return None;
        }
        let selected = self.main.selected.as_ref()?;
        self.main.requests.iter().find(|r| &r.node_id == selected)
    }

    /// Пасивний режим (з `status`); `None` — ще невідомо.
    fn passive(&self) -> Option<bool> {
        self.main.status.as_ref().map(|status| status.passive)
    }

    /// Обробляє повідомлення; повертає побічні дії.
    pub fn update(&mut self, message: Message) -> Vec<Effect> {
        match message {
            Message::Tick(now) => self.tick(now),
            Message::Activity(now) => {
                self.now = now;
                self.last_activity = now;
                Vec::new()
            }
            Message::CloseRequested => vec![Effect::Exit],
            Message::Core(event) => self.on_core(event),
            Message::Discovery(heard) => {
                self.on_discovery(heard);
                Vec::new()
            }
            Message::CreateProgress(done, total) => {
                if self.create.busy {
                    self.create.progress = Some((done, total));
                }
                Vec::new()
            }
            Message::Pin(field, text) => {
                let slot = match field {
                    PinField::CreatePin => &mut self.create.pin,
                    PinField::CreateRepeat => &mut self.create.repeat,
                    PinField::Unlock => &mut self.unlock.pin,
                    PinField::Normal => &mut self.main.normal_pin,
                    PinField::New => &mut self.main.new_pin,
                    PinField::Repeat => &mut self.main.repeat_pin,
                    PinField::ChangeCurrent => &mut self.main.change_current,
                    PinField::ChangeNew => &mut self.main.change_new,
                    PinField::ChangeRepeat => &mut self.main.change_repeat,
                };
                // Попередній рядок занулюється, коли `Zeroizing` знищується.
                *slot = Zeroizing::new(text);
                Vec::new()
            }
            Message::CreateSize(size) => {
                self.create.size = size;
                Vec::new()
            }
            Message::CreateConsent(consent) => {
                self.create.consent = consent;
                Vec::new()
            }
            Message::SubmitCreate => self.submit_create(),
            Message::SubmitUnlock => {
                if self.unlock.busy {
                    return Vec::new();
                }
                self.unlock.busy = true;
                self.unlock.error = None;
                vec![Effect::Unlock(take(&mut self.unlock.pin))]
            }
            Message::Opened(result) => {
                self.create.busy = false;
                self.unlock.busy = false;
                match result {
                    Ok(()) => vec![Effect::LoadState],
                    Err(failure) => {
                        let error = Some(failure.message);
                        if self.info.as_ref().map(|info| info.phase) == Some(dto::Phase::NoProfile)
                        {
                            self.create.error = error;
                            Vec::new()
                        } else {
                            self.unlock.error = error;
                            vec![Effect::Focus(PinField::Unlock)]
                        }
                    }
                }
            }
            Message::StateLoaded(info) => self.on_state(info),
            Message::Select(node) => self.select(node),
            Message::SelectRequest(node) => self.select_request(node),
            Message::AcceptRequest => match self.selected_request() {
                Some(request) if !self.main.deciding => {
                    let node = request.node_id.clone();
                    self.main.deciding = true;
                    self.main.error = None;
                    vec![Effect::AcceptRequest(node)]
                }
                _ => Vec::new(),
            },
            Message::DeclineRequest => {
                if self.selected_request().is_some() && !self.main.deciding {
                    self.main.declining = true;
                }
                Vec::new()
            }
            Message::CancelDecline => {
                self.main.declining = false;
                Vec::new()
            }
            Message::ConfirmDecline => match self.selected_request() {
                Some(request) if self.main.declining && !self.main.deciding => {
                    let node = request.node_id.clone();
                    self.main.deciding = true;
                    self.main.error = None;
                    vec![Effect::DeclineRequest(node)]
                }
                _ => Vec::new(),
            },
            Message::RequestAccepted(node, result) => {
                self.main.deciding = false;
                match result {
                    Ok(()) => {
                        let mut effects = vec![Effect::LoadContacts, Effect::LoadRequests];
                        effects.extend(self.select(node));
                        effects
                    }
                    Err(failure) => self.fail(failure),
                }
            }
            Message::AskDeleteContact => {
                if self.selected_contact().is_some() {
                    self.main.deleting = true;
                    self.main.editing_label = None;
                }
                Vec::new()
            }
            Message::CancelDeleteContact => {
                self.main.deleting = false;
                self.reset_hold(HoldTarget::DeleteContact);
                Vec::new()
            }
            Message::ContactDeleted(node, result) => {
                self.main.deleting = false;
                self.reset_hold(HoldTarget::DeleteContact);
                match result {
                    Ok(()) => {
                        if self.main.selected.as_ref() == Some(&node) {
                            self.main.selected = None;
                            self.main.history.clear();
                        }
                        vec![Effect::LoadContacts, Effect::LoadRequests]
                    }
                    Err(failure) => self.fail(failure),
                }
            }
            Message::RequestDeclined(node, result) => {
                self.main.deciding = false;
                self.main.declining = false;
                match result {
                    Ok(()) => {
                        // Після відхилення — назад до переліку запитів.
                        if self.main.selected.as_ref() == Some(&node) {
                            self.main.selected = None;
                            self.main.history.clear();
                            self.main.pane = Pane::Requests;
                        }
                        vec![Effect::LoadRequests]
                    }
                    Err(failure) => self.fail(failure),
                }
            }
            Message::Open(pane) => {
                self.main.pane = pane;
                self.main.editing_label = None;
                self.main.notice = None;
                self.main.error = None;
                self.main.declining = false;
                self.main.deleting = false;
                if pane != Pane::Chat {
                    self.main.selected = None;
                }
                match pane {
                    Pane::Chat | Pane::Request | Pane::Responsibility => Vec::new(),
                    Pane::Requests => vec![Effect::LoadRequests],
                    Pane::Card => vec![Effect::LoadMine],
                    Pane::Settings => vec![Effect::LoadStatus],
                    Pane::Nearby => vec![Effect::LoadNearby],
                }
            }
            Message::Draft(text) => {
                self.main.draft = text;
                Vec::new()
            }
            Message::SendDraft => {
                if !self.can_send() {
                    return Vec::new();
                }
                let Some(node) = self.main.selected.clone() else {
                    return Vec::new();
                };
                self.main.sending = true;
                self.main.error = None;
                vec![Effect::Send {
                    node,
                    text: self.main.draft.clone(),
                }]
            }
            Message::Sent(node, result) => {
                self.main.sending = false;
                match result {
                    Ok(_) => {
                        self.main.draft.clear();
                        if self.main.selected.as_ref() == Some(&node) {
                            vec![Effect::LoadConversation(node)]
                        } else {
                            Vec::new()
                        }
                    }
                    Err(failure) => self.fail(failure),
                }
            }
            Message::Conversation(node, result) => match result {
                Ok(history) => {
                    if self.main.selected.as_ref() == Some(&node) {
                        self.main.history = history;
                    }
                    Vec::new()
                }
                Err(failure) => self.fail(failure),
            },
            Message::CardDays(days) => {
                self.main.card_days = days;
                Vec::new()
            }
            Message::ExportCard => {
                self.main.notice = None;
                self.main.error = None;
                vec![Effect::ExportCard(self.main.card_days)]
            }
            Message::CardSaved(days, result) => match result {
                Ok(true) => {
                    self.main.notice = Some(strings::card_saved(days));
                    Vec::new()
                }
                Ok(false) => Vec::new(),
                Err(failure) => self.fail(failure),
            },
            Message::ImportCard => {
                self.main.notice = None;
                self.main.error = None;
                vec![Effect::PickCard]
            }
            Message::CardPicked(result) => match result {
                Ok(Some(card)) => {
                    self.main.preview = Some(Preview {
                        card,
                        label: String::new(),
                        verified: false,
                        mutual: false,
                    });
                    self.main.pane = Pane::Card;
                    self.main.selected = None;
                    Vec::new()
                }
                Ok(None) => Vec::new(),
                Err(failure) => self.fail(failure),
            },
            Message::PreviewLabel(label) => {
                if let Some(preview) = &mut self.main.preview {
                    preview.label = label;
                }
                Vec::new()
            }
            Message::PreviewVerified(verified) => {
                if let Some(preview) = &mut self.main.preview {
                    preview.verified = verified;
                }
                Vec::new()
            }
            Message::PreviewMutual(mutual) => {
                if let Some(preview) = &mut self.main.preview {
                    preview.mutual = mutual;
                }
                Vec::new()
            }
            // Без звірки слів картка не додається (рішення власника 2026-11-25, ADR-0102).
            Message::ConfirmAdd => match &self.main.preview {
                Some(preview) if !preview.card.expired && preview.verified => {
                    self.main.error = None;
                    vec![Effect::AddContact {
                        token: preview.card.token,
                        mutual: preview.mutual,
                        label: preview.label.clone(),
                    }]
                }
                _ => Vec::new(),
            },
            Message::CancelAdd => {
                self.main.preview = None;
                Vec::new()
            }
            Message::ContactAdded(result) => match result {
                Ok(node) => {
                    self.main.preview = None;
                    // Картка робить запит цього вузла звичайним контактом і знімає відхилення.
                    let mut effects = vec![Effect::LoadContacts, Effect::LoadRequests];
                    effects.extend(self.select(node));
                    effects
                }
                Err(failure) => self.fail(failure),
            },
            Message::EditLabel => {
                let label = self
                    .selected_contact()
                    .map(|contact| contact.label.clone().unwrap_or_default());
                self.main.editing_label = label;
                Vec::new()
            }
            Message::LabelInput(label) => {
                if self.main.editing_label.is_some() {
                    self.main.editing_label = Some(label);
                }
                Vec::new()
            }
            Message::SaveLabel => match (&self.main.selected, &self.main.editing_label) {
                (Some(node), Some(label)) => vec![Effect::SetLabel {
                    node: node.clone(),
                    label: label.clone(),
                }],
                _ => Vec::new(),
            },
            Message::CancelLabel => {
                self.main.editing_label = None;
                Vec::new()
            }
            Message::MarkVerified => self
                .main
                .selected
                .clone()
                .map(Effect::Verify)
                .into_iter()
                .collect(),
            Message::Updated(result) => match result {
                Ok(()) => {
                    self.main.editing_label = None;
                    vec![Effect::LoadContacts, Effect::LoadStatus]
                }
                Err(failure) => self.fail(failure),
            },
            Message::SetPassive(passive) => {
                self.main.error = None;
                vec![Effect::SetPresence(passive)]
            }
            Message::LockNow => self.lock(),
            Message::Locked(_) | Message::Nuked(Ok(())) => {
                self.hold = None;
                self.hold_pending = false;
                self.hold_fired = false;
                vec![Effect::LoadState]
            }
            Message::Nuked(Err(failure)) => {
                self.hold = None;
                self.hold_pending = false;
                self.hold_fired = false;
                let mut effects = self.fail(failure);
                effects.push(Effect::LoadState);
                effects
            }
            Message::Autolock(minutes) => {
                self.autolock = minutes;
                self.last_activity = self.now;
                Vec::new()
            }
            Message::PinKind(kind) => {
                self.main.pin_kind = kind;
                Vec::new()
            }
            Message::SubmitAddPin => self.submit_add_pin(),
            Message::SubmitChangePin => self.submit_change_pin(),
            Message::PinChanged(result) => {
                self.main.changing_pin = false;
                match result {
                    Ok(()) => {
                        self.main.notice = Some(strings::PIN_CHANGED.to_owned());
                        Vec::new()
                    }
                    Err(failure) => self.fail(failure),
                }
            }
            Message::PinAdded(kind, result) => {
                self.main.adding_pin = false;
                self.reset_hold(HoldTarget::ReplaceSecond);
                match result {
                    Ok(()) => {
                        self.main.notice = Some(
                            if kind == SlotKind::Profile {
                                strings::SECOND_READY
                            } else {
                                strings::NUKE_SET
                            }
                            .to_owned(),
                        );
                        Vec::new()
                    }
                    Err(failure) => self.fail(failure),
                }
            }
            Message::HoldPress(target) => {
                if self.hold.is_none() && !self.hold_fired && !self.main.adding_pin {
                    self.hold_target = target;
                    self.hold_pending = true;
                }
                Vec::new()
            }
            Message::HoldRelease => {
                if !self.hold_fired {
                    self.hold = None;
                    self.hold_pending = false;
                }
                Vec::new()
            }
            Message::Theme(theme) => {
                self.theme = theme;
                Vec::new()
            }
            Message::DismissBanner => {
                self.banner = None;
                Vec::new()
            }
            Message::ToggleFirewallDetails => {
                self.firewall_details = !self.firewall_details;
                Vec::new()
            }
            Message::DismissFirewall => {
                self.firewall = false;
                self.firewall_dismissed = true;
                Vec::new()
            }
            Message::Contacts(result) => match result {
                Ok(contacts) => {
                    self.main.contacts = contacts;
                    Vec::new()
                }
                Err(failure) => self.fail(failure),
            },
            Message::Requests(result) => match result {
                Ok(requests) => {
                    self.main.requests = requests;
                    // Запит, що зник (прийнято, відхилено, додано картку), більше не відкритий: назад до
                    // переліку, а без запитів — до розмов.
                    if self.main.pane == Pane::Request && self.selected_request().is_none() {
                        self.main.pane = Pane::Requests;
                        self.main.declining = false;
                    }
                    if self.main.pane == Pane::Requests && self.main.requests.is_empty() {
                        self.main.pane = Pane::Chat;
                    }
                    Vec::new()
                }
                Err(failure) => self.fail(failure),
            },
            Message::RequestFingerprint(node, result) => match result {
                Ok(words) => {
                    if !words.is_empty()
                        && let Some(request) = self
                            .main
                            .requests
                            .iter_mut()
                            .find(|request| request.node_id == node)
                    {
                        request.fingerprint = words;
                    }
                    Vec::new()
                }
                Err(failure) => self.fail(failure),
            },
            Message::Mine(result) => match result {
                Ok(mine) => {
                    self.main.mine = mine;
                    Vec::new()
                }
                Err(failure) => self.fail(failure),
            },
            Message::Status(result) => match result {
                Ok(status) => {
                    self.main.status = Some(status);
                    if self.passive() == Some(true) {
                        self.firewall = false;
                    }
                    Vec::new()
                }
                Err(failure) => self.fail(failure),
            },
            Message::Nearby(nearby) => {
                self.main.nearby = nearby;
                Vec::new()
            }
        }
    }

    fn fail(&mut self, failure: dto::Failure) -> Vec<Effect> {
        // Відкритий профіль міг закритися (зупинка вузла): стан покаже правильний екран.
        let state = failure.code == "state";
        self.main.error = Some(failure.message);
        if state {
            vec![Effect::LoadState]
        } else {
            Vec::new()
        }
    }

    fn lock(&mut self) -> Vec<Effect> {
        if self.locking {
            return Vec::new();
        }
        self.locking = true;
        vec![Effect::Lock]
    }

    fn tick(&mut self, now: Instant) -> Vec<Effect> {
        self.now = now;
        let mut effects = Vec::new();
        if self.hold_pending {
            self.hold_pending = false;
            self.hold = Some(now);
        }
        if self
            .hold
            .is_some_and(|started| now.saturating_duration_since(started) >= HOLD)
            && !self.hold_fired
        {
            self.hold_fired = true;
            match self.hold_target {
                HoldTarget::Wipe => effects.push(Effect::Nuke),
                HoldTarget::DeleteContact => match self.selected_contact() {
                    Some(contact) if self.main.deleting => {
                        effects.push(Effect::DeleteContact(contact.node_id.clone()));
                    }
                    _ => self.reset_hold(HoldTarget::DeleteContact),
                },
                HoldTarget::ReplaceSecond => {
                    self.main.pin_kind = SlotKind::Profile;
                    let submitted = self.submit_add_pin();
                    if submitted.is_empty() {
                        // Нові PIN не збігаються: дії немає, кнопку можна утримувати знову.
                        self.reset_hold(HoldTarget::ReplaceSecond);
                    }
                    effects.extend(submitted);
                }
            }
        }
        let idle = now.saturating_duration_since(self.last_activity);
        if self.unlocked()
            && self.autolock > 0
            && idle >= Duration::from_secs(u64::from(self.autolock) * 60)
        {
            effects.extend(self.lock());
        }
        effects
    }

    fn on_discovery(&mut self, heard: Option<bool>) {
        let waited = self
            .unlocked_at
            .is_some_and(|at| self.now.saturating_duration_since(at) >= DISCOVERY_GRACE);
        self.firewall = heard == Some(false)
            && waited
            && self.passive() == Some(false)
            && !self.firewall_dismissed;
    }

    fn on_core(&mut self, event: dto::Event) -> Vec<Effect> {
        match event {
            dto::Event::MessageReceived { from, .. } => {
                // Від незнайомого — це запит: перечитується й список запитів.
                let mut effects = vec![Effect::LoadContacts, Effect::LoadRequests];
                if self.main.selected.as_ref() == Some(&from) {
                    effects.push(if self.main.pane == Pane::Request {
                        Effect::LoadRequestConversation(from)
                    } else {
                        Effect::LoadConversation(from)
                    });
                }
                effects
            }
            dto::Event::StatusChanged { bundle_ids, status } => {
                for entry in &mut self.main.history {
                    if let dto::HistoryEntry::Sent {
                        bundle_id,
                        status: current,
                        ..
                    } = entry
                        && bundle_ids.contains(bundle_id)
                    {
                        *current = format::later_status(*current, status);
                    }
                }
                Vec::new()
            }
            dto::Event::NearbyChanged => vec![Effect::LoadNearby],
            dto::Event::StorageWarning { percent } => {
                self.banner = Some(strings::storage_warning(percent));
                Vec::new()
            }
            dto::Event::SpentCardTried => {
                self.banner = Some(strings::SPENT_CARD_TRIED.to_owned());
                Vec::new()
            }
            dto::Event::Stopped { message } => {
                self.banner = Some(message);
                self.lock()
            }
        }
    }

    fn on_state(&mut self, info: dto::State) -> Vec<Effect> {
        let was_unlocked = self.unlocked();
        let unlocked = info.phase == dto::Phase::Unlocked;
        let info_phase = info.phase;
        self.info = Some(info);
        self.locking = false;
        if !unlocked {
            self.main = Main::default();
            self.autolock = 0;
            self.unlocked_at = None;
            self.firewall = false;
            self.firewall_details = false;
            self.firewall_dismissed = false;
            self.hold = None;
            self.hold_pending = false;
            self.hold_fired = false;
            return vec![Effect::Focus(if info_phase == dto::Phase::NoProfile {
                PinField::CreatePin
            } else {
                PinField::Unlock
            })];
        }
        if was_unlocked {
            return Vec::new();
        }
        self.unlocked_at = Some(self.now);
        self.last_activity = self.now;
        vec![
            Effect::LoadContacts,
            Effect::LoadRequests,
            Effect::LoadMine,
            Effect::LoadStatus,
            Effect::LoadNearby,
        ]
    }

    fn select_request(&mut self, node: String) -> Vec<Effect> {
        self.main.pane = Pane::Request;
        self.main.editing_label = None;
        self.main.error = None;
        self.main.notice = None;
        self.main.declining = false;
        if self.main.selected.as_ref() != Some(&node) {
            self.main.history.clear();
            self.main.draft.clear();
        }
        self.main.selected = Some(node.clone());
        let mut effects = vec![Effect::LoadRequestConversation(node.clone())];
        if self
            .main
            .requests
            .iter()
            .any(|request| request.node_id == node && request.fingerprint.is_empty())
        {
            effects.push(Effect::LoadRequestFingerprint(node));
        }
        effects
    }

    fn select(&mut self, node: String) -> Vec<Effect> {
        self.main.pane = Pane::Chat;
        self.main.declining = false;
        self.main.deleting = false;
        self.main.editing_label = None;
        self.main.error = None;
        self.main.notice = None;
        if self.main.selected.as_ref() != Some(&node) {
            self.main.history.clear();
            self.main.draft.clear();
        }
        self.main.selected = Some(node.clone());
        vec![Effect::LoadConversation(node)]
    }

    fn submit_create(&mut self) -> Vec<Effect> {
        let Some(info) = &self.info else {
            return Vec::new();
        };
        if self.create.busy {
            return Vec::new();
        }
        let needs_file = info.keystore == dto::Keystore::Unavailable;
        let min = info.min_pin_len;
        let pin = take(&mut self.create.pin);
        let repeat = take(&mut self.create.repeat);
        self.create.error = None;
        if pin != repeat {
            self.create.error = Some(strings::PINS_DIFFER.to_owned());
            return Vec::new();
        }
        if pin.0.len() < min {
            self.create.error = Some(strings::short_pin(min));
            return Vec::new();
        }
        if needs_file && !self.create.consent {
            self.create.error = Some(strings::NEEDS_CONSENT.to_owned());
            return Vec::new();
        }
        self.create.busy = true;
        self.create.progress = None;
        vec![Effect::Create {
            pin,
            size: self.create.size,
            insecure: needs_file && self.create.consent,
        }]
    }

    /// Скидає утримання кнопки `target`, якщо утримують саме її.
    fn reset_hold(&mut self, target: HoldTarget) {
        if self.hold_target == target {
            self.hold = None;
            self.hold_pending = false;
            self.hold_fired = false;
        }
    }

    /// Змінити PIN (ADR-0101): поля затираються одразу, за будь-якого результату; нові PIN мають збігатися.
    fn submit_change_pin(&mut self) -> Vec<Effect> {
        if self.main.changing_pin || self.main.adding_pin {
            return Vec::new();
        }
        let current = take(&mut self.main.change_current);
        let new = take(&mut self.main.change_new);
        let repeat = take(&mut self.main.change_repeat);
        self.main.error = None;
        self.main.notice = None;
        if new != repeat {
            self.main.error = Some(strings::NEW_PINS_DIFFER.to_owned());
            return Vec::new();
        }
        self.main.changing_pin = true;
        vec![Effect::ChangePin { current, new }]
    }

    fn submit_add_pin(&mut self) -> Vec<Effect> {
        if self.main.adding_pin || self.main.changing_pin {
            return Vec::new();
        }
        let normal = take(&mut self.main.normal_pin);
        let new = take(&mut self.main.new_pin);
        let repeat = take(&mut self.main.repeat_pin);
        self.main.error = None;
        self.main.notice = None;
        if new != repeat {
            self.main.error = Some(strings::NEW_PINS_DIFFER.to_owned());
            return Vec::new();
        }
        self.main.adding_pin = true;
        vec![Effect::AddPin {
            kind: self.main.pin_kind,
            normal,
            new,
        }]
    }
}

#[cfg(test)]
#[path = "state_tests.rs"]
mod tests;
