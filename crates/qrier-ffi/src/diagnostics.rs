//! Журнал діагностики для екрана «Діагностика» (відповідь власника 14 до плану етапу 2, 7 до плану `ffi`).
//!
//! Кільце останніх [`RING`] записів у пам'яті Rust. Запис — час, вид і подробиці лише з чисел і назв:
//! транспорт, роль, наслідок зустрічі, лічильники, коди помилок. **Ніяких** `node_id`, `ephemeral_id`, адрес,
//! текстів повідомлень, імен файлів і текстів помилок (вони можуть містити шляхи). Кільце очищається на
//! блокуванні й знищенні.
//!
//! **Журнал між запусками** (доповнення власника до відповіді 7) — лише з фічею `debug-diagnostics`, яку
//! вмикає тільки debug-збірка застосунку: файл `diagnostics.log` у каталозі даних застосунку, ті самі
//! правила вмісту. Наявність файлу й означає, що вимикач увімкнено. Файл видаляється, коли вимикач
//! вимикають і коли профіль знищують. У release-бібліотеці цього коду немає взагалі: перевіряє
//! `tools/android-check-elf.sh` за символами UniFFI.

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Mutex, PoisonError};

use qrier_core::run::{CoreEvent, PeerWait, SyncRole};

/// Скільки записів тримає кільце.
pub const RING: usize = 500;

/// Вид запису.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum DiagnosticKind {
    /// Профіль відкрито, вузол запущено.
    Opened,
    /// Профіль заблоковано.
    Locked,
    /// Цикл вузла закінчився сам.
    Stopped,
    /// Команда життєвого циклу не вдалася; подробиці — код помилки.
    Failed,
    /// Транспорт побачив співрозмовника.
    PeerSeen,
    /// Співрозмовник зник.
    PeerGone,
    /// Співрозмовника видно, але зустріч не починається одразу, і чому (знахідка №26, ADR-0106).
    PeerWaiting,
    /// Зустріч закінчилася.
    MeetingFinished,
    /// З'єднання не вдалося.
    ConnectFailed,
    /// Співрозмовника видно, але він поза своєю підмережею (ADR-0088).
    PeerOutside,
    /// Великі bundle чекають кращого лінка.
    LargeDeferred,
    /// Файл бази майже заповнено.
    StorageWarning,
    /// Прийшло повідомлення.
    MessageReceived,
    /// Хтось написав за погашеною карткою.
    SpentCardTried,
    /// Власні повідомлення в кур'єрів.
    HandedOver,
    /// Власне повідомлення доставлено.
    Delivered,
    /// TTL власних повідомлень минув.
    Expired,
    /// Wi-Fi-транспорт за воротами (ADR-0097): запущено, зупинено, збій — лише коди.
    Wifi,
    /// Подія платформи від Kotlin ([`PlatformEvent`]).
    Platform,
}

/// Подія платформи для журналу (ADR-0097): стан мережі, дозволів і фонової служби. Лише вид — без адрес, назв
/// мереж і текстів системних помилок.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum PlatformEvent {
    /// З'явилася мережа Wi-Fi.
    WifiAvailable,
    /// Мережа Wi-Fi зникла.
    WifiLost,
    /// Дозвіл на локальну мережу дано.
    LocalNetworkGranted,
    /// Дозволу на локальну мережу немає.
    LocalNetworkDenied,
    /// MulticastLock узято.
    MulticastHeld,
    /// MulticastLock узяти не вдалося.
    MulticastFailed,
    /// Фонова служба стартувала.
    ServiceStarted,
    /// Фонова служба зупинилася.
    ServiceStopped,
    /// Система не дала стартувати фоновій службі.
    ServiceStartFailed,
    /// Система обмежує застосунок у фоні.
    BackgroundRestricted,
    /// Процес прив'язано до мережі Wi-Fi.
    ProcessBound,
    /// Прив'язати процес до мережі Wi-Fi не вдалося.
    ProcessBindFailed,
    /// Після відчинення воріт транспорт почув власний анонс.
    OwnAnnounceHeard,
    /// За 20 с після відчинення воріт транспорт не почув власного анонсу.
    OwnAnnounceNotHeard,
}

impl PlatformEvent {
    /// Текст запису журналу.
    #[must_use]
    pub const fn text(self) -> &'static str {
        match self {
            Self::WifiAvailable => "Wi-Fi є",
            Self::WifiLost => "Wi-Fi немає",
            Self::LocalNetworkGranted => "дозвіл на локальну мережу дано",
            Self::LocalNetworkDenied => "дозволу на локальну мережу немає",
            Self::MulticastHeld => "MulticastLock узято",
            Self::MulticastFailed => "MulticastLock не вдалося",
            Self::ServiceStarted => "служба стартувала",
            Self::ServiceStopped => "служба зупинилася",
            Self::ServiceStartFailed => "служба не стартувала",
            Self::BackgroundRestricted => "система обмежує у фоні",
            Self::ProcessBound => "процес прив'язано до Wi-Fi",
            Self::ProcessBindFailed => "прив'язати процес до Wi-Fi не вдалося",
            Self::OwnAnnounceHeard => "власний анонс почуто",
            Self::OwnAnnounceNotHeard => "власного анонсу не чути",
        }
    }
}

impl DiagnosticKind {
    #[cfg(any(feature = "debug-diagnostics", test))]
    const ALL: [Self; 19] = [
        Self::Opened,
        Self::Locked,
        Self::Stopped,
        Self::Failed,
        Self::PeerSeen,
        Self::PeerGone,
        Self::PeerWaiting,
        Self::MeetingFinished,
        Self::ConnectFailed,
        Self::PeerOutside,
        Self::LargeDeferred,
        Self::StorageWarning,
        Self::MessageReceived,
        Self::SpentCardTried,
        Self::HandedOver,
        Self::Delivered,
        Self::Expired,
        Self::Wifi,
        Self::Platform,
    ];

    /// Стала назва: для файлу журналу.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Opened => "opened",
            Self::Locked => "locked",
            Self::Stopped => "stopped",
            Self::Failed => "failed",
            Self::PeerSeen => "peerSeen",
            Self::PeerGone => "peerGone",
            Self::PeerWaiting => "peerWaiting",
            Self::MeetingFinished => "meetingFinished",
            Self::ConnectFailed => "connectFailed",
            Self::PeerOutside => "peerOutside",
            Self::LargeDeferred => "largeDeferred",
            Self::StorageWarning => "storageWarning",
            Self::MessageReceived => "messageReceived",
            Self::SpentCardTried => "spentCardTried",
            Self::HandedOver => "handedOver",
            Self::Delivered => "delivered",
            Self::Expired => "expired",
            Self::Wifi => "wifi",
            Self::Platform => "platform",
        }
    }

    #[cfg(any(feature = "debug-diagnostics", test))]
    fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.name() == name)
    }
}

/// Запис журналу.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct DiagnosticEntry {
    /// Час, секунди Unix.
    pub at: u64,
    /// Вид.
    pub kind: DiagnosticKind,
    /// Подробиці: лише числа, назви транспорту, ролі й наслідку, коди помилок.
    pub detail: String,
}

/// Номери сусідів у межах запуску (знахідка №26): «сусід 3» у журналі замість `ephemeral_id`. Номер видає перша поява
/// `ephemeral_id`, тож після ротації (раз на 15 хв) той самий вузол дістає новий номер; `node_id` номер не розкриває.
#[derive(Debug, Default)]
pub(crate) struct Neighbours(Mutex<BTreeMap<[u8; 16], u32>>);

impl Neighbours {
    /// Номер сусіда; новий `ephemeral_id` — наступний номер.
    pub(crate) fn number(&self, ephemeral: &[u8; 16]) -> u32 {
        let mut map = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let next = u32::try_from(map.len()).map_or(u32::MAX, |len| len.saturating_add(1));
        *map.entry(*ephemeral).or_insert(next)
    }

    fn clear(&self) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
    }
}

/// Причина очікування словами.
fn wait_words(reason: PeerWait) -> String {
    match reason {
        PeerWait::ByRule => "кличе сусід за правилом".to_owned(),
        PeerWait::Yielded => "поступився після зустрічних викликів, кличе сусід".to_owned(),
        PeerWait::Remeet { seconds } => format!("наступна зустріч через {seconds} с"),
    }
}

/// Запис із події ядра.
pub(crate) fn entry_of(event: &CoreEvent, at: u64, neighbours: &Neighbours) -> DiagnosticEntry {
    let (kind, detail) = match event {
        CoreEvent::PeerSeen {
            transport_id,
            ephemeral,
        } => (
            DiagnosticKind::PeerSeen,
            format!(
                "транспорт {transport_id}, сусід {}",
                neighbours.number(ephemeral)
            ),
        ),
        CoreEvent::PeerGone {
            transport_id,
            ephemeral,
        } => (
            DiagnosticKind::PeerGone,
            format!(
                "транспорт {transport_id}, сусід {}",
                neighbours.number(ephemeral)
            ),
        ),
        CoreEvent::PeerWaiting {
            transport_id,
            ephemeral,
            reason,
        } => (
            DiagnosticKind::PeerWaiting,
            format!(
                "транспорт {transport_id}, сусід {}, {}",
                neighbours.number(ephemeral),
                wait_words(*reason)
            ),
        ),
        CoreEvent::MeetingFinished {
            transport_id,
            peer,
            role,
            outcome,
            received,
            acked,
            ..
        } => (
            DiagnosticKind::MeetingFinished,
            format!(
                "транспорт {transport_id}, сусід {}, {}, наслідок {}, отримано {received}, підтверджено {acked}",
                neighbours.number(peer),
                match role {
                    SyncRole::Initiator => "ініціатор",
                    SyncRole::Responder => "відповідач",
                },
                outcome
                    .as_ref()
                    .map_or_else(|| "немає".to_owned(), |outcome| format!("{outcome:?}")),
            ),
        ),
        CoreEvent::ConnectFailed {
            transport_id,
            reason,
            ..
        } => (
            DiagnosticKind::ConnectFailed,
            format!("транспорт {transport_id}, {}", reason_word(*reason)),
        ),
        CoreEvent::PeerOutside { transport_id, .. } => (
            DiagnosticKind::PeerOutside,
            format!("транспорт {transport_id}, поза своєю підмережею"),
        ),
        CoreEvent::LargeDeferred { count } => (DiagnosticKind::LargeDeferred, format!("{count}")),
        CoreEvent::StorageWarning { percent } => {
            (DiagnosticKind::StorageWarning, format!("{percent} %"))
        }
        CoreEvent::MessageReceived { .. } => (DiagnosticKind::MessageReceived, String::new()),
        CoreEvent::SpentCardTried { cards } => (DiagnosticKind::SpentCardTried, format!("{cards}")),
        CoreEvent::HandedOver { bundle_ids } => {
            (DiagnosticKind::HandedOver, format!("{}", bundle_ids.len()))
        }
        CoreEvent::Delivered { .. } => (DiagnosticKind::Delivered, String::new()),
        CoreEvent::Expired { bundle_ids } => {
            (DiagnosticKind::Expired, format!("{}", bundle_ids.len()))
        }
    };
    DiagnosticEntry { at, kind, detail }
}

/// Причина невдалого з'єднання словами, без адрес.
fn reason_word(reason: qrier_core::run::ConnectFailure) -> &'static str {
    use qrier_core::run::ConnectFailure;
    match reason {
        ConnectFailure::TimedOut => "тайм-аут",
        ConnectFailure::Refused => "відмова",
        ConnectFailure::OutsideSubnet => "відкинуто правилом підмережі",
        ConnectFailure::NoAddress => "немає придатної адреси",
        ConnectFailure::Other => "інша причина",
    }
}

/// Журнал: кільце й, у debug-збірці застосунку, файл.
pub(crate) struct Journal {
    ring: Mutex<VecDeque<DiagnosticEntry>>,
    neighbours: Neighbours,
    #[cfg(feature = "debug-diagnostics")]
    file: persist::File,
}

impl Journal {
    /// Журнал для каталогу даних. З фічею `debug-diagnostics` кільце починається з записів файлу, якщо
    /// вимикач увімкнено.
    pub(crate) fn new(#[allow(unused_variables)] dir: &std::path::Path) -> Self {
        #[cfg(feature = "debug-diagnostics")]
        {
            let file = persist::File::new(dir);
            let ring = Mutex::new(file.read().into_iter().collect());
            Self {
                ring,
                neighbours: Neighbours::default(),
                file,
            }
        }
        #[cfg(not(feature = "debug-diagnostics"))]
        {
            Self {
                ring: Mutex::new(VecDeque::new()),
                neighbours: Neighbours::default(),
            }
        }
    }

    /// Додає запис.
    pub(crate) fn push(&self, entry: DiagnosticEntry) {
        #[cfg(feature = "debug-diagnostics")]
        self.file.append(&entry);
        let mut ring = self.ring.lock().unwrap_or_else(PoisonError::into_inner);
        if ring.len() == RING {
            ring.pop_front();
        }
        ring.push_back(entry);
    }

    /// Записи від найстарішого.
    pub(crate) fn entries(&self) -> Vec<DiagnosticEntry> {
        self.ring
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .cloned()
            .collect()
    }

    /// Очищає кільце: блокування. Файл (debug) лишається.
    pub(crate) fn clear(&self) {
        self.ring
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
        // Наступний профіль не має бачити номерів сусідів цього (ADR-0098, п. 7).
        self.neighbours.clear();
    }

    /// Номери сусідів цього запуску.
    pub(crate) fn neighbours(&self) -> &Neighbours {
        &self.neighbours
    }

    /// Очищає все: знищення профілю. Файл (debug) видаляється, вимикач вимикається.
    pub(crate) fn wipe(&self) {
        self.clear();
        // Помилка видалення файлу знищення не зупиняє: профіль уже стерто, а файл — не дані профілю.
        #[cfg(feature = "debug-diagnostics")]
        let _ = self.file.set_enabled(false);
    }

    /// Чи ввімкнено журнал між запусками.
    #[cfg(feature = "debug-diagnostics")]
    pub(crate) fn persistent(&self) -> bool {
        self.file.enabled()
    }

    /// Вмикає чи вимикає журнал між запусками; вимкнення видаляє файл.
    #[cfg(feature = "debug-diagnostics")]
    pub(crate) fn set_persistent(&self, enabled: bool) -> std::io::Result<()> {
        self.file.set_enabled(enabled)
    }
}

/// Рядок файлу: `час<TAB>вид<TAB>подробиці`. Табуляцій і переносів у подробицях немає: вони лише з чисел і
/// назв.
#[cfg(any(feature = "debug-diagnostics", test))]
fn line_of(entry: &DiagnosticEntry) -> String {
    format!("{}\t{}\t{}\n", entry.at, entry.kind.name(), entry.detail)
}

#[cfg(any(feature = "debug-diagnostics", test))]
fn entry_from(line: &str) -> Option<DiagnosticEntry> {
    let mut parts = line.splitn(3, '\t');
    let at = parts.next()?.parse().ok()?;
    let kind = DiagnosticKind::from_name(parts.next()?)?;
    let detail = parts.next()?.to_owned();
    Some(DiagnosticEntry { at, kind, detail })
}

#[cfg(feature = "debug-diagnostics")]
mod persist {
    use std::fs;
    use std::io::{self, Write};
    use std::path::{Path, PathBuf};
    use std::sync::{Mutex, PoisonError};

    use super::{DiagnosticEntry, RING, entry_from, line_of};

    /// Файл журналу між запусками.
    pub(super) struct File {
        path: PathBuf,
        /// Скільки рядків у файлі: після `2 * RING` файл переписується останніми `RING`.
        lines: Mutex<usize>,
    }

    impl File {
        pub(super) fn new(dir: &Path) -> Self {
            let file = Self {
                path: dir.join("diagnostics.log"),
                lines: Mutex::new(0),
            };
            let count = file.read_all().len();
            *file.lines.lock().unwrap_or_else(PoisonError::into_inner) = count;
            file
        }

        pub(super) fn enabled(&self) -> bool {
            self.path.exists()
        }

        pub(super) fn set_enabled(&self, enabled: bool) -> io::Result<()> {
            let mut lines = self.lines.lock().unwrap_or_else(PoisonError::into_inner);
            *lines = 0;
            if enabled {
                if let Some(dir) = self.path.parent() {
                    fs::create_dir_all(dir)?;
                }
                fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(&self.path)
                    .map(drop)
            } else {
                match fs::remove_file(&self.path) {
                    Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
                    _ => Ok(()),
                }
            }
        }

        fn read_all(&self) -> Vec<DiagnosticEntry> {
            fs::read_to_string(&self.path)
                .map(|text| text.lines().filter_map(entry_from).collect())
                .unwrap_or_default()
        }

        /// Останні `RING` записів файлу.
        pub(super) fn read(&self) -> Vec<DiagnosticEntry> {
            let mut all = self.read_all();
            let skip = all.len().saturating_sub(RING);
            all.drain(..skip);
            all
        }

        /// Дописує запис, якщо вимикач увімкнено. Помилки файлу журнал не зупиняють.
        pub(super) fn append(&self, entry: &DiagnosticEntry) {
            if !self.enabled() {
                return;
            }
            let mut lines = self.lines.lock().unwrap_or_else(PoisonError::into_inner);
            if *lines >= 2 * RING {
                let kept: String = self.read().iter().map(line_of).collect();
                if fs::write(&self.path, kept).is_ok() {
                    *lines = RING.min(*lines);
                }
            }
            let appended = fs::OpenOptions::new()
                .append(true)
                .open(&self.path)
                .and_then(|mut file| file.write_all(line_of(entry).as_bytes()));
            if appended.is_ok() {
                *lines += 1;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use qrier_core::NodeId;

    use super::*;

    #[test]
    fn the_ring_keeps_the_last_entries_and_clears() {
        let journal = Journal::new(&std::env::temp_dir().join("qrier-ffi-ring-unused"));
        for at in 0..(RING as u64 + 7) {
            journal.push(DiagnosticEntry {
                at,
                kind: DiagnosticKind::PeerSeen,
                detail: String::new(),
            });
        }
        let entries = journal.entries();
        assert_eq!(entries.len(), RING);
        assert_eq!(entries[0].at, 7, "найстаріші витіснено");
        journal.clear();
        assert!(journal.entries().is_empty());
    }

    #[test]
    fn entries_carry_numbers_and_names_only() {
        let from = NodeId::from_bytes([0xab; 32]);
        let entry = entry_of(
            &CoreEvent::MessageReceived {
                from,
                lamport: 4,
                sent_at: 9,
            },
            1,
            &Neighbours::default(),
        );
        assert_eq!(entry.detail, "", "без відправника");
        let entry = entry_of(
            &CoreEvent::ConnectFailed {
                transport_id: 2,
                ephemeral: [0xcd; 16],
                reason: qrier_core::run::ConnectFailure::OutsideSubnet,
            },
            1,
            &Neighbours::default(),
        );
        assert_eq!(
            entry.detail, "транспорт 2, відкинуто правилом підмережі",
            "причина є, ephemeral_id і адрес немає"
        );
        for (reason, word) in [
            (qrier_core::run::ConnectFailure::TimedOut, "тайм-аут"),
            (qrier_core::run::ConnectFailure::Refused, "відмова"),
            (
                qrier_core::run::ConnectFailure::NoAddress,
                "немає придатної адреси",
            ),
            (qrier_core::run::ConnectFailure::Other, "інша причина"),
        ] {
            let entry = entry_of(
                &CoreEvent::ConnectFailed {
                    transport_id: 1,
                    ephemeral: [0; 16],
                    reason,
                },
                1,
                &Neighbours::default(),
            );
            assert_eq!(entry.detail, format!("транспорт 1, {word}"));
        }
        let entry = entry_of(
            &CoreEvent::PeerOutside {
                transport_id: 1,
                ephemeral: [0xcd; 16],
            },
            1,
            &Neighbours::default(),
        );
        assert_eq!(entry.kind, DiagnosticKind::PeerOutside);
        assert_eq!(entry.detail, "транспорт 1, поза своєю підмережею");
    }

    /// Номери сусідів скидаються разом із кільцем (блокування, ADR-0098, п. 7): наступний профіль починає з першого.
    #[test]
    fn clearing_the_journal_restarts_the_neighbour_numbers() {
        let journal = Journal::new(&std::env::temp_dir().join("qrier-ffi-neighbours-unused"));
        assert_eq!(journal.neighbours().number(&[0x31; 16]), 1);
        assert_eq!(journal.neighbours().number(&[0x32; 16]), 2);
        journal.clear();
        assert_eq!(journal.neighbours().number(&[0x32; 16]), 1, "номери з нуля");
    }

    /// Знахідка №26: сусід — номером у межах запуску, причина очікування — словами, `ephemeral_id` немає.
    #[test]
    fn neighbours_are_numbered_and_waiting_is_explained() {
        let neighbours = Neighbours::default();
        let (one, two) = ([0x11; 16], [0x22; 16]);
        let seen = |ephemeral| CoreEvent::PeerSeen {
            transport_id: 1,
            ephemeral,
        };
        assert_eq!(
            entry_of(&seen(one), 1, &neighbours).detail,
            "транспорт 1, сусід 1"
        );
        assert_eq!(
            entry_of(&seen(two), 1, &neighbours).detail,
            "транспорт 1, сусід 2"
        );
        let gone = entry_of(
            &CoreEvent::PeerGone {
                transport_id: 1,
                ephemeral: one,
            },
            1,
            &neighbours,
        );
        assert_eq!(
            gone.detail, "транспорт 1, сусід 1",
            "той самий сусід — той самий номер"
        );
        for (reason, words) in [
            (PeerWait::ByRule, "кличе сусід за правилом"),
            (
                PeerWait::Yielded,
                "поступився після зустрічних викликів, кличе сусід",
            ),
            (
                PeerWait::Remeet { seconds: 851 },
                "наступна зустріч через 851 с",
            ),
        ] {
            let entry = entry_of(
                &CoreEvent::PeerWaiting {
                    transport_id: 1,
                    ephemeral: two,
                    reason,
                },
                1,
                &neighbours,
            );
            assert_eq!(entry.kind, DiagnosticKind::PeerWaiting);
            assert_eq!(entry.detail, format!("транспорт 1, сусід 2, {words}"));
        }
        let finished = entry_of(
            &CoreEvent::MeetingFinished {
                transport_id: 1,
                peer: one,
                role: SyncRole::Initiator,
                outcome: None,
                received: 3,
                acked: 0,
            },
            1,
            &neighbours,
        );
        assert_eq!(
            finished.detail,
            "транспорт 1, сусід 1, ініціатор, наслідок немає, отримано 3, підтверджено 0"
        );
    }

    #[test]
    fn file_lines_round_trip() {
        for kind in DiagnosticKind::ALL {
            let entry = DiagnosticEntry {
                at: 42,
                kind,
                detail: "транспорт 1, ініціатор".to_owned(),
            };
            let line = line_of(&entry);
            assert_eq!(entry_from(line.trim_end()), Some(entry));
        }
        assert_eq!(entry_from("не число\tlocked\t"), None);
        assert_eq!(entry_from("1\tнемає такого\t"), None);
    }
}
