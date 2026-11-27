//! [`QrierNode`] — єдиний об'єкт, який бачить Kotlin (`docs/plan-ffi.md`, п. 1, 5).
//!
//! Об'єкт тримає власний рантайм tokio (два робочі потоки й пул блокувальних для Argon2 і запису профілю;
//! відповідь власника 6). Кожна експортована `async fn` запускає роботу в ньому й чекає на `JoinHandle`,
//! тож future, який опитує корутина Kotlin, від рантайму не залежить. Скасування в UniFFI немає:
//! скасована корутина не зупиняє роботу Rust, результат просто відкидається. Короткі команди доробляються
//! до кінця; `create` скасування не має (відповідь власника 5).

use std::collections::BTreeMap;
use std::future::Future;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use qrier_core::api::Core;
use qrier_core::card;
use qrier_core::profile::{MIN_PIN_LEN, Size};
use qrier_core::run::MAX_TEXT_BYTES;
use qrier_core::session::{
    KeystoreState, Phase as SessionPhase, Session, SessionConfig, SessionHooks, Transports,
    Unlocked,
};
use qrier_core::{LABEL_MAX_CHARS, PreKeyBundle, Presence, ProfileSize, SlotKind, SlotParams};
use qrier_keystore::Kind;
use qrier_transport::DynTransport;
use qrier_transport_lan::LanTransport;
use tokio::runtime::{Handle, Runtime};
use tokio::sync::MappedMutexGuard;

use crate::convert::{hex, history_of, node_of, pin, words, words_of};
use crate::diagnostics::{DiagnosticEntry, DiagnosticKind, Journal, PlatformEvent, entry_of};
use crate::error::QrierError;
use crate::events::{EventSink, NodeEvent, event_of};
use crate::lan::{Factory, Gate, Gated};
use crate::nearby::Projection;
use crate::types::{
    CardPreview, Contact, HistoryEntry, LocalAddress, Nearby, NodeState, Phase, PinKind,
    ProfileSizeChoice, Request, Sent, Status, VaultInfo, VaultLevel,
};
use crate::vault::{CreateProgress, SecretVault, VaultStore};

/// Строки дії власної картки на вибір, діб.
const CARD_DAYS: [u32; 3] = [7, 30, 90];

/// Умови вузла.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct NodeConfig {
    /// Каталог даних застосунку (`noBackupFilesDir`): профіль, загорнуті секрети, журнал діагностики (debug).
    pub data_dir: String,
}

pub(crate) fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

fn to_u32(value: usize) -> u32 {
    u32::try_from(value).unwrap_or(u32::MAX)
}

/// Те, що живе в рантаймі вузла.
struct Shared {
    session: Session,
    nearby: Arc<Mutex<Projection>>,
    cards: Mutex<(u64, BTreeMap<u64, PreKeyBundle>)>,
    vault: Arc<dyn SecretVault>,
    journal: Arc<Journal>,
    /// Ворота Wi-Fi-транспорту: стан мережі від Kotlin, один на процес (ADR-0097).
    gate: Arc<Gate>,
}

/// Вузол Qrier для застосунку: один на процес, живе в об'єкті рівня `Application`.
#[derive(uniffi::Object)]
pub struct QrierNode {
    shared: Arc<Shared>,
    handle: Handle,
    runtime: Mutex<Option<Runtime>>,
}

impl Drop for QrierNode {
    fn drop(&mut self) {
        // Не чекає на задачі: зупинка дозволена й із потоку рантайму (тести), а сховище стійке до обриву.
        if let Some(runtime) = self
            .runtime
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
        {
            runtime.shutdown_background();
        }
    }
}

impl QrierNode {
    /// Вузол із транспортами й параметрами. Rust-API: застосунок отримує транспорти з Rust (гілка
    /// `android-lan`), тести — фальшиві. Kotlin бачить лише [`QrierNode::new`].
    ///
    /// # Помилки
    ///
    /// [`QrierError::Other`], якщо рантайм не запустився.
    pub fn with_transports(
        config: NodeConfig,
        vault: Arc<dyn SecretVault>,
        events: Arc<dyn EventSink>,
        transports: Transports,
        size_override: Option<Size>,
        slot_params: SlotParams,
    ) -> Result<Arc<Self>, QrierError> {
        Self::build(
            config,
            vault,
            events,
            |_, _| transports,
            size_override,
            slot_params,
        )
    }

    /// Вузол, чиї транспорти будує `transports` із воріт і журналу вузла.
    fn build(
        config: NodeConfig,
        vault: Arc<dyn SecretVault>,
        events: Arc<dyn EventSink>,
        transports: impl FnOnce(&Arc<Gate>, &Arc<Journal>) -> Transports,
        size_override: Option<Size>,
        slot_params: SlotParams,
    ) -> Result<Arc<Self>, QrierError> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("qrier-node")
            .enable_all()
            .build()
            .map_err(QrierError::other)?;
        let dir = PathBuf::from(config.data_dir);
        let journal = Arc::new(Journal::new(&dir));
        let gate = Arc::new(Gate::default());
        let transports = transports(&gate, &journal);
        let nearby: Arc<Mutex<Projection>> = Arc::default();
        let hooks = hooks(&journal, &nearby, &events);
        let mut session_config = SessionConfig::new(dir, size_override, slot_params, transports);
        let for_store = Arc::clone(&vault);
        session_config.system_secrets =
            Arc::new(move |path| VaultStore::open(Arc::clone(&for_store), path));
        let shared = Arc::new(Shared {
            session: Session::new(session_config, hooks),
            nearby,
            cards: Mutex::new((0, BTreeMap::new())),
            vault,
            journal,
            gate,
        });
        Ok(Arc::new(Self {
            shared,
            handle: runtime.handle().clone(),
            runtime: Mutex::new(Some(runtime)),
        }))
    }

    /// Запускає роботу в рантаймі вузла й чекає на неї.
    async fn run<T, F, Fut>(&self, work: F) -> Result<T, QrierError>
    where
        F: FnOnce(Arc<Shared>) -> Fut,
        Fut: Future<Output = Result<T, QrierError>> + Send + 'static,
        T: Send + 'static,
    {
        let shared = Arc::clone(&self.shared);
        self.handle
            .spawn(work(shared))
            .await
            .map_err(QrierError::other)?
    }
}

/// Wi-Fi-транспорт телефона (ADR-0097): на кожне розблокування — новий [`Gated`] над `LanTransport` за
/// спільними воротами вузла. Правило «лише своя підмережа» (ADR-0088, ревізія 2) — у самому `LanTransport`,
/// а підмережі — з воріт: їх задає Kotlin із `LinkProperties` Wi-Fi ([`QrierNode::set_local_networks`]).
fn wifi(gate: &Arc<Gate>, journal: &Arc<Journal>) -> Transports {
    let (gate, journal) = (Arc::clone(gate), Arc::clone(journal));
    let networks = Arc::clone(&gate.networks);
    let factory: Factory = Arc::new(move |presence, heard| {
        let mut lan = LanTransport::with_networks(
            presence,
            qrier_transport_lan::Limits::default(),
            Arc::clone(&networks),
        )?;
        lan.set_heard(heard);
        Ok(Box::new(lan) as Box<dyn DynTransport>)
    });
    Arc::new(move |presence: Presence| {
        let heard = Arc::new(AtomicBool::new(false));
        let gated = Gated::new(
            Arc::clone(&gate),
            Arc::clone(&factory),
            Arc::clone(&journal),
            qrier_transport_lan::TRANSPORT_ID,
            presence,
            Arc::clone(&heard),
        );
        Ok((vec![Box::new(gated) as Box<dyn DynTransport>], Some(heard)))
    })
}

/// Підмережі з адрес `LinkProperties`: суфікс `%інтерфейс` відкидається, нерозібрані адреси й негодні префікси
/// — теж (ADR-0088, ревізія 2).
fn networks_of(addresses: &[LocalAddress]) -> Vec<qrier_transport_lan::OnLink> {
    addresses
        .iter()
        .filter_map(|local| {
            let text = local.address.split('%').next().unwrap_or_default();
            let ip = text.parse::<std::net::IpAddr>().ok()?;
            qrier_transport_lan::OnLink::new(ip, local.prefix_length)
        })
        .collect()
}

/// Гачки сесії: «вузли поруч», події для Kotlin, журнал діагностики.
fn hooks(
    journal: &Arc<Journal>,
    nearby: &Arc<Mutex<Projection>>,
    events: &Arc<dyn EventSink>,
) -> SessionHooks {
    let (open_journal, open_nearby) = (Arc::clone(journal), Arc::clone(nearby));
    let (event_journal, event_nearby, event_sink) =
        (Arc::clone(journal), Arc::clone(nearby), Arc::clone(events));
    let (stop_journal, stop_sink) = (Arc::clone(journal), Arc::clone(events));
    SessionHooks {
        on_open: Arc::new(move || {
            *open_nearby.lock().unwrap_or_else(PoisonError::into_inner) = Projection::default();
            open_journal.push(DiagnosticEntry {
                at: now(),
                kind: DiagnosticKind::Opened,
                detail: String::new(),
            });
        }),
        on_event: Arc::new(move |event| {
            let at = now();
            event_journal.push(entry_of(event, at, event_journal.neighbours()));
            let changed = event_nearby
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .apply(event, at);
            if changed {
                event_sink.on_event(NodeEvent::NearbyChanged);
            }
            if let Some(event) = event_of(event) {
                event_sink.on_event(event);
            }
        }),
        on_stopped: Arc::new(move || {
            stop_journal.push(DiagnosticEntry {
                at: now(),
                kind: DiagnosticKind::Stopped,
                detail: String::new(),
            });
            // Як на блокуванні: наступним може відкритися інший профіль, і він не має бачити подій цього
            // (рішення власника 2026-11-19, ADR-0098, п. 7). Запис вище лишається лише у файлі debug-збірки.
            stop_journal.clear();
            stop_sink.on_event(NodeEvent::Stopped);
        }),
    }
}

impl Shared {
    /// Записує в журнал невдалу команду життєвого циклу: лише назву й код.
    fn note<T>(&self, command: &str, result: &Result<T, QrierError>) {
        if let Err(error) = result {
            self.journal.push(DiagnosticEntry {
                at: now(),
                kind: DiagnosticKind::Failed,
                detail: format!("{command}: {}", error.code()),
            });
        }
    }

    fn forget_cards(&self) {
        self.cards
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .1
            .clear();
    }

    async fn vault_info(&self) -> VaultInfo {
        let vault = Arc::clone(&self.vault);
        let level = tokio::task::spawn_blocking(move || vault.level())
            .await
            .unwrap_or(VaultLevel::Unavailable);
        VaultInfo { level, note: None }
    }

    async fn core(&self) -> Result<MappedMutexGuard<'_, Unlocked>, QrierError> {
        Ok(self.session.unlocked().await?)
    }

    async fn state(&self) -> NodeState {
        let state = self.session.state().await;
        let vault = match state.keystore {
            KeystoreState::Ready(Kind::AndroidKeystore) => self.vault_info().await,
            // Запасного файла на Android немає; якщо він є, секрети не в Keystore.
            KeystoreState::Ready(_) => VaultInfo {
                level: VaultLevel::Software,
                note: Some("секрети профілю не в Android Keystore".to_owned()),
            },
            KeystoreState::Unavailable(note) => VaultInfo {
                level: VaultLevel::Unavailable,
                note,
            },
        };
        NodeState {
            phase: match state.phase {
                SessionPhase::NoProfile => Phase::NoProfile,
                SessionPhase::Locked => Phase::Locked,
                SessionPhase::Unlocked => Phase::Unlocked,
            },
            vault,
            min_pin_len: to_u32(MIN_PIN_LEN),
            max_text_bytes: to_u32(MAX_TEXT_BYTES),
            max_label_chars: to_u32(LABEL_MAX_CHARS),
        }
    }
}

#[uniffi::export]
impl QrierNode {
    /// Вузол застосунку: Wi-Fi-транспорт за воротами (ADR-0097; ворота відчиняє [`Self::set_network`]),
    /// справжні розміри й Argon2id (ADR-0013).
    ///
    /// # Помилки
    ///
    /// [`QrierError::Other`], якщо рантайм не запустився.
    #[uniffi::constructor]
    pub fn new(
        config: NodeConfig,
        vault: Arc<dyn SecretVault>,
        events: Arc<dyn EventSink>,
    ) -> Result<Arc<Self>, QrierError> {
        // Паніка в бібліотеці — звичайний вихід процесу застосунку, а не аварія: без tombstone; процес не
        // `dumpable` і без core dump (ADR-0100).
        qrier_core::crash::harden_process();
        Self::build(config, vault, events, wifi, None, SlotParams::default())
    }

    /// Стан мережі від Kotlin (ADR-0097): `true` — є Wi-Fi і дозвіл, LAN-транспорт будується заново (нова
    /// мережа — теж `true`); `false` — транспорт зупиняється, профіль працює як «блокнот». Діє й на
    /// заблокованому профілі: наступне розблокування побачить той самий стан.
    pub fn set_network(&self, ready: bool) {
        self.shared.gate.set(ready);
    }

    /// Адреси інтерфейсу Wi-Fi з префіксами (`LinkProperties.linkAddresses` активної мережі Wi-Fi) для
    /// правила «лише своя підмережа» (ADR-0088, ревізія 2). Kotlin кличе на кожну зміну мережі; порожній
    /// перелік — дозволено лише link-local. Нерозібрані адреси й негодні префікси відкидаються. У журнал —
    /// лише кількість мереж, без адрес.
    pub fn set_local_networks(&self, addresses: Vec<LocalAddress>) {
        let networks = networks_of(&addresses);
        let count = networks.len();
        self.shared.gate.networks.set(networks);
        self.shared.journal.push(DiagnosticEntry {
            at: now(),
            kind: DiagnosticKind::Wifi,
            detail: format!("підмереж: {count}"),
        });
    }

    /// Подія платформи в журнал діагностики: лише вид, без адрес і назв мереж.
    pub fn note_platform(&self, event: PlatformEvent) {
        self.shared.journal.push(DiagnosticEntry {
            at: now(),
            kind: DiagnosticKind::Platform,
            detail: event.text().to_owned(),
        });
    }

    /// Фаза, сховище секретів і межі вводу.
    ///
    /// # Помилки
    ///
    /// [`QrierError::Other`], якщо рантайм зупинено.
    pub async fn state(&self) -> Result<NodeState, QrierError> {
        self.run(|shared| async move { Ok(shared.state().await) })
            .await
    }

    /// Створює профіль і одразу відкриває його. Секрети — завжди в Android Keystore: запасного файла на
    /// Android немає. Скасування немає (відповідь власника 5).
    ///
    /// # Помилки
    ///
    /// [`QrierError::State`], якщо профіль уже є; [`QrierError::ShortPin`]; [`QrierError::Vault`].
    pub async fn create(
        &self,
        pin_bytes: Vec<u8>,
        size: ProfileSizeChoice,
        progress: Arc<dyn CreateProgress>,
    ) -> Result<(), QrierError> {
        let pin = pin(pin_bytes)?;
        let size = match size {
            ProfileSizeChoice::M256 => ProfileSize::M256,
            ProfileSizeChoice::M512 => ProfileSize::M512,
            ProfileSizeChoice::G1 => ProfileSize::G1,
        };
        self.run(move |shared| async move {
            let result = shared
                .session
                .create(pin, size, false, move |done, total| {
                    progress.on_progress(done, total);
                })
                .await
                .map_err(QrierError::from);
            shared.note("create", &result);
            result
        })
        .await
    }

    /// Розблоковує профіль. PIN примусу відкриває decoy, PIN стирання — знищує профіль і відкриває новий;
    /// зовні все однаково (ADR-0072).
    ///
    /// # Помилки
    ///
    /// [`QrierError::WrongPin`] за будь-якої відмови PIN; [`QrierError::State`].
    pub async fn unlock(&self, pin_bytes: Vec<u8>) -> Result<(), QrierError> {
        let pin = pin(pin_bytes)?;
        self.run(move |shared| async move {
            let result = shared.session.unlock(pin).await.map_err(QrierError::from);
            shared.note("unlock", &result);
            result
        })
        .await
    }

    /// Справжнє блокування: вузол зупиняється, сховище закривається; кільце діагностики й картки під
    /// токенами очищаються.
    ///
    /// # Помилки
    ///
    /// [`QrierError::State`], якщо профіль не відкрито.
    pub async fn lock(&self) -> Result<(), QrierError> {
        self.run(|shared| async move {
            let result = shared.session.lock().await.map_err(QrierError::from);
            shared.note("lock", &result);
            if result.is_ok() {
                shared.journal.push(DiagnosticEntry {
                    at: now(),
                    kind: DiagnosticKind::Locked,
                    detail: String::new(),
                });
                shared.journal.clear();
                shared.forget_cards();
            }
            result
        })
        .await
    }

    /// Знищення: вузол, сховище, файли, загорнуті секрети й ключ Keystore; журнал діагностики, зокрема файл
    /// debug-збірки.
    ///
    /// # Помилки
    ///
    /// [`QrierError::State`]; помилки стирання.
    pub async fn nuke(&self) -> Result<(), QrierError> {
        self.run(|shared| async move {
            let result = shared.session.nuke().await.map_err(QrierError::from);
            shared.note("nuke", &result);
            if result.is_ok() {
                shared.journal.wipe();
                shared.forget_cards();
            }
            result
        })
        .await
    }

    /// Змінює PIN відкритого профілю (ADR-0101), замінює другий профіль або записує PIN стирання (ADR-0098):
    /// однаково з будь-якого профілю. `current_pin` має відкривати саме відкритий профіль; інакше — та сама
    /// відповідь, що й на неправильний PIN.
    ///
    /// # Помилки
    ///
    /// [`QrierError::WrongPin`]; [`QrierError::ShortPin`] для нового PIN; [`QrierError::State`].
    pub async fn set_pin(
        &self,
        kind: PinKind,
        current_pin: Vec<u8>,
        new_pin: Vec<u8>,
    ) -> Result<(), QrierError> {
        let (current, new) = (pin(current_pin)?, pin(new_pin)?);
        let kind = match kind {
            PinKind::Own => None,
            PinKind::SecondProfile => Some(SlotKind::Profile),
            PinKind::Nuke => Some(SlotKind::Nuke),
        };
        self.run(move |shared| async move {
            let result = match kind {
                None => shared.session.change_pin(current, new).await,
                Some(kind) => shared.session.set_pin(kind, current, new).await,
            }
            .map_err(QrierError::from);
            shared.note("setPin", &result);
            result
        })
        .await
    }

    /// Власна картка файлом `.qrier-card` зі строком 7, 30 або 90 діб.
    ///
    /// # Помилки
    ///
    /// [`QrierError::Days`], [`QrierError::State`].
    pub async fn export_card(&self, days: u32) -> Result<Vec<u8>, QrierError> {
        if !CARD_DAYS.contains(&days) {
            return Err(QrierError::Days);
        }
        self.run(move |shared| async move {
            let open = shared.core().await?;
            Ok(card::encode(&open.core.my_card(u64::from(days)).await?))
        })
        .await
    }

    /// Розбирає файл картки й тримає картку під токеном до [`Self::add_contact`].
    ///
    /// # Помилки
    ///
    /// [`QrierError::BadCard`], [`QrierError::State`].
    pub async fn inspect_card(&self, bytes: Vec<u8>) -> Result<CardPreview, QrierError> {
        if bytes.len() > card::MAX_CARD_LEN {
            return Err(QrierError::BadCard {
                detail: "файл більший за картку".to_owned(),
            });
        }
        let card = card::decode(&bytes).map_err(|error| QrierError::BadCard {
            detail: error.to_string(),
        })?;
        self.run(move |shared| async move {
            let node = card.node_id();
            let known = {
                let open = shared.core().await?;
                open.core
                    .contacts()
                    .await?
                    .iter()
                    .any(|c| c.node_id == node)
            };
            let expires_at = card.expires_at();
            let token = {
                let mut cards = shared.cards.lock().unwrap_or_else(PoisonError::into_inner);
                cards.0 += 1;
                let token = cards.0;
                cards.1.insert(token, card);
                token
            };
            Ok(CardPreview {
                token,
                node_id: hex(node.as_bytes()),
                fingerprint: words(&Core::fingerprint(node).await?),
                expires_at,
                expired: now() >= expires_at,
                known,
            })
        })
        .await
    }

    /// Додає контакт із картки під токеном одразу звіреним (рішення власника 2026-11-25, ADR-0102): Kotlin кличе
    /// це лише після того, як людина підтвердила, що слова збігаються. `label` — мітка (порожня — без мітки).
    /// Повертає `node_id`, hex.
    ///
    /// # Помилки
    ///
    /// [`QrierError::NoCard`], [`QrierError::Label`], помилки ядра.
    pub async fn add_contact(
        &self,
        token: u64,
        mutual: bool,
        label: String,
    ) -> Result<String, QrierError> {
        qrier_core::normalize_label(&label).map_err(|_| QrierError::Label)?;
        self.run(move |shared| async move {
            let card = shared
                .cards
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .1
                .remove(&token)
                .ok_or(QrierError::NoCard)?;
            let open = shared.core().await?;
            let node = open.core.add_verified_contact(card, mutual).await?;
            open.core.set_label(node, label).await?;
            Ok(hex(node.as_bytes()))
        })
        .await
    }

    /// Контакти з мітками, відбитками й позначками.
    ///
    /// # Помилки
    ///
    /// [`QrierError::State`].
    pub async fn contacts(&self) -> Result<Vec<Contact>, QrierError> {
        self.run(|shared| async move {
            let open = shared.core().await?;
            Ok(open
                .core
                .contacts()
                .await?
                .into_iter()
                .map(|contact| Contact {
                    node_id: hex(contact.node_id.as_bytes()),
                    label: contact.label,
                    fingerprint: words_of(contact.fingerprint),
                    verified: contact.marks.verified,
                    mutual: contact.marks.mutual,
                    heard: contact.marks.heard,
                })
                .collect())
        })
        .await
    }

    /// Мітка контакта; порожня знімає.
    ///
    /// # Помилки
    ///
    /// [`QrierError::Label`], [`QrierError::State`].
    pub async fn set_label(&self, node: String, label: String) -> Result<(), QrierError> {
        let node = node_of(&node)?;
        self.run(move |shared| async move {
            Ok(shared.core().await?.core.set_label(node, label).await?)
        })
        .await
    }

    /// Позначка «відбиток звірено».
    ///
    /// # Помилки
    ///
    /// [`QrierError::State`].
    pub async fn verify(&self, node: String) -> Result<(), QrierError> {
        let node = node_of(&node)?;
        self.run(move |shared| async move { Ok(shared.core().await?.core.verify(node).await?) })
            .await
    }

    /// Власний відбиток: дванадцять слів зі сховища (ADR-0075).
    ///
    /// # Помилки
    ///
    /// [`QrierError::State`], помилки ядра.
    pub async fn my_fingerprint(&self) -> Result<Vec<String>, QrierError> {
        self.run(
            |shared| async move { Ok(words(&shared.core().await?.core.my_fingerprint().await?)) },
        )
        .await
    }

    /// Відбиток запиту, який людина відкрила (ADR-0075): зі сховища або порахований зараз (Argon2id, близько
    /// 0,1 с) і записаний. Без цього виклику відбиток запиту не рахується. Порожній список — людина тим часом
    /// відкрила інший запит, і цей не рахувався.
    ///
    /// # Помилки
    ///
    /// [`QrierError::State`], помилки ядра (зокрема запиту вже немає).
    pub async fn request_fingerprint(&self, node: String) -> Result<Vec<String>, QrierError> {
        let node = node_of(&node)?;
        self.run(move |shared| async move {
            Ok(words_of(
                shared.core().await?.core.request_fingerprint(node).await?,
            ))
        })
        .await
    }

    /// Розмова з контактом.
    ///
    /// # Помилки
    ///
    /// [`QrierError::State`].
    pub async fn conversation(&self, node: String) -> Result<Vec<HistoryEntry>, QrierError> {
        let node = node_of(&node)?;
        self.run(move |shared| async move {
            Ok(history_of(
                shared.core().await?.core.conversation(node).await?,
            ))
        })
        .await
    }

    /// Запити від незнайомих, спершу новіші (ADR-0085).
    ///
    /// # Помилки
    ///
    /// [`QrierError::State`].
    pub async fn requests(&self) -> Result<Vec<Request>, QrierError> {
        self.run(|shared| async move {
            let open = shared.core().await?;
            Ok(open
                .core
                .requests()
                .await?
                .into_iter()
                .map(|request| Request {
                    node_id: hex(request.node_id.as_bytes()),
                    fingerprint: words_of(request.fingerprint),
                    messages: request.messages,
                    first_at: request.first_at,
                    last_at: request.last_at,
                })
                .collect())
        })
        .await
    }

    /// Повідомлення запиту.
    ///
    /// # Помилки
    ///
    /// [`QrierError::State`], помилки ядра.
    pub async fn request_conversation(
        &self,
        node: String,
    ) -> Result<Vec<HistoryEntry>, QrierError> {
        let node = node_of(&node)?;
        self.run(move |shared| async move {
            Ok(history_of(
                shared.core().await?.core.request_conversation(node).await?,
            ))
        })
        .await
    }

    /// Приймає запит: відправник стає контактом без картки.
    ///
    /// # Помилки
    ///
    /// [`QrierError::State`], помилки ядра.
    pub async fn accept_request(&self, node: String) -> Result<(), QrierError> {
        let node = node_of(&node)?;
        self.run(
            move |shared| async move { Ok(shared.core().await?.core.accept_request(node).await?) },
        )
        .await
    }

    /// Відхиляє запит.
    ///
    /// # Помилки
    ///
    /// [`QrierError::State`], помилки ядра.
    pub async fn decline_request(&self, node: String) -> Result<(), QrierError> {
        let node = node_of(&node)?;
        self.run(
            move |shared| async move { Ok(shared.core().await?.core.decline_request(node).await?) },
        )
        .await
    }

    /// Видаляє контакт (ADR-0105): картку, сесії, історію, позначки, мітку й відбиток.
    ///
    /// # Помилки
    ///
    /// [`QrierError::State`], помилки ядра.
    pub async fn delete_contact(&self, node: String) -> Result<(), QrierError> {
        let node = node_of(&node)?;
        self.run(
            move |shared| async move { Ok(shared.core().await?.core.delete_contact(node).await?) },
        )
        .await
    }

    /// Надсилає текст.
    ///
    /// # Помилки
    ///
    /// [`QrierError::TextLength`], [`QrierError::State`], помилки ядра.
    pub async fn send(&self, node: String, text: String) -> Result<Sent, QrierError> {
        let node = node_of(&node)?;
        if text.trim().is_empty() || text.len() > MAX_TEXT_BYTES {
            return Err(QrierError::TextLength);
        }
        self.run(move |shared| async move {
            let sent = shared
                .core()
                .await?
                .core
                .send(node, text.into_bytes())
                .await?;
            Ok(Sent {
                lamport: sent.lamport,
                bundle_id: hex(&sent.bundle_id),
            })
        })
        .await
    }

    /// Пасивний режим; зберігається в профілі.
    ///
    /// # Помилки
    ///
    /// [`QrierError::State`].
    pub async fn set_presence(&self, passive: bool) -> Result<(), QrierError> {
        let presence = if passive {
            Presence::Passive
        } else {
            Presence::Announce
        };
        self.run(move |shared| async move {
            Ok(shared.core().await?.core.set_presence(presence).await?)
        })
        .await
    }

    /// Заповнення, розмір профілю, режим і сховище секретів.
    ///
    /// # Помилки
    ///
    /// [`QrierError::State`].
    pub async fn status(&self) -> Result<Status, QrierError> {
        self.run(|shared| async move {
            let status = shared.core().await?.core.status().await?;
            Ok(Status {
                used_bytes: status.usage.used_bytes,
                capacity_bytes: status.usage.capacity_bytes,
                percent: status.usage.percent(),
                profile_bytes: status.profile_bytes,
                passive: status.presence == Presence::Passive,
                vault: shared.vault_info().await,
            })
        })
        .await
    }

    /// Знімок «вузлів поруч».
    #[must_use]
    pub fn nearby(&self) -> Nearby {
        self.shared
            .nearby
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .snapshot()
    }

    /// Чи чув транспорт хоч один анонс mDNS: `None` — профіль не відкривали або транспорт ознаки не дає.
    #[must_use]
    pub fn discovery(&self) -> Option<bool> {
        self.shared.session.discovery()
    }

    /// Журнал діагностики від найстарішого запису: без `node_id`, адрес і текстів.
    #[must_use]
    pub fn diagnostics(&self) -> Vec<DiagnosticEntry> {
        self.shared.journal.entries()
    }

    /// «Діагностика → Виміряти відбиток»: Argon2id відбитка з кожним рядком таблиці параметрів, 5 повторів,
    /// пам'ять процесу й SHA-256 на 64 КіБ. Профіль не потрібен; рахується в блокувальному потоці.
    ///
    /// # Помилки
    ///
    /// [`QrierError::Other`], якщо Argon2id не прийняв параметрів або рантайм зупинено.
    pub async fn bench_fingerprint(
        &self,
        progress: Arc<dyn crate::bench::BenchProgress>,
    ) -> Result<crate::bench::FingerprintBench, QrierError> {
        self.handle
            .spawn_blocking(move || {
                qrier_core::bench::fingerprint_bench(
                    &qrier_core::bench::TABLE,
                    qrier_core::bench::REPEATS,
                    |done, total| progress.on_progress(done, total),
                )
            })
            .await
            .map_err(QrierError::other)?
            .map(crate::bench::FingerprintBench::from)
            .map_err(QrierError::other)
    }
}

/// Найменші параметри Argon2id поза тестами самого `qrier-crypto` (`MIN_MEM_KIB` = 16 МіБ).
#[cfg(feature = "test-support")]
pub const FAST: SlotParams = SlotParams {
    mem_kib: 16 * 1024,
    iterations: 1,
    parallelism: 1,
};

#[cfg(feature = "test-support")]
#[uniffi::export]
impl QrierNode {
    /// Вузол для тестів (JVM-тести прив'язок): малий файл профілю `file_len` байтів і найменший Argon2id. Є
    /// лише в бібліотеці з фічею `test-support`; у застосунку його немає.
    ///
    /// # Помилки
    ///
    /// [`QrierError::Other`], якщо рантайм не запустився.
    #[uniffi::constructor]
    pub fn for_tests(
        config: NodeConfig,
        vault: Arc<dyn SecretVault>,
        events: Arc<dyn EventSink>,
        file_len: u64,
    ) -> Result<Arc<Self>, QrierError> {
        Self::with_transports(
            config,
            vault,
            events,
            Arc::new(|_| Ok((Vec::new(), None))),
            Some(Size::Test(file_len)),
            FAST,
        )
    }
}

#[cfg(feature = "test-support")]
impl QrierNode {
    /// Вузол для тестів Rust із Wi-Fi-транспортом застосунку (ворота над справжнім `LanTransport`), малим
    /// профілем і найменшим Argon2id. Kotlin його не бачить.
    ///
    /// # Помилки
    ///
    /// [`QrierError::Other`], якщо рантайм не запустився.
    pub fn for_tests_with_wifi(
        config: NodeConfig,
        vault: Arc<dyn SecretVault>,
        events: Arc<dyn EventSink>,
        file_len: u64,
    ) -> Result<Arc<Self>, QrierError> {
        Self::build(
            config,
            vault,
            events,
            wifi,
            Some(Size::Test(file_len)),
            FAST,
        )
    }
}

#[cfg(feature = "debug-diagnostics")]
#[uniffi::export]
impl QrierNode {
    /// Чи ввімкнено «Зберігати журнал діагностики між запусками». Лише debug-збірка застосунку.
    #[must_use]
    pub fn diagnostics_persistent(&self) -> bool {
        self.shared.journal.persistent()
    }

    /// Вмикає чи вимикає журнал між запусками; вимкнення видаляє файл. Лише debug-збірка застосунку.
    ///
    /// # Помилки
    ///
    /// [`QrierError::Other`], якщо файл не створено чи не видалено.
    pub fn set_diagnostics_persistent(&self, enabled: bool) -> Result<(), QrierError> {
        self.shared
            .journal
            .set_persistent(enabled)
            .map_err(QrierError::other)
    }
}

#[cfg(test)]
mod tests {
    /// Адреси `LinkProperties` → підмережі: `%інтерфейс` відкидається, сміття й негодні префікси — теж.
    #[test]
    fn link_addresses_become_networks() {
        let local = |address: &str, prefix_length| super::LocalAddress {
            address: address.to_owned(),
            prefix_length,
        };
        let networks = super::networks_of(&[
            local("100.64.1.202", 24),
            local("fe80::1%wlan0", 64),
            local("not an address", 24),
            local("10.0.0.1", 33),
            local("127.0.0.1", 8),
        ]);
        let expected = [
            qrier_transport_lan::OnLink::new("100.64.1.202".parse().unwrap(), 24).unwrap(),
            qrier_transport_lan::OnLink::new("fe80::1".parse().unwrap(), 64).unwrap(),
        ];
        assert_eq!(networks, expected);
    }
}
