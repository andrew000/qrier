//! `QrierNode` як його бачить Kotlin, але з Rust: життєвий цикл із фальшивим Android Keystore, рівні
//! Keystore, картки між двома вузлами й приватність подій та журналу діагностики на справжній зустрічі.

mod common;

use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::{
    FILE_LEN, FakeVault, PEER_ADDR, PEER_EPHEMERAL, Progress, Recorder, TempDir, node, pair, pin,
    wrong_pin,
};
use qrier_core::profile::Size;
use qrier_ffi::{
    DiagnosticKind, FAST, HistoryEntry, NodeEvent, Phase, PinKind, PlatformEvent,
    ProfileSizeChoice, QrierError, QrierNode, VaultLevel,
};

const PIN: &str = "481516";

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

#[test]
fn lifecycle_goes_through_the_android_keystore() {
    runtime().block_on(async {
        let temp = TempDir::new("lifecycle");
        let vault = FakeVault::new(VaultLevel::StrongBox);
        let (node, _events) = node(&temp, vault.clone());

        let state = node.state().await.unwrap();
        assert_eq!(state.phase, Phase::NoProfile);
        assert_eq!(state.vault.level, VaultLevel::StrongBox);
        assert_eq!(state.min_pin_len, 6);

        assert_eq!(
            node.create(
                pin("123"),
                ProfileSizeChoice::M256,
                Arc::new(Progress::default())
            )
            .await,
            Err(QrierError::ShortPin)
        );
        let progress = Arc::new(Progress::default());
        node.create(pin(PIN), ProfileSizeChoice::M256, progress.clone())
            .await
            .unwrap();
        let (done, total) = progress.last.lock().unwrap().unwrap();
        assert_eq!(
            (done, total),
            (2 * FILE_LEN, 2 * FILE_LEN),
            "поступ до кінця"
        );
        assert!(vault.has_key(), "ключ Keystore створено");
        assert_eq!(node.state().await.unwrap().phase, Phase::Unlocked);
        let status = node.status().await.unwrap();
        assert_eq!(status.vault.level, VaultLevel::StrongBox);
        assert_eq!(status.profile_bytes, FILE_LEN);
        assert_eq!(node.my_fingerprint().await.unwrap().len(), 12);

        // Загорнуті секрети лежать файлом, а не відкритим текстом.
        let wrapped = std::fs::read(temp.0.join("secrets")).unwrap();
        assert_eq!(wrapped.len(), 64);

        node.lock().await.unwrap();
        assert_eq!(node.state().await.unwrap().phase, Phase::Locked);
        assert_eq!(node.lock().await, Err(QrierError::State));
        assert!(wrong_pin(node.unlock(pin("000000")).await));
        assert!(wrong_pin(node.unlock(vec![0xff; 6]).await), "не UTF-8");
        node.unlock(pin(PIN)).await.unwrap();

        node.set_pin(PinKind::SecondProfile, pin(PIN), pin("777777"))
            .await
            .unwrap();
        assert!(wrong_pin(
            node.set_pin(PinKind::Nuke, pin("000000"), pin("888888"))
                .await
        ));
        // PIN другого профілю, введений у цьому, — як неправильний (ADR-0098).
        assert!(wrong_pin(
            node.set_pin(PinKind::Nuke, pin("777777"), pin("888888"))
                .await
        ));
        node.lock().await.unwrap();
        node.unlock(pin("777777")).await.unwrap();
        // Другий профіль рівноправний: PIN стирання записується й з нього.
        node.set_pin(PinKind::Nuke, pin("777777"), pin("888888"))
            .await
            .unwrap();
        assert!(wrong_pin(
            node.set_pin(PinKind::Nuke, pin(PIN), pin("888888")).await
        ));
        node.lock().await.unwrap();
        node.unlock(pin(PIN)).await.unwrap();

        node.nuke().await.unwrap();
        assert_eq!(node.state().await.unwrap().phase, Phase::NoProfile);
        assert!(
            vault.destroyed.load(Ordering::SeqCst),
            "ключ Keystore знищено"
        );
        assert!(
            !temp.0.join("secrets").exists(),
            "файл загорнутих секретів видалено"
        );
        node.create(
            pin(PIN),
            ProfileSizeChoice::M512,
            Arc::new(Progress::default()),
        )
        .await
        .unwrap();
        assert!(vault.has_key(), "новий профіль — новий ключ");
    });
}

#[test]
fn an_unavailable_keystore_refuses_creation_and_a_lost_key_is_a_wrong_pin() {
    runtime().block_on(async {
        let temp = TempDir::new("unavailable");
        let vault = FakeVault::new(VaultLevel::Unavailable);
        let (node, _events) = node(&temp, vault.clone());
        let state = node.state().await.unwrap();
        assert_eq!(state.vault.level, VaultLevel::Unavailable);
        assert!(state.vault.note.is_some());
        assert!(matches!(
            node.create(
                pin(PIN),
                ProfileSizeChoice::M256,
                Arc::new(Progress::default())
            )
            .await,
            Err(QrierError::Vault { .. })
        ));
        assert_eq!(node.state().await.unwrap().phase, Phase::NoProfile);

        // Програмний keystore — попередження у вікні, але не відмова (відповідь власника 9).
        *vault.level.lock().unwrap() = VaultLevel::Software;
        node.create(
            pin(PIN),
            ProfileSizeChoice::M256,
            Arc::new(Progress::default()),
        )
        .await
        .unwrap();
        assert_eq!(
            node.status().await.unwrap().vault.level,
            VaultLevel::Software
        );
        node.lock().await.unwrap();

        // Ключ зник поза застосунком: профіль не відкривається, і назовні це — неправильний PIN.
        vault.lose_key();
        assert!(wrong_pin(node.unlock(pin(PIN)).await));
        assert_eq!(node.state().await.unwrap().phase, Phase::Locked);
    });
}

#[test]
fn commands_need_an_open_profile_and_check_their_input() {
    runtime().block_on(async {
        let temp = TempDir::new("input");
        let (node, _events) = node(&temp, FakeVault::new(VaultLevel::Tee));
        assert_eq!(node.contacts().await, Err(QrierError::State));
        assert_eq!(node.export_card(7).await, Err(QrierError::State));
        node.create(
            pin(PIN),
            ProfileSizeChoice::M256,
            Arc::new(Progress::default()),
        )
        .await
        .unwrap();
        assert_eq!(node.export_card(8).await, Err(QrierError::Days));
        assert!(matches!(
            node.inspect_card(vec![1, 2, 3]).await,
            Err(QrierError::BadCard { .. })
        ));
        assert!(matches!(
            node.inspect_card(vec![0; 64 * 1024]).await,
            Err(QrierError::BadCard { .. })
        ));
        assert_eq!(
            node.add_contact(99, true, String::new()).await,
            Err(QrierError::NoCard)
        );
        let other = "ab".repeat(32);
        assert_eq!(
            node.send(other.clone(), "   ".to_owned()).await,
            Err(QrierError::TextLength)
        );
        assert_eq!(
            node.send(other.clone(), "я".repeat(6 * 1024)).await,
            Err(QrierError::TextLength)
        );
        assert!(matches!(
            node.send("не hex".to_owned(), "привіт".to_owned()).await,
            Err(QrierError::Other { .. })
        ));
        node.set_presence(true).await.unwrap();
        assert!(node.status().await.unwrap().passive);
    });
}

#[test]
fn cards_travel_between_two_nodes_by_token() {
    runtime().block_on(async {
        let (temp_a, temp_b) = (TempDir::new("card-a"), TempDir::new("card-b"));
        let (a, _) = node(&temp_a, FakeVault::new(VaultLevel::Tee));
        let (b, _) = node(&temp_b, FakeVault::new(VaultLevel::Tee));
        for node in [&a, &b] {
            node.create(
                pin(PIN),
                ProfileSizeChoice::M256,
                Arc::new(Progress::default()),
            )
            .await
            .unwrap();
        }
        let card = a.export_card(30).await.unwrap();
        let preview = b.inspect_card(card.clone()).await.unwrap();
        assert!(!preview.expired && !preview.known);
        assert_eq!(preview.fingerprint, a.my_fingerprint().await.unwrap());
        let id = b
            .add_contact(preview.token, true, "Аліса".to_owned())
            .await
            .unwrap();
        assert_eq!(id, preview.node_id);
        let contacts = b.contacts().await.unwrap();
        assert_eq!(contacts.len(), 1);
        assert_eq!(contacts[0].label.as_deref(), Some("Аліса"));
        assert!(contacts[0].verified && contacts[0].mutual);
        // Відбиток, який показав екран звірки, записано разом із контактом (ADR-0075).
        assert_eq!(contacts[0].fingerprint, preview.fingerprint);
        assert_eq!(
            b.add_contact(preview.token, true, String::new()).await,
            Err(QrierError::NoCard),
            "токен одноразовий"
        );
        assert!(b.inspect_card(card.clone()).await.unwrap().known);

        // Блокування забуває картки під токенами.
        let token = b.inspect_card(card).await.unwrap().token;
        b.lock().await.unwrap();
        b.unlock(pin(PIN)).await.unwrap();
        assert_eq!(
            b.add_contact(token, true, String::new()).await,
            Err(QrierError::NoCard)
        );
    });
}

/// Шукає в тексті подій і журналу заборонене: текст повідомлення, `node_id` обох вузлів (hex і байтами),
/// ефемерну мітку й адресу сусіда.
fn leaks(haystack: &str, forbidden: &[String]) -> Vec<String> {
    forbidden
        .iter()
        .filter(|needle| haystack.contains(needle.as_str()))
        .cloned()
        .collect()
}

fn bytes_debug(bytes: &[u8]) -> String {
    format!("{bytes:?}").trim_matches(['[', ']']).to_owned()
}

/// Справжня зустріч двох вузлів через транспорт пари: жодна подія й жоден запис діагностики не містять
/// тексту повідомлення, `node_id` чи адреси (вказівка власника до гілки `ffi`).
#[test]
fn no_event_and_no_diagnostic_entry_carries_text_node_ids_or_addresses() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let (temp_a, temp_b) = (TempDir::new("privacy-a"), TempDir::new("privacy-b"));
        let (transport_a, transport_b) = pair();
        let transport = |t| {
            let slot = Mutex::new(Some(t));
            Arc::new(move |_presence| {
                let transport: common::PairTransport = slot
                    .lock()
                    .unwrap()
                    .take()
                    .ok_or_else(|| "транспорт уже віддано".to_owned())?;
                let boxed: Box<dyn qrier_core::DynTransport> = Box::new(transport);
                Ok((vec![boxed], None))
            }) as qrier_core::session::Transports
        };
        let (events_a, events_b) = (Arc::new(Recorder::default()), Arc::new(Recorder::default()));
        let a = QrierNode::with_transports(
            temp_a.config(),
            FakeVault::new(VaultLevel::Tee),
            events_a.clone(),
            transport(transport_a),
            Some(Size::Test(FILE_LEN)),
            FAST,
        )
        .unwrap();
        let b = QrierNode::with_transports(
            temp_b.config(),
            FakeVault::new(VaultLevel::Tee),
            events_b.clone(),
            transport(transport_b),
            Some(Size::Test(FILE_LEN)),
            FAST,
        )
        .unwrap();
        for node in [&a, &b] {
            node.create(
                pin(PIN),
                ProfileSizeChoice::M256,
                Arc::new(Progress::default()),
            )
            .await
            .unwrap();
        }
        let card_a = a.export_card(7).await.unwrap();
        let card_b = b.export_card(7).await.unwrap();
        let token = b.inspect_card(card_a).await.unwrap().token;
        let id_a = b.add_contact(token, true, "A".to_owned()).await.unwrap();
        let token = a.inspect_card(card_b).await.unwrap().token;
        let id_b = a.add_contact(token, true, "B".to_owned()).await.unwrap();

        const TEXT: &str = "таємний текст 7319 для приватності";
        a.send(id_b.clone(), TEXT.to_owned()).await.unwrap();
        assert!(
            events_b
                .wait(&NodeEvent::MessageReceived, Duration::from_secs(60))
                .await,
            "повідомлення дійшло"
        );
        let history = b.conversation(id_a.clone()).await.unwrap();
        assert!(
            history
                .iter()
                .any(|entry| matches!(entry, HistoryEntry::Received { text, .. } if text == TEXT)),
            "текст доступний лише командою conversation"
        );

        let all_events = format!("{:?}{:?}", events_a.all(), events_b.all());
        let diagnostics = format!("{:?}{:?}", a.diagnostics(), b.diagnostics());
        let nearby = format!("{:?}{:?}", a.nearby(), b.nearby());
        // Перевірка не порожня: події й журнал справді є.
        assert!(events_a.all().contains(&NodeEvent::NearbyChanged));
        assert!(
            a.diagnostics()
                .iter()
                .any(|entry| entry.kind == DiagnosticKind::MeetingFinished)
        );
        assert!(
            b.diagnostics()
                .iter()
                .any(|entry| entry.kind == DiagnosticKind::MessageReceived)
        );

        let raw = |hex: &str| -> String {
            let bytes: Vec<u8> = (0..hex.len() / 2)
                .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
                .collect();
            bytes_debug(&bytes)
        };
        let forbidden = vec![
            TEXT.to_owned(),
            "7319".to_owned(),
            id_a.clone(),
            id_b.clone(),
            id_a.to_uppercase(),
            raw(&id_a),
            raw(&id_b),
            "bbbbbbbb".to_owned(),
            bytes_debug(&PEER_EPHEMERAL),
            bytes_debug(&PEER_ADDR),
            "10.77.0.9".to_owned(),
        ];
        for (what, text) in [
            ("події", &all_events),
            ("журнал", &diagnostics),
            ("вузли поруч", &nearby),
        ] {
            assert_eq!(
                leaks(text, &forbidden),
                Vec::<String>::new(),
                "{what}: {text}"
            );
        }
    });
}

#[test]
fn locking_clears_the_diagnostics_ring() {
    runtime().block_on(async {
        let temp = TempDir::new("ring");
        let (node, _events) = node(&temp, FakeVault::new(VaultLevel::Tee));
        node.create(
            pin(PIN),
            ProfileSizeChoice::M256,
            Arc::new(Progress::default()),
        )
        .await
        .unwrap();
        assert!(
            node.diagnostics()
                .iter()
                .any(|entry| entry.kind == DiagnosticKind::Opened)
        );
        node.lock().await.unwrap();
        assert!(node.diagnostics().is_empty(), "кільце очищено");
        assert!(wrong_pin(node.unlock(pin("000000")).await));
        let entries = node.diagnostics();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].kind, DiagnosticKind::Failed);
        assert_eq!(entries[0].detail, "unlock: wrongPin", "лише назва й код");
    });
}

/// Події платформи (ADR-0097) — у журнал видом `platform` і лише фіксованим текстом; ворота мережі
/// приймають стан і на заблокованому профілі, без помилок і без записів від імені Kotlin.
#[test]
fn platform_events_go_to_the_journal_as_fixed_words() {
    let temp = TempDir::new("platform");
    let (node, _events) = node(&temp, FakeVault::new(VaultLevel::Tee));
    node.set_network(true);
    node.set_network(false);
    assert!(
        node.diagnostics().is_empty(),
        "ворота самі в журнал не пишуть"
    );
    for event in [
        PlatformEvent::WifiAvailable,
        PlatformEvent::WifiLost,
        PlatformEvent::LocalNetworkGranted,
        PlatformEvent::LocalNetworkDenied,
        PlatformEvent::MulticastHeld,
        PlatformEvent::MulticastFailed,
        PlatformEvent::ServiceStarted,
        PlatformEvent::ServiceStopped,
        PlatformEvent::ServiceStartFailed,
        PlatformEvent::BackgroundRestricted,
        PlatformEvent::ProcessBound,
        PlatformEvent::ProcessBindFailed,
        PlatformEvent::OwnAnnounceHeard,
        PlatformEvent::OwnAnnounceNotHeard,
    ] {
        node.note_platform(event);
        let last = node.diagnostics().pop().unwrap();
        assert_eq!(last.kind, DiagnosticKind::Platform);
        assert_eq!(last.detail, event.text());
    }
    let texts: std::collections::BTreeSet<String> = node
        .diagnostics()
        .into_iter()
        .map(|entry| entry.detail)
        .collect();
    assert_eq!(texts.len(), 14, "кожна подія — свій текст");
    assert!(
        texts
            .iter()
            .all(|text| !text.chars().any(|c| c.is_ascii_digit())),
        "без чисел і адрес: {texts:?}"
    );
}

/// Справжній LAN-транспорт за воротами (ADR-0097): профіль відкривається без мережі; ворота, відчинені
/// Kotlin, запускають транспорт, і він чує власний анонс; зачинені — зупиняють; профіль працює далі.
#[test]
fn the_wifi_gate_starts_and_stops_the_real_lan_transport() {
    runtime().block_on(async {
        let temp = TempDir::new("wifi");
        let recorder = Arc::new(Recorder::default());
        let node = QrierNode::for_tests_with_wifi(
            temp.config(),
            FakeVault::new(VaultLevel::Tee),
            recorder,
            FILE_LEN,
        )
        .unwrap();
        node.create(
            pin(PIN),
            ProfileSizeChoice::M256,
            Arc::new(Progress::default()),
        )
        .await
        .unwrap();
        let wifi = |node: &QrierNode| -> Vec<String> {
            node.diagnostics()
                .into_iter()
                .filter(|entry| entry.kind == DiagnosticKind::Wifi)
                .map(|entry| entry.detail)
                .collect()
        };
        let until = |node: &Arc<QrierNode>, what: &'static str| {
            let node = Arc::clone(node);
            async move {
                for _ in 0..200 {
                    if wifi(&node).iter().any(|detail| detail == what) {
                        return;
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                panic!("у журналі немає «{what}»: {:?}", wifi(&node));
            }
        };
        until(&node, "чекає на мережу").await;
        assert_eq!(node.discovery(), Some(false));
        node.set_network(true);
        until(&node, "запущено").await;
        for _ in 0..200 {
            if node.discovery() == Some(true) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(node.discovery(), Some(true), "власний анонс почуто");
        node.set_network(false);
        until(&node, "зупинено").await;
        assert_eq!(
            node.discovery(),
            Some(false),
            "ознака скинута разом із транспортом"
        );
        // Профіль працює й без мережі.
        assert!(node.status().await.is_ok());
        node.lock().await.unwrap();
    });
}

/// Цикл вузла закінчився сам: Kotlin отримує `Stopped`, а кільце журналу очищається, як на блокуванні
/// (ADR-0098, п. 7): другий профіль, відкритий після цього, не бачить подій першого.
#[test]
fn a_node_that_stops_by_itself_says_so_and_leaves_no_journal() {
    runtime().block_on(async {
        let temp = TempDir::new("stopped");
        let events = Arc::new(Recorder::default());
        let node = QrierNode::with_transports(
            temp.config(),
            FakeVault::new(VaultLevel::Tee),
            events.clone(),
            Arc::new(|_| {
                let failing: Box<dyn qrier_core::DynTransport> = Box::new(common::Failing);
                Ok((vec![failing], None))
            }),
            Some(Size::Test(FILE_LEN)),
            FAST,
        )
        .unwrap();
        node.create(
            pin(PIN),
            ProfileSizeChoice::M256,
            Arc::new(Progress::default()),
        )
        .await
        .unwrap();
        assert!(
            events
                .wait(&NodeEvent::Stopped, Duration::from_secs(30))
                .await
        );
        assert!(node.diagnostics().is_empty(), "кільце очищено");
        // Із профілю, чий вузол зупинився сам, — другий профіль; потім його розблокування.
        node.set_pin(PinKind::SecondProfile, pin(PIN), pin("777777"))
            .await
            .unwrap();
        node.lock().await.unwrap();
        events.events.lock().unwrap().clear();
        node.unlock(pin("777777")).await.unwrap();
        assert!(
            events
                .wait(&NodeEvent::Stopped, Duration::from_secs(30))
                .await
        );
        assert!(
            node.diagnostics().is_empty(),
            "другий профіль не бачить подій першого"
        );
    });
}

/// Знахідка №12 (2026-11-18), місток: новий PIN, що вже відкриває запис (цього профілю, стирання), — та сама
/// відповідь, що й неправильний PIN; два `set_pin`, викликані до завершення першого, серіалізуються; PIN
/// відкритого профілю після всього відкриває той самий профіль. Функції зміни PIN відкритого профілю
/// місток не має (у `QrierNode` немає жодного методу, що переписує власний запис).
#[test]
fn set_pin_never_touches_the_open_profile_and_overlapping_calls_are_serialized() {
    runtime().block_on(async {
        let temp = TempDir::new("add pin race");
        let vault = FakeVault::new(VaultLevel::Tee);
        let (node, _events) = node(&temp, vault);
        node.create(
            pin(PIN),
            ProfileSizeChoice::M256,
            Arc::new(Progress::default()),
        )
        .await
        .unwrap();
        let real = node.my_fingerprint().await.unwrap();

        assert!(
            wrong_pin(
                node.set_pin(PinKind::SecondProfile, pin(PIN), pin(PIN))
                    .await
            ),
            "новий PIN = PIN цього профілю"
        );
        let (second, nuke) = tokio::join!(
            node.set_pin(PinKind::SecondProfile, pin(PIN), pin("777777")),
            node.set_pin(PinKind::Nuke, pin(PIN), pin("888888")),
        );
        second.unwrap();
        nuke.unwrap();
        // Той самий вид — заміна (ADR-0096), тож тут — PIN цього профілю й PIN іншого виду.
        for (kind, taken) in [
            (PinKind::Nuke, PIN),
            (PinKind::Nuke, "777777"),
            (PinKind::SecondProfile, "888888"),
        ] {
            assert!(
                wrong_pin(node.set_pin(kind, pin(PIN), pin(taken)).await),
                "{taken}"
            );
        }

        node.lock().await.unwrap();
        node.unlock(pin("777777")).await.unwrap();
        assert_ne!(
            node.my_fingerprint().await.unwrap(),
            real,
            "PIN другого профілю — інший профіль"
        );
        node.lock().await.unwrap();
        node.unlock(pin(PIN)).await.unwrap();
        assert_eq!(
            node.my_fingerprint().await.unwrap(),
            real,
            "PIN цього профілю — той самий профіль"
        );
        node.lock().await.unwrap();
    });
}

// --- Рівноправні профілі (ADR-0098) ---------------------------------------------------------------------

/// Вигляд каталогу даних без вмісту: імена — лише за формою (32 шістнадцяткові цифри стають `<hex>`),
/// розміри й час зміни.
fn look(dir: &std::path::Path) -> Vec<(String, u64, std::time::SystemTime)> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(path) = stack.pop() {
        for entry in std::fs::read_dir(&path).unwrap() {
            let entry = entry.unwrap();
            let metadata = entry.metadata().unwrap();
            if metadata.is_dir() {
                stack.push(entry.path());
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            let shape = match name.split_once('.') {
                Some((stem, extension))
                    if stem.len() == 32 && stem.chars().all(|c| c.is_ascii_hexdigit()) =>
                {
                    format!("<hex>.{extension}")
                }
                _ => name,
            };
            let relative = entry
                .path()
                .parent()
                .unwrap()
                .strip_prefix(dir)
                .unwrap()
                .to_string_lossy()
                .into_owned();
            out.push((
                format!("{relative}/{shape}"),
                metadata.len(),
                metadata.modified().unwrap(),
            ));
        }
    }
    out.sort();
    out
}

/// Скільки записів файлу слотів змінилося.
fn changed_slots(before: &[u8], after: &[u8]) -> usize {
    const HEADER: usize = 42;
    const SLOT: usize = 104;
    assert_eq!(before[..HEADER], after[..HEADER], "заголовок слотів");
    (0..8)
        .filter(|i| {
            before[HEADER + i * SLOT..HEADER + (i + 1) * SLOT]
                != after[HEADER + i * SLOT..HEADER + (i + 1) * SLOT]
        })
        .count()
}

/// Що видно з одного кроку сценарію: відповідь і текст, записи журналу (вид і текст), фаза, скільки
/// записів слотів змінилося, як змінився вигляд каталогу.
#[derive(Debug, PartialEq)]
struct Seen {
    answer: Result<(), (QrierError, String)>,
    journal: Vec<(DiagnosticKind, String)>,
    phase: Phase,
    slots_changed: usize,
    files_changed: bool,
}

/// ADR-0098, тест симетрії на рівні містка (рішення власника 2026-11-19): той самий сценарій дій із PIN
/// з профілю X і з профілю Y. Усе, що бачить Kotlin і що видно в каталозі поза вмістом, збігається:
/// відповіді й тексти, журнал, фаза, кількість змінених записів слотів, вигляд файлів. Час відмов — того
/// самого порядку (точні заміри — release, план, розділ 11).
#[test]
fn both_profiles_see_the_same_through_the_bridge() {
    runtime().block_on(async {
        let temp = TempDir::new("twins bridge");
        let (node, _events) = node(&temp, FakeVault::new(VaultLevel::Tee));
        node.create(
            pin(PIN),
            ProfileSizeChoice::M256,
            Arc::new(Progress::default()),
        )
        .await
        .unwrap();
        node.set_pin(PinKind::SecondProfile, pin(PIN), pin("777777"))
            .await
            .unwrap();
        let slots_path = temp.0.join("profile").join("slots.bin");
        let mut sides = Vec::new();
        for (own, other) in [(PIN, "777777"), ("777777", PIN)] {
            node.lock().await.unwrap();
            node.unlock(pin(own)).await.unwrap();
            let steps: [(PinKind, &str, &str); 16] = [
                (PinKind::SecondProfile, own, "12"),
                (PinKind::SecondProfile, other, "555555"),
                (PinKind::SecondProfile, "424242", "555555"),
                (PinKind::SecondProfile, own, own),
                (PinKind::Nuke, own, own),
                (PinKind::Nuke, own, other),
                (PinKind::Nuke, own, "000000"),
                (PinKind::SecondProfile, own, "000000"),
                (PinKind::SecondProfile, own, other),
                // Зміна власного PIN (ADR-0101): відмови, потім зміна й повернення старого.
                (PinKind::Own, own, "12"),
                (PinKind::Own, other, "555555"),
                (PinKind::Own, own, own),
                (PinKind::Own, own, other),
                (PinKind::Own, own, "000000"),
                (PinKind::Own, own, "131313"),
                (PinKind::Own, "131313", own),
            ];
            let mut seen = Vec::new();
            let mut refusals = Vec::new();
            for (kind, current, new) in steps {
                let (slots_before, look_before) =
                    (std::fs::read(&slots_path).unwrap(), look(&temp.0));
                let started = std::time::Instant::now();
                let answer = node.set_pin(kind, pin(current), pin(new)).await;
                let elapsed = started.elapsed();
                if answer == Err(QrierError::WrongPin) {
                    refusals.push(elapsed);
                }
                seen.push(Seen {
                    answer: answer.map_err(|error| {
                        let text = error.to_string();
                        (error, text)
                    }),
                    journal: node
                        .diagnostics()
                        .into_iter()
                        .map(|entry| (entry.kind, entry.detail))
                        .collect(),
                    phase: node.state().await.unwrap().phase,
                    slots_changed: changed_slots(
                        &slots_before,
                        &std::fs::read(&slots_path).unwrap(),
                    ),
                    files_changed: look(&temp.0) != look_before,
                });
            }
            sides.push((seen, refusals));
        }
        let [(x, x_time), (y, y_time)] = <[_; 2]>::try_from(sides).unwrap();
        assert_eq!(x, y, "X і Y бачать різне");
        // Сценарій справді щось перевіряє: відмови, PIN стирання, заміна, і жодна дія не змінює вигляду
        // файлів (розміри й час зміни ті самі, ADR-0077).
        assert_eq!(x[0].answer.as_ref().unwrap_err().0, QrierError::ShortPin);
        for step in &x[1..=5] {
            assert_eq!(step.answer.as_ref().unwrap_err().0, QrierError::WrongPin);
            assert_eq!(step.slots_changed, 0);
        }
        assert_eq!((x[6].answer.is_ok(), x[6].slots_changed), (true, 1));
        assert_eq!(x[7].answer.as_ref().unwrap_err().0, QrierError::WrongPin);
        assert_eq!((x[8].answer.is_ok(), x[8].slots_changed), (true, 1));
        assert_eq!(x[9].answer.as_ref().unwrap_err().0, QrierError::ShortPin);
        for step in &x[10..=13] {
            assert_eq!(step.answer.as_ref().unwrap_err().0, QrierError::WrongPin);
            assert_eq!(step.slots_changed, 0);
        }
        assert_eq!((x[14].answer.is_ok(), x[14].slots_changed), (true, 1));
        assert_eq!((x[15].answer.is_ok(), x[15].slots_changed), (true, 1));
        assert!(
            x.iter().all(|step| !step.files_changed),
            "вигляд файлів змінився"
        );
        let min = |samples: &[Duration]| samples.iter().min().copied().unwrap();
        let ratio = min(&y_time).as_secs_f64() / min(&x_time).as_secs_f64();
        assert!(
            (1.0 / 3.0..=3.0).contains(&ratio),
            "X {x_time:?}, Y {y_time:?}"
        );
        node.lock().await.unwrap();
    });
}

/// Відбиток запиту від незнайомого (ADR-0075): у переліку порожній, доки людина запит не відкрила;
/// `request_fingerprint` рахує дванадцять слів відправника, і далі перелік показує їх.
#[test]
fn a_request_gets_its_fingerprint_only_when_opened() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let (temp_a, temp_b) = (TempDir::new("request-fp-a"), TempDir::new("request-fp-b"));
        let (transport_a, transport_b) = pair();
        let transport = |t| {
            let slot = Mutex::new(Some(t));
            Arc::new(move |_presence| {
                let transport: common::PairTransport = slot
                    .lock()
                    .unwrap()
                    .take()
                    .ok_or_else(|| "транспорт уже віддано".to_owned())?;
                let boxed: Box<dyn qrier_core::DynTransport> = Box::new(transport);
                Ok((vec![boxed], None))
            }) as qrier_core::session::Transports
        };
        let a = QrierNode::with_transports(
            temp_a.config(),
            FakeVault::new(VaultLevel::Tee),
            Arc::new(Recorder::default()),
            transport(transport_a),
            Some(Size::Test(FILE_LEN)),
            FAST,
        )
        .unwrap();
        let b = QrierNode::with_transports(
            temp_b.config(),
            FakeVault::new(VaultLevel::Tee),
            Arc::new(Recorder::default()),
            transport(transport_b),
            Some(Size::Test(FILE_LEN)),
            FAST,
        )
        .unwrap();
        for node in [&a, &b] {
            node.create(
                pin(PIN),
                ProfileSizeChoice::M256,
                Arc::new(Progress::default()),
            )
            .await
            .unwrap();
        }
        // Лише A додає B (у парі зустріч починає A): для B перше повідомлення A — запит.
        let token = a
            .inspect_card(b.export_card(7).await.unwrap())
            .await
            .unwrap()
            .token;
        let id_b = a.add_contact(token, true, "B".to_owned()).await.unwrap();
        a.send(id_b, "привіт".to_owned()).await.unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(60);
        let requests = loop {
            let requests = b.requests().await.unwrap();
            if !requests.is_empty() || std::time::Instant::now() > deadline {
                break requests;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        };
        assert_eq!(requests.len(), 1, "запит дійшов");
        assert!(
            requests[0].fingerprint.is_empty(),
            "до відкриття не рахується"
        );

        let words = b
            .request_fingerprint(requests[0].node_id.clone())
            .await
            .unwrap();
        assert_eq!(words.len(), 12);
        assert_eq!(words, a.my_fingerprint().await.unwrap());
        assert_eq!(
            b.requests().await.unwrap()[0].fingerprint,
            words,
            "записано"
        );
    });
}
