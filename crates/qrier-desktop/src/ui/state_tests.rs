//! Тести чистого `update`: переходи екранів, PIN, автоблокування, утримання, підказка про брандмауер,
//! надсилання, події ядра, картки, мітки, додатковий PIN.

use super::*;

fn info(phase: dto::Phase, keystore: dto::Keystore) -> dto::State {
    dto::State {
        phase,
        keystore,
        keystore_note: None,
        min_pin_len: 6,
        max_text_bytes: 10,
        max_label_chars: 32,
    }
}

fn pin(text: &str) -> Pin {
    Pin(Zeroizing::new(text.to_owned()))
}

fn failure(code: &'static str, message: &str) -> dto::Failure {
    dto::Failure {
        code,
        message: message.to_owned(),
    }
}

fn status(passive: bool) -> dto::Status {
    dto::Status {
        used_bytes: 1,
        capacity_bytes: 2,
        percent: 50,
        profile_bytes: 3,
        passive,
        keystore: dto::Keystore::Dpapi,
    }
}

fn contact(node: &str, label: Option<&str>) -> dto::Contact {
    dto::Contact {
        node_id: node.to_owned(),
        label: label.map(str::to_owned),
        fingerprint: vec!["a".to_owned(); 12],
        verified: false,
        mutual: false,
        heard: false,
    }
}

fn sent(lamport: u64, id: &str, status: dto::SentStatus) -> dto::HistoryEntry {
    dto::HistoryEntry::Sent {
        lamport,
        sent_at: 0,
        text: "t".to_owned(),
        bundle_id: id.to_owned(),
        status,
        delivered_at: None,
    }
}

/// Відкритий профіль у момент `t0`.
fn unlocked() -> (Ui, Instant) {
    let t0 = Instant::now();
    let (mut ui, _) = Ui::new(t0, ThemeChoice::Light);
    let effects = ui.update(Message::StateLoaded(info(
        dto::Phase::Unlocked,
        dto::Keystore::Dpapi,
    )));
    assert_eq!(
        effects,
        vec![
            Effect::LoadContacts,
            Effect::LoadRequests,
            Effect::LoadMine,
            Effect::LoadStatus,
            Effect::LoadNearby
        ]
    );
    (ui, t0)
}

fn type_pin(ui: &mut Ui, field: PinField, text: &str) {
    assert!(ui.update(Message::Pin(field, text.to_owned())).is_empty());
}

#[test]
fn start_reads_the_state_and_screens_follow_the_phase() {
    let (mut ui, effects) = Ui::new(Instant::now(), ThemeChoice::Dark);
    assert_eq!(effects, vec![Effect::LoadState]);
    assert!(!ui.unlocked() && ui.info.is_none());
    assert_eq!(
        ui.update(Message::StateLoaded(info(
            dto::Phase::Locked,
            dto::Keystore::Dpapi
        ))),
        vec![Effect::Focus(PinField::Unlock)],
        "фокус у полі PIN"
    );
    assert!(!ui.unlocked());
    assert_eq!(
        ui.update(Message::StateLoaded(info(
            dto::Phase::NoProfile,
            dto::Keystore::Dpapi
        ))),
        vec![Effect::Focus(PinField::CreatePin)]
    );
    assert_eq!(ui.update(Message::CloseRequested), vec![Effect::Exit]);
    assert_eq!(ui.theme, ThemeChoice::Dark);
    ui.update(Message::Theme(ThemeChoice::Light));
    assert_eq!(ui.theme, ThemeChoice::Light);
}

#[test]
fn creation_checks_pins_length_and_consent_and_clears_the_fields() {
    let (mut ui, _) = Ui::new(Instant::now(), ThemeChoice::Light);
    assert!(
        ui.update(Message::SubmitCreate).is_empty(),
        "стану ще немає"
    );
    ui.update(Message::StateLoaded(info(
        dto::Phase::NoProfile,
        dto::Keystore::Unavailable,
    )));

    type_pin(&mut ui, PinField::CreatePin, "123456");
    type_pin(&mut ui, PinField::CreateRepeat, "123457");
    assert!(ui.update(Message::SubmitCreate).is_empty());
    assert_eq!(ui.create.error.as_deref(), Some(strings::PINS_DIFFER));
    assert!(
        ui.create.pin.is_empty() && ui.create.repeat.is_empty(),
        "поля очищено"
    );

    type_pin(&mut ui, PinField::CreatePin, "12345");
    type_pin(&mut ui, PinField::CreateRepeat, "12345");
    assert!(ui.update(Message::SubmitCreate).is_empty());
    assert_eq!(ui.create.error, Some(strings::short_pin(6)));

    type_pin(&mut ui, PinField::CreatePin, "123456");
    type_pin(&mut ui, PinField::CreateRepeat, "123456");
    assert!(ui.update(Message::SubmitCreate).is_empty());
    assert_eq!(ui.create.error.as_deref(), Some(strings::NEEDS_CONSENT));

    ui.update(Message::CreateConsent(true));
    ui.update(Message::CreateSize(ProfileSize::M512));
    ui.update(Message::CreateProgress(1, 2));
    assert_eq!(ui.create.progress, None, "поступ лише під час створення");
    type_pin(&mut ui, PinField::CreatePin, "123456");
    type_pin(&mut ui, PinField::CreateRepeat, "123456");
    assert_eq!(
        ui.update(Message::SubmitCreate),
        vec![Effect::Create {
            pin: pin("123456"),
            size: ProfileSize::M512,
            insecure: true
        }]
    );
    assert!(ui.create.busy && ui.create.error.is_none());
    assert!(ui.create.pin.is_empty() && ui.create.repeat.is_empty());
    assert_eq!(ui.tick_every(), Duration::from_millis(50));
    assert!(ui.update(Message::SubmitCreate).is_empty(), "не двічі");
    ui.update(Message::CreateProgress(3, 8));
    assert_eq!(ui.create.progress, Some((3, 8)));

    assert!(
        ui.update(Message::Opened(Err(failure("keystore", "ні"))))
            .is_empty()
    );
    assert!(!ui.create.busy);
    assert_eq!(ui.create.error.as_deref(), Some("ні"));
    assert_eq!(ui.unlock.error, None);
    assert_eq!(ui.update(Message::Opened(Ok(()))), vec![Effect::LoadState]);
}

#[test]
fn with_an_os_keystore_the_file_is_never_chosen() {
    let (mut ui, _) = Ui::new(Instant::now(), ThemeChoice::Light);
    ui.update(Message::StateLoaded(info(
        dto::Phase::NoProfile,
        dto::Keystore::Dpapi,
    )));
    ui.update(Message::CreateConsent(true));
    type_pin(&mut ui, PinField::CreatePin, "abcdef");
    type_pin(&mut ui, PinField::CreateRepeat, "abcdef");
    assert_eq!(
        ui.update(Message::SubmitCreate),
        vec![Effect::Create {
            pin: pin("abcdef"),
            size: ProfileSize::G2,
            insecure: false
        }]
    );
}

#[test]
fn unlocking_sends_the_pin_once_and_shows_the_refusal() {
    let (mut ui, _) = Ui::new(Instant::now(), ThemeChoice::Light);
    ui.update(Message::StateLoaded(info(
        dto::Phase::Locked,
        dto::Keystore::Dpapi,
    )));
    type_pin(&mut ui, PinField::Unlock, "999999");
    assert_eq!(
        ui.update(Message::SubmitUnlock),
        vec![Effect::Unlock(pin("999999"))]
    );
    assert!(ui.unlock.pin.is_empty() && ui.unlock.busy);
    assert!(ui.update(Message::SubmitUnlock).is_empty(), "не двічі");
    assert_eq!(
        ui.update(Message::Opened(Err(failure(
            "wrongPin",
            strings::WRONG_PIN
        )))),
        vec![Effect::Focus(PinField::Unlock)],
        "після відмови фокус знову в полі"
    );
    assert!(!ui.unlock.busy);
    assert_eq!(ui.unlock.error.as_deref(), Some(strings::WRONG_PIN));
    assert_eq!(ui.create.error, None);
    assert_eq!(
        ui.update(Message::SubmitUnlock),
        vec![Effect::Unlock(pin(""))]
    );
    assert_eq!(ui.unlock.error, None, "нова спроба стирає помилку");
}

#[test]
fn unlocking_loads_everything_once_and_locking_resets_the_main_window() {
    let (mut ui, _) = unlocked();
    assert!(ui.unlocked());
    assert!(
        ui.update(Message::StateLoaded(info(
            dto::Phase::Unlocked,
            dto::Keystore::Dpapi
        )))
        .is_empty(),
        "уже відкрито"
    );
    ui.update(Message::Contacts(Ok(vec![contact("aa", None)])));
    ui.update(Message::Select("aa".to_owned()));
    ui.update(Message::Autolock(5));
    ui.update(Message::StateLoaded(info(
        dto::Phase::Locked,
        dto::Keystore::Dpapi,
    )));
    assert!(ui.main.contacts.is_empty() && ui.main.selected.is_none());
    assert_eq!(
        ui.autolock, 0,
        "автоблокування після блокування знову вимкнене"
    );
    assert_eq!(ui.update(Message::LockNow), vec![Effect::Lock]);
    assert!(
        ui.update(Message::LockNow).is_empty(),
        "блокування вже запитано"
    );
    assert_eq!(ui.update(Message::Locked(Ok(()))), vec![Effect::LoadState]);
}

#[test]
fn autolock_fires_after_idle_minutes_once() {
    let (mut ui, t0) = unlocked();
    let at = |secs: u64| t0 + Duration::from_secs(secs);
    assert!(
        ui.update(Message::Tick(at(3600))).is_empty(),
        "типово вимкнене"
    );
    ui.update(Message::Activity(at(3600)));
    ui.update(Message::Autolock(5));
    assert!(ui.update(Message::Tick(at(3600 + 299))).is_empty());
    ui.update(Message::Activity(at(3600 + 240)));
    assert!(
        ui.update(Message::Tick(at(3600 + 240 + 299))).is_empty(),
        "дія скинула відлік"
    );
    assert_eq!(
        ui.update(Message::Tick(at(3600 + 240 + 300))),
        vec![Effect::Lock]
    );
    assert!(
        ui.update(Message::Tick(at(3600 + 240 + 301))).is_empty(),
        "не повторюється"
    );
    ui.update(Message::StateLoaded(info(
        dto::Phase::Locked,
        dto::Keystore::Dpapi,
    )));
    assert!(
        ui.update(Message::Tick(at(99_999))).is_empty(),
        "заблоковано — не блокує"
    );
}

#[test]
fn autolock_counts_from_the_moment_it_is_switched_on() {
    let (mut ui, t0) = unlocked();
    ui.update(Message::Tick(t0 + Duration::from_secs(3000)));
    ui.update(Message::Autolock(5));
    assert!(
        ui.update(Message::Tick(t0 + Duration::from_secs(3299)))
            .is_empty()
    );
    assert_eq!(
        ui.update(Message::Tick(t0 + Duration::from_secs(3300))),
        vec![Effect::Lock]
    );
}

#[test]
fn nuke_needs_two_seconds_of_holding_and_fires_once() {
    let (mut ui, t0) = unlocked();
    let at = |millis: u64| t0 + Duration::from_millis(millis);
    ui.update(Message::Tick(at(1000)));
    ui.update(Message::HoldPress(HoldTarget::Wipe));
    assert_eq!(
        ui.tick_every(),
        Duration::from_millis(50),
        "натиснуто — частий такт"
    );
    assert!(
        ui.hold_progress(HoldTarget::Wipe).abs() < f32::EPSILON,
        "відлік ще не почався"
    );
    assert!(
        ui.update(Message::Tick(at(1050))).is_empty(),
        "перший такт починає відлік"
    );
    assert!(ui.update(Message::Tick(at(2950))).is_empty());
    assert!((ui.hold_progress(HoldTarget::Wipe) - 0.95).abs() < 0.01);
    ui.update(Message::HoldRelease);
    assert!(
        ui.hold_progress(HoldTarget::Wipe).abs() < f32::EPSILON,
        "відпускання скидає"
    );
    assert!(ui.update(Message::Tick(at(5000))).is_empty());
    assert_eq!(ui.tick_every(), Duration::from_secs(1));

    ui.update(Message::HoldPress(HoldTarget::Wipe));
    ui.update(Message::HoldRelease);
    assert!(
        ui.update(Message::Tick(at(5100))).is_empty()
            && ui.hold_progress(HoldTarget::Wipe).abs() < f32::EPSILON,
        "відпущено до першого такту — відліку немає"
    );
    ui.update(Message::HoldPress(HoldTarget::Wipe));
    ui.update(Message::Tick(at(5500)));
    ui.update(Message::HoldPress(HoldTarget::Wipe));
    assert!(
        ui.update(Message::Tick(at(7499))).is_empty(),
        "повторне натискання не скидає початку"
    );
    assert_eq!(ui.update(Message::Tick(at(7500))), vec![Effect::Nuke]);
    assert!((ui.hold_progress(HoldTarget::Wipe) - 1.0).abs() < f32::EPSILON);
    ui.update(Message::HoldRelease);
    ui.update(Message::HoldPress(HoldTarget::Wipe));
    assert!(ui.update(Message::Tick(at(9600))).is_empty(), "лише раз");
    assert_eq!(ui.update(Message::Nuked(Ok(()))), vec![Effect::LoadState]);
    assert!(ui.hold_progress(HoldTarget::Wipe).abs() < f32::EPSILON);
    assert_eq!(
        ui.update(Message::Nuked(Err(failure("other", "x")))),
        vec![Effect::LoadState]
    );
    assert_eq!(ui.main.error.as_deref(), Some("x"));
}

#[test]
fn firewall_hint_needs_silence_after_the_grace_period_and_announce_mode() {
    let (mut ui, t0) = unlocked();
    let grace = DISCOVERY_GRACE.as_secs();
    let check = |ui: &mut Ui, secs: u64, heard: Option<bool>| {
        ui.update(Message::Tick(t0 + Duration::from_secs(secs)));
        ui.update(Message::Discovery(heard));
        ui.firewall
    };
    assert!(!check(&mut ui, grace, Some(false)), "режим ще невідомий");
    ui.update(Message::Status(Ok(status(false))));
    assert!(!check(&mut ui, grace - 1, Some(false)), "ще рано");
    assert!(check(&mut ui, grace, Some(false)));
    assert!(
        !check(&mut ui, grace + 1, Some(true)),
        "почули — підказка зникає"
    );
    assert!(!check(&mut ui, grace + 2, None));
    assert!(check(&mut ui, grace + 3, Some(false)));
    ui.update(Message::Status(Ok(status(true))));
    assert!(!ui.firewall, "пасивний вузол не анонсує себе");
    assert!(!check(&mut ui, grace + 4, Some(false)));
    ui.update(Message::Status(Ok(status(false))));
    assert!(check(&mut ui, grace + 5, Some(false)));
    ui.update(Message::DismissFirewall);
    assert!(
        !check(&mut ui, grace + 6, Some(false)),
        "закрито користувачем"
    );
    ui.update(Message::StateLoaded(info(
        dto::Phase::Locked,
        dto::Keystore::Dpapi,
    )));
    assert!(!check(&mut ui, grace + 7, Some(false)), "заблоковано");
    // Після нового відкриття знову чекає й знову може показати.
    ui.update(Message::StateLoaded(info(
        dto::Phase::Unlocked,
        dto::Keystore::Dpapi,
    )));
    ui.update(Message::Status(Ok(status(false))));
    assert!(!check(&mut ui, grace + 8, Some(false)));
    assert!(check(&mut ui, 2 * grace + 7, Some(false)));
}

#[test]
fn sending_respects_selection_bytes_and_progress() {
    let (mut ui, _) = unlocked();
    ui.update(Message::Draft("привіт".to_owned()));
    assert!(
        !ui.can_send() && ui.update(Message::SendDraft).is_empty(),
        "нікого не вибрано"
    );
    ui.update(Message::Contacts(Ok(vec![
        contact("aa", None),
        contact("bb", None),
    ])));
    assert_eq!(
        ui.update(Message::Select("aa".to_owned())),
        vec![Effect::LoadConversation("aa".to_owned())]
    );
    assert!(ui.main.draft.is_empty(), "новий контакт — нова чернетка");
    let five = "ї".repeat(5);
    let six = "ї".repeat(6);
    for (draft, ok) in [
        ("   ", false),
        (five.as_str(), true),
        (six.as_str(), false),
        ("0123456789", true),
        ("0123456789a", false),
    ] {
        ui.update(Message::Draft(draft.to_owned()));
        assert_eq!(ui.can_send(), ok, "{draft:?}");
    }
    ui.update(Message::Draft("0123456789".to_owned()));
    assert_eq!(
        ui.update(Message::SendDraft),
        vec![Effect::Send {
            node: "aa".to_owned(),
            text: "0123456789".to_owned()
        }]
    );
    assert!(
        ui.update(Message::SendDraft).is_empty(),
        "надсилання триває"
    );
    ui.update(Message::Sent(
        "aa".to_owned(),
        Err(failure("textLength", "задовго")),
    ));
    assert_eq!(ui.main.draft, "0123456789", "текст не губиться");
    assert_eq!(ui.main.error.as_deref(), Some("задовго"));
    ui.update(Message::SendDraft);
    let sent_ok = Ok(dto::Sent {
        lamport: 1,
        bundle_id: "b".to_owned(),
    });
    assert_eq!(
        ui.update(Message::Sent("aa".to_owned(), sent_ok.clone())),
        vec![Effect::LoadConversation("aa".to_owned())]
    );
    assert!(ui.main.draft.is_empty() && !ui.main.sending);
    ui.update(Message::Select("bb".to_owned()));
    assert!(
        ui.update(Message::Sent("aa".to_owned(), sent_ok))
            .is_empty(),
        "розмову вже змінено"
    );
    ui.update(Message::Conversation(
        "aa".to_owned(),
        Ok(vec![sent(1, "x", dto::SentStatus::Queued)]),
    ));
    assert!(ui.main.history.is_empty(), "відповідь для іншої розмови");
    ui.update(Message::Conversation(
        "bb".to_owned(),
        Ok(vec![sent(1, "x", dto::SentStatus::Queued)]),
    ));
    assert_eq!(ui.main.history.len(), 1);
    ui.update(Message::Select("bb".to_owned()));
    assert_eq!(ui.main.history.len(), 1, "та сама розмова не стирається");
}

#[test]
fn core_events_update_statuses_reload_and_warn() {
    let (mut ui, _) = unlocked();
    ui.update(Message::Contacts(Ok(vec![contact("aa", None)])));
    ui.update(Message::Select("aa".to_owned()));
    ui.update(Message::Conversation(
        "aa".to_owned(),
        Ok(vec![
            sent(1, "x", dto::SentStatus::Queued),
            sent(2, "y", dto::SentStatus::Delivered),
            sent(3, "z", dto::SentStatus::Queued),
        ]),
    ));
    let changed = |ids: &[&str], status| {
        Message::Core(dto::Event::StatusChanged {
            bundle_ids: ids.iter().map(|id| (*id).to_owned()).collect(),
            status,
        })
    };
    assert!(
        ui.update(changed(&["x", "y"], dto::SentStatus::WithCouriers))
            .is_empty()
    );
    let statuses = |ui: &Ui| {
        ui.main
            .history
            .iter()
            .filter_map(|entry| match entry {
                dto::HistoryEntry::Sent { status, .. } => Some(*status),
                _ => None,
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(
        statuses(&ui),
        [
            dto::SentStatus::WithCouriers,
            dto::SentStatus::Delivered,
            dto::SentStatus::Queued
        ],
        "доставлене не повертається назад, чуже не зачеплено"
    );

    let received = |from: &str| {
        Message::Core(dto::Event::MessageReceived {
            from: from.to_owned(),
            lamport: 1,
        })
    };
    assert_eq!(
        ui.update(received("aa")),
        vec![
            Effect::LoadContacts,
            Effect::LoadRequests,
            Effect::LoadConversation("aa".to_owned())
        ]
    );
    assert_eq!(
        ui.update(received("bb")),
        vec![Effect::LoadContacts, Effect::LoadRequests]
    );
    assert_eq!(
        ui.update(Message::Core(dto::Event::NearbyChanged)),
        vec![Effect::LoadNearby]
    );
    ui.update(Message::Core(dto::Event::StorageWarning { percent: 93 }));
    assert_eq!(ui.banner, Some(strings::storage_warning(93)));
    ui.update(Message::DismissBanner);
    assert_eq!(ui.banner, None);
    assert_eq!(
        ui.update(Message::Core(dto::Event::Stopped {
            message: "стоп".to_owned()
        })),
        vec![Effect::Lock]
    );
    assert_eq!(ui.banner.as_deref(), Some("стоп"));
}

#[test]
fn cards_go_through_preview_to_a_selected_contact() {
    let (mut ui, _) = unlocked();
    assert_eq!(ui.update(Message::Open(Pane::Card)), vec![Effect::LoadMine]);
    ui.update(Message::CardDays(7));
    assert_eq!(ui.update(Message::ExportCard), vec![Effect::ExportCard(7)]);
    ui.update(Message::CardSaved(7, Ok(false)));
    assert_eq!(ui.main.notice, None, "діалог скасовано");
    ui.update(Message::CardSaved(7, Ok(true)));
    assert_eq!(ui.main.notice, Some(strings::card_saved(7)));
    assert_eq!(ui.update(Message::ImportCard), vec![Effect::PickCard]);
    assert_eq!(ui.main.notice, None);
    ui.update(Message::CardPicked(Ok(None)));
    assert!(ui.main.preview.is_none());
    let mut card = dto::CardPreview {
        token: 4,
        node_id: "cc".to_owned(),
        fingerprint: vec!["w".to_owned(); 12],
        expires_at: 1,
        expired: true,
        known: false,
    };
    ui.update(Message::CardPicked(Ok(Some(card.clone()))));
    assert!(
        ui.update(Message::ConfirmAdd).is_empty(),
        "прострочену не додати"
    );
    card.expired = false;
    ui.update(Message::Open(Pane::Settings));
    ui.update(Message::CardPicked(Ok(Some(card))));
    assert_eq!(ui.main.pane, Pane::Card);
    ui.update(Message::PreviewLabel("Боб".to_owned()));
    ui.update(Message::PreviewMutual(true));
    // Без звірки слів не додати (ADR-0102).
    assert!(
        ui.update(Message::ConfirmAdd).is_empty(),
        "без звірки не додати"
    );
    ui.update(Message::PreviewVerified(true));
    assert_eq!(
        ui.update(Message::ConfirmAdd),
        vec![Effect::AddContact {
            token: 4,
            mutual: true,
            label: "Боб".to_owned()
        }]
    );
    ui.update(Message::ContactAdded(Err(failure("label", "мітка"))));
    assert!(ui.main.preview.is_some(), "помилка лишає картку");
    assert_eq!(
        ui.update(Message::ContactAdded(Ok("cc".to_owned()))),
        vec![
            Effect::LoadContacts,
            Effect::LoadRequests,
            Effect::LoadConversation("cc".to_owned())
        ]
    );
    assert!(ui.main.preview.is_none());
    assert_eq!(
        (ui.main.pane, ui.main.selected.as_deref()),
        (Pane::Chat, Some("cc"))
    );
    ui.update(Message::CardPicked(Ok(Some(dto::CardPreview {
        token: 5,
        node_id: "dd".to_owned(),
        fingerprint: Vec::new(),
        expires_at: 9,
        expired: false,
        known: true,
    }))));
    ui.update(Message::CancelAdd);
    assert!(ui.main.preview.is_none());
    ui.update(Message::PreviewLabel("x".to_owned()));
    assert!(ui.main.preview.is_none());
    assert!(ui.update(Message::ConfirmAdd).is_empty());
}

#[test]
fn labels_and_verification_apply_to_the_selected_contact() {
    let (mut ui, _) = unlocked();
    assert!(ui.update(Message::MarkVerified).is_empty());
    ui.update(Message::EditLabel);
    assert_eq!(ui.main.editing_label, None, "немає вибраного");
    ui.update(Message::Contacts(Ok(vec![
        contact("aa", Some("Аня")),
        contact("bb", None),
    ])));
    ui.update(Message::Select("aa".to_owned()));
    ui.update(Message::EditLabel);
    assert_eq!(ui.main.editing_label.as_deref(), Some("Аня"));
    ui.update(Message::LabelInput("Аня з роботи".to_owned()));
    assert_eq!(
        ui.update(Message::SaveLabel),
        vec![Effect::SetLabel {
            node: "aa".to_owned(),
            label: "Аня з роботи".to_owned()
        }]
    );
    assert_eq!(
        ui.update(Message::Updated(Ok(()))),
        vec![Effect::LoadContacts, Effect::LoadStatus]
    );
    assert_eq!(ui.main.editing_label, None);
    assert!(ui.update(Message::SaveLabel).is_empty());
    ui.update(Message::LabelInput("x".to_owned()));
    assert_eq!(
        ui.main.editing_label, None,
        "без редагування ввід ігнорується"
    );
    ui.update(Message::Select("bb".to_owned()));
    ui.update(Message::EditLabel);
    assert_eq!(ui.main.editing_label.as_deref(), Some(""));
    ui.update(Message::CancelLabel);
    assert_eq!(ui.main.editing_label, None);
    assert_eq!(
        ui.update(Message::MarkVerified),
        vec![Effect::Verify("bb".to_owned())]
    );
    assert_eq!(
        ui.update(Message::SetPassive(true)),
        vec![Effect::SetPresence(true)]
    );
    assert_eq!(
        ui.selected_contact().map(|c| c.node_id.as_str()),
        Some("bb")
    );
    ui.update(Message::Updated(Err(failure("label", "мітка"))));
    assert_eq!(ui.main.error.as_deref(), Some("мітка"));
}

/// «Змінити PIN» (ADR-0101): поля затираються одразу; розбіжність нових PIN — без дії; не двічі; результат.
#[test]
fn change_pin_checks_the_repeat_and_reports() {
    let (mut ui, _) = unlocked();
    ui.update(Message::Open(Pane::Settings));
    type_pin(&mut ui, PinField::ChangeCurrent, "111111");
    type_pin(&mut ui, PinField::ChangeNew, "222222");
    type_pin(&mut ui, PinField::ChangeRepeat, "222223");
    assert!(ui.update(Message::SubmitChangePin).is_empty());
    assert_eq!(ui.main.error.as_deref(), Some(strings::NEW_PINS_DIFFER));
    assert!(
        ui.main.change_current.is_empty()
            && ui.main.change_new.is_empty()
            && ui.main.change_repeat.is_empty()
    );
    type_pin(&mut ui, PinField::ChangeCurrent, "111111");
    type_pin(&mut ui, PinField::ChangeNew, "222222");
    type_pin(&mut ui, PinField::ChangeRepeat, "222222");
    assert_eq!(
        ui.update(Message::SubmitChangePin),
        vec![Effect::ChangePin {
            current: pin("111111"),
            new: pin("222222")
        }]
    );
    assert!(ui.main.change_current.is_empty() && ui.main.change_new.is_empty());
    assert!(ui.update(Message::SubmitChangePin).is_empty(), "не двічі");
    assert!(
        ui.update(Message::SubmitAddPin).is_empty(),
        "і не разом із додатковим PIN"
    );
    ui.update(Message::PinChanged(Ok(())));
    assert_eq!(ui.main.notice.as_deref(), Some(strings::PIN_CHANGED));
    ui.update(Message::SubmitChangePin);
    ui.update(Message::PinChanged(Err(failure(
        "wrongPin",
        strings::WRONG_PIN,
    ))));
    assert_eq!(ui.main.error.as_deref(), Some(strings::WRONG_PIN));
    assert!(!ui.main.changing_pin);
}

#[test]
fn extra_pin_checks_the_repeat_and_reports_by_kind() {
    let (mut ui, _) = unlocked();
    ui.update(Message::Open(Pane::Settings));
    type_pin(&mut ui, PinField::Normal, "111111");
    type_pin(&mut ui, PinField::New, "222222");
    type_pin(&mut ui, PinField::Repeat, "222223");
    assert!(ui.update(Message::SubmitAddPin).is_empty());
    assert_eq!(ui.main.error.as_deref(), Some(strings::NEW_PINS_DIFFER));
    assert!(
        ui.main.normal_pin.is_empty()
            && ui.main.new_pin.is_empty()
            && ui.main.repeat_pin.is_empty()
    );
    ui.update(Message::PinKind(SlotKind::Nuke));
    type_pin(&mut ui, PinField::Normal, "111111");
    type_pin(&mut ui, PinField::New, "222222");
    type_pin(&mut ui, PinField::Repeat, "222222");
    assert_eq!(
        ui.update(Message::SubmitAddPin),
        vec![Effect::AddPin {
            kind: SlotKind::Nuke,
            normal: pin("111111"),
            new: pin("222222")
        }]
    );
    assert!(ui.update(Message::SubmitAddPin).is_empty(), "не двічі");
    ui.update(Message::PinAdded(SlotKind::Nuke, Ok(())));
    assert_eq!(ui.main.notice.as_deref(), Some(strings::NUKE_SET));
    ui.update(Message::SubmitAddPin);
    ui.update(Message::PinAdded(SlotKind::Profile, Ok(())));
    assert_eq!(ui.main.notice.as_deref(), Some(strings::SECOND_READY));
    ui.update(Message::SubmitAddPin);
    assert_eq!(
        ui.update(Message::PinAdded(
            SlotKind::Profile,
            Err(failure("wrongPin", strings::WRONG_PIN))
        )),
        Vec::new()
    );
    assert_eq!(ui.main.error.as_deref(), Some(strings::WRONG_PIN));
    assert!(!ui.main.adding_pin);
}

/// ADR-0098: «Замінити другий профіль» підтверджується утриманням кнопки 2 с, як знищення. Відпущена
/// раніше кнопка нічого не робить; після утримання — та сама дія, що й кнопка PIN стирання, з видом
/// `Profile`. Нові PIN, що не збігаються, — помилка без дії, і утримувати можна знову.
#[test]
fn replacing_the_second_profile_needs_a_two_second_hold() {
    let (mut ui, t0) = unlocked();
    let at = |millis: u64| t0 + Duration::from_millis(millis);
    ui.update(Message::Open(Pane::Settings));
    ui.update(Message::PinKind(SlotKind::Nuke));
    ui.update(Message::PinKind(SlotKind::Profile));
    type_pin(&mut ui, PinField::Normal, "111111");
    type_pin(&mut ui, PinField::New, "222222");
    type_pin(&mut ui, PinField::Repeat, "222222");
    ui.update(Message::Tick(at(0)));
    ui.update(Message::HoldPress(HoldTarget::ReplaceSecond));
    ui.update(Message::Tick(at(100)));
    assert!(ui.update(Message::Tick(at(1500))).is_empty());
    assert!(ui.hold_progress(HoldTarget::ReplaceSecond) > 0.5);
    assert!(
        ui.hold_progress(HoldTarget::Wipe).abs() < f32::EPSILON,
        "інша кнопка не заповнюється"
    );
    ui.update(Message::HoldRelease);
    assert!(
        ui.update(Message::Tick(at(2500))).is_empty(),
        "відпущено раніше"
    );
    assert_eq!(ui.main.new_pin.as_str(), "222222", "поля лишилися");

    ui.update(Message::HoldPress(HoldTarget::ReplaceSecond));
    ui.update(Message::Tick(at(3000)));
    assert!(ui.update(Message::Tick(at(4999))).is_empty());
    assert_eq!(
        ui.update(Message::Tick(at(5000))),
        vec![Effect::AddPin {
            kind: SlotKind::Profile,
            normal: pin("111111"),
            new: pin("222222")
        }]
    );
    assert!(ui.update(Message::Tick(at(6000))).is_empty(), "не двічі");
    ui.update(Message::PinAdded(SlotKind::Profile, Ok(())));
    assert_eq!(ui.main.notice.as_deref(), Some(strings::SECOND_READY));
    assert!(ui.hold_progress(HoldTarget::ReplaceSecond).abs() < f32::EPSILON);

    type_pin(&mut ui, PinField::Normal, "111111");
    type_pin(&mut ui, PinField::New, "333333");
    type_pin(&mut ui, PinField::Repeat, "333334");
    ui.update(Message::HoldPress(HoldTarget::ReplaceSecond));
    ui.update(Message::Tick(at(7000)));
    assert!(
        ui.update(Message::Tick(at(9000))).is_empty(),
        "PIN не збігаються"
    );
    assert_eq!(ui.main.error.as_deref(), Some(strings::NEW_PINS_DIFFER));
    assert!(ui.hold_progress(HoldTarget::ReplaceSecond).abs() < f32::EPSILON);
}

/// Довідка «Відповідальність людини» відкривається з налаштувань і повертає до них; даних не читає.
#[test]
fn the_responsibility_help_opens_from_settings() {
    let (mut ui, _) = unlocked();
    ui.update(Message::Open(Pane::Settings));
    assert!(ui.update(Message::Open(Pane::Responsibility)).is_empty());
    assert_eq!(ui.main.pane, Pane::Responsibility);
    assert_eq!(
        ui.update(Message::Open(Pane::Settings)),
        vec![Effect::LoadStatus]
    );
}

#[test]
fn panes_load_their_data_and_a_closed_node_rereads_the_state() {
    let (mut ui, _) = unlocked();
    ui.update(Message::Contacts(Ok(vec![contact("aa", None)])));
    ui.update(Message::Select("aa".to_owned()));
    assert_eq!(
        ui.update(Message::Open(Pane::Settings)),
        vec![Effect::LoadStatus]
    );
    assert_eq!(ui.main.selected, None);
    assert_eq!(
        ui.update(Message::Open(Pane::Nearby)),
        vec![Effect::LoadNearby]
    );
    assert!(ui.update(Message::Open(Pane::Chat)).is_empty());
    let nearby = dto::Nearby {
        connect_failures: 2,
        ..dto::Nearby::default()
    };
    ui.update(Message::Nearby(nearby.clone()));
    assert_eq!(ui.main.nearby, nearby);
    ui.update(Message::Mine(Ok(vec!["m".to_owned()])));
    assert_eq!(ui.main.mine, ["m"]);
    assert!(
        ui.update(Message::Contacts(Err(failure("other", "x"))))
            .is_empty()
    );
    assert_eq!(
        ui.update(Message::Status(Err(failure("state", strings::STATE)))),
        vec![Effect::LoadState],
        "вузол закрився — перечитати стан"
    );
    assert_eq!(ui.max_text_bytes(), 10);
}

#[test]
fn pins_never_show_in_debug_output() {
    let effect = Effect::Unlock(pin("тайна-123456"));
    assert!(!format!("{effect:?}").contains("тайна"));
    assert_eq!(size_mib(ProfileSize::G4), 4096);
    assert_eq!(SIZES.map(size_mib), [256, 512, 1024, 2048, 4096]);
}

/// Такт іде раз на секунду, тож `now` у момент натискання може бути застарілим майже на секунду. Відлік 2 с
/// починається з першого такту після натискання, а не з цього застарілого часу.
#[test]
fn a_stale_clock_does_not_shorten_the_hold() {
    let (mut ui, t0) = unlocked();
    let at = |millis: u64| t0 + Duration::from_millis(millis);
    ui.update(Message::Tick(at(0)));
    // Натиснуто приблизно о 850 мс, такту з того часу ще не було.
    ui.update(Message::HoldPress(HoldTarget::Wipe));
    assert!(ui.update(Message::Tick(at(900))).is_empty());
    assert!(
        ui.update(Message::Tick(at(2000))).is_empty(),
        "1,1 с утримання"
    );
    assert!(ui.update(Message::Tick(at(2899))).is_empty());
    assert_eq!(ui.update(Message::Tick(at(2900))), vec![Effect::Nuke]);
}

#[test]
fn firewall_details_expand_in_the_window_and_collapse_on_lock() {
    let (mut ui, _) = unlocked();
    assert!(!ui.firewall_details);
    assert!(ui.update(Message::ToggleFirewallDetails).is_empty());
    assert!(ui.firewall_details, "«Докладніше» розгортає кроки");
    ui.update(Message::ToggleFirewallDetails);
    assert!(!ui.firewall_details, "«Згорнути» згортає");
    ui.update(Message::ToggleFirewallDetails);
    ui.update(Message::StateLoaded(info(
        dto::Phase::Locked,
        dto::Keystore::Dpapi,
    )));
    assert!(!ui.firewall_details, "після блокування згорнуто");
    assert!(
        strings::FIREWALL_STEPS
            .iter()
            .chain([&strings::FIREWALL])
            .all(|line| !line.contains("docs/")),
        "у вікні немає посилань на файли, яких у користувача немає"
    );
}

fn request(node: &str, messages: u64) -> dto::Request {
    dto::Request {
        node_id: node.to_owned(),
        fingerprint: vec!["слово".to_owned(); 12],
        messages,
        first_at: 1,
        last_at: 2,
    }
}

/// Запити від незнайомих (ADR-0085): перелік, екран без поля вводу, прийняття відкриває розмову.
#[test]
fn a_request_opens_without_a_composer_and_accepting_opens_the_chat() {
    let (mut ui, _) = unlocked();
    ui.update(Message::Contacts(Ok(vec![contact("aa", None)])));
    ui.update(Message::Requests(Ok(vec![request("rr", 2)])));
    assert_eq!(
        ui.update(Message::SelectRequest("rr".to_owned())),
        vec![Effect::LoadRequestConversation("rr".to_owned())]
    );
    assert_eq!(ui.main.pane, Pane::Request);
    assert_eq!(ui.selected_request().map(|r| r.messages), Some(2));
    assert!(ui.selected_contact().is_none());
    // Коротка чернетка в межах байтів: перешкода лише в тому, що це запит.
    ui.update(Message::Draft("ок".to_owned()));
    assert!(!ui.can_send(), "запиту відповісти не можна");
    assert!(ui.update(Message::SendDraft).is_empty());

    // Нове повідомлення відкритого запиту перечитує саме запит.
    let event = Message::Core(dto::Event::MessageReceived {
        from: "rr".to_owned(),
        lamport: 3,
    });
    assert_eq!(
        ui.update(event),
        vec![
            Effect::LoadContacts,
            Effect::LoadRequests,
            Effect::LoadRequestConversation("rr".to_owned())
        ]
    );

    assert_eq!(
        ui.update(Message::AcceptRequest),
        vec![Effect::AcceptRequest("rr".to_owned())]
    );
    assert!(
        ui.update(Message::AcceptRequest).is_empty(),
        "прийняття триває"
    );
    assert_eq!(
        ui.update(Message::RequestAccepted("rr".to_owned(), Ok(()))),
        vec![
            Effect::LoadContacts,
            Effect::LoadRequests,
            Effect::LoadConversation("rr".to_owned())
        ]
    );
    assert_eq!(ui.main.pane, Pane::Chat);
    assert_eq!(ui.main.selected.as_deref(), Some("rr"));
    assert!(!ui.main.deciding);
    assert!(
        ui.selected_request().is_none(),
        "розмова — не запит, хоч список ще не перечитано"
    );
}

/// Відбиток запиту рахується лише тоді, коли запит відкрили (ADR-0075): без нього перелік показує
/// «Невідомий відправник», відкриття просить відбиток, а відповідь — лише для свого запиту й не порожня.
#[test]
fn opening_a_request_without_a_fingerprint_asks_for_it() {
    let (mut ui, _) = unlocked();
    let mut unopened = request("rr", 1);
    unopened.fingerprint.clear();
    ui.update(Message::Requests(Ok(vec![unopened, request("ss", 1)])));
    assert_eq!(
        ui.update(Message::SelectRequest("rr".to_owned())),
        vec![
            Effect::LoadRequestConversation("rr".to_owned()),
            Effect::LoadRequestFingerprint("rr".to_owned())
        ]
    );
    // Людина відкрила інший запит, поки рахувалося: порожня відповідь нічого не змінює.
    ui.update(Message::RequestFingerprint("rr".to_owned(), Ok(Vec::new())));
    assert!(ui.selected_request().unwrap().fingerprint.is_empty());
    let words = vec!["word".to_owned(); 12];
    ui.update(Message::RequestFingerprint(
        "rr".to_owned(),
        Ok(words.clone()),
    ));
    assert_eq!(ui.selected_request().unwrap().fingerprint, words);
    // Запит із відбитком його не просить.
    assert_eq!(
        ui.update(Message::SelectRequest("ss".to_owned())),
        vec![Effect::LoadRequestConversation("ss".to_owned())]
    );
}

#[test]
fn declining_asks_first_and_cancel_keeps_the_request() {
    let (mut ui, _) = unlocked();
    ui.update(Message::Requests(Ok(vec![
        request("rr", 1),
        request("ss", 1),
    ])));
    ui.update(Message::SelectRequest("rr".to_owned()));
    assert!(
        ui.update(Message::ConfirmDecline).is_empty(),
        "без підтвердження нічого"
    );
    assert!(ui.update(Message::DeclineRequest).is_empty());
    assert!(ui.main.declining);
    ui.update(Message::CancelDecline);
    assert!(!ui.main.declining);
    assert_eq!(ui.main.pane, Pane::Request);

    ui.update(Message::DeclineRequest);
    assert_eq!(
        ui.update(Message::ConfirmDecline),
        vec![Effect::DeclineRequest("rr".to_owned())]
    );
    assert!(
        ui.update(Message::ConfirmDecline).is_empty(),
        "відхилення триває"
    );
    assert_eq!(
        ui.update(Message::RequestDeclined("rr".to_owned(), Ok(()))),
        vec![Effect::LoadRequests]
    );
    assert_eq!(ui.main.pane, Pane::Requests, "назад до переліку");
    assert_eq!(ui.main.selected, None);
    assert!(!ui.main.declining && !ui.main.deciding);
    assert!(ui.main.history.is_empty());
}

#[test]
fn a_failed_decision_shows_the_error_and_unblocks_the_buttons() {
    let (mut ui, _) = unlocked();
    ui.update(Message::Requests(Ok(vec![request("rr", 1)])));
    ui.update(Message::SelectRequest("rr".to_owned()));
    ui.update(Message::DeclineRequest);
    ui.update(Message::ConfirmDecline);
    ui.update(Message::RequestDeclined(
        "rr".to_owned(),
        Err(failure("other", "такого запиту немає")),
    ));
    assert_eq!(ui.main.error.as_deref(), Some("такого запиту немає"));
    assert!(!ui.main.deciding && !ui.main.declining);
    ui.update(Message::AcceptRequest);
    ui.update(Message::RequestAccepted(
        "rr".to_owned(),
        Err(failure("other", "ні")),
    ));
    assert!(!ui.main.deciding);
    assert_eq!(ui.main.pane, Pane::Request);
}

#[test]
fn a_request_that_disappears_closes_its_screen_and_a_card_reloads_requests() {
    let (mut ui, _) = unlocked();
    ui.update(Message::Requests(Ok(vec![request("rr", 1)])));
    ui.update(Message::SelectRequest("rr".to_owned()));
    ui.update(Message::DeclineRequest);
    ui.update(Message::Requests(Ok(Vec::new())));
    assert_eq!(ui.main.pane, Pane::Chat, "запитів не лишилося — до розмов");
    assert!(!ui.main.declining);
    assert!(ui.selected_request().is_none());

    // Картка цього вузла робить запит контактом: список запитів перечитується.
    let effects = ui.update(Message::ContactAdded(Ok("rr".to_owned())));
    assert!(effects.contains(&Effect::LoadRequests));
    assert!(effects.contains(&Effect::LoadConversation("rr".to_owned())));

    // Відкриття іншої панелі закриває підтвердження.
    ui.update(Message::Requests(Ok(vec![request("ss", 1)])));
    ui.update(Message::SelectRequest("ss".to_owned()));
    ui.update(Message::DeclineRequest);
    ui.update(Message::Open(Pane::Settings));
    assert!(!ui.main.declining);
    assert!(ui.update(Message::ConfirmDecline).is_empty());
}

#[test]
fn message_counts_use_ukrainian_plurals() {
    let cases = [
        (1, "1 повідомлення"),
        (2, "2 повідомлення"),
        (4, "4 повідомлення"),
        (5, "5 повідомлень"),
        (11, "11 повідомлень"),
        (12, "12 повідомлень"),
        (14, "14 повідомлень"),
        (20, "20 повідомлень"),
        (21, "21 повідомлення"),
        (22, "22 повідомлення"),
        (25, "25 повідомлень"),
        (111, "111 повідомлень"),
    ];
    for (count, expected) in cases {
        assert_eq!(strings::messages_count(count), expected);
    }
    assert_eq!(strings::request_row(3, "09:30"), "3 повідомлення · 09:30");
}

/// Перелік запитів — окрема панель (рішення власника 2026-11-13): рядок «Запити · N» відкриває її, звідти —
/// екран запиту; зниклий запит повертає до переліку, порожній перелік — до розмов.
#[test]
fn the_requests_list_is_a_separate_pane() {
    let (mut ui, _) = unlocked();
    ui.update(Message::Requests(Ok(vec![
        request("rr", 1),
        request("ss", 2),
    ])));
    assert_eq!(
        ui.update(Message::Open(Pane::Requests)),
        vec![Effect::LoadRequests]
    );
    assert_eq!(ui.main.pane, Pane::Requests);
    ui.update(Message::SelectRequest("ss".to_owned()));
    assert_eq!(ui.main.pane, Pane::Request);
    ui.update(Message::Requests(Ok(vec![request("rr", 1)])));
    assert_eq!(
        ui.main.pane,
        Pane::Requests,
        "зниклий запит — назад до переліку"
    );
    ui.update(Message::Requests(Ok(Vec::new())));
    assert_eq!(ui.main.pane, Pane::Chat, "порожній перелік — до розмов");
}

/// Прострочену картку не додати й після звірки слів (ADR-0102). Тест вище перевіряє прострочену лише
/// незвіреною, тож без умови строку вона пройшла б (мутаційний прогін 3 `crypto-v2`).
#[test]
fn an_expired_card_is_not_added_even_when_verified() {
    let (mut ui, _) = unlocked();
    ui.update(Message::CardPicked(Ok(Some(dto::CardPreview {
        token: 6,
        node_id: "ee".to_owned(),
        fingerprint: vec!["w".to_owned(); 12],
        expires_at: 1,
        expired: true,
        known: false,
    }))));
    ui.update(Message::PreviewVerified(true));
    assert!(
        ui.update(Message::ConfirmAdd).is_empty(),
        "прострочену звірену не додати"
    );
}

/// Порожня відповідь на прохання відбитка не затирає вже показаний відбиток запиту: порожньою ядро
/// відповідає, коли людина тим часом відкрила інший запит (`App::request_fingerprint`).
#[test]
fn an_empty_fingerprint_reply_keeps_the_words_already_shown() {
    let (mut ui, _) = unlocked();
    ui.update(Message::Requests(Ok(vec![request("rr", 1)])));
    ui.update(Message::SelectRequest("rr".to_owned()));
    let shown = ui.selected_request().unwrap().fingerprint.clone();
    assert_eq!(shown.len(), 12);
    ui.update(Message::RequestFingerprint("rr".to_owned(), Ok(Vec::new())));
    assert_eq!(ui.selected_request().unwrap().fingerprint, shown);
}

/// Видалення контакта (ADR-0105): спершу пояснення, потім утримання 2 с; без пояснення утримання нічого не
/// робить, а після видалення розмова закрита й контакти перечитуються.
#[test]
fn deleting_a_contact_asks_first_and_needs_the_hold() {
    let (mut ui, t0) = unlocked();
    let at = |millis: u64| t0 + Duration::from_millis(millis);
    ui.update(Message::Contacts(Ok(vec![contact("cc", None)])));
    ui.update(Message::Select("cc".to_owned()));
    ui.update(Message::HoldPress(HoldTarget::DeleteContact));
    ui.update(Message::Tick(at(100)));
    assert!(
        ui.update(Message::Tick(at(2200))).is_empty(),
        "без пояснення не видаляється"
    );
    ui.update(Message::HoldRelease);
    ui.update(Message::CancelDeleteContact);
    ui.update(Message::AskDeleteContact);
    assert!(ui.main.deleting);
    ui.update(Message::HoldPress(HoldTarget::DeleteContact));
    ui.update(Message::Tick(at(3000)));
    assert!(ui.update(Message::Tick(at(4900))).is_empty(), "ще не 2 с");
    assert_eq!(
        ui.update(Message::Tick(at(5100))),
        vec![Effect::DeleteContact("cc".to_owned())]
    );
    ui.update(Message::HoldRelease);
    assert_eq!(
        ui.update(Message::ContactDeleted("cc".to_owned(), Ok(()))),
        vec![Effect::LoadContacts, Effect::LoadRequests]
    );
    assert!(!ui.main.deleting);
    assert_eq!(ui.main.selected, None);
    assert!(ui.main.history.is_empty());
    // Інший контакт закриває пояснення.
    ui.update(Message::Contacts(Ok(vec![
        contact("dd", None),
        contact("ee", None),
    ])));
    ui.update(Message::Select("dd".to_owned()));
    ui.update(Message::AskDeleteContact);
    ui.update(Message::Select("ee".to_owned()));
    assert!(!ui.main.deleting);
}

/// Хтось написав за вже використаною карткою (ADR-0102, ревізія 2): один рядок угорі, без імені.
#[test]
fn a_spent_card_event_shows_a_banner() {
    let (mut ui, _) = unlocked();
    assert!(
        ui.update(Message::Core(dto::Event::SpentCardTried))
            .is_empty()
    );
    assert_eq!(ui.banner.as_deref(), Some(strings::SPENT_CARD_TRIED));
}
