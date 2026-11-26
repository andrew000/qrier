//! Кожен екран рендериться без вікна програмним рендерером в обох темах (ADR-0084). Тест перевіряє, що вигляд
//! будується й малюється для всіх станів; із `QRIER_UI_SHOTS=<каталог>` він ще й пише PNG — це рецепт
//! `just ui-shots`, знімки лежать у `docs/ui/`.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use iced::{Pixels, Settings};
use qrier_core::SlotKind;
use qrier_desktop::dto::{self, HistoryEntry, SentStatus};
use qrier_desktop::ui::state::{HoldTarget, Message, Pane, PinField, ThemeChoice, Ui};
use qrier_desktop::ui::{theme, view};
use qrier_desktop::{INTER_REGULAR, INTER_SEMIBOLD};

/// 11.11.2026 09:30 UTC: сталий час для повідомлень на знімках. На екрані — місцевий час машини рендеру (у контейнері — UTC).
const AT: u64 = 1_794_389_400;

fn info(phase: dto::Phase, keystore: dto::Keystore) -> dto::State {
    dto::State {
        phase,
        keystore,
        keystore_note: Some("служба org.freedesktop.secrets недоступна".to_owned()),
        min_pin_len: 6,
        max_text_bytes: 4096,
        max_label_chars: 32,
    }
}

fn words(list: &str) -> Vec<String> {
    list.split(' ').map(str::to_owned).collect()
}

fn contact(node: char, label: Option<&str>, fingerprint: &str, verified: bool) -> dto::Contact {
    dto::Contact {
        node_id: node.to_string().repeat(64),
        label: label.map(str::to_owned),
        fingerprint: words(fingerprint),
        verified,
        mutual: verified,
        heard: true,
    }
}

fn sent(lamport: u64, minutes: u64, text: &str, status: SentStatus) -> HistoryEntry {
    HistoryEntry::Sent {
        lamport,
        sent_at: AT + minutes * 60,
        text: text.to_owned(),
        bundle_id: format!("{lamport:064x}"),
        status,
        delivered_at: None,
    }
}

fn received(lamport: u64, minutes: u64, text: &str) -> HistoryEntry {
    HistoryEntry::Received {
        lamport,
        sent_at: AT + minutes * 60,
        text: text.to_owned(),
    }
}

fn status(passive: bool) -> dto::Status {
    dto::Status {
        used_bytes: 3 * 1024 * 1024,
        capacity_bytes: 1792 * 1024 * 1024,
        percent: 1,
        profile_bytes: 2048 * 1024 * 1024,
        passive,
        keystore: dto::Keystore::Dpapi,
    }
}

/// Відкритий профіль із трьома контактами й розмовою.
fn main_window(t0: Instant) -> Ui {
    let (mut ui, _) = Ui::new(t0, ThemeChoice::Light);
    ui.update(Message::StateLoaded(info(
        dto::Phase::Unlocked,
        dto::Keystore::Dpapi,
    )));
    let contacts = vec![
        contact(
            'a',
            Some("Оксана"),
            "sample finger review grab senior animal velvet orbit copper lunar window frost",
            true,
        ),
        contact(
            'b',
            None,
            "river north silver cloud maple garden window quiet shore step copper lamp",
            false,
        ),
        contact(
            'c',
            Some("Кур'єр із офісу"),
            "tone come whip alter shoe help thumb stadium memory october since hamster",
            true,
        ),
    ];
    ui.update(Message::Contacts(Ok(contacts)));
    ui.update(Message::Mine(Ok(words(
        "morning bridge grain silent key field anchor maple stone harbor candle north",
    ))));
    ui.update(Message::Status(Ok(status(false))));
    let mut nearby = dto::Nearby {
        connect_failures: 1,
        last_failure: Some(qrier_core::run::ConnectFailure::TimedOut),
        ..dto::Nearby::default()
    };
    for (index, completed) in [(0u64, true), (1, false)] {
        nearby.peers.push(dto::Peer {
            transport_id: 1,
            since: AT + index * 120,
            last_meeting: Some(dto::Meeting {
                at: AT + 600 + index * 60,
                initiator: index == 0,
                completed,
                received: 2,
                acked: 1,
            }),
            outside: false,
        });
    }
    // Сусід поза підмережею (ADR-0088, ревізія 2): видно, але з'єднання не дозволене.
    nearby.peers.push(dto::Peer {
        transport_id: 1,
        since: AT + 300,
        last_meeting: None,
        outside: true,
    });
    nearby.recent.push(dto::Meeting {
        at: AT - 3600,
        initiator: false,
        completed: true,
        received: 0,
        acked: 3,
    });
    ui.update(Message::Nearby(nearby));
    ui
}

fn chat(t0: Instant) -> Ui {
    let mut ui = main_window(t0);
    let node = "a".repeat(64);
    ui.update(Message::Select(node.clone()));
    ui.update(Message::Conversation(
        node,
        Ok(vec![
            received(1, 0, "Привіт! Ти вже в офісі?"),
            sent(1, 1, "Ще ні, буду за пів години.", SentStatus::Delivered),
            HistoryEntry::Waiting { first: 2, last: 3 },
            received(4, 5, "Тоді залиш флешку на ресепшені, я заберу ввечері."),
            sent(
                2,
                6,
                "Добре. Скинула через кур'єра список.",
                SentStatus::WithCouriers,
            ),
            sent(3, 7, "І ще одне: ключ від шафи в мене.", SentStatus::Queued),
            sent(
                4,
                8,
                "Старе повідомлення, яке так і не дійшло.",
                SentStatus::Expired,
            ),
        ]),
    ));
    ui.update(Message::Draft("Зустрінемось біля входу".to_owned()));
    ui
}

/// Головне вікно із запитом від незнайомого над контактами (ADR-0085).
fn with_request(t0: Instant) -> Ui {
    let mut ui = main_window(t0);
    ui.update(Message::Requests(Ok(vec![
        dto::Request {
            node_id: "e".repeat(64),
            fingerprint: words(
                "garden window quiet shore step copper lamp river north silver cloud maple",
            ),
            messages: 2,
            first_at: AT + 9 * 60,
            last_at: AT + 10 * 60,
        },
        dto::Request {
            node_id: "f".repeat(64),
            fingerprint: Vec::new(),
            messages: 1,
            first_at: AT + 5 * 60,
            last_at: AT + 5 * 60,
        },
    ])));
    ui
}

/// Відкритий запит: відбиток, текст, «Прийняти» і «Відхилити».
fn request(t0: Instant) -> Ui {
    let mut ui = with_request(t0);
    let node = "e".repeat(64);
    ui.update(Message::SelectRequest(node.clone()));
    ui.update(Message::Conversation(
        node,
        Ok(vec![
            received(
                1,
                9,
                "Добрий день! Я Марта, ми бачились на волонтерській зустрічі.",
            ),
            received(
                2,
                10,
                "Ваш контакт дала Оксана. Можна написати щодо графіка?",
            ),
        ]),
    ));
    ui
}

/// Екрани зі своєю висотою вікна: налаштування — на всю довжину, щоб було видно й знищення.
fn screens() -> Vec<(&'static str, Ui, f32)> {
    let t0 = Instant::now();
    let mut shots = Vec::new();

    let (mut create, _) = Ui::new(t0, ThemeChoice::Light);
    create.update(Message::StateLoaded(info(
        dto::Phase::NoProfile,
        dto::Keystore::Unavailable,
    )));
    create.update(Message::Pin(PinField::CreatePin, "123456".to_owned()));
    shots.push(("1-create", create, 700.0));

    let (mut create_dpapi, _) = Ui::new(t0, ThemeChoice::Light);
    create_dpapi.update(Message::StateLoaded(info(
        dto::Phase::NoProfile,
        dto::Keystore::Dpapi,
    )));
    shots.push(("2-create-dpapi", create_dpapi, 700.0));

    let (mut unlock, _) = Ui::new(t0, ThemeChoice::Light);
    unlock.update(Message::StateLoaded(info(
        dto::Phase::Locked,
        dto::Keystore::Dpapi,
    )));
    unlock.update(Message::Opened(Err(dto::Failure {
        code: "wrongPin",
        message: qrier_desktop::strings::WRONG_PIN.to_owned(),
    })));
    shots.push(("3-unlock", unlock, 700.0));

    let (mut empty, _) = Ui::new(t0, ThemeChoice::Light);
    empty.update(Message::StateLoaded(info(
        dto::Phase::Unlocked,
        dto::Keystore::Dpapi,
    )));
    shots.push(("4-empty", empty, 700.0));

    shots.push(("5-chat", chat(t0), 700.0));

    let mut firewall = chat(t0);
    firewall.update(Message::Tick(t0 + Duration::from_secs(30)));
    firewall.update(Message::Discovery(Some(false)));
    assert!(firewall.firewall, "підказка про брандмауер на знімку");
    firewall.update(Message::ToggleFirewallDetails);
    firewall.update(Message::EditLabel);
    shots.push(("6-firewall-label", firewall, 700.0));

    let mut card = main_window(t0);
    card.update(Message::Open(Pane::Card));
    card.update(Message::Mine(Ok(words(
        "morning bridge grain silent key field anchor maple stone harbor candle north",
    ))));
    card.update(Message::CardPicked(Ok(Some(dto::CardPreview {
        token: 1,
        node_id: "d".repeat(64),
        fingerprint: words(
            "kind flight face view earn illness harbor candle copper lunar window frost",
        ),
        expires_at: AT + 30 * 86_400,
        expired: false,
        known: false,
    }))));
    card.update(Message::PreviewLabel("Тарас".to_owned()));
    card.update(Message::PreviewVerified(true));
    shots.push(("7-card", card, 700.0));

    let mut settings = main_window(t0);
    settings.update(Message::Open(Pane::Settings));
    settings.update(Message::Status(Ok(status(false))));
    settings.update(Message::PinKind(SlotKind::Profile));
    settings.update(Message::Tick(t0 + Duration::from_secs(1)));
    settings.update(Message::HoldPress(HoldTarget::Wipe));
    settings.update(Message::Tick(t0 + Duration::from_secs(1)));
    settings.update(Message::Tick(t0 + Duration::from_millis(1800)));
    shots.push(("8-settings", settings, 1690.0));

    // Той самий нейтральний рядок для PIN стирання (ADR-0096).
    let mut nuke = main_window(t0);
    nuke.update(Message::Open(Pane::Settings));
    nuke.update(Message::Status(Ok(status(false))));
    nuke.update(Message::PinKind(SlotKind::Nuke));
    shots.push(("8a-settings-nuke", nuke, 1690.0));

    // Довідка «Відповідальність людини» (ADR-0098).
    let mut help = main_window(t0);
    help.update(Message::Open(Pane::Settings));
    help.update(Message::Open(Pane::Responsibility));
    shots.push(("8b-responsibility", help, 1700.0));

    let mut nearby = main_window(t0);
    nearby.update(Message::Open(Pane::Nearby));
    shots.push(("9-nearby", nearby, 700.0));

    shots.push(("10-requests", with_request(t0), 700.0));
    let mut list = with_request(t0);
    list.update(Message::Open(Pane::Requests));
    shots.push(("11-requests-list", list, 700.0));
    shots.push(("12-request", request(t0), 700.0));
    let mut decline = request(t0);
    decline.update(Message::DeclineRequest);
    assert!(decline.main.declining, "підтвердження на знімку");
    shots.push(("13-decline", decline, 700.0));
    shots
}

#[test]
fn every_screen_renders_in_both_themes() {
    let out = std::env::var_os("QRIER_UI_SHOTS").map(PathBuf::from);
    for (name, mut ui, height) in screens() {
        for choice in [ThemeChoice::Light, ThemeChoice::Dark] {
            ui.update(Message::Theme(choice));
            let settings = Settings {
                fonts: vec![INTER_REGULAR.into(), INTER_SEMIBOLD.into()],
                default_font: view::INTER,
                default_text_size: Pixels(15.0),
                ..Settings::default()
            };
            let mut simulator =
                iced_test::Simulator::with_size(settings, (1000.0, height), view::view(&ui));
            let snapshot = simulator
                .snapshot(&theme::iced_theme(choice))
                .expect("знімок екрана");
            if let Some(dir) = &out {
                let suffix = match choice {
                    ThemeChoice::Light => "light",
                    ThemeChoice::Dark => "dark",
                };
                let path = dir.join(format!("{name}-{suffix}.png"));
                assert!(snapshot.matches_image(&path).expect("PNG"), "{name}");
            }
        }
    }
}
