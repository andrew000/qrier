//! Гігієна десктопа (ADR-0100, рішення власника 2026-11-25): копіювання з поля вводу йде через наш буфер і
//! прибирається через хвилину; вікно ховається від знімків лише у випускній збірці.

use std::time::{Duration, Instant};

use iced::keyboard::{self, Key, Modifiers};
use iced::widget::text_input;
use iced::{Event, Point};
use qrier_desktop::hygiene::{self, CLEAR_AFTER, Due, Private};

/// Захист вікна вмикає лише випускна збірка під Windows; debug — ні, щоб працювали тести зі знімками.
#[test]
fn only_a_release_build_on_windows_hides_the_window() {
    assert_eq!(
        hygiene::PROTECT_WINDOW,
        cfg!(windows) && !cfg!(debug_assertions)
    );
}

fn key(c: &str, modifiers: Modifiers) -> [Event; 2] {
    let key = Key::Character(c.into());
    [
        Event::Keyboard(keyboard::Event::KeyPressed {
            key: key.clone(),
            modified_key: key.clone(),
            physical_key: keyboard::key::Physical::Unidentified(
                keyboard::key::NativeCode::Unidentified,
            ),
            location: keyboard::Location::Standard,
            modifiers,
            repeat: false,
            text: None,
        }),
        Event::Keyboard(keyboard::Event::KeyReleased {
            key: key.clone(),
            modified_key: key,
            physical_key: keyboard::key::Physical::Unidentified(
                keyboard::key::NativeCode::Unidentified,
            ),
            location: keyboard::Location::Standard,
            modifiers,
        }),
    ]
}

/// Ctrl+A, Ctrl+C у полі вводу під [`Private`]: запис іде нашим шляхом, і через [`CLEAR_AFTER`] такт каже
/// прибрати саме цей текст.
///
/// На Windows наш запис — це справжній буфер обміну хоста (з позначками), а його може синхронізувати програма
/// віддаленого доступу. Тож там тест лише з `QRIER_CLIPBOARD_TEST=1`, а без неї — пропуск, видимий у підсумку
/// `just test-windows` (файл `QRIER_SKIP_REPORT`). Сам запис Windows — протокол етапу 1, п. 11.
#[test]
fn copying_from_a_field_goes_through_our_clipboard_and_is_cleared_after_a_minute() {
    if cfg!(windows) && std::env::var("QRIER_CLIPBOARD_TEST").as_deref() != Ok("1") {
        let reason = "справжній буфер обміну хоста не чіпається без QRIER_CLIPBOARD_TEST=1 — запис Windows перевіряє протокол етапу 1, п. 11";
        eprintln!("ПРОПУЩЕНО copying_from_a_field_goes_through_our_clipboard: {reason}");
        if let Some(path) = std::env::var_os("QRIER_SKIP_REPORT") {
            use std::io::Write as _;
            let mut file = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
                .unwrap();
            writeln!(
                file,
                "copying_from_a_field_goes_through_our_clipboard: {reason}"
            )
            .unwrap();
        }
        return;
    }
    let secret = "текст повідомлення";
    let field: iced::Element<'_, String> = text_input("", secret).on_input(|s| s).into();
    let mut simulator = iced_test::Simulator::with_size(
        iced::Settings::default(),
        (400.0, 100.0),
        Private::new(field),
    );
    simulator.point_at(Point::new(10.0, 10.0));
    simulator.simulate(iced_test::simulator::click());
    let copied = Instant::now();
    simulator.simulate([Event::Keyboard(keyboard::Event::ModifiersChanged(
        Modifiers::CTRL,
    ))]);
    simulator.simulate(key("a", Modifiers::CTRL));
    simulator.simulate(key("c", Modifiers::CTRL));
    // До строку буфер не чіпається.
    assert_eq!(
        hygiene::tick(copied + CLEAR_AFTER - Duration::from_secs(2)),
        Due::Nothing
    );
    let due = hygiene::tick(copied + CLEAR_AFTER + Duration::from_secs(1));
    if cfg!(windows) {
        // На Windows прибрано одразу, якщо буфер не змінювався.
        assert_eq!(due, Due::Nothing);
    } else {
        let Due::ClearIfDigest(token) = due else {
            panic!("копіювання не пройшло через наш буфер: {due:?}");
        };
        assert!(hygiene::is_ours(secret, token));
        // Інший текст (людина скопіювала щось своє) — не наш, його не чіпати.
        assert!(!hygiene::is_ours("інше", token));
    }
    // Один раз: після прибирання такт більше нічого не робить.
    assert_eq!(hygiene::tick(copied + CLEAR_AFTER * 2), Due::Nothing);
}
