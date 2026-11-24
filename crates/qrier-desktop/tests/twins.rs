//! Тест симетрії на рівні інтерфейсу десктопа (ADR-0098, рішення власника 2026-11-19): той самий сценарій
//! вікна — майстер «Замінити другий профіль» з утриманням, відмова, PIN стирання, довідка — проганяється
//! над справжнім `App` з профілю X і з профілю Y. Збігаються стани вікна (екран, повідомлення, помилка,
//! поля) і знімки екрана піксель у піксель (програмний рендерер, ADR-0084).

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use iced::{Pixels, Settings};
use qrier_core::profile::Size;
use qrier_core::{ProfileSize, SlotKind, SlotParams, Zeroizing};
use qrier_desktop::app::{App, Config};
use qrier_desktop::ui::state::{Effect, HoldTarget, Message, Pane, PinField, ThemeChoice, Ui};
use qrier_desktop::ui::{theme, view};
use qrier_desktop::{INTER_REGULAR, INTER_SEMIBOLD, dto};

const FILE_LEN: u64 = 4 * 1024 * 1024;

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let unique = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "qrier-desktop-twins-{label}-{}-{unique}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn config(dir: &Path) -> Config {
    Config {
        dir: dir.to_path_buf(),
        size_override: Some(Size::Test(FILE_LEN)),
        slot_params: SlotParams {
            mem_kib: 16 * 1024,
            iterations: 1,
            parallelism: 1,
        },
        transports: Arc::new(|_| Ok((Vec::new(), None))),
    }
}

fn run<T>(future: impl core::future::Future<Output = T>) -> T {
    static RUNTIME: std::sync::OnceLock<tokio::runtime::Runtime> = std::sync::OnceLock::new();
    RUNTIME
        .get_or_init(|| tokio::runtime::Runtime::new().unwrap())
        .block_on(future)
}

fn pin(text: &str) -> Zeroizing<String> {
    Zeroizing::new(text.to_owned())
}

/// Виконує дії вікна над справжнім `App`, як `ui/run.rs`, і віддає вікну відповіді. Дії, що лише читають
/// дані (контакти, заповнення), тут не потрібні: їхні відповіді — вміст профілю.
fn apply(ui: &mut Ui, app: &App, effects: Vec<Effect>) {
    for effect in effects {
        if let Effect::AddPin { kind, normal, new } = effect {
            let result = run(app.set_pin(kind, normal.into_inner(), new.into_inner()))
                .map_err(|failure| failure.to_dto());
            let more = ui.update(Message::PinAdded(kind, result));
            apply(ui, app, more);
        } else if let Effect::ChangePin { current, new } = effect {
            let result = run(app.change_pin(current.into_inner(), new.into_inner()))
                .map_err(|failure| failure.to_dto());
            let more = ui.update(Message::PinChanged(result));
            apply(ui, app, more);
        }
    }
}

/// Поля «Змінити PIN» (ADR-0101).
fn type_change(ui: &mut Ui, current: &str, new: &str, repeat: &str) {
    for (field, text) in [
        (PinField::ChangeCurrent, current),
        (PinField::ChangeNew, new),
        (PinField::ChangeRepeat, repeat),
    ] {
        ui.update(Message::Pin(field, text.to_owned()));
    }
}

fn type_pins(ui: &mut Ui, current: &str, new: &str, repeat: &str) {
    for (field, text) in [
        (PinField::Normal, current),
        (PinField::New, new),
        (PinField::Repeat, repeat),
    ] {
        ui.update(Message::Pin(field, text.to_owned()));
    }
}

/// Що видно у вікні, крім пікселів.
#[derive(Debug, PartialEq)]
struct Seen {
    pane: Pane,
    notice: Option<String>,
    error: Option<String>,
    fields_empty: bool,
    busy: bool,
}

fn seen(ui: &Ui) -> Seen {
    Seen {
        pane: ui.main.pane,
        notice: ui.main.notice.clone(),
        error: ui.main.error.clone(),
        fields_empty: ui.main.normal_pin.is_empty()
            && ui.main.new_pin.is_empty()
            && ui.main.repeat_pin.is_empty()
            && ui.main.change_current.is_empty()
            && ui.main.change_new.is_empty()
            && ui.main.change_repeat.is_empty(),
        busy: ui.main.adding_pin || ui.main.changing_pin,
    }
}

/// Знімок вікна: з X — пише PNG, з Y — порівнює з ним (`iced_test` пише файл, лише коли його немає).
fn shot(ui: &Ui, path: &Path) -> bool {
    let settings = Settings {
        fonts: vec![INTER_REGULAR.into(), INTER_SEMIBOLD.into()],
        default_font: view::INTER,
        default_text_size: Pixels(15.0),
        ..Settings::default()
    };
    let mut simulator = iced_test::Simulator::with_size(settings, (1000.0, 1700.0), view::view(ui));
    simulator
        .snapshot(&theme::iced_theme(ThemeChoice::Light))
        .expect("знімок")
        .matches_image(path)
        .expect("PNG")
}

/// Сценарій вікна з відкритого профілю `own`; `other` — PIN іншого профілю.
fn scenario(app: &App, own: &str, other: &str, shots: &Path) -> Vec<(Seen, bool)> {
    let t0 = Instant::now();
    let at = |millis: u64| t0 + Duration::from_millis(millis);
    let (mut ui, _) = Ui::new(t0, ThemeChoice::Light);
    let state: dto::State = run(app.state());
    ui.update(Message::StateLoaded(state));
    ui.update(Message::Open(Pane::Settings));
    let mut out = Vec::new();
    let mut step = 0;
    let mut record = |ui: &Ui, out: &mut Vec<(Seen, bool)>| {
        let same = shot(ui, &shots.join(format!("{step}.png")));
        out.push((seen(ui), same));
        step += 1;
    };
    record(&ui, &mut out);

    // 1. Замінити другий профіль: поточний PIN, новий — чинний PIN іншого (дозволено), утримання 2 с.
    ui.update(Message::PinKind(SlotKind::Profile));
    type_pins(&mut ui, own, other, other);
    ui.update(Message::Tick(at(0)));
    ui.update(Message::HoldPress(HoldTarget::ReplaceSecond));
    ui.update(Message::Tick(at(100)));
    ui.update(Message::Tick(at(1100)));
    record(&ui, &mut out);
    let effects = ui.update(Message::Tick(at(2100)));
    apply(&mut ui, app, effects);
    ui.update(Message::HoldRelease);
    record(&ui, &mut out);

    // 2. Те саме з PIN іншого профілю як поточним — відповідь як на неправильний PIN.
    type_pins(&mut ui, other, "555555", "555555");
    ui.update(Message::HoldPress(HoldTarget::ReplaceSecond));
    ui.update(Message::Tick(at(3000)));
    let effects = ui.update(Message::Tick(at(5000)));
    apply(&mut ui, app, effects);
    ui.update(Message::HoldRelease);
    record(&ui, &mut out);

    // 3. Нові PIN не збігаються.
    type_pins(&mut ui, own, "555555", "555556");
    ui.update(Message::HoldPress(HoldTarget::ReplaceSecond));
    ui.update(Message::Tick(at(6000)));
    let effects = ui.update(Message::Tick(at(8000)));
    apply(&mut ui, app, effects);
    ui.update(Message::HoldRelease);
    record(&ui, &mut out);

    // 4. PIN стирання.
    ui.update(Message::PinKind(SlotKind::Nuke));
    record(&ui, &mut out);
    type_pins(&mut ui, own, "000000", "000000");
    let effects = ui.update(Message::SubmitAddPin);
    apply(&mut ui, app, effects);
    record(&ui, &mut out);
    type_pins(&mut ui, own, other, other);
    let effects = ui.update(Message::SubmitAddPin);
    apply(&mut ui, app, effects);
    record(&ui, &mut out);

    // 5. Змінити PIN (ADR-0101): новий — чинний PIN іншого (відмова), потім зміна й повернення старого.
    type_change(&mut ui, own, other, other);
    let effects = ui.update(Message::SubmitChangePin);
    apply(&mut ui, app, effects);
    record(&ui, &mut out);
    type_change(&mut ui, own, "131313", "131313");
    let effects = ui.update(Message::SubmitChangePin);
    apply(&mut ui, app, effects);
    record(&ui, &mut out);
    type_change(&mut ui, "131313", own, own);
    let effects = ui.update(Message::SubmitChangePin);
    apply(&mut ui, app, effects);

    // 6. Довідка.
    ui.update(Message::Open(Pane::Responsibility));
    record(&ui, &mut out);
    out
}

#[test]
fn both_profiles_look_the_same_in_the_window() {
    let temp = TempDir::new("window");
    let shots = TempDir::new("shots");
    let app = App::new(config(&temp.0), Arc::new(|_| {}));
    run(app.create(pin("111111"), ProfileSize::M256, true, |_, _| {})).unwrap();
    run(app.set_pin(SlotKind::Profile, pin("111111"), pin("999999"))).unwrap();
    let mut sides = Vec::new();
    for (own, other) in [("111111", "999999"), ("999999", "111111")] {
        run(app.lock()).unwrap();
        run(app.unlock(pin(own))).unwrap();
        sides.push(scenario(&app, own, other, &shots.0));
    }
    let [x, y] = <[_; 2]>::try_from(sides).unwrap();
    let x_seen: Vec<&Seen> = x.iter().map(|(seen, _)| seen).collect();
    let y_seen: Vec<&Seen> = y.iter().map(|(seen, _)| seen).collect();
    assert_eq!(x_seen, y_seen, "стани вікна з X і з Y");
    for (step, (_, same)) in y.iter().enumerate() {
        assert!(same, "крок {step}: знімок з Y відрізняється від знімка з X");
    }
    // Сценарій справді перевіряє різні стани.
    assert_eq!(
        x[2].0.notice.as_deref(),
        Some("Другий профіль готовий. Він відкривається своїм PIN на екрані блокування.")
    );
    assert_eq!(x[3].0.error.as_deref(), Some("PIN не підходить"));
    assert_eq!(x[4].0.error.as_deref(), Some("Нові PIN не збігаються"));
    assert_eq!(x[6].0.notice.as_deref(), Some("PIN стирання записано."));
    assert_eq!(x[7].0.error.as_deref(), Some("PIN не підходить"));
    assert_eq!(
        x[8].0.error.as_deref(),
        Some("PIN не підходить"),
        "зміна на PIN іншого"
    );
    assert_eq!(x[9].0.notice.as_deref(), Some("PIN змінено."));
    assert_eq!(x[10].0.pane, Pane::Responsibility);
    run(app.lock()).unwrap();
}
