//! Десктоп-застосунок Qrier: Tauri 2 + Svelte над `qrier-core` (`docs/plan-ui.md`, ADR-0078).
//!
//! Rust-оболонка — точка складання: створює LAN-транспорт і викликає API ядра. Логіка команд живе в
//! [`app`] і тестується без WebView; тут лише тонкі Tauri-команди, вікно й діалоги файлів. Межі безпеки
//! (CSP, capabilities, дані WebView) — ADR-0080 і `tools/ui-config-check.sh`.
//!
//! Відбиток контакта показується словами; `node_id` у DTO — hex:
//!
//! ```
//! let id = "00".repeat(32);
//! assert!(qrier_desktop::app::node_of(&id).is_ok());
//! assert!(qrier_desktop::app::node_of("zz").is_err());
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod app;
pub mod dto;
pub mod nearby;

use std::path::{Path, PathBuf};
use std::sync::Arc;

use qrier_core::{DynTransport, ProfileSize, SlotKind, SlotParams, Zeroizing, card};
use qrier_transport_lan::LanTransport;
use tauri::webview::NewWindowResponse;
use tauri::{AppHandle, Emitter, Manager, RunEvent, State, WebviewUrl, WebviewWindowBuilder};
use tauri_plugin_dialog::DialogExt;

use crate::app::{App, Config, Failure};

/// Префікс тимчасового каталогу даних WebView.
const WEBVIEW_DIR_PREFIX: &str = "qrier-webview-";
/// Скільки після виходу пробувати видалити каталог даних WebView.
const EXIT_CLEANUP: std::time::Duration = std::time::Duration::from_secs(5);
/// Змінна середовища з каталогом даних замість типового (два профілі на одній машині для перевірки).
pub const DIR_VARIABLE: &str = "QRIER_DESKTOP_DIR";

type Reply<T> = Result<T, dto::Failure>;

fn reply<T>(result: Result<T, Failure>) -> Reply<T> {
    result.map_err(|failure| failure.to_dto())
}

/// Стан профілю й механізм keystore.
#[tauri::command]
async fn profile_state(app: State<'_, App>) -> Reply<dto::State> {
    Ok(app.state().await)
}

/// Розмір профілю з переліку ADR-0025, МіБ.
fn size_of(mib: u32) -> Result<ProfileSize, Failure> {
    Ok(match mib {
        256 => ProfileSize::M256,
        512 => ProfileSize::M512,
        1024 => ProfileSize::G1,
        2048 => ProfileSize::G2,
        4096 => ProfileSize::G4,
        _ => {
            return Err(Failure::Other(
                "розмір профілю: 256, 512, 1024, 2048 або 4096 МіБ".to_owned(),
            ));
        }
    })
}

/// Створює профіль і відкриває його; поступ — подія `create-progress`.
#[tauri::command]
async fn create_profile<R: tauri::Runtime>(
    handle: AppHandle<R>,
    app: State<'_, App>,
    pin: String,
    size_mib: u32,
    insecure_file: bool,
) -> Reply<()> {
    let pin = Zeroizing::new(pin);
    let size = reply(size_of(size_mib))?;
    let mut shown = u64::MAX;
    let progress = move |done: u64, total: u64| {
        // Не частіше ніж раз на відсоток.
        let percent = done.saturating_mul(100) / total.max(1);
        if percent != shown {
            shown = percent;
            let _ = handle.emit("create-progress", dto::Progress { done, total });
        }
    };
    reply(app.create(pin, size, insecure_file, progress).await)
}

/// Розблоковує профіль.
#[tauri::command]
async fn unlock(app: State<'_, App>, pin: String) -> Reply<()> {
    reply(app.unlock(Zeroizing::new(pin)).await)
}

/// Блокує профіль.
#[tauri::command]
async fn lock(app: State<'_, App>) -> Reply<()> {
    reply(app.lock().await)
}

/// Знищує профіль.
#[tauri::command]
async fn nuke(app: State<'_, App>) -> Reply<()> {
    reply(app.nuke().await)
}

/// Додає PIN примусу (`duress`) чи стирання (`nuke`).
#[tauri::command]
async fn add_pin(
    app: State<'_, App>,
    kind: String,
    normal_pin: String,
    new_pin: String,
) -> Reply<()> {
    let (normal_pin, new_pin) = (Zeroizing::new(normal_pin), Zeroizing::new(new_pin));
    let kind = match kind.as_str() {
        "duress" => SlotKind::Duress,
        "nuke" => SlotKind::Nuke,
        _ => return Err(Failure::State.to_dto()),
    };
    reply(app.add_pin(kind, normal_pin, new_pin).await)
}

/// Зберігає власну картку у файл, вибраний у діалозі ОС; шлях не виходить у фронтенд. `false` — діалог
/// скасовано.
#[tauri::command]
async fn export_my_card<R: tauri::Runtime>(
    handle: AppHandle<R>,
    app: State<'_, App>,
    days: u64,
) -> Reply<bool> {
    let bytes = reply(app.export_card(days).await)?;
    let saved = tauri::async_runtime::spawn_blocking(move || {
        let Some(path) = handle
            .dialog()
            .file()
            .set_title("Зберегти картку Qrier")
            .set_file_name(format!("qrier.{}", card::EXTENSION))
            .add_filter("Картка Qrier", &[card::EXTENSION])
            .blocking_save_file()
        else {
            return Ok(false);
        };
        let path = path
            .into_path()
            .map_err(|error| Failure::Other(error.to_string()))?;
        std::fs::write(&path, &bytes).map_err(|error| Failure::Other(error.to_string()))?;
        Ok(true)
    })
    .await
    .map_err(|error| Failure::Other(error.to_string()));
    reply(saved.and_then(|saved| saved))
}

/// Відкриває файл картки в діалозі ОС і показує попередній перегляд; `None` — діалог скасовано.
#[tauri::command]
async fn inspect_card<R: tauri::Runtime>(
    handle: AppHandle<R>,
    app: State<'_, App>,
) -> Reply<Option<dto::CardPreview>> {
    let bytes = tauri::async_runtime::spawn_blocking(move || {
        let Some(path) = handle
            .dialog()
            .file()
            .set_title("Відкрити картку Qrier")
            .add_filter("Картка Qrier", &[card::EXTENSION])
            .blocking_pick_file()
        else {
            return Ok(None);
        };
        let path = path
            .into_path()
            .map_err(|error| Failure::Other(error.to_string()))?;
        read_card_file(&path).map(Some)
    })
    .await
    .map_err(|error| Failure::Other(error.to_string()));
    let bytes = reply(bytes.and_then(|bytes| bytes))?;
    match bytes {
        Some(bytes) => reply(app.inspect_card(&bytes).await.map(Some)),
        None => Ok(None),
    }
}

/// Читає файл картки, не більший за межу формату: недовірений файл не читається в пам'ять цілком.
fn read_card_file(path: &Path) -> Result<Vec<u8>, Failure> {
    use std::io::Read;
    let limit = u64::try_from(card::MAX_CARD_LEN).unwrap_or(u64::MAX) + 1;
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .and_then(|file| file.take(limit).read_to_end(&mut bytes))
        .map_err(|error| Failure::Other(error.to_string()))?;
    if bytes.len() > card::MAX_CARD_LEN {
        return Err(Failure::BadCard("файл завеликий".to_owned()));
    }
    Ok(bytes)
}

/// Додає контакт із переглянутої картки.
#[tauri::command]
async fn add_contact(
    app: State<'_, App>,
    token: u64,
    mutual: bool,
    verified: bool,
    label: String,
) -> Reply<String> {
    reply(app.add_contact(token, mutual, verified, label).await)
}

/// Контакти.
#[tauri::command]
async fn contacts(app: State<'_, App>) -> Reply<Vec<dto::Contact>> {
    reply(app.contacts().await)
}

/// Мітка контакта.
#[tauri::command]
async fn set_label(app: State<'_, App>, node: String, label: String) -> Reply<()> {
    reply(app.set_label(&node, label).await)
}

/// Позначка «відбиток звірено».
#[tauri::command]
async fn verify(app: State<'_, App>, node: String) -> Reply<()> {
    reply(app.verify(&node).await)
}

/// Власний відбиток.
#[tauri::command]
async fn my_fingerprint(app: State<'_, App>) -> Reply<Vec<String>> {
    reply(app.my_fingerprint().await)
}

/// Розмова.
#[tauri::command]
async fn conversation(app: State<'_, App>, node: String) -> Reply<Vec<dto::HistoryEntry>> {
    reply(app.conversation(&node).await)
}

/// Надсилає текст.
#[tauri::command]
async fn send(app: State<'_, App>, node: String, text: String) -> Reply<dto::Sent> {
    reply(app.send(&node, text).await)
}

/// Пасивний режим.
#[tauri::command]
async fn set_presence(app: State<'_, App>, passive: bool) -> Reply<()> {
    reply(app.set_presence(passive).await)
}

/// Заповнення й налаштування.
#[tauri::command]
async fn status(app: State<'_, App>) -> Reply<dto::Status> {
    reply(app.status().await)
}

/// «Вузли поруч».
#[tauri::command]
fn nearby(app: State<'_, App>) -> dto::Nearby {
    app.nearby()
}

/// Власна адреса сторінки: `tauri://localhost` під Linux, `http://tauri.localhost` під Windows.
#[must_use]
pub fn own_url(url: &tauri::Url) -> bool {
    match url.scheme() {
        "tauri" => url.host_str() == Some("localhost"),
        "http" | "https" => url.host_str() == Some("tauri.localhost"),
        _ => false,
    }
}

/// Каталог даних WebView цього процесу. WebView2 навіть в incognito створює повний каталог профілю
/// браузера (кеші, журнали, час останнього використання), тож він лежить у тимчасовому каталозі ОС і
/// видаляється після виходу (ADR-0080).
fn webview_dir() -> PathBuf {
    std::env::temp_dir().join(format!("{WEBVIEW_DIR_PREFIX}{}", std::process::id()))
}

/// Видаляє каталоги даних WebView попередніх запусків: процес WebView2 може ще тримати файли в момент
/// виходу, тож прибирання завершує наступний запуск.
fn sweep_webview_dirs(keep: &Path) {
    let Ok(entries) = std::fs::read_dir(std::env::temp_dir()) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let ours = entry
            .file_name()
            .to_str()
            .is_some_and(|name| name.starts_with(WEBVIEW_DIR_PREFIX));
        if ours && path != keep {
            let _ = std::fs::remove_dir_all(path);
        }
    }
}

/// Видаляє каталог даних після виходу. Процеси WebView2 закриваються трохи пізніше за вікно й доти тримають
/// файли, тому видалення повторюється до [`EXIT_CLEANUP`]; що лишилося — прибере наступний запуск.
fn remove_after_exit(dir: &Path) {
    let started = std::time::Instant::now();
    while std::fs::remove_dir_all(dir).is_err() && dir.exists() && started.elapsed() < EXIT_CLEANUP
    {
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
}

/// LAN-транспорт (mDNS + QUIC, ADR-0069) — єдиний транспорт етапу 1.
fn lan(presence: qrier_core::Presence) -> Result<Vec<Box<dyn DynTransport>>, String> {
    let transport = LanTransport::new(presence, qrier_transport_lan::Limits::default())
        .map_err(|error| format!("LAN-транспорт: {error}"))?;
    Ok(vec![Box::new(transport)])
}

/// Каталог даних: `QRIER_DESKTOP_DIR` або локальний каталог застосунку ОС.
fn data_dir(app: &tauri::App) -> Result<PathBuf, Box<dyn std::error::Error>> {
    if let Some(dir) = std::env::var_os(DIR_VARIABLE) {
        return Ok(PathBuf::from(dir));
    }
    Ok(app.path().app_local_data_dir()?)
}

/// Додає команди застосунку до будівника (для `run` і тестів IPC з `tauri::test::mock_builder`).
#[must_use]
pub fn with_commands<R: tauri::Runtime>(builder: tauri::Builder<R>) -> tauri::Builder<R> {
    builder.invoke_handler(tauri::generate_handler![
        profile_state,
        create_profile,
        unlock,
        lock,
        nuke,
        add_pin,
        export_my_card,
        inspect_card,
        add_contact,
        contacts,
        set_label,
        verify,
        my_fingerprint,
        conversation,
        send,
        set_presence,
        status,
        nearby,
    ])
}

/// Запуск застосунку.
///
/// # Паніки
///
/// Якщо Tauri не зміг створити вікно чи цикл подій.
pub fn run() {
    let data = webview_dir();
    sweep_webview_dirs(&data);
    let window_data = data.clone();
    let app = with_commands(tauri::Builder::default())
        .plugin(tauri_plugin_dialog::init())
        .setup(move |app| {
            let handle = app.handle().clone();
            let sink: app::Sink = Arc::new(move |event| {
                let _ = handle.emit("core-event", event);
            });
            let config = Config {
                dir: data_dir(app)?,
                size_override: None,
                slot_params: SlotParams::default(),
                transports: Arc::new(lan),
            };
            app.manage(App::new(config, sink));
            WebviewWindowBuilder::new(app, "main", WebviewUrl::App("index.html".into()))
                .title("Qrier")
                .inner_size(1000.0, 700.0)
                .min_inner_size(720.0, 520.0)
                .incognito(true)
                .data_directory(window_data)
                .devtools(false)
                .on_navigation(own_url)
                .on_new_window(|_, _| NewWindowResponse::Deny)
                .build()?;
            Ok(())
        })
        .build(tauri::generate_context!())
        .expect("qrier-desktop");
    app.run(move |handle, event| {
        if let RunEvent::Exit = event {
            // Сховище закривається штатно: журнал застосовано, час файлів заморожено (ADR-0077).
            let _ = tauri::async_runtime::block_on(handle.state::<App>().lock());
            remove_after_exit(&data);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_app_origin_is_navigable() {
        for (url, own) in [
            ("tauri://localhost/index.html", true),
            ("http://tauri.localhost/", true),
            ("https://tauri.localhost/x", true),
            ("tauri://evil/", false),
            ("http://localhost/", false),
            ("https://example.org/", false),
            ("http://tauri.localhost.example.org/", false),
            ("file:///etc/passwd", false),
            ("data:text/html,hi", false),
        ] {
            assert_eq!(own_url(&url.parse().unwrap()), own, "{url}");
        }
    }

    #[test]
    fn profile_sizes_are_the_five_of_adr_0025() {
        assert_eq!(size_of(256), Ok(ProfileSize::M256));
        assert_eq!(size_of(512), Ok(ProfileSize::M512));
        assert_eq!(size_of(1024), Ok(ProfileSize::G1));
        assert_eq!(size_of(2048), Ok(ProfileSize::G2));
        assert_eq!(size_of(4096), Ok(ProfileSize::G4));
        for wrong in [0, 255, 300, 8192] {
            assert!(size_of(wrong).is_err(), "{wrong}");
        }
    }

    #[test]
    fn a_card_file_larger_than_the_format_is_refused_unread() {
        let path = std::env::temp_dir().join(format!("qrier-card-limit-{}", std::process::id()));
        std::fs::write(&path, vec![0u8; card::MAX_CARD_LEN]).unwrap();
        assert_eq!(read_card_file(&path).unwrap().len(), card::MAX_CARD_LEN);
        std::fs::write(&path, vec![0u8; card::MAX_CARD_LEN + 1]).unwrap();
        assert!(matches!(read_card_file(&path), Err(Failure::BadCard(_))));
        std::fs::remove_file(&path).unwrap();
        assert!(read_card_file(&path).is_err(), "немає файла");
    }
}
