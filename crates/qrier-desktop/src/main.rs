//! Десктоп-застосунок Qrier (заготовка).

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![cfg_attr(not(test), windows_subsystem = "windows")]

use std::path::PathBuf;

use tauri::webview::NewWindowResponse;
use tauri::{RunEvent, WebviewUrl, WebviewWindowBuilder};

/// Префікс тимчасового каталогу даних WebView.
const WEBVIEW_DIR_PREFIX: &str = "qrier-webview-";
/// Скільки після виходу пробувати видалити каталог даних WebView.
const EXIT_CLEANUP: std::time::Duration = std::time::Duration::from_secs(5);

/// Стан профілю.
#[tauri::command]
fn profile_state() -> &'static str {
    "NoProfile"
}

/// Власна адреса сторінки: `tauri://localhost` під Linux, `http://tauri.localhost` під Windows.
fn own_url(url: &tauri::Url) -> bool {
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
fn sweep_webview_dirs(keep: &std::path::Path) {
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
fn remove_after_exit(dir: &std::path::Path) {
    let started = std::time::Instant::now();
    while std::fs::remove_dir_all(dir).is_err() && dir.exists() && started.elapsed() < EXIT_CLEANUP
    {
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
}

fn main() {
    let data = webview_dir();
    sweep_webview_dirs(&data);
    let window_data = data.clone();
    let app = tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .invoke_handler(tauri::generate_handler![profile_state])
        .setup(move |app| {
            WebviewWindowBuilder::new(app, "main", WebviewUrl::App("index.html".into()))
                .title("Qrier")
                .inner_size(960.0, 680.0)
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
    app.run(move |_, event| {
        if let RunEvent::Exit = event {
            remove_after_exit(&data);
        }
    });
}
