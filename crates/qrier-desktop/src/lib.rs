//! Десктоп-застосунок Qrier: нативний інтерфейс на iced над `qrier-core`, без WebView і без JavaScript
//! (рішення власника 2026-11-11, ADR-0084).
//!
//! Точка складання: створює LAN-транспорт, каталог даних і вікно. Логіка команд живе в [`app`], логіка
//! екранів — у [`ui::state`]; обидві тестуються без вікна. Усі рядки інтерфейсу — у [`strings`].
//!
//! Відбиток контакта показується словами; `node_id` у [`dto`] — hex:
//!
//! ```
//! let id = "00".repeat(32);
//! assert!(qrier_desktop::app::node_of(&id).is_ok());
//! assert!(qrier_desktop::app::node_of("zz").is_err());
//! ```

// `unsafe` — лише в `hygiene::windows` (виклики Windows, ADR-0100); решта крейта без нього.
#![deny(unsafe_code)]
#![deny(missing_docs)]

pub mod app;
pub mod dto;
pub mod hygiene;
pub mod nearby;
pub mod strings;
pub mod ui;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use qrier_core::SlotParams;
use qrier_transport_lan::LanTransport;

use crate::app::{Config, TransportSet};
use crate::ui::state::ThemeChoice;

/// Змінна середовища з каталогом даних замість типового (два профілі на одній машині для перевірки).
pub const DIR_VARIABLE: &str = "QRIER_DESKTOP_DIR";
/// Змінна середовища: `dark` — темна тема на старті.
pub const THEME_VARIABLE: &str = "QRIER_DESKTOP_THEME";
/// Змінна середовища: закрити вікно самому через стільки секунд. Для перевірки запуску й коду виходу.
pub const EXIT_AFTER_VARIABLE: &str = "QRIER_DESKTOP_EXIT_AFTER";
/// Ідентифікатор застосунку — ім'я каталогу даних; той самий, що `applicationId` Android-застосунку (рішення
/// власника 2026-11-17, ADR-0084). Профілі зі старого каталогу `org.qrier.desktop` не переносяться.
pub const IDENTIFIER: &str = "io.github.qrier_dev.qrier";

/// Вбудований шрифт Inter (OFL): звичайний.
pub const INTER_REGULAR: &[u8] = include_bytes!("../fonts/Inter-Regular.ttf");
/// Напівжирний.
pub const INTER_SEMIBOLD: &[u8] = include_bytes!("../fonts/Inter-SemiBold.ttf");

/// LAN-транспорт (mDNS + TCP, ADR-0069) — єдиний транспорт етапу 1 — і його ознака «чули mDNS».
fn lan(presence: qrier_core::Presence) -> Result<TransportSet, String> {
    let transport = LanTransport::new(presence, qrier_transport_lan::Limits::default())
        .map_err(|error| strings::lan(&error.to_string()))?;
    let heard = transport.heard();
    Ok((vec![Box::new(transport)], Some(heard)))
}

/// Каталог даних: `QRIER_DESKTOP_DIR` або локальний каталог застосунків ОС — `%LOCALAPPDATA%` під
/// Windows, `$XDG_DATA_HOME` чи `~/.local/share` під Linux.
///
/// # Помилки
///
/// Якщо змінних середовища для каталогу немає.
pub fn data_dir() -> Result<PathBuf, String> {
    let var = |name: &str| std::env::var_os(name).filter(|value| !value.is_empty());
    if let Some(dir) = var(DIR_VARIABLE) {
        return Ok(PathBuf::from(dir));
    }
    let base = if cfg!(windows) {
        var("LOCALAPPDATA").map(PathBuf::from)
    } else {
        var("XDG_DATA_HOME")
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
            .or_else(|| var("HOME").map(|home| PathBuf::from(home).join(".local/share")))
    };
    base.map(|base| base.join(IDENTIFIER))
        .ok_or_else(|| format!("немає каталогу даних: задайте {DIR_VARIABLE}"))
}

/// Запуск застосунку.
///
/// # Помилки
///
/// Якщо немає каталогу даних або iced не створив вікна.
pub fn run() -> Result<(), String> {
    let config = Config {
        dir: data_dir()?,
        size_override: None,
        slot_params: SlotParams::default(),
        transports: Arc::new(lan),
    };
    let theme = match std::env::var(THEME_VARIABLE).as_deref() {
        Ok("dark") => ThemeChoice::Dark,
        _ => ThemeChoice::Light,
    };
    let exit_after = std::env::var(EXIT_AFTER_VARIABLE)
        .ok()
        .and_then(|secs| secs.parse().ok())
        .map(Duration::from_secs);
    ui::run::run(config, theme, exit_after, &[INTER_REGULAR, INTER_SEMIBOLD])
        .map_err(|error| error.to_string())
}
