//! Виклики Windows для гігієни десктопа (ADR-0100, рішення власника 2026-11-25). Єдиний модуль `qrier-desktop`
//! з `unsafe`: кожен виклик — з поясненням, чому він безпечний.

#![allow(unsafe_code)]

use std::sync::atomic::{AtomicIsize, Ordering};

use windows_sys::Win32::Foundation::{GlobalFree, HWND};
use windows_sys::Win32::System::DataExchange::{
    CloseClipboard, EmptyClipboard, GetClipboardSequenceNumber, OpenClipboard,
    RegisterClipboardFormatW, SetClipboardData,
};
use windows_sys::Win32::System::Diagnostics::Debug::{
    SEM_FAILCRITICALERRORS, SEM_NOGPFAULTERRORBOX, SetErrorMode,
};
use windows_sys::Win32::System::Memory::{GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalUnlock};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    GetWindowDisplayAffinity, SetWindowDisplayAffinity, WDA_EXCLUDEFROMCAPTURE, WDA_MONITOR,
};

/// `CF_UNICODETEXT` (`Win32_System_Ole`, тут — числом, щоб не тягнути ще одну функцію крейта).
const CF_UNICODETEXT: u32 = 13;

/// Вікно-власник буфера обміну: `SetClipboardData` без власника не гарантовано працює.
static OWNER: AtomicIsize = AtomicIsize::new(0);

/// Запам'ятовує вікно застосунку як власника буфера.
pub(super) fn set_owner(hwnd: isize) {
    OWNER.store(hwnd, Ordering::Relaxed);
}

/// Вікно поза знімками екрана, записом і Recall: `WDA_EXCLUDEFROMCAPTURE` (Windows 10 2004 і новіші), а де
/// його немає — `WDA_MONITOR` (вікно в знімку чорне). `false` — не вдалося жодне.
pub(super) fn exclude_from_capture(hwnd: isize) -> bool {
    let hwnd = hwnd as HWND;
    // SAFETY: `hwnd` — дескриптор вікна цього процесу від winit або з тесту; функція лише читає його.
    unsafe {
        SetWindowDisplayAffinity(hwnd, WDA_EXCLUDEFROMCAPTURE) != 0
            || SetWindowDisplayAffinity(hwnd, WDA_MONITOR) != 0
    }
}

/// Що ОС каже про вікно: `WDA_NONE` (0), `WDA_MONITOR` (1) чи `WDA_EXCLUDEFROMCAPTURE` (0x11); `None` — не
/// вдалося прочитати.
pub(super) fn display_affinity(hwnd: isize) -> Option<u32> {
    let mut affinity = 0u32;
    // SAFETY: `hwnd` — вікно цього процесу; `affinity` живе на час виклику.
    let ok = unsafe { GetWindowDisplayAffinity(hwnd as HWND, &raw mut affinity) } != 0;
    ok.then_some(affinity)
}

/// Формат буфера за назвою; 0 — не зареєстровано.
fn format(name: &str) -> u32 {
    let wide: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
    // SAFETY: `wide` — рядок UTF-16 з нулем у кінці, живий на час виклику.
    unsafe { RegisterClipboardFormatW(wide.as_ptr()) }
}

/// Блок глобальної пам'яті з байтами `bytes` для `SetClipboardData`; після успішного `SetClipboardData` ним
/// володіє система.
fn global(bytes: &[u8]) -> Option<*mut core::ffi::c_void> {
    // SAFETY: розмір — довжина зрізу; результат перевіряється на нуль.
    let handle = unsafe { GlobalAlloc(GMEM_MOVEABLE, bytes.len().max(1)) };
    if handle.is_null() {
        return None;
    }
    // SAFETY: `handle` щойно виділено; `GlobalLock` дає вказівник на щонайменше `bytes.len()` байтів.
    unsafe {
        let target = GlobalLock(handle).cast::<u8>();
        if target.is_null() {
            GlobalFree(handle);
            return None;
        }
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), target, bytes.len());
        GlobalUnlock(handle);
    }
    Some(handle)
}

/// Відкриває буфер (інша програма може тримати його мить — кілька спроб).
fn open() -> bool {
    let owner = OWNER.load(Ordering::Relaxed) as HWND;
    for _ in 0..10 {
        // SAFETY: `owner` — вікно цього процесу або нуль; функція лише читає його.
        if unsafe { OpenClipboard(owner) } != 0 {
            return true;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    false
}

/// Кладе в буфер дані формату `format`; `false` — не вдалося (блок тоді звільнено).
///
/// Викликати лише між [`open`] і `CloseClipboard`.
fn put(format: u32, bytes: &[u8]) -> bool {
    if format == 0 {
        return false;
    }
    let Some(handle) = global(bytes) else {
        return false;
    };
    // SAFETY: буфер відкрито й очищено цим процесом; після успіху блоком володіє система, інакше звільняємо.
    unsafe {
        if SetClipboardData(format, handle).is_null() {
            GlobalFree(handle);
            return false;
        }
    }
    true
}

/// Записує текст у буфер із позначками «не в історію Win+V», «не в хмарний буфер» і «не для моніторів буфера»
/// (ExcludeClipboardContentFromMonitorProcessing). Повертає номер послідовності буфера після запису або `None`,
/// якщо записати не вдалося; тоді буфер очищено, щоб не лишити тексту без позначок.
pub(super) fn write_private(text: &str) -> Option<u32> {
    let mut utf16: Vec<u16> = text.encode_utf16().chain(Some(0)).collect();
    let bytes: Vec<u8> = utf16.iter().flat_map(|unit| unit.to_le_bytes()).collect();
    let zero = 0u32.to_le_bytes();
    let exclude = format("ExcludeClipboardContentFromMonitorProcessing");
    let history = format("CanIncludeInClipboardHistory");
    let cloud = format("CanUploadToCloudClipboard");
    if !open() {
        return None;
    }
    // SAFETY: буфер відкрито цим процесом.
    let emptied = unsafe { EmptyClipboard() } != 0;
    // Позначки — до тексту: монітор, що прочитає буфер одразу, бачить їх разом із ним.
    let ok = emptied
        && put(exclude, &zero)
        && put(history, &zero)
        && put(cloud, &zero)
        && put(CF_UNICODETEXT, &bytes);
    if !ok {
        // SAFETY: буфер досі відкрито цим процесом.
        unsafe { EmptyClipboard() };
    }
    // SAFETY: буфер відкрито цим процесом.
    unsafe { CloseClipboard() };
    utf16.fill(0);
    // SAFETY: функція без аргументів.
    ok.then(|| unsafe { GetClipboardSequenceNumber() })
}

/// Очищає буфер, якщо після нашого запису (`sequence`) його ніхто не змінював.
pub(super) fn clear_if_unchanged(sequence: u64) {
    // SAFETY: функція без аргументів.
    if u64::from(unsafe { GetClipboardSequenceNumber() }) != sequence || !open() {
        return;
    }
    // SAFETY: буфер відкрито цим процесом.
    unsafe {
        // Між перевіркою й відкриттям буфер міг змінитися: перевірити ще раз уже під замком.
        if u64::from(GetClipboardSequenceNumber()) == sequence {
            EmptyClipboard();
        }
        CloseClipboard();
    }
}

/// Падіння нативного коду без звіту WER і без системних вікон про помилки: `SEM_NOGPFAULTERRORBOX` (система не
/// кличе WER для необробленого винятку процесу) і `SEM_FAILCRITICALERRORS`. Діє на весь процес.
pub(super) fn no_crash_reports() {
    // SAFETY: функція лише змінює режим помилок процесу.
    unsafe {
        SetErrorMode(SEM_NOGPFAULTERRORBOX | SEM_FAILCRITICALERRORS);
    }
}

#[cfg(test)]
mod tests {
    use windows_sys::Win32::UI::WindowsAndMessaging::{CreateWindowExW, DestroyWindow};

    use super::*;

    /// Невидиме вікно класу STATIC цього процесу: справжній буфер і екран хоста тест не чіпає.
    #[test]
    fn a_window_is_excluded_from_capture() {
        let class: Vec<u16> = "STATIC".encode_utf16().chain(Some(0)).collect();
        // SAFETY: рядок класу з нулем у кінці живий на час виклику; решта аргументів — нулі.
        let hwnd = unsafe {
            CreateWindowExW(
                0,
                class.as_ptr(),
                std::ptr::null(),
                0,
                0,
                0,
                10,
                10,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null(),
            )
        };
        assert!(!hwnd.is_null(), "тестове вікно не створено");
        assert!(exclude_from_capture(hwnd as isize));
        assert_eq!(
            display_affinity(hwnd as isize),
            Some(WDA_EXCLUDEFROMCAPTURE)
        );
        // SAFETY: вікно створено цим тестом.
        unsafe { DestroyWindow(hwnd) };
    }

    #[test]
    fn clipboard_formats_are_registered() {
        for name in [
            "ExcludeClipboardContentFromMonitorProcessing",
            "CanIncludeInClipboardHistory",
            "CanUploadToCloudClipboard",
        ] {
            assert_ne!(format(name), 0, "{name}");
        }
    }

    #[test]
    fn errors_produce_no_report_window() {
        no_crash_reports();
        // SAFETY: функція лише змінює режим помилок процесу; повертає попередній.
        let mode = unsafe { SetErrorMode(SEM_NOGPFAULTERRORBOX | SEM_FAILCRITICALERRORS) };
        assert_eq!(mode & SEM_NOGPFAULTERRORBOX, SEM_NOGPFAULTERRORBOX);
    }
}
