//! Точка входу десктоп-застосунку Qrier.

#![forbid(unsafe_code)]
#![cfg_attr(not(test), windows_subsystem = "windows")]

fn main() -> std::process::ExitCode {
    // Паніка — звичайний вихід, а не аварія ОС: без дампа пам'яті й звіту WER (ADR-0100).
    qrier_core::crash::quiet_panics();
    match qrier_desktop::run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("qrier-desktop: {error}");
            std::process::ExitCode::FAILURE
        }
    }
}
