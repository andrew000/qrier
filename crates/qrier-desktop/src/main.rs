//! Точка входу десктоп-застосунку Qrier.

#![forbid(unsafe_code)]
#![cfg_attr(not(test), windows_subsystem = "windows")]

fn main() -> std::process::ExitCode {
    // Паніка — звичайний вихід, а не аварія ОС: без дампа пам'яті й звіту WER; на Linux процес не
    // `dumpable` і без core dump, на Windows падіння нативного коду без звіту WER (ADR-0100).
    qrier_core::crash::harden_process();
    qrier_desktop::hygiene::no_crash_reports();
    match qrier_desktop::run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("qrier-desktop: {error}");
            std::process::ExitCode::FAILURE
        }
    }
}
