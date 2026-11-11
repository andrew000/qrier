//! Точка входу десктоп-застосунку Qrier.

#![forbid(unsafe_code)]
#![cfg_attr(not(test), windows_subsystem = "windows")]

fn main() -> std::process::ExitCode {
    match qrier_desktop::run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("qrier-desktop: {error}");
            std::process::ExitCode::FAILURE
        }
    }
}
