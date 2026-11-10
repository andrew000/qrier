//! Точка входу десктоп-застосунку Qrier.

#![forbid(unsafe_code)]
#![cfg_attr(not(test), windows_subsystem = "windows")]

fn main() {
    qrier_desktop::run();
}
