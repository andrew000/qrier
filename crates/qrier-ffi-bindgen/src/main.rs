//! `uniffi-bindgen` тієї самої версії UniFFI, що й `qrier-ffi`: генерує Kotlin-прив'язки з бібліотеки
//! (режим бібліотеки, `generate --library`). Лише інструмент збірки; у застосунок не потрапляє.

fn main() {
    uniffi::uniffi_bindgen_main();
}
